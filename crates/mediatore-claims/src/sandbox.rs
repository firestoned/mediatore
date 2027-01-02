// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The `AgentSandbox` custom resource (ADR-0008) and its reconcile.
//!
//! An `AgentSandbox` is the record of one sandbox request. The reconciler, which runs on
//! the same leader-elected loop as the claim watcher ([`crate::watch::run`]), creates and
//! owns exactly one `VirtualMachineClaim` for it (decision 3), writes the store record
//! keyed by that claim's UID (decision 12), mirrors the claim's status plus whether the
//! claim's registration entry is set (decision 11), and holds a finalizer until the claim
//! is gone (decision 10). The claim watcher does the binding; this module never declares
//! an entry itself.
//!
//! The CRD in `deploy/base/crds/` is rendered from [`AgentSandboxSpec`] by the `crdgen`
//! binary and checked by a unit test; it is never edited by hand (decision 1).

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use banlieue_api::banlieue::{
    ClaimSelection, ClaimSubject, SelectionStrategy, VirtualMachineClaim, VirtualMachineClaimSpec,
};
use banlieue_api::common::{
    LabelSelector, LabelSelectorOperator, LabelSelectorRequirement, LocalObjectReference,
};
use jiff::Timestamp;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kube::api::{DeleteParams, ObjectMeta, Patch, PatchParams, PostParams};
use kube::runtime::controller::Action;
use kube::{Api, Client, CustomResource, CustomResourceExt, Resource, ResourceExt};
use mediatore_policy::BundlePayload;
use mediatore_proto::trip::{
    MAX_PROCESS_EXE_BYTES, MAX_SOURCE_ADDRESS_BYTES, MAX_TARGET_ADDRESS_BYTES,
    MAX_TARGET_HOST_BYTES, MAX_TRAP_NAME_BYTES, MAX_TRIP_COUNT, MAX_TRIP_STATUS_ENTRIES,
    ProcessOrigin, TripClass, TripEffect, TripEntry, TripKind, TripProcess, TripSource,
    TripSummary, TripTarget, Unattributed,
};
use mediatore_proto::{
    ClaimPhase, PoolChoice, PoolSelector, PoolSelectorOperator, RestartPolicy, Subject, Workload,
};
use mediatore_spire::{MANAGED_BY, MANAGED_BY_LABEL};
use mediatore_store::{ClaimRecord, StoreError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Release;
use crate::policy::{BundleCache, EgressMode, POLICY_NOT_RESOLVED, Resolution, not_resolved};
use crate::shadow;
use crate::watch::{WatchError, Watcher, claim_uid_of, phase_of};

/// The finalizer that holds an `AgentSandbox` until its claim is gone (decision 10).
pub const FINALIZER: &str = "mediatore.io/sandbox";

/// Label on the owned claim naming the sandbox's UID, beside the managed-by label the
/// watcher selects on.
pub const SANDBOX_UID_LABEL: &str = "mediatore.io/sandbox-uid";

/// The annotation a sandbox created through `POST /v1/claims` carries (ADR-0072 decision 3).
/// The subject admission policy admits it only from the broker's username and only with
/// [`FRONT_DOOR_API`], and makes it immutable (`deploy/base/admission/agentsandbox-subject.yaml`,
/// validations 3 and 4).
pub const FRONT_DOOR_ANNOTATION: &str = "mediatore.io/front-door";

/// The one value of [`FRONT_DOOR_ANNOTATION`]: created through the broker's API.
pub const FRONT_DOOR_API: &str = "api";

/// Whether the broker created this sandbox through `POST /v1/claims` (ADR-0072 decision 3):
/// the annotation, with exactly [`FRONT_DOOR_API`]. Anything else, a second value included,
/// is a sandbox created by hand. The mark is only as strong as the admission policy that
/// guards it, which the broker proves at start where it relies on it
/// ([`KubeSandboxes::self_check`]).
#[must_use]
pub fn created_through_the_api(sb: &AgentSandbox) -> bool {
    sb.annotations()
        .get(FRONT_DOOR_ANNOTATION)
        .map(String::as_str)
        == Some(FRONT_DOOR_API)
}

/// The annotation the front door sets when it creates a sandbox whose session or delegations it
/// has still to park, and clears once they are parked (ADR-0035, amended 2026-12-23). The
/// sandbox must exist to have the UID the parked Secrets are sealed with, so the two cannot
/// happen in one step; until the mark is gone the reconciler writes no record, because a record
/// is written once and never takes a delegation parked after it.
pub const PARK_PENDING_ANNOTATION: &str = "mediatore.io/park-pending";

/// How long a sandbox may carry [`PARK_PENDING_ANNOTATION`], counted from its creation, before
/// the reconciler reads the mark as a park that will not finish (the front door crashed, or
/// its clearing write was lost) and refuses the sandbox.
pub const PARK_PENDING_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// Where a sandbox stands against [`PARK_PENDING_ANNOTATION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParkState {
    /// No mark: whatever was to be parked is, or nothing was.
    Settled,
    /// Marked and within [`PARK_PENDING_GRACE`] of its creation: the front door is parking.
    Pending,
    /// Marked and past it: the park did not finish.
    Overdue,
}

/// The sandbox's [`ParkState`] at `now`. A mark on a sandbox with no creation time is read as
/// overdue: fail closed rather than wait on a clock that cannot be read.
#[must_use]
pub fn park_state(sb: &AgentSandbox, now: jiff::Timestamp) -> ParkState {
    if !sb.annotations().contains_key(PARK_PENDING_ANNOTATION) {
        return ParkState::Settled;
    }
    let Some(created) = sb.metadata.creation_timestamp.as_ref().map(|t| t.0) else {
        return ParkState::Overdue;
    };
    let waited = now.duration_since(created);
    if waited
        < jiff::SignedDuration::try_from(PARK_PENDING_GRACE).unwrap_or(jiff::SignedDuration::MAX)
    {
        ParkState::Pending
    } else {
        ParkState::Overdue
    }
}

/// Why a sandbox created by hand is refused for its issuer (ADR-0072 decision 4).
#[must_use]
pub fn issuer_not_declarative(issuer: &str) -> String {
    format!(
        "issuer {issuer} may not be named by a sandbox created through the Kubernetes API: it is not in sandboxes.declarative_issuers (ADR-0072)"
    )
}

/// Why a sandbox asking for more than `sandboxes.max_ttl_seconds` is refused: the sentence in
/// `status.reason` (ADR-0008 decision 9, amended 2026-11-26). It names the ceiling, which is
/// configuration, so the requester knows what would fit.
#[must_use]
pub fn ttl_above_maximum(max_ttl_seconds: u32) -> String {
    format!(
        "ttlSeconds is above the broker's maximum of {max_ttl_seconds} seconds (sandboxes.max_ttl_seconds)"
    )
}

/// The CRD's file name under `deploy/base/crds/` (kubebuilder convention).
pub const CRD_FILE_NAME: &str = "mediatore.io_agentsandboxes.yaml";

/// The subject a sandbox is for. Mirrors `spec.subject` on the banlieue claim, plus a
/// display name banlieue does not carry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxSubject {
    /// OIDC issuer URL, byte-for-byte as it appears in `iss`. Must be one of the issuers
    /// mediatore is configured with (decision 7).
    #[schemars(length(min = 1))]
    pub issuer: String,
    /// Raw subject identifier as the issuer spells it (Entra `oid`, GitHub login via Dex).
    /// Pinned to the caller at admission (decision 5).
    #[schemars(length(min = 1))]
    pub id: String,
    /// Human-readable name, informational only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

/// What the sandbox runs once identity is established (decision 8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxWorkload {
    /// OCI reference of the rootfs the guest agent unpacks into the jail.
    #[schemars(length(min = 1))]
    pub image: String,
    /// Command and arguments to exec inside the jail.
    #[serde(default)]
    pub args: Vec<String>,
    /// What the guest does when the workload exits before the deadline (ADR-0033 decision
    /// 1): `always` (the default, restarted until the deadline), `on-failure` (an exit 0
    /// ends the claim), `never` (any exit ends the claim).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<SandboxRestart>,
    /// The requester's opt-in to output capture (ADR-0045 decision 1, amended): `true` and
    /// the guest tees, redacts and ships the workload's stdout and stderr to the broker, where
    /// the subject reads them with `GET /v1/claims/{name}/logs`. Off by default; a sandbox
    /// that opts in on a broker whose `logs` section is off is refused before any claim exists.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub logs: bool,
}

/// [`mediatore_proto::RestartPolicy`] as the resource spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxRestart {
    /// Restart whatever the status, until the deadline.
    Always,
    /// Restart a non-zero exit; an exit 0 ends the claim.
    OnFailure,
    /// Any exit ends the claim.
    Never,
}

impl From<SandboxRestart> for RestartPolicy {
    fn from(r: SandboxRestart) -> Self {
        match r {
            SandboxRestart::Always => Self::Always,
            SandboxRestart::OnFailure => Self::OnFailure,
            SandboxRestart::Never => Self::Never,
        }
    }
}

impl From<RestartPolicy> for SandboxRestart {
    fn from(r: RestartPolicy) -> Self {
        match r {
            RestartPolicy::Always => Self::Always,
            RestartPolicy::OnFailure => Self::OnFailure,
            RestartPolicy::Never => Self::Never,
        }
    }
}

/// The request mediatore already accepts on `POST /v1/claims`, as a resource (decision 7).
/// Immutable after creation: the admission policy in
/// `deploy/base/admission/agentsandbox-subject.yaml` freezes it.
#[derive(CustomResource, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "mediatore.io",
    version = "v1beta1",
    kind = "AgentSandbox",
    plural = "agentsandboxes",
    shortname = "asb",
    namespaced,
    status = "AgentSandboxStatus",
    derive = "PartialEq",
    printcolumn = r#"{"name":"Subject","type":"string","jsonPath":".spec.subject.id"}"#,
    // The pool the bound member came from, not `spec.poolRef`: a sandbox with a
    // `poolSelector` names no pool in its spec (ADR-0044 decision 5).
    printcolumn = r#"{"name":"Pool","type":"string","jsonPath":".status.poolRef.name"}"#,
    // The bound member (`status.virtualMachineRef`), mirrored from the claim.
    printcolumn = r#"{"name":"VM","type":"string","jsonPath":".status.virtualMachineRef.name"}"#,
    printcolumn = r#"{"name":"Phase","type":"string","jsonPath":".status.phase"}"#,
    printcolumn = r#"{"name":"Ready","type":"boolean","jsonPath":".status.ready"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
// The claim's own rule (banlieue ADR-0132 decision 1), restated here so a sandbox the claim
// would refuse is refused at its own admission, before a claim exists (ADR-0044 decision 1).
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "has(self.poolRef) != has(self.poolSelector)",
    "message": "a sandbox takes exactly one of poolRef or poolSelector; use poolSelector: {} for any pool in the namespace",
}]))]
pub struct AgentSandboxSpec {
    /// Who the sandbox is for.
    pub subject: SandboxSubject,
    /// The `VirtualMachinePool` to claim from, in this namespace; copied to the claim.
    /// Exactly one of this or `poolSelector` (ADR-0044 decision 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_ref: Option<LocalObjectReference>,
    /// Any `VirtualMachinePool` in this namespace whose labels match, `{}` for all of them;
    /// copied to the claim, which picks among their members (banlieue ADR-0132). Exactly one
    /// of this or `poolRef` (ADR-0044 decisions 1 and 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_selector: Option<LabelSelector>,
    /// How banlieue picks the member among the Ready ones of the matched pools (ADR-0047
    /// decision 1; banlieue ADR-0135): `strategy` is `LongestReady`, `MostAvailable` or
    /// `Spread`. Copied to the claim verbatim; absent stays absent, which is `LongestReady`,
    /// the order every sandbox had before (decision 2). Immutable with the rest of the spec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<ClaimSelection>,
    /// Lifetime in seconds, counted from bind; copied to the claim, which enforces it
    /// (decision 9).
    #[schemars(range(min = 1, max = u32::MAX))]
    pub ttl_seconds: u32,
    /// Downstream audiences the sandbox may request tokens for. Each must be one mediatore
    /// is configured to serve; otherwise the sandbox fails before any claim exists.
    #[serde(default)]
    pub audiences: Vec<String>,
    /// What to run.
    pub workload: SandboxWorkload,
    /// The notaio `SandboxPolicy` this sandbox is under, in this namespace (ADR-0026
    /// decision 6). Optional while the bundle is read in shadow: a sandbox without one is
    /// reported, never refused, and naming one grants nothing yet. The claim record keeps
    /// the policy's uid and the bundle version current when the claim was created.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_ref: Option<LocalObjectReference>,
}

/// The claim's phase, mirrored (decision 11). Never derived independently.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SandboxPhase {
    /// No claim yet, or the claim is waiting for a Ready pool member.
    #[default]
    Pending,
    /// The claim is bound to a member. `ready` says whether the entry is set as well.
    Bound,
    /// The claim is releasing (TTL reached, or deleted); tokens are cut off.
    Releasing,
    /// Terminal: the request was refused, the claim failed, or the claim is gone.
    Failed,
}

impl From<SandboxPhase> for ClaimPhase {
    fn from(p: SandboxPhase) -> Self {
        match p {
            SandboxPhase::Pending => Self::Pending,
            SandboxPhase::Bound => Self::Bound,
            SandboxPhase::Releasing => Self::Releasing,
            SandboxPhase::Failed => Self::Failed,
        }
    }
}

/// What the reconciler reports: the claim's status, plus the one fact only mediatore knows.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct AgentSandboxStatus {
    /// Mirrored from the claim.
    #[serde(default)]
    pub phase: SandboxPhase,
    /// The owned claim, set once it has been created; never cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_ref: Option<LocalObjectReference>,
    /// The claim's UID: the claim identity's key (ADR-0004, ADR-0011 decision 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_uid: Option<String>,
    /// The bound member, from the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_machine_ref: Option<LocalObjectReference>,
    /// The pool the bound member came from, from the claim (ADR-0044 decision 5): the one
    /// place a sandbox made with `spec.poolSelector` says which pool supplied its VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_ref: Option<LocalObjectReference>,
    /// The member's addresses, from the claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// From the claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_at: Option<Time>,
    /// From the claim: when banlieue destroys the member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Time>,
    /// The claim's registration entry is set on the SPIRE server (ADR-0006 decision 5).
    #[serde(default)]
    pub entry_set: bool,
    /// `phase == Bound && entry_set` (decision 11).
    #[serde(default)]
    pub ready: bool,
    /// The claim record (ADR-0034 decision 1): the store's part of the status, written by
    /// `KubeStore` alone and never by the reconciler's mirroring, which leaves it out of
    /// its patches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<crate::kubestore::RecordStatus>,
    /// Why the sandbox is `Failed`, when it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The generation this status was computed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// `PolicyConformant` (ADR-0026 decision 7): `True` when the broker's configuration
    /// allows this sandbox nothing its policy's bundle does not, `False` with the gaps'
    /// codes in the message, `Unknown` while the bundles of this namespace have not been
    /// read yet. Absent without a `policy` section.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
    /// The claim's trip summary (ADR-0069 decision 9, ADR-0070 decision 8): what traps were
    /// used, folded and bounded. The store's, as `record` is: written by `KubeStore` alone in a
    /// patch that names nothing else, and left out of the reconciler's mirroring, which never
    /// names it. A value this build cannot read (written by a newer one) reads as absent, so
    /// that it never makes the sandbox, and the record on it, unreadable.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "tripwires_or_absent"
    )]
    pub tripwires: Option<TripwiresStatus>,
    /// The hold of a tripped VM for its operator (ADR-0079 decision 5): when it began and when
    /// the claim is deleted. Written by the reconciler, under the broker's service account,
    /// which alone may write the status. Never removed once written; past `until` it is history. A
    /// value this build cannot read reads as absent, and an absent hold under
    /// `Quarantined=True` deletes the claim: an unreadable hold fails towards destruction.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "quarantine_or_absent"
    )]
    pub quarantine: Option<QuarantineStatus>,
}

/// `status.quarantine` (ADR-0079 decision 5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineStatus {
    /// When the reconciler decided the hold.
    #[schemars(schema_with = "date_time_schema")]
    pub since: Timestamp,
    /// When the claim is deleted and banlieue destroys the VM: the earlier of the trip's
    /// `recorded_at` plus `tripwires.quarantine.hold_secs` and the claim's deadline.
    #[schemars(schema_with = "date_time_schema")]
    pub until: Timestamp,
}

impl QuarantineStatus {
    /// Whether this hold is one the reconciler could have written at `now`: begun by now, and
    /// ending no later than [`mediatore_proto::trip::MAX_QUARANTINE_SECS`] after it began. A
    /// status that says otherwise (written by hand by a principal who may write the status) is
    /// not honoured: the claim is deleted and the sweep does not wait for it.
    #[must_use]
    pub fn is_bounded(&self, now: Timestamp) -> bool {
        let max = jiff::SignedDuration::from_secs(
            i64::try_from(mediatore_proto::trip::MAX_QUARANTINE_SECS).unwrap_or(i64::MAX),
        );
        self.since <= now
            && self
                .since
                .checked_add(max)
                .is_ok_and(|latest| self.until <= latest)
    }
}

/// `status.quarantine` as this build reads it, or absent when it does not.
fn quarantine_or_absent<'de, D>(deserializer: D) -> Result<Option<QuarantineStatus>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let stored = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(stored.and_then(|v| serde_json::from_value(v).ok()))
}

/// `status.tripwires` as this build reads it, or absent when it does not.
fn tripwires_or_absent<'de, D>(deserializer: D) -> Result<Option<TripwiresStatus>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let stored = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(stored.and_then(|v| serde_json::from_value(v).ok()))
}

/// `status.tripwires`: [`TripSummary`] as the resource spells it (ADR-0069 decision 9). The
/// words (`would_trip`, `credential`, `unknown_host`) are the wire's and the audit line's; the
/// field names are the resource's. Never an event's `id`, a path, a header or a bait value.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TripwiresStatus {
    /// The broker's clock at the last fold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "date_time_schema")]
    pub updated_at: Option<Timestamp>,
    /// At most sixteen entries, the latest first, replaced whole by every write.
    #[serde(default)]
    #[schemars(schema_with = "entries_schema")]
    pub entries: Vec<TripwireEntry>,
    /// The uses of the entries that did not fit.
    #[serde(default, skip_serializing_if = "is_zero")]
    #[schemars(schema_with = "overflow_schema")]
    pub overflow: u64,
}

// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// One folded entry of [`TripwiresStatus`]: [`TripEntry`] as the resource spells it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct TripwireEntry {
    /// What the events folded here did: `would_trip` under shadow, `reported` for a class at
    /// `report`, `tripped` when they ended the claim.
    #[schemars(schema_with = "effect_schema")]
    pub effect: TripEffect,
    /// What kind of trap.
    #[schemars(schema_with = "kind_schema")]
    pub kind: TripKind,
    /// The catalogue entry's or the drawn decoy's name, on `port`, `route` and `credential`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "trap_schema")]
    pub trap: Option<String>,
    /// The class, on `denied`, `protocol` and `segment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "class_schema")]
    pub class: Option<TripClass>,
    /// What was reached for: exactly one of `host`, `port` and `address`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "target_schema")]
    pub target: Option<TripTarget>,
    /// Whose value the target is: `drawn` (the guest's own), `workload` or `peer`.
    #[schemars(schema_with = "source_schema")]
    pub source: TripSource,
    /// The peer's address, on a `segment` entry of an inbound class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "source_address_schema")]
    pub source_address: Option<String>,
    /// Milliseconds from the verdict to the network cut, the first figure reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "containment_schema")]
    pub containment_ms: Option<u32>,
    /// How many uses.
    #[schemars(schema_with = "count_schema")]
    pub count: u64,
    /// The earliest event folded here, by the reporter's clock.
    #[schemars(schema_with = "date_time_schema")]
    pub first_at: Timestamp,
    /// The latest.
    #[schemars(schema_with = "date_time_schema")]
    pub last_at: Timestamp,
    /// The first executable named for this entry (ADR-0081 decision 4): its basename, origin,
    /// SHA-256 and whether it was in the jail, or `unattributed` and why. Never a path, argv or
    /// pid. An older CRD prunes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "process_schema")]
    pub process: Option<TripProcess>,
}

/// `process`: exactly one of the two shapes [`TripProcess`] serialises, as one object whose
/// fields are each bounded (a structural schema has no `oneOf` of property sets).
fn process_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let origins: Vec<&'static str> = ProcessOrigin::ALL.iter().map(|o| o.as_str()).collect();
    let reasons: Vec<&'static str> = Unattributed::ALL.iter().map(|u| u.as_str()).collect();
    schemars::json_schema!({
        "type": "object",
        "minProperties": 1,
        "maxProperties": 4,
        "properties": {
            "exe": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_PROCESS_EXE_BYTES,
                "pattern": "^[A-Za-z0-9._+-]+$",
            },
            "origin": { "type": "string", "enum": origins },
            "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
            "jail": { "type": "boolean" },
            "unattributed": { "type": "string", "enum": reasons },
        },
    })
}

/// Every effect: a variant added to the wire fails to compile here until the schema has it.
const fn effects(any: TripEffect) -> [TripEffect; 3] {
    match any {
        TripEffect::WouldTrip | TripEffect::Reported | TripEffect::Tripped => [
            TripEffect::WouldTrip,
            TripEffect::Reported,
            TripEffect::Tripped,
        ],
    }
}

/// Every kind, as [`effects`].
const fn kinds(any: TripKind) -> [TripKind; 6] {
    match any {
        TripKind::Port
        | TripKind::Route
        | TripKind::Credential
        | TripKind::Denied
        | TripKind::Protocol
        | TripKind::Segment => [
            TripKind::Port,
            TripKind::Route,
            TripKind::Credential,
            TripKind::Denied,
            TripKind::Protocol,
            TripKind::Segment,
        ],
    }
}

/// Every source, as [`effects`].
const fn sources(any: TripSource) -> [TripSource; 3] {
    match any {
        TripSource::Drawn | TripSource::Workload | TripSource::Peer => {
            [TripSource::Drawn, TripSource::Workload, TripSource::Peer]
        }
    }
}

/// A string that is one of `words`.
fn words_schema(words: &[&'static str]) -> schemars::Schema {
    schemars::json_schema!({ "type": "string", "enum": words })
}

fn effect_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    words_schema(&effects(TripEffect::Tripped).map(TripEffect::as_str))
}

fn kind_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    words_schema(&kinds(TripKind::Port).map(TripKind::as_str))
}

fn source_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    words_schema(&sources(TripSource::Drawn).map(TripSource::as_str))
}

fn class_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let classes: Vec<&'static str> = TripClass::DENIED
        .iter()
        .chain(&TripClass::PROTOCOL)
        .chain(&TripClass::SEGMENT)
        .map(|c| c.as_str())
        .collect();
    words_schema(&classes)
}

fn trap_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "string", "minLength": 1, "maxLength": MAX_TRAP_NAME_BYTES })
}

fn source_address_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "string", "maxLength": MAX_SOURCE_ADDRESS_BYTES })
}

fn containment_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 0,
        "maximum": mediatore_proto::trip::MAX_CONTAINMENT_MS,
    })
}

fn count_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "integer", "minimum": 1, "maximum": MAX_TRIP_COUNT })
}

fn overflow_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "integer", "minimum": 0, "maximum": MAX_TRIP_COUNT })
}

fn date_time_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({ "type": "string", "format": "date-time" })
}

/// Exactly one of the three, as [`TripTarget`] serialises.
fn target_schema(_g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "minProperties": 1,
        "maxProperties": 1,
        "properties": {
            "host": { "type": "string", "minLength": 1, "maxLength": MAX_TARGET_HOST_BYTES },
            "port": { "type": "integer", "minimum": 1, "maximum": u16::MAX },
            "address": { "type": "string", "minLength": 1, "maxLength": MAX_TARGET_ADDRESS_BYTES },
        },
    })
}

/// The entries: bounded, and one value to the API server (a patch replaces the list whole).
fn entries_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "maxItems": MAX_TRIP_STATUS_ENTRIES,
        "x-kubernetes-list-type": "atomic",
        "items": g.subschema_for::<TripwireEntry>(),
    })
}

impl From<&TripEntry> for TripwireEntry {
    fn from(e: &TripEntry) -> Self {
        Self {
            effect: e.effect,
            kind: e.kind,
            trap: e.trap.clone(),
            class: e.class,
            target: e.target.clone(),
            source: e.source,
            source_address: e.source_address.clone(),
            containment_ms: e.containment_ms,
            count: e.count,
            first_at: e.first_at,
            last_at: e.last_at,
            process: e.process.clone(),
        }
    }
}

impl From<&TripwireEntry> for TripEntry {
    fn from(e: &TripwireEntry) -> Self {
        Self {
            effect: e.effect,
            kind: e.kind,
            trap: e.trap.clone(),
            class: e.class,
            target: e.target.clone(),
            source: e.source,
            source_address: e.source_address.clone(),
            containment_ms: e.containment_ms,
            count: e.count,
            first_at: e.first_at,
            last_at: e.last_at,
            process: e.process.clone(),
        }
    }
}

impl From<&TripSummary> for TripwiresStatus {
    fn from(s: &TripSummary) -> Self {
        Self {
            updated_at: s.updated_at,
            entries: s.entries.iter().map(TripwireEntry::from).collect(),
            overflow: s.overflow,
        }
    }
}

impl From<&TripwiresStatus> for TripSummary {
    fn from(s: &TripwiresStatus) -> Self {
        Self {
            updated_at: s.updated_at,
            entries: s.entries.iter().map(TripEntry::from).collect(),
            overflow: s.overflow,
        }
    }
}

/// The condition type the shadow comparison writes.
pub const POLICY_CONFORMANT: &str = "PolicyConformant";

/// The condition type of the follow rule (ADR-0061 decision 4).
pub const POLICY_FOLLOWED: &str = "PolicyFollowed";

/// `conditions` with `PolicyFollowed` set from the record's follow verdict (ADR-0061 decision
/// 4), which the API writes and this mirrors: `False` with the reason and both versions when
/// the rule refuses (`Refused` under enforce, `WouldRefuse` under shadow), `True` once the guest
/// rendered and the claim is inside, absent before. `lastTransitionTime` holds while the status
/// does.
#[must_use]
pub fn followed(
    conditions: Vec<Condition>,
    record: &ClaimRecord,
    generation: Option<i64>,
) -> Vec<Condition> {
    let held = conditions
        .iter()
        .find(|c| c.type_ == POLICY_FOLLOWED)
        .cloned();
    let mut out: Vec<Condition> = conditions
        .into_iter()
        .filter(|c| c.type_ != POLICY_FOLLOWED)
        .collect();
    let (status, reason, message) = match (&record.follow, &record.rendered) {
        (Some(f), _) => (
            "False",
            if f.enforced { "Refused" } else { "WouldRefuse" },
            format!(
                "{}: rendered under bundle v{}, current v{}",
                f.reason,
                f.rendered_version
                    .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
                f.current_version
            ),
        ),
        (None, Some(r)) => (
            "True",
            "Inside",
            format!(
                "inside its policy's current bundle (rendered under v{})",
                r.bundle_version
            ),
        ),
        (None, None) => return out,
    };
    let last_transition_time = held.filter(|c| c.status == status).map_or_else(
        || Time(k8s_openapi::jiff::Timestamp::now()),
        |c| c.last_transition_time,
    );
    out.push(Condition {
        type_: POLICY_FOLLOWED.into(),
        status: status.into(),
        reason: reason.into(),
        message,
        observed_generation: generation,
        last_transition_time,
    });
    out
}

/// The condition type of a sandbox whose claim a trap ended (ADR-0069 decision 9, ADR-0070
/// decision 6).
pub const TRIPPED: &str = "Tripped";

/// `conditions` with `Tripped=True` set from the record's `tripped` (ADR-0069 decision 9), which
/// the API writes and this mirrors: the reason is the kind (`port`, `route`, `credential`,
/// `denied`, `protocol`), the message the trap or the class and the target. Unchanged for a
/// record no trap ended: the condition is absent before a trip and never removed after one.
/// `lastTransitionTime` holds while the status does.
#[must_use]
pub fn tripped_condition(
    conditions: Vec<Condition>,
    record: &ClaimRecord,
    generation: Option<i64>,
) -> Vec<Condition> {
    let Some(tripped) = &record.tripped else {
        return conditions;
    };
    let held = conditions.iter().find(|c| c.type_ == TRIPPED).cloned();
    let mut out: Vec<Condition> = conditions
        .into_iter()
        .filter(|c| c.type_ != TRIPPED)
        .collect();
    let what = match (&tripped.trap, tripped.class) {
        (Some(trap), _) => format!("trap {trap}"),
        (None, Some(class)) => format!("class {}", class.as_str()),
        (None, None) => "no trap named".to_owned(),
    };
    let message = match &tripped.target {
        Some(target) => format!("{what}, target {target}"),
        None => what,
    };
    let last_transition_time = held.filter(|c| c.status == "True").map_or_else(
        || Time(k8s_openapi::jiff::Timestamp::now()),
        |c| c.last_transition_time,
    );
    out.push(Condition {
        type_: TRIPPED.into(),
        status: "True".into(),
        reason: tripped.kind.as_str().into(),
        message,
        observed_generation: generation,
        last_transition_time,
    });
    out
}

/// The condition type of a sandbox whose tripped VM is held for the operator (ADR-0079
/// decision 5).
pub const QUARANTINED: &str = "Quarantined";

/// `conditions` with `Quarantined` from `held` (ADR-0079 decision 5): `True` with the `until`
/// time while `now` is before it, `False` once it has passed. Unchanged without a hold: the
/// condition is absent for a sandbox never held. `lastTransitionTime` holds while the status
/// does.
#[must_use]
pub fn quarantined_condition(
    conditions: Vec<Condition>,
    held: Option<&QuarantineStatus>,
    now: Timestamp,
    generation: Option<i64>,
) -> Vec<Condition> {
    let Some(q) = held else {
        return conditions;
    };
    hold_condition(conditions, q, now < q.until, generation)
}

/// Whether `conditions` say a hold is in force (`Quarantined=True`).
/// What the reconciler decides of a tripped sandbox's hold at one pass (ADR-0079, ADR-0102).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Hold {
    /// Held, until the status's `until`.
    Held(QuarantineStatus),
    /// Not yet decided: a gateway may still confirm the cut. The claim is kept and the pass
    /// comes back after this long.
    Waiting(std::time::Duration),
    /// No hold: the claim is deleted now.
    No,
}

fn held_now(conditions: &[Condition]) -> bool {
    conditions
        .iter()
        .any(|c| c.type_ == QUARANTINED && c.status == "True")
}

/// `conditions` with `Quarantined` for the hold `q`: `True` while `in_force`, `False` once it
/// ended, at its `until` or earlier, when the operator deleted the claim (decision 7).
fn hold_condition(
    conditions: Vec<Condition>,
    q: &QuarantineStatus,
    in_force: bool,
    generation: Option<i64>,
) -> Vec<Condition> {
    let previous = conditions.iter().find(|c| c.type_ == QUARANTINED).cloned();
    let mut out: Vec<Condition> = conditions
        .into_iter()
        .filter(|c| c.type_ != QUARANTINED)
        .collect();
    let (status, reason, message) = if in_force {
        (
            "True",
            "Held",
            format!(
                "the VM is held for the operator, running and cut, its sandbox files read-only, until {}; then its claim is deleted",
                q.until
            ),
        )
    } else {
        (
            "False",
            "Released",
            format!(
                "held from {} until {}; the claim was deleted and the VM destroyed",
                q.since, q.until
            ),
        )
    };
    let last_transition_time = previous.filter(|c| c.status == status).map_or_else(
        || Time(k8s_openapi::jiff::Timestamp::now()),
        |c| c.last_transition_time,
    );
    out.push(Condition {
        type_: QUARANTINED.into(),
        status: status.into(),
        reason: reason.into(),
        message,
        observed_generation: generation,
        last_transition_time,
    });
    out
}

/// Whether `status` says the sandbox's claim was released for its pending timeout (ADR-0100).
fn ended_pending(status: &AgentSandboxStatus) -> bool {
    status.phase == SandboxPhase::Failed
        && status
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with(crate::limits::PENDING_TIMEOUT))
}

/// `status.reason` of a sandbox whose claim ran to its deadline, once `deadline` has passed:
/// `deadline_reached`, the code leading as in `delegation_required`. `None` before it.
fn deadline_reason(deadline: Timestamp) -> Option<String> {
    (deadline <= Timestamp::now()).then(|| {
        format!(
            "deadline_reached: the claim reached its deadline at {deadline} (ttlSeconds from the bind); banlieue destroys the VM"
        )
    })
}

/// When banlieue destroys the claim's VM whatever mediatore does (`ttlSeconds` is a hard
/// deadline counted from binding): the claim's `expiresAt`, else its `boundAt` plus its
/// `ttlSeconds`. `None` for a claim that says neither.
#[must_use]
pub fn claim_deadline(claim: &VirtualMachineClaim) -> Option<Timestamp> {
    let st = claim.status.as_ref()?;
    if let Some(expires) = &st.expires_at {
        return Some(expires.0);
    }
    let bound = st.bound_at.as_ref()?.0;
    let ttl = i64::try_from(claim.spec.ttl_seconds).ok()?;
    bound.checked_add(jiff::SignedDuration::from_secs(ttl)).ok()
}

/// `status.reason` of a sandbox whose claim a trap ended: `tripped: <kind>`. `None` for a
/// record no trap ended.
#[must_use]
pub fn tripped_reason(record: &ClaimRecord) -> Option<String> {
    record
        .tripped
        .as_ref()
        .map(|t| format!("tripped: {}", t.kind.as_str()))
}

/// The reason code of a sandbox failed because its `status.record` names another sandbox
/// (ADR-0057 decision 7). The code leads `status.reason`, as `delegation_required` does.
pub const RECORD_NOT_OWN: &str = "record_not_own";

impl From<&SandboxSubject> for Subject {
    fn from(s: &SandboxSubject) -> Self {
        Self {
            issuer: s.issuer.clone(),
            id: s.id.clone(),
            display: s.display.clone(),
        }
    }
}

impl From<&Subject> for SandboxSubject {
    fn from(s: &Subject) -> Self {
        Self {
            issuer: s.issuer.clone(),
            id: s.id.clone(),
            display: s.display.clone(),
        }
    }
}

impl From<&SandboxWorkload> for Workload {
    fn from(w: &SandboxWorkload) -> Self {
        Self {
            image: w.image.clone(),
            args: w.args.clone(),
            restart: w.restart.map(RestartPolicy::from).unwrap_or_default(),
            logs: w.logs,
        }
    }
}

impl From<&Workload> for SandboxWorkload {
    fn from(w: &Workload) -> Self {
        Self {
            image: w.image.clone(),
            args: w.args.clone(),
            restart: (!w.restart.is_always()).then(|| SandboxRestart::from(w.restart)),
            logs: w.logs,
        }
    }
}

/// Every CRD `deploy/base/crds/` carries, by file name (ADR-0008; ADR-0034 for the two
/// store resources).
///
/// # Errors
/// A serialisation failure, which a type change would make a unit test find first.
pub fn crd_yamls() -> Result<Vec<(&'static str, String)>, serde_saphyr::ser::Error> {
    Ok(vec![
        (CRD_FILE_NAME, crd_yaml()?),
        (
            crate::teams::CRD_FILE_NAME,
            render_crd(
                crate::teams::SandboxNamespace::crd(),
                "SandboxNamespace opens the namespace it is named for to one team (ADR-0121): the groups that may claim there, where their policies are read, the pools whose machines serve them and how many sandboxes each may hold. The broker reads it live; only the platform's reconciler may write it.",
            )?,
        ),
        (
            crate::kubestore::NODE_CRD_FILE_NAME,
            render_crd(
                crate::kubestore::SandboxNode::crd(),
                "SandboxNode is one attested node mediatore knows (ADR-0034 decision 3): named by its node key (a TPM node's EK hash, an x509pop node's hash of its agent ID), with its SPIRE agent identity, DMI UUID, hostname and whether it is banned.",
            )?,
        ),
        (
            crate::kubestore::FLOOR_CRD_FILE_NAME,
            render_crd(
                crate::kubestore::PolicyFloor::crd(),
                "PolicyFloor is the version floor of one notaio policy (ADR-0026 decision 5, ADR-0034 decision 3): the incarnation, the highest bundle version accepted for it and that bundle's issuedAt; moved by compare-and-set on resourceVersion.",
            )?,
        ),
        (
            crate::kubestore::BLOCK_CRD_FILE_NAME,
            render_crd(
                crate::kubestore::SubjectBlock::crd(),
                "SubjectBlock refuses one subject's next claims until expiresAt (ADR-0099 decision 4): the issuer and the subject id a claim records, named sb- and a digest of the two. Written and lifted by a responder's mediatore revoke with their own kubeconfig; the broker reads it at claim creation and on every issue and never writes one.",
            )?,
        ),
    ])
}

/// How long a new sandbox waits for its namespace's team to be read here (ADR-0121).
const TEAM_GRACE: jiff::SignedDuration = jiff::SignedDuration::from_secs(15);

/// One CRD as YAML, its schema's description set to `description`.
fn render_crd(
    mut crd: k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition,
    description: &str,
) -> Result<String, serde_saphyr::ser::Error> {
    let mut options = serde_saphyr::SerializerOptions::default();
    options.folded_wrap_chars = 1 << 20;
    if let Some(schema) = crd
        .spec
        .versions
        .iter_mut()
        .filter_map(|v| v.schema.as_mut())
        .find_map(|s| s.open_api_v3_schema.as_mut())
    {
        schema.description = Some(description.into());
    }
    crate::crd_formats::strip_unsupported_formats(&mut crd);
    let body = serde_saphyr::to_string_with_options(&crd, options)?;
    Ok(format!(
        "# Copyright (c) 2026 Erick Bourgeois, mediatore\n# SPDX-License-Identifier: Apache-2.0\n#\n# Generated from crates/mediatore-claims/src/kubestore.rs by `make crds` (ADR-0034\n# decision 3). Do not edit: the unit test `the_crds_in_deploy_are_what_the_types_render`\n# fails on a stale file.\n{body}"
    ))
}

/// The served name `AgentSandbox` had before ADR-0048, still served beside the type's own
/// (ADR-0049 decision 1).
pub const DEPRECATED_VERSION: &str = "v1alpha1";

/// The `AgentSandbox` CRD with both served versions (ADR-0049 decisions 1 and 2): the
/// type's own (`v1beta1`, stored) and [`DEPRECATED_VERSION`], a copy of it under the old
/// name, served, not stored, deprecated. One schema by construction, so conversion is `None`.
#[must_use]
pub fn crd()
-> k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition {
    let mut crd = AgentSandbox::crd();
    // kube-derive puts a placeholder here; the schema's own description is the type's. Set
    // before the copy, so both versions carry it.
    if let Some(schema) = crd.spec.versions[0]
        .schema
        .as_mut()
        .and_then(|s| s.open_api_v3_schema.as_mut())
    {
        schema.description = Some(
            "AgentSandbox is the record of one sandbox request (ADR-0008): mediatore creates and owns one VirtualMachineClaim for it, pins spec.subject to the caller at admission, and reports the claim's status plus whether the claim's registration entry is set."
                .into(),
        );
    }
    let mut alpha = crd.spec.versions[0].clone();
    alpha.name = DEPRECATED_VERSION.into();
    alpha.storage = false;
    alpha.deprecated = Some(true);
    alpha.deprecation_warning = Some(format!(
        "mediatore.io/{DEPRECATED_VERSION} AgentSandbox is deprecated; use {} (ADR-0049)",
        AgentSandbox::api_version(&())
    ));
    crd.spec.versions.insert(0, alpha);
    crd
}

/// The CRD as `deploy/base/crds/` carries it.
pub fn crd_yaml() -> Result<String, serde_saphyr::ser::Error> {
    let mut options = serde_saphyr::SerializerOptions::default();
    // Long descriptions stay on one line, as serde_yaml wrote them.
    options.folded_wrap_chars = 1 << 20;
    let mut crd = crd();
    crate::crd_formats::strip_unsupported_formats(&mut crd);
    let body = serde_saphyr::to_string_with_options(&crd, options)?;
    Ok(format!(
        "# Copyright (c) 2026 Erick Bourgeois, mediatore\n# SPDX-License-Identifier: Apache-2.0\n#\n# Generated from crates/mediatore-claims/src/sandbox.rs by `make crds` (ADR-0008\n# decision 1). Do not edit: the unit test `the_crd_in_deploy_is_what_the_type_renders`\n# fails on a stale file.\n{body}"
    ))
}

/// The one claim an `AgentSandbox` owns (decision 3): named after it, in its namespace,
/// labelled for the watcher, with a controller `ownerReference` back to it, and the spec
/// fields the claim carries copied over.
///
/// # Errors
/// When the sandbox has no UID (it was never persisted): no owner reference can name it.
pub fn claim_for(sb: &AgentSandbox) -> Result<VirtualMachineClaim, WatchError> {
    let mut owner = sb
        .controller_owner_ref(&())
        .ok_or_else(|| WatchError::Reconcile("sandbox has no uid".into()))?;
    // The claim cannot be garbage-collected from under a sandbox whose finalizer still
    // runs; the API server checks this against `agentsandboxes/finalizers` (RBAC).
    owner.block_owner_deletion = Some(true);
    let mut labels = BTreeMap::new();
    labels.insert(MANAGED_BY_LABEL.to_owned(), MANAGED_BY.to_owned());
    labels.insert(SANDBOX_UID_LABEL.to_owned(), owner.uid.clone());
    Ok(VirtualMachineClaim {
        metadata: ObjectMeta {
            name: Some(sb.name_any()),
            namespace: sb.namespace(),
            labels: Some(labels),
            owner_references: Some(vec![owner]),
            ..ObjectMeta::default()
        },
        spec: VirtualMachineClaimSpec {
            pool_ref: sb.spec.pool_ref.clone(),
            pool_selector: sb.spec.pool_selector.clone(),
            selection: sb.spec.selection.clone(),
            subject: ClaimSubject {
                issuer: sb.spec.subject.issuer.clone(),
                id: sb.spec.subject.id.clone(),
            },
            ttl_seconds: u64::from(sb.spec.ttl_seconds),
        },
        status: None,
    })
}

/// The sandbox's `metadata.uid` as a UUID.
#[must_use]
pub fn sandbox_uid_of(sb: &AgentSandbox) -> Option<Uuid> {
    sb.metadata
        .uid
        .as_deref()
        .and_then(|u| Uuid::parse_str(u).ok())
}

/// Which pool a spec asks for, for a log line (ADR-0044 decision 5): the name, or the
/// selector in `kubectl` spelling (`any pool` for `{}`). A spec with neither or both, which
/// the CRD's CEL rule refuses, is printed as such rather than guessed at.
#[must_use]
pub fn pool_of(spec: &AgentSandboxSpec) -> String {
    match (spec.pool_ref.as_ref(), spec.pool_selector.as_ref()) {
        (Some(r), None) => r.name.clone(),
        (None, Some(sel)) => PoolChoice::Selected(&pool_selector_of(sel)).to_string(),
        (None, None) => "<none>".into(),
        (Some(_), Some(_)) => "<both>".into(),
    }
}

/// Which strategy a spec asks for, for a log line (ADR-0047 decision 5): the value as
/// written, or `default` when absent (banlieue's `LongestReady`). Strategies are not secrets.
#[must_use]
pub fn strategy_of(spec: &AgentSandboxSpec) -> String {
    spec.selection
        .as_ref()
        .map_or_else(|| "default".to_owned(), |s| s.strategy.to_string())
}

/// banlieue's `ClaimSelection` from the request's (ADR-0047 decision 3): the same shape, the
/// same spelling.
#[must_use]
pub fn claim_selection_of(sel: &mediatore_proto::Selection) -> ClaimSelection {
    ClaimSelection {
        strategy: match sel.strategy {
            mediatore_proto::SelectionStrategy::LongestReady => SelectionStrategy::LongestReady,
            mediatore_proto::SelectionStrategy::MostAvailable => SelectionStrategy::MostAvailable,
            mediatore_proto::SelectionStrategy::Spread => SelectionStrategy::Spread,
        },
    }
}

/// The request's `Selection` from banlieue's, the other way.
#[must_use]
pub fn selection_of(sel: &ClaimSelection) -> mediatore_proto::Selection {
    mediatore_proto::Selection {
        strategy: match sel.strategy {
            SelectionStrategy::LongestReady => mediatore_proto::SelectionStrategy::LongestReady,
            SelectionStrategy::MostAvailable => mediatore_proto::SelectionStrategy::MostAvailable,
            SelectionStrategy::Spread => mediatore_proto::SelectionStrategy::Spread,
        },
    }
}

/// banlieue's `LabelSelector` from the request's (ADR-0044 decision 4): the same shape, field
/// by field.
#[must_use]
pub fn label_selector_of(sel: &PoolSelector) -> LabelSelector {
    LabelSelector {
        match_labels: sel.match_labels.clone(),
        match_expressions: sel
            .match_expressions
            .iter()
            .map(|r| LabelSelectorRequirement {
                key: r.key.clone(),
                operator: match r.operator {
                    PoolSelectorOperator::In => LabelSelectorOperator::In,
                    PoolSelectorOperator::NotIn => LabelSelectorOperator::NotIn,
                    PoolSelectorOperator::Exists => LabelSelectorOperator::Exists,
                    PoolSelectorOperator::DoesNotExist => LabelSelectorOperator::DoesNotExist,
                },
                values: r.values.clone(),
            })
            .collect(),
    }
}

/// The request's `PoolSelector` from banlieue's, the other way (for the log line and the API
/// answer).
#[must_use]
pub fn pool_selector_of(sel: &LabelSelector) -> PoolSelector {
    PoolSelector {
        match_labels: sel.match_labels.clone(),
        match_expressions: sel
            .match_expressions
            .iter()
            .map(|r| mediatore_proto::PoolSelectorRequirement {
                key: r.key.clone(),
                operator: match r.operator {
                    LabelSelectorOperator::In => PoolSelectorOperator::In,
                    LabelSelectorOperator::NotIn => PoolSelectorOperator::NotIn,
                    LabelSelectorOperator::Exists => PoolSelectorOperator::Exists,
                    LabelSelectorOperator::DoesNotExist => PoolSelectorOperator::DoesNotExist,
                },
                values: r.values.clone(),
            })
            .collect(),
    }
}

/// The store record for a sandbox whose claim has UID `claim_uid` (decision 12): the
/// request fields the sandbox API answers from, nothing bound yet; and, when the sandbox
/// names a policy with a verified `bundle`, the policy's uid and that bundle's version
/// (ADR-0026 decision 6), for the audit and for the comparison.
#[must_use]
pub fn record_for(
    sb: &AgentSandbox,
    claim_uid: Uuid,
    bundle: Option<&BundlePayload>,
) -> ClaimRecord {
    ClaimRecord {
        tripped: None,
        rendered: None,
        follow: None,
        uid: claim_uid,
        name: sb.name_any(),
        namespace: crate::kubestore::namespace_of(sb),
        subject: Subject::from(&sb.spec.subject),
        entry_id: None,
        node_id: None,
        audiences: sb.spec.audiences.clone(),
        workload: Workload::from(&sb.spec.workload),
        ttl_seconds: sb.spec.ttl_seconds,
        refresh: None,
        created_at: Timestamp::now(),
        expires_at: None,
        revoked_at: None,
        sandbox_uid: sandbox_uid_of(sb),
        policy_uid: bundle.map(|b| b.content.policy.uid.clone()),
        bundle_version: bundle.map(|b| b.meta.version),
        report: None,
        exit: None,
        delegations: std::collections::BTreeMap::new(),
        deleting_since: None,
        version: None,
    }
}

/// Whether `claim` is the one `sb` owns: a controller owner reference with the sandbox's
/// UID. A claim of the same name created by someone else is not ours to touch.
#[must_use]
pub fn owned_by(claim: &VirtualMachineClaim, sb: &AgentSandbox) -> bool {
    let Some(uid) = sb.uid() else {
        return false;
    };
    claim
        .owner_references()
        .iter()
        .any(|o| o.uid == uid && o.kind == AgentSandbox::kind(&()))
}

/// The status mirrored from the owned claim and the store record (decision 11).
#[must_use]
pub fn mirror_status(
    sb: &AgentSandbox,
    claim: &VirtualMachineClaim,
    record: &ClaimRecord,
) -> AgentSandboxStatus {
    let phase = if claim.metadata.deletion_timestamp.is_some() {
        SandboxPhase::Releasing
    } else {
        match phase_of(claim) {
            ClaimPhase::Pending => SandboxPhase::Pending,
            ClaimPhase::Bound => SandboxPhase::Bound,
            ClaimPhase::Releasing => SandboxPhase::Releasing,
            ClaimPhase::Failed => SandboxPhase::Failed,
        }
    };
    let st = claim.status.as_ref();
    let entry_set = record.entry_id.is_some() && record.revoked_at.is_none();
    AgentSandboxStatus {
        phase,
        claim_ref: Some(LocalObjectReference {
            name: claim.name_any(),
        }),
        claim_uid: Some(record.uid.to_string()),
        virtual_machine_ref: st.and_then(|s| s.virtual_machine_ref.clone()),
        pool_ref: st.and_then(|s| s.pool_ref.clone()),
        addresses: st
            .map(|s| s.addresses.iter().map(|a| a.address.clone()).collect())
            .unwrap_or_default(),
        bound_at: st.and_then(|s| s.bound_at.clone()),
        expires_at: st.and_then(|s| s.expires_at.clone()),
        entry_set,
        ready: phase == SandboxPhase::Bound && entry_set,
        reason: None,
        observed_generation: sb.metadata.generation,
        conditions: Vec::new(),
        record: None,
        tripwires: None,
        quarantine: None,
    }
}

/// What a pass got when it asked for the record of the sandbox's claim
/// ([`Watcher::record_of`]).
enum Recorded {
    /// The record: the one the store held, or the one this pass wrote.
    Record(Box<ClaimRecord>),
    /// Under `enforce`, the sandbox names a policy and a source of its namespace has not
    /// been read on this replica: nothing is written until it has (ADR-0054 decision 4).
    SourcesNotRead,
    /// Under `enforce`, the policy named does not resolve any more: no record, and the
    /// claim goes (ADR-0054 decision 4).
    PolicyNotResolved,
    /// The front door marked the sandbox [`PARK_PENDING_ANNOTATION`] and is still within its
    /// grace: it has yet to park the session and delegations, and a record written now would
    /// never take them. Nothing is written; the pass is held and looked at again.
    ParkPending,
    /// The mark outlived [`PARK_PENDING_GRACE`]: the park did not finish. No record, and the
    /// claim goes (the shape of [`Recorded::PolicyNotResolved`]).
    ParkIncomplete,
}

impl Watcher {
    /// Whether `policy.audiences` is `enforce` and there are bundles to enforce (ADR-0053
    /// decision 9).
    fn enforcing_audiences(&self) -> bool {
        self.cfg.audiences_mode == crate::policy::EgressMode::Enforce && self.bundles.is_some()
    }

    /// Under `enforce`, before the namespace's policy sources were listed a policy may simply not
    /// have been read yet: the sandbox is held, never failed for a policy it cannot yet be judged
    /// by (ADR-0053 decision 10). Its spec is immutable, so a failure here would be for good. Only
    /// the sandbox's own sources count (ADR-0054 decision 4): another namespace's unread source
    /// holds nothing here.
    fn awaiting_bundles(&self, sandbox: &str, namespace: &str) -> bool {
        let waiting = self.enforcing_audiences()
            && self.bundles.as_ref().is_some_and(|b| {
                !b.unread_sources(&self.cfg.policy_sources, namespace)
                    .is_empty()
            });
        if waiting {
            tracing::info!(%sandbox, %namespace, "policy bundles not all read yet; holding the sandbox (ADR-0053)");
        }
        waiting
    }

    /// ADR-0053 decision 10, the declarative path of `POST /v1/claims`'s checks: under `enforce` the
    /// sandbox names a policy that resolves to a verified, unexpired bundle granting every audience
    /// it asks for, and its lifetime fits the lease. An audience the bundle does not grant reads as
    /// one that is not configured, so a refusal tells the requester nothing about another policy.
    fn refuse_under_policy(&self, spec: &AgentSandboxSpec, namespace: &str) -> Option<String> {
        if !self.enforcing_audiences() {
            return None;
        }
        let Some(policy) = spec.policy_ref.as_ref() else {
            return Some(
                "policyRef is required: name the policy this sandbox is under (ADR-0053)".into(),
            );
        };
        // Resolved in the namespace's sources (ADR-0054), never across every watched namespace:
        // a grant comes only from a policy this namespace draws from. Unresolved reads as it
        // does under `policy.egress: enforce`, one sentence whether the name is nowhere, outside
        // the sources or held twice. Unread sources were held by `awaiting_bundles` before this.
        let resolution = self.bundles.as_ref()?.resolve(
            &self.cfg.policy_sources,
            namespace,
            &policy.name,
            Timestamp::now(),
        );
        let Resolution::Found(bundle) = resolution else {
            return Some(format!(
                "{POLICY_NOT_RESOLVED}: {}",
                not_resolved(&policy.name, namespace)
            ));
        };
        if let Some(a) = spec
            .audiences
            .iter()
            .find(|a| !self.cfg.grants(namespace, a, &bundle))
        {
            return Some(format!("audience {a} is not configured"));
        }
        if i64::from(spec.ttl_seconds) > i64::from(bundle.content.lease.max_duration_seconds) {
            return Some("ttlSeconds is above the policy's lease (ADR-0053)".into());
        }
        None
    }

    /// Why a spec is refused before any claim exists: an audience or an issuer mediatore
    /// is not configured for (decision 7; fail closed), a TTL the schema should have
    /// caught, or one above the broker's ceiling (decision 9, amended 2026-11-26).
    fn refuse(&self, spec: &AgentSandboxSpec, namespace: &str) -> Option<String> {
        if spec.ttl_seconds == 0 {
            return Some("ttlSeconds must be positive".into());
        }
        if let Some(a) = spec
            .audiences
            .iter()
            .find(|a| !self.cfg.usable(a, namespace))
        {
            // An audience this namespace may not use reads exactly as one that does not exist
            // (ADR-0053 decision 4).
            return Some(format!("audience {a} is not configured"));
        }
        if let Some(reason) = self.refuse_under_policy(spec, namespace) {
            return Some(reason);
        }
        // The broker's own ceiling (`sandboxes.max_ttl_seconds`), with or without a policy: the
        // lease checked just above only narrows it, so the bound is the smaller of the two.
        // Like every refusal here it is made before a claim exists and only then
        // (`refuse_before_the_claim`): a sandbox already bound under a higher ceiling is not
        // released when the key is lowered, it runs to the TTL it was admitted with.
        if spec.ttl_seconds > self.cfg.max_ttl_seconds {
            return Some(ttl_above_maximum(self.cfg.max_ttl_seconds));
        }
        if !self.cfg.issuers.iter().any(|i| i == &spec.subject.issuer) {
            return Some(format!("issuer {} is not configured", spec.subject.issuer));
        }
        // The requester asked for the workload's output and this broker stores none (ADR-0045
        // decision 11): a claim that ran with its output dropped would be a silent no.
        if spec.workload.logs && !self.cfg.logs_enabled {
            return Some("workload.logs: output capture is not enabled on this broker".into());
        }
        // The guest would refuse the image at bind (ADR-0021), and a gateway-era pool
        // reaches its declared registries and no other (ADR-0029): say so here.
        match spec
            .workload
            .image
            .parse::<mediatore_proto::image::ImageReference>()
        {
            Err(e) => return Some(format!("workload image {:?}: {e}", spec.workload.image)),
            Ok(image) => {
                if let Some(reason) = mediatore_proto::image::ungranted_registry(
                    self.cfg.registry_audiences_for(namespace).as_ref(),
                    &spec.audiences,
                    &image,
                ) {
                    return Some(reason);
                }
                // A registry the gateway places a credential for serves a claim that names its audience (ADR-0043
                // decision 1); without it the pull would be anonymous and fail later, so say so now.
                if let Some(audience) = self
                    .cfg
                    .placed_registries_for(namespace)
                    .get(&image.registry)
                    && !spec.audiences.contains(audience)
                {
                    return Some(format!(
                        "registry {} is served from your own credential: name audience {audience} and delegate it with the claim (ADR-0043)",
                        image.registry
                    ));
                }
            }
        }
        None
    }

    /// ADR-0121 decision 4: no team opens `namespace`, so nothing is claimed there, whichever
    /// way the sandbox was made. `None` when the namespaces come from the file.
    fn refuse_unopened(&self, namespace: &str) -> Option<String> {
        let teams = self.cfg.teams.as_ref()?;
        teams.snapshot().get(namespace).is_none().then(|| {
            format!(
                "namespace_not_open: no valid SandboxNamespace opens {namespace} for claims (ADR-0121)"
            )
        })
    }

    /// Whether the sandbox must wait for its team: the teams are not listed here yet, or the
    /// front door on another replica saw a team this one has not read. A sandbox's spec is
    /// immutable, so a refusal would be for good; [`TEAM_GRACE`] bounds the wait.
    fn awaiting_team(&self, sb: &AgentSandbox, namespace: &str) -> bool {
        let Some(teams) = self.cfg.teams.as_ref().map(|t| t.snapshot()) else {
            return false;
        };
        let young = sb
            .metadata
            .creation_timestamp
            .as_ref()
            .is_some_and(|c| Timestamp::now().duration_since(c.0) < TEAM_GRACE);
        !teams.listed() || (teams.get(namespace).is_none() && young)
    }

    /// ADR-0072 decision 4: a sandbox the broker did not create through its API may name only
    /// an issuer of `sandboxes.declarative_issuers` (the resolved set). A sandbox the broker
    /// created is not asked: its issuer is the one that validated the bearer token.
    fn refuse_declarative_issuer(&self, sb: &AgentSandbox) -> Option<String> {
        if created_through_the_api(sb) {
            return None;
        }
        let issuer = &sb.spec.subject.issuer;
        (!self.cfg.declarative_issuers.iter().any(|i| i == issuer))
            .then(|| issuer_not_declarative(issuer))
    }

    /// Patch the status when it differs from what the object carries.
    async fn mirror(
        &self,
        sb: &AgentSandbox,
        status: AgentSandboxStatus,
    ) -> Result<(), WatchError> {
        // The record is the store's (ADR-0034), and so is the trip summary (ADR-0069
        // decision 9): compared and patched without either, so the patch names neither.
        let mut status = status;
        status.record = None;
        status.tripwires = None;
        // A hold once written stays (ADR-0079 decision 5): a merge patch leaves an absent field
        // as it is, so a pass that does not name it is compared as though it did.
        if status.quarantine.is_none() {
            status.quarantine = sb.status.as_ref().and_then(|s| s.quarantine.clone());
        }
        let current = sb.status.clone().map(|mut s| {
            s.record = None;
            s.tripwires = None;
            s
        });
        if current.as_ref() == Some(&status) {
            return Ok(());
        }
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        tracing::debug!(sandbox = %name, %namespace, phase = ?status.phase, ready = status.ready, "sandbox status");
        self.claims
            .patch_sandbox_status(&namespace, &name, &status)
            .await
    }

    /// One pass over a sandbox. Idempotent; the finalizer, the claim, the record and the
    /// status each converge on their own.
    pub async fn reconcile_sandbox(&self, sb: &AgentSandbox) -> Result<Action, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        if sb.metadata.deletion_timestamp.is_some() {
            // Boxed, as `fail_tripped` is: the hold read as written would otherwise grow every
            // pass's future.
            return Box::pin(self.finalize_sandbox(sb)).await;
        }
        if !sb.finalizers().iter().any(|f| f == FINALIZER) {
            // The patch raises the event that runs the next pass.
            self.claims.set_sandbox_finalizer(sb, true).await?;
            return Ok(Action::await_change());
        }
        let current = sb.status.clone().unwrap_or_default();
        if let Some(refused) = self.refuse_before_the_claim(sb, &current).await? {
            return Ok(refused);
        }
        let claim = match self.claims.get_claim(&namespace, &name).await? {
            // ADR-0100: a claim released for its pending timeout goes, and the sandbox keeps the
            // status that said why, whatever the claim's phase while banlieue removes it.
            Some(claim) if owned_by(&claim, sb) && ended_pending(&current) => {
                if claim.metadata.deletion_timestamp.is_none() {
                    self.claims.delete_claim(&namespace, &name).await?;
                }
                return Ok(Action::await_change());
            }
            Some(claim) if owned_by(&claim, sb) => claim,
            Some(_) => {
                let reason = format!("claim {name} exists and is not owned by this sandbox");
                tracing::warn!(sandbox = %name, %namespace, "{reason}");
                self.mirror(
                    sb,
                    AgentSandboxStatus {
                        phase: SandboxPhase::Failed,
                        reason: Some(reason),
                        observed_generation: sb.metadata.generation,
                        conditions: self.conditions(sb, &current.conditions),
                        ..current
                    },
                )
                .await?;
                return Ok(Action::await_change());
            }
            None if current.claim_ref.is_some() => {
                // Created once, gone now (expired and destroyed, or failed by the watcher):
                // a sandbox never gets a second VM.
                return self.fail_gone(sb, current).await;
            }
            None => {
                let created = self.claims.create_claim(claim_for(sb)?).await?;
                tracing::info!(sandbox = %name, %namespace, subject = %sb.spec.subject.id, pool = %pool_of(&sb.spec), strategy = %strategy_of(&sb.spec), "claim created");
                created
            }
        };
        let Some(uid) = claim_uid_of(&claim) else {
            tracing::warn!(sandbox = %name, %namespace, "owned claim without a UUID uid; held");
            return Ok(Action::await_change());
        };
        let record = match self.record_of(sb, uid).await? {
            Recorded::Record(record) => *record,
            Recorded::SourcesNotRead | Recorded::ParkPending => {
                return self.hold_until_read(sb, &current).await;
            }
            Recorded::PolicyNotResolved => return self.refuse_policy(sb, &current).await,
            Recorded::ParkIncomplete => return self.refuse_park(sb, &current).await,
        };
        if record.tripped.is_some() {
            // Boxed: the hold's decision (ADR-0079) would otherwise grow every pass's future.
            return Box::pin(self.fail_tripped(sb, &claim, &record, &current)).await;
        }
        if let Some(refused) = self
            .refuse_without_delegation(sb, &claim, &record, &current)
            .await?
        {
            return Ok(refused);
        }
        let mut status = mirror_status(sb, &claim, &record);
        status.conditions = followed(
            self.conditions(sb, &current.conditions),
            &record,
            sb.metadata.generation,
        );
        // Past its deadline the claim is banlieue's to destroy: not ready, and the reason says
        // why it ends, whatever goes first (the envelopes' sweep, the release, the claim).
        if let Some(reason) = record.expires_at.and_then(deadline_reason) {
            status.ready = false;
            status.reason = Some(reason);
        }
        // ADR-0100: a claim still `Pending` past its pool's timeout, counted from its
        // creation, is released and the sandbox failed; one not yet past it is looked at again
        // when it will be.
        let pending = self.pending_due(sb, &claim, &namespace, status.phase);
        if let Some((timeout, None)) = pending {
            return self
                .fail_pending(sb, &claim, &record, status, timeout)
                .await;
        }
        let pending_left = pending.and_then(|(_, left)| left);
        // The entry is set (on Bound) or retracted (on Releasing / Failed) by the claim
        // watcher and recorded in the store, which raises no event here: poll until the
        // status agrees with the record, or until the watcher fails the claim.
        let settling = match status.phase {
            SandboxPhase::Bound => !status.entry_set,
            SandboxPhase::Releasing | SandboxPhase::Failed => status.entry_set,
            SandboxPhase::Pending => false,
        };
        self.mirror(sb, status).await?;
        if settling {
            Ok(Action::requeue(self.cfg.requeue))
        } else if let Some(left) = pending_left {
            // A second past the deadline, so the pass that wakes finds it passed.
            Ok(Action::requeue(left + std::time::Duration::from_secs(1)))
        } else {
            Ok(Action::await_change())
        }
    }

    /// ADR-0100: for a `Pending` claim with a creation time, its timeout and what is left of
    /// it (`None` once it has passed). `None` for any other claim.
    fn pending_due(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        namespace: &str,
        phase: SandboxPhase,
    ) -> Option<(std::time::Duration, Option<std::time::Duration>)> {
        if phase != SandboxPhase::Pending {
            return None;
        }
        let timeout = self.cfg.pending.for_claim(
            namespace,
            crate::limits::pool_of(sb, claim).as_deref(),
            claim.spec.ttl_seconds,
        );
        let at = crate::limits::pending_deadline(claim, timeout)?;
        let now = Timestamp::now();
        let left = (at > now).then(|| {
            std::time::Duration::try_from(at.duration_since(now))
                .unwrap_or(std::time::Duration::ZERO)
        });
        Some((timeout, left))
    }

    /// ADR-0100: a claim `Pending` past its timeout. The record is released, the claim deleted
    /// so that banlieue frees whatever it was making for it, and the sandbox is `Failed` with
    /// `PendingTimeout` and banlieue's last reason beside it. Never recreated: the next pass
    /// keeps this status ([`ended_pending`]) and, once the claim is gone, `fail_gone` does.
    async fn fail_pending(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        record: &ClaimRecord,
        mirrored: AgentSandboxStatus,
        timeout: std::time::Duration,
    ) -> Result<Action, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        let last = crate::limits::last_claim_reason(claim);
        tracing::warn!(
            sandbox = %name,
            %namespace,
            claim_uid = %record.uid,
            timeout_secs = timeout.as_secs(),
            last_claim_reason = last.as_deref().unwrap_or("-"),
            "claim pending past its timeout: released, sandbox failed (ADR-0100)"
        );
        self.reconciler
            .release(record.uid, Release::new("pending_timeout", "reconciler"))
            .await?;
        self.claims.delete_claim(&namespace, &name).await?;
        let mut status = mirrored;
        status.phase = SandboxPhase::Failed;
        status.entry_set = false;
        status.ready = false;
        status.reason = Some(crate::limits::pending_timeout_reason(
            timeout,
            last.as_deref(),
        ));
        self.mirror(sb, status).await?;
        Ok(Action::await_change())
    }

    /// ADR-0100: whether the sandbox would be past its subject's cap with one more live
    /// sandbox, and then the reason it is refused with. Counted from the controller's cache
    /// once it has listed; until then, and in a test, from a list.
    async fn over_subject_cap(
        &self,
        sb: &AgentSandbox,
        namespace: &str,
    ) -> Result<Option<String>, WatchError> {
        use futures::FutureExt as _;
        let subject = &sb.spec.subject.id;
        let cap = self.cfg.subject_caps.cap_for(namespace, subject);
        let cached = self.seen.get().filter(|store| {
            store
                .wait_until_ready()
                .now_or_never()
                .is_some_and(|ready| ready.is_ok())
        });
        let live = if let Some(store) = cached {
            let all = store.state();
            crate::limits::live_of_subject(sb, all.iter().map(AsRef::as_ref))
        } else {
            let all = self.claims.list_sandboxes().await?;
            crate::limits::live_of_subject(sb, all.iter())
        };
        if live < usize::try_from(cap).unwrap_or(usize::MAX) {
            return Ok(None);
        }
        tracing::warn!(sandbox = %sb.name_any(), %namespace, %subject, issuer = %sb.spec.subject.issuer, live, cap, "sandbox refused: its subject holds its cap of live sandboxes (ADR-0100)");
        Ok(Some(crate::limits::too_many_reason(live, cap)))
    }

    /// The refusals that come before the claim is looked at: a record that is not the
    /// sandbox's own ([`Self::refuse_foreign_record`]), then a spec this broker does not serve
    /// ([`Self::refuse`]), then a policy that does not resolve in the namespace's sources
    /// ([`Self::refuse_unresolved_policy`], ADR-0054 decision 4). `Some` is the pass's answer.
    async fn refuse_before_the_claim(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Option<Action>, WatchError> {
        if let Some(refused) = self.refuse_foreign_record(sb, current).await? {
            return Ok(Some(refused));
        }
        // Refused before any claim exists, and only then: once a claim was created the
        // request was accepted under the configuration of that moment, and a later config
        // change must not flap a bound sandbox between Failed and its mirrored status.
        if current.claim_ref.is_some() {
            return Ok(None);
        }
        let namespace = sb.namespace().unwrap_or_default();
        if self.awaiting_team(sb, &namespace) {
            return Ok(Some(Action::requeue(self.cfg.requeue)));
        }
        if self.awaiting_bundles(&sb.name_any(), &namespace) {
            return Ok(Some(Action::requeue(self.cfg.requeue)));
        }
        if self.cfg.audiences_unread(&namespace) {
            tracing::info!(sandbox = %sb.name_any(), %namespace, "audience definitions not all read yet; holding the sandbox (ADR-0055)");
            return Ok(Some(Action::requeue(self.cfg.requeue)));
        }
        let reason = match self
            .refuse_unopened(&namespace)
            .or_else(|| self.refuse(&sb.spec, &namespace))
            .or_else(|| self.refuse_declarative_issuer(sb))
        {
            Some(reason) => Some(reason),
            // ADR-0099 decision 4: a subject a responder blocked gets no claim, whichever way
            // the sandbox was made. A block that cannot be read is an error and the pass is
            // retried: never read as no block.
            None => mediatore_store::active_block(
                self.reconciler.store.as_ref(),
                &Subject::from(&sb.spec.subject),
                jiff::Timestamp::now(),
            )
            .await?
            .map(|b| subject_blocked_reason(&b)),
        };
        // ADR-0100: the subject's cap, after what the spec alone refuses.
        let reason = match reason {
            Some(reason) => Some(reason),
            None => self.over_subject_cap(sb, &namespace).await?,
        };
        let Some(reason) = reason else {
            return self.refuse_unresolved_policy(sb, current).await;
        };
        tracing::warn!(sandbox = %sb.name_any(), %namespace, %reason, "sandbox refused; no claim created");
        self.drop_session(sb).await?;
        self.mirror(
            sb,
            AgentSandboxStatus {
                phase: SandboxPhase::Failed,
                reason: Some(reason),
                observed_generation: sb.metadata.generation,
                conditions: self.conditions(sb, &current.conditions),
                ..AgentSandboxStatus::default()
            },
        )
        .await?;
        Ok(Some(Action::await_change()))
    }

    /// ADR-0057 decision 7: a sandbox whose `status.record` names another sandbox (a status
    /// carried onto this object by a restore or a copied manifest), or only half of one, has
    /// no record and gets none. The store would refuse the write with a `Conflict` on every
    /// pass, so the refusal is made here, before anything is consumed: no record is written,
    /// the parked session is not taken, the owned claim is deleted if there is one, and the
    /// sandbox is `Failed`. Settled after that: a pass that finds no claim deletes nothing
    /// and patches nothing. The sandbox's own record is not refused; one that names nothing
    /// (written before the ADR) is.
    async fn refuse_foreign_record(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Option<Action>, WatchError> {
        if !crate::kubestore::carries_foreign_record(sb) {
            return Ok(None);
        }
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        let reason = format!(
            "{RECORD_NOT_OWN}: status.record names another sandbox (ADR-0057 decision 7); no record is written for this one and its claim is deleted, never recreated"
        );
        // Said once: the status patch below raises the event of the next pass.
        if current.phase != SandboxPhase::Failed || current.reason.as_ref() != Some(&reason) {
            tracing::warn!(
                sandbox = %name,
                %namespace,
                sandbox_uid = sb.metadata.uid.as_deref().unwrap_or("-"),
                record_sandbox_uid = current
                    .record
                    .as_ref()
                    .and_then(|r| r.sandbox_uid.as_deref())
                    .unwrap_or("-"),
                "sandbox refused: its status.record names another sandbox; no record written, no session taken"
            );
        }
        // The claim stays named once it was seen, so that a status later rid of the foreign
        // record meets "claim gone" and never a second VM.
        let mut claim_ref = current.claim_ref.clone();
        if let Some(claim) = self.claims.get_claim(&namespace, &name).await?
            && owned_by(&claim, sb)
        {
            // One held by banlieue's finalizer is already going: deleted once.
            if claim.metadata.deletion_timestamp.is_none() {
                self.claims.delete_claim(&namespace, &name).await?;
                tracing::info!(sandbox = %name, %namespace, "claim of a sandbox whose record is not its own deleted");
            }
            if claim_ref.is_none() {
                claim_ref = Some(LocalObjectReference {
                    name: claim.name_any(),
                });
            }
        }
        self.mirror(
            sb,
            AgentSandboxStatus {
                phase: SandboxPhase::Failed,
                claim_ref,
                entry_set: false,
                ready: false,
                reason: Some(reason),
                observed_generation: sb.metadata.generation,
                conditions: self.conditions(sb, &current.conditions),
                ..current.clone()
            },
        )
        .await?;
        Ok(Some(Action::await_change()))
    }

    /// What the sandbox's `policyRef` comes to in the sources of its own namespace (ADR-0054
    /// decision 1, amending ADR-0026 decision 6): `None` when it names no policy or the broker
    /// reads no bundle. The one caller of [`BundleCache::resolve`] on the creation side; the
    /// namespace is the one the record carries, which is what the serving check compares.
    fn bundle_of(&self, sb: &AgentSandbox) -> Option<Resolution> {
        let policy = sb.spec.policy_ref.as_ref()?;
        Some(self.bundles.as_ref()?.resolve(
            &self.cfg.policy_sources,
            &crate::kubestore::namespace_of(sb),
            &policy.name,
            Timestamp::now(),
        ))
    }

    /// ADR-0054 decision 4, before any claim exists. Under `enforce` a sandbox naming a policy
    /// that does not resolve in its namespace's sources is refused (never created without a
    /// policy), and one whose sources are unread is held. Under `shadow` nothing is refused:
    /// the verdict reports it (decision 5). A sandbox that names no policy, and a broker that
    /// reads no bundle, are untouched. A sandbox whose claim already has its record was
    /// admitted by an earlier pass and is not judged again.
    async fn refuse_unresolved_policy(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Option<Action>, WatchError> {
        self.record_declarative_eligibility(sb);
        let Some(resolution) = self.bundle_of(sb) else {
            return Ok(None);
        };
        let enforcing = self.cfg.egress_mode == EgressMode::Enforce;
        if matches!(resolution, Resolution::Found(_)) {
            return Ok(None);
        }
        if matches!(resolution, Resolution::NotFound) {
            self.say_where_the_policy_is(sb, current);
        }
        // Shadow refuses and holds nothing; the verdict carries P011, P012 or Unknown.
        if !enforcing || self.recorded_already(sb).await? {
            return Ok(None);
        }
        if matches!(resolution, Resolution::NotRead) {
            return self.hold_until_read(sb, current).await.map(Some);
        }
        self.refuse_policy(sb, current).await.map(Some)
    }

    /// ADR-0066 decision 7, built in shadow only (amendment 6 of 2026-11-28): under
    /// `policy.eligibility: shadow`, a sandbox created through the Kubernetes API (no front-door
    /// mark, ADR-0072 decision 3) is recorded as not judged, before its claim exists: the
    /// broker holds no groups of its creator, and an admission policy cannot read a signed
    /// bundle. A sandbox the front door created was judged there and is not recorded again.
    /// Nothing is refused and nothing is returned.
    fn record_declarative_eligibility(&self, sb: &AgentSandbox) {
        use crate::eligibility::{EligibilityMode, Lookup, Path, Requester, record};
        if self.cfg.eligibility_mode == EligibilityMode::Off || created_through_the_api(sb) {
            return;
        }
        let Some(bundles) = self.bundles.as_ref() else {
            return;
        };
        let namespace = crate::kubestore::namespace_of(sb);
        let policy = sb.spec.policy_ref.as_ref().map(|p| p.name.as_str());
        let found = policy.map(|name| {
            bundles.resolve(&self.cfg.policy_sources, &namespace, name, Timestamp::now())
        });
        let lookup = match &found {
            None => Lookup::NoPolicy,
            Some(Resolution::Found(bundle)) => Lookup::Found(bundle),
            Some(Resolution::NotFound | Resolution::Ambiguous | Resolution::NotRead) => {
                Lookup::NotResolved
            }
        };
        record(
            self.cfg.eligibility_mode,
            Path::Declarative,
            &namespace,
            Some(&sb.name_any()),
            &Requester {
                issuer: &sb.spec.subject.issuer,
                subject: &sb.spec.subject.id,
                groups: None,
            },
            policy,
            lookup,
        );
    }

    /// Whether the sandbox's owned claim exists and its record was written: the request was
    /// admitted by a pass whose status patch never landed, and it is past the refusals that
    /// come before a claim.
    async fn recorded_already(&self, sb: &AgentSandbox) -> Result<bool, WatchError> {
        let namespace = sb.namespace().unwrap_or_default();
        let Some(claim) = self.claims.get_claim(&namespace, &sb.name_any()).await? else {
            return Ok(false);
        };
        let Some(uid) = claim_uid_of(&claim).filter(|_| owned_by(&claim, sb)) else {
            return Ok(false);
        };
        match self.reconciler.store.get_claim(uid).await {
            Ok(_) => Ok(true),
            Err(StoreError::NotFound(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// The operator's line of ADR-0054 decision 4: the policy named is held by a watched
    /// namespace this sandbox's namespace does not draw from. The broker's own log only (the
    /// requester's answer never says where else a name exists), in both modes, and once: a
    /// sandbox already failed for it is not said again.
    fn say_where_the_policy_is(&self, sb: &AgentSandbox, current: &AgentSandboxStatus) {
        let (Some(bundles), Some(policy)) = (self.bundles.as_ref(), sb.spec.policy_ref.as_ref())
        else {
            return;
        };
        if current.phase == SandboxPhase::Failed {
            return;
        }
        let namespace = crate::kubestore::namespace_of(sb);
        let outside = bundles.held_outside(
            &self.cfg.policy_sources,
            &namespace,
            &policy.name,
            Timestamp::now(),
        );
        if outside.is_empty() {
            return;
        }
        tracing::warn!(
            sandbox = %sb.name_any(),
            %namespace,
            policy = %policy.name,
            held_in = %outside.join(", "),
            sources = %self.cfg.policy_sources.sources_of(&namespace).join(", "),
            mode = %self.cfg.egress_mode,
            "policy held by a watched namespace outside this sandbox's sources: add it to the policySources of the SandboxNamespace (or to policy.sources) if the sandbox's namespace is meant to draw from there (ADR-0054, ADR-0121)"
        );
    }

    /// Hold a sandbox whose namespace's sources are unread (ADR-0054 decision 4): the verdict
    /// says `Unknown`/`BundlesNotRead`, nothing is created or written, and the pass comes
    /// back, since the first list of a namespace raises no event here.
    async fn hold_until_read(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Action, WatchError> {
        self.mirror(
            sb,
            AgentSandboxStatus {
                observed_generation: sb.metadata.generation,
                conditions: self.conditions(sb, &current.conditions),
                ..current.clone()
            },
        )
        .await?;
        Ok(Action::requeue(self.cfg.requeue))
    }

    /// Refuse a sandbox whose policy does not resolve, under `enforce` (ADR-0054 decision 4):
    /// `Failed` with one reason whether the policy is nowhere, in a namespace this one does
    /// not draw from, or held twice; no record, the parked session dropped, and a claim an
    /// earlier pass created deleted before it binds a member, never recreated (the shape of
    /// [`Self::refuse_without_delegation`]). Settled after that: a pass that finds no claim
    /// deletes nothing and patches nothing.
    async fn refuse_policy(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Action, WatchError> {
        let policy = sb
            .spec
            .policy_ref
            .as_ref()
            .map_or("none", |p| p.name.as_str());
        let reason = format!(
            "{POLICY_NOT_RESOLVED}: {}",
            not_resolved(policy, &crate::kubestore::namespace_of(sb))
        );
        self.refuse_without_record(sb, current, reason).await
    }

    /// Refuse a sandbox whose front door marked it [`PARK_PENDING_ANNOTATION`] and did not
    /// clear it within [`PARK_PENDING_GRACE`] (ADR-0035, amended 2026-12-23): the session and
    /// delegations it was to park are not known to be there, so no record is written and the
    /// claim is deleted before it binds a member. The caller retries.
    async fn refuse_park(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Action, WatchError> {
        let reason = format!(
            "park_incomplete: the broker did not finish storing this request's session and delegated credentials within {} s of creating it; nothing was run, create the claim again",
            PARK_PENDING_GRACE.as_secs()
        );
        self.refuse_without_record(sb, current, reason).await
    }

    /// The refusal both of the above end in: `Failed` with `reason`, no record, the parked
    /// session dropped, and a claim an earlier pass created deleted, never recreated.
    async fn refuse_without_record(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
        reason: String,
    ) -> Result<Action, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        // Said once: the status patch below raises the event of the next pass.
        if current.phase != SandboxPhase::Failed || current.reason.as_ref() != Some(&reason) {
            tracing::warn!(sandbox = %name, %namespace, %reason, "sandbox refused; no record written");
        }
        self.drop_session(sb).await?;
        // The claim stays named once it was seen, so that a later pass meets "claim gone"
        // and never creates a second one.
        let mut claim_ref = current.claim_ref.clone();
        if let Some(claim) = self.claims.get_claim(&namespace, &name).await?
            && owned_by(&claim, sb)
        {
            // One held by banlieue's finalizer is already going: deleted once.
            if claim.metadata.deletion_timestamp.is_none() {
                self.claims.delete_claim(&namespace, &name).await?;
                tracing::info!(sandbox = %name, %namespace, "claim of a refused sandbox that has no record deleted");
            }
            if claim_ref.is_none() {
                claim_ref = Some(LocalObjectReference {
                    name: claim.name_any(),
                });
            }
        }
        self.mirror(
            sb,
            AgentSandboxStatus {
                phase: SandboxPhase::Failed,
                claim_ref,
                reason: Some(reason),
                observed_generation: sb.metadata.generation,
                conditions: self.conditions(sb, &current.conditions),
                ..AgentSandboxStatus::default()
            },
        )
        .await?;
        Ok(Action::await_change())
    }

    /// The sandbox's conditions after this pass: `previous` with `PolicyConformant` replaced
    /// by the comparison's verdict (ADR-0026 decision 7), or untouched without a `policy`
    /// section. Computed on every pass, a terminal sandbox's included: the verdict is about
    /// the spec and the bundle, not the claim. `lastTransitionTime` holds while the status
    /// does.
    fn conditions(&self, sb: &AgentSandbox, previous: &[Condition]) -> Vec<Condition> {
        let Some(bundles) = self.bundles.as_ref() else {
            return previous.to_vec();
        };
        let held = previous.iter().find(|c| c.type_ == POLICY_CONFORMANT);
        let (status, reason, message) = self.verdict(sb, bundles, held);
        let last_transition_time = held.filter(|c| c.status == status).map_or_else(
            || Time(k8s_openapi::jiff::Timestamp::now()),
            |c| c.last_transition_time.clone(),
        );
        let mut out: Vec<Condition> = previous
            .iter()
            .filter(|c| c.type_ != POLICY_CONFORMANT)
            .cloned()
            .collect();
        out.push(Condition {
            type_: POLICY_CONFORMANT.into(),
            status: status.into(),
            reason: reason.into(),
            message,
            observed_generation: sb.metadata.generation,
            last_transition_time,
        });
        out
    }

    /// The status, reason and message of `PolicyConformant` for this pass. The policy is
    /// resolved in the sandbox's sources (ADR-0054): `Unknown` only while one of those is
    /// unread, whatever the other watched namespaces are doing; `P011` for a name no source
    /// holds and `P012` for one two hold, each alone; otherwise the comparison with the
    /// bundle found. Each gap is logged when the verdict's message changes: a new bundle, a
    /// new gap, a gap closed.
    fn verdict(
        &self,
        sb: &AgentSandbox,
        bundles: &BundleCache,
        held: Option<&Condition>,
    ) -> (&'static str, &'static str, String) {
        let name = sb.name_any();
        let namespace = crate::kubestore::namespace_of(sb);
        let policy = sb
            .spec
            .policy_ref
            .as_ref()
            .map_or("none", |p| p.name.as_str());
        let resolution = self.bundle_of(sb);
        if matches!(resolution, Some(Resolution::NotRead)) {
            let unread = bundles.unread_sources(&self.cfg.policy_sources, &namespace);
            return (
                "Unknown",
                "BundlesNotRead",
                format!("no bundle has been read from {} yet", unread.join(", ")),
            );
        }
        let bundle = resolution.as_ref().and_then(Resolution::found);
        let version = bundle.map(|b| b.meta.version);
        let findings = if matches!(resolution, Some(Resolution::Ambiguous)) {
            vec![shadow::ambiguous(policy)]
        } else {
            shadow::compare_with(
                &sb.spec,
                &self.cfg.audiences_in(&namespace),
                bundle.map(Arc::as_ref),
                self.cfg.egress_mode,
            )
        };
        if findings.is_empty() {
            return (
                "True",
                "Conformant",
                format!(
                    "the broker allows nothing bundle v{} of {policy} does not",
                    version.unwrap_or_default()
                ),
            );
        }
        let message = findings
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        if held.map(|c| c.message.as_str()) != Some(message.as_str()) {
            for f in &findings {
                tracing::warn!(sandbox = %name, %namespace, policy, bundle_version = ?version, code = %f.code, "policy gap: {}", f.detail);
            }
        }
        ("False", "Gaps", message)
    }

    /// The record for the sandbox's claim, created on first sight. ADR-0013 decision 2:
    /// the delegated session the API parked under the sandbox's UID becomes the record's
    /// envelope, taken once.
    ///
    /// ADR-0054 decision 4: the record is written from the resolution made here. Under
    /// `enforce` a record for a sandbox that names a policy always carries its `policy_uid`:
    /// while the namespace's sources are unread nothing is written, and a name that no longer
    /// resolves (the bundle expired or was dropped since the claim was created) writes
    /// nothing either. Under `shadow` the record is written as before, without a
    /// `policy_uid` when the name does not resolve. An existing record is never rewritten.
    async fn record_of(&self, sb: &AgentSandbox, uid: Uuid) -> Result<Recorded, WatchError> {
        match self.reconciler.store.get_claim(uid).await {
            Ok(r) => Ok(Recorded::Record(Box::new(r))),
            Err(StoreError::NotFound(_)) => {
                // ADR-0035 (amended 2026-12-23): a record takes the session and delegations
                // parked when it is written and never again, so none is written while the
                // front door is still parking them.
                match park_state(sb, jiff::Timestamp::now()) {
                    ParkState::Settled => {}
                    ParkState::Pending => return Ok(Recorded::ParkPending),
                    ParkState::Overdue => return Ok(Recorded::ParkIncomplete),
                }
                let resolution = self.bundle_of(sb);
                if self.cfg.egress_mode == EgressMode::Enforce {
                    match &resolution {
                        Some(Resolution::NotRead) => return Ok(Recorded::SourcesNotRead),
                        Some(Resolution::NotFound | Resolution::Ambiguous) => {
                            return Ok(Recorded::PolicyNotResolved);
                        }
                        Some(Resolution::Found(_)) | None => {}
                    }
                }
                let bundle = resolution.as_ref().and_then(Resolution::found);
                let mut r = record_for(sb, uid, bundle.map(Arc::as_ref));
                if let Some(sandbox_uid) = r.sandbox_uid {
                    if let Some(session) = self.reconciler.store.take_session(sandbox_uid).await? {
                        r.refresh = Some(session.refresh);
                    }
                    // ADR-0035: the caller's delegated credentials, one per audience.
                    for d in self.reconciler.store.take_delegations(sandbox_uid).await? {
                        if let Some(audience) = d.audience {
                            r.delegations.insert(
                                audience,
                                mediatore_store::DelegatedSession {
                                    envelope: d.refresh,
                                    expires_at: d.expires_at,
                                },
                            );
                        }
                    }
                }
                let delegated = r.refresh.is_some();
                let delegations = r.delegations.len();
                self.reconciler.store.put_claim(r.clone()).await?;
                tracing::info!(
                    sandbox = %sb.name_any(),
                    namespace = %sb.namespace().unwrap_or_default(),
                    claim_uid = %uid,
                    delegated,
                    delegations,
                    policy = sb.spec.policy_ref.as_ref().map_or("none", |p| p.name.as_str()),
                    bundle_version = ?r.bundle_version,
                    "record created"
                );
                Ok(Recorded::Record(Box::new(r)))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// ADR-0035: a sandbox under a delegated audience runs on the requester's own
    /// credential and nothing else. One whose delegation never reached the record (swept
    /// after its hour, or never sent) would bind a VM to run with nothing to place: refused
    /// here, the claim deleted before a member is consumed, never recreated. Only while the
    /// record is live: a released one has had its delegations cleared by the release, which
    /// is not a delegation that never arrived ([`Self::delegation_missing`]).
    async fn refuse_without_delegation(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        record: &ClaimRecord,
        current: &AgentSandboxStatus,
    ) -> Result<Option<Action>, WatchError> {
        let Some(audience) = self.delegation_missing(sb, record) else {
            return Ok(None);
        };
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        let reason = format!(
            "delegation_required: no delegated credential for {audience} reached the record (parked for over an hour before the claim could bind, or never sent)"
        );
        tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, %audience, "sandbox refused: its delegated credential is gone; claim deleted");
        self.reconciler
            .release(record.uid, Release::new("delegation_missing", "reconciler"))
            .await?;
        self.claims.delete_claim(&namespace, &name).await?;
        let mut status = mirror_status(sb, claim, record);
        status.phase = SandboxPhase::Failed;
        status.entry_set = false;
        status.ready = false;
        status.reason = Some(reason);
        status.conditions = self.conditions(sb, &current.conditions);
        self.mirror(sb, status).await?;
        Ok(Some(Action::await_change()))
    }

    /// A sandbox whose claim was created once and is gone now: `Failed`, never recreated,
    /// with the reason it already had or `claim gone`. A claim a trap ended, and that went
    /// before the pass that would have said so (ADR-0069 decision 9), takes its reason and
    /// its `Tripped` condition from the record.
    async fn fail_gone(
        &self,
        sb: &AgentSandbox,
        current: AgentSandboxStatus,
    ) -> Result<Action, WatchError> {
        if current.phase != SandboxPhase::Failed {
            tracing::info!(sandbox = %sb.name_any(), namespace = %sb.namespace().unwrap_or_default(), "claim gone; sandbox failed, never recreated");
        }
        let tripped = self.tripped_record_of(sb, &current).await?;
        let mut conditions = self.conditions(sb, &current.conditions);
        if let Some(record) = &tripped {
            conditions = tripped_condition(conditions, record, sb.metadata.generation);
        }
        self.mirror(
            sb,
            AgentSandboxStatus {
                phase: SandboxPhase::Failed,
                entry_set: false,
                ready: false,
                reason: tripped
                    .as_ref()
                    .and_then(tripped_reason)
                    .or_else(|| current.reason.clone())
                    .or_else(|| {
                        current
                            .expires_at
                            .as_ref()
                            .and_then(|e| deadline_reason(e.0))
                    })
                    .or_else(|| Some("claim gone".into())),
                observed_generation: sb.metadata.generation,
                conditions,
                ..current
            },
        )
        .await?;
        Ok(Action::await_change())
    }

    /// ADR-0069 decision 9 (amended) and ADR-0070 decision 6: a sandbox whose record says a
    /// trap ended its claim. The record is released (idempotent: the API released it when it
    /// wrote `tripped`), the owned claim is deleted so that banlieue destroys the VM, and the
    /// sandbox is `Failed` with `tripped: <kind>` and `Tripped=True`. The `AgentSandbox` itself
    /// is not deleted here, nor by `POST /v1/me/exit`: it stays, with its status, until the
    /// store's retention sweep deletes it `store.retention_secs` after the release (ADR-0034
    /// decision 4, ADR-0069 decision 9 as amended), or its owner deletes it first. It never
    /// gets a second claim: the next pass finds the claim gone and a claim once named is never
    /// recreated. The shape of [`Self::refuse_without_delegation`].
    async fn fail_tripped(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        record: &ClaimRecord,
        current: &AgentSandboxStatus,
    ) -> Result<Action, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        // The trip, and the hold, are decided and said from the object as the API server holds
        // it (ADR-0079): a copy from the cache that predates this reconciler's own last write
        // would say the trip again, decide a second hold, or end one twice. One read per pass
        // of a tripped sandbox only.
        let fresh = self.fresh(sb).await?;
        let fresh_status;
        let (sb, current) = match &fresh {
            Some(f) => {
                fresh_status = f.status.clone().unwrap_or_default();
                (f, &fresh_status)
            }
            None => (sb, current),
        };
        let reason = tripped_reason(record);
        // Said once: the status patch below raises the event of the next pass.
        if current.reason != reason {
            tracing::warn!(
                sandbox = %name,
                %namespace,
                claim_uid = %record.uid,
                kind = record.tripped.as_ref().map_or("-", |t| t.kind.as_str()),
                "sandbox tripped: its record is released and its claim deleted, never recreated (ADR-0069 decision 9)"
            );
        }
        self.reconciler
            .release(record.uid, Release::new("tripped", "reconciler"))
            .await?;
        // ADR-0079: the claim's end above never waits on the hold; the hold only delays the
        // deletion of the claim, decided here, after the release.
        let now = Timestamp::now();
        let (held, waiting) = match self.held(sb, claim, record, current, now).await? {
            Hold::Held(q) => (Some(q), None),
            Hold::Waiting(wait) => (None, Some(wait)),
            Hold::No => (None, None),
        };
        // A hold in force that this pass ends: said once the status says so.
        let ending = held.is_none() && waiting.is_none() && held_now(&current.conditions);
        if held.is_none() && waiting.is_none() {
            // One held by banlieue's finalizer is already going: deleted once.
            if claim.metadata.deletion_timestamp.is_none() {
                self.claims.delete_claim(&namespace, &name).await?;
            }
        }
        let mut status = mirror_status(sb, claim, record);
        status.phase = SandboxPhase::Failed;
        status.entry_set = false;
        status.ready = false;
        status.reason = reason;
        status.quarantine = held.clone().or_else(|| current.quarantine.clone());
        let conditions = tripped_condition(
            followed(
                self.conditions(sb, &current.conditions),
                record,
                sb.metadata.generation,
            ),
            record,
            sb.metadata.generation,
        );
        // In force while `held` says so; ended otherwise, at `until` or before it when the
        // claim is already going (the operator's early end, decision 7).
        status.conditions = match status.quarantine.as_ref() {
            Some(q) => hold_condition(conditions, q, held.is_some(), sb.metadata.generation),
            None => conditions,
        };
        let ended = status.quarantine.clone().filter(|_| ending);
        self.mirror(sb, status).await?;
        if let Some(q) = &ended {
            Self::hold_ended(sb, q);
        }
        match (held, waiting) {
            (Some(q), _) => self.keep_held(record, &q, now).await,
            // ADR-0102 decision 2: the claim is kept while a gateway may still confirm the cut.
            (None, Some(wait)) => Ok(Action::requeue(wait)),
            (None, None) => Ok(Action::await_change()),
        }
    }

    /// ADR-0079 decisions 3, 5 and 6: the hold in force for a tripped sandbox at `now`,
    /// [`Hold::Waiting`] while a gateway may still confirm its tunnels cut (ADR-0102 decision
    /// 2), or [`Hold::No`] when its claim is to be deleted now. A hold already on the status stands until
    /// its `until`. A new one is decided only for a trip the VM contained, with the hold on,
    /// a claim not already going, a deadline the claim states and not yet reached, and fewer
    /// than `max_held` sandboxes held; it is written to the status here, under the lock, so
    /// the next count sees it. Every other case is destruction, as before ADR-0079: a status
    /// that says `Quarantined=True` with no readable `status.quarantine` (written by a newer
    /// build, pruned by an older CRD), a listing that failed, a claim with no deadline.
    async fn held(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        record: &ClaimRecord,
        current: &AgentSandboxStatus,
        now: Timestamp,
    ) -> Result<Hold, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        if claim.metadata.deletion_timestamp.is_some() {
            return Ok(Hold::No);
        }
        if let Some(q) = &current.quarantine {
            if !q.is_bounded(now) {
                tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, since = %q.since, until = %q.until, "status.quarantine is longer than any hold this broker writes: not honoured, the claim is deleted (ADR-0079 decision 1)");
                return Ok(Hold::No);
            }
            return Ok(if now < q.until {
                Hold::Held(q.clone())
            } else {
                Hold::No
            });
        }
        if held_now(&current.conditions) {
            tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, "Quarantined=True with no status.quarantine this build reads: the hold fails towards destruction, the claim is deleted (ADR-0079 decision 5)");
            return Ok(Hold::No);
        }
        let hold = self.cfg.quarantine;
        let Some(tripped) = record.tripped.as_ref().filter(|t| t.contained) else {
            return Ok(Hold::No);
        };
        if !hold.is_on() {
            return Ok(Hold::No);
        }
        // ADR-0102 decision 2: with gateways, the VM is held only once a gateway confirmed its
        // established tunnels cut; until then the claim is kept for at most GATEWAY_CUT_WAIT
        // after the trip, and with none by then it is deleted.
        if self.cfg.require_gateway_cut && tripped.gateway_cut.is_none() {
            let give_up = jiff::SignedDuration::try_from(crate::watch::GATEWAY_CUT_WAIT)
                .ok()
                .and_then(|d| tripped.recorded_at.checked_add(d).ok())
                .unwrap_or(tripped.recorded_at);
            if now < give_up {
                tracing::info!(sandbox = %name, %namespace, claim_uid = %record.uid, until = %give_up, "a contained trip waits for a gateway to confirm its tunnels cut before it is held (ADR-0102 decision 2)");
                let wait = now
                    .duration_until(give_up)
                    .try_into()
                    .unwrap_or(std::time::Duration::ZERO);
                // A second past the instant, so the pass that comes finds it reached; sooner
                // when the record moves (a confirmation is a write to it).
                return Ok(Hold::Waiting(
                    std::cmp::min(wait, std::time::Duration::from_secs(5))
                        + std::time::Duration::from_secs(1),
                ));
            }
            tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, "no gateway confirmed the tripped claim's tunnels cut: not held, the claim is deleted (ADR-0102 decision 2)");
            return Ok(Hold::No);
        }
        let Some(deadline) = claim_deadline(claim) else {
            tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, "the claim states no deadline: not held, the claim is deleted (ADR-0079 decision 5)");
            return Ok(Hold::No);
        };
        let until = jiff::SignedDuration::try_from(hold.hold)
            .ok()
            .and_then(|d| tripped.recorded_at.checked_add(d).ok())
            .map_or(deadline, |u| u.min(deadline));
        if until <= now {
            tracing::info!(sandbox = %name, %namespace, claim_uid = %record.uid, %until, "the hold would end before it starts: not held, the claim is deleted (ADR-0079 decision 5)");
            return Ok(Hold::No);
        }
        let _one_at_a_time = self.quarantine_lock.lock().await;
        let held_now = match self.claims.list_sandboxes().await {
            Ok(all) => all
                .iter()
                .filter(|other| other.metadata.uid != sb.metadata.uid)
                // A hold in force: `until` ahead and not ended early. A hold the operator ended
                // (decision 7) keeps its `until` as history and says `Quarantined=False`: it
                // holds nothing and takes no slot. One with no condition at all counts.
                .filter(|other| {
                    other.status.as_ref().is_some_and(|s| {
                        s.quarantine.as_ref().is_some_and(|q| now < q.until)
                            && !s
                                .conditions
                                .iter()
                                .any(|c| c.type_ == QUARANTINED && c.status == "False")
                    })
                })
                .count(),
            Err(e) => {
                tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, error = %e, "the held sandboxes could not be counted: not held, the claim is deleted (ADR-0079 decision 6)");
                return Ok(Hold::No);
            }
        };
        if held_now >= usize::try_from(hold.max_held).unwrap_or(usize::MAX) {
            tracing::warn!(sandbox = %name, %namespace, claim_uid = %record.uid, held = held_now, max_held = hold.max_held, "quarantine refused: max_held reached; the claim is deleted (ADR-0079 decision 6)");
            return Ok(Hold::No);
        }
        let q = QuarantineStatus { since: now, until };
        let mut status = current.clone();
        status.quarantine = Some(q.clone());
        status.conditions =
            quarantined_condition(status.conditions, Some(&q), now, sb.metadata.generation);
        self.mirror(sb, status).await?;
        tracing::warn!(
            sandbox = %name,
            %namespace,
            claim_uid = %record.uid,
            since = %q.since,
            until = %q.until,
            "quarantine started: the tripped VM is held for the operator, running and cut, its claim kept until then (ADR-0079)"
        );
        Ok(Hold::Held(q))
    }

    /// Said once, by the pass whose status write turned `Quarantined` from `True` to `False`:
    /// the claim is deleted.
    fn hold_ended(sb: &AgentSandbox, q: &QuarantineStatus) {
        tracing::warn!(
            sandbox = %sb.name_any(),
            namespace = %sb.namespace().unwrap_or_default(),
            claim_uid = sb.status.as_ref().and_then(|s| s.claim_uid.as_deref()).unwrap_or("-"),
            since = %q.since,
            until = %q.until,
            "quarantine ended: the claim is deleted and banlieue destroys the VM (ADR-0079)"
        );
    }

    /// The sandbox as the API server holds it now, when a hold is on or the copy names one
    /// (ADR-0079); `None` otherwise, and when it is gone or another object took its name.
    /// The controller's cache can be one write behind the reconciler's own.
    async fn as_written(&self, sb: &AgentSandbox) -> Result<Option<AgentSandbox>, WatchError> {
        let names_a_hold = sb.status.as_ref().is_some_and(|s| s.quarantine.is_some());
        if !self.cfg.quarantine.is_on() && !names_a_hold {
            return Ok(None);
        }
        self.fresh(sb).await
    }

    /// The sandbox as the API server holds it now; `None` when it is gone or another object
    /// took its name.
    async fn fresh(&self, sb: &AgentSandbox) -> Result<Option<AgentSandbox>, WatchError> {
        let fresh = self
            .claims
            .get_sandbox(&sb.namespace().unwrap_or_default(), &sb.name_any())
            .await?;
        Ok(fresh.filter(|f| f.metadata.uid == sb.metadata.uid))
    }

    /// While a hold is in force: the held VM's node entry once the grace has passed (decision
    /// 9), and the next pass at the earlier of the grace's end and `until`.
    async fn keep_held(
        &self,
        record: &ClaimRecord,
        q: &QuarantineStatus,
        now: Timestamp,
    ) -> Result<Action, WatchError> {
        let wake = match self.withhold_node_entry(record, now).await? {
            Some(grace_ends) => grace_ends.min(q.until),
            None => q.until,
        };
        let wait = now
            .duration_until(wake)
            .try_into()
            .unwrap_or(std::time::Duration::ZERO);
        // A second past the instant, so the pass that comes finds it reached.
        Ok(Action::requeue(wait + std::time::Duration::from_secs(1)))
    }

    /// The record of a sandbox whose claim is gone, when a trap ended that claim and the
    /// status does not say so yet (no `Tripped` condition). `None` otherwise, and for a record
    /// that is not this sandbox's own or was swept. One read by name, and none once the
    /// condition is set.
    async fn tripped_record_of(
        &self,
        sb: &AgentSandbox,
        current: &AgentSandboxStatus,
    ) -> Result<Option<ClaimRecord>, WatchError> {
        if current.conditions.iter().any(|c| c.type_ == TRIPPED) {
            return Ok(None);
        }
        let Some(uid) = current
            .claim_uid
            .as_deref()
            .and_then(|u| Uuid::parse_str(u).ok())
        else {
            return Ok(None);
        };
        let own = sandbox_uid_of(sb);
        let namespace = crate::kubestore::namespace_of(sb);
        match self
            .reconciler
            .store
            .get_claim_by_name(&namespace, &sb.name_any())
            .await
        {
            Ok(rec)
                if rec.uid == uid
                    && own.is_some()
                    && rec.sandbox_uid == own
                    && rec.tripped.is_some() =>
            {
                Ok(Some(rec))
            }
            Ok(_) | Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The first audience of the sandbox served from a delegated credential (ADR-0035)
    /// that the record holds no delegation for.
    fn delegation_missing(&self, sb: &AgentSandbox, record: &ClaimRecord) -> Option<String> {
        // A released record holds no credential whatever it once held: every release clears
        // the delegations with the refresh material (`revoke_claim`). Its sandbox ended for
        // the reason that released it (a deadline, a refused bind, a trap, a deletion), and
        // says that one; `delegation_required` is about a live record only.
        //
        // And about one not yet bound. Delegations reach a record once, when it is created
        // (`record_of`), so a record created without one is refused before its claim binds.
        // Once bound (`expires_at` set), an absent credential is one that reached the record
        // and expired there: its envelope expires no later than the claim's creation plus its
        // TTL (ADR-0043 decision 4), at or a little before the deadline, which counts from
        // the bind, and the session sweep deletes it then (found live, 2026-12-04). That is
        // the claim's deadline coming, not a credential that never arrived.
        if !record.is_live(Timestamp::now()) || record.expires_at.is_some() {
            return None;
        }
        let namespace = sb.namespace().unwrap_or_default();
        sb.spec
            .audiences
            .iter()
            .find(|a| self.cfg.is_delegated(a, &namespace) && !record.delegations.contains_key(*a))
            .cloned()
    }

    /// A parked session the sandbox will never consume (refused, or going away).
    async fn drop_session(&self, sb: &AgentSandbox) -> Result<(), WatchError> {
        if let Some(uid) = sandbox_uid_of(sb) {
            self.reconciler.store.delete_session(uid).await?;
        }
        Ok(())
    }

    /// ADR-0079 decision 7, on a sandbox being deleted whose claim a trap ended: the hold in
    /// force (or one decided now, as [`Self::fail_tripped`] would) keeps the claim until its
    /// `until`, and the pass comes back then. `None` when nothing is held: the deletion goes on.
    async fn held_through_deletion(
        &self,
        sb: &AgentSandbox,
        claim: &VirtualMachineClaim,
        uid: Uuid,
    ) -> Result<Option<Action>, WatchError> {
        let record = match self.reconciler.store.get_claim(uid).await {
            Ok(rec) if rec.tripped.is_some() && rec.sandbox_uid == sandbox_uid_of(sb) => rec,
            Ok(_) | Err(StoreError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let current = sb.status.clone().unwrap_or_default();
        let now = Timestamp::now();
        // A hold still waiting for a gateway's confirmed cut (ADR-0102 decision 2) is no hold:
        // a sandbox being deleted then goes, towards destruction.
        let Hold::Held(q) = self.held(sb, claim, &record, &current, now).await? else {
            if let Some(q) = current
                .quarantine
                .as_ref()
                .filter(|_| held_now(&current.conditions))
            {
                let mut status = current.clone();
                status.conditions =
                    hold_condition(status.conditions, q, false, sb.metadata.generation);
                self.mirror(sb, status).await?;
                Self::hold_ended(sb, q);
            }
            return Ok(None);
        };
        if current.quarantine.as_ref() == Some(&q) {
            tracing::debug!(sandbox = %sb.name_any(), claim_uid = %uid, until = %q.until, "sandbox deleting while held: the claim stays until the hold ends (ADR-0079 decision 7)");
        } else {
            tracing::warn!(sandbox = %sb.name_any(), namespace = %sb.namespace().unwrap_or_default(), claim_uid = %uid, until = %q.until, "sandbox deleting while held: the claim stays until the hold ends (ADR-0079 decision 7)");
        }
        self.keep_held(&record, &q, now).await.map(Some)
    }

    /// On a sandbox being deleted, once its record is released: the status stops saying it is
    /// bound and ready. It stays on the object for the retention window (ADR-0034 decision 4),
    /// so a reader there (`kubectl`, `GET /v1/claims/{name}`) sees `Releasing`, not ready. A
    /// sandbox already `Failed` (refused, tripped, held) keeps its phase and reason.
    async fn mirror_released(&self, sb: &AgentSandbox) -> Result<(), WatchError> {
        let current = sb.status.clone().unwrap_or_default();
        let phase = if current.phase == SandboxPhase::Failed {
            SandboxPhase::Failed
        } else {
            SandboxPhase::Releasing
        };
        self.mirror(
            sb,
            AgentSandboxStatus {
                phase,
                entry_set: false,
                ready: false,
                ..current
            },
        )
        .await
    }

    /// Decision 10, on a sandbox being deleted: release the record (entry first), delete
    /// the claim, and drop the finalizer only on a pass that finds no claim.
    async fn finalize_sandbox(&self, sb: &AgentSandbox) -> Result<Action, WatchError> {
        let name = sb.name_any();
        let namespace = sb.namespace().unwrap_or_default();
        if !sb.finalizers().iter().any(|f| f == FINALIZER) {
            return Ok(Action::await_change());
        }
        match self.claims.get_claim(&namespace, &name).await? {
            Some(claim) if owned_by(&claim, sb) => {
                if let Some(uid) = claim_uid_of(&claim) {
                    self.reconciler
                        .release(uid, Release::new("sandbox_deleted", "reconciler"))
                        .await?;
                    // As in `fail_tripped`: a hold is read, and ended, as written.
                    let fresh = self.as_written(sb).await?;
                    let sb = fresh.as_ref().unwrap_or(sb);
                    self.mirror_released(sb).await?;
                    // ADR-0079 decision 7: the owner's delete does not shorten a hold; the
                    // finalizer keeps the claim, and the sandbox stays Terminating, until it ends.
                    if let Some(held) =
                        Box::pin(self.held_through_deletion(sb, &claim, uid)).await?
                    {
                        return Ok(held);
                    }
                }
                if claim.metadata.deletion_timestamp.is_none() {
                    self.claims.delete_claim(&namespace, &name).await?;
                    tracing::info!(sandbox = %name, %namespace, "sandbox deleting: record released, claim deleted");
                }
                // The claim's own deletion event comes back through `owns`; this covers a
                // claim held by banlieue's finalizer while the member is destroyed.
                Ok(Action::requeue(self.cfg.requeue))
            }
            Some(_) | None => {
                // Nothing of ours remains, or a claim we never owned. A record written for
                // a claim that banlieue already deleted is released here, when it is this
                // sandbox's own; idempotent.
                if let Some(uid) = sb
                    .status
                    .as_ref()
                    .and_then(|s| s.claim_uid.as_deref())
                    .and_then(|u| Uuid::parse_str(u).ok())
                {
                    // The status is not proof of whose claim that is: the store finds a
                    // record by claim UID wherever its sandbox lives, so a status naming
                    // another sandbox's claim would release that one. Only a record
                    // written for this very sandbox is released here.
                    let own = sandbox_uid_of(sb);
                    match self.reconciler.store.get_claim(uid).await {
                        Ok(rec) if own.is_some() && rec.sandbox_uid == own => {
                            self.reconciler
                                .release(uid, Release::new("sandbox_deleted", "reconciler"))
                                .await?;
                        }
                        Ok(_) => {
                            tracing::warn!(sandbox = %name, %namespace, claim_uid = %uid, "sandbox status names a claim whose record is another sandbox's; not released");
                        }
                        Err(StoreError::NotFound(_)) => {}
                        Err(e) => return Err(e.into()),
                    }
                    // ADR-0034 decision 4: a sandbox that had a record keeps its finalizer
                    // for the retention window; the store's sweep releases it, with the
                    // audit line. One that was never bound goes now.
                    if crate::kubestore::record_status_of(sb).is_some() {
                        self.mirror_released(sb).await?;
                        tracing::info!(sandbox = %name, %namespace, "sandbox released; held for the retention window");
                        return Ok(Action::await_change());
                    }
                }
                self.drop_session(sb).await?;
                self.claims.set_sandbox_finalizer(sb, false).await?;
                tracing::info!(sandbox = %name, %namespace, "sandbox released");
                Ok(Action::await_change())
            }
        }
    }
}

/// Why the user API could not act on a sandbox.
#[derive(Debug, thiserror::Error)]
pub enum FrontDoorError {
    /// A sandbox of that name already exists.
    #[error("conflict: {0}")]
    Conflict(String),
    /// Admission or RBAC refused the request.
    #[error("denied: {0}")]
    Denied(String),
    /// The request was malformed for the API server (schema).
    #[error("invalid: {0}")]
    Invalid(String),
    /// Anything else.
    #[error("kubernetes api: {0}")]
    Api(String),
}

/// What `POST/GET/DELETE /v1/claims` does to `AgentSandbox` resources (decision 4),
/// behind a trait so the handlers are tested without a cluster.
#[async_trait]
pub trait SandboxFrontDoor: Send + Sync + 'static {
    /// Create; a name in use is a conflict.
    async fn create(&self, sandbox: AgentSandbox) -> Result<AgentSandbox, FrontDoorError>;
    /// Fetch one, if it exists.
    async fn get(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<AgentSandbox>, FrontDoorError>;
    /// Delete; the finalizer does the rest. One already gone is success.
    async fn delete(&self, namespace: &str, name: &str) -> Result<(), FrontDoorError>;
    /// Remove [`PARK_PENDING_ANNOTATION`] once the session and delegations are parked, so the
    /// reconciler may write the record. One already gone, or a sandbox already gone, is success.
    async fn clear_park_pending(&self, namespace: &str, name: &str) -> Result<(), FrontDoorError>;
    /// Why a new claim is refused now, if it is (ADR-0099 decision 3): the watcher's Lease has
    /// gone unrenewed past the configured threshold, so nothing would bind it. `None` by
    /// default and for a front door that watches no Lease.
    fn refuse_new_claims(&self) -> Option<String> {
        None
    }
    /// How many sandboxes of `issuer` and `subject` hold or wait for a claim, in every
    /// namespace (ADR-0100 decision 9), from a cache: no request to the API server. `None`
    /// while the cache has not listed once; the reconciler's own count then decides alone.
    fn live_of(&self, issuer: &str, subject: &str) -> Option<usize>;
}

/// The real thing, as the broker `ServiceAccount`.
pub struct KubeSandboxes {
    client: Client,
    /// What this replica last read of the watcher's Lease, and how long it may go unrenewed
    /// before new claims are refused (ADR-0099 decision 3). `None`: never refused.
    stale_lease: Option<(Arc<crate::lease::LeaseObserved>, std::time::Duration)>,
    /// The live sandboxes per subject (ADR-0100), when this replica runs the index.
    subjects: Option<Arc<crate::subjectindex::SubjectIndex>>,
}

impl KubeSandboxes {
    /// Over this client.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            stale_lease: None,
            subjects: None,
        }
    }

    /// Refuse new claims once the Lease `observed` reads has gone unrenewed for `after`
    /// (ADR-0099 decision 3).
    #[must_use]
    pub fn with_stale_lease_refusal(
        mut self,
        observed: Arc<crate::lease::LeaseObserved>,
        after: std::time::Duration,
    ) -> Self {
        self.stale_lease = Some((observed, after));
        self
    }

    /// Counting a subject's live sandboxes from `index` (ADR-0100), which the caller runs
    /// ([`crate::subjectindex::run`]). Without it, [`SandboxFrontDoor::live_of`] answers
    /// `None`.
    #[must_use]
    pub fn with_subject_index(mut self, index: Arc<crate::subjectindex::SubjectIndex>) -> Self {
        self.subjects = Some(index);
        self
    }

    fn api(&self, namespace: &str) -> Api<AgentSandbox> {
        Api::namespaced(self.client.clone(), namespace)
    }

    /// ADR-0072 decision 5: prove that the subject admission policy reserves
    /// [`FRONT_DOOR_ANNOTATION`] before the broker relies on it. One server-side dry run of a
    /// sandbox in `namespace` (the broker's home) carrying the annotation with a value that is
    /// not [`FRONT_DOOR_API`], which the policy must refuse by its validation 3. Nothing is
    /// persisted.
    ///
    /// # Errors
    /// [`FrontDoorCheckError`]: admitted, refused by something else, or not answered.
    pub async fn self_check(&self, namespace: &str) -> Result<(), FrontDoorCheckError> {
        let probe = front_door_probe(namespace);
        let name = probe.name_any();
        let dry_run = PostParams {
            dry_run: true,
            field_manager: None,
        };
        judge_front_door_check(&name, self.api(namespace).create(&dry_run, &probe).await)?;
        tracing::info!(
            name,
            %namespace,
            policy = SUBJECT_POLICY,
            "sandboxes: the admission policy refused a dry-run sandbox carrying a forged mediatore.io/front-door (self-check passed, ADR-0072)"
        );
        Ok(())
    }

    /// ADR-0095 decision 1: prove that the status admission policy is bound and can read its
    /// parameter before the broker takes a sandbox's status as its own record (ADR-0034). One
    /// server-side dry run of a sandbox in `namespace` (the broker's home) carrying
    /// [`SELFCHECK_ANNOTATION`], which that policy's second validation refuses from anyone. A
    /// status write needs a sandbox to write to, so the probe is a create. Nothing is
    /// persisted.
    ///
    /// # Errors
    /// [`StatusCheckError`]: admitted, refused by something else, or not answered.
    pub async fn status_self_check(&self, namespace: &str) -> Result<(), StatusCheckError> {
        let probe = status_probe(namespace);
        let name = probe.name_any();
        let dry_run = PostParams {
            dry_run: true,
            field_manager: None,
        };
        judge_status_check(&name, self.api(namespace).create(&dry_run, &probe).await)?;
        tracing::info!(
            name,
            %namespace,
            policy = STATUS_POLICY,
            "sandboxes: the status admission policy refused a dry-run sandbox carrying its probe annotation (self-check passed, ADR-0095)"
        );
        Ok(())
    }

    /// Both self-checks of the policies on `AgentSandbox` (ADR-0072 decision 5, ADR-0095
    /// decision 1), in `namespace` (the broker's home): the subject policy, which also holds
    /// the broker's finalizer and labels, and the status policy.
    ///
    /// # Errors
    /// The first that fails.
    pub async fn prove_admission(&self, namespace: &str) -> Result<(), SandboxAdmissionError> {
        self.self_check(namespace).await?;
        self.status_self_check(namespace).await?;
        Ok(())
    }
}

/// The subject admission policy (`deploy/base/admission/agentsandbox-subject.yaml`).
pub const SUBJECT_POLICY: &str = "mediatore-agentsandbox-subject";

/// The `ConfigMap` the subject policy's binding takes its parameter from, in the broker's home
/// namespace (`deploy/base/admission/agentsandbox-subject.yaml`).
pub const SUBJECT_POLICY_PARAMS: &str = "mediatore-agentsandbox-subject-policy";

/// The key of [`SUBJECT_POLICY_PARAMS`] holding the per-issuer username prefixes.
pub const ISSUER_PREFIXES_KEY: &str = "issuerPrefixes";

/// Why the broker does not start with two or more declarative issuers (ADR-0113 decision 2).
/// Each names what to change in [`SUBJECT_POLICY_PARAMS`].
#[derive(Debug, thiserror::Error)]
pub enum IssuerPrefixesError {
    /// The `ConfigMap` could not be read: missing, refused or unanswered.
    #[error(
        "the ConfigMap mediatore-agentsandbox-subject-policy could not be read, so issuerPrefixes cannot be checked: {0}"
    )]
    Unreadable(String),
    /// The `ConfigMap` has no `issuerPrefixes` key.
    #[error(
        "the ConfigMap mediatore-agentsandbox-subject-policy has no key issuerPrefixes: with two or more declarative issuers, add one `<issuer> <prefix>` line for each"
    )]
    Missing,
    /// `issuerPrefixes` has no line that is not blank.
    #[error(
        "issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy is empty: with two or more declarative issuers every hand-created sandbox would be checked against one usernamePrefix whatever issuer it names; add one `<issuer> <prefix>` line for each declared issuer"
    )]
    Empty,
    /// A line that is not exactly two words.
    #[error(
        "issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy, non-blank line {line}, is not exactly `<issuer> <prefix>` (words separated by spaces): {text:?}"
    )]
    NotAPair {
        /// Its position among the non-blank lines, from 1.
        line: usize,
        /// The line as written.
        text: String,
    },
    /// An issuer on two lines.
    #[error(
        "issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy lists the issuer {0} twice"
    )]
    IssuerTwice(String),
    /// A prefix equal to another or the start of another.
    #[error(
        "issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy cannot tell its issuers apart: the prefix {prefix:?} is the start of {other:?}"
    )]
    PrefixOverlap {
        /// The shorter (or equal) prefix.
        prefix: String,
        /// The prefix it starts.
        other: String,
    },
    /// A declared issuer with no line.
    #[error(
        "the declarative issuer {0} (sandboxes.declarative_issuers) has no line in issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy: add `{0} <prefix>`"
    )]
    NotListed(String),
}

/// ADR-0113 decision 2: whether `issuer_prefixes` (the value of [`ISSUER_PREFIXES_KEY`], or
/// `None` for a missing key) tells every issuer of `declared` apart, parsed as the subject
/// policy parses it: a line that is not blank counts, its words are split on spaces with the
/// empty ones dropped; every line is a pair, no issuer is listed twice, no prefix is the start
/// of another (or equal to it), and every declared issuer has a line. An issuer listed but
/// not declared is allowed. Returns the number of lines.
///
/// # Errors
/// [`IssuerPrefixesError`], naming the first problem found.
pub fn check_issuer_prefixes(
    declared: &[String],
    issuer_prefixes: Option<&str>,
) -> Result<usize, IssuerPrefixesError> {
    let text = issuer_prefixes.ok_or(IssuerPrefixesError::Missing)?;
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for (n, line) in text
        .split('\n')
        .filter(|l| !l.trim().is_empty())
        .enumerate()
    {
        let words: Vec<&str> = line.trim().split(' ').filter(|w| !w.is_empty()).collect();
        let [issuer, prefix] = words[..] else {
            return Err(IssuerPrefixesError::NotAPair {
                line: n + 1,
                text: line.to_owned(),
            });
        };
        pairs.push((issuer, prefix));
    }
    if pairs.is_empty() {
        return Err(IssuerPrefixesError::Empty);
    }
    for (i, (issuer, prefix)) in pairs.iter().enumerate() {
        if pairs[..i].iter().any(|(other, _)| other == issuer) {
            return Err(IssuerPrefixesError::IssuerTwice((*issuer).to_owned()));
        }
        if let Some((_, other)) = pairs
            .iter()
            .enumerate()
            .find(|(j, (_, other))| *j != i && other.starts_with(prefix))
            .map(|(_, pair)| pair)
        {
            return Err(IssuerPrefixesError::PrefixOverlap {
                prefix: (*prefix).to_owned(),
                other: (*other).to_owned(),
            });
        }
    }
    if let Some(missing) = declared
        .iter()
        .find(|d| !pairs.iter().any(|(issuer, _)| issuer == d))
    {
        return Err(IssuerPrefixesError::NotListed(missing.clone()));
    }
    Ok(pairs.len())
}

/// ADR-0113 decisions 1 and 2: with two or more declarative issuers, read
/// [`SUBJECT_POLICY_PARAMS`] in `namespace` (the broker's home) and check its
/// [`ISSUER_PREFIXES_KEY`] against them. With fewer, nothing is read.
///
/// # Errors
/// [`IssuerPrefixesError`]: unreadable, or a list that does not tell the issuers apart.
pub async fn prove_issuer_prefixes(
    client: &Client,
    namespace: &str,
    declared: &[String],
) -> Result<(), IssuerPrefixesError> {
    if declared.len() < 2 {
        return Ok(());
    }
    let cm = Api::<k8s_openapi::api::core::v1::ConfigMap>::namespaced(client.clone(), namespace)
        .get(SUBJECT_POLICY_PARAMS)
        .await
        .map_err(|e| IssuerPrefixesError::Unreadable(e.to_string()))?;
    let lines = check_issuer_prefixes(
        declared,
        cm.data
            .as_ref()
            .and_then(|d| d.get(ISSUER_PREFIXES_KEY))
            .map(String::as_str),
    )?;
    tracing::info!(
        declarative_issuers = %declared.join(", "),
        lines,
        %namespace,
        "sandboxes: issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy gives each declarative issuer a prefix of its own (ADR-0113)"
    );
    Ok(())
}

/// A fragment of validation 3's message in that policy: the refusal that proves the mark is
/// guarded. Kept equal to the policy's text by a unit test.
pub const FRONT_DOOR_POLICY_MESSAGE: &str =
    "the annotation mediatore.io/front-door is the broker's own";

/// Names of the self-check's dry-run sandboxes, never a name `POST /v1/claims` gives.
const FRONT_DOOR_PROBE_PREFIX: &str = "mediatore-selfcheck-";

/// The value the probe carries: anything but [`FRONT_DOOR_API`].
const FRONT_DOOR_PROBE_VALUE: &str = "selfcheck";

/// The status admission policy (`deploy/base/admission/agentsandbox-status.yaml`).
pub const STATUS_POLICY: &str = "mediatore-agentsandbox-status";

/// The annotation of the status self-check's probe (ADR-0095 decision 1): the status policy
/// refuses a sandbox carrying it, from anyone.
pub const SELFCHECK_ANNOTATION: &str = "mediatore.io/selfcheck";

/// A fragment of the message of the status policy's second validation: the refusal that
/// proves the policy is in force. Kept equal to the policy's text by a unit test.
pub const STATUS_POLICY_MESSAGE: &str =
    "the annotation mediatore.io/selfcheck marks the broker's probe of the status admission policy";

/// A sandbox the status policy must refuse for its probe annotation alone, and that the
/// subject policy admits from the broker: schema-valid, no [`FRONT_DOOR_ANNOTATION`], none of
/// the broker's labels.
fn status_probe(namespace: &str) -> AgentSandbox {
    let mut sb = front_door_probe(namespace);
    sb.metadata.annotations = Some(BTreeMap::from([(
        SELFCHECK_ANNOTATION.to_owned(),
        "status".to_owned(),
    )]));
    sb
}

/// A sandbox the subject policy must refuse for its mark alone: schema-valid (the CRD's own
/// validation runs before admission), carrying [`FRONT_DOOR_ANNOTATION`] with a value that is
/// not [`FRONT_DOOR_API`].
fn front_door_probe(namespace: &str) -> AgentSandbox {
    let mut sb = AgentSandbox::new(
        &format!(
            "{FRONT_DOOR_PROBE_PREFIX}{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ),
        AgentSandboxSpec {
            subject: SandboxSubject {
                issuer: "https://selfcheck.invalid".into(),
                id: "mediatore-selfcheck".into(),
                display: None,
            },
            pool_ref: Some(LocalObjectReference {
                name: "mediatore-selfcheck".into(),
            }),
            pool_selector: None,
            selection: None,
            ttl_seconds: 60,
            audiences: vec![],
            workload: SandboxWorkload {
                image: "registry.invalid/selfcheck:0".into(),
                args: vec![],
                restart: None,
                logs: false,
            },
            policy_ref: None,
        },
    );
    sb.metadata.namespace = Some(namespace.to_owned());
    sb.metadata.annotations = Some(BTreeMap::from([(
        FRONT_DOOR_ANNOTATION.to_owned(),
        FRONT_DOOR_PROBE_VALUE.to_owned(),
    )]));
    sb
}

/// Why the front-door self-check failed: the broker does not serve (ADR-0072 decision 5).
#[derive(Debug, thiserror::Error)]
pub enum FrontDoorCheckError {
    /// The dry run was admitted: the policy is absent, unbound or older than ADR-0072.
    #[error(
        "the subject admission policy does not reserve the annotation mediatore.io/front-door: the API server admitted a dry-run AgentSandbox {0} carrying a forged one. Apply deploy/base/admission/agentsandbox-subject.yaml from this release before the broker starts"
    )]
    Admitted(String),
    /// The policy refused, but could not evaluate (its parameter is missing or incomplete).
    #[error(
        "the subject admission policy is bound but cannot be evaluated, so it proves nothing about mediatore.io/front-door: restore the ConfigMap mediatore-agentsandbox-subject-policy with its key `broker`. The API server said: {0}"
    )]
    Parameter(String),
    /// Refused, and not by validation 3 of the policy (RBAC, the schema, another plugin, an
    /// older policy that refuses for another reason).
    #[error(
        "the dry-run AgentSandbox carrying a forged mediatore.io/front-door was refused, but not by the subject admission policy's rule for it (HTTP {code}), which proves nothing about it: {message}"
    )]
    Refused {
        /// The HTTP status code of the answer.
        code: u16,
        /// The API server's message.
        message: String,
    },
    /// No answer from the API server.
    #[error("the API server did not answer the front-door self-check: {0}")]
    Unreachable(String),
}

/// Why the status self-check failed: the broker does not serve (ADR-0095 decision 1).
#[derive(Debug, thiserror::Error)]
pub enum StatusCheckError {
    /// The dry run was admitted: the status policy is absent, unbound or older than ADR-0095.
    #[error(
        "the status admission policy is not in force: the API server admitted a dry-run AgentSandbox {0} carrying its probe annotation mediatore.io/selfcheck, so nothing holds an AgentSandbox's status to the broker. Apply deploy/base/admission/agentsandbox-status.yaml from this release (policy and binding) before the broker starts"
    )]
    Admitted(String),
    /// The policy refused, but could not evaluate (its parameter is missing or incomplete).
    #[error(
        "the status admission policy is bound but cannot be evaluated: restore the ConfigMap mediatore-agentsandbox-subject-policy with its key `broker`. The API server said: {0}"
    )]
    Parameter(String),
    /// Refused, and not by the status policy's probe rule.
    #[error(
        "the dry-run AgentSandbox carrying mediatore.io/selfcheck was refused, but not by the status admission policy's rule for it (HTTP {code}), which proves nothing about it: {message}"
    )]
    Refused {
        /// The HTTP status code of the answer.
        code: u16,
        /// The API server's message.
        message: String,
    },
    /// No answer from the API server.
    #[error("the API server did not answer the status admission self-check: {0}")]
    Unreachable(String),
}

/// Why one of the self-checks of the policies on `AgentSandbox` failed.
#[derive(Debug, thiserror::Error)]
pub enum SandboxAdmissionError {
    /// The subject policy's (ADR-0072 decision 5).
    #[error(transparent)]
    FrontDoor(#[from] FrontDoorCheckError),
    /// The status policy's (ADR-0095 decision 1).
    #[error(transparent)]
    Status(#[from] StatusCheckError),
    /// The claims API has no way to ask (a fake, or a test double that does not say). The
    /// default, so a new implementation fails closed.
    #[error("this claims API cannot run the sandbox admission self-checks")]
    Unsupported,
}

/// What a dry-run probe's answer says about one policy.
enum ProbeAnswer {
    Proven,
    Admitted,
    Parameter(String),
    Refused { code: u16, message: String },
    Unreachable(String),
}

/// Read the API server's answer to a dry-run probe of `policy`. Only a refusal by `policy`
/// whose message contains `needle` is proof; a refusal by the same policy that could not
/// evaluate is not, nor is anything else.
fn judge_probe(
    answer: Result<AgentSandbox, kube::Error>,
    policy: &str,
    needle: &str,
) -> ProbeAnswer {
    let status = match answer {
        Ok(_) => return ProbeAnswer::Admitted,
        Err(kube::Error::Api(status)) => status,
        Err(e) => return ProbeAnswer::Unreachable(e.to_string()),
    };
    let by_the_policy = matches!(status.code, 403 | 422)
        && status
            .message
            .contains(&format!("ValidatingAdmissionPolicy '{policy}'"));
    if by_the_policy
        && ["failed to configure binding", "resulted in error"]
            .iter()
            .any(|n| status.message.contains(n))
    {
        return ProbeAnswer::Parameter(status.message.clone());
    }
    if by_the_policy && status.message.contains(needle) {
        return ProbeAnswer::Proven;
    }
    ProbeAnswer::Refused {
        code: status.code,
        message: status.message.clone(),
    }
}

/// Read the API server's answer to the front-door self-check (ADR-0072 decision 5). Only a
/// refusal by the subject policy whose message is validation 3's is proof; a refusal by the
/// same policy that could not evaluate is not, nor is anything else.
///
/// # Errors
/// The [`FrontDoorCheckError`] that says which.
pub fn judge_front_door_check(
    name: &str,
    answer: Result<AgentSandbox, kube::Error>,
) -> Result<(), FrontDoorCheckError> {
    match judge_probe(answer, SUBJECT_POLICY, FRONT_DOOR_POLICY_MESSAGE) {
        ProbeAnswer::Proven => Ok(()),
        ProbeAnswer::Admitted => Err(FrontDoorCheckError::Admitted(name.to_owned())),
        ProbeAnswer::Parameter(m) => Err(FrontDoorCheckError::Parameter(m)),
        ProbeAnswer::Refused { code, message } => {
            Err(FrontDoorCheckError::Refused { code, message })
        }
        ProbeAnswer::Unreachable(m) => Err(FrontDoorCheckError::Unreachable(m)),
    }
}

/// Read the API server's answer to the status self-check (ADR-0095 decision 1). Only a
/// refusal by the status policy whose message is its probe rule's is proof.
///
/// # Errors
/// The [`StatusCheckError`] that says which.
pub fn judge_status_check(
    name: &str,
    answer: Result<AgentSandbox, kube::Error>,
) -> Result<(), StatusCheckError> {
    match judge_probe(answer, STATUS_POLICY, STATUS_POLICY_MESSAGE) {
        ProbeAnswer::Proven => Ok(()),
        ProbeAnswer::Admitted => Err(StatusCheckError::Admitted(name.to_owned())),
        ProbeAnswer::Parameter(m) => Err(StatusCheckError::Parameter(m)),
        ProbeAnswer::Refused { code, message } => Err(StatusCheckError::Refused { code, message }),
        ProbeAnswer::Unreachable(m) => Err(StatusCheckError::Unreachable(m)),
    }
}

fn front_door_error(e: kube::Error) -> FrontDoorError {
    match e {
        kube::Error::Api(ref a) if a.code == 409 => FrontDoorError::Conflict(a.message.clone()),
        kube::Error::Api(ref a) if a.code == 403 => FrontDoorError::Denied(a.message.clone()),
        kube::Error::Api(ref a) if a.code == 422 || a.code == 400 => {
            FrontDoorError::Invalid(a.message.clone())
        }
        other => FrontDoorError::Api(other.to_string()),
    }
}

#[async_trait]
impl SandboxFrontDoor for KubeSandboxes {
    async fn create(&self, sandbox: AgentSandbox) -> Result<AgentSandbox, FrontDoorError> {
        let namespace = sandbox.namespace().unwrap_or_default();
        self.api(&namespace)
            .create(&PostParams::default(), &sandbox)
            .await
            .map_err(front_door_error)
    }

    async fn get(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<AgentSandbox>, FrontDoorError> {
        self.api(namespace)
            .get_opt(name)
            .await
            .map_err(front_door_error)
    }

    async fn delete(&self, namespace: &str, name: &str) -> Result<(), FrontDoorError> {
        match self
            .api(namespace)
            .delete(name, &DeleteParams::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
            Err(e) => Err(front_door_error(e)),
        }
    }

    async fn clear_park_pending(&self, namespace: &str, name: &str) -> Result<(), FrontDoorError> {
        // A merge patch with null removes the key and leaves every other annotation alone.
        let patch = serde_json::json!({
            "metadata": { "annotations": { PARK_PENDING_ANNOTATION: null } }
        });
        match self
            .api(namespace)
            .patch(name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
            Err(e) => Err(front_door_error(e)),
        }
    }

    fn refuse_new_claims(&self) -> Option<String> {
        let (observed, after) = self.stale_lease.as_ref()?;
        stale_lease_refusal(observed, *after, jiff::Timestamp::now())
    }

    fn live_of(&self, issuer: &str, subject: &str) -> Option<usize> {
        self.subjects.as_ref()?.live_of(issuer, subject)
    }
}

/// The `status.reason` of a sandbox refused because its subject is blocked (ADR-0099 decision 4).
#[must_use]
pub fn subject_blocked_reason(block: &mediatore_store::SubjectBlock) -> String {
    format!(
        "subject_blocked: the subject is blocked by an operator until {}",
        block.expires_at
    )
}

/// Why a new claim is refused at `now` (ADR-0099 decision 3): the Lease `observed` reads has
/// gone unrenewed for `after` or longer. `None` while it is renewed in time.
#[must_use]
pub fn stale_lease_refusal(
    observed: &crate::lease::LeaseObserved,
    after: std::time::Duration,
    now: jiff::Timestamp,
) -> Option<String> {
    let age = observed.renewal_age(now);
    (age >= after).then(|| {
        format!(
            "no replica has renewed the watcher's Lease for {} s, so nothing would bind a new claim; ask again once one does",
            age.as_secs()
        )
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mediatore_spire::claim_entry_name;
    use mediatore_store::ClaimStore;
    use mediatore_testkit::ek::{RSA_EK_HASH, RSA_EK_PEM};
    use serde_json::json;

    use super::*;
    use crate::Reconciler;
    use crate::fakes::{FakeClaims, Rig, node, rig, rig_with};
    use crate::policy::{BundleCache, BundleReflector, Outcome};
    use crate::shadow::Audience;
    use crate::watch::WatcherConfig;

    const ISSUER: &str = "https://issuer.example.com";
    const SB_UID: &str = "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f";

    fn cfg() -> WatcherConfig {
        WatcherConfig {
            requeue: Duration::from_millis(5),
            audiences: vec![Audience::named("api.example")],
            issuers: vec![ISSUER.into()],
            // One issuer and the key not written: that issuer (ADR-0072 decision 4).
            declarative_issuers: vec![ISSUER.into()],
            ..WatcherConfig::default()
        }
    }

    /// The broker configured for `internal-git` exactly as the conformance bundle allows
    /// it, beside the test's own `api.example`.
    fn cfg_with_git() -> WatcherConfig {
        WatcherConfig {
            audiences: vec![
                Audience::named("api.example"),
                Audience {
                    name: "internal-git".into(),
                    max_ttl: 300,
                    egress: vec!["git.foo.io:443".parse().unwrap()],
                    rules: vec![mediatore_proto::EndpointRule {
                        method: "GET".into(),
                        path: "/repos/**".into(),
                    }],
                },
            ],
            ..cfg()
        }
    }

    fn conformant(sb: &AgentSandbox) -> &Condition {
        sb.status
            .as_ref()
            .and_then(|s| s.conditions.iter().find(|c| c.type_ == POLICY_CONFORMANT))
            .expect("a PolicyConformant condition")
    }

    fn sandbox(finalized: bool, deleting: bool) -> AgentSandbox {
        let mut sb = AgentSandbox::new(
            "sb-1",
            AgentSandboxSpec {
                subject: SandboxSubject {
                    issuer: ISSUER.into(),
                    id: "octocat".into(),
                    display: Some("The Octocat".into()),
                },
                pool_ref: Some(LocalObjectReference {
                    name: "pool".into(),
                }),
                pool_selector: None,
                selection: None,
                ttl_seconds: 600,
                audiences: vec!["api.example".into()],
                workload: SandboxWorkload {
                    image: "ghcr.io/example/workload:1".into(),
                    args: vec!["sh".into()],
                    restart: None,
                    logs: false,
                },
                policy_ref: None,
            },
        );
        sb.metadata.namespace = Some("sandboxes".into());
        sb.metadata.uid = Some(SB_UID.into());
        sb.metadata.generation = Some(1);
        if finalized {
            sb.metadata.finalizers = Some(vec![FINALIZER.into()]);
        }
        if deleting {
            sb.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        }
        sb
    }

    /// A pass with nothing to do now: it waits for a change, or, for a `Pending` claim, for its
    /// pending timeout (ADR-0100), a wake minutes away and never the short settling requeue.
    fn waits(action: &Action) -> bool {
        if *action == Action::await_change() {
            return true;
        }
        format!("{action:?}")
            .strip_prefix("Action { requeue_after: Some(")
            .and_then(|rest| rest.split('s').next())
            .and_then(|secs| secs.parse::<f64>().ok())
            .is_some_and(|secs| secs > 60.0)
    }

    /// Drive the sandbox through the fake until it is stable: the finalizer pass, then the
    /// claim-and-record pass. Returns the object as the fake now holds it.
    async fn settle(r: &Rig, sb: &AgentSandbox) -> AgentSandbox {
        r.claims.put_sandbox(sb.clone());
        let mut cur = sb.clone();
        for _ in 0..4 {
            r.watcher.reconcile_sandbox(&cur).await.unwrap();
            let next = r
                .claims
                .sandbox("sandboxes", "sb-1")
                .unwrap_or_else(|| cur.clone());
            if next == cur {
                break;
            }
            cur = next;
        }
        cur
    }

    fn parked_session() -> mediatore_store::SessionRecord {
        mediatore_store::SessionRecord {
            sandbox_uid: Uuid::parse_str(SB_UID).unwrap(),
            subject: Subject {
                issuer: ISSUER.into(),
                id: "octocat".into(),
                display: None,
            },
            issuer: ISSUER.into(),
            refresh: mediatore_store::Sealed {
                key_id: "k".into(),
                nonce: vec![0; 12],
                ciphertext: vec![1, 2, 3],
                format: mediatore_store::seal::FORMAT_SLOT,
            },
            created_at: Timestamp::now(),
            audience: None,
            expires_at: None,
        }
    }

    #[tokio::test]
    async fn a_parked_session_follows_the_claim_into_the_record_once() {
        let r = rig(cfg());
        r.store.put_session(parked_session()).await.unwrap();
        settle(&r, &sandbox(false, false)).await;
        let claim = r.claims.claim("sandboxes", "sb-1").expect("claim created");
        let uid = claim_uid_of(&claim).unwrap();
        let rec = r.store.get_claim(uid).await.unwrap();
        assert_eq!(rec.sandbox_uid, Some(Uuid::parse_str(SB_UID).unwrap()));
        assert_eq!(rec.refresh, Some(parked_session().refresh));
        assert_eq!(rec.seal_binding(), Uuid::parse_str(SB_UID).unwrap());
        assert!(
            r.store
                .take_session(Uuid::parse_str(SB_UID).unwrap())
                .await
                .unwrap()
                .is_none(),
            "taken once"
        );
    }

    #[tokio::test]
    async fn a_refused_or_deleted_sandbox_drops_its_parked_session() {
        let sb_uid = Uuid::parse_str(SB_UID).unwrap();
        let r = rig(WatcherConfig {
            audiences: vec![],
            ..cfg()
        });
        r.store.put_session(parked_session()).await.unwrap();
        let cur = settle(&r, &sandbox(false, false)).await;
        assert_eq!(cur.status.unwrap().phase, SandboxPhase::Failed);
        assert!(r.store.take_session(sb_uid).await.unwrap().is_none());

        let r = rig(cfg());
        r.store.put_session(parked_session()).await.unwrap();
        let sb = sandbox(true, true);
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(r.store.take_session(sb_uid).await.unwrap().is_none());
        assert_eq!(
            r.claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .finalizers()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn a_sandbox_whose_delegated_credential_never_reached_its_record_is_failed_and_its_claim_deleted()
     {
        let delegated = || WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        };
        // Nothing parked: the delegation was swept after its hour, or never sent.
        let r = rig(delegated());
        let cur = settle(&r, &sandbox(false, false)).await;
        let status = cur.status.clone().unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert!(
            status
                .reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("delegation_required"),
            "{:?}",
            status.reason
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "the claim is deleted before a member is consumed"
        );
        // Settled: a later pass keeps the refusal and creates no second claim.
        r.watcher.reconcile_sandbox(&cur).await.unwrap();
        let again = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        let status = again.status.unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert!(status.reason.unwrap().starts_with("delegation_required"));
        assert!(r.claims.claim("sandboxes", "sb-1").is_none());

        // The delegation parked: the record takes it and the sandbox goes on.
        let r = rig(delegated());
        r.store
            .put_session(mediatore_store::SessionRecord {
                audience: Some("api.example".into()),
                ..parked_session()
            })
            .await
            .unwrap();
        let cur = settle(&r, &sandbox(false, false)).await;
        assert_ne!(cur.status.unwrap().phase, SandboxPhase::Failed);
        let claim = r.claims.claim("sandboxes", "sb-1").expect("claim created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert!(rec.delegations.contains_key("api.example"));
    }

    /// Found live (2026-11-27): a delegated sandbox reached its deadline while the guest was
    /// still pulling. The release cleared the record's delegations, as every release does
    /// (`MemoryStore` and `KubeStore` alike), and the next sandbox pass took the empty map for
    /// a credential that never arrived: `delegation_required`, and the claim deleted by the
    /// sandbox reconciler. A released record says nothing about a delegation: the sandbox
    /// mirrors its claim to the end and fails as any ended sandbox does.
    #[tokio::test]
    async fn a_delegated_sandbox_released_at_its_deadline_is_not_reported_as_undelegated() {
        let r = rig(WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        });
        r.store
            .put_session(mediatore_store::SessionRecord {
                audience: Some("api.example".into()),
                ..parked_session()
            })
            .await
            .unwrap();
        let (sb, uid) = bound(&r).await;
        assert!(
            r.store
                .get_claim(uid)
                .await
                .unwrap()
                .delegations
                .contains_key("api.example"),
            "the delegation reached the record"
        );

        // The deadline: banlieue moves the claim to Releasing and the claim watcher releases
        // the record first, which takes the delegated credential with it.
        r.claims
            .patch_claim_status("sandboxes", "sb-1", &json!({ "phase": "Releasing" }));
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(rec.revoked_at.is_some() && rec.delegations.is_empty());

        // The sandbox pass that follows sees no credential on a released record.
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let sb = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        let st = sb.status.clone().unwrap();
        assert_eq!(st.phase, SandboxPhase::Releasing, "mirrored, not refused");
        assert!(st.reason.is_none(), "{:?}", st.reason);
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "the claim is banlieue's to destroy at its deadline, not the sandbox reconciler's"
        );

        // banlieue destroys it: the sandbox fails as any ended one does, never as undelegated.
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(st.reason.as_deref(), Some("claim gone"));
    }

    /// Found live (2026-12-04, the hour-long soak): a delegated credential's envelope expires
    /// no later than the claim's creation plus its TTL (ADR-0043 decision 4), so at or a little
    /// before the claim's deadline, which counts from the bind. The session sweep deleted it
    /// while the record was still live, and the next sandbox pass read the gap as a credential
    /// that never arrived: `sandbox refused: its delegated credential is gone`, the claim deleted
    /// by the reconciler, `delegation_required` on the status. A credential that reached the
    /// record and expired there is not a missing one.
    #[tokio::test]
    async fn a_delegation_swept_at_its_expiry_before_the_deadline_is_not_read_as_missing() {
        let r = rig(WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        });
        r.store
            .put_session(mediatore_store::SessionRecord {
                audience: Some("api.example".into()),
                ..parked_session()
            })
            .await
            .unwrap();
        let (sb, uid) = bound(&r).await;
        // Bound with a deadline 30 s away; the credential's envelope expired a second ago.
        let now = Timestamp::now();
        mediatore_store::modify_claim(r.store.as_ref(), uid, |mut rec| {
            rec.expires_at = Some(now + jiff::SignedDuration::from_secs(30));
            for d in rec.delegations.values_mut() {
                d.expires_at = Some(now - jiff::SignedDuration::from_secs(1));
            }
            Some(rec)
        })
        .await
        .unwrap();
        r.store.sweep_sessions(now).await.unwrap();
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(
            rec.revoked_at.is_none() && rec.delegations.is_empty(),
            "the sweep took the expired envelope from a live record, as KubeStore does"
        );
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = current_sb(&r).status.unwrap();
        assert_ne!(st.phase, SandboxPhase::Failed, "{:?}", st.reason);
        assert!(
            !st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("delegation_required"),
            "{:?}",
            st.reason
        );
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "the claim is banlieue's to destroy at its deadline"
        );
    }

    /// A sandbox the front door has marked [`PARK_PENDING_ANNOTATION`], created `age_secs` ago.
    fn marked_sandbox(age_secs: i64) -> AgentSandbox {
        let mut sb = sandbox(false, false);
        sb.metadata.annotations = Some(std::collections::BTreeMap::from([(
            PARK_PENDING_ANNOTATION.to_owned(),
            "true".to_owned(),
        )]));
        sb.metadata.creation_timestamp = Some(Time(
            k8s_openapi::jiff::Timestamp::now() - jiff::SignedDuration::from_secs(age_secs),
        ));
        sb
    }

    /// Found live (2026-12-23, 2 of 7 delegated claims): the front door creates the sandbox and
    /// only then parks its session and delegations, and a pass in between wrote the record
    /// with `delegated=false delegations=0`. A record is written once, so the claim was
    /// refused `delegation_required` although the caller had sent the credential. While the
    /// mark is on the sandbox the reconciler writes no record and refuses nothing.
    #[tokio::test]
    async fn a_sandbox_marked_park_pending_gets_no_record_until_the_mark_is_cleared() {
        let r = rig(WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        });
        let sb = marked_sandbox(2);
        // The front door has created the sandbox and has parked nothing yet.
        let held = settle(&r, &sb).await;
        let claim = r.claims.claim("sandboxes", "sb-1").expect("claim created");
        let uid = claim_uid_of(&claim).unwrap();
        assert!(
            matches!(r.store.get_claim(uid).await, Err(StoreError::NotFound(_))),
            "no record is written while the park is pending"
        );
        assert_ne!(
            held.status.as_ref().map(|s| s.phase),
            Some(SandboxPhase::Failed),
            "{:?}",
            held.status
        );
        assert_eq!(r.claims.deleted(), Vec::<(String, String)>::new());

        // The delegation is parked, then the mark cleared: the record takes it.
        r.store
            .put_session(mediatore_store::SessionRecord {
                audience: Some("api.example".into()),
                ..parked_session()
            })
            .await
            .unwrap();
        let mut cleared = held.clone();
        cleared
            .metadata
            .annotations
            .as_mut()
            .unwrap()
            .remove(PARK_PENDING_ANNOTATION);
        let after = settle(&r, &cleared).await;
        assert_ne!(
            after.status.as_ref().map(|s| s.phase),
            Some(SandboxPhase::Failed),
            "{:?}",
            after.status
        );
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(rec.delegations.contains_key("api.example"));
    }

    /// The mark is a bound, not a promise: a front door that died between creating and
    /// clearing leaves a mark that is read as a park that will not finish. The sandbox is
    /// refused with a reason that says so, no record is written, and the claim is deleted
    /// before it binds a member (fail closed).
    #[tokio::test]
    async fn a_park_pending_mark_past_its_grace_refuses_the_sandbox() {
        let r = rig(WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        });
        let cur = settle(&r, &marked_sandbox(120)).await;
        let st = cur.status.expect("status");
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(
            st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("park_incomplete"),
            "{:?}",
            st.reason
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "the claim is deleted before a member is consumed"
        );
    }

    #[test]
    fn park_state_reads_the_mark_against_the_sandboxs_age() {
        let now = jiff::Timestamp::now();
        assert_eq!(park_state(&sandbox(false, false), now), ParkState::Settled);
        assert_eq!(park_state(&marked_sandbox(2), now), ParkState::Pending);
        assert_eq!(park_state(&marked_sandbox(120), now), ParkState::Overdue);
        let mut no_clock = marked_sandbox(2);
        no_clock.metadata.creation_timestamp = None;
        assert_eq!(park_state(&no_clock, now), ParkState::Overdue);
    }

    /// A claim that ran to its deadline says so (the soak, 2026-12-04): `deadline_reached`
    /// from the pass that finds the deadline passed, kept once banlieue destroyed the claim,
    /// never `claim gone` alone or a credential's absence.
    #[tokio::test]
    async fn a_claim_that_reached_its_deadline_says_deadline_reached() {
        let r = rig(WatcherConfig {
            delegated_audiences: ["api.example".to_owned()].into_iter().collect(),
            ..cfg()
        });
        r.store
            .put_session(mediatore_store::SessionRecord {
                audience: Some("api.example".into()),
                ..parked_session()
            })
            .await
            .unwrap();
        let (sb, uid) = bound(&r).await;
        let deadline = Timestamp::now() - jiff::SignedDuration::from_secs(10);
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "virtualMachineRef": { "name": "member-1" }, "expiresAt": deadline.to_string() }),
        );
        mediatore_store::modify_claim(r.store.as_ref(), uid, |mut rec| {
            rec.expires_at = Some(deadline);
            Some(rec)
        })
        .await
        .unwrap();
        // The sweep takes every envelope of an ended claim before banlieue moves the claim.
        r.store.sweep_sessions(Timestamp::now()).await.unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = current_sb(&r).status.unwrap();
        assert!(
            st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("deadline_reached"),
            "{:?}",
            st.reason
        );
        assert!(!st.ready);
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "not refused: banlieue destroys the claim at its deadline"
        );
        // banlieue destroys it: Failed, the end of every sandbox, with the deadline as reason.
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&current_sb(&r)).await.unwrap();
        let st = current_sb(&r).status.unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(
            st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("deadline_reached"),
            "{:?}",
            st.reason
        );

        // A sandbox whose claim went with its deadline before any pass said so: the status's
        // own `expiresAt` tells.
        let r = rig(cfg());
        let (_, _) = bound(&r).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "virtualMachineRef": { "name": "member-1" }, "expiresAt": deadline.to_string() }),
        );
        let mut sb = current_sb(&r);
        sb.status.as_mut().unwrap().expires_at = Some(Time(deadline));
        r.claims.put_sandbox(sb);
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&current_sb(&r)).await.unwrap();
        let st = current_sb(&r).status.unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(
            st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with("deadline_reached"),
            "{:?}",
            st.reason
        );
    }

    fn current_sb(r: &Rig) -> AgentSandbox {
        r.claims.sandbox("sandboxes", "sb-1").expect("the sandbox")
    }

    const OTHER_UID: &str = "1b2c3d4e-5f60-4718-892a-3b4c5d6e7f80";

    /// A `status.record` for claim `claim_uid` naming `sandbox_uid` in `namespace`, as the
    /// store writes one.
    fn record_naming(
        claim_uid: Uuid,
        sandbox_uid: Option<&str>,
        namespace: Option<&str>,
    ) -> crate::kubestore::RecordStatus {
        serde_json::from_value(json!({
            "claimUid": claim_uid.to_string(),
            "sandboxUid": sandbox_uid,
            "namespace": namespace,
            "createdAt": "2026-10-14T10:00:00Z",
        }))
        .expect("a record status")
    }

    /// `sb-1`, finalized, with `record` on its status and nothing else: what a restore or a
    /// copied manifest leaves on a new object.
    fn sandbox_carrying(record: crate::kubestore::RecordStatus) -> AgentSandbox {
        let mut sb = sandbox(true, false);
        sb.status = Some(AgentSandboxStatus {
            record: Some(record),
            ..AgentSandboxStatus::default()
        });
        sb
    }

    /// `sb` as the fake holds it now, with `record` on its status again. The fake's status
    /// patch replaces the whole status, where the API server's merge patch keeps the record
    /// the mirror leaves out of it.
    fn held_with_record(
        r: &Rig,
        sb: &AgentSandbox,
        record: crate::kubestore::RecordStatus,
    ) -> AgentSandbox {
        let mut held = r
            .claims
            .sandbox("sandboxes", &sb.name_any())
            .expect("the sandbox is in the fake");
        held.status.get_or_insert_default().record = Some(record);
        r.claims.put_sandbox(held.clone());
        held
    }

    /// The other sandbox, `sb-2`, settled on `r` up to a bound claim with its entry set.
    /// Returns its claim's UID.
    async fn a_bound_other_sandbox(r: &Rig) -> Uuid {
        let mut other = sandbox(true, false);
        other.metadata.name = Some("sb-2".into());
        other.metadata.uid = Some(OTHER_UID.into());
        r.claims.put_sandbox(other.clone());
        r.watcher.reconcile_sandbox(&other).await.unwrap();
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-2",
            &json!({ "phase": "Bound", "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-2").expect("claim created");
        let uid = claim_uid_of(&claim).unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        assert_eq!(r.entries.names(), vec![claim_entry_name(uid)]);
        uid
    }

    /// The claim `sb` owns, as banlieue holds one that was created for it.
    fn owned_claim(sb: &AgentSandbox) -> VirtualMachineClaim {
        let mut claim = claim_for(sb).unwrap();
        claim.metadata.uid = Some(Uuid::new_v4().to_string());
        claim
    }

    /// What every refusal over a record that is not the sandbox's own leaves behind.
    async fn assert_failed_over_a_foreign_record(r: &Rig, records_before: usize) {
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(!st.ready && !st.entry_set);
        assert!(
            st.reason
                .as_deref()
                .unwrap_or_default()
                .starts_with(RECORD_NOT_OWN),
            "{:?}",
            st.reason
        );
        assert_eq!(st.observed_generation, Some(1));
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "the owned claim is deleted"
        );
        assert_eq!(
            r.store.list_claims().await.unwrap().len(),
            records_before,
            "no record is written"
        );
        let parked = r
            .store
            .take_session(Uuid::parse_str(SB_UID).unwrap())
            .await
            .unwrap()
            .is_some();
        assert!(parked, "the parked session is not taken");
    }

    #[tokio::test]
    async fn a_sandbox_whose_record_names_another_sandbox_is_failed_and_its_claim_deleted() {
        let r = rig(cfg());
        let other_claim = a_bound_other_sandbox(&r).await;
        r.store.put_session(parked_session()).await.unwrap();
        // The other sandbox's status, carried onto this object.
        let sb = sandbox_carrying(record_naming(
            other_claim,
            Some(OTHER_UID),
            Some("sandboxes"),
        ));
        r.claims.put_sandbox(sb.clone());
        r.claims.put_claim(owned_claim(&sb));

        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())]
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            st.claim_ref.as_ref().map(|c| c.name.as_str()),
            Some("sb-1"),
            "the deleted claim stays named: never a second one"
        );
        assert_failed_over_a_foreign_record(&r, 1).await;
        // The other sandbox keeps what is its own.
        let rec = r.store.get_claim(other_claim).await.unwrap();
        assert!(
            rec.revoked_at.is_none() && rec.entry_id.is_some(),
            "the other sandbox's record is untouched"
        );
        assert_eq!(
            r.entries.names(),
            vec![claim_entry_name(other_claim)],
            "its entry is not retracted"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-2").is_some(),
            "its claim is not deleted"
        );
    }

    #[tokio::test]
    async fn a_sandbox_with_a_foreign_record_and_no_claim_is_failed_and_gets_none() {
        let r = rig(cfg());
        r.store.put_session(parked_session()).await.unwrap();
        let sb = sandbox_carrying(record_naming(
            Uuid::new_v4(),
            Some(OTHER_UID),
            Some("sandboxes"),
        ));
        r.claims.put_sandbox(sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert!(r.claims.deleted().is_empty(), "no claim, nothing to delete");
        assert_failed_over_a_foreign_record(&r, 0).await;
    }

    #[tokio::test]
    async fn half_a_binding_or_none_is_a_foreign_record_too() {
        // The sandbox's own UID with no namespace, its own namespace with no UID, and neither
        // (a record from before the binding, no longer read): a missing field is never a
        // match.
        for (sandbox_uid, namespace) in [
            (Some(SB_UID), None),
            (None, Some("sandboxes")),
            (None, None),
        ] {
            let r = rig(cfg());
            r.store.put_session(parked_session()).await.unwrap();
            let sb = sandbox_carrying(record_naming(Uuid::new_v4(), sandbox_uid, namespace));
            r.claims.put_sandbox(sb.clone());
            r.claims.put_claim(owned_claim(&sb));
            assert_eq!(
                r.watcher.reconcile_sandbox(&sb).await.unwrap(),
                Action::await_change()
            );
            assert_eq!(r.claims.deleted().len(), 1, "the owned claim is deleted");
            assert_failed_over_a_foreign_record(&r, 0).await;
        }
    }

    #[tokio::test]
    async fn the_sandboxes_own_record_reconciles_as_before() {
        // The sandbox's own record: both fields name it.
        {
            let (sandbox_uid, namespace) = (Some(SB_UID), Some("sandboxes"));
            let r = rig(cfg());
            r.store.put_session(parked_session()).await.unwrap();
            let bare = sandbox(true, false);
            let claim = owned_claim(&bare);
            let uid = claim_uid_of(&claim).unwrap();
            let sb = sandbox_carrying(record_naming(uid, sandbox_uid, namespace));
            r.claims.put_sandbox(sb.clone());
            r.claims.put_claim(claim);
            assert_eq!(
                r.watcher.reconcile_sandbox(&sb).await.unwrap(),
                Action::await_change()
            );
            let st = r
                .claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .status
                .unwrap();
            assert_eq!(st.phase, SandboxPhase::Pending);
            assert!(st.reason.is_none(), "{:?}", st.reason);
            assert!(r.claims.deleted().is_empty(), "the claim is kept");
            assert!(r.claims.claim("sandboxes", "sb-1").is_some());
            let rec = r.store.get_claim(uid).await.unwrap();
            assert_eq!(
                rec.refresh,
                Some(parked_session().refresh),
                "the parked session follows the claim into the record"
            );
        }
    }

    #[tokio::test]
    async fn a_second_pass_over_a_sandbox_failed_for_a_foreign_record_does_nothing() {
        let r = rig(cfg());
        r.claims.hold_deleted_claims(true);
        r.store.put_session(parked_session()).await.unwrap();
        let foreign = record_naming(Uuid::new_v4(), Some(OTHER_UID), Some("sandboxes"));
        let sb = sandbox_carrying(foreign.clone());
        r.claims.put_sandbox(sb.clone());
        r.claims.put_claim(owned_claim(&sb));
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(r.claims.deleted().len(), 1);
        let patches = r.claims.patches();

        // While banlieue's finalizer holds the claim: not deleted again, nothing patched.
        let failed = held_with_record(&r, &sb, foreign);
        assert_eq!(
            r.watcher.reconcile_sandbox(&failed).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(r.claims.deleted().len(), 1, "the claim is deleted once");
        assert_eq!(r.claims.patches(), patches, "nothing is patched again");

        // The claim is gone: the same steady state, and no second claim.
        r.claims.remove_claim("sandboxes", "sb-1");
        assert_eq!(
            r.watcher.reconcile_sandbox(&failed).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(r.claims.deleted().len(), 1);
        assert_eq!(r.claims.patches(), patches);
        assert_failed_over_a_foreign_record(&r, 0).await;
    }

    #[tokio::test]
    async fn deleting_a_sandbox_failed_for_a_foreign_record_releases_nothing() {
        let r = rig(cfg());
        let other_claim = a_bound_other_sandbox(&r).await;
        let foreign = record_naming(other_claim, Some(OTHER_UID), Some("sandboxes"));
        let mut sb = sandbox_carrying(foreign.clone());
        // The whole status came along, the other sandbox's claim UID included.
        if let Some(st) = sb.status.as_mut() {
            st.claim_uid = Some(other_claim.to_string());
        }
        r.claims.put_sandbox(sb.clone());
        r.claims.put_claim(owned_claim(&sb));
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1);

        let mut deleting = held_with_record(&r, &sb, foreign);
        assert_eq!(
            deleting.status.as_ref().map(|s| s.phase),
            Some(SandboxPhase::Failed)
        );
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        r.claims.put_sandbox(deleting.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&deleting).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.sandbox("sandboxes", "sb-1").unwrap().finalizers(),
            &Vec::<String>::new(),
            "the finalizer is dropped: no record of its own to hold it for"
        );
        let rec = r.store.get_claim(other_claim).await.unwrap();
        assert!(
            rec.revoked_at.is_none() && rec.entry_id.is_some(),
            "the other sandbox's record is not released"
        );
        assert_eq!(
            r.entries.names(),
            vec![claim_entry_name(other_claim)],
            "its entry is not retracted"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-2").is_some(),
            "its claim is not deleted"
        );
        assert_eq!(r.claims.deleted().len(), 1, "no further claim deletion");
    }

    /// Every `format` in `v` (and under it) the apiserver would drop, as a path.
    fn unsupported_formats(v: &serde_json::Value, path: &str, out: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                if let Some(format) = m.get("format").and_then(serde_json::Value::as_str) {
                    let type_ = m.get("type").and_then(serde_json::Value::as_str);
                    if !crate::crd_formats::is_supported_format(type_, format) {
                        out.push(format!("{path}: {format}"));
                    }
                }
                for (k, child) in m {
                    unsupported_formats(child, &format!("{path}.{k}"), out);
                }
            }
            serde_json::Value::Array(items) => {
                for (i, child) in items.iter().enumerate() {
                    unsupported_formats(child, &format!("{path}[{i}]"), out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn no_shipped_crd_carries_an_unsupported_format() {
        // The apiserver drops an unknown format and warns on apply (`unrecognized format
        // "uint64"`); schemars emits uint8..uint64 for Rust's unsigned integers.
        let mut found = Vec::new();
        for (file, rendered) in crd_yamls().unwrap() {
            let crd: k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition =
                serde_saphyr::from_str(&rendered).unwrap();
            let json = serde_json::to_value(&crd).unwrap();
            unsupported_formats(&json["spec"]["versions"], file, &mut found);
        }
        assert!(found.is_empty(), "unsupported formats: {found:#?}");
    }

    /// Every served version of the shipped `AgentSandbox` CRD bounds `ttlSeconds` to what
    /// the type holds (`u32`), so a larger value is refused at the API server.
    #[test]
    fn every_served_version_bounds_ttl_seconds_to_the_type() {
        let path = format!(
            "{}/../../deploy/base/crds/mediatore.io_agentsandboxes.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let crd: serde_json::Value =
            serde_saphyr::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let versions = crd["spec"]["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 2, "v1beta1 and v1alpha1");
        for v in versions {
            let ttl =
                &v["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["ttlSeconds"];
            assert_eq!(ttl["minimum"], 1.0, "{}", v["name"]);
            assert_eq!(ttl["maximum"], f64::from(u32::MAX), "{}", v["name"]);
        }
    }

    #[test]
    fn the_crds_in_deploy_are_what_the_types_render() {
        for (file, rendered) in crd_yamls().unwrap() {
            let path = format!(
                "{}/../../deploy/base/crds/{file}",
                env!("CARGO_MANIFEST_DIR")
            );
            let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
            assert_eq!(
                on_disk, rendered,
                "deploy/base/crds/{file} is stale: run `make crds`"
            );
        }
    }

    /// ADR-0046 decision 10: the broker's `ClusterRole` is the widest thing it holds (it can create
    /// sandboxes in every namespace; the namespace map narrows the user API in code, not here).
    /// A change to these rules is a trust-boundary change: it needs an ADR and a pass over
    /// `docs/security/threat-model.md` (TB-2, the row on the broker's `ServiceAccount`), not a
    /// quiet edit of this literal. A new tenant namespace needs no change here.
    #[test]
    fn the_brokers_cluster_role_is_pinned() {
        use serde_json::json;
        let path = format!("{}/../../deploy/base/rbac.yaml", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).unwrap();
        let roles: Vec<serde_json::Value> = text
            .split("\n---\n")
            .map(|d| serde_saphyr::from_str::<serde_json::Value>(d).unwrap())
            .filter(|d| d["kind"] == "ClusterRole" && d["metadata"]["name"] == "mediatore")
            .collect();
        assert_eq!(roles.len(), 1, "exactly one ClusterRole named mediatore");
        let expected = json!([
            {"apiGroups": ["mediatore.io"], "resources": ["agentsandboxes"],
             "verbs": ["get", "list", "watch", "patch", "create", "delete"]},
            {"apiGroups": ["mediatore.io"], "resources": ["agentsandboxes/status"],
             "verbs": ["patch"]},
            {"apiGroups": ["mediatore.io"], "resources": ["agentsandboxes/finalizers"],
             "verbs": ["update"]},
            // ADR-0121: the teams, read live, and their readiness written back; never the spec.
            {"apiGroups": ["mediatore.io"], "resources": ["sandboxnamespaces"],
             "verbs": ["list", "watch"]},
            {"apiGroups": ["mediatore.io"], "resources": ["sandboxnamespaces/status"],
             "verbs": ["patch"]},
            {"apiGroups": ["banlieue.io"], "resources": ["virtualmachineclaims"],
             "verbs": ["get", "list", "watch", "create", "delete"]},
            {"apiGroups": ["banlieue.io"], "resources": ["virtualmachines"],
             "verbs": ["get", "list", "watch"]},
            // ADR-0104 decision 4: the class of the Provider a machine is placed on, by one
            // listing per pass, and nothing more (no get: no path reads one Provider by name).
            {"apiGroups": ["banlieue.io"], "resources": ["providers"],
             "verbs": ["list"]},
            // The informer lists and watches; no path reads one entry by name.
            {"apiGroups": ["spire.spiffe.io"], "resources": ["clusterstaticentries"],
             "verbs": ["list", "watch", "create", "delete"]},
        ]);
        assert_eq!(
            roles[0]["rules"], expected,
            "deploy/base/rbac.yaml's ClusterRole changed: that is a trust-boundary change \
             (ADR-0046 decision 10); write the ADR and do the threat-model pass first"
        );
    }

    /// The documents of a file under `deploy/`, by its path from there.
    fn deploy_docs(file: &str) -> Vec<serde_json::Value> {
        let path = format!("{}/../../deploy/{file}", env!("CARGO_MANIFEST_DIR"));
        serde_saphyr::from_multiple(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    /// The broker's own namespace (ADR-0056 decision 1), as every test below spells it.
    const HOME: &str = "mediatore-system";
    /// The store's namespace (ADR-0096 decision 2), as the base ships it.
    const STORE: &str = "mediatore-store";
    /// The broker's username there, as the API server spells a `ServiceAccount`.
    const BROKER_USERNAME: &str = "system:serviceaccount:mediatore-system:mediatore";

    /// The `unsetOnly` namespace transformer of a kustomization, as its inline YAML.
    fn home_transformer(kustomization: &serde_json::Value) -> Option<serde_json::Value> {
        kustomization["transformers"]
            .as_array()?
            .iter()
            .filter_map(|t| t.as_str())
            .filter_map(|t| serde_saphyr::from_str::<serde_json::Value>(t).ok())
            .find(|t| t["kind"] == "NamespaceTransformer")
    }

    /// ADR-0056 decisions 1 and 2, ADR-0096 decision 2: the base deploys into the broker's
    /// own namespace and ships that `Namespace` and the store's, both labelled for Pod
    /// Security `restricted`, listed first so they exist before what goes in them. The
    /// namespace is set on what has none, so the store's Roles keep theirs.
    #[test]
    fn the_base_deploys_into_mediatore_system_and_ships_the_namespace() {
        let kustomization = &deploy_docs("base/kustomization.yaml")[0];
        assert!(
            kustomization["namespace"].is_null(),
            "a plain namespace: would move the store's Roles into the home namespace"
        );
        let transformer = home_transformer(kustomization).expect("the namespace transformer");
        assert_eq!(transformer["metadata"]["namespace"], HOME);
        assert_eq!(transformer["unsetOnly"], true);
        assert_eq!(
            kustomization["resources"][0], "namespace.yaml",
            "the Namespace is the first resource"
        );
        assert_eq!(kustomization["resources"][1], "store-namespace.yaml");
        for (file, name) in [
            ("base/namespace.yaml", HOME),
            ("base/store-namespace.yaml", STORE),
        ] {
            let docs = deploy_docs(file);
            assert_eq!(docs.len(), 1, "{file}");
            let namespace = &docs[0];
            assert_eq!(namespace["kind"], "Namespace");
            assert_eq!(namespace["metadata"]["name"], name);
            assert_eq!(
                namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted",
                "{file}: the label is not left to memory"
            );
        }
    }

    /// ADR-0096 decision 2: an overlay of the base never sets a plain kustomize `namespace:`,
    /// which would rename both of the base's namespaces into one (a conflict) or, with the
    /// store's Namespace dropped, carry the store's Roles into the broker's home. It sets the
    /// home with the same `unsetOnly` transformer as the base, or none.
    #[test]
    fn no_overlay_of_the_base_folds_the_stores_namespace() {
        let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
        for dir in [
            "deploy/overlays/homelab-example",
            "deploy/overlays/reference-example",
            "dev/kind/broker",
            "dev/kind/store-in-home",
        ] {
            let path = format!("{root}/{dir}/kustomization.yaml");
            let kustomization: serde_json::Value =
                serde_saphyr::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert!(kustomization["namespace"].is_null(), "{dir}");
            if let Some(transformer) = home_transformer(&kustomization) {
                assert_eq!(transformer["metadata"]["namespace"], HOME, "{dir}");
                assert_eq!(transformer["unsetOnly"], true, "{dir}");
            }
        }
    }

    /// ADR-0096: the component an install uses while its store is still at home puts the two
    /// store Roles back in the home namespace, drops the store's Namespace, and touches
    /// nothing else (the Lease Role and the rules are the base's).
    #[test]
    fn the_store_in_home_component_moves_the_two_store_roles_alone() {
        let component = &deploy_docs("components/store-in-home/kustomization.yaml")[0];
        assert_eq!(component["kind"], "Component");
        let patches = component["patches"].as_array().unwrap();
        assert_eq!(patches.len(), 2);
        let deleted: serde_json::Value =
            serde_saphyr::from_str(patches[0]["patch"].as_str().unwrap()).unwrap();
        assert_eq!(deleted["kind"], "Namespace");
        assert_eq!(deleted["metadata"]["name"], STORE);
        assert_eq!(deleted["$patch"], "delete");
        assert_eq!(
            patches[1]["target"],
            json!({"kind": "(Role|RoleBinding)", "name": "mediatore-(sessions|store)"})
        );
        let ops: serde_json::Value =
            serde_saphyr::from_str(patches[1]["patch"].as_str().unwrap()).unwrap();
        assert_eq!(
            ops,
            json!([{"op": "replace", "path": "/metadata/namespace", "value": HOME}])
        );
    }

    /// The broker-egress component's objects (`deploy/components/broker-egress`): the
    /// default deny first, then one object per destination, each with the ports it opens.
    /// An overlay fills a destination by patching its object, or deletes the object when the
    /// install does not use that destination.
    const BROKER_EGRESS: &[(&str, &[(u16, &str)])] = &[
        ("mediatore-egress", &[]),
        ("mediatore-egress-dns", &[(53, "UDP"), (53, "TCP")]),
        ("mediatore-egress-apiserver", &[(443, "TCP"), (6443, "TCP")]),
        ("mediatore-egress-issuers", &[(443, "TCP")]),
        ("mediatore-egress-openbao", &[(8200, "TCP")]),
        ("mediatore-egress-spire", &[(8081, "TCP")]),
        ("mediatore-egress-token-endpoints", &[(443, "TCP")]),
        ("mediatore-egress-telemetry", &[(4318, "TCP")]),
    ];

    /// Destinations whose peers only the install knows: the component ships each with a
    /// documentation address (RFC 5737) that admits nothing real.
    const BROKER_EGRESS_PER_INSTALL: &[&str] = &[
        "mediatore-egress-apiserver",
        "mediatore-egress-issuers",
        "mediatore-egress-openbao",
        "mediatore-egress-spire",
        "mediatore-egress-token-endpoints",
        "mediatore-egress-telemetry",
    ];

    fn is_documentation_cidr(cidr: &str) -> bool {
        ["192.0.2.", "198.51.100.", "203.0.113."]
            .iter()
            .any(|p| cidr.starts_with(p))
    }

    /// ADR-0007 decision 7, amended: the broker's egress is an opt-in component, not in the
    /// base. It selects the broker's pods, denies every egress it does not name, and names
    /// each destination the broker dials (DNS, the API server, the identity providers,
    /// `OpenBao`, SPIRE over TCP, the delegated audiences' token endpoints, the telemetry
    /// collector) in an object of its own; every per-install peer is a placeholder.
    #[test]
    fn the_broker_egress_component_names_each_destination() {
        let component = &deploy_docs("components/broker-egress/kustomization.yaml")[0];
        assert_eq!(component["kind"], "Component");
        assert_eq!(component["resources"], json!(["networkpolicy.yaml"]));
        let docs = deploy_docs("components/broker-egress/networkpolicy.yaml");
        let names: Vec<&str> = docs
            .iter()
            .map(|d| d["metadata"]["name"].as_str().unwrap())
            .collect();
        let expected: Vec<&str> = BROKER_EGRESS.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, expected);
        for (doc, (name, ports)) in docs.iter().zip(BROKER_EGRESS) {
            assert_eq!(doc["kind"], "NetworkPolicy", "{name}");
            assert!(
                doc["metadata"]["namespace"].is_null(),
                "{name}: the overlay's namespace"
            );
            assert_eq!(
                doc["spec"]["podSelector"],
                json!({"matchLabels": {"app.kubernetes.io/name": "mediatore"}}),
                "{name}: the broker's pods, as the base's NetworkPolicy selects them"
            );
            assert_eq!(doc["spec"]["policyTypes"], json!(["Egress"]), "{name}");
            let egress = doc["spec"]["egress"].as_array();
            if ports.is_empty() {
                assert!(
                    egress.is_none_or(Vec::is_empty),
                    "{name}: the deny admits nothing"
                );
                continue;
            }
            let egress = egress.unwrap_or_else(|| panic!("{name}: no egress rule"));
            assert_eq!(egress.len(), 1, "{name}: one rule per destination");
            let got: Vec<(u64, &str)> = egress[0]["ports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (p["port"].as_u64().unwrap(), p["protocol"].as_str().unwrap()))
                .collect();
            let want: Vec<(u64, &str)> = ports.iter().map(|(p, t)| (u64::from(*p), *t)).collect();
            assert_eq!(got, want, "{name}");
            let peers = egress[0]["to"].as_array().unwrap();
            assert!(!peers.is_empty(), "{name}: an empty `to` admits everything");
            if BROKER_EGRESS_PER_INSTALL.contains(name) {
                for peer in peers {
                    let cidr = peer["ipBlock"]["cidr"].as_str().unwrap_or_else(|| {
                        panic!("{name}: a per-install peer is an ipBlock placeholder")
                    });
                    assert!(
                        is_documentation_cidr(cidr),
                        "{name}: {cidr} is not a placeholder"
                    );
                }
            }
        }
        let dns = &docs[1]["spec"]["egress"][0]["to"][0];
        assert_eq!(
            dns["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            "kube-system"
        );
        assert_eq!(dns["podSelector"]["matchLabels"]["k8s-app"], "kube-dns");
    }

    /// The component is opt-in: the base neither lists it nor restricts egress itself, so
    /// an install that has not filled the values keeps a broker that can start.
    #[test]
    fn the_base_does_not_restrict_the_brokers_egress() {
        let kustomization = &deploy_docs("base/kustomization.yaml")[0];
        assert!(kustomization["components"].is_null());
        let policy = &deploy_docs("base/networkpolicy.yaml")[0];
        assert_eq!(policy["spec"]["policyTypes"], json!(["Ingress"]));
        assert!(policy["spec"]["egress"].is_null());
    }

    /// The names of the `NetworkPolicy` documents an overlay's `patches` carry, inline or by
    /// file, each with whether it deletes the object.
    fn overlay_policy_patches(dir: &str) -> Vec<(String, bool)> {
        let root = format!("{}/../../{dir}", env!("CARGO_MANIFEST_DIR"));
        let kustomization: serde_json::Value = serde_saphyr::from_str(
            &std::fs::read_to_string(format!("{root}/kustomization.yaml")).unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        for patch in kustomization["patches"].as_array().into_iter().flatten() {
            let text = match (patch["patch"].as_str(), patch["path"].as_str()) {
                (Some(inline), _) => inline.to_owned(),
                (None, Some(path)) => std::fs::read_to_string(format!("{root}/{path}")).unwrap(),
                _ => continue,
            };
            let docs: Vec<serde_json::Value> =
                serde_saphyr::from_multiple(&text).unwrap_or_default();
            for doc in docs {
                if doc["kind"] == "NetworkPolicy" {
                    out.push((
                        doc["metadata"]["name"].as_str().unwrap().to_owned(),
                        doc["$patch"] == "delete",
                    ));
                }
            }
        }
        out
    }

    /// Every overlay that takes the component fills or deletes each per-install
    /// destination: a placeholder left in place admits nothing, so the broker would not
    /// reach what it needs, and the overlay says which destinations it does not use.
    #[test]
    fn each_overlay_with_the_broker_egress_component_fills_every_destination() {
        for dir in ["deploy/overlays/reference-example", "dev/kind/broker"] {
            let root = format!("{}/../../{dir}", env!("CARGO_MANIFEST_DIR"));
            let kustomization: serde_json::Value = serde_saphyr::from_str(
                &std::fs::read_to_string(format!("{root}/kustomization.yaml")).unwrap(),
            )
            .unwrap();
            let components: Vec<&str> = kustomization["components"]
                .as_array()
                .unwrap_or_else(|| panic!("{dir}: no components"))
                .iter()
                .filter_map(|c| c.as_str())
                .collect();
            assert!(
                components
                    .iter()
                    .any(|c| c.ends_with("components/broker-egress")),
                "{dir}: takes the broker-egress component"
            );
            let patched = overlay_policy_patches(dir);
            for name in BROKER_EGRESS_PER_INSTALL {
                assert!(
                    patched.iter().any(|(n, _)| n == name),
                    "{dir}: {name} is neither filled nor deleted"
                );
            }
            for (name, deleted) in &patched {
                assert!(
                    !(*deleted && (name == "mediatore-egress" || name == "mediatore-egress-dns")),
                    "{dir}: {name} is not optional"
                );
            }
        }
    }

    /// Every file under `dir`, recursively, as (path, text).
    fn files_under(dir: &std::path::Path, into: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files_under(&path, into);
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                into.push((path.display().to_string(), text));
            }
        }
    }

    /// ADR-0056 decision 2: nothing the base ships names banlieue's namespace, in metadata,
    /// in a subject, in a selector or inside a CEL expression (which no overlay's
    /// `namespace:` would rewrite). The two per-namespace RBAC directories bind the broker's
    /// `ServiceAccount` where it now lives.
    #[test]
    fn no_base_manifest_names_banlieues_namespace() {
        let root = format!("{}/../../deploy", env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        files_under(std::path::Path::new(&format!("{root}/base")), &mut files);
        assert!(files.len() > 10, "deploy/base was not read");
        for (path, text) in &files {
            for (n, line) in text.lines().enumerate() {
                // A comment may say where the broker used to be, or where banlieue is.
                let code = line.split(" #").next().unwrap_or(line);
                assert!(
                    line.trim_start().starts_with('#') || !code.contains("banlieue-system"),
                    "{path}:{}: {line}",
                    n + 1
                );
            }
        }
        for file in ["policy-bundles/rbac.yaml", "audience-credentials/rbac.yaml"] {
            let docs = deploy_docs(file);
            let binding = docs
                .iter()
                .find(|d| d["kind"] == "RoleBinding")
                .expect("the binding");
            assert_eq!(
                binding["subjects"],
                json!([{"kind": "ServiceAccount", "name": "mediatore", "namespace": HOME}]),
                "{file}"
            );
        }
    }

    /// The `Role`s of `deploy/base/rbac.yaml` and their bindings, by name.
    fn base_roles() -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
        let docs = deploy_docs("base/rbac.yaml");
        let of = |kind: &str| -> Vec<serde_json::Value> {
            docs.iter().filter(|d| d["kind"] == kind).cloned().collect()
        };
        (of("Role"), of("RoleBinding"))
    }

    /// ADR-0056 decisions 1 and 3, ADR-0096 decisions 2 and 5, ADR-0113 decision 3: everything
    /// the broker holds that is not in its `ClusterRole` is one of exactly four `Role`s, bound to
    /// its own `ServiceAccount` in its home: the watcher's Lease and the subject policy's
    /// parameter (one `get`, by name) in the home namespace, and the session Secrets and the
    /// store's kinds (open question 5) in the store's namespace. No `Role` in the home namespace
    /// holds a verb on a Secret, so none reaches the keys mounted there. The Secret grant cannot be narrowed by name (a Secret per
    /// sandbox, made at run time), so the store's namespace is its bound; a fourth `Role`, a
    /// wider rule or a `Role` elsewhere is a trust-boundary change (TB-2, TB-9).
    #[test]
    fn the_secrets_role_is_namespaced_and_its_rules_are_pinned() {
        let (roles, bindings) = base_roles();
        let mut pinned = std::collections::BTreeMap::new();
        pinned.insert(
            "mediatore-sessions",
            json!([
                {"apiGroups": [""], "resources": ["secrets"],
                 "verbs": ["get", "list", "create", "update", "patch", "delete"]},
            ]),
        );
        pinned.insert(
            "mediatore-watcher-lease",
            json!([
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"],
                 "verbs": ["create"]},
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"],
                 "resourceNames": ["mediatore-watcher"], "verbs": ["get", "update"]},
            ]),
        );
        pinned.insert(
            "mediatore-admission-params",
            // ADR-0113 decision 3: one get, on the subject policy's parameter, by name.
            json!([
                {"apiGroups": [""], "resources": ["configmaps"],
                 "resourceNames": ["mediatore-agentsandbox-subject-policy"], "verbs": ["get"]},
            ]),
        );
        pinned.insert(
            "mediatore-store",
            // The verbs the store calls on each kind (kubestore.rs), no more: a floor is
            // never deleted or patched, so the broker cannot drop its own anti-rollback record.
            json!([
                {"apiGroups": ["mediatore.io"], "resources": ["sandboxnodes"],
                 "verbs": ["get", "list", "create", "patch", "delete"]},
                {"apiGroups": ["mediatore.io"], "resources": ["policyfloors"],
                 "verbs": ["get", "create", "update"]},
                // ADR-0099 decision 4: the broker reads blocks and never writes one.
                {"apiGroups": ["mediatore.io"], "resources": ["subjectblocks"],
                 "verbs": ["get", "list"]},
            ]),
        );
        let names: std::collections::BTreeSet<&str> = roles
            .iter()
            .filter_map(|r| r["metadata"]["name"].as_str())
            .collect();
        assert_eq!(
            names,
            pinned.keys().copied().collect(),
            "the base's Roles changed: a trust-boundary change (ADR-0056 decision 3)"
        );
        let namespace_of = |name: &str| {
            if name == "mediatore-watcher-lease" || name == "mediatore-admission-params" {
                HOME
            } else {
                STORE
            }
        };
        for role in &roles {
            let name = role["metadata"]["name"].as_str().unwrap();
            assert_eq!(role["metadata"]["namespace"], namespace_of(name), "{name}");
            assert_eq!(role["rules"], pinned[name], "{name}");
        }
        // ADR-0096 decision 5, as ADR-0113 decision 3 amends it: nothing on a Secret in the
        // home namespace, and the one core-group rule there is the named ConfigMap's get.
        let params_rule = json!({"apiGroups": [""], "resources": ["configmaps"],
            "resourceNames": ["mediatore-agentsandbox-subject-policy"], "verbs": ["get"]});
        for role in roles.iter().filter(|r| r["metadata"]["namespace"] == HOME) {
            for rule in role["rules"].as_array().unwrap() {
                let groups = rule["apiGroups"].as_array().unwrap();
                let resources = rule["resources"].as_array().unwrap();
                assert!(
                    !resources.iter().any(|r| r == "secrets" || r == "*")
                        && !groups.iter().any(|g| g == "*")
                        && (!groups.iter().any(|g| g == "") || *rule == params_rule),
                    "{}: a Secret verb, or a core-group rule other than ADR-0113's, in the home namespace (ADR-0096)",
                    role["metadata"]["name"]
                );
            }
        }
        assert_eq!(bindings.len(), roles.len());
        for binding in &bindings {
            let name = binding["metadata"]["name"].as_str().unwrap();
            assert_eq!(
                binding["metadata"]["namespace"],
                namespace_of(name),
                "{name}"
            );
            assert_eq!(
                binding["roleRef"],
                json!({"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}),
            );
            assert_eq!(
                binding["subjects"],
                json!([{"kind": "ServiceAccount", "name": "mediatore", "namespace": HOME}]),
                "{name}"
            );
        }
        let cluster_binding = deploy_docs("base/rbac.yaml")
            .into_iter()
            .find(|d| d["kind"] == "ClusterRoleBinding")
            .expect("the ClusterRoleBinding");
        assert_eq!(
            cluster_binding["subjects"],
            json!([{"kind": "ServiceAccount", "name": "mediatore", "namespace": HOME}]),
        );
    }

    /// ADR-0056 decision 3: the `ClusterRole` reaches banlieue's objects and the entries
    /// cluster-wide and holds nothing on the core group (no Secret, no `ConfigMap`, in any
    /// namespace), no wildcard, and neither of the store's namespaced kinds.
    #[test]
    fn the_brokers_cluster_role_holds_no_verb_on_the_core_group() {
        let role = deploy_docs("base/rbac.yaml")
            .into_iter()
            .find(|d| d["kind"] == "ClusterRole")
            .expect("the ClusterRole");
        let rules = role["rules"].as_array().unwrap();
        assert!(rules.len() > 1, "the ClusterRole was not read");
        for rule in rules {
            let strings = |key: &str| -> Vec<&str> {
                rule[key]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect()
            };
            let (groups, resources, verbs) =
                (strings("apiGroups"), strings("resources"), strings("verbs"));
            assert!(!groups.contains(&""), "the core group: {rule}");
            for list in [&groups, &resources, &verbs] {
                assert!(!list.contains(&"*"), "a wildcard: {rule}");
            }
            for kind in [
                "secrets",
                "configmaps",
                "sandboxnodes",
                "policyfloors",
                "subjectblocks",
            ] {
                assert!(!resources.contains(&kind), "{kind}: {rule}");
            }
        }
    }

    /// ADR-0056 decision 2: the broker's SVID is issued to pods in the broker's own
    /// namespace, and the other three halves of the selector are as they were.
    #[test]
    fn the_cluster_spiffe_id_selects_the_brokers_namespace() {
        let docs = deploy_docs("base/clusterspiffeid.yaml");
        assert_eq!(docs.len(), 1);
        let spec = &docs[0]["spec"];
        assert_eq!(
            spec["namespaceSelector"],
            json!({"matchLabels": {"kubernetes.io/metadata.name": HOME}}),
        );
        assert_eq!(
            spec["podSelector"],
            json!({"matchLabels": {"app.kubernetes.io/name": "mediatore"}}),
        );
        assert_eq!(
            spec["workloadSelectorTemplates"],
            json!(["k8s:sa:mediatore", "k8s:container-name:mediatore"]),
        );
        assert_eq!(
            spec["spiffeIDTemplate"],
            "spiffe://{{ .TrustDomain }}/mediatore"
        );
    }

    /// ADR-0099 decision 4: the responder's grants are bound to nobody, write no block from the
    /// broker's identity, reach Secrets nowhere, and are exactly what `mediatore revoke` calls.
    #[test]
    fn the_responder_grants_are_unbound_and_pinned() {
        let docs = deploy_docs("responder/rbac.yaml");
        let kinds: Vec<&str> = docs.iter().filter_map(|d| d["kind"].as_str()).collect();
        assert_eq!(kinds, ["ClusterRole", "Role"], "nothing is bound");
        assert_eq!(
            docs[0]["rules"],
            json!([{"apiGroups": ["mediatore.io"], "resources": ["agentsandboxes"],
                    "verbs": ["get", "list", "delete"]}])
        );
        // Blocks and nodes are the store's (ADR-0096), so the Role is in its namespace.
        assert_eq!(docs[1]["metadata"]["namespace"], STORE);
        assert_eq!(
            docs[1]["rules"],
            json!([
                {"apiGroups": ["mediatore.io"], "resources": ["subjectblocks"],
                 "verbs": ["get", "list", "create", "update", "delete"]},
                {"apiGroups": ["mediatore.io"], "resources": ["sandboxnodes"],
                 "verbs": ["get", "list", "update", "patch"]},
            ])
        );
    }

    #[tokio::test]
    async fn new_claims_are_refused_once_the_lease_has_gone_unrenewed_for_the_threshold() {
        let at = |secs: i64| jiff::Timestamp::from_second(1_700_000_000 + secs).unwrap();
        let seen = crate::lease::LeaseObserved::new(at(0));
        let after = Duration::from_secs(300);
        assert_eq!(stale_lease_refusal(&seen, after, at(299)), None);
        let why = stale_lease_refusal(&seen, after, at(300)).expect("refused at the threshold");
        assert!(why.contains("300 s") && why.contains("Lease"), "{why}");
        seen.renewed(at(400));
        assert_eq!(
            stale_lease_refusal(&seen, after, at(401)),
            None,
            "a renewal lifts it"
        );
        // The front door without a threshold refuses nothing, whatever the Lease.
        let client = kube::Client::new(
            mediatore_testkit::mock_service::pair::<
                http::Request<kube::client::Body>,
                http::Response<kube::client::Body>,
            >()
            .0,
            "infra",
        );
        assert_eq!(KubeSandboxes::new(client).refuse_new_claims(), None);
    }

    /// The broker's pod as the base ships it: non-root, no privilege escalation, a read-only
    /// root, every capability dropped, the runtime's seccomp profile, resources set and the
    /// log level at `info`. An overlay that weakens one of them is caught below; a change here
    /// is a change to the pod's posture (ADR-0007), not a quiet edit.
    #[test]
    fn the_brokers_pod_is_pinned() {
        let docs = deploy_docs("base/deployment.yaml");
        assert_eq!(docs.len(), 1);
        let pod = &docs[0]["spec"]["template"]["spec"];
        assert_eq!(
            pod["securityContext"],
            json!({"runAsNonRoot": true, "runAsUser": 65532,
                   "seccompProfile": {"type": "RuntimeDefault"}}),
        );
        let containers = pod["containers"].as_array().unwrap();
        assert_eq!(containers.len(), 1, "one container");
        let c = &containers[0];
        assert_eq!(
            c["securityContext"],
            json!({"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
                   "capabilities": {"drop": ["ALL"]}}),
        );
        for key in ["cpu", "memory"] {
            assert!(
                c["resources"]["requests"][key].is_string(),
                "requests.{key}"
            );
        }
        assert!(
            c["resources"]["limits"]["memory"].is_string(),
            "limits.memory"
        );
        let log = c["env"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "RUST_LOG")
            .expect("RUST_LOG");
        assert_eq!(
            log["value"], "info",
            "debug is an overlay's, for the time it needs it"
        );
    }

    /// The example overlays under `deploy/overlays`: each pins the broker's image by digest,
    /// restricts egress as well as ingress (in its `NetworkPolicy` patch, or through
    /// `deploy/components/broker-egress`), and weakens nothing of the pod's security context.
    #[test]
    fn the_example_overlays_pin_the_image_add_egress_and_weaken_nothing() {
        let root = format!("{}/../../deploy/overlays", env!("CARGO_MANIFEST_DIR"));
        let mut overlays: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        overlays.sort();
        assert_eq!(overlays, ["homelab-example", "reference-example"]);
        for overlay in &overlays {
            let k = &deploy_docs(&format!("overlays/{overlay}/kustomization.yaml"))[0];
            let image = k["images"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["name"] == "ghcr.io/firestoned/mediatore")
                .unwrap_or_else(|| panic!("{overlay}: the image is not pinned"));
            assert!(
                image["digest"]
                    .as_str()
                    .is_some_and(|d| d.starts_with("sha256:")),
                "{overlay}: pinned by digest"
            );
            assert!(image.get("newTag").is_none(), "{overlay}: a tag moves");
            let np = &deploy_docs(&format!("overlays/{overlay}/networkpolicy.yaml"))[0];
            let takes_component = k["components"].as_array().is_some_and(|c| {
                c.iter().any(|c| {
                    c.as_str()
                        .is_some_and(|c| c.ends_with("components/broker-egress"))
                })
            });
            if takes_component {
                assert_eq!(np["spec"]["policyTypes"], json!(["Ingress"]), "{overlay}");
                assert!(
                    np["spec"]["egress"].is_null(),
                    "{overlay}: egress is the component's"
                );
            } else {
                assert_eq!(
                    np["spec"]["policyTypes"],
                    json!(["Ingress", "Egress"]),
                    "{overlay}"
                );
                assert!(
                    np["spec"]["egress"]
                        .as_array()
                        .is_some_and(|e| !e.is_empty()),
                    "{overlay}: egress rules"
                );
            }
            let mut files = Vec::new();
            files_under(
                std::path::Path::new(&format!("{root}/{overlay}")),
                &mut files,
            );
            for (path, text) in &files {
                for weak in [
                    "runAsNonRoot: false",
                    "allowPrivilegeEscalation: true",
                    "readOnlyRootFilesystem: false",
                    "privileged: true",
                    "hostNetwork: true",
                    "hostPID: true",
                    "Unconfined",
                ] {
                    assert!(!text.contains(weak), "{path}: {weak}");
                }
                assert!(
                    !text.contains("capabilities"),
                    "{path}: capabilities are the base's"
                );
            }
        }
    }

    /// ADR-0007 decision 7: the base's `NetworkPolicy` selects the broker's pods for ingress and
    /// admits the two listeners' ports and no other. Egress is the overlay's (its peers are
    /// addresses only the deployment has), and both example overlays add it (above), the
    /// reference one through `deploy/components/broker-egress`.
    #[test]
    fn the_brokers_network_policy_is_pinned() {
        let docs = deploy_docs("base/networkpolicy.yaml");
        assert_eq!(docs.len(), 1);
        let spec = &docs[0]["spec"];
        assert_eq!(
            spec["podSelector"],
            json!({"matchLabels": {"app.kubernetes.io/name": "mediatore"}}),
        );
        assert_eq!(spec["policyTypes"], json!(["Ingress"]));
        let ports: Vec<serde_json::Value> = spec["ingress"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| r["ports"].as_array().unwrap().clone())
            .collect();
        assert_eq!(
            ports,
            vec![
                json!({"port": 8443, "protocol": "TCP"}),
                json!({"port": 8080, "protocol": "TCP"}),
            ],
        );
    }

    /// A drain takes one broker pod at a time: the base ships a `PodDisruptionBudget` over the
    /// Deployment's pods, listed in its kustomization.
    #[test]
    fn the_brokers_disruption_budget_ships_in_the_base() {
        let kustomization = &deploy_docs("base/kustomization.yaml")[0];
        assert!(
            kustomization["resources"]
                .as_array()
                .unwrap()
                .contains(&json!("poddisruptionbudget.yaml")),
            "listed in the base"
        );
        let docs = deploy_docs("base/poddisruptionbudget.yaml");
        assert_eq!(docs.len(), 1);
        let pdb = &docs[0];
        assert_eq!(pdb["kind"], "PodDisruptionBudget");
        assert_eq!(pdb["spec"]["maxUnavailable"], 1);
        let deployment = &deploy_docs("base/deployment.yaml")[0];
        assert_eq!(
            pdb["spec"]["selector"], deployment["spec"]["selector"],
            "the budget covers the broker's pods"
        );
    }

    #[test]
    fn the_base_kustomization_lists_every_crd() {
        // A rendered CRD the base does not list is a CRD `kubectl apply -k deploy/base`
        // never installs (the kind tiers apply the directory, so only this test notices).
        let path = format!(
            "{}/../../deploy/base/kustomization.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let kustomization = std::fs::read_to_string(&path).unwrap();
        for (file, _) in crd_yamls().unwrap() {
            assert!(
                kustomization.contains(&format!("- crds/{file}")),
                "deploy/base/kustomization.yaml does not list crds/{file}"
            );
        }
    }

    /// ADR-0049 decisions 1 and 2: the CRD serves `v1alpha1` and `v1beta1`, stores `v1beta1`,
    /// converts by `None`, and the two versions are the same schema, columns and
    /// subresources, `v1alpha1` deprecated with a warning naming `v1beta1`.
    #[test]
    fn both_versions_are_served_with_one_schema() {
        let crd = serde_json::to_value(crd()).unwrap();
        let versions = crd["spec"]["versions"].as_array().unwrap();
        let names: Vec<&str> = versions.iter().filter_map(|v| v["name"].as_str()).collect();
        assert_eq!(names, ["v1alpha1", "v1beta1"]);
        let (alpha, beta) = (&versions[0], &versions[1]);
        assert_eq!(
            (&alpha["served"], &alpha["storage"]),
            (&json!(true), &json!(false))
        );
        assert_eq!(
            (&beta["served"], &beta["storage"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(alpha["deprecated"], json!(true));
        assert!(
            alpha["deprecationWarning"]
                .as_str()
                .is_some_and(|w| w.contains("mediatore.io/v1beta1")),
            "the warning names the version to move to"
        );
        assert!(beta.get("deprecated").is_none_or(|d| d == &json!(false)));
        for key in ["schema", "additionalPrinterColumns", "subresources"] {
            assert_eq!(alpha[key], beta[key], "{key} differs between the versions");
        }
        // No webhook: identical schemas convert by rewriting apiVersion alone.
        assert!(
            crd["spec"]["conversion"].is_null()
                || crd["spec"]["conversion"]["strategy"] == json!("None")
        );
        // What the broker reads and writes is the stored version.
        assert_eq!(AgentSandbox::version(&()), "v1beta1");
    }

    /// The documents of an admission file under `deploy/base/admission`.
    fn admission_docs(file: &str) -> Vec<serde_json::Value> {
        let path = format!(
            "{}/../../deploy/base/admission/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_saphyr::from_multiple(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    /// ADR-0049 decision 3: the policies on `AgentSandbox` (its subject, and who writes its
    /// status) govern every served version, named explicitly, so no version reaches the
    /// API server unpinned.
    #[test]
    fn the_admission_policy_matches_every_served_version() {
        for file in ["agentsandbox-subject.yaml", "agentsandbox-status.yaml"] {
            let docs = admission_docs(file);
            let policy = docs
                .iter()
                .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
                .expect("the policy");
            let constraints = &policy["spec"]["matchConstraints"];
            assert_eq!(constraints["matchPolicy"], "Equivalent", "{file}");
            let rules = constraints["resourceRules"].as_array().unwrap();
            assert!(!rules.is_empty(), "{file}");
            let crd = crd();
            let mut served: Vec<&str> = crd
                .spec
                .versions
                .iter()
                .filter(|v| v.served)
                .map(|v| v.name.as_str())
                .collect();
            served.sort_unstable();
            for rule in rules {
                let mut matched: Vec<&str> = rule["apiVersions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect();
                matched.sort_unstable();
                assert_eq!(matched, served, "{file}");
            }
        }
    }

    /// The subject policy's variables and validations, by name and by position.
    fn subject_policy() -> (serde_json::Value, Vec<serde_json::Value>) {
        let docs = admission_docs("agentsandbox-subject.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy")
            .clone();
        let validations = policy["spec"]["validations"].as_array().unwrap().clone();
        (policy, validations)
    }

    fn variable(policy: &serde_json::Value, name: &str) -> String {
        policy["spec"]["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap_or_else(|| panic!("variable {name}"))["expression"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Whitespace collapsed, so a test reads an expression and not its line breaks.
    fn squeezed(text: &str) -> String {
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// ADR-0072 decision 1. These pin the text; that an API server evaluates it so is
    /// `make kind-e2e-sandbox`'s.
    #[test]
    fn the_subject_policy_has_no_fallback_once_issuer_prefixes_is_set() {
        let (policy, validations) = subject_policy();
        // Every non-blank line counts, parsed or not.
        let lines = squeezed(&variable(&policy, "issuerLines"));
        assert!(lines.contains("filter(l, l.trim() != '')"), "{lines}");
        let pairs = squeezed(&variable(&policy, "issuerPrefixes"));
        assert!(
            !pairs.contains("size(e) == 2"),
            "a malformed line is kept for the soundness check, never dropped: {pairs}"
        );
        // Listed: any issuer while nothing is listed, otherwise only a listed one.
        let listed = squeezed(&variable(&policy, "issuerListed"));
        assert!(
            listed.starts_with("size(variables.issuerLines) == 0 ||"),
            "{listed}"
        );
        assert!(
            listed.contains("e[0] == object.spec.subject.issuer"),
            "{listed}"
        );
        // The single prefix is read only while nothing is listed: no fallback.
        let expected = squeezed(&variable(&policy, "expectedPrefix"));
        assert!(
            expected.starts_with("size(variables.issuerLines) == 0 ? variables.usernamePrefix :"),
            "{expected}"
        );
        assert_eq!(expected.matches("variables.usernamePrefix").count(), 1);
        let first = squeezed(validations[0]["expression"].as_str().unwrap());
        for term in [
            "variables.isMediatore",
            "variables.isBroker",
            "variables.issuerPrefixesAreSound && variables.issuerListed && variables.expectedPrefix + object.spec.subject.id == request.userInfo.username",
        ] {
            assert!(first.contains(term), "{term} in {first}");
        }
        let message = squeezed(validations[0]["messageExpression"].as_str().unwrap());
        assert!(
            message.contains("' is not listed in issuerPrefixes of ConfigMap'"),
            "{message}"
        );
        assert_eq!(validations[0]["reason"], "Forbidden");
    }

    /// ADR-0072 decision 2.
    #[test]
    fn the_subject_policy_refuses_a_list_that_cannot_tell_its_issuers_apart() {
        let (policy, validations) = subject_policy();
        let sound = squeezed(&variable(&policy, "issuerPrefixesAreSound"));
        for term in [
            // every line a pair
            "variables.issuerPrefixes.all(e, size(e) == 2)",
            // no issuer twice
            "size(variables.issuerPrefixes.filter(b, b[0] == a[0])) == 1",
            // no prefix equal to another or the start of another
            "size(variables.issuerPrefixes.filter(b, b[1].startsWith(a[1]))) == 1",
        ] {
            assert!(sound.contains(term), "{term} in {sound}");
        }
        let message = squeezed(validations[0]["messageExpression"].as_str().unwrap());
        assert!(
            message.starts_with("!variables.issuerPrefixesAreSound ? 'issuerPrefixes of ConfigMap"),
            "{message}"
        );
    }

    /// ADR-0072 decision 3: validations 3 and 4.
    #[test]
    fn the_subject_policy_reserves_the_front_door_annotation_to_the_broker() {
        let (_, validations) = subject_policy();
        assert_eq!(
            validations.len(),
            6,
            "1 id, 2 immutable spec, 3 and 4 the mark, 5 and 6 the broker's metadata"
        );
        let create = squeezed(validations[2]["expression"].as_str().unwrap());
        assert_eq!(
            create,
            "request.operation != 'CREATE' || !variables.frontDoor.hasValue() || (variables.isMediatore && variables.frontDoor.value() == 'api')"
        );
        assert!(
            !create.contains("isBroker"),
            "the brokers list does not lift it"
        );
        let update = squeezed(validations[3]["expression"].as_str().unwrap());
        assert!(
            update.starts_with("request.operation != 'UPDATE' ||"),
            "{update}"
        );
        assert!(
            update.contains("variables.frontDoor.hasValue() == oldObject.metadata.?annotations[?'mediatore.io/front-door'].hasValue()")
                && update.contains("variables.frontDoor.orValue('') == oldObject.metadata.?annotations[?'mediatore.io/front-door'].orValue('')"),
            "neither added, changed nor removed: {update}"
        );
        assert!(!update.contains("isMediatore"), "binds the broker too");
        for v in &validations[2..4] {
            assert_eq!(v["reason"], "Forbidden");
        }
        // The self-check reads validation 3's refusal by this fragment of its message.
        let message = squeezed(validations[2]["messageExpression"].as_str().unwrap());
        assert!(
            message.contains(&format!(
                "'{}",
                FRONT_DOOR_POLICY_MESSAGE.replace('\'', "\\'")
            )),
            "{message}"
        );
    }

    /// ADR-0095 decision 3: validations 5 and 6 hold the broker's finalizer and the two labels
    /// it finds a sandbox by, against everyone but the broker, and name the very keys the
    /// broker writes. That an API server evaluates them so is `make kind-e2e-sandbox`'s.
    #[test]
    fn the_subject_policy_holds_the_brokers_finalizer_and_labels() {
        let (_, validations) = subject_policy();
        let finalizer = squeezed(validations[4]["expression"].as_str().unwrap());
        assert_eq!(
            finalizer,
            format!(
                "request.operation != 'UPDATE' || variables.isMediatore || ('{FINALIZER}' in object.metadata.?finalizers.orValue([])) == ('{FINALIZER}' in oldObject.metadata.?finalizers.orValue([]))"
            ),
            "neither added nor removed by anyone but the broker"
        );
        let labels = squeezed(validations[5]["expression"].as_str().unwrap());
        assert!(labels.starts_with("variables.isMediatore || ["), "{labels}");
        for key in [
            crate::kubestore::CLAIM_UID_LABEL,
            crate::kubestore::NODE_LABEL,
        ] {
            assert!(labels.contains(&format!("'{key}'")), "{key} in {labels}");
        }
        for term in [
            "request.operation == 'CREATE' ? !object.metadata.?labels[?k].hasValue()",
            "object.metadata.?labels[?k].hasValue() == oldObject.metadata.?labels[?k].hasValue()",
            "object.metadata.?labels[?k].orValue('') == oldObject.metadata.?labels[?k].orValue('')",
        ] {
            assert!(labels.contains(term), "{term} in {labels}");
        }
        for v in &validations[4..] {
            assert_eq!(v["reason"], "Forbidden");
            assert!(
                !squeezed(v["expression"].as_str().unwrap()).contains("isBroker"),
                "the brokers list does not lift it"
            );
        }
    }

    /// ADR-0095 decision 5: the broker's two `ConfigMap`s are written by the `Flux` reconciler
    /// alone, Flux's `kustomize-controller` unless the parameter's `configWriters` lists
    /// others; every other writer is refused, the broker included. That an API server
    /// evaluates it so is `make kind-e2e-sandbox`'s.
    #[test]
    fn the_teams_are_written_by_the_same_reconciler_as_the_brokers_configuration() {
        let teams = admission_docs("sandboxnamespace-guard.yaml");
        let config = admission_docs("configmap-guard.yaml");
        assert_eq!(teams[0]["spec"]["failurePolicy"], "Fail");
        let rule = &teams[0]["spec"]["matchConstraints"]["resourceRules"][0];
        assert_eq!(rule["resources"], serde_json::json!(["sandboxnamespaces"]));
        assert_eq!(
            rule["operations"],
            serde_json::json!(["CREATE", "UPDATE", "DELETE"])
        );
        assert_eq!(
            teams[0]["spec"]["variables"],
            config[0]["spec"]["variables"]
        );
        assert_eq!(
            teams[0]["spec"]["validations"][0]["expression"],
            config[0]["spec"]["validations"][0]["expression"]
        );
        let binding = &teams[1]["spec"];
        assert_eq!(binding["validationActions"], serde_json::json!(["Deny"]));
        assert_eq!(
            binding["paramRef"]["name"],
            config[1]["spec"]["paramRef"]["name"]
        );
        assert_eq!(binding["paramRef"]["namespace"], HOME);
        assert_eq!(binding["paramRef"]["parameterNotFoundAction"], "Deny");
    }

    #[test]
    fn the_configmap_guard_admits_the_reconciler_alone() {
        let docs = admission_docs("configmap-guard.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        assert_eq!(policy["spec"]["failurePolicy"], "Fail");
        let rule = &policy["spec"]["matchConstraints"]["resourceRules"][0];
        assert_eq!(rule["resources"], json!(["configmaps"]));
        assert_eq!(rule["operations"], json!(["CREATE", "UPDATE", "DELETE"]));
        assert_eq!(
            policy["spec"]["matchConstraints"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            HOME
        );
        let conditions = policy["spec"]["matchConditions"].as_array().unwrap();
        assert_eq!(conditions.len(), 1);
        assert_eq!(
            squeezed(conditions[0]["expression"].as_str().unwrap()),
            "request.namespace == params.metadata.namespace && request.name in ['mediatore-agentsandbox-subject-policy', 'mediatore-config']"
        );
        let writers = squeezed(&variable(policy, "writers"));
        assert_eq!(
            writers,
            "size(variables.listed) == 0 ? ['system:serviceaccount:flux-system:kustomize-controller'] : variables.listed",
            "Flux's reconciler unless the parameter says otherwise"
        );
        assert!(
            squeezed(&variable(policy, "listed"))
                .starts_with("params.data.?configWriters.orValue('')")
        );
        let validations = policy["spec"]["validations"].as_array().unwrap();
        assert_eq!(validations.len(), 1);
        assert_eq!(
            validations[0]["expression"], "request.userInfo.username in variables.writers",
            "no exemption, the broker's included"
        );
        let all = serde_json::to_string(&policy["spec"]).unwrap();
        assert!(
            !all.contains("params.data.broker"),
            "the broker only reads these ConfigMaps"
        );
        let binding = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
            .expect("the binding");
        assert_eq!(binding["spec"]["policyName"], policy["metadata"]["name"]);
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        assert_eq!(
            binding["spec"]["paramRef"],
            json!({
                "name": "mediatore-agentsandbox-subject-policy",
                "namespace": HOME,
                "parameterNotFoundAction": "Allow",
            }),
            "a first install has nothing to guard yet, and Deny would refuse its own creation"
        );
        // The base ships the key empty: Flux's reconciler is the default.
        let parameter = admission_docs("agentsandbox-subject.yaml")
            .into_iter()
            .find(|d| d["kind"] == "ConfigMap")
            .expect("the parameter");
        assert_eq!(
            parameter["data"]["configWriters"].as_str().map(str::trim),
            Some("")
        );
    }

    /// ADR-0072 decision 3: the key and the value in the CEL are the ones the broker writes
    /// and reads.
    #[test]
    fn the_annotation_the_policy_guards_is_the_one_the_broker_writes() {
        let (policy, validations) = subject_policy();
        assert_eq!(
            variable(&policy, "frontDoor"),
            format!("object.metadata.?annotations[?'{FRONT_DOOR_ANNOTATION}']")
        );
        let create = validations[2]["expression"].as_str().unwrap();
        assert!(
            create.contains(&format!("== '{FRONT_DOOR_API}'")),
            "{create}"
        );
        let update = validations[3]["expression"].as_str().unwrap();
        assert!(
            update.contains(&format!("[?'{FRONT_DOOR_ANNOTATION}']")),
            "{update}"
        );
        assert_eq!(
            policy["metadata"]["name"], SUBJECT_POLICY,
            "the self-check looks for this name in a refusal"
        );
    }

    // ----- ADR-0072 decision 5: the front-door self-check ------------------------------------------------

    fn api_error(code: u16, message: &str) -> kube::Error {
        kube::Error::Api(
            kube::core::Status::failure(message, "Forbidden")
                .with_code(code)
                .boxed(),
        )
    }

    fn refusal_by(validation_message: &str) -> String {
        format!(
            "agentsandboxes.mediatore.io \"mediatore-selfcheck-x\" is forbidden: ValidatingAdmissionPolicy '{SUBJECT_POLICY}' with binding '{SUBJECT_POLICY}' denied request: {validation_message}"
        )
    }

    #[test]
    fn the_front_door_check_passes_on_the_policys_refusal() {
        let answer = Err(api_error(
            403,
            &refusal_by(&format!(
                "{FRONT_DOOR_POLICY_MESSAGE}: it marks a sandbox the broker created through POST /v1/claims"
            )),
        ));
        judge_front_door_check("mediatore-selfcheck-x", answer).unwrap();
        // The probe is what the rule is about: the mark with a value that is not `api`.
        let probe = front_door_probe("mediatore-system");
        assert!(probe.name_any().starts_with(FRONT_DOOR_PROBE_PREFIX));
        assert_eq!(probe.namespace().as_deref(), Some("mediatore-system"));
        assert_eq!(
            probe
                .annotations()
                .get(FRONT_DOOR_ANNOTATION)
                .map(String::as_str),
            Some(FRONT_DOOR_PROBE_VALUE)
        );
        assert!(!created_through_the_api(&probe));
    }

    #[test]
    fn a_probe_that_is_admitted_or_refused_by_something_else_stops_the_broker() {
        let probe = front_door_probe("mediatore-system");
        assert!(matches!(
            judge_front_door_check("p", Ok(probe)),
            Err(FrontDoorCheckError::Admitted(name)) if name == "p"
        ));
        // The same policy, but a validation other than the mark's (an older policy).
        assert!(matches!(
            judge_front_door_check(
                "p",
                Err(api_error(403, &refusal_by("spec.subject.id is x")))
            ),
            Err(FrontDoorCheckError::Refused { code: 403, .. })
        ));
        // The same policy, unable to evaluate.
        for text in [
            "failed to configure binding: no params found for policy binding with `Deny` parameterNotFoundAction",
            "expression 'params.data.broker.trim()' resulted in error: no such key: broker",
        ] {
            assert!(matches!(
                judge_front_door_check("p", Err(api_error(403, &refusal_by(text)))),
                Err(FrontDoorCheckError::Parameter(_))
            ));
        }
        // RBAC, the schema, another policy whose name merely contains this one's.
        for (code, text) in [
            (
                403,
                "agentsandboxes.mediatore.io is forbidden: User \"x\" cannot create resource \"agentsandboxes\"",
            ),
            (
                422,
                "AgentSandbox.mediatore.io \"p\" is invalid: spec.ttlSeconds: Invalid value",
            ),
            (
                403,
                &format!(
                    "ValidatingAdmissionPolicy '{SUBJECT_POLICY}-copy' with binding 'b' denied request: {FRONT_DOOR_POLICY_MESSAGE}"
                ),
            ),
        ] {
            assert!(
                matches!(
                    judge_front_door_check("p", Err(api_error(code, text))),
                    Err(FrontDoorCheckError::Refused { .. })
                ),
                "{text}"
            );
        }
        assert!(matches!(
            judge_front_door_check("p", Err(kube::Error::LinesCodecMaxLineLengthExceeded)),
            Err(FrontDoorCheckError::Unreachable(_))
        ));
    }

    fn status_refusal_by(policy: &str, validation_message: &str) -> String {
        format!(
            "agentsandboxes.mediatore.io \"mediatore-selfcheck-x\" is forbidden: ValidatingAdmissionPolicy '{policy}' with binding '{policy}' denied request: {validation_message}"
        )
    }

    /// ADR-0095 decision 1: the status self-check passes on the status policy's refusal of
    /// its probe and on nothing else.
    #[test]
    fn the_status_check_passes_on_the_status_policys_refusal_alone() {
        let proof = status_refusal_by(
            STATUS_POLICY,
            &format!("{STATUS_POLICY_MESSAGE}, and no AgentSandbox is admitted with it"),
        );
        judge_status_check("p", Err(api_error(403, &proof))).unwrap();

        // Admitted: the binding is gone (the case a deleted binding gives).
        let probe = status_probe("mediatore-system");
        assert!(matches!(
            judge_status_check("p", Ok(probe)),
            Err(StatusCheckError::Admitted(name)) if name == "p"
        ));
        // The policy, unable to read its parameter.
        assert!(matches!(
            judge_status_check(
                "p",
                Err(api_error(
                    403,
                    &status_refusal_by(
                        STATUS_POLICY,
                        "failed to configure binding: no params found for policy binding with `Deny` parameterNotFoundAction"
                    )
                ))
            ),
            Err(StatusCheckError::Parameter(_))
        ));
        // The subject policy, a policy whose name contains this one's, RBAC.
        for (code, text) in [
            (403, status_refusal_by(SUBJECT_POLICY, STATUS_POLICY_MESSAGE)),
            (
                403,
                status_refusal_by(&format!("{STATUS_POLICY}-copy"), STATUS_POLICY_MESSAGE),
            ),
            (
                403,
                "agentsandboxes.mediatore.io is forbidden: User \"x\" cannot create resource \"agentsandboxes\"".to_owned(),
            ),
        ] {
            assert!(
                matches!(
                    judge_status_check("p", Err(api_error(code, &text))),
                    Err(StatusCheckError::Refused { .. })
                ),
                "{text}"
            );
        }
        assert!(matches!(
            judge_status_check("p", Err(kube::Error::LinesCodecMaxLineLengthExceeded)),
            Err(StatusCheckError::Unreachable(_))
        ));
    }

    /// The status probe is one the subject policy admits from the broker (no mark, none of
    /// the broker's labels), so that only the status policy can refuse it, and it carries the
    /// annotation the status policy refuses.
    #[test]
    fn the_status_probe_is_refused_by_the_status_policy_alone() {
        let probe = status_probe("mediatore-system");
        assert!(probe.name_any().starts_with(FRONT_DOOR_PROBE_PREFIX));
        assert_eq!(probe.namespace().as_deref(), Some("mediatore-system"));
        assert!(!probe.annotations().contains_key(FRONT_DOOR_ANNOTATION));
        assert_eq!(probe.labels(), &BTreeMap::new());
        assert_eq!(probe.finalizers(), &[] as &[String]);
        assert!(probe.annotations().contains_key(SELFCHECK_ANNOTATION));
        // The key the policy reads, and the message the check reads, are the policy's.
        let docs = admission_docs("agentsandbox-status.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        assert_eq!(policy["metadata"]["name"], STATUS_POLICY);
        let probe_rule = &policy["spec"]["validations"][1];
        assert_eq!(
            squeezed(probe_rule["expression"].as_str().unwrap()),
            format!(
                "(has(request.subResource) && request.subResource == 'status') || !object.metadata.?annotations[?'{SELFCHECK_ANNOTATION}'].hasValue()"
            )
        );
        assert!(
            probe_rule["message"]
                .as_str()
                .unwrap()
                .starts_with(STATUS_POLICY_MESSAGE)
        );
        assert_eq!(probe_rule["reason"], "Forbidden");
    }

    /// How the three policies that name the broker spell "the request is from the broker":
    /// the key `broker` of their one parameter, never a literal (ADR-0056 decision 4).
    const FROM_THE_BROKER: &str = "request.userInfo.username == params.data.broker.trim()";

    /// The status carries the claim record (ADR-0034), so the status subresource is the
    /// broker's alone whatever a namespace Role grants: one policy, failing closed, on
    /// every write of `agentsandboxes/status`, admitting the one username its parameter
    /// names, and bound with `Deny`.
    #[test]
    fn the_status_policy_admits_the_broker_alone_and_denies() {
        let docs = admission_docs("agentsandbox-status.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        assert_eq!(policy["spec"]["failurePolicy"], "Fail");
        assert!(
            policy["spec"]["matchConditions"].is_null(),
            "a match condition would let a request past the policy"
        );
        let rules = policy["spec"]["matchConstraints"]["resourceRules"]
            .as_array()
            .unwrap();
        assert_eq!(
            rules.len(),
            2,
            "the status writes, and the self-check's creates"
        );
        let rule = &rules[0];
        assert_eq!(rule["apiGroups"], json!(["mediatore.io"]));
        assert_eq!(rule["resources"], json!(["agentsandboxes/status"]));
        assert_eq!(rule["operations"], json!(["UPDATE"]));
        assert_eq!(rules[1]["apiGroups"], json!(["mediatore.io"]));
        assert_eq!(rules[1]["resources"], json!(["agentsandboxes"]));
        assert_eq!(rules[1]["operations"], json!(["CREATE"]));
        let validations = policy["spec"]["validations"].as_array().unwrap();
        assert_eq!(validations.len(), 2);
        assert_eq!(
            squeezed(validations[0]["expression"].as_str().unwrap()),
            format!(
                "!(has(request.subResource) && request.subResource == 'status') || {FROM_THE_BROKER}"
            ),
            "every status write: the broker, as the parameter names it, and nobody else"
        );
        let binding = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
            .expect("the binding");
        assert_eq!(binding["spec"]["policyName"], policy["metadata"]["name"]);
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        assert!(
            binding["spec"]["matchResources"].is_null(),
            "bound everywhere: a namespace left out would be ungoverned"
        );
    }

    /// ADR-0056 decision 4 and open question 3: the subject, status and entries policies
    /// read the broker's username from one place, the key `broker` of the `ConfigMap`
    /// `mediatore-agentsandbox-subject-policy` in the broker's namespace, and none carries
    /// a `ServiceAccount` username of its own. Each is bound to that one object, by name
    /// and namespace, with `parameterNotFoundAction: Deny`, and fails closed
    /// (`failurePolicy: Fail`): without the parameter, or without the key, nothing is
    /// admitted. That an API server evaluates it so (a match condition reading `params`, a
    /// namespaced parameter for a cluster-scoped request) is what the kind tiers prove.
    #[test]
    fn the_three_policies_read_the_broker_from_one_parameter_and_deny_without_it() {
        let subject = admission_docs("agentsandbox-subject.yaml");
        let parameter = subject
            .iter()
            .find(|d| d["kind"] == "ConfigMap")
            .expect("the parameter");
        assert_eq!(
            parameter["metadata"]["name"],
            "mediatore-agentsandbox-subject-policy"
        );
        assert_eq!(parameter["metadata"]["namespace"], HOME);
        assert_eq!(
            parameter["data"]["broker"], BROKER_USERNAME,
            "the ServiceAccount of deploy/base/serviceaccount.yaml in the base's namespace"
        );
        let account = &deploy_docs("base/serviceaccount.yaml")[0];
        assert_eq!(
            format!(
                "system:serviceaccount:{HOME}:{}",
                account["metadata"]["name"].as_str().unwrap()
            ),
            BROKER_USERNAME
        );

        for file in [
            "agentsandbox-subject.yaml",
            "agentsandbox-status.yaml",
            "clusterstaticentry-mediatore.yaml",
        ] {
            let docs = admission_docs(file);
            let policy = docs
                .iter()
                .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
                .expect("the policy");
            assert_eq!(policy["spec"]["failurePolicy"], "Fail", "{file}");
            assert_eq!(
                policy["spec"]["paramKind"],
                json!({"apiVersion": "v1", "kind": "ConfigMap"}),
                "{file}"
            );
            let binding = docs
                .iter()
                .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
                .expect("the binding");
            assert_eq!(
                binding["spec"]["paramRef"],
                json!({
                    "name": "mediatore-agentsandbox-subject-policy",
                    "namespace": HOME,
                    "parameterNotFoundAction": "Deny",
                }),
                "{file}"
            );
            assert_eq!(
                binding["spec"]["validationActions"],
                json!(["Deny"]),
                "{file}"
            );
            // No expression spells a ServiceAccount: the parameter is the only place.
            let expressions = serde_json::to_string(&policy["spec"]).unwrap();
            assert!(
                !expressions.contains("system:serviceaccount:"),
                "{file} carries a literal username"
            );
            assert!(expressions.contains(FROM_THE_BROKER), "{file}");
        }
        // Where each reads it: the subject policy's exemption, and (the status policy's one
        // validation and the entries policy's two uses are held by their own tests).
        let subject_policy = subject
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        let exemption = subject_policy["spec"]["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "isMediatore")
            .expect("the broker's exemption");
        assert_eq!(exemption["expression"], FROM_THE_BROKER);
    }

    /// The messages of the validations the entries policy carried before it claimed an entry
    /// by what it is: every one must still be there. Two were reworded when the policy took
    /// a second parent shape (ADR-0049 decision 11): the node's key is no longer always an
    /// EK hash, and the parent may be an x509pop agent. One when the claim's user widened to
    /// 24 hex (ADR-0101), and again when it became the proxy's own (ADR-0110).
    const KEPT_ENTRY_VALIDATIONS: [&str; 15] = [
        "mediatore may only declare entries named mediatore-*",
        "spiffeID must be spiffe://<td>/banlieue/node/<node-key> or spiffe://<td>/banlieue/claim/<uuid>",
        "parentID must be a tpm agent ID, spiffe://<td>/spire/agent/tpm/<ek-hash>, or an x509pop agent ID, spiffe://<td>/spire/agent/x509pop/<issuer-cn>/<subject-cn>",
        "spiffeID and parentID must be in the same trust domain",
        "a node entry's EK hash must equal its parent agent's EK hash",
        "selectors must be unix workload selectors",
        "a node entry must select unix:uid:0",
        "a claim entry must select exactly one unix:user:sp-<24 hex> (or, for one release, sb-<24 hex> or sb-<12 hex>; ADR-0101, ADR-0110)",
        "mediatore entries are never admin",
        "mediatore entries are never downstream",
        "mediatore entries never use an SVIDStore",
        "mediatore entries never federate",
        "mediatore entries carry no DNS names",
        "className is required (the controller manager ignores classless resources)",
        "x509SVIDTTL must be at most 4h",
    ];

    /// ADR-0056 decision 4: the entries policy claims an entry by what it is, whoever
    /// sends it, and says who may send one. The CEL itself is proven by an API server
    /// (the kind gateway tier's dry runs); what is held here is that the file still says
    /// it: one match condition of four ways, none of the three object tests tied to a
    /// sender, the sender validation first with the message the broker's self-check
    /// reads, every earlier validation still present, and bound with `Deny`.
    #[test]
    fn the_entries_policy_claims_an_entry_by_what_it_is_and_names_its_one_sender() {
        const BROKER: &str = FROM_THE_BROKER;
        let docs = admission_docs("clusterstaticentry-mediatore.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        assert_eq!(policy["metadata"]["name"], mediatore_spire::ENTRIES_POLICY);
        assert_eq!(policy["spec"]["failurePolicy"], "Fail");
        let rule = &policy["spec"]["matchConstraints"]["resourceRules"][0];
        assert_eq!(rule["resources"], json!(["clusterstaticentries"]));
        assert_eq!(rule["operations"], json!(["CREATE", "UPDATE"]));

        let conditions = policy["spec"]["matchConditions"].as_array().unwrap();
        assert_eq!(
            conditions.len(),
            1,
            "conditions are ANDed: a second one would narrow what is claimed"
        );
        let claimed = conditions[0]["expression"].as_str().unwrap();
        let ways: Vec<&str> = claimed.split(" || ").collect();
        assert_eq!(ways.len(), 5, "{claimed}");
        assert_eq!(ways[0], BROKER, "whatever the broker sends is judged");
        assert!(
            ways[1].contains("object.metadata.name.startsWith('mediatore-')"),
            "by its name: {}",
            ways[1]
        );
        let label = mediatore_spire::MANAGED_BY_LABEL;
        let managed_by = mediatore_spire::MANAGED_BY;
        assert!(
            ways[2].contains(&format!(
                "object.metadata.labels['{label}'] == '{managed_by}'"
            )),
            "by the label the broker sets: {}",
            ways[2]
        );
        assert!(
            ways[3].contains("object.spec.spiffeID.matches('^spiffe://[^/]+/banlieue/')"),
            "by its path, in any trust domain: {}",
            ways[3]
        );
        assert!(
            ways[4].contains("object.spec.spiffeID.matches('^spiffe://[^/]+/mediatore(/|$)')"),
            "the broker's own identity, which no entry may carry (ADR-0095 decision 4): {}",
            ways[4]
        );
        for way in &ways[1..] {
            assert!(
                !way.contains("request."),
                "an object test tied to the request is the fail-open this replaced: {way}"
            );
        }

        let validations = policy["spec"]["validations"].as_array().unwrap();
        let sender = &validations[0];
        assert_eq!(
            sender["expression"],
            format!(
                "{BROKER} || (request.operation == 'UPDATE' && oldObject.spec == object.spec && has(oldObject.metadata.labels) == has(object.metadata.labels) && (!has(object.metadata.labels) || oldObject.metadata.labels == object.metadata.labels))"
            ),
            "the broker's ServiceAccount, or an update that declares nothing and leaves the labels the broker lists by"
        );
        assert_eq!(
            sender["message"],
            mediatore_spire::ENTRIES_POLICY_SENDER_MESSAGE,
            "the broker's self-check reads this message: change both or neither"
        );
        assert_eq!(sender["reason"], "Forbidden");
        // What the policy refused before, it still refuses: every earlier validation.
        for kept in KEPT_ENTRY_VALIDATIONS {
            assert!(
                validations[1..].iter().any(|v| v["message"] == kept),
                "the validation is gone: {kept}"
            );
        }
        // ADR-0095 decision 4: a claim entry carries its own X.509 bound, a JWT-SVID none
        // longer than 4h.
        let by_message = |m: &str| {
            validations
                .iter()
                .find(|v| v["message"] == m)
                .unwrap_or_else(|| panic!("no validation {m}"))["expression"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            by_message("a claim entry must carry x509SVIDTTL"),
            "!variables.isClaim || has(object.spec.x509SVIDTTL)"
        );
        assert_eq!(
            by_message("jwtSVIDTTL must be at most 4h"),
            "!has(object.spec.jwtSVIDTTL) || duration(object.spec.jwtSVIDTTL) <= duration('4h')"
        );
        assert_eq!(validations.len(), 19);

        let binding = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
            .expect("the binding");
        assert_eq!(binding["spec"]["policyName"], policy["metadata"]["name"]);
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        // Bound everywhere. Its parameter, and what a missing one does, is held by
        // `the_three_policies_read_the_broker_from_one_parameter_and_deny_without_it`.
        assert!(binding["spec"]["matchResources"].is_null());
    }

    /// ADR-0095 decision 6: the parameter's optional `className` pins the class of every
    /// entry the policy claims. Blank or absent, nothing is pinned, as before; set, an entry
    /// of another class is refused, the broker's included, and an update that declares
    /// nothing (spec unchanged) is not judged by it. The base ships the key blank; the kind
    /// overlay sets it to the class its broker writes, so every tier runs with it. That an
    /// API server evaluates it so is `make kind-e2e-sandbox`'s.
    #[test]
    fn the_entries_policy_pins_the_class_the_parameter_names_and_only_then() {
        let docs = admission_docs("clusterstaticentry-mediatore.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        assert_eq!(
            squeezed(&variable(policy, "pinnedClass")),
            "params.data.?className.orValue('').trim()",
            "optional: an absent key is the blank one"
        );
        let validations = policy["spec"]["validations"].as_array().unwrap();
        let at = |m: &str| {
            validations
                .iter()
                .position(|v| v["message"] == m)
                .unwrap_or_else(|| panic!("no validation {m}"))
        };
        let required =
            at("className is required (the controller manager ignores classless resources)");
        let pinned = at(
            "className must be the class named by the key className of ConfigMap mediatore-agentsandbox-subject-policy",
        );
        assert_eq!(
            pinned,
            required + 1,
            "the pin is judged right after the class is required"
        );
        let pin = &validations[pinned];
        assert_eq!(
            squeezed(pin["expression"].as_str().unwrap()),
            "variables.pinnedClass == '' || (request.operation == 'UPDATE' && oldObject.spec == object.spec) || object.spec.?className.orValue('') == variables.pinnedClass"
        );
        let says = squeezed(pin["messageExpression"].as_str().unwrap());
        assert!(
            says.contains("variables.pinnedClass")
                && says.contains("object.spec.?className.orValue('')"),
            "the refusal names both classes: {says}"
        );
        assert_eq!(pin["reason"], "Forbidden");
        assert!(
            !squeezed(pin["expression"].as_str().unwrap()).contains("request.userInfo"),
            "the pin holds whoever sends the entry, the broker included"
        );

        // The base ships the key blank: nothing pinned until the platform team says so.
        let parameter = admission_docs("agentsandbox-subject.yaml")
            .into_iter()
            .find(|d| d["kind"] == "ConfigMap")
            .expect("the parameter");
        assert_eq!(
            parameter["data"]["className"].as_str().map(str::trim),
            Some("")
        );

        // The kind overlay pins the class its broker writes, so every tier runs pinned.
        let dir = format!("{}/../../dev/kind/broker", env!("CARGO_MANIFEST_DIR"));
        let kustomization: serde_json::Value = serde_saphyr::from_str(
            &std::fs::read_to_string(format!("{dir}/kustomization.yaml")).unwrap(),
        )
        .unwrap();
        let overlay = kustomization["patches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p["patch"].as_str())
            .map(|p| serde_saphyr::from_str::<serde_json::Value>(p).unwrap())
            .find(|p| p["metadata"]["name"] == "mediatore-agentsandbox-subject-policy")
            .expect("the kind overlay patches the parameter");
        let config: serde_json::Value = serde_saphyr::from_str(
            &std::fs::read_to_string(format!("{dir}/mediatore.yaml")).unwrap(),
        )
        .unwrap();
        let class = config["spire"]["entries"]["class_name"].as_str().unwrap();
        assert_eq!(
            overlay["data"]["className"].as_str().map(str::trim),
            Some(class),
            "the kind parameter pins the class the kind broker writes"
        );
    }

    /// ADR-0049 decision 11: the entries policy takes two parent shapes and no third, and
    /// holds a node entry to its parent's key only where it can. The CEL is proven by an API
    /// server (the kind gateway tier's dry runs); what is held here is that the file says it:
    /// the tpm shape as it always was, the x509pop shape as exactly two segments of the
    /// common-name alphabet with the dot segments refused, the parent validation their
    /// disjunction, and the equal-key rule word for word, skipped only for a parent that is
    /// not a tpm agent.
    #[test]
    fn the_entries_policy_admits_a_tpm_or_an_x509pop_parent_and_no_third() {
        let docs = admission_docs("clusterstaticentry-mediatore.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy");
        let variable = |name: &str| {
            policy["spec"]["variables"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == name)
                .unwrap_or_else(|| panic!("no variable {name}"))["expression"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(variable("hex64"), "'[0-9a-f]{64}'");
        assert_eq!(
            variable("seg"),
            format!(
                "'[A-Za-z0-9._-]{{1,{}}}'",
                mediatore_spire::x509pop::MAX_COMMON_NAME_LEN
            ),
            "the alphabet and length validate_common_name holds a common name to"
        );
        assert_eq!(
            variable("tpmParent"),
            "object.spec.parentID.matches(variables.td + '/spire/agent/tpm/' + variables.hex64 + '$')"
        );
        assert_eq!(
            variable("x509popParent"),
            "object.spec.parentID.matches(variables.td + '/spire/agent/x509pop/' + variables.seg + '/' + variables.seg + '$') && !object.spec.parentID.matches('/[.]{1,2}(/|$)')",
            "exactly two segments, anchored, and neither . nor .."
        );
        let validations = policy["spec"]["validations"].as_array().unwrap();
        let by_message = |starts: &str| {
            validations
                .iter()
                .find(|v| v["message"].as_str().is_some_and(|m| m.starts_with(starts)))
                .unwrap_or_else(|| panic!("no validation saying {starts}"))["expression"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            by_message("parentID must be a tpm agent ID"),
            "variables.tpmParent || variables.x509popParent"
        );
        assert_eq!(
            by_message("a node entry's EK hash must equal"),
            "!variables.isNode || !variables.tpmParent || object.spec.spiffeID.split('/banlieue/node/')[1] == object.spec.parentID.split('/spire/agent/tpm/')[1]",
            "the equal-key rule, kept for a tpm parent and skipped for no other reason"
        );
        // No validation names a parent shape besides these two.
        let parents = validations
            .iter()
            .filter(|v| {
                v["expression"]
                    .as_str()
                    .is_some_and(|e| e.contains("Parent"))
            })
            .count();
        assert_eq!(parents, 2);
    }

    /// The gateway's entries are the platform team's and stay the gateway policy's alone:
    /// none of the shipped ones carries a sign by which the broker's policy claims an
    /// entry, and the gateway policy claims by a path the broker's shapes never have.
    #[test]
    fn the_shipped_gateway_entries_carry_none_of_the_signs_of_a_brokers_entry() {
        let path = format!(
            "{}/../../deploy/gateway/clusterstaticentries.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let docs: Vec<serde_json::Value> =
            serde_saphyr::from_multiple(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entries: Vec<&serde_json::Value> = docs
            .iter()
            .filter(|d| d["kind"] == "ClusterStaticEntry")
            .collect();
        assert!(!entries.is_empty(), "no gateway entry was read from {path}");
        for entry in entries {
            let name = entry["metadata"]["name"].as_str().unwrap();
            assert!(!name.starts_with("mediatore-"), "{name}");
            assert!(
                entry["metadata"]["labels"][mediatore_spire::MANAGED_BY_LABEL].is_null(),
                "{name} carries the broker's label"
            );
            let id = entry["spec"]["spiffeID"].as_str().unwrap();
            let after_td = id.strip_prefix("spiffe://").and_then(|r| r.split_once('/'));
            let Some((_, id_path)) = after_td else {
                panic!("{name}: {id} is not a SPIFFE ID with a path");
            };
            assert!(
                id_path == "gateway" || id_path.starts_with("gateway/"),
                "{name}: {id}"
            );
            assert!(!id_path.starts_with("banlieue/"), "{name}: {id}");
        }
        let gateway = admission_docs("clusterstaticentry-gateway.yaml");
        assert_eq!(
            gateway[0]["spec"]["matchConditions"][0]["expression"],
            "has(object.spec.spiffeID) && object.spec.spiffeID.matches('^spiffe://[^/]+/gateway(/.*)?$')"
        );
    }

    #[test]
    fn the_gateway_entry_policy_admits_one_authorizer_id_per_gateway_named_as_its_object() {
        // ADR-0103 decision 1 and question 1: the shape the policy admits, read from the file
        // and evaluated as CEL's `matches` does (an RE2 search), holds the label rule the
        // broker holds, and no longer the shared ID.
        let docs = admission_docs("clusterstaticentry-gateway.yaml");
        let policy = &docs[0]["spec"];
        let td = policy["variables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == "td")
            .unwrap()["expression"]
            .as_str()
            .unwrap()
            .to_owned();
        let validations = policy["validations"].as_array().unwrap();
        let shape = cel_literals(validations[0]["expression"].as_str().unwrap()).concat();
        let re = regex::Regex::new(&format!("{}{shape}", cel_literals(&td).concat())).unwrap();
        for admitted in [
            "spiffe://sandbox.test/gateway",
            "spiffe://sandbox.test/gateway/authorizer/gateway-01",
            "spiffe://sandbox.test/gateway/authorizer/a",
        ] {
            assert!(re.is_match(admitted), "{admitted}");
        }
        for refused in [
            "spiffe://sandbox.test/gateway/authorizer",
            "spiffe://sandbox.test/gateway/authorizer/",
            "spiffe://sandbox.test/gateway/authorizer/Gateway-01",
            "spiffe://sandbox.test/gateway/authorizer/-gw",
            "spiffe://sandbox.test/gateway/authorizer/gw-",
            "spiffe://sandbox.test/gateway/authorizer/gw.01",
            "spiffe://sandbox.test/gateway/authorizer/gw/x",
            "spiffe://sandbox.test/gateway/other",
        ] {
            assert!(!re.is_match(refused), "{refused}");
        }
        // The same labels as the broker's own test, both ways.
        let naming = mediatore_spire::Naming {
            trust_domain: "sandbox.test".into(),
        };
        for label in [
            "gw",
            "gateway-01",
            "Gw",
            "-g",
            "g-",
            "g.1",
            &"a".repeat(63),
            &"a".repeat(64),
        ] {
            let id = format!("spiffe://sandbox.test/gateway/authorizer/{label}");
            assert_eq!(
                re.is_match(&id),
                naming.is_gateway_authorizer(&id),
                "{label}: the policy and the broker agree"
            );
        }
        let named = validations[1]["expression"].as_str().unwrap();
        assert!(
            named.contains("object.metadata.name ==") && named.contains("'-authorizer'"),
            "{named}"
        );
    }

    /// The `ClusterSPIFFEID` policy (ADR-0075) and its variables, by name.
    fn clusterspiffeid_policy() -> (serde_json::Value, serde_json::Value) {
        let docs = admission_docs("clusterspiffeid.yaml");
        let policy = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicy")
            .expect("the policy")
            .clone();
        let binding = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
            .expect("the binding")
            .clone();
        (policy, binding)
    }

    /// The single-quoted CEL string literals of an expression, in order.
    fn cel_literals(expression: &str) -> Vec<String> {
        expression
            .split('\'')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// What the policy's regular expressions decide about a template, evaluated with the
    /// expressions read from the file (CEL's `matches` is an unanchored RE2 search, as
    /// `Regex::is_match` is): a wholly literal first segment, and which of the reserved
    /// first segments it is. The selectors of decision 4 are not judged here.
    // Four independent CEL variables, mirrored one to one: an enum would hide which one said what.
    #[allow(clippy::struct_excessive_bools)]
    struct TemplateVerdict {
        literal: bool,
        reserved: bool,
        broker_path: bool,
        broker_exact: bool,
    }

    fn judge_template(policy: &serde_json::Value, template: &str) -> TemplateVerdict {
        let variable = |name: &str| {
            policy["spec"]["variables"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == name)
                .unwrap_or_else(|| panic!("no variable {name}"))["expression"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        let authority = cel_literals(&variable("authority")).concat();
        let matches = |suffix: &str| {
            regex::Regex::new(&format!("{authority}{suffix}"))
                .unwrap()
                .is_match(template)
        };
        // Each variable is `variables.template.matches(variables.authority + '<suffix>')`,
        // `literal` two of them: the shape and the dot segment it refuses.
        let literal = cel_literals(&variable("literal"));
        let [shape, dots] = literal.as_slice() else {
            panic!("literal: {literal:?}");
        };
        let one = |name: &str| {
            let l = cel_literals(&variable(name));
            assert_eq!(l.len(), 1, "{name}: {l:?}");
            matches(&l[0])
        };
        TemplateVerdict {
            literal: matches(shape) && !matches(dots),
            reserved: one("reserved"),
            broker_path: one("brokerPath"),
            broker_exact: one("brokerExact"),
        }
    }

    /// The live template of 2026-11-27, which let a pod choose its own SPIFFE ID.
    const ANNOTATION_TEMPLATE: &str =
        r#"spiffe://{{ .TrustDomain }}{{ index .PodMeta.Annotations "x/id" }}"#;
    /// The SPIRE chart's three default `ClusterSPIFFEID`s (fallback, OIDC discovery
    /// provider, test keys) all render this.
    const CHART_TEMPLATE: &str = "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}";

    /// ADR-0075 decisions 2 to 4: the policy's own regular expressions, read from the file and
    /// run here, admit a template whose path begins with a wholly literal segment that is not
    /// reserved, and refuse the broker's, the gateways' and a templated first segment. The
    /// validations combine the variables as this test does, word for word.
    #[test]
    fn the_clusterspiffeid_policy_refuses_the_reserved_paths_and_any_templated_first_segment() {
        let (policy, _) = clusterspiffeid_policy();
        let admitted = |t: &str| {
            let v = judge_template(&policy, t);
            v.literal && !v.reserved && (!v.broker_path || v.broker_exact)
        };
        for t in [
            CHART_TEMPLATE,
            "spiffe://{{.TrustDomain}}/ns/x/sa/y",
            "spiffe://{{- .TrustDomain -}}/workload",
            "spiffe://example.org/ns/{{ .PodMeta.Namespace }}",
            "spiffe://{{ .TrustDomain }}/intruder",
            "spiffe://{{ .TrustDomain }}/banlieue-tools/x",
            "spiffe://{{ .TrustDomain }}/gateways",
            "spiffe://{{ .TrustDomain }}/ns/banlieue/sa/gateway",
            // The broker's own path: admitted here, then held to its selectors (decision 4).
            "spiffe://{{ .TrustDomain }}/mediatore",
        ] {
            assert!(admitted(t), "refused: {t}");
        }
        for t in [
            "spiffe://{{ .TrustDomain }}/banlieue/claim/6b0a3e9c-1f4d-4c2e-9a7b-0d1e2f3a4b5c",
            "spiffe://{{ .TrustDomain }}/banlieue/node/ec00000000000000000000000000000000000000000000000000000000000007",
            "spiffe://{{ .TrustDomain }}/banlieue",
            "spiffe://{{ .TrustDomain }}/banlieue/{{ .PodMeta.Name }}",
            "spiffe://{{ .TrustDomain }}/gateway",
            "spiffe://{{ .TrustDomain }}/gateway/authorizer",
            "spiffe://other.example/banlieue/claim/6b0a3e9c-1f4d-4c2e-9a7b-0d1e2f3a4b5c",
            "spiffe://{{ .TrustDomain }}/mediatore/x",
            ANNOTATION_TEMPLATE,
            "spiffe://{{ .TrustDomain }}/{{ .PodMeta.Namespace }}/x",
            "spiffe://{{ .TrustDomain }}/ns-{{ .PodMeta.Namespace }}/x",
            r#"spiffe://{{ .TrustDomain }}/banlieue{{ "/claim/x" }}"#,
            "spiffe://{{ .TrustDomain }}/./banlieue/claim/x",
            "spiffe://{{ .TrustDomain }}/../gateway",
            "spiffe://{{ .TrustDomain }}//banlieue/claim/x",
            "spiffe://{{ .TrustDomain }}",
            "spiffe://{{ .NodeMeta.Name }}/ns/x",
            "spiffe://{{ .TrustDomain }}/ns/x\n/banlieue",
            "",
        ] {
            assert!(!admitted(t), "admitted: {t:?}");
        }
        let v = judge_template(&policy, "spiffe://{{ .TrustDomain }}/mediatore");
        assert!(v.broker_path && v.broker_exact);

        // The validations say what `admitted` says, in this order, from these variables.
        let validations = policy["spec"]["validations"].as_array().unwrap();
        let expressions: Vec<&str> = validations
            .iter()
            .map(|v| v["expression"].as_str().unwrap())
            .collect();
        assert_eq!(
            expressions,
            [
                "variables.literal",
                "!variables.reserved",
                "!variables.brokerPath || (variables.brokerExact && variables.selectsTheBroker)",
            ]
        );
        for v in validations {
            assert_eq!(v["reason"], "Forbidden");
        }
        assert_eq!(
            policy["spec"]["variables"][0],
            json!({
                "name": "template",
                "expression": "has(object.spec) && has(object.spec.spiffeIDTemplate) ? object.spec.spiffeIDTemplate : ''",
            }),
            "an absent template is the empty string, which no shape admits"
        );
    }

    /// ADR-0075 decisions 1, 4, 5 and 6: every principal, CREATE and UPDATE, failing closed,
    /// an unchanged spec left alone, the broker's path held to the broker's namespace and
    /// `ServiceAccount` from the one parameter, and a base binding with no exclusion.
    #[test]
    fn the_clusterspiffeid_policy_judges_every_principal_and_holds_the_brokers_path_to_the_parameter()
     {
        let (policy, binding) = clusterspiffeid_policy();
        assert_eq!(policy["metadata"]["name"], "mediatore-clusterspiffeid");
        assert_eq!(policy["spec"]["failurePolicy"], "Fail");
        assert_eq!(
            policy["spec"]["paramKind"],
            json!({"apiVersion": "v1", "kind": "ConfigMap"})
        );
        assert_eq!(
            policy["spec"]["matchConstraints"]["resourceRules"],
            json!([{
                "apiGroups": ["spire.spiffe.io"],
                "apiVersions": ["v1alpha1"],
                "operations": ["CREATE", "UPDATE"],
                "resources": ["clusterspiffeids"],
            }])
        );
        assert_eq!(
            policy["spec"]["matchConditions"],
            json!([{
                "name": "declares-something",
                "expression": "request.operation == 'CREATE' || oldObject.spec != object.spec",
            }]),
            "one condition, and none on the requester"
        );
        let variable = |name: &str| {
            policy["spec"]["variables"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["name"] == name)
                .unwrap_or_else(|| panic!("no variable {name}"))["expression"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(
            variable("broker"),
            "params.data.broker.trim().split(':')",
            "the one parameter the other three policies read"
        );
        assert_eq!(
            variable("selectsTheBroker"),
            "size(variables.broker) == 4 && variables.broker[0] == 'system' && variables.broker[1] == 'serviceaccount' && \
has(object.spec.namespaceSelector) && has(object.spec.namespaceSelector.matchLabels) && \
'kubernetes.io/metadata.name' in object.spec.namespaceSelector.matchLabels && \
object.spec.namespaceSelector.matchLabels['kubernetes.io/metadata.name'] == variables.broker[2] && \
has(object.spec.workloadSelectorTemplates) && \
object.spec.workloadSelectorTemplates.exists(s, s == 'k8s:sa:' + variables.broker[3]) && \
(!has(object.spec.admin) || !object.spec.admin) && \
(!has(object.spec.downstream) || !object.spec.downstream)"
        );
        let policy_text = serde_json::to_string(&policy["spec"]).unwrap();
        assert!(!policy_text.contains("system:serviceaccount:"));
        assert!(!policy_text.contains("request.userInfo"));

        assert_eq!(binding["spec"]["policyName"], "mediatore-clusterspiffeid");
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        assert_eq!(
            binding["spec"]["paramRef"],
            json!({
                "name": "mediatore-agentsandbox-subject-policy",
                "namespace": HOME,
                "parameterNotFoundAction": "Deny",
            })
        );
        assert!(
            binding["spec"]["matchResources"].is_null(),
            "no exclusion in the base (decision 7)"
        );
    }

    /// ADR-0075 decision 4: the base's own `ClusterSPIFFEID` is what the policy admits for
    /// `/mediatore`, against the base's own parameter.
    #[test]
    fn the_bases_clusterspiffeid_is_the_one_the_policy_admits_for_the_brokers_path() {
        let (policy, _) = clusterspiffeid_policy();
        let path = format!(
            "{}/../../deploy/base/clusterspiffeid.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let base: serde_json::Value =
            serde_saphyr::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let template = base["spec"]["spiffeIDTemplate"].as_str().unwrap();
        let v = judge_template(&policy, template);
        assert!(v.literal && !v.reserved && v.broker_path && v.broker_exact);
        let parameter = admission_docs("agentsandbox-subject.yaml")
            .into_iter()
            .find(|d| d["kind"] == "ConfigMap")
            .expect("the parameter");
        let broker: Vec<String> = parameter["data"]["broker"]
            .as_str()
            .unwrap()
            .trim()
            .split(':')
            .map(str::to_owned)
            .collect();
        assert_eq!(broker.len(), 4);
        assert_eq!(
            base["spec"]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"],
            broker[2]
        );
        let selectors = base["spec"]["workloadSelectorTemplates"]
            .as_array()
            .unwrap();
        assert!(selectors.contains(&json!(format!("k8s:sa:{}", broker[3]))));
        assert!(base["spec"]["admin"].is_null() && base["spec"]["downstream"].is_null());
    }

    /// ADR-0075 decision 7: the kind cluster excludes its fixtures by name in its binding, and
    /// nothing else. Every `ClusterSPIFFEID` a kind tier declares whose template the policy
    /// refuses is in the list, and every name in the list is a `mediatore-e2e-` fixture. The
    /// migration overlay moves this binding's parameter with the other three.
    #[test]
    fn the_kind_binding_excludes_exactly_the_fixtures_that_need_a_reserved_identity() {
        let (policy, base_binding) = clusterspiffeid_policy();
        let kind = format!("{}/../../dev/kind", env!("CARGO_MANIFEST_DIR"));
        let binding: serde_json::Value = serde_saphyr::from_str(
            &std::fs::read_to_string(format!("{kind}/broker/clusterspiffeid-fixtures.yaml"))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            binding["metadata"]["name"],
            base_binding["metadata"]["name"]
        );
        assert_eq!(
            binding["spec"]["paramRef"],
            base_binding["spec"]["paramRef"]
        );
        assert_eq!(binding["spec"]["validationActions"], json!(["Deny"]));
        let rules = binding["spec"]["matchResources"]["excludeResourceRules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["resources"], json!(["clusterspiffeids"]));
        let excluded: Vec<&str> = rules[0]["resourceNames"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap())
            .collect();
        for name in &excluded {
            assert!(name.starts_with("mediatore-e2e-"), "{name}");
        }

        // Every ClusterSPIFFEID the tiers declare, in YAML files and in the scripts' heredocs.
        let mut files = Vec::new();
        let mut dirs = vec![std::path::PathBuf::from(&kind)];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "yaml" || x == "sh") {
                    files.push(p);
                }
            }
        }
        let mut refused = Vec::new();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for chunk in text.split("kind: ClusterSPIFFEID").skip(1) {
                let field = |key: &str| {
                    chunk.lines().find_map(|l| {
                        l.trim()
                            .strip_prefix(key)
                            .map(|v| v.trim().trim_matches('"').to_owned())
                    })
                };
                let (Some(name), Some(template)) = (
                    field("name:"),
                    field("spiffeIDTemplate:").filter(|t| t.starts_with("spiffe://")),
                ) else {
                    continue;
                };
                let v = judge_template(&policy, &template);
                // `/mediatore` outside the base is a second broker: refused by its selectors.
                if !v.literal || v.reserved || v.broker_path {
                    refused.push(name);
                }
            }
        }
        assert!(
            refused.iter().any(|n| n == "mediatore-e2e-impersonator"),
            "{refused:?}"
        );
        for name in &refused {
            assert!(
                excluded.contains(&name.as_str()),
                "a kind fixture the policy refuses is not excluded: {name}"
            );
        }
        // The move between namespaces is the deploying guide's worked patch since the kind
        // overlay that rehearsed it was retired (ADR-0096 rehearsal, v0.6.4).
        let guide =
            std::fs::read_to_string(format!("{kind}/../../docs/guides/deploying.md")).unwrap();
        assert!(
            guide.contains("|clusterspiffeid)"),
            "the deploying guide's move does not patch this binding's paramRef"
        );
    }

    #[test]
    fn the_base_kustomization_lists_every_admission_policy() {
        // A policy file the base does not list is a control `kubectl apply -k deploy/base`
        // never installs.
        let root = format!("{}/../../deploy/base", env!("CARGO_MANIFEST_DIR"));
        let kustomization = std::fs::read_to_string(format!("{root}/kustomization.yaml")).unwrap();
        let mut files: Vec<String> = std::fs::read_dir(format!("{root}/admission"))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|f| {
                std::path::Path::new(f)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml"))
            })
            .collect();
        files.sort_unstable();
        assert!(files.iter().any(|f| f == "agentsandbox-status.yaml"));
        for file in files {
            assert!(
                kustomization.contains(&format!("- admission/{file}")),
                "deploy/base/kustomization.yaml does not list admission/{file}"
            );
        }
    }

    #[test]
    fn the_schema_requires_what_the_reconciler_assumes() {
        let crd = serde_json::to_value(AgentSandbox::crd()).unwrap();
        let v = &crd["spec"]["versions"][0];
        // ADR-0048: the type's one version, served and stored. The CRD adds `v1alpha1` as a
        // copy of it at render time (ADR-0049, `both_versions_are_served_with_one_schema`).
        assert_eq!(crd["spec"]["versions"].as_array().map(Vec::len), Some(1));
        assert_eq!(v["name"], "v1beta1");
        assert_eq!((&v["served"], &v["storage"]), (&json!(true), &json!(true)));
        assert!(
            v["subresources"]["status"].is_object(),
            "status subresource"
        );
        let spec = &v["schema"]["openAPIV3Schema"]["properties"]["spec"];
        let required: Vec<&str> = spec["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        for f in ["subject", "ttlSeconds", "workload"] {
            assert!(required.contains(&f), "{f} required");
        }
        // ADR-0044 decisions 1 and 2: exactly one of poolRef and poolSelector, by CEL, so
        // neither is required on its own and neither-nor-both is never read as "any pool".
        assert!(
            !required.contains(&"poolRef"),
            "poolRef is optional beside poolSelector (ADR-0044)"
        );
        let rules = spec["x-kubernetes-validations"]
            .as_array()
            .unwrap_or_else(|| panic!("no CEL rules on spec: {spec}"));
        assert!(
            rules
                .iter()
                .any(|r| r["rule"] == "has(self.poolRef) != has(self.poolSelector)"),
            "got {rules:?}"
        );
        assert!(
            spec["properties"]["poolSelector"]["properties"]["matchLabels"].is_object(),
            "poolSelector is a LabelSelector: {spec}"
        );
        let pool = v["additionalPrinterColumns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "Pool")
            .expect("a Pool column");
        assert_eq!(
            pool["jsonPath"], ".status.poolRef.name",
            "the pool bound from, not the one asked for (ADR-0044 decision 5)"
        );
        let vm = v["additionalPrinterColumns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "VM")
            .expect("a VM column");
        assert_eq!(
            vm["jsonPath"], ".status.virtualMachineRef.name",
            "the VirtualMachine the sandbox runs on, mirrored from the claim"
        );
        assert!(
            !required.contains(&"policyRef"),
            "policyRef is optional in shadow (ADR-0026 decision 6)"
        );
        assert!(
            spec["properties"]["policyRef"]["properties"]["name"].is_object(),
            "policyRef names a SandboxPolicy"
        );
        assert_eq!(spec["properties"]["ttlSeconds"]["minimum"], 1.0);
        // The type's own range: a value the type cannot hold is refused by the API server,
        // not admitted and then never decoded by the watcher.
        assert_eq!(
            spec["properties"]["ttlSeconds"]["maximum"],
            f64::from(u32::MAX)
        );
        assert_eq!(
            spec["properties"]["subject"]["properties"]["id"]["minLength"],
            1
        );
        assert_eq!(
            spec["properties"]["workload"]["properties"]["image"]["minLength"],
            1
        );
        let phase = &v["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["phase"];
        assert_eq!(
            phase["enum"],
            json!(["Pending", "Bound", "Releasing", "Failed"])
        );
        assert!(
            !phase["nullable"].as_bool().unwrap_or(false),
            "phase is never null"
        );
    }

    /// ADR-0046 decision 14: a create into a namespace that does not exist is the API server's
    /// 404, which is no refusal the broker names: it is `Api`, and the user API answers it with
    /// `500 internal` (`a_listed_namespace_that_does_not_exist_fails_the_create_and_parks_nothing`).
    /// ADR-0047 decision 1: `selection` is optional and its `strategy` lists exactly the
    /// strategies banlieue has, so an unknown one is refused by the API server before the
    /// reconciler runs.
    #[test]
    fn the_schema_lists_banlieues_strategies_and_no_other() {
        let crd = serde_json::to_value(AgentSandbox::crd()).unwrap();
        let spec = &crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
        let required: Vec<&str> = spec["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        assert!(
            !required.contains(&"selection"),
            "selection is optional (ADR-0047)"
        );
        let strategy = &spec["properties"]["selection"]["properties"]["strategy"];
        let mut values: Vec<&str> = strategy
            .get("enum")
            .and_then(|e| e.as_array())
            .map(|e| e.iter().filter_map(|v| v.as_str()).collect())
            .or_else(|| {
                strategy["oneOf"].as_array().map(|alts| {
                    alts.iter()
                        .flat_map(|a| a["enum"].as_array().into_iter().flatten())
                        .filter_map(|v| v.as_str())
                        .collect()
                })
            })
            .unwrap_or_else(|| panic!("no enum on selection.strategy: {strategy}"));
        values.sort_unstable();
        assert_eq!(values, ["LongestReady", "MostAvailable", "Spread"]);
    }

    #[test]
    fn a_404_from_the_api_server_is_the_catch_all_error() {
        let status = kube::core::Status::failure("namespaces \"team-a\" not found", "NotFound")
            .with_code(404);
        let e = front_door_error(kube::Error::Api(Box::new(status)));
        assert!(matches!(e, FrontDoorError::Api(_)), "{e:?}");
    }

    #[test]
    fn the_claim_is_owned_labelled_and_copies_the_spec() {
        let sb = sandbox(true, false);
        let claim = claim_for(&sb).unwrap();
        assert_eq!(claim.name_any(), "sb-1");
        assert_eq!(claim.namespace().as_deref(), Some("sandboxes"));
        let labels = claim.labels();
        assert_eq!(
            labels.get(MANAGED_BY_LABEL).map(String::as_str),
            Some(MANAGED_BY)
        );
        assert_eq!(
            labels.get(SANDBOX_UID_LABEL).map(String::as_str),
            Some(SB_UID)
        );
        let owner = &claim.owner_references()[0];
        assert_eq!(
            (owner.kind.as_str(), owner.api_version.as_str()),
            ("AgentSandbox", "mediatore.io/v1beta1")
        );
        assert_eq!(owner.uid, SB_UID);
        assert_eq!(
            (owner.controller, owner.block_owner_deletion),
            (Some(true), Some(true))
        );
        assert_eq!(
            claim.spec.pool_ref.as_ref().map(|r| r.name.as_str()),
            Some("pool")
        );
        assert!(claim.spec.pool_selector.is_none());
        assert_eq!(
            (
                claim.spec.subject.issuer.as_str(),
                claim.spec.subject.id.as_str()
            ),
            (ISSUER, "octocat")
        );
        assert_eq!(claim.spec.ttl_seconds, 600);
        assert!(owned_by(&claim, &sb));
        let mut other = sb.clone();
        other.metadata.uid = Some(Uuid::new_v4().to_string());
        assert!(!owned_by(&claim, &other));
        let mut unsaved = sb;
        unsaved.metadata.uid = None;
        assert!(
            claim_for(&unsaved).is_err(),
            "no uid, no owner reference, no claim"
        );
    }

    /// ADR-0044 decision 1: a selector is copied to the claim as it is, `{}` included, and
    /// the claim then names no pool; banlieue picks among the matched pools' members.
    #[test]
    fn a_selector_is_copied_to_the_claim_verbatim_and_the_claim_names_no_pool() {
        let mut sb = sandbox(true, false);
        sb.spec.pool_ref = None;
        sb.spec.pool_selector = Some(LabelSelector {
            match_labels: BTreeMap::from([(
                "sandbox.example.com/image".to_owned(),
                "agent".to_owned(),
            )]),
            match_expressions: vec![LabelSelectorRequirement {
                key: "topology.kubernetes.io/zone".into(),
                operator: LabelSelectorOperator::NotIn,
                values: vec!["c".into()],
            }],
        });
        let claim = claim_for(&sb).unwrap();
        assert!(claim.spec.pool_ref.is_none());
        assert_eq!(claim.spec.pool_selector, sb.spec.pool_selector);
        assert_eq!(
            pool_of(&sb.spec),
            "sandbox.example.com/image=agent,topology.kubernetes.io/zone notin (c)"
        );

        sb.spec.pool_selector = Some(LabelSelector::default());
        let any = claim_for(&sb).unwrap();
        assert_eq!(any.spec.pool_selector, Some(LabelSelector::default()));
        assert_eq!(pool_of(&sb.spec), "any pool");
        let json = serde_json::to_value(&any.spec).unwrap();
        assert_eq!(
            json["poolSelector"],
            json!({}),
            "kept, never dropped: {json}"
        );
        assert!(json.get("poolRef").is_none(), "got {json}");
    }

    /// The two selector shapes convert both ways without loss (ADR-0044 decision 4).
    #[test]
    fn the_request_selector_and_banlieues_are_one_shape() {
        let req = PoolSelector {
            match_labels: BTreeMap::from([("a".to_owned(), "b".to_owned())]),
            match_expressions: vec![
                mediatore_proto::PoolSelectorRequirement {
                    key: "k1".into(),
                    operator: PoolSelectorOperator::In,
                    values: vec!["x".into(), "y".into()],
                },
                mediatore_proto::PoolSelectorRequirement {
                    key: "k2".into(),
                    operator: PoolSelectorOperator::Exists,
                    values: vec![],
                },
                mediatore_proto::PoolSelectorRequirement {
                    key: "k3".into(),
                    operator: PoolSelectorOperator::DoesNotExist,
                    values: vec![],
                },
            ],
        };
        let banlieue = label_selector_of(&req);
        assert_eq!(
            serde_json::to_value(&banlieue).unwrap(),
            json!({
                "matchLabels": { "a": "b" },
                "matchExpressions": [
                    { "key": "k1", "operator": "In", "values": ["x", "y"] },
                    { "key": "k2", "operator": "Exists" },
                    { "key": "k3", "operator": "DoesNotExist" }
                ]
            })
        );
        assert_eq!(pool_selector_of(&banlieue), req);
    }

    /// ADR-0047 decisions 1 and 2: a strategy is copied to the claim as it is, and an absent
    /// one stays absent, so banlieue's own default applies and nothing written so far changes.
    #[test]
    fn a_strategy_is_copied_to_the_claim_verbatim_and_an_absent_one_stays_absent() {
        let mut sb = sandbox(true, false);
        assert!(sb.spec.selection.is_none());
        let claim = claim_for(&sb).unwrap();
        assert!(claim.spec.selection.is_none());
        let json = serde_json::to_value(&claim.spec).unwrap();
        assert!(json.get("selection").is_none(), "written as absent: {json}");
        assert_eq!(strategy_of(&sb.spec), "default");

        sb.spec.selection = Some(ClaimSelection {
            strategy: SelectionStrategy::Spread,
        });
        let claim = claim_for(&sb).unwrap();
        assert_eq!(claim.spec.selection, sb.spec.selection);
        assert_eq!(claim.spec.strategy(), SelectionStrategy::Spread);
        let json = serde_json::to_value(&claim.spec).unwrap();
        assert_eq!(
            json["selection"],
            json!({ "strategy": "Spread" }),
            "got {json}"
        );
        assert_eq!(strategy_of(&sb.spec), "Spread");
    }

    /// The request's strategy and banlieue's are one shape, both ways (ADR-0047 decision 3).
    #[test]
    fn the_request_strategy_and_banlieues_are_one_shape() {
        for (ours, theirs) in [
            (
                mediatore_proto::SelectionStrategy::LongestReady,
                SelectionStrategy::LongestReady,
            ),
            (
                mediatore_proto::SelectionStrategy::MostAvailable,
                SelectionStrategy::MostAvailable,
            ),
            (
                mediatore_proto::SelectionStrategy::Spread,
                SelectionStrategy::Spread,
            ),
        ] {
            let sel = mediatore_proto::Selection { strategy: ours };
            let claim = claim_selection_of(&sel);
            assert_eq!(claim.strategy, theirs);
            assert_eq!(selection_of(&claim), sel);
            assert_eq!(
                serde_json::to_value(&claim).unwrap(),
                serde_json::to_value(sel).unwrap(),
                "spelled the same on the claim and on the wire"
            );
        }
    }

    // ----- ADR-0100: the pending timeout and the per-subject cap -----

    /// `sb-1`'s claim, made `age` old, with banlieue's condition saying why it waits.
    fn age_claim(r: &Rig, age: std::time::Duration, reason: Option<&str>) {
        let mut claim = r.claims.claim("sandboxes", "sb-1").expect("a claim");
        let created = Timestamp::now() - jiff::SignedDuration::try_from(age).unwrap();
        claim.metadata.creation_timestamp = Some(Time(created));
        if let Some(reason) = reason {
            let status = claim.status.get_or_insert_with(Default::default);
            status.conditions = vec![
                Condition {
                    type_: "Bound".into(),
                    status: "False".into(),
                    reason: "Waiting".into(),
                    message: String::new(),
                    last_transition_time: Time(created),
                    observed_generation: None,
                },
                Condition {
                    type_: "Bound".into(),
                    status: "False".into(),
                    reason: reason.into(),
                    message: "no Ready member in pool".into(),
                    last_transition_time: Time(Timestamp::now()),
                    observed_generation: None,
                },
            ];
        }
        r.claims.put_claim(claim);
    }

    #[tokio::test]
    async fn a_claim_pending_past_its_timeout_is_released_and_the_sandbox_failed_with_banlieues_reason()
     {
        let r = rig(WatcherConfig {
            pending: crate::limits::PendingTimeouts {
                teams: None,
                default: Duration::from_secs(600),
                pools: BTreeMap::from([("sandboxes/pool".to_owned(), Duration::from_secs(60))]),
            },
            ..cfg()
        });
        let sb = settle(&r, &sandbox(true, false)).await;
        assert_eq!(sb.status.as_ref().unwrap().phase, SandboxPhase::Pending);
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();

        // Inside the pool's 60 s: kept, and looked at again when the timeout ends.
        age_claim(&r, Duration::from_secs(30), None);
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_ne!(action, Action::await_change(), "woken at the timeout");
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());

        // Past it: the record released, the claim deleted, the sandbox Failed.
        age_claim(&r, Duration::from_secs(61), Some("NoMemberAvailable"));
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "claim deleted"
        );
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_some());
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        let reason = st.reason.clone().unwrap();
        assert!(reason.starts_with("PendingTimeout:"), "{reason}");
        assert!(reason.contains("60s"), "the pool's timeout: {reason}");
        assert!(
            reason.ends_with("NoMemberAvailable: no Ready member in pool"),
            "banlieue's last reason beside it: {reason}"
        );

        // The next pass finds the claim gone: Failed with the same reason, never recreated.
        let cur = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&cur).await.unwrap();
        let after = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            (after.phase, after.reason),
            (SandboxPhase::Failed, Some(reason))
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "never a second claim"
        );
    }

    #[tokio::test]
    async fn a_bound_claim_is_never_timed_out_and_another_pool_takes_the_default() {
        let r = rig(WatcherConfig {
            pending: crate::limits::PendingTimeouts {
                teams: None,
                default: Duration::from_secs(600),
                pools: BTreeMap::from([("sandboxes/fast".to_owned(), Duration::from_secs(1))]),
            },
            ..cfg()
        });
        let sb = settle(&r, &sandbox(true, false)).await;
        // `pool`, not `fast`: the default 600 s applies to a claim 120 s old.
        age_claim(&r, Duration::from_secs(120), Some("NoMemberAvailable"));
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());
        // Bound, an hour after its creation: not a pending claim, nothing ends it here.
        age_claim(&r, Duration::from_secs(3600), None);
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();
        r.claims
            .patch_claim_status("sandboxes", "sb-1", &json!({ "phase": "Bound" }));
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_none());
    }

    /// ADR-0100 decision 10: a claim never waits for a VM longer than its own TTL. A claim of
    /// 30 seconds on a pool whose timeout is 600 is released 30 seconds after its creation,
    /// and the reason names the timeout that applied.
    #[tokio::test]
    async fn a_claim_shorter_than_its_pools_timeout_waits_no_longer_than_its_own_ttl() {
        let r = rig(WatcherConfig {
            pending: crate::limits::PendingTimeouts {
                teams: None,
                default: Duration::from_secs(600),
                pools: BTreeMap::new(),
            },
            ..cfg()
        });
        let mut short = sandbox(true, false);
        short.spec.ttl_seconds = 30;
        let sb = settle(&r, &short).await;
        assert_eq!(sb.status.as_ref().unwrap().phase, SandboxPhase::Pending);
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();

        age_claim(&r, Duration::from_secs(20), None);
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "inside its TTL"
        );

        age_claim(&r, Duration::from_secs(31), Some("NoMemberAvailable"));
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "claim deleted"
        );
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_some());
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        let reason = st.reason.unwrap();
        assert!(
            reason.starts_with("PendingTimeout:") && reason.contains("30s"),
            "{reason}"
        );
    }

    /// A second sandbox `sb-2` of `subject`, finalized, in `namespace`.
    fn another(subject: &str, namespace: &str) -> AgentSandbox {
        let mut sb = sandbox(true, false);
        sb.metadata.name = Some("sb-2".into());
        sb.metadata.namespace = Some(namespace.into());
        sb.metadata.uid = Some(Uuid::new_v4().to_string());
        sb.spec.subject.id = subject.into();
        sb
    }

    #[tokio::test]
    async fn a_subject_at_its_cap_has_its_next_sandbox_failed_before_a_claim_and_another_subject_does_not()
     {
        let r = rig(WatcherConfig {
            subject_caps: crate::limits::SubjectCaps {
                teams: None,
                default: 1,
                namespaces: BTreeMap::from([(
                    "ci".to_owned(),
                    crate::limits::NamespaceCaps {
                        per_subject: None,
                        per_service_account: Some(5),
                    },
                )]),
            },
            ..cfg()
        });
        // octocat holds one live (Pending) sandbox: its cap.
        let first = settle(&r, &sandbox(true, false)).await;
        assert!(crate::limits::is_live(&first));

        let second = another("octocat", "sandboxes");
        r.claims.put_sandbox(second.clone());
        r.watcher.reconcile_sandbox(&second).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-2")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(
            st.reason
                .as_deref()
                .unwrap()
                .starts_with("too_many_sandboxes:"),
            "{:?}",
            st.reason
        );
        assert!(r.claims.claim("sandboxes", "sb-2").is_none(), "no claim");

        // Another person is not counted against octocat.
        let other = another("hexley", "team-b");
        r.claims.put_sandbox(other.clone());
        r.watcher.reconcile_sandbox(&other).await.unwrap();
        assert!(
            r.claims.claim("team-b", "sb-2").is_some(),
            "hexley's claim created"
        );

        // A ServiceAccount in `ci` takes that namespace's own value.
        let sa = "system:serviceaccount:ci:builder";
        let r = rig(WatcherConfig {
            subject_caps: crate::limits::SubjectCaps {
                teams: None,
                default: 1,
                namespaces: BTreeMap::from([(
                    "ci".to_owned(),
                    crate::limits::NamespaceCaps {
                        per_subject: None,
                        per_service_account: Some(5),
                    },
                )]),
            },
            ..cfg()
        });
        let mut held = sandbox(true, false);
        held.spec.subject.id = sa.into();
        let held = settle(&r, &held).await;
        assert!(crate::limits::is_live(&held));
        let next = another(sa, "ci");
        r.claims.put_sandbox(next.clone());
        r.watcher.reconcile_sandbox(&next).await.unwrap();
        assert!(
            r.claims.claim("ci", "sb-2").is_some(),
            "the CI identity's own cap"
        );
    }

    #[tokio::test]
    async fn a_failed_or_released_sandbox_does_not_count_against_its_subject() {
        let r = rig(WatcherConfig {
            subject_caps: crate::limits::SubjectCaps {
                teams: None,
                default: 1,
                namespaces: BTreeMap::new(),
            },
            ..cfg()
        });
        let mut done = sandbox(true, false);
        done.status = Some(AgentSandboxStatus {
            phase: SandboxPhase::Failed,
            claim_ref: Some(LocalObjectReference {
                name: "sb-1".into(),
            }),
            ..AgentSandboxStatus::default()
        });
        r.claims.put_sandbox(done);
        let next = another("octocat", "sandboxes");
        r.claims.put_sandbox(next.clone());
        r.watcher.reconcile_sandbox(&next).await.unwrap();
        assert!(r.claims.claim("sandboxes", "sb-2").is_some());
    }

    #[tokio::test]
    async fn a_new_sandbox_gets_a_finalizer_then_its_claim_and_record() {
        let r = rig(cfg());
        r.claims.put_sandbox(sandbox(false, false));
        let first = r
            .watcher
            .reconcile_sandbox(&sandbox(false, false))
            .await
            .unwrap();
        assert_eq!(first, Action::await_change());
        let held = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .expect("the fake saw the finalizer patch");
        assert_eq!(held.finalizers(), &[FINALIZER.to_owned()]);
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "no claim before the finalizer"
        );

        let sb = settle(&r, &held).await;
        let claim = r.claims.claim("sandboxes", "sb-1").expect("claim created");
        assert!(owned_by(&claim, &sb));
        let uid = claim_uid_of(&claim).unwrap();
        let rec = r.store.get_claim(uid).await.unwrap();
        assert_eq!(rec.name, "sb-1");
        assert_eq!(rec.subject.id, "octocat");
        assert_eq!(rec.subject.display.as_deref(), Some("The Octocat"));
        assert_eq!(rec.audiences, vec!["api.example".to_owned()]);
        assert_eq!(rec.workload.image, "ghcr.io/example/workload:1");
        assert_eq!(rec.ttl_seconds, 600);
        assert!(rec.entry_id.is_none());
        assert!(
            rec.policy_uid.is_none() && rec.bundle_version.is_none(),
            "no policyRef, no policy on the record"
        );
        let status = sb.status.clone().unwrap();
        assert_eq!(status.phase, SandboxPhase::Pending);
        assert_eq!(status.claim_uid.as_deref(), Some(uid.to_string().as_str()));
        assert_eq!(
            status.claim_ref.as_ref().map(|c| c.name.as_str()),
            Some("sb-1")
        );
        assert!(!status.ready);
        assert_eq!(status.observed_generation, Some(1));
        // Stable: a repeated pass creates nothing and patches nothing.
        let before = r.claims.patches();
        assert!(waits(&r.watcher.reconcile_sandbox(&sb).await.unwrap()));
        assert_eq!(r.claims.patches(), before);
        assert_eq!(r.store.list_claims().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_status_mirrors_the_claim_and_turns_ready_once_the_entry_is_set() {
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        // banlieue binds the claim and mirrors the member's certificate onto it.
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "virtualMachineRef": { "name": "member-1" }, "poolRef": { "name": "pool" }, "tpmEndorsementCertificates": [RSA_EK_PEM],
                    "addresses": [{ "type": "InternalIP", "address": "192.0.2.10" }], "boundAt": "2026-10-14T10:00:00Z", "expiresAt": "2026-10-14T10:10:00Z" }),
        );
        // Bound, but the watcher has not declared the entry: not ready, polled.
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(action, Action::requeue(Duration::from_millis(5)));
        let sb = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        let st = sb.status.clone().unwrap();
        assert_eq!(st.phase, SandboxPhase::Bound);
        assert_eq!(
            st.virtual_machine_ref.as_ref().map(|m| m.name.as_str()),
            Some("member-1")
        );
        // The pool the member came from, from the claim's status (ADR-0044 decision 5).
        assert_eq!(st.pool_ref.as_ref().map(|p| p.name.as_str()), Some("pool"));
        assert_eq!(st.addresses, vec!["192.0.2.10".to_owned()]);
        assert!(st.bound_at.is_some() && st.expires_at.is_some());
        assert!(!st.entry_set && !st.ready);

        // The claim watcher binds it by the EK, as in production.
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        assert_eq!(
            r.entries.names(),
            vec![claim_entry_name(claim_uid_of(&claim).unwrap())]
        );
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(action, Action::await_change());
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert!(st.entry_set && st.ready, "Bound and set: ready");

        // The TTL fires: Releasing mirrors, and ready drops.
        r.claims
            .patch_claim_status("sandboxes", "sb-1", &json!({ "phase": "Releasing" }));
        let sb = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        r.watcher
            .reconcile_claim(&r.claims.claim("sandboxes", "sb-1").unwrap())
            .await
            .unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Releasing);
        assert!(!st.ready && !st.entry_set);
        assert_eq!(r.entries.names(), Vec::<String>::new());
    }

    fn scoped_cfg(namespaces: &[&str]) -> WatcherConfig {
        let rules = vec![mediatore_proto::EndpointRule {
            method: "GET".into(),
            path: "/a/**".into(),
        }];
        WatcherConfig {
            scopes: [(
                "api.example".to_owned(),
                namespaces
                    .iter()
                    .map(|n| ((*n).to_owned(), rules.clone()))
                    .collect(),
            )]
            .into_iter()
            .collect(),
            ..cfg()
        }
    }

    #[tokio::test]
    async fn a_declarative_sandbox_naming_a_scoped_audience_in_an_unlisted_namespace_is_refused() {
        // ADR-0053 decision 4: the declarative path (a sandbox created through the Kubernetes API) does not
        // go through POST /v1/claims, so the reconciler refuses it too, as it refuses an unknown audience.
        let r = rig(scoped_cfg(&["team-a"]));
        let sb = sandbox(true, false); // namespace "sandboxes"
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(
            st.reason.as_deref(),
            Some("audience api.example is not configured"),
            "the same words as an audience that does not exist"
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_none(), "no claim");
    }

    /// ADR-0099 decision 4: a sandbox of a blocked subject is failed before any claim exists,
    /// whichever way it was made; an expired or lifted block refuses nothing.
    #[tokio::test]
    async fn a_sandbox_of_a_blocked_subject_is_refused_before_any_claim_exists() {
        let r = rig(cfg());
        let now = jiff::Timestamp::now();
        r.store
            .put_subject_block(mediatore_store::SubjectBlock {
                issuer: ISSUER.into(),
                subject: "octocat".into(),
                blocked_at: now,
                expires_at: now + jiff::SignedDuration::from_hours(1),
                reason: None,
            })
            .await
            .unwrap();
        let sb = sandbox(true, false);
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(
            st.reason
                .as_deref()
                .is_some_and(|r| r.starts_with("subject_blocked")),
            "{:?}",
            st.reason
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_none(), "no claim");

        // Lifted: a new sandbox of the subject is served.
        r.store.lift_subject_block(ISSUER, "octocat").await.unwrap();
        let r2 = rig(cfg());
        let sb = sandbox(true, false);
        r2.claims.put_sandbox(sb.clone());
        r2.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(
            r2.claims.claim("sandboxes", "sb-1").is_some(),
            "without a block the claim is created"
        );
    }

    #[tokio::test]
    async fn a_declarative_sandbox_in_a_listed_namespace_is_not_refused_for_its_audience() {
        let r = rig(scoped_cfg(&["sandboxes", "team-a"]));
        let sb = sandbox(true, false);
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r.claims.sandbox("sandboxes", "sb-1").unwrap().status;
        assert_ne!(
            st.and_then(|s| s.reason).as_deref(),
            Some("audience api.example is not configured")
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "a claim is created"
        );
    }

    #[test]
    fn the_shadow_comparison_reads_the_rules_of_the_sandboxs_namespace() {
        let c = scoped_cfg(&["team-a"]);
        let a = c.audiences_in("team-a");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rules[0].path, "/a/**");
        assert!(
            c.audiences_in("team-b").is_empty(),
            "not usable there, so not compared"
        );
        let open = cfg();
        assert_eq!(
            open.audiences_in("anything").len(),
            1,
            "unscoped: unchanged"
        );
    }

    #[tokio::test]
    async fn an_audience_or_issuer_outside_the_configuration_fails_the_sandbox_without_a_claim() {
        for (mutate, want) in [
            (
                Box::new(|sb: &mut AgentSandbox| sb.spec.audiences.push("api://elsewhere".into()))
                    as Box<dyn Fn(&mut AgentSandbox)>,
                "audience api://elsewhere is not configured",
            ),
            (
                Box::new(|sb: &mut AgentSandbox| {
                    sb.spec.subject.issuer = "https://other.example.com".into();
                }),
                "issuer https://other.example.com is not configured",
            ),
            (
                Box::new(|sb: &mut AgentSandbox| sb.spec.ttl_seconds = 0),
                "ttlSeconds must be positive",
            ),
        ] {
            let r = rig(cfg());
            let mut sb = sandbox(true, false);
            mutate(&mut sb);
            r.claims.put_sandbox(sb.clone());
            assert_eq!(
                r.watcher.reconcile_sandbox(&sb).await.unwrap(),
                Action::await_change()
            );
            let st = r
                .claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .status
                .unwrap();
            assert_eq!(st.phase, SandboxPhase::Failed, "{want}");
            assert_eq!(st.reason.as_deref(), Some(want));
            assert!(
                r.claims.claim("sandboxes", "sb-1").is_none(),
                "{want}: no claim"
            );
            assert!(
                r.store.list_claims().await.unwrap().is_empty(),
                "{want}: no record"
            );
        }
    }

    // ----- ADR-0072: a hand-created sandbox names only an issuer its creator can come from ---------------

    const OTHER_ISSUER: &str = "https://other.example.com";

    /// The broker trusting [`ISSUER`] and [`OTHER_ISSUER`], with `declarative` as the resolved
    /// `sandboxes.declarative_issuers`.
    fn two_issuers(declarative: &[&str]) -> WatcherConfig {
        WatcherConfig {
            issuers: vec![ISSUER.into(), OTHER_ISSUER.into()],
            declarative_issuers: declarative.iter().map(|i| (*i).to_owned()).collect(),
            ..cfg()
        }
    }

    /// The sandbox of [`sandbox`], naming `issuer`, marked as the broker's when `api`.
    fn sandbox_at(issuer: &str, api: bool) -> AgentSandbox {
        let mut sb = sandbox(true, false);
        sb.spec.subject.issuer = issuer.into();
        if api {
            sb.metadata.annotations = Some(BTreeMap::from([(
                FRONT_DOOR_ANNOTATION.to_owned(),
                FRONT_DOOR_API.to_owned(),
            )]));
        }
        sb
    }

    /// One pass: the status the fake holds after it, and whether a claim exists.
    async fn one_pass(r: &Rig, sb: &AgentSandbox) -> (AgentSandboxStatus, bool) {
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(sb).await.unwrap();
        let status = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap_or_default();
        (status, r.claims.claim("sandboxes", "sb-1").is_some())
    }

    async fn assert_refused_for_its_issuer(r: &Rig, sb: &AgentSandbox) {
        let (status, claimed) = one_pass(r, sb).await;
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(
            status.reason.as_deref(),
            Some(issuer_not_declarative(&sb.spec.subject.issuer).as_str())
        );
        assert!(!claimed, "no claim");
        assert!(r.store.list_claims().await.unwrap().is_empty(), "no record");
    }

    #[tokio::test]
    async fn with_one_issuer_a_hand_created_sandbox_naming_it_is_admitted_as_before() {
        let r = rig(cfg());
        let (status, claimed) = one_pass(&r, &sandbox_at(ISSUER, false)).await;
        assert_ne!(status.phase, SandboxPhase::Failed, "{:?}", status.reason);
        assert!(claimed, "the claim is created as before ADR-0072");
    }

    #[tokio::test]
    async fn with_two_issuers_a_hand_created_sandbox_is_refused_unless_its_issuer_is_declared() {
        // The key not written under two issuers: nothing is declared, the path is closed.
        for issuer in [ISSUER, OTHER_ISSUER] {
            assert_refused_for_its_issuer(&rig(two_issuers(&[])), &sandbox_at(issuer, false)).await;
        }
        // Declared: that issuer, and no other.
        let r = rig(two_issuers(&[ISSUER]));
        let (status, claimed) = one_pass(&r, &sandbox_at(ISSUER, false)).await;
        assert_ne!(status.phase, SandboxPhase::Failed, "{:?}", status.reason);
        assert!(claimed);
        assert_refused_for_its_issuer(
            &rig(two_issuers(&[ISSUER])),
            &sandbox_at(OTHER_ISSUER, false),
        )
        .await;
    }

    #[tokio::test]
    async fn with_two_issuers_a_sandbox_created_through_the_api_names_any_configured_issuer() {
        for issuer in [ISSUER, OTHER_ISSUER] {
            let r = rig(two_issuers(&[]));
            let (status, claimed) = one_pass(&r, &sandbox_at(issuer, true)).await;
            assert_ne!(
                status.phase,
                SandboxPhase::Failed,
                "{issuer}: {:?}",
                status.reason
            );
            assert!(claimed, "{issuer}");
        }
        // The mark does not excuse an issuer that is not configured at all.
        let r = rig(two_issuers(&[]));
        let (status, claimed) = one_pass(&r, &sandbox_at("https://third.example.com", true)).await;
        assert_eq!(
            status.reason.as_deref(),
            Some("issuer https://third.example.com is not configured")
        );
        assert!(!claimed);
    }

    #[tokio::test]
    async fn a_sandbox_where_no_team_opens_the_namespace_is_refused_whoever_made_it() {
        use crate::teams::tests::{live, object};
        let with = |teams: Arc<crate::teams::LiveTeams>| {
            rig(WatcherConfig {
                teams: Some(teams),
                ..cfg()
            })
        };
        for through_the_api in [true, false] {
            let sb = sandbox_at(ISSUER, through_the_api);
            let r = with(live(&[object("team-b", &json!({ "groups": ["b"] }))]));
            let (status, claimed) = one_pass(&r, &sb).await;
            assert_eq!(status.phase, SandboxPhase::Failed);
            assert!(status.reason.unwrap().starts_with("namespace_not_open"));
            assert!(!claimed);
            let r = with(live(&[object("sandboxes", &json!({ "groups": ["a"] }))]));
            assert!(one_pass(&r, &sb).await.1, "its team opens it");
        }
    }

    #[tokio::test]
    async fn a_sandbox_waits_for_teams_not_listed_yet_and_a_new_one_for_its_team() {
        use crate::teams::{LiveTeams, tests::live};
        let unread = Arc::new(LiveTeams::new(vec![ISSUER.to_owned()], []));
        let mut young = sandbox_at(ISSUER, true);
        young.metadata.creation_timestamp = Some(Time(Timestamp::now()));
        for (teams, sb) in [(unread, sandbox_at(ISSUER, true)), (live(&[]), young)] {
            let r = rig(WatcherConfig {
                teams: Some(teams),
                ..cfg()
            });
            let (status, claimed) = one_pass(&r, &sb).await;
            assert_ne!(status.phase, SandboxPhase::Failed, "{:?}", status.reason);
            assert!(!claimed);
        }
    }

    #[tokio::test]
    async fn an_empty_declarative_issuers_closes_the_declarative_path_with_one_issuer_too() {
        let r = rig(WatcherConfig {
            declarative_issuers: vec![],
            ..cfg()
        });
        assert_refused_for_its_issuer(&r, &sandbox_at(ISSUER, false)).await;
        // The broker's own sandbox is not asked.
        let r = rig(WatcherConfig {
            declarative_issuers: vec![],
            ..cfg()
        });
        assert!(one_pass(&r, &sandbox_at(ISSUER, true)).await.1);
    }

    #[tokio::test]
    async fn a_front_door_annotation_with_another_value_is_a_hand_created_sandbox() {
        assert!(created_through_the_api(&sandbox_at(ISSUER, true)));
        assert!(!created_through_the_api(&sandbox_at(ISSUER, false)));
        for value in ["API", "api ", " api", "", "yes", "true", "api,api"] {
            let mut sb = sandbox_at(OTHER_ISSUER, false);
            sb.metadata.annotations = Some(BTreeMap::from([(
                FRONT_DOOR_ANNOTATION.to_owned(),
                value.to_owned(),
            )]));
            assert!(!created_through_the_api(&sb), "{value:?}");
            assert_refused_for_its_issuer(&rig(two_issuers(&[ISSUER])), &sb).await;
        }
        // Another key carrying `api` is not the mark either.
        let mut sb = sandbox_at(OTHER_ISSUER, false);
        sb.metadata.annotations = Some(BTreeMap::from([(
            "mediatore.io/front-door-x".to_owned(),
            FRONT_DOOR_API.to_owned(),
        )]));
        assert!(!created_through_the_api(&sb));
    }

    #[tokio::test]
    async fn a_refused_issuer_creates_no_claim_no_record_and_drops_nothing_it_did_not_park() {
        let r = rig(two_issuers(&[ISSUER]));
        // Another sandbox's parked session, which the refusal must not touch.
        let other_uid = Uuid::new_v4();
        r.store
            .put_session(mediatore_store::SessionRecord {
                sandbox_uid: other_uid,
                ..parked_session()
            })
            .await
            .unwrap();
        assert_refused_for_its_issuer(&r, &sandbox_at(OTHER_ISSUER, false)).await;
        assert!(
            r.store.take_session(other_uid).await.unwrap().is_some(),
            "another sandbox's parked session is left where it was"
        );
        assert!(r.entries.names().is_empty(), "no entry declared");
    }

    #[tokio::test]
    async fn a_sandbox_already_claimed_is_not_failed_when_declarative_issuers_changes() {
        let r = rig(cfg());
        let sb = sandbox_at(ISSUER, false);
        let bound = settle(&r, &sb).await;
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());
        let before = bound.status.clone().unwrap();
        assert_ne!(before.phase, SandboxPhase::Failed);
        // The operator closes the declarative path; the same objects, a new broker.
        let later = Watcher::new(
            Reconciler {
                store: r.store.clone(),
                spire: r.entries.clone(),
                naming: mediatore_spire::Naming {
                    trust_domain: "sandbox.test".into(),
                },
            },
            r.claims.clone(),
            two_issuers(&[]),
        );
        later.reconcile_sandbox(&bound).await.unwrap();
        let after = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_ne!(after.phase, SandboxPhase::Failed, "{:?}", after.reason);
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "the claim stays"
        );
    }

    /// ADR-0045 decision 11: a sandbox that asks for its workload's output on a broker that
    /// stores none is refused before any claim exists; with `logs.enabled` the same spec is
    /// admitted.
    #[tokio::test]
    async fn a_sandbox_asking_for_its_output_is_refused_unless_the_broker_stores_it() {
        let r = rig(cfg());
        let mut sb = sandbox(true, false);
        sb.spec.workload.logs = true;
        r.claims.put_sandbox(sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(
            st.reason.as_deref(),
            Some("workload.logs: output capture is not enabled on this broker")
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_none(), "no claim");

        let r = rig(WatcherConfig {
            logs_enabled: true,
            ..cfg()
        });
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let held = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        assert_ne!(
            held.status.as_ref().unwrap().phase,
            SandboxPhase::Failed,
            "with output storage on the opt-in is admitted: {:?}",
            held.status.as_ref().unwrap().reason
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "the claim is created"
        );
    }

    #[tokio::test]
    async fn an_image_on_a_placed_registry_needs_its_audience_named() {
        // ADR-0043 decision 1: a registry the gateway places a credential for serves a claim only when the claim names that
        // audience (and, being delegated, carries a credential for it): an image there with no audience is refused
        // before any claim exists, instead of failing the pull later as an anonymous one.
        let placed = WatcherConfig {
            audiences: vec![Audience::named("api.example"), Audience::named("registry")],
            registry_audiences: Some(
                [(
                    "registry".to_owned(),
                    ["registry.home.example".to_owned()].into_iter().collect(),
                )]
                .into_iter()
                .collect(),
            ),
            placed_registries: [("registry.home.example".to_owned(), "registry".to_owned())]
                .into_iter()
                .collect(),
            ..cfg()
        };
        let r = rig(placed.clone());
        let mut sb = sandbox(true, false);
        sb.spec.workload.image = "registry.home.example/team/image:1".into();
        r.claims.put_sandbox(sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        let reason = st.reason.unwrap_or_default();
        assert!(
            reason.contains("registry.home.example") && reason.contains("not granted"),
            "{reason}"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "no claim was created"
        );

        // Naming the audience clears this check (the delegation is checked where it always was).
        let r = rig(placed);
        let mut sb = sandbox(true, false);
        sb.spec.workload.image = "registry.home.example/team/image:1".into();
        sb.spec.audiences = vec!["registry".into()];
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert!(
            !st.reason
                .unwrap_or_default()
                .contains("name audience registry"),
            "naming it is enough for this check"
        );
    }

    #[tokio::test]
    async fn an_image_the_pool_cannot_reach_or_cannot_parse_fails_the_sandbox_without_a_claim() {
        // A gateway-era environment whose only registry audience serves the mirror (ADR-0063).
        let reachable = WatcherConfig {
            registry_audiences: Some(
                [(
                    "mirror".to_owned(),
                    ["registry.internal:5000".to_owned()].into_iter().collect(),
                )]
                .into_iter()
                .collect(),
            ),
            ..cfg()
        };
        for (cfg, image, want) in [
            (
                reachable.clone(),
                "ghcr.io/firestoned/agent:1",
                "registry ghcr.io is not granted to this sandbox: name an audience with role: registry that serves it (ADR-0063)",
            ),
            (cfg(), "not a reference!", "workload image"),
        ] {
            let r = rig(cfg);
            let mut sb = sandbox(true, false);
            sb.spec.workload.image = image.into();
            r.claims.put_sandbox(sb.clone());
            assert_eq!(
                r.watcher.reconcile_sandbox(&sb).await.unwrap(),
                Action::await_change()
            );
            let st = r
                .claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .status
                .unwrap();
            assert_eq!(st.phase, SandboxPhase::Failed, "{image}");
            assert!(
                st.reason.as_deref().unwrap_or("").contains(want),
                "{image}: {:?}",
                st.reason
            );
            assert!(
                r.claims.claim("sandboxes", "sb-1").is_none(),
                "{image}: no claim"
            );
        }
        // The mirror, for a sandbox that names the registry audience serving it, and any registry without gateways,
        // are fine.
        let mut granted = reachable;
        granted.audiences.push(Audience::named("mirror"));
        for (cfg, image, audiences) in [
            (
                granted,
                "registry.internal:5000/team/agent:1",
                vec!["mirror".to_string()],
            ),
            (cfg(), "ghcr.io/firestoned/agent:1", vec![]),
        ] {
            let r = rig(cfg);
            let mut sb = sandbox(true, false);
            sb.spec.workload.image = image.into();
            sb.spec.audiences.extend(audiences);
            assert_eq!(r.watcher.refuse(&sb.spec, "sandboxes"), None, "{image}");
        }
    }

    #[tokio::test]
    async fn a_config_change_after_the_claim_exists_does_not_fail_the_sandbox() {
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        // The broker restarts with the audience removed from its configuration.
        let changed = rig(WatcherConfig {
            audiences: vec![],
            ..cfg()
        });
        changed.claims.put_sandbox(sb.clone());
        changed.claims.put_claim(claim);
        assert!(waits(
            &changed.watcher.reconcile_sandbox(&sb).await.unwrap()
        ));
        let st = changed
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Pending, "mirrored, not refused");
        assert!(st.reason.is_none());
        // A new request naming that audience is refused.
        let mut fresh = sandbox(true, false);
        fresh.metadata.name = Some("sb-2".into());
        fresh.metadata.uid = Some(Uuid::new_v4().to_string());
        changed.claims.put_sandbox(fresh.clone());
        changed.watcher.reconcile_sandbox(&fresh).await.unwrap();
        assert_eq!(
            changed
                .claims
                .sandbox("sandboxes", "sb-2")
                .unwrap()
                .status
                .unwrap()
                .phase,
            SandboxPhase::Failed
        );
    }

    #[tokio::test]
    async fn a_claim_that_disappears_is_never_recreated() {
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();
        // banlieue (or the watcher's fail path) deleted it.
        r.claims.remove_claim("sandboxes", "sb-1");
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(st.reason.as_deref(), Some("claim gone"));
        assert_eq!(
            st.claim_uid.as_deref(),
            Some(uid.to_string().as_str()),
            "the old claim stays recorded"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "no second claim"
        );
        assert_eq!(r.store.list_claims().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_record_lost_in_a_restart_is_rebuilt_from_the_resource_and_the_claim_rebound() {
        // The in-memory store is empty after a restart (threat model R-5); the sandbox and
        // its Bound claim are still in the cluster.
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        let uid = claim_uid_of(&claim).unwrap();
        let restarted = rig(cfg());
        restarted.claims.put_sandbox(sb.clone());
        restarted.claims.put_claim(claim.clone());
        // The node registers again (the guest retries), the reconciler rebuilds the record.
        restarted
            .store
            .put_node(node(RSA_EK_HASH, false))
            .await
            .unwrap();
        assert_eq!(
            restarted.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::requeue(Duration::from_millis(5))
        );
        let rec = restarted.store.get_claim(uid).await.unwrap();
        assert_eq!(rec.subject.id, "octocat");
        assert!(rec.entry_id.is_none());
        // The claim watcher binds it as if for the first time; the entry name is the same.
        restarted.watcher.reconcile_claim(&claim).await.unwrap();
        assert_eq!(restarted.entries.names(), vec![claim_entry_name(uid)]);
        let sb = restarted.claims.sandbox("sandboxes", "sb-1").unwrap();
        assert_eq!(
            restarted.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert!(
            restarted
                .claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .status
                .unwrap()
                .ready
        );
    }

    #[tokio::test]
    async fn a_claim_of_the_same_name_not_owned_by_the_sandbox_is_refused() {
        let r = rig(cfg());
        let sb = sandbox(true, false);
        r.claims.put_sandbox(sb.clone());
        let mut stranger = claim_for(&sb).unwrap();
        stranger.metadata.owner_references = None;
        stranger.metadata.uid = Some(Uuid::new_v4().to_string());
        r.claims.put_claim(stranger);
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(st.reason.unwrap().contains("not owned"));
        assert!(
            r.store.list_claims().await.unwrap().is_empty(),
            "no record for a claim that is not ours"
        );
    }

    #[tokio::test]
    async fn deletion_releases_then_waits_for_the_claim_to_go() {
        let r = rig(cfg());
        r.claims.hold_deleted_claims(true);
        settle(&r, &sandbox(false, false)).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        let uid = claim_uid_of(&claim).unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        assert_eq!(r.entries.names().len(), 1);

        let mut deleting = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        r.claims.put_sandbox(deleting.clone());
        // First pass: entry retracted, record revoked, claim deleted; finalizer kept while
        // banlieue's finalizer holds the claim.
        let action = r.watcher.reconcile_sandbox(&deleting).await.unwrap();
        assert_eq!(action, Action::requeue(Duration::from_millis(5)));
        assert_eq!(r.entries.names(), Vec::<String>::new(), "entry first");
        assert!(
            r.store.get_claim(uid).await.unwrap().revoked_at.is_some(),
            "then the record"
        );
        let held = r
            .claims
            .claim("sandboxes", "sb-1")
            .expect("held by banlieue's finalizer");
        assert!(held.metadata.deletion_timestamp.is_some());
        assert_eq!(
            r.claims.sandbox("sandboxes", "sb-1").unwrap().finalizers(),
            &[FINALIZER.to_owned()]
        );
        // Same again while the member is destroyed: nothing new, still waiting.
        assert_eq!(
            r.watcher.reconcile_sandbox(&deleting).await.unwrap(),
            Action::requeue(Duration::from_millis(5))
        );
        assert_eq!(r.claims.deleted().len(), 1, "the claim is deleted once");

        // The claim is gone: the finalizer goes with it.
        r.claims.remove_claim("sandboxes", "sb-1");
        assert_eq!(
            r.watcher.reconcile_sandbox(&deleting).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.sandbox("sandboxes", "sb-1").unwrap().finalizers(),
            &Vec::<String>::new()
        );
    }

    // Found live on 2026-11-30: a workload run with `restart: never` deletes its sandbox when it
    // exits, and the deletion path released the record and deleted the claim without touching
    // the status, so the sandbox read `Bound` and `ready: true` for the whole retention window.
    #[tokio::test]
    async fn a_deleted_sandbox_stops_saying_it_is_ready_on_the_pass_that_releases_it() {
        let r = rig(cfg());
        r.claims.hold_deleted_claims(true);
        settle(&r, &sandbox(false, false)).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        let bound = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&bound).await.unwrap();
        let bound = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        let st = bound.status.clone().unwrap();
        assert_eq!(
            (st.phase, st.ready, st.entry_set),
            (SandboxPhase::Bound, true, true)
        );

        let mut deleting = bound;
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        r.claims.put_sandbox(deleting.clone());
        r.watcher.reconcile_sandbox(&deleting).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(
            (st.phase, st.ready, st.entry_set),
            (SandboxPhase::Releasing, false, false),
            "released and its claim deleted: not ready, not bound"
        );
        assert_eq!(
            st.claim_uid,
            deleting.status.unwrap().claim_uid,
            "the rest of the status stays"
        );

        // The pass that finds the claim gone does not put it back.
        let deleting = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&deleting).await.unwrap();
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!((st.phase, st.ready), (SandboxPhase::Releasing, false));
    }

    #[tokio::test]
    async fn deleting_a_sandbox_whose_claim_banlieue_already_removed_releases_the_record() {
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();
        r.claims.remove_claim("sandboxes", "sb-1");
        let mut deleting = sb;
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH));
        assert_eq!(
            r.watcher.reconcile_sandbox(&deleting).await.unwrap(),
            Action::await_change()
        );
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_some());
        assert_eq!(
            r.claims.sandbox("sandboxes", "sb-1").unwrap().finalizers(),
            &Vec::<String>::new()
        );
        // A sandbox that never had our finalizer is not ours to hold.
        let bare = sandbox(false, true);
        assert_eq!(
            r.watcher.reconcile_sandbox(&bare).await.unwrap(),
            Action::await_change()
        );
    }

    /// A second sandbox, `sb-2` in namespace `other`, finalized and being deleted, whose
    /// status names `claim_uid`: what a principal holding `agentsandboxes/status` in its
    /// own namespace can write.
    fn deleting_stranger(claim_uid: Uuid) -> AgentSandbox {
        let mut sb = sandbox(true, true);
        sb.metadata.name = Some("sb-2".into());
        sb.metadata.namespace = Some("other".into());
        sb.metadata.uid = Some("1b2c3d4e-5f60-4718-892a-3b4c5d6e7f80".into());
        sb.status = Some(AgentSandboxStatus {
            phase: SandboxPhase::Bound,
            claim_ref: Some(LocalObjectReference {
                name: "sb-2".into(),
            }),
            claim_uid: Some(claim_uid.to_string()),
            ..AgentSandboxStatus::default()
        });
        sb
    }

    #[tokio::test]
    async fn deleting_a_sandbox_whose_status_names_another_sandboxes_claim_releases_nothing() {
        let r = rig(cfg());
        settle(&r, &sandbox(false, false)).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        let uid = claim_uid_of(&claim).unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        assert_eq!(r.entries.names(), vec![claim_entry_name(uid)]);

        let stranger = deleting_stranger(uid);
        r.claims.put_sandbox(stranger.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&stranger).await.unwrap(),
            Action::await_change()
        );
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(
            rec.revoked_at.is_none(),
            "the other sandbox's record is not revoked"
        );
        assert_eq!(
            r.entries.names(),
            vec![claim_entry_name(uid)],
            "its entry is not retracted"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "its claim is not deleted"
        );
        // The forger's own sandbox, which holds no record, goes as one never bound does.
        assert_eq!(
            r.claims.sandbox("other", "sb-2").unwrap().finalizers(),
            &Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn a_record_naming_no_sandbox_is_not_released_through_a_sandboxes_status() {
        // Fail closed: a record that says nothing of its sandbox is nobody's to release
        // from a status.
        let r = rig(cfg());
        let own = sandbox(true, true);
        let uid = Uuid::new_v4();
        let mut rec = record_for(&own, uid, None);
        rec.sandbox_uid = None;
        r.store.put_claim(rec).await.unwrap();
        let mut deleting = own;
        deleting.status = Some(AgentSandboxStatus {
            claim_uid: Some(uid.to_string()),
            ..AgentSandboxStatus::default()
        });
        r.claims.put_sandbox(deleting.clone());
        r.watcher.reconcile_sandbox(&deleting).await.unwrap();
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_none());
    }

    /// A `status.claimRef` nobody but the broker should have written skips the refusal of
    /// `refuse`, and still gets nothing: with no owned claim behind it the sandbox is
    /// failed as one whose claim is gone, and no claim and no record are made.
    #[tokio::test]
    async fn a_forged_claim_ref_on_a_sandbox_that_would_be_refused_creates_no_claim() {
        let r = rig(WatcherConfig {
            audiences: vec![],
            ..cfg()
        });
        let mut sb = sandbox(true, false);
        sb.status = Some(AgentSandboxStatus {
            phase: SandboxPhase::Bound,
            claim_ref: Some(LocalObjectReference {
                name: "sb-1".into(),
            }),
            ..AgentSandboxStatus::default()
        });
        r.claims.put_sandbox(sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(!st.ready);
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_none(),
            "no claim for an audience this broker is not configured for"
        );
        assert!(r.store.list_claims().await.unwrap().is_empty());
    }

    /// A reflector over the testkit's freshly signed bundle, admitted at the real clock
    /// with the namespace's first list completed, and the sandbox in that policy's
    /// namespace naming it, asking for the bundle's audience.
    struct Admitted {
        reflector: BundleReflector,
        payload: BundlePayload,
        sb: AgentSandbox,
    }

    impl Admitted {
        fn cache(&self) -> Arc<BundleCache> {
            self.reflector.cache()
        }

        /// The same policy name signed into `namespace` as a policy of that namespace's own
        /// (another uid), admitted there, and that namespace's first list completed.
        async fn also_in(&self, namespace: &str) {
            let mut content = self.payload.content.clone();
            content.policy.namespace = namespace.to_owned();
            content.policy.uid = Uuid::new_v4().to_string();
            let fresh = mediatore_testkit::policy::signed_bundle(
                Timestamp::now(),
                self.payload.meta.version,
                content,
            );
            let cm = mediatore_testkit::policy::bundle_configmap(
                namespace,
                "agent-bundle",
                &fresh.envelope,
            );
            let outcome = self.reflector.applied(&cm).await;
            assert!(matches!(outcome, Outcome::Admitted { .. }), "{outcome:?}");
            self.reflector
                .resynced(namespace, &std::collections::HashSet::from([cm.name_any()]));
        }

        /// A later version of the bundle with `edit` applied to its content, admitted.
        async fn admit(&self, version: u64, edit: impl FnOnce(&mut BundlePayload)) {
            let mut next = self.payload.clone();
            edit(&mut next);
            let fresh =
                mediatore_testkit::policy::signed_bundle(Timestamp::now(), version, next.content);
            let policy = &fresh.payload.content.policy;
            let cm = mediatore_testkit::policy::bundle_configmap(
                &policy.namespace,
                &format!("{}-bundle", policy.name),
                &fresh.envelope,
            );
            assert_eq!(
                self.reflector.applied(&cm).await,
                Outcome::Admitted {
                    policy: format!("{}/{}", policy.namespace, policy.name),
                    version,
                }
            );
        }
    }

    async fn admitted_bundle(version: u64) -> Admitted {
        admitted_watching(version, &[], true).await
    }

    /// [`admitted_bundle`] with the reflector also reading the namespaces `beside` the
    /// policy's own (nothing in them yet), and every first list completed only when `listed`.
    async fn admitted_watching(version: u64, beside: &[&str], listed: bool) -> Admitted {
        let mediatore_testkit::policy::FreshBundle {
            keys,
            envelope,
            payload,
        } = mediatore_testkit::policy::fresh_bundle(Timestamp::now(), version);
        let policy = payload.content.policy.clone();
        let mut watched = vec![policy.namespace.clone()];
        watched.extend(beside.iter().map(|n| (*n).to_owned()));
        let reflector = BundleReflector::new(
            Arc::new(mediatore_store::MemoryStore::default()),
            keys.into(),
            watched,
        );
        let cm = mediatore_testkit::policy::bundle_configmap(
            &policy.namespace,
            &format!("{}-bundle", policy.name),
            &envelope,
        );
        assert_eq!(
            reflector.applied(&cm).await,
            Outcome::Admitted {
                policy: format!("{}/{}", policy.namespace, policy.name),
                version,
            }
        );
        if listed {
            reflector.resynced(
                &policy.namespace,
                &std::collections::HashSet::from([cm.name_any()]),
            );
            for namespace in beside {
                reflector.resynced(namespace, &std::collections::HashSet::new());
            }
        }
        let mut sb = sandbox(true, false);
        sb.metadata.namespace = Some(policy.namespace.clone());
        sb.spec.policy_ref = Some(LocalObjectReference {
            name: policy.name.clone(),
        });
        sb.spec.audiences = vec!["internal-git".into()];
        Admitted {
            reflector,
            payload,
            sb,
        }
    }

    #[tokio::test]
    async fn a_sandbox_naming_a_policy_records_the_bundle_it_was_admitted_under() {
        let a = admitted_bundle(5).await;
        let (payload, sb) = (&a.payload, a.sb.clone());
        let namespace = sb.namespace().unwrap();
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        assert!(waits(&r.watcher.reconcile_sandbox(&sb).await.unwrap()));
        let claim = r.claims.claim(&namespace, "sb-1").expect("claim created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert_eq!(
            rec.policy_uid.as_deref(),
            Some(payload.content.policy.uid.as_str())
        );
        assert_eq!(rec.bundle_version, Some(5));
        // Admitted as any other sandbox: naming a policy grants and refuses nothing.
        let st = r
            .claims
            .sandbox(&namespace, "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Pending);
        assert!(st.reason.is_none());
    }

    #[tokio::test]
    async fn under_eligibility_shadow_a_hand_created_sandbox_is_recorded_not_judged_and_admitted() {
        use crate::eligibility::{EligibilityMode, test_logs};
        test_logs::capture();
        let a = admitted_bundle(5).await;
        let namespace = a.sb.namespace().unwrap();
        let shadow = WatcherConfig {
            eligibility_mode: EligibilityMode::Shadow,
            ..cfg_with_git()
        };
        // ADR-0066 decision 7: the broker holds no creator groups, whatever the bundle lists.
        let r = rig_with(shadow.clone(), Some(a.cache()));
        let first = a.sb.clone();
        r.claims.put_sandbox(first.clone());
        r.watcher.reconcile_sandbox(&first).await.unwrap();
        // The same policy at a newer version listing other groups: the same.
        let content = a.payload.content.clone();
        let fresh =
            mediatore_testkit::policy::signed_bundle_v4(Timestamp::now(), 6, content, &["team-a"]);
        let cm = mediatore_testkit::policy::bundle_configmap(
            &namespace,
            &format!("{}-bundle", fresh.payload.content.policy.name),
            &fresh.envelope,
        );
        assert!(matches!(
            a.reflector.applied(&cm).await,
            Outcome::Admitted { version: 6, .. }
        ));
        let mut v4 = a.sb.clone();
        v4.metadata.name = Some("sb-2".into());
        v4.metadata.uid = Some(Uuid::new_v4().to_string());
        r.claims.put_sandbox(v4.clone());
        r.watcher.reconcile_sandbox(&v4).await.unwrap();
        // One the front door created was judged there and is not recorded again.
        let mut api = a.sb.clone();
        api.metadata.name = Some("sb-3".into());
        api.metadata.uid = Some(Uuid::new_v4().to_string());
        api.metadata.annotations = Some(BTreeMap::from([(
            FRONT_DOOR_ANNOTATION.to_owned(),
            FRONT_DOOR_API.to_owned(),
        )]));
        r.claims.put_sandbox(api.clone());
        r.watcher.reconcile_sandbox(&api).await.unwrap();
        let lines = test_logs::decisions();
        assert_eq!(lines.len(), 2, "{lines:#?}");
        for (line, reason) in lines.iter().zip(["no_groups", "no_groups"]) {
            for needle in [
                "path=\"declarative\"",
                "eligibility=\"not_judged\"",
                &format!("reason=\"{reason}\""),
                "subject=octocat",
                &format!("issuer={ISSUER}"),
            ] {
                assert!(line.contains("sandbox=Some(\"sb-"), "{line}");
                assert!(line.contains(needle), "{needle} in {line}");
            }
        }
        assert!(lines[0].contains("code=none"), "{}", lines[0]);
        assert!(lines[1].contains("bundle_version=Some(6)"), "{}", lines[1]);
        // Nothing refused: each gets its claim.
        for name in ["sb-1", "sb-2", "sb-3"] {
            assert!(r.claims.claim(&namespace, name).is_some(), "{name}");
        }
        // Under `off` nothing is written.
        test_logs::capture();
        let off = rig_with(cfg_with_git(), Some(a.cache()));
        let mut quiet = a.sb.clone();
        quiet.metadata.name = Some("sb-4".into());
        quiet.metadata.uid = Some(Uuid::new_v4().to_string());
        off.claims.put_sandbox(quiet.clone());
        off.watcher.reconcile_sandbox(&quiet).await.unwrap();
        assert_eq!(test_logs::decisions(), Vec::<String>::new());
        assert!(off.claims.claim(&namespace, "sb-4").is_some());
    }

    #[tokio::test]
    async fn a_sandbox_whose_policy_has_no_verified_bundle_is_admitted_with_nothing_recorded() {
        // The policy named has no bundle in the cache: no policy at all, or none that
        // verified (ADR-0026 decision 8: nothing new fails closed).
        let r = rig(cfg());
        let mut sb = sandbox(true, false);
        sb.spec.policy_ref = Some(LocalObjectReference {
            name: "unsigned".into(),
        });
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let uid = claim_uid_of(&r.claims.claim("sandboxes", "sb-1").unwrap()).unwrap();
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(rec.policy_uid.is_none() && rec.bundle_version.is_none());
        assert_eq!(
            r.claims
                .sandbox("sandboxes", "sb-1")
                .unwrap()
                .status
                .unwrap()
                .phase,
            SandboxPhase::Pending
        );
    }

    #[tokio::test]
    async fn a_bundle_admitted_after_the_record_exists_does_not_rewrite_it() {
        // The record says what was current when the claim was created (decision 6); a
        // later bundle is the comparison's business, not the record's.
        let a = admitted_bundle(5).await;
        let sb = a.sb.clone();
        let namespace = sb.namespace().unwrap();
        let r = rig_with(cfg_with_git(), Some(Arc::new(BundleCache::default())));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let uid = claim_uid_of(&r.claims.claim(&namespace, "sb-1").unwrap()).unwrap();
        assert!(r.store.get_claim(uid).await.unwrap().policy_uid.is_none());
        // The bundle arrives; the same sandbox is reconciled again.
        let later = Rig {
            watcher: Watcher::new(
                Reconciler {
                    store: r.store.clone(),
                    spire: r.entries.clone(),
                    naming: mediatore_spire::Naming {
                        trust_domain: "sandbox.test".into(),
                    },
                },
                r.claims.clone(),
                cfg_with_git(),
            )
            .with_bundles(a.reflector.cache()),
            store: r.store.clone(),
            entries: r.entries.clone(),
            claims: r.claims.clone(),
        };
        let sb = later.claims.sandbox(&namespace, "sb-1").unwrap();
        later.watcher.reconcile_sandbox(&sb).await.unwrap();
        let rec = later.store.get_claim(uid).await.unwrap();
        assert!(
            rec.policy_uid.is_none() && rec.bundle_version.is_none(),
            "created once, never rewritten"
        );
    }

    // ----- ADR-0054: which policies a namespace may name -----

    /// `policy.egress: enforce`, the broker otherwise as the conformance bundle allows.
    /// ADR-0061 decision 4: the condition mirrors the record's follow verdict.
    #[test]
    fn policy_followed_mirrors_the_records_verdict() {
        let mut rec = test_record_for_followed();
        assert!(
            followed(vec![], &rec, Some(1)).is_empty(),
            "absent before the guest rendered"
        );
        rec.rendered = Some(mediatore_proto::Rendered {
            bundle_version: 2,
            bundle_digest: "sha256:2".into(),
            routes: vec![],
            egress: vec![],
        });
        let inside = followed(vec![], &rec, Some(1));
        assert_eq!(
            (inside[0].status.as_str(), inside[0].reason.as_str()),
            ("True", "Inside")
        );
        rec.follow = Some(mediatore_proto::FollowRefusal {
            reason: mediatore_proto::FollowReason::RenderedWider,
            rendered_version: Some(2),
            current_version: 3,
            enforced: true,
            at: jiff::Timestamp::now(),
        });
        let refused = followed(inside, &rec, Some(1));
        assert_eq!(refused.len(), 1, "replaced, not added");
        assert_eq!(
            (refused[0].status.as_str(), refused[0].reason.as_str()),
            ("False", "Refused")
        );
        assert_eq!(
            refused[0].message,
            "rendered_wider: rendered under bundle v2, current v3"
        );
        rec.follow.as_mut().unwrap().enforced = false;
        let held = refused[0].last_transition_time.clone();
        let shadow = followed(refused, &rec, Some(1));
        assert_eq!(shadow[0].reason, "WouldRefuse");
        assert_eq!(shadow[0].last_transition_time, held, "the status held");
    }

    fn test_record_for_followed() -> ClaimRecord {
        record_for(&sandbox(true, false), Uuid::new_v4(), None)
    }

    fn enforcing() -> WatcherConfig {
        WatcherConfig {
            egress_mode: EgressMode::Enforce,
            ..cfg_with_git()
        }
    }

    fn drawing(sandbox_namespace: &str, from: &[&str]) -> crate::policy::PolicySources {
        crate::policy::PolicySources::new(BTreeMap::from([(
            sandbox_namespace.to_owned(),
            from.iter().map(|n| (*n).to_owned()).collect(),
        )]))
    }

    fn status_of(r: &Rig, namespace: &str) -> AgentSandboxStatus {
        r.claims
            .sandbox(namespace, "sb-1")
            .expect("the sandbox")
            .status
            .expect("a status")
    }

    async fn session_is_parked(r: &Rig) -> bool {
        r.store
            .take_session(Uuid::parse_str(SB_UID).unwrap())
            .await
            .unwrap()
            .is_some()
    }

    /// The sentence a requester reads, for `policy` named from `namespace`.
    fn not_resolved_reason(policy: &str, namespace: &str) -> String {
        format!(
            "policy_not_resolved: no verified bundle for policy {policy} in the namespaces {namespace} draws its policies from"
        )
    }

    #[tokio::test]
    async fn a_sandbox_in_the_pools_namespace_finds_its_policy_through_a_sources_entry() {
        // The shape of the live run of 2026-11-05: the pool and its sandboxes in one
        // namespace, notaio's bundles in another. Since ADR-0054 the operator says so
        // (`policy.sources`); the watched list alone no longer does.
        let a = admitted_bundle(3).await;
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("pool-ns".into());
        let r = rig_with(
            WatcherConfig {
                policy_sources: drawing("pool-ns", &["conformance"]),
                ..enforcing()
            },
            Some(a.cache()),
        );
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = status_of(&r, "pool-ns");
        assert_eq!(st.phase, SandboxPhase::Pending, "{:?}", st.reason);
        let claim = r.claims.claim("pool-ns", "sb-1").expect("claim created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert_eq!(rec.bundle_version, Some(3));
        assert_eq!(
            rec.policy_uid.as_deref(),
            Some(a.payload.content.policy.uid.as_str())
        );
        assert_eq!(rec.namespace, "pool-ns");
    }

    #[tokio::test]
    async fn under_enforce_a_policy_ref_that_does_not_resolve_is_refused_before_any_claim_exists() {
        // The policy is real and verified, in a watched namespace this sandbox's namespace
        // does not draw from.
        let a = admitted_watching(1, &["team-a"], true).await;
        let policy = a.payload.content.policy.name.clone();
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("team-a".into());
        let r = rig_with(enforcing(), Some(a.cache()));
        r.store.put_session(parked_session()).await.unwrap();
        r.claims.put_sandbox(sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        let st = status_of(&r, "team-a");
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(
            st.reason.as_deref(),
            Some(not_resolved_reason(&policy, "team-a").as_str())
        );
        assert!(st.claim_ref.is_none() && st.claim_uid.is_none());
        assert_eq!(st.observed_generation, Some(1));
        let held = r.claims.sandbox("team-a", "sb-1").unwrap();
        let c = conformant(&held);
        assert_eq!((c.status.as_str(), c.reason.as_str()), ("False", "Gaps"));
        assert!(c.message.starts_with("P011"), "{}", c.message);
        assert!(
            r.claims.claim("team-a", "sb-1").is_none(),
            "no claim is created"
        );
        assert!(
            r.store.list_claims().await.unwrap().is_empty(),
            "no record is written"
        );
        assert!(
            !session_is_parked(&r).await,
            "the parked session is dropped, as for every other refusal"
        );
        // Settled: another pass creates nothing and patches nothing.
        let before = r.claims.patches();
        r.watcher.reconcile_sandbox(&held).await.unwrap();
        assert_eq!(r.claims.patches(), before);
        assert!(r.claims.claim("team-a", "sb-1").is_none());
    }

    #[tokio::test]
    async fn the_refusal_is_the_same_for_a_policy_elsewhere_and_a_policy_nowhere() {
        let a = admitted_watching(1, &["team-a"], true).await;
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("team-a".into());
        // Elsewhere: the cache holds the policy, in `conformance`. Nowhere: the same watched
        // namespaces, read, holding nothing.
        let empty = BundleReflector::new(
            Arc::new(mediatore_store::MemoryStore::default()),
            mediatore_testkit::policy::fresh_bundle(Timestamp::now(), 1)
                .keys
                .into(),
            vec!["conformance".into(), "team-a".into()],
        );
        for namespace in ["conformance", "team-a"] {
            empty.resynced(namespace, &std::collections::HashSet::new());
        }
        let mut answers = Vec::new();
        for cache in [a.cache(), empty.cache()] {
            let r = rig_with(enforcing(), Some(cache));
            r.claims.put_sandbox(sb.clone());
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
            let held = r.claims.sandbox("team-a", "sb-1").unwrap();
            let c = conformant(&held);
            let st = held.status.clone().unwrap();
            assert!(r.claims.claim("team-a", "sb-1").is_none());
            answers.push((
                st.phase,
                st.reason.unwrap_or_default(),
                c.status.clone(),
                c.reason.clone(),
                c.message.clone(),
            ));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(answers[0].0, SandboxPhase::Failed);
        assert!(
            !answers[0].1.contains("conformance") && !answers[0].4.contains("conformance"),
            "the answer does not say where else the name exists"
        );
    }

    #[tokio::test]
    async fn under_enforce_an_ambiguous_policy_ref_is_refused_with_p012() {
        let a = admitted_watching(1, &["team-b"], true).await;
        a.also_in("team-b").await;
        let policy = a.payload.content.policy.name.clone();
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("infra".into());
        for listed in [["conformance", "team-b"], ["team-b", "conformance"]] {
            let r = rig_with(
                WatcherConfig {
                    policy_sources: drawing("infra", &listed),
                    ..enforcing()
                },
                Some(a.cache()),
            );
            r.claims.put_sandbox(sb.clone());
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
            let st = status_of(&r, "infra");
            assert_eq!(st.phase, SandboxPhase::Failed, "{listed:?}");
            assert_eq!(
                st.reason.as_deref(),
                Some(not_resolved_reason(&policy, "infra").as_str()),
                "{listed:?}"
            );
            let held = r.claims.sandbox("infra", "sb-1").unwrap();
            let c = conformant(&held);
            assert_eq!((c.status.as_str(), c.reason.as_str()), ("False", "Gaps"));
            assert!(c.message.starts_with("P012"), "{listed:?}: {}", c.message);
            assert!(r.claims.claim("infra", "sb-1").is_none(), "{listed:?}");
            assert!(
                r.store.list_claims().await.unwrap().is_empty(),
                "{listed:?}: no record is written"
            );
        }
        // Each namespace on its own still runs under its own policy of that name.
        let r = rig_with(enforcing(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        assert_eq!(status_of(&r, "conformance").phase, SandboxPhase::Pending);
    }

    #[tokio::test]
    async fn under_shadow_the_same_sandbox_is_created_and_reports_p011() {
        let a = admitted_watching(1, &["team-a"], true).await;
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("team-a".into());
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = status_of(&r, "team-a");
        assert_eq!(st.phase, SandboxPhase::Pending);
        assert!(st.reason.is_none(), "shadow refuses nothing");
        let held = r.claims.sandbox("team-a", "sb-1").unwrap();
        let c = conformant(&held);
        assert_eq!((c.status.as_str(), c.reason.as_str()), ("False", "Gaps"));
        assert!(c.message.starts_with("P011"), "{}", c.message);
        // Created as before, and its record names no policy: nothing for a later switch to
        // enforce to start serving (decision 5).
        let claim = r.claims.claim("team-a", "sb-1").expect("claim created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert!(rec.policy_uid.is_none() && rec.bundle_version.is_none());

        // The ambiguous name under shadow: created too, reported as P012.
        let a = admitted_watching(1, &["team-b"], true).await;
        a.also_in("team-b").await;
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("infra".into());
        let r = rig_with(
            WatcherConfig {
                policy_sources: drawing("infra", &["conformance", "team-b"]),
                ..cfg_with_git()
            },
            Some(a.cache()),
        );
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(status_of(&r, "infra").phase, SandboxPhase::Pending);
        let held = r.claims.sandbox("infra", "sb-1").unwrap();
        assert!(conformant(&held).message.starts_with("P012"));
        let claim = r.claims.claim("infra", "sb-1").expect("claim created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert!(rec.policy_uid.is_none(), "never the first of the two");
    }

    #[tokio::test]
    async fn under_enforce_a_sandbox_is_held_while_its_sources_are_unread_and_no_claim_is_created()
    {
        // The bundle is already cached; the namespace's first list has not completed.
        let a = admitted_watching(1, &["team-b"], false).await;
        let r = rig_with(enforcing(), Some(a.cache()));
        r.store.put_session(parked_session()).await.unwrap();
        r.claims.put_sandbox(a.sb.clone());
        assert_eq!(
            r.watcher.reconcile_sandbox(&a.sb).await.unwrap(),
            Action::requeue(Duration::from_millis(5)),
            "held, and asked again: a first list raises no event"
        );
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        let c = conformant(&held);
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("Unknown", "BundlesNotRead")
        );
        assert!(
            c.message.contains("conformance") && !c.message.contains("team-b"),
            "only this namespace's sources are waited for: {}",
            c.message
        );
        let st = held.status.clone().unwrap();
        assert_eq!(st.phase, SandboxPhase::Pending);
        assert!(st.reason.is_none() && st.claim_ref.is_none());
        assert!(r.claims.claim("conformance", "sb-1").is_none());
        assert!(
            r.store.list_claims().await.unwrap().is_empty(),
            "no record is written while the sources are unread"
        );
        // Its own namespace listed (team-b still is not): admitted, with the policy recorded
        // and the session it parked.
        a.reflector.resynced(
            "conformance",
            &std::collections::HashSet::from([format!("{}-bundle", a.payload.content.policy.name)]),
        );
        assert!(waits(&r.watcher.reconcile_sandbox(&held).await.unwrap()));
        let claim = r.claims.claim("conformance", "sb-1").expect("claim");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert_eq!(
            rec.policy_uid.as_deref(),
            Some(a.payload.content.policy.uid.as_str())
        );
        assert_eq!(rec.refresh, Some(parked_session().refresh));
    }

    #[tokio::test]
    async fn under_enforce_a_record_for_a_sandbox_naming_a_policy_always_carries_its_uid() {
        let a = admitted_bundle(4).await;
        let r = rig_with(enforcing(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let records = r.store.list_claims().await.unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].policy_uid.as_deref(),
            Some(a.payload.content.policy.uid.as_str())
        );
        assert_eq!(records[0].bundle_version, Some(4));
        // Every way the name fails to resolve writes no record at all, never one without
        // the uid: elsewhere, nowhere, and unread.
        let elsewhere = admitted_watching(1, &["team-a"], true).await;
        let mut away = elsewhere.sb.clone();
        away.metadata.namespace = Some("team-a".into());
        let mut unsigned = a.sb.clone();
        unsigned.spec.policy_ref = Some(LocalObjectReference {
            name: "unsigned".into(),
        });
        let unread = admitted_watching(1, &[], false).await;
        for (what, cache, sb) in [
            ("elsewhere", elsewhere.cache(), away),
            ("nowhere", a.cache(), unsigned),
            ("unread", unread.cache(), unread.sb.clone()),
        ] {
            let r = rig_with(enforcing(), Some(cache));
            r.claims.put_sandbox(sb.clone());
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
            assert!(
                r.store.list_claims().await.unwrap().is_empty(),
                "{what}: no record without the policy's uid"
            );
        }
    }

    #[tokio::test]
    async fn a_bundle_gone_between_admission_and_the_record_refuses_the_sandbox_and_deletes_the_claim()
     {
        // With the status naming the claim (the pass that created it landed its patch) and
        // without (it did not): the claim exists, its record was never written, and the
        // bundle has expired since.
        for status_landed in [true, false] {
            let a = admitted_bundle(1).await;
            let policy = a.payload.content.policy.name.clone();
            let mut sb = a.sb.clone();
            if status_landed {
                sb.status = Some(AgentSandboxStatus {
                    claim_ref: Some(LocalObjectReference {
                        name: "sb-1".into(),
                    }),
                    ..AgentSandboxStatus::default()
                });
            }
            let r = rig_with(enforcing(), Some(a.cache()));
            r.store.put_session(parked_session()).await.unwrap();
            r.claims.put_sandbox(sb.clone());
            r.claims.put_claim(owned_claim(&sb));
            assert_eq!(
                a.reflector
                    .sweep(Timestamp::now() + jiff::SignedDuration::from_hours(2)),
                1,
                "the bundle expired"
            );

            assert_eq!(
                r.watcher.reconcile_sandbox(&sb).await.unwrap(),
                Action::await_change(),
                "status_landed={status_landed}"
            );
            let st = status_of(&r, "conformance");
            assert_eq!(st.phase, SandboxPhase::Failed, "{status_landed}");
            assert_eq!(
                st.reason.as_deref(),
                Some(not_resolved_reason(&policy, "conformance").as_str()),
                "status_landed={status_landed}"
            );
            assert!(
                r.claims.claim("conformance", "sb-1").is_none(),
                "status_landed={status_landed}: the claim is deleted"
            );
            assert!(
                r.store.list_claims().await.unwrap().is_empty(),
                "status_landed={status_landed}: no record is written"
            );
            assert!(!session_is_parked(&r).await, "{status_landed}");
            // Never recreated: the claim stays named, and the next pass meets "claim gone".
            assert!(st.claim_ref.is_some(), "status_landed={status_landed}");
            let held = r.claims.sandbox("conformance", "sb-1").unwrap();
            r.watcher.reconcile_sandbox(&held).await.unwrap();
            assert!(r.claims.claim("conformance", "sb-1").is_none());
            let st = status_of(&r, "conformance");
            assert_eq!(st.phase, SandboxPhase::Failed);
            assert!(
                st.reason
                    .as_deref()
                    .unwrap_or_default()
                    .starts_with("policy_not_resolved"),
                "the reason outlives the claim"
            );
        }
    }

    #[tokio::test]
    async fn a_claim_whose_record_exists_is_not_judged_again_when_its_policy_goes() {
        // Admitted and recorded; the status patch never landed; the bundle then expires. The
        // request was accepted under the bundle of that moment: nothing is deleted here, and
        // what the record may still reach is the serving check's (decision 6).
        let a = admitted_bundle(1).await;
        let r = rig_with(enforcing(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        assert_eq!(r.store.list_claims().await.unwrap().len(), 1);
        a.reflector
            .sweep(Timestamp::now() + jiff::SignedDuration::from_hours(2));
        // The object as it was before the pass that created the claim: no status.
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        assert!(r.claims.claim("conformance", "sb-1").is_some());
        assert_eq!(r.store.list_claims().await.unwrap().len(), 1);
        assert_eq!(status_of(&r, "conformance").phase, SandboxPhase::Pending);
    }

    #[tokio::test]
    async fn a_sandbox_without_a_policy_ref_is_created_as_before() {
        let a = admitted_bundle(1).await;
        // Enforcing, with the namespace read and with it unread: no policy named, nothing to
        // resolve, nothing to wait for.
        let unread = Arc::new(BundleCache::watching(vec!["conformance".into()]));
        for (what, cache) in [("read", a.cache()), ("unread", unread)] {
            let mut sb = a.sb.clone();
            sb.spec.policy_ref = None;
            let r = rig_with(enforcing(), Some(cache));
            r.claims.put_sandbox(sb.clone());
            assert!(
                waits(&r.watcher.reconcile_sandbox(&sb).await.unwrap()),
                "{what}"
            );
            let st = status_of(&r, "conformance");
            assert_eq!(st.phase, SandboxPhase::Pending, "{what}");
            assert!(st.reason.is_none(), "{what}");
            let held = r.claims.sandbox("conformance", "sb-1").unwrap();
            assert!(
                conformant(&held).message.starts_with("P010"),
                "{what}: {}",
                conformant(&held).message
            );
            let claim = r.claims.claim("conformance", "sb-1").expect("claim");
            let rec = r
                .store
                .get_claim(claim_uid_of(&claim).unwrap())
                .await
                .unwrap();
            assert!(
                rec.policy_uid.is_none() && rec.bundle_version.is_none(),
                "{what}"
            );
        }
    }

    #[tokio::test]
    async fn a_conformant_sandbox_reports_policy_conformant_true() {
        let a = admitted_bundle(1).await;
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let sb = r.claims.sandbox("conformance", "sb-1").unwrap();
        let c = conformant(&sb);
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("True", "Conformant")
        );
        assert!(
            c.message.contains("v1") && c.message.contains("agent"),
            "{}",
            c.message
        );
        assert_eq!(c.observed_generation, Some(1));
        assert_eq!(sb.status.as_ref().unwrap().phase, SandboxPhase::Pending);
        // Held across a pass with nothing new: no patch, the same transition time.
        let before = r.claims.patches();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.patches(), before);
    }

    #[tokio::test]
    async fn a_gap_reports_false_with_its_codes_and_refuses_nothing() {
        let a = admitted_bundle(1).await;
        // The broker mints 900 s tokens for internal-git (the bundle says 300) and the
        // sandbox also asks for an audience the bundle does not list.
        let mut sb = a.sb.clone();
        sb.spec.audiences.push("api.example".into());
        let r = rig_with(
            WatcherConfig {
                audiences: vec![
                    Audience::named("api.example"),
                    Audience::named("internal-git"),
                ],
                ..cfg()
            },
            Some(a.cache()),
        );
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        let c = conformant(&held);
        assert_eq!((c.status.as_str(), c.reason.as_str()), ("False", "Gaps"));
        assert!(c.message.contains("P002 max_ttl 900"), "{}", c.message);
        assert!(
            c.message.contains("P001 audience api.example"),
            "{}",
            c.message
        );
        // Admitted exactly as today (decision 8).
        assert_eq!(held.status.as_ref().unwrap().phase, SandboxPhase::Pending);
        assert!(held.status.as_ref().unwrap().reason.is_none());
        assert!(r.claims.claim("conformance", "sb-1").is_some());
        assert_eq!(r.store.list_claims().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn no_policy_ref_and_no_bundle_report_their_codes() {
        let a = admitted_bundle(1).await;
        for (edit, code) in [
            (
                Box::new(|sb: &mut AgentSandbox| sb.spec.policy_ref = None)
                    as Box<dyn Fn(&mut AgentSandbox)>,
                "P010",
            ),
            (
                Box::new(|sb: &mut AgentSandbox| {
                    sb.spec.policy_ref = Some(LocalObjectReference {
                        name: "unsigned".into(),
                    });
                }),
                "P011",
            ),
        ] {
            let mut sb = a.sb.clone();
            edit(&mut sb);
            let r = rig_with(cfg_with_git(), Some(a.cache()));
            r.claims.put_sandbox(sb.clone());
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
            let held = r.claims.sandbox("conformance", "sb-1").unwrap();
            let c = conformant(&held);
            assert_eq!(c.status, "False", "{code}");
            assert!(c.message.starts_with(code), "{code}: {}", c.message);
            assert_eq!(held.status.as_ref().unwrap().phase, SandboxPhase::Pending);
        }
    }

    #[tokio::test]
    async fn unknown_until_the_namespace_was_listed_and_absent_without_a_policy_section() {
        let a = admitted_bundle(1).await;
        // The sandbox's own namespace is watched and its first list has not completed.
        let unread = Arc::new(BundleCache::watching(vec!["conformance".into()]));
        let r = rig_with(cfg_with_git(), Some(unread));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        let c = conformant(&held);
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("Unknown", "BundlesNotRead")
        );
        assert!(c.message.contains("conformance"), "{}", c.message);
        // Shadow holds nothing: the sandbox is created as before (ADR-0054 decision 5).
        assert!(r.claims.claim("conformance", "sb-1").is_some());

        let r = rig(cfg_with_git());
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        assert_eq!(
            held.status.as_ref().unwrap().conditions.len(),
            0,
            "no policy section, no condition"
        );
        assert_eq!(held.status.as_ref().unwrap().phase, SandboxPhase::Pending);
    }

    /// A sandbox that ended (refused, its claim gone, its claim not its own) still carries
    /// the verdict, recomputed on every pass like a live one: the condition is absent only
    /// without a `policy` section (ADR-0026 decision 7).
    #[tokio::test]
    async fn a_terminal_sandbox_still_carries_the_policy_verdict() {
        let a = admitted_bundle(1).await;

        // Refused before any claim: the audience is not configured, and it is not in the
        // bundle either.
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        let mut refused = a.sb.clone();
        refused.spec.audiences = vec!["nowhere".into()];
        r.claims.put_sandbox(refused.clone());
        r.watcher.reconcile_sandbox(&refused).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        assert_eq!(held.status.as_ref().unwrap().phase, SandboxPhase::Failed);
        let c = conformant(&held);
        assert_eq!(c.status, "False");
        assert!(c.message.starts_with("P001"), "{}", c.message);

        // Its claim gone: the verdict follows a newer bundle even then.
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let cur = r.claims.sandbox("conformance", "sb-1").unwrap();
        assert_eq!(conformant(&cur).status, "True");
        r.claims.remove_claim("conformance", "sb-1");
        a.admit(2, |b| b.content.lease.max_duration_seconds = 60)
            .await;
        r.watcher.reconcile_sandbox(&cur).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        let st = held.status.as_ref().unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(st.reason.as_deref(), Some("claim gone"));
        let c = conformant(&held);
        assert_eq!(c.status, "False");
        assert!(c.message.starts_with("P005"), "{}", c.message);

        // A claim of its name it does not own.
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        let mut stranger = claim_for(&a.sb).unwrap();
        stranger.metadata.owner_references = None;
        stranger.metadata.uid = Some(Uuid::new_v4().to_string());
        r.claims.put_claim(stranger);
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let held = r.claims.sandbox("conformance", "sb-1").unwrap();
        assert_eq!(held.status.as_ref().unwrap().phase, SandboxPhase::Failed);
        assert_eq!(conformant(&held).status, "False");
    }

    #[tokio::test]
    async fn a_new_bundle_changes_the_verdict_and_the_transition_time_moves_only_with_the_status() {
        let a = admitted_bundle(1).await;
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(a.sb.clone());
        r.watcher.reconcile_sandbox(&a.sb).await.unwrap();
        let first = conformant(&r.claims.sandbox("conformance", "sb-1").unwrap()).clone();
        assert_eq!(first.status, "True");

        // v2 shortens the lease below the sandbox's ttlSeconds: a gap appears, and the
        // cache announces the policy so the controller compares its sandboxes again.
        let mut changes = a.cache().subscribe();
        a.admit(2, |b| b.content.lease.max_duration_seconds = 60)
            .await;
        assert_eq!(
            changes.try_recv().unwrap(),
            ("conformance".to_owned(), "agent".to_owned())
        );
        let sb = r.claims.sandbox("conformance", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let second = conformant(&r.claims.sandbox("conformance", "sb-1").unwrap()).clone();
        assert_eq!(second.status, "False");
        assert!(
            second.message.contains("P005 ttlSeconds 600"),
            "{}",
            second.message
        );
        assert!(second.last_transition_time >= first.last_transition_time);

        // v3 adds another gap: False still, so the transition time holds; the message moves.
        a.admit(3, |b| {
            b.content.lease.max_duration_seconds = 60;
            b.content.audiences[0].ttl_seconds = Some(10);
        })
        .await;
        let sb = r.claims.sandbox("conformance", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let third = conformant(&r.claims.sandbox("conformance", "sb-1").unwrap()).clone();
        assert_eq!(third.status, "False");
        assert_eq!(third.last_transition_time, second.last_transition_time);
        assert!(third.message.contains("P002") && third.message.contains("P005"));

        // v4 is conformant again.
        a.admit(4, |_| {}).await;
        let sb = r.claims.sandbox("conformance", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let fourth = conformant(&r.claims.sandbox("conformance", "sb-1").unwrap()).clone();
        assert_eq!(fourth.status, "True");
        assert!(fourth.message.contains("v4"), "{}", fourth.message);
        // The record still says what was current at admission.
        let uid = claim_uid_of(&r.claims.claim("conformance", "sb-1").unwrap()).unwrap();
        assert_eq!(
            r.store.get_claim(uid).await.unwrap().bundle_version,
            Some(1)
        );
    }

    #[test]
    fn an_empty_fake_knows_no_sandbox() {
        let fake = FakeClaims::default();
        assert!(fake.sandbox("x", "y").is_none());
    }

    fn enforcing_cfg() -> WatcherConfig {
        WatcherConfig {
            audiences_mode: crate::policy::EgressMode::Enforce,
            ..cfg_with_git()
        }
    }

    #[tokio::test]
    async fn under_enforce_a_conformant_sandbox_is_admitted_and_its_record_carries_the_policy() {
        let a = admitted_bundle(5).await;
        let sb = a.sb.clone();
        let namespace = sb.namespace().unwrap();
        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let claim = r
            .claims
            .claim(&namespace, "sb-1")
            .expect("a claim is created");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert_eq!(
            rec.policy_uid.as_deref(),
            Some(a.payload.content.policy.uid.as_str())
        );
    }

    #[tokio::test]
    async fn under_enforce_a_sandbox_without_a_policy_ref_is_refused_without_a_claim() {
        let a = admitted_bundle(5).await;
        let mut sb = a.sb.clone();
        sb.spec.policy_ref = None;
        let namespace = sb.namespace().unwrap();
        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox(&namespace, "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(st.reason.unwrap().contains("policyRef is required"));
        assert!(r.claims.claim(&namespace, "sb-1").is_none());
    }

    #[tokio::test]
    async fn under_enforce_a_policy_with_no_verified_bundle_is_refused() {
        let a = admitted_bundle(5).await;
        let mut sb = a.sb.clone();
        sb.spec.policy_ref = Some(LocalObjectReference {
            name: "no-such-policy".into(),
        });
        let namespace = sb.namespace().unwrap();
        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox(&namespace, "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(st.reason.unwrap().contains("no verified bundle"));
        assert!(r.claims.claim(&namespace, "sb-1").is_none());
    }

    /// ADR-0053's enforce and ADR-0054 together: the grants come only from a policy in the
    /// sandbox namespace's sources. The same policy, named from `team-b`, is refused while
    /// `team-b` draws from itself alone (the reason of a policy nowhere, naming no other
    /// namespace) and admitted once a `policy.sources` entry maps it to the policy's namespace.
    #[tokio::test]
    async fn under_enforce_a_policy_outside_the_namespaces_sources_grants_nothing() {
        let a = admitted_bundle(5).await;
        let policy_ns = a.sb.namespace().unwrap();
        let mut sb = a.sb.clone();
        sb.metadata.namespace = Some("team-b".into());

        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r.claims.sandbox("team-b", "sb-1").unwrap().status.unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        let reason = st.reason.unwrap();
        assert!(reason.contains("no verified bundle"), "{reason}");
        assert!(
            !reason.contains(&policy_ns),
            "the reason never says where else the name is held"
        );
        assert!(r.claims.claim("team-b", "sb-1").is_none());

        let mapped = WatcherConfig {
            policy_sources: crate::policy::PolicySources::new(BTreeMap::from([(
                "team-b".to_owned(),
                vec![policy_ns.clone()],
            )])),
            ..enforcing_cfg()
        };
        let r = rig_with(mapped, Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let claim = r
            .claims
            .claim("team-b", "sb-1")
            .expect("admitted through the sources entry");
        let rec = r
            .store
            .get_claim(claim_uid_of(&claim).unwrap())
            .await
            .unwrap();
        assert_eq!(
            rec.policy_uid.as_deref(),
            Some(a.payload.content.policy.uid.as_str())
        );
    }

    #[tokio::test]
    async fn before_the_bundles_are_read_an_enforcing_watcher_holds_the_sandbox_and_does_not_fail_it()
     {
        // An unsynced cache: the policy may simply not have been read yet. The spec is immutable, so a
        // failure now would be for good.
        let a = admitted_bundle(5).await;
        let sb = a.sb.clone();
        let namespace = sb.namespace().unwrap();
        let unsynced = Arc::new(BundleCache::watching(vec![namespace.clone()]));
        let r = rig_with(enforcing_cfg(), Some(unsynced));
        r.claims.put_sandbox(sb.clone());
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(action, Action::requeue(Duration::from_millis(5)));
        let phase = r
            .claims
            .sandbox(&namespace, "sb-1")
            .and_then(|s| s.status)
            .map(|s| s.phase);
        assert_ne!(phase, Some(SandboxPhase::Failed));
        assert!(
            r.claims.claim(&namespace, "sb-1").is_none(),
            "nothing is created yet"
        );
    }

    #[tokio::test]
    async fn under_enforce_an_audience_the_bundle_does_not_grant_reads_as_not_configured() {
        let a = admitted_bundle(5).await;
        let mut sb = a.sb.clone();
        sb.spec.audiences = vec!["internal-git".into(), "api.example".into()];
        let namespace = sb.namespace().unwrap();
        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox(&namespace, "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert_eq!(
            st.reason.as_deref(),
            Some("audience api.example is not configured")
        );
    }

    #[tokio::test]
    async fn under_enforce_a_ttl_above_the_policys_lease_is_refused() {
        let a = admitted_bundle(5).await;
        let lease = a.payload.content.lease.max_duration_seconds;
        let mut sb = a.sb.clone();
        sb.spec.ttl_seconds = lease + 1;
        let namespace = sb.namespace().unwrap();
        let r = rig_with(enforcing_cfg(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let st = r
            .claims
            .sandbox(&namespace, "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(st.phase, SandboxPhase::Failed);
        assert!(st.reason.unwrap().contains("above the policy's lease"));
    }

    /// The status a pass leaves on `sb` under `cfg`, and whether a claim or a record exists.
    async fn reconciled(
        cfg: WatcherConfig,
        bundles: Option<Arc<BundleCache>>,
        sb: &AgentSandbox,
    ) -> (AgentSandboxStatus, bool) {
        let namespace = sb.namespace().unwrap();
        let r = rig_with(cfg, bundles);
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(sb).await.unwrap();
        let status = r
            .claims
            .sandbox(&namespace, "sb-1")
            .and_then(|s| s.status)
            .unwrap_or_default();
        let anything = r.claims.claim(&namespace, "sb-1").is_some()
            || !r.store.list_claims().await.unwrap().is_empty();
        (status, anything)
    }

    #[test]
    fn the_watchers_ceiling_defaults_to_one_day() {
        assert_eq!(WatcherConfig::default().max_ttl_seconds, 86_400);
        assert_eq!(mediatore_proto::DEFAULT_MAX_TTL_SECONDS, 86_400);
    }

    /// ADR-0008 decision 9, amended 2026-11-26: a sandbox with no policy is bounded by the
    /// broker's ceiling. At the ceiling it is admitted; one second above it is `Failed` with
    /// the reason, and no claim and no record exist.
    #[tokio::test]
    async fn a_ttl_at_the_ceiling_is_admitted_and_one_second_above_fails_without_a_claim() {
        let ceiling = cfg().max_ttl_seconds;
        assert_eq!(ceiling, 86_400, "the default");
        let mut sb = sandbox(true, false);
        sb.spec.ttl_seconds = ceiling;
        let (status, anything) = reconciled(cfg(), None, &sb).await;
        assert_ne!(status.phase, SandboxPhase::Failed);
        assert!(anything, "a claim is created at the ceiling");

        sb.spec.ttl_seconds = ceiling + 1;
        let (status, anything) = reconciled(cfg(), None, &sb).await;
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(
            status.reason.as_deref(),
            Some(
                "ttlSeconds is above the broker's maximum of 86400 seconds (sandboxes.max_ttl_seconds)"
            )
        );
        assert!(!anything, "no claim and no record above the ceiling");

        // The key raised: the same request is admitted.
        let raised = WatcherConfig {
            max_ttl_seconds: ceiling + 1,
            ..cfg()
        };
        let (status, anything) = reconciled(raised, None, &sb).await;
        assert_ne!(status.phase, SandboxPhase::Failed);
        assert!(anything, "a claim is created under the raised ceiling");
    }

    /// The effective bound is the smaller of the policy's lease and the ceiling, whichever
    /// that is.
    #[tokio::test]
    async fn under_enforce_the_smaller_of_the_lease_and_the_ceiling_bounds_a_sandbox() {
        let a = admitted_bundle(5).await;
        let lease = a.payload.content.lease.max_duration_seconds;
        assert!(lease > 2, "the conformance lease leaves room below it");

        // The ceiling above the lease: the lease still wins.
        let wide = WatcherConfig {
            max_ttl_seconds: lease + 10,
            ..enforcing_cfg()
        };
        let mut sb = a.sb.clone();
        sb.spec.ttl_seconds = lease + 1;
        let (status, anything) = reconciled(wide, Some(a.cache()), &sb).await;
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(
            status.reason.as_deref(),
            Some("ttlSeconds is above the policy's lease (ADR-0053)")
        );
        assert!(!anything, "no claim above the lease");

        // The ceiling below the lease: the ceiling wins, for a TTL the lease would admit.
        let narrow = WatcherConfig {
            max_ttl_seconds: lease - 2,
            ..enforcing_cfg()
        };
        sb.spec.ttl_seconds = lease - 1;
        let (status, anything) = reconciled(narrow.clone(), Some(a.cache()), &sb).await;
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(
            status.reason,
            Some(ttl_above_maximum(lease - 2)),
            "the ceiling, not the lease"
        );
        assert!(!anything, "no claim above the ceiling");

        // Inside both, it is admitted.
        sb.spec.ttl_seconds = lease - 2;
        let (status, anything) = reconciled(narrow, Some(a.cache()), &sb).await;
        assert_ne!(status.phase, SandboxPhase::Failed);
        assert!(anything, "a claim is created inside both bounds");
    }

    /// No retroactive release: a sandbox whose claim exists is not judged again when the
    /// ceiling is lowered under it.
    #[tokio::test]
    async fn a_sandbox_already_claimed_is_not_failed_when_the_ceiling_is_lowered() {
        let r = rig(cfg());
        let settled = settle(&r, &sandbox(true, false)).await;
        let claimed = settled
            .status
            .as_ref()
            .is_some_and(|s| s.claim_ref.is_some());
        assert!(claimed, "the sandbox has its claim");
        // The same store and API, read by a broker restarted with a ceiling below the TTL.
        let lowered = Watcher::new(
            Reconciler {
                store: r.store.clone(),
                spire: r.entries.clone(),
                naming: mediatore_spire::Naming {
                    trust_domain: "sandbox.test".into(),
                },
            },
            r.claims.clone(),
            WatcherConfig {
                max_ttl_seconds: settled.spec.ttl_seconds - 1,
                ..cfg()
            },
        );
        lowered.reconcile_sandbox(&settled).await.unwrap();
        let status = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .and_then(|s| s.status)
            .expect("the status is still there");
        assert_ne!(status.phase, SandboxPhase::Failed);
        assert_ne!(
            status.reason,
            Some(ttl_above_maximum(settled.spec.ttl_seconds - 1)),
            "nothing is refused after the fact"
        );
        assert!(
            r.claims.claim("sandboxes", "sb-1").is_some(),
            "the claim is left alone"
        );
    }

    #[tokio::test]
    async fn without_enforce_none_of_this_applies_a_sandbox_with_no_policy_is_served_as_before() {
        let a = admitted_bundle(5).await;
        let mut sb = a.sb.clone();
        sb.spec.policy_ref = None;
        let namespace = sb.namespace().unwrap();
        let r = rig_with(cfg_with_git(), Some(a.cache()));
        r.claims.put_sandbox(sb.clone());
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(
            r.claims.claim(&namespace, "sb-1").is_some(),
            "shadow refuses nothing"
        );
    }

    // ---------- ADR-0069 decision 9, ADR-0070 decision 6: a trip on the sandbox ----------

    use mediatore_proto::trip::Tripped;

    fn tripped_by_a_credential() -> Tripped {
        let now = Timestamp::now();
        Tripped {
            id: Uuid::new_v4(),
            at: now,
            recorded_at: now,
            kind: TripKind::Credential,
            trap: Some("aws".into()),
            class: None,
            target: Some(TripTarget::Host("git.example".into())),
            source: TripSource::Workload,
            contained: false,
            process: None,
            gateway_cut: None,
        }
    }

    /// What the API does on a trip (`trip::end_claim`): `tripped` on the record by compare
    /// and set, then the release.
    async fn trip(r: &Rig, uid: Uuid) {
        let tripped = tripped_by_a_credential();
        mediatore_store::modify_claim(r.store.as_ref(), uid, |mut rec| {
            rec.tripped = Some(tripped.clone());
            Some(rec)
        })
        .await
        .unwrap();
        r.watcher
            .reconciler
            .release(uid, Release::new("deleted", "subject"))
            .await
            .unwrap();
    }

    /// A sandbox settled, its claim bound by the EK and its entry set: ready.
    async fn bound(r: &Rig) -> (AgentSandbox, Uuid) {
        let sb = settle(r, &sandbox(false, false)).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "phase": "Bound", "virtualMachineRef": { "name": "member-1" }, "tpmEndorsementCertificates": [RSA_EK_PEM] }),
        );
        r.store.put_node(node(RSA_EK_HASH, false)).await.unwrap();
        let claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_claim(&claim).await.unwrap();
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let sb = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        assert!(sb.status.as_ref().is_some_and(|s| s.ready), "bound and set");
        (sb, claim_uid_of(&claim).unwrap())
    }

    fn tripped_of(status: &AgentSandboxStatus) -> Vec<&Condition> {
        status
            .conditions
            .iter()
            .filter(|c| c.type_ == TRIPPED)
            .collect()
    }

    #[test]
    fn a_tripped_record_sets_the_tripped_condition_with_the_kind_as_its_reason() {
        let other = Condition {
            type_: POLICY_CONFORMANT.into(),
            status: "True".into(),
            reason: "Conformant".into(),
            message: String::new(),
            observed_generation: Some(1),
            last_transition_time: Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH),
        };
        // No trap ended the claim: nothing is added and nothing is taken away.
        let mut record = test_record_for_followed();
        let kept = tripped_condition(vec![other.clone()], &record, Some(1));
        assert_eq!(kept, vec![other.clone()]);
        assert_eq!(tripped_reason(&record), None);

        record.tripped = Some(tripped_by_a_credential());
        let set = tripped_condition(vec![other.clone()], &record, Some(3));
        assert_eq!(set.len(), 2, "the other condition is kept");
        let c = set.iter().find(|c| c.type_ == TRIPPED).expect("Tripped");
        assert_eq!(c.status, "True");
        assert_eq!(c.reason, "credential", "the reason is the kind");
        assert_eq!(c.message, "trap aws, target git.example");
        assert_eq!(c.observed_generation, Some(3));
        assert_eq!(
            tripped_reason(&record).as_deref(),
            Some("tripped: credential")
        );
        // Set again: one condition still, and the transition time holds.
        let again = tripped_condition(set.clone(), &record, Some(3));
        assert_eq!(again.iter().filter(|c| c.type_ == TRIPPED).count(), 1);
        let held = again.iter().find(|c| c.type_ == TRIPPED).unwrap();
        assert_eq!(held.last_transition_time, c.last_transition_time);

        // ADR-0070 decision 6: a protocol class names itself where a trap would be.
        let mut by_protocol = tripped_by_a_credential();
        by_protocol.kind = TripKind::Protocol;
        by_protocol.trap = None;
        by_protocol.class = Some(TripClass::AudienceOutsideRendered);
        by_protocol.target = None;
        by_protocol.source = TripSource::Peer;
        record.tripped = Some(by_protocol);
        let set = tripped_condition(vec![], &record, None);
        assert_eq!(set[0].reason, "protocol");
        assert_eq!(set[0].message, "class audience_outside_rendered");
    }

    #[tokio::test]
    async fn a_tripped_sandbox_has_its_claim_deleted_and_is_failed_with_the_reason_and_never_claims_again()
     {
        let r = rig(cfg());
        let (sb, uid) = bound(&r).await;
        trip(&r, uid).await;
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())],
            "the claim is deleted, once"
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_none());
        // The sandbox is not deleted: it stays, failed, with what happened (decision 9, amended).
        let held = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .expect("the AgentSandbox survives its trip");
        assert!(held.metadata.deletion_timestamp.is_none());
        let status = held.status.clone().unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(status.reason.as_deref(), Some("tripped: credential"));
        assert!(!status.ready && !status.entry_set);
        let conditions = tripped_of(&status);
        assert_eq!(conditions.len(), 1);
        assert_eq!(conditions[0].status, "True");
        assert_eq!(conditions[0].reason, "credential");
        assert_eq!(conditions[0].message, "trap aws, target git.example");
        assert_eq!(
            status.claim_uid.as_deref(),
            Some(uid.to_string().as_str()),
            "the claim it had stays named"
        );
        assert_eq!(
            r.entries.names(),
            Vec::<String>::new(),
            "the entry is retracted"
        );
        assert!(r.store.get_claim(uid).await.unwrap().revoked_at.is_some());

        // Never claimed again: pass after pass, no second claim, no second deletion, no patch.
        let patches = r.claims.patches();
        for _ in 0..3 {
            let cur = r.claims.sandbox("sandboxes", "sb-1").unwrap();
            assert_eq!(
                r.watcher.reconcile_sandbox(&cur).await.unwrap(),
                Action::await_change()
            );
            assert!(
                r.claims.claim("sandboxes", "sb-1").is_none(),
                "a tripped sandbox gets no second claim"
            );
        }
        assert_eq!(r.claims.deleted().len(), 1);
        assert_eq!(
            r.claims.patches(),
            patches,
            "settled: nothing more is written"
        );
        let after = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(after.reason.as_deref(), Some("tripped: credential"));
        assert_eq!(tripped_of(&after).len(), 1);
        assert_eq!(
            r.store.list_claims().await.unwrap().len(),
            1,
            "no second record"
        );
    }

    #[tokio::test]
    async fn a_tripped_sandbox_whose_claim_banlieue_still_holds_deletes_it_once() {
        let r = rig(cfg());
        let (sb, uid) = bound(&r).await;
        r.claims.hold_deleted_claims(true);
        trip(&r, uid).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        // banlieue's finalizer holds the claim while the member is destroyed.
        let held = r.claims.claim("sandboxes", "sb-1").expect("held, deleting");
        assert!(held.metadata.deletion_timestamp.is_some());
        let cur = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        r.watcher.reconcile_sandbox(&cur).await.unwrap();
        assert_eq!(
            r.claims.deleted().len(),
            1,
            "a claim already going is not deleted again"
        );
        let status = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(status.reason.as_deref(), Some("tripped: credential"));
        assert_eq!(tripped_of(&status).len(), 1);
    }

    #[tokio::test]
    async fn a_claim_that_went_before_the_tripped_pass_still_leaves_the_reason_and_the_condition() {
        let r = rig(cfg());
        let (sb, uid) = bound(&r).await;
        trip(&r, uid).await;
        // The claim went (its TTL, banlieue) before the pass that would have deleted it.
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let cur = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        let status = cur.status.clone().unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(status.reason.as_deref(), Some("tripped: credential"));
        assert_eq!(tripped_of(&status).len(), 1);
        assert!(
            r.claims.deleted().is_empty(),
            "there was no claim to delete"
        );
        // And the reason survives the passes after it, with no second claim.
        let patches = r.claims.patches();
        r.watcher.reconcile_sandbox(&cur).await.unwrap();
        assert_eq!(r.claims.patches(), patches);
        assert!(r.claims.claim("sandboxes", "sb-1").is_none());

        // A claim that went with no trip is "claim gone", as before, and gets no condition.
        let r = rig(cfg());
        let (sb, _) = bound(&r).await;
        r.claims.remove_claim("sandboxes", "sb-1");
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let status = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(status.reason.as_deref(), Some("claim gone"));
        assert_eq!(tripped_of(&status).len(), 0, "and no Tripped condition");
    }

    fn summary_of_one(count: u64) -> TripSummary {
        let at = Timestamp::from_second(1_800_000_000).unwrap();
        let mut summary = TripSummary::default();
        summary.fold(
            &[TripEntry {
                effect: TripEffect::WouldTrip,
                kind: TripKind::Denied,
                trap: None,
                class: Some(TripClass::UnknownHost),
                target: Some(TripTarget::Host("mirror.example".into())),
                source: TripSource::Workload,
                source_address: None,
                containment_ms: None,
                count,
                first_at: at,
                last_at: at,
                process: None,
            }],
            at,
        );
        summary
    }

    #[tokio::test]
    async fn the_mirror_never_names_the_trip_summary() {
        let r = rig(cfg());
        let sb = settle(&r, &sandbox(false, false)).await;
        // The store folded a summary onto the sandbox; the pass is handed an older copy.
        let mut held = sb.clone();
        held.status.as_mut().unwrap().tripwires = Some(TripwiresStatus::from(&summary_of_one(7)));
        r.claims.put_sandbox(held.clone());
        let mut stale = sb.clone();
        stale.status.as_mut().unwrap().tripwires = Some(TripwiresStatus::from(&summary_of_one(2)));
        // Nothing else changed: no patch at all.
        let patches = r.claims.patches();
        r.watcher.reconcile_sandbox(&stale).await.unwrap();
        assert_eq!(
            r.claims.patches(),
            patches,
            "a new summary alone is nothing to mirror"
        );
        // Something did change: the patch carries it, and never the summary it was handed.
        r.claims
            .patch_claim_status("sandboxes", "sb-1", &json!({ "phase": "Bound" }));
        r.watcher.reconcile_sandbox(&stale).await.unwrap();
        let after = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(after.phase, SandboxPhase::Bound);
        let written = held.status.unwrap().tripwires;
        assert_eq!(
            after.tripwires, written,
            "the summary the store wrote is still there"
        );
        // A pass that builds its status from the copy it was handed (the claim gone) leaves
        // the summary out of its patch all the same.
        r.claims.remove_claim("sandboxes", "sb-1");
        let mut stale = r.claims.sandbox("sandboxes", "sb-1").unwrap();
        stale.status.as_mut().unwrap().tripwires = Some(TripwiresStatus::from(&summary_of_one(2)));
        r.watcher.reconcile_sandbox(&stale).await.unwrap();
        let after = r
            .claims
            .sandbox("sandboxes", "sb-1")
            .unwrap()
            .status
            .unwrap();
        assert_eq!(after.phase, SandboxPhase::Failed);
        assert_eq!(
            after.tripwires, written,
            "a stale copy of the summary is never written back"
        );
    }

    #[test]
    fn the_trip_summary_round_trips_through_the_status_in_the_resources_spelling() {
        let mut summary = summary_of_one(3);
        summary.overflow = 9;
        summary.entries[0].containment_ms = Some(41);
        summary.entries[0].source_address = Some("192.0.2.7".into());
        let status = TripwiresStatus::from(&summary);
        let spelled = serde_json::to_value(&status).unwrap();
        assert_eq!(
            spelled,
            json!({
                "updatedAt": "2027-01-15T08:00:00Z",
                "overflow": 9,
                "entries": [{
                    "effect": "would_trip", "kind": "denied", "class": "unknown_host",
                    "target": { "host": "mirror.example" }, "source": "workload",
                    "sourceAddress": "192.0.2.7", "containmentMs": 41, "count": 3,
                    "firstAt": "2027-01-15T08:00:00Z", "lastAt": "2027-01-15T08:00:00Z",
                }],
            })
        );
        let back: TripwiresStatus = serde_json::from_value(spelled).unwrap();
        assert_eq!(TripSummary::from(&back), summary);
        // A summary a newer build wrote, with a word this one does not know, reads as absent
        // and the rest of the status still reads.
        let status: AgentSandboxStatus = serde_json::from_value(json!({
            "phase": "Bound",
            "tripwires": { "entries": [{ "effect": "quarantined" }] },
        }))
        .unwrap();
        assert_eq!(status.phase, SandboxPhase::Bound);
        assert!(status.tripwires.is_none());
    }

    #[test]
    fn both_served_versions_carry_tripwires_with_its_bounds() {
        let crd = serde_json::to_value(crd()).unwrap();
        let versions = crd["spec"]["versions"].as_array().unwrap();
        assert_eq!(versions.len(), 2);
        for version in versions {
            let status =
                &version["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"];
            let trips = &status["tripwires"]["properties"];
            assert_eq!(trips["updatedAt"]["format"], "date-time");
            assert_eq!(trips["overflow"]["minimum"], json!(0.0));
            let entries = &trips["entries"];
            assert_eq!(entries["maxItems"], json!(16));
            assert_eq!(entries["x-kubernetes-list-type"], "atomic");
            let entry = &entries["items"]["properties"];
            assert_eq!(entry["trap"]["maxLength"], json!(63));
            assert_eq!(
                entry["target"]["properties"]["host"]["maxLength"],
                json!(253)
            );
            assert_eq!(entry["target"]["maxProperties"], json!(1));
            assert_eq!(entry["count"]["minimum"], json!(1.0));
            assert_eq!(
                entry["effect"]["enum"],
                json!(["would_trip", "reported", "tripped"])
            );
            assert_eq!(
                entry["kind"]["enum"],
                json!([
                    "port",
                    "route",
                    "credential",
                    "denied",
                    "protocol",
                    "segment"
                ])
            );
            assert_eq!(
                entry["source"]["enum"],
                json!(["drawn", "workload", "peer"])
            );
            let classes: Vec<&str> = entry["class"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|c| c.as_str())
                .collect();
            assert_eq!(classes.len(), 15, "every class of both ADRs");
            assert!(classes.contains(&"unknown_host") && classes.contains(&"pool_inbound"));
            let required: Vec<&str> = entries["items"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|c| c.as_str())
                .collect();
            assert_eq!(
                required,
                ["count", "effect", "firstAt", "kind", "lastAt", "source"]
            );
            // `tripped` is the record's, a free-form object like `exit` beside it.
            let tripped = &status["record"]["properties"]["tripped"];
            assert_eq!(tripped["x-kubernetes-preserve-unknown-fields"], json!(true));
        }
    }

    // ---------- ADR-0079: a tripped VM held for its operator ----------

    use crate::watch::QuarantineConfig;

    const HOUR: Duration = Duration::from_secs(3600);

    fn held_cfg(hold: Duration, max_held: u32) -> WatcherConfig {
        WatcherConfig {
            quarantine: QuarantineConfig { hold, max_held },
            ..cfg()
        }
    }

    /// `bound`, with the deadline banlieue states on the claim.
    async fn bound_until(r: &Rig, expires_at: Timestamp) -> (AgentSandbox, Uuid) {
        let (_, uid) = bound(r).await;
        r.claims.patch_claim_status(
            "sandboxes",
            "sb-1",
            &json!({ "boundAt": Timestamp::now().to_string(), "expiresAt": expires_at.to_string() }),
        );
        (r.claims.sandbox("sandboxes", "sb-1").unwrap(), uid)
    }

    /// What the API writes for a node's report whose cut was confirmed (`Tripped::of`).
    async fn trip_contained(r: &Rig, uid: Uuid, recorded_at: Timestamp, contained: bool) {
        let mut tripped = tripped_by_a_credential();
        tripped.recorded_at = recorded_at;
        tripped.contained = contained;
        mediatore_store::modify_claim(r.store.as_ref(), uid, |mut rec| {
            rec.tripped = Some(tripped.clone());
            Some(rec)
        })
        .await
        .unwrap();
        r.watcher
            .reconciler
            .release(uid, Release::new("deleted", "subject"))
            .await
            .unwrap();
    }

    fn quarantined_of(status: &AgentSandboxStatus) -> Option<&Condition> {
        status.conditions.iter().find(|c| c.type_ == QUARANTINED)
    }

    fn current(r: &Rig) -> AgentSandbox {
        r.claims.sandbox("sandboxes", "sb-1").expect("the sandbox")
    }

    /// The hold's end brought to now, as the clock would.
    fn expire_the_hold(r: &Rig) {
        let mut sb = current(r);
        let st = sb.status.as_mut().unwrap();
        let q = st.quarantine.as_mut().expect("held");
        q.until = Timestamp::now() - jiff::SignedDuration::from_secs(1);
        r.claims.put_sandbox(sb);
    }

    #[tokio::test]
    async fn a_contained_trip_holds_the_claim_until_the_hold_then_deletes_it() {
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        let recorded_at = Timestamp::now();
        trip_contained(&r, uid, recorded_at, true).await;
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_ne!(action, Action::await_change(), "it comes back for the hold");
        // The claim's end did not wait: the record is released and the claim entry gone.
        let rec = r.store.get_claim(uid).await.unwrap();
        assert!(rec.revoked_at.is_some(), "the record is released");
        assert_eq!(
            r.entries.names(),
            Vec::<String>::new(),
            "the claim entry is retracted"
        );
        // The VirtualMachineClaim stays; the status says until when.
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "no deletion while held"
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());
        let status = current(&r).status.unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert_eq!(status.reason.as_deref(), Some("tripped: credential"));
        assert_eq!(tripped_of(&status).len(), 1);
        let q = status.quarantine.clone().expect("status.quarantine");
        assert_eq!(
            q.until,
            recorded_at + jiff::SignedDuration::from_hours(1),
            "recorded_at plus hold_secs"
        );
        assert!(q.since <= Timestamp::now() && q.since >= recorded_at);
        let c = quarantined_of(&status).expect("Quarantined");
        assert_eq!((c.status.as_str(), c.reason.as_str()), ("True", "Held"));
        assert!(c.message.contains(&q.until.to_string()), "{}", c.message);
        // Pass after pass while held: still no deletion.
        for _ in 0..3 {
            r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
        }
        assert_eq!(r.claims.deleted(), Vec::<(String, String)>::new());
        assert_eq!(
            current(&r).status.unwrap().quarantine,
            Some(q.clone()),
            "decided once"
        );

        // At `until` the claim is deleted, as without the hold, and the condition says so.
        expire_the_hold(&r);
        assert_eq!(
            r.watcher.reconcile_sandbox(&current(&r)).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())]
        );
        let after = current(&r).status.unwrap();
        assert!(after.quarantine.is_some(), "the hold stays as history");
        let c = quarantined_of(&after).unwrap();
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", "Released")
        );
        // And never claims again.
        for _ in 0..2 {
            r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
            assert!(r.claims.claim("sandboxes", "sb-1").is_none());
        }
        assert_eq!(r.claims.deleted().len(), 1);
    }

    /// ADR-0102 decision 2: in an environment with gateways a contained trip is held only once
    /// a gateway confirmed its tunnels cut. Before that the claim is kept, no hold is written,
    /// and the pass comes back; with the confirmation the hold starts as before.
    #[tokio::test]
    async fn with_gateways_a_contained_trip_waits_for_the_gateways_confirmed_cut_then_is_held() {
        let r = rig(WatcherConfig {
            require_gateway_cut: true,
            ..held_cfg(HOUR, 2)
        });
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        let action = r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_ne!(
            action,
            Action::await_change(),
            "it comes back for the confirmation"
        );
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "kept while it waits"
        );
        let status = current(&r).status.unwrap();
        assert_eq!(status.phase, SandboxPhase::Failed);
        assert!(
            status.quarantine.is_none(),
            "not held before the confirmation"
        );
        assert!(quarantined_of(&status).is_none());

        assert!(
            r.store
                .confirm_gateway_cut(
                    uid,
                    mediatore_proto::trip::GatewayCut {
                        gateway: "gateway-01".into(),
                        at: Timestamp::now(),
                    },
                )
                .await
                .unwrap()
        );
        r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
        let status = current(&r).status.unwrap();
        assert!(status.quarantine.is_some(), "held once a gateway confirmed");
        assert_eq!(r.claims.deleted(), Vec::<(String, String)>::new());
    }

    #[tokio::test]
    async fn with_gateways_a_contained_trip_no_gateway_confirmed_in_time_is_not_held_and_its_claim_goes()
     {
        let r = rig(WatcherConfig {
            require_gateway_cut: true,
            ..held_cfg(HOUR, 2)
        });
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        let long_ago = Timestamp::now()
            - jiff::SignedDuration::try_from(crate::watch::GATEWAY_CUT_WAIT).unwrap()
            - jiff::SignedDuration::from_secs(1);
        trip_contained(&r, uid, long_ago, true).await;
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())],
            "no confirmation within the wait: deleted, as without a hold"
        );
        assert!(current(&r).status.unwrap().quarantine.is_none());
    }

    /// The controller's cache can hand a pass the object as it was before the reconciler's own
    /// last write: seen live, a second `quarantine started` 140 ms after the first, with
    /// `since` rewritten. The fake returns what was written, as the API server does; these
    /// passes are given the copy from before, as the cache does.
    #[tokio::test]
    async fn a_pass_on_a_copy_from_before_the_hold_never_rewrites_it_and_it_starts_once() {
        crate::eligibility::test_logs::capture();
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let q = current(&r).status.unwrap().quarantine.expect("held");
        // Late enough that a second decision would write another `since`.
        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in 0..2 {
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
        }
        assert_eq!(
            current(&r).status.unwrap().quarantine,
            Some(q),
            "since and until are written once"
        );
        assert_eq!(r.claims.deleted(), Vec::<(String, String)>::new());
        assert_eq!(
            crate::eligibility::test_logs::lines_with("quarantine started").len(),
            1,
            "the start is said once"
        );
    }

    #[tokio::test]
    async fn the_end_of_a_hold_is_said_once_whatever_copy_the_passes_get() {
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        expire_the_hold(&r);
        // banlieue's finalizer keeps the claim, deleting, while the VM is destroyed.
        r.claims.hold_deleted_claims(true);
        let held = current(&r);
        crate::eligibility::test_logs::capture();
        for _ in 0..3 {
            r.watcher.reconcile_sandbox(&held).await.unwrap();
        }
        assert_eq!(r.claims.deleted().len(), 1, "deleted once");
        let c = quarantined_of(&current(&r).status.unwrap())
            .cloned()
            .unwrap();
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", "Released")
        );
        assert_eq!(
            crate::eligibility::test_logs::lines_with("quarantine ended").len(),
            1,
            "the end is said once"
        );

        // The same through the sandbox's deletion (ADR-0079 decision 7).
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let mut deleting = current(&r);
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        r.claims.put_sandbox(deleting);
        expire_the_hold(&r);
        r.claims.hold_deleted_claims(true);
        let held = current(&r);
        crate::eligibility::test_logs::capture();
        for _ in 0..3 {
            r.watcher.reconcile_sandbox(&held).await.unwrap();
        }
        assert_eq!(r.claims.deleted().len(), 1, "deleted once");
        let c = quarantined_of(&current(&r).status.unwrap())
            .cloned()
            .unwrap();
        assert_eq!(c.status, "False", "the status says the hold ended");
        assert_eq!(
            crate::eligibility::test_logs::lines_with("quarantine ended").len(),
            1,
            "the end is said once"
        );
    }

    /// An operator's early end (ADR-0079 decision 7): deleting the `VirtualMachineClaim` ends
    /// the hold before its `until`, and the status says it ended, once.
    #[tokio::test]
    async fn an_operators_delete_of_the_claim_ends_the_hold_and_the_status_says_so() {
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let q = current(&r).status.unwrap().quarantine.expect("held");
        let mut claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        claim.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        r.claims.put_claim(claim);
        let held = current(&r);
        crate::eligibility::test_logs::capture();
        for _ in 0..2 {
            assert_eq!(
                r.watcher.reconcile_sandbox(&held).await.unwrap(),
                Action::await_change()
            );
        }
        let status = current(&r).status.unwrap();
        assert_eq!(status.quarantine, Some(q), "the hold stays as history");
        let c = quarantined_of(&status).cloned().unwrap();
        assert_eq!(
            (c.status.as_str(), c.reason.as_str()),
            ("False", "Released")
        );
        assert_eq!(
            crate::eligibility::test_logs::lines_with("quarantine ended").len(),
            1
        );
    }

    /// `sandbox tripped` is said by the pass that writes the trip's reason, once, whatever copy
    /// the later passes are handed (seen live: twice per trip), with the hold off too.
    #[tokio::test]
    async fn sandbox_tripped_is_said_once_whatever_copy_the_passes_get() {
        crate::eligibility::test_logs::capture();
        let r = rig(cfg());
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), false).await;
        // banlieue's finalizer keeps the claim, deleting, while the VM is destroyed.
        r.claims.hold_deleted_claims(true);
        for _ in 0..3 {
            r.watcher.reconcile_sandbox(&sb).await.unwrap();
        }
        assert_eq!(r.claims.deleted().len(), 1, "deleted once");
        assert_eq!(
            current(&r).status.unwrap().reason.as_deref(),
            Some("tripped: credential")
        );
        assert_eq!(
            crate::eligibility::test_logs::lines_with("sandbox tripped").len(),
            1,
            "the trip is said once"
        );
    }

    /// A hold the operator ended early (decision 7) keeps `until` in the future as history,
    /// but it holds nothing: it must not take a `max_held` slot (seen live on v0.5.4, where it
    /// still said `Quarantined=True` and counted until its `until`).
    #[tokio::test]
    async fn a_hold_ended_early_frees_its_slot_for_the_next_trip() {
        // One sandbox held, then ended early by deleting its VirtualMachineClaim.
        let r = rig(held_cfg(HOUR, 1));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let mut claim = r.claims.claim("sandboxes", "sb-1").unwrap();
        claim.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        r.claims.put_claim(claim);
        r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
        let ended = current(&r).status.unwrap();
        assert!(
            ended
                .quarantine
                .as_ref()
                .is_some_and(|q| q.until > Timestamp::now()),
            "until stays as history"
        );

        // The next trip, with max_held 1, finds the slot free: held, not destroyed.
        let r2 = rig(held_cfg(HOUR, 1));
        let (sb2, uid2) =
            bound_until(&r2, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        let mut other = another_held("ended-early", Timestamp::now());
        other.status = Some(ended);
        r2.claims.put_sandbox(other);
        trip_contained(&r2, uid2, Timestamp::now(), true).await;
        r2.watcher.reconcile_sandbox(&sb2).await.unwrap();
        assert_eq!(
            r2.claims.deleted(),
            Vec::<(String, String)>::new(),
            "an ended hold takes no slot"
        );
        assert!(current(&r2).status.unwrap().quarantine.is_some(), "held");
    }

    #[tokio::test]
    async fn the_hold_ends_at_the_claims_deadline_when_that_comes_first() {
        let r = rig(held_cfg(HOUR * 4, 2));
        let deadline = Timestamp::now() + jiff::SignedDuration::from_mins(20);
        let (sb, uid) = bound_until(&r, deadline).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let q = current(&r).status.unwrap().quarantine.expect("held");
        assert_eq!(q.until, deadline, "never past banlieue's deadline");

        // A deadline already reached: no hold at all.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() - jiff::SignedDuration::from_secs(5)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1, "destroyed at once");
        assert!(current(&r).status.unwrap().quarantine.is_none());

        // A claim that states no deadline (no expiresAt, no boundAt): not held.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) = bound(&r).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1);
        // boundAt plus ttlSeconds is the deadline when expiresAt is absent.
        let claim: VirtualMachineClaim = serde_json::from_value(json!({
            "metadata": { "name": "c" },
            "spec": { "subject": { "issuer": "i", "id": "s" }, "ttlSeconds": 600 },
            "status": { "phase": "Bound", "boundAt": "2026-11-28T10:00:00Z" },
        }))
        .unwrap();
        assert_eq!(
            claim_deadline(&claim),
            Some("2026-11-28T10:10:00Z".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn only_a_contained_trip_with_the_hold_on_is_held() {
        // Not contained (a protocol trip, a cut not confirmed): destroyed at once.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), false).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1);
        let status = current(&r).status.unwrap();
        assert!(status.quarantine.is_none() && quarantined_of(&status).is_none());
        // Contained, with the hold off: as before ADR-0079.
        let r = rig(cfg());
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(r.claims.deleted().len(), 1);
        let status = current(&r).status.unwrap();
        assert!(status.quarantine.is_none() && quarantined_of(&status).is_none());
    }

    /// Another sandbox, held until `until`, as the listing finds it.
    fn another_held(name: &str, until: Timestamp) -> AgentSandbox {
        let mut other = sandbox(true, false);
        other.metadata.name = Some(name.into());
        other.metadata.uid = Some(Uuid::new_v4().to_string());
        other.status = Some(AgentSandboxStatus {
            phase: SandboxPhase::Failed,
            quarantine: Some(QuarantineStatus {
                since: Timestamp::now(),
                until,
            }),
            ..AgentSandboxStatus::default()
        });
        other
    }

    #[tokio::test]
    async fn a_trip_past_max_held_is_destroyed_at_once() {
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        let later = Timestamp::now() + jiff::SignedDuration::from_mins(30);
        r.claims.put_sandbox(another_held("held-a", later));
        r.claims.put_sandbox(another_held("held-b", later));
        // One whose hold has ended does not count.
        r.claims.put_sandbox(another_held(
            "held-c",
            Timestamp::now() - jiff::SignedDuration::from_secs(1),
        ));
        trip_contained(&r, uid, Timestamp::now(), true).await;
        assert_eq!(
            r.watcher.reconcile_sandbox(&sb).await.unwrap(),
            Action::await_change()
        );
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())],
            "two held already: this one is destroyed"
        );
        assert!(current(&r).status.unwrap().quarantine.is_none());

        // With one place left it is held.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        r.claims.put_sandbox(another_held("held-a", later));
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted(), Vec::<(String, String)>::new());
        assert!(current(&r).status.unwrap().quarantine.is_some());

        // A listing that fails holds nothing.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.claims.fail_machine_listing(true);
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1, "fails towards destruction");
    }

    #[tokio::test]
    async fn deleting_a_held_sandbox_waits_for_the_hold() {
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(current(&r).status.unwrap().quarantine.is_some());
        // The owner deletes the sandbox: it stays Terminating, the claim with it.
        let mut deleting = current(&r);
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        r.claims.put_sandbox(deleting);
        for _ in 0..3 {
            let action = r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
            assert_ne!(
                action,
                Action::await_change(),
                "it comes back at the hold's end"
            );
        }
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "the owner cannot shorten the hold"
        );
        assert!(r.claims.claim("sandboxes", "sb-1").is_some());
        assert_eq!(current(&r).finalizers(), &[FINALIZER.to_owned()]);
        let c = quarantined_of(&current(&r).status.unwrap())
            .cloned()
            .unwrap();
        assert_eq!(c.status, "True");
        // An owner's delete that comes before the reconciler's trip pass is held the same way.
        let r2 = rig(held_cfg(HOUR, 2));
        let (_, uid2) =
            bound_until(&r2, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r2, uid2, Timestamp::now(), true).await;
        let mut early = current(&r2);
        early.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        r2.claims.put_sandbox(early);
        r2.watcher.reconcile_sandbox(&current(&r2)).await.unwrap();
        assert_eq!(r2.claims.deleted(), Vec::<(String, String)>::new());
        assert!(current(&r2).status.unwrap().quarantine.is_some());

        // At `until` the finalizer goes on as before: the claim is deleted, then the sandbox goes.
        expire_the_hold(&r);
        r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1);
        assert!(r.claims.claim("sandboxes", "sb-1").is_none());
        r.watcher.reconcile_sandbox(&current(&r)).await.unwrap();
        assert!(
            !current(&r).finalizers().contains(&FINALIZER.to_owned())
                || crate::kubestore::record_status_of(&current(&r)).is_some(),
            "the finalizer goes, or stays for the retention window as for any released record"
        );
    }

    #[tokio::test]
    async fn a_hold_longer_than_four_hours_on_the_status_is_not_honoured() {
        let now = Timestamp::now();
        let bounded = QuarantineStatus {
            since: now,
            until: now + jiff::SignedDuration::from_hours(4),
        };
        assert!(bounded.is_bounded(now));
        let long = QuarantineStatus {
            until: bounded.until + jiff::SignedDuration::from_secs(1),
            ..bounded.clone()
        };
        assert!(!long.is_bounded(now));
        let early = QuarantineStatus {
            since: now + jiff::SignedDuration::from_mins(1),
            until: now + jiff::SignedDuration::from_mins(2),
        };
        assert!(
            !early.is_bounded(now),
            "a hold that begins later was not written by now"
        );
        // Written by hand on a tripped sandbox: its claim is deleted all the same.
        let r = rig(held_cfg(HOUR, 2));
        let (_, uid) = bound_until(&r, now + jiff::SignedDuration::from_hours(8)).await;
        let mut sb = current(&r);
        sb.status.as_mut().unwrap().quarantine = Some(QuarantineStatus {
            since: now,
            until: now + jiff::SignedDuration::from_hours(24),
        });
        r.claims.put_sandbox(sb.clone());
        trip_contained(&r, uid, now, true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.claims.deleted().len(), 1);
    }

    #[tokio::test]
    async fn an_unreadable_quarantine_status_deletes_the_claim() {
        // Written by a newer build, or pruned by a CRD not upgraded: read as absent.
        let st: AgentSandboxStatus = serde_json::from_value(json!({
            "phase": "Failed",
            "quarantine": { "since": "soon", "until": 7 },
        }))
        .unwrap();
        assert!(st.quarantine.is_none());
        let st: AgentSandboxStatus = serde_json::from_value(json!({
            "phase": "Failed",
            "quarantine": { "since": "2026-11-28T10:00:00Z", "until": "2026-11-28T11:00:00Z" },
        }))
        .unwrap();
        assert_eq!(
            st.quarantine.unwrap().until,
            "2026-11-28T11:00:00Z".parse::<Timestamp>().unwrap()
        );
        // A sandbox held once (Quarantined=True) whose hold this build cannot read: the claim
        // is deleted, never held again on a fresh decision.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        let mut pruned = current(&r);
        pruned.status.as_mut().unwrap().quarantine = None;
        r.claims.put_sandbox(pruned.clone());
        r.watcher.reconcile_sandbox(&pruned).await.unwrap();
        assert_eq!(
            r.claims.deleted(),
            vec![("sandboxes".to_owned(), "sb-1".to_owned())],
            "an unreadable hold fails towards destruction"
        );
    }

    fn member_with_the_ek() -> banlieue_api::banlieue::VirtualMachine {
        serde_json::from_value(json!({
            "metadata": { "name": "member-1", "namespace": "sandboxes", "uid": Uuid::new_v4().to_string(), "labels": { "banlieue.io/pool": "pool" } },
            "spec": { "classRef": { "name": "small" }, "imageRef": { "name": "sandbox" } },
            "status": { "tpmEndorsementCertificates": [RSA_EK_PEM] }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn a_held_member_gets_no_node_entry_after_the_logs_grace() {
        let node_entry = mediatore_spire::node_entry_name(RSA_EK_HASH);
        let vm = member_with_the_ek();
        // Within the grace the guest's last output still reaches the broker: the entry stays.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        r.watcher.reconcile_machine(&vm).await.unwrap();
        assert!(r.entries.names().contains(&node_entry), "declared");
        trip_contained(&r, uid, Timestamp::now(), true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert_eq!(r.entries.names(), vec![node_entry.clone()]);
        // Past it, the entry is retracted, and the machine pass declares none again.
        let r = rig(held_cfg(HOUR, 2));
        let (sb, uid) =
            bound_until(&r, Timestamp::now() + jiff::SignedDuration::from_hours(8)).await;
        r.watcher.reconcile_machine(&vm).await.unwrap();
        assert!(r.entries.names().contains(&node_entry), "declared");
        let a_minute_ago = Timestamp::now() - jiff::SignedDuration::from_secs(61);
        trip_contained(&r, uid, a_minute_ago, true).await;
        r.watcher.reconcile_sandbox(&sb).await.unwrap();
        assert!(current(&r).status.unwrap().quarantine.is_some(), "held");
        assert_eq!(r.entries.names(), Vec::<String>::new(), "retracted");
        r.watcher.reconcile_machine(&vm).await.unwrap();
        r.watcher.resync().await.unwrap();
        r.watcher.reconcile_machine(&vm).await.unwrap();
        assert_eq!(
            r.entries.names(),
            Vec::<String>::new(),
            "never declared again, through a resync too"
        );
        assert_eq!(
            r.claims.deleted(),
            Vec::<(String, String)>::new(),
            "still held"
        );
        // The grace is the broker's LOGS_AFTER_A_TRIP (held equal by a test in crates/mediatore).
        assert_eq!(crate::watch::HELD_NODE_GRACE, Duration::from_secs(60));
    }

    // ----- ADR-0113: two declarative issuers need issuerPrefixes, one pair each -------------------

    const DEX: &str = "https://dex.example.com";
    const ENTRA: &str = "https://login.microsoftonline.com/tenant/v2.0";

    fn declared() -> Vec<String> {
        vec![DEX.to_owned(), ENTRA.to_owned()]
    }

    #[test]
    fn a_sound_list_naming_every_declared_issuer_passes() {
        let list = format!("{DEX} github:\n{ENTRA} entra:\n");
        assert_eq!(check_issuer_prefixes(&declared(), Some(&list)).unwrap(), 2);
    }

    /// The policy's parse: blank lines do not count, surrounding and repeated spaces do not
    /// split a word, and an issuer listed but not declared is allowed (the reconciler refuses
    /// a sandbox naming it, ADR-0072 decision 4).
    #[test]
    fn blank_lines_spaces_and_an_undeclared_listed_issuer_pass() {
        let list = format!(
            "\n   {DEX}   github:  \n\n{ENTRA} entra:\nhttps://other.example.com other:\n  \n"
        );
        assert_eq!(check_issuer_prefixes(&declared(), Some(&list)).unwrap(), 3);
    }

    #[test]
    fn a_missing_key_is_refused() {
        assert!(matches!(
            check_issuer_prefixes(&declared(), None),
            Err(IssuerPrefixesError::Missing)
        ));
    }

    #[test]
    fn an_empty_list_is_refused() {
        for list in ["", "\n", "  \n \n"] {
            assert!(
                matches!(
                    check_issuer_prefixes(&declared(), Some(list)),
                    Err(IssuerPrefixesError::Empty)
                ),
                "{list:?}"
            );
        }
    }

    #[test]
    fn a_line_that_is_not_a_pair_is_refused() {
        for bad in [
            DEX.to_string(),
            format!("{DEX} github: extra"),
            format!("{DEX}\tgithub:"),
        ] {
            let list = format!("{bad}\n{ENTRA} entra:\n");
            match check_issuer_prefixes(&declared(), Some(&list)) {
                Err(IssuerPrefixesError::NotAPair { line, .. }) => assert_eq!(line, 1, "{bad:?}"),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_issuer_listed_twice_is_refused() {
        let list = format!("{DEX} github:\n{ENTRA} entra:\n{DEX} ldap:\n");
        match check_issuer_prefixes(&declared(), Some(&list)) {
            Err(IssuerPrefixesError::IssuerTwice(issuer)) => assert_eq!(issuer, DEX),
            other => panic!("{other:?}"),
        }
    }

    /// A prefix equal to another or the start of another lets one username read as two
    /// issuers' (the policy's issuerPrefixesAreSound).
    #[test]
    fn a_prefix_equal_to_or_starting_another_is_refused() {
        for (a, b) in [("github:", "github:"), ("gh", "gh:"), ("gh:", "gh")] {
            let list = format!("{DEX} {a}\n{ENTRA} {b}\n");
            assert!(
                matches!(
                    check_issuer_prefixes(&declared(), Some(&list)),
                    Err(IssuerPrefixesError::PrefixOverlap { .. })
                ),
                "{a} {b}"
            );
        }
    }

    #[test]
    fn a_declared_issuer_without_a_line_is_refused() {
        let list = format!("{DEX} github:\nhttps://other.example.com other:\n");
        match check_issuer_prefixes(&declared(), Some(&list)) {
            Err(IssuerPrefixesError::NotListed(issuer)) => assert_eq!(issuer, ENTRA),
            other => panic!("{other:?}"),
        }
    }

    /// The name the broker reads is the `ConfigMap` the subject policy's binding takes its
    /// parameter from.
    #[test]
    fn the_params_configmap_is_the_one_the_subject_binding_reads() {
        let docs = deploy_docs("base/admission/agentsandbox-subject.yaml");
        let binding = docs
            .iter()
            .find(|d| d["kind"] == "ValidatingAdmissionPolicyBinding")
            .expect("the binding");
        assert_eq!(binding["spec"]["paramRef"]["name"], SUBJECT_POLICY_PARAMS);
        assert!(
            docs.iter()
                .any(|d| d["kind"] == "ConfigMap" && d["metadata"]["name"] == SUBJECT_POLICY_PARAMS)
        );
    }
}
