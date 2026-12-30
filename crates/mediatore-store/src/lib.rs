// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Persistence boundary for mediatore (ADR-0012, the store's shape; ADR-0034, where it
//! lives).
//!
//! The server only ever talks to [`ClaimStore`]. The shipped implementation is `KubeStore`
//! in `mediatore-claims` (the Kubernetes API: the record on the `AgentSandbox`, the
//! session in a Secret, the nodes and floors as resources); `MemoryStore` is for `dev_mode`
//! and tests, and the conformance suite pins the behaviour both must share. Refresh material enters the store only as a [`seal::Sealed`] envelope.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use jiff::Timestamp;
use mediatore_proto::trip::{TripEntry, TripSummary, Tripped};
use mediatore_proto::{
    ClaimReport, LogBatch, LogEntry, LogGap, Provider, Subject, Workload, WorkloadExit,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

#[cfg(test)]
mod conformance;
pub mod seal;
#[cfg(any(test, feature = "test-support"))]
pub mod shared_cases;

pub use seal::Sealed;

/// Errors from any store implementation.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// No record with that key.
    #[error("not found: {0}")]
    NotFound(String),
    /// A record with that key already exists and the write was not an update.
    #[error("conflict: {0}")]
    Conflict(String),
    /// Backend failure.
    #[error("backend: {0}")]
    Backend(String),
    /// A dependency of the store did not answer (the sealer's `OpenBao`, ADR-0052): an outage,
    /// to be retried, never a refusal. The API answers `503`.
    #[error("unavailable: {0}")]
    Unavailable(String),
}

/// What a record written before ADR-0046 reads as: the single namespace the broker had
/// configured then. The API layer maps it to that namespace (ADR-0046 decision 9); the store
/// only gives it a fixed, documented value.
pub const FALLBACK_NAMESPACE: &str = "sandboxes";

/// The serde default of [`ClaimRecord::namespace`].
#[must_use]
pub fn fallback_namespace() -> String {
    FALLBACK_NAMESPACE.to_owned()
}

/// The version a record was read at (ADR-0057 decision 1): opaque. A store sets it on every
/// read and checks it on every update; a caller never builds or compares one, it hands back
/// the record it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordVersion(String);

impl RecordVersion {
    /// For a store: the version as its backend spells it (a `resourceVersion`, a counter).
    #[must_use]
    pub fn new(version: impl Into<String>) -> Self {
        Self(version.into())
    }

    /// For a store: the backend's spelling, to name in a conditional write.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One claim mediatore has brokered. The request fields are a copy of the `AgentSandbox`
/// spec (ADR-0008); the resource is their source of truth.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRecord {
    /// Kubernetes UID of the `VirtualMachineClaim`.
    pub uid: Uuid,
    /// Kubernetes object name.
    pub name: String,
    /// The namespace the claim lives in (ADR-0046 decision 9). A record written before the
    /// ADR has none and reads as [`FALLBACK_NAMESPACE`].
    #[serde(default = "fallback_namespace")]
    pub namespace: String,
    /// Who the claim is for.
    pub subject: Subject,
    /// SPIRE registration entry id, once created.
    pub entry_id: Option<String>,
    /// SPIRE agent SPIFFE ID of the bound VM's node ([`NodeRecord::node_id`]), once known.
    pub node_id: Option<String>,
    /// Audiences the sandbox may request.
    pub audiences: Vec<String>,
    /// What the sandbox runs once identity is established.
    #[serde(default)]
    pub workload: Workload,
    /// Requested lifetime; the deadline counts from bind.
    pub ttl_seconds: u32,
    /// Refresh material for the token backend, sealed (ADR-0012 decision 3). Never
    /// plaintext: the type has no constructor that takes any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<Sealed>,
    /// When mediatore created the claim.
    pub created_at: Timestamp,
    /// Bind deadline, once bound.
    pub expires_at: Option<Timestamp>,
    /// Set on release or revocation; a revoked claim never issues again.
    pub revoked_at: Option<Timestamp>,
    /// The `AgentSandbox` the record came from (ADR-0013): the associated data that opens
    /// `refresh`. `None` for a record the dev binder wrote, which seals with its own UID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_uid: Option<Uuid>,
    /// The notaio policy the sandbox named (ADR-0026 decision 6): the `SandboxPolicy`'s `uid`,
    /// its incarnation, as the verified bundle in the cache spelled it when the claim was
    /// created. `None` for a sandbox naming no policy, or one with no verified bundle then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_uid: Option<String>,
    /// The version of that bundle. Set with `policy_uid`, never alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<u64>,
    /// What the guest pulled and loaded before it started the workload, once it reported
    /// (ADR-0029 decision 5): the image digest, the two tables' hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ClaimReport>,
    /// How the workload ended, when its restart policy ended the claim (ADR-0033
    /// decision 2); `None` for a claim that ran to its deadline or was released by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<WorkloadExit>,
    /// The event that ended the claim (ADR-0069 decision 9, ADR-0070 decision 6): written
    /// once, by compare and set, before the release. A record with it set is never restarted
    /// and issues nothing, even before `revoked_at` lands. `None` for a claim no trap ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripped: Option<Tripped>,
    /// What the guest was handed when it rendered (ADR-0061 decision 2), written once at the
    /// first `200` from `GET /v1/me` for a claim under a policy; `None` before, and on a record
    /// written before the ADR.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered: Option<mediatore_proto::Rendered>,
    /// The follow rule's last refusal (ADR-0061 decisions 4 and 5); `None` while it serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow: Option<mediatore_proto::FollowRefusal>,
    /// The caller's delegated credentials, by audience (ADR-0035): sealed envelopes with the
    /// sandbox UID as associated data, like `refresh`. Emptied on release and revocation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delegations: BTreeMap<String, DelegatedSession>,
    /// The version this copy was read at (ADR-0057 decision 1), set by the store on every
    /// read and never stored: [`ClaimStore::update_claim`] writes only while the stored
    /// record is still at it. `None` on a record built for [`ClaimStore::put_claim`].
    #[serde(skip)]
    pub version: Option<RecordVersion>,
    /// When the object that carries the record was asked to be deleted, set by the store on
    /// every read and never stored: a claim whose sandbox is being deleted issues nothing from
    /// that moment, before its release lands, whichever replica holds the Lease and whether
    /// or not one does. `None` for a store with no such object.
    #[serde(skip)]
    pub deleting_since: Option<Timestamp>,
}

/// One delegated credential on a record (ADR-0035 decision 3): its envelope, and when the
/// bearer inside dies, which bounds every issue from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegatedSession {
    /// The `DelegationPlain` of the claim request, sealed.
    pub envelope: Sealed,
    /// When the bearer dies, if the caller said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl ClaimRecord {
    /// The UID a sealer binds this record's refresh envelope to.
    #[must_use]
    pub fn seal_binding(&self) -> Uuid {
        self.sandbox_uid.unwrap_or(self.uid)
    }

    /// True when tokens may still be issued for this claim.
    #[must_use]
    pub fn is_live(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > now)
    }

    /// True when anything may still be handed out for this claim (a token, a credential, a
    /// gateway route): it is live, no trap ended it, and its sandbox is not being deleted.
    /// [`Self::is_live`] alone still decides what the claim holds (its node, its retention),
    /// because a sandbox being deleted keeps its node until its release lands.
    #[must_use]
    pub fn issues(&self, now: Timestamp) -> bool {
        self.tripped.is_none() && self.deleting_since.is_none() && self.is_live(now)
    }

    /// When the claim ended: its revocation, or its deadline once that has passed. `None`
    /// while it may still issue, or while it was never bound and never revoked.
    #[must_use]
    pub fn ended_at(&self) -> Option<Timestamp> {
        self.revoked_at.or(self.expires_at)
    }
}

/// One attested VM known to mediatore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    /// The node key; primary key. A TPM node's EK public-key hash, an x509pop node's hash of
    /// its agent ID (ADR-0049 decision 7): 64 lowercase hex either way. The field keeps the
    /// name it had when every node had an EK, because the served `SandboxNode` schema does.
    pub ek_hash: String,
    /// The SPIRE agent's SPIFFE ID (`spire/agent/tpm/...` or `spire/agent/x509pop/...`), as
    /// derived from the attestation at registration: what parents the node's entries and what
    /// a claim's `node_id` is matched against. Never recomputed from the key.
    pub node_id: String,
    /// Guest DMI UUID, matched against banlieue `providerID`.
    pub dmi_uuid: Uuid,
    /// Informational.
    pub hostname: String,
    /// Informational.
    pub provider: Option<Provider>,
    /// A banned node is never bound again, even if still Ready.
    pub banned: bool,
    /// First registration time.
    pub registered_at: Timestamp,
    /// The sandbox username width the node's guest declared at its first registration
    /// (ADR-0101 decision 3): what its claim entries select and `GET /v1/me` names. `None`
    /// for a guest that declared nothing, and on a record an older broker wrote: the legacy
    /// width.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_hash_len: Option<u8>,
    /// Whether the node's guest declared at its first registration that it runs the egress
    /// proxy as a user of its own (ADR-0110 decision 3): its claim entries then select that
    /// user. `false` for a guest that declared nothing, and on a record an older broker wrote.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub proxy_user: bool,
}

impl NodeRecord {
    /// What the node's guest declared of the users it creates: the one input of the claim
    /// entry's selector and of `GET /v1/me`'s names (ADR-0101, ADR-0110).
    #[must_use]
    pub fn user_scheme(&self) -> mediatore_proto::UserScheme {
        mediatore_proto::UserScheme {
            username_hash_len: self.username_hash_len,
            proxy_user: self.proxy_user,
        }
    }

    /// Why `new` may not be registered while this record stands under the same node key,
    /// or `None` when it is the same node registering again (a reboot), which changes
    /// nothing. The one rule both stores apply in `put_node`:
    ///
    /// * another DMI UUID: the same node key on another VM (cloned TPM state, or one
    ///   x509pop identity presented by two machines);
    /// * another agent ID: the key was registered under one attestor's agent ID and is now
    ///   presented under another's (ADR-0049 decision 8). The stored agent ID parents the
    ///   node's entries, so it is never silently kept beside a registration that derived a
    ///   different one, and never silently replaced.
    ///
    /// Neither message carries more than the key, the DMI UUID and the agent ID.
    #[must_use]
    pub fn registration_conflict(&self, new: &NodeRecord) -> Option<String> {
        if self.dmi_uuid != new.dmi_uuid {
            return Some(format!(
                "node key {} already registered for dmi {}",
                new.ek_hash, self.dmi_uuid
            ));
        }
        if self.node_id != new.node_id {
            return Some(format!(
                "node key {} already registered under another agent ID ({}); an operator deletes the node's record to let it register again",
                new.ek_hash, self.node_id
            ));
        }
        None
    }
}

/// A delegated upstream session between the API call that received it and the record
/// it ends up in (ADR-0013 decision 2). Keyed by the `AgentSandbox` UID, which is also the
/// envelope's associated data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// The sandbox the session was delegated for.
    pub sandbox_uid: Uuid,
    /// Who delegated it.
    pub subject: Subject,
    /// The issuer whose token endpoint refreshes it.
    pub issuer: String,
    /// The refresh token, sealed with `sandbox_uid`.
    pub refresh: Sealed,
    /// When it was delegated; stale sessions are swept.
    pub created_at: Timestamp,
    /// The audience this is for (ADR-0035): `None` is the issuer's session, `Some` a
    /// delegated credential for that audience, one Secret each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// When a delegated bearer dies, if the caller said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

/// The version floor of one notaio policy (ADR-0026 decision 5): which incarnation it holds
/// (the policy's `uid`), the highest bundle version accepted for it, and that bundle's
/// `issuedAt`. The rule that moves it is notaio's (`next_floor`); the store keeps it and
/// refuses a write decided from a floor that has moved since.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFloor {
    /// The policy's namespace.
    pub namespace: String,
    /// The policy's name.
    pub name: String,
    /// The incarnation: the `SandboxPolicy`'s `uid`.
    pub uid: String,
    /// The highest bundle version accepted for that incarnation.
    pub version: u64,
    /// `issuedAt` of the bundle the floor was last moved by, kept to the nanosecond.
    pub issued_at: Timestamp,
    /// The content digest of the bundle accepted at `version`: another content at that version
    /// is refused (notaio's `ConflictingContent`). `None` only on a floor written before the
    /// broker kept it; the next bundle admitted records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
}

/// A block on one subject's next claims (ADR-0099 decision 4): written by a responder's
/// `mediatore revoke subject`, read at claim creation and on every issue. Keyed on the
/// issuer-qualified subject, the `(issuer, id)` pair a claim records. A block past its
/// `expires_at` blocks nothing and stays until it is lifted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectBlock {
    /// The issuer the subject logged in at, as the claim records it.
    pub issuer: String,
    /// The subject id at that issuer, as the claim records it.
    pub subject: String,
    /// When the block was written.
    pub blocked_at: Timestamp,
    /// When it stops blocking.
    pub expires_at: Timestamp,
    /// What the responder said, printed by `revoke blocks`; never a credential.
    pub reason: Option<String>,
}

/// The longest reason a block keeps, in characters.
pub const BLOCK_REASON_MAX: usize = 256;

impl SubjectBlock {
    /// Whether the block refuses the subject at `now`.
    #[must_use]
    pub fn is_active(&self, now: Timestamp) -> bool {
        now < self.expires_at
    }

    /// Whether `subject` is the one this block names.
    #[must_use]
    pub fn names(&self, subject: &Subject) -> bool {
        self.issuer == subject.issuer && self.subject == subject.id
    }

    /// What every store refuses to write, the same way: no issuer or id, no time left, a reason
    /// too long or with a control character (it is printed on a terminal).
    ///
    /// # Errors
    /// `Backend` naming what is wrong.
    pub fn check(&self) -> Result<(), StoreError> {
        let refuse = |why: &str| Err(StoreError::Backend(format!("subject block refused: {why}")));
        if self.issuer.is_empty() || self.subject.is_empty() {
            return refuse("the issuer and the subject id are required");
        }
        if self.expires_at <= self.blocked_at {
            return refuse("it expires before it starts");
        }
        if let Some(reason) = &self.reason {
            if reason.chars().count() > BLOCK_REASON_MAX {
                return refuse("the reason is longer than 256 characters");
            }
            if reason.chars().any(char::is_control) {
                return refuse("the reason carries a control character");
            }
        }
        Ok(())
    }
}

/// The block that refuses `subject` at `now`, if one does (ADR-0099 decision 4). A store that
/// cannot be read is an error, never "no block": the caller refuses with `503`.
///
/// # Errors
/// The store's.
pub async fn active_block(
    store: &dyn ClaimStore,
    subject: &Subject,
    now: Timestamp,
) -> Result<Option<SubjectBlock>, StoreError> {
    Ok(store
        .get_subject_block(&subject.issuer, &subject.id)
        .await?
        .filter(|b| b.is_active(now)))
}

/// What bounds a claim's stored output (ADR-0045 decision 4): the caller's configuration,
/// passed with every append so the store itself holds no setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogLimits {
    /// The newest record text kept per claim; the oldest records beyond it are dropped and
    /// counted in [`LogChunk::truncated_before`].
    pub max_bytes: usize,
}

/// What an append did (ADR-0045 decision 8: idempotent writes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogAppend {
    /// Records stored.
    pub stored: usize,
    /// Records at or below the claim's highest stored `seq`, a retried batch, ignored.
    pub ignored: usize,
    /// Bytes of record text the ring dropped from the front to stay within its cap, counted
    /// in whole segments (ADR-0045 decision 4). What the caller logs; no read is needed.
    pub dropped: u64,
}

/// A claim's stored output, or the part of it after a cursor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogChunk {
    /// Bytes of record text the ring dropped from the front since the claim started.
    pub truncated_before: u64,
    /// Records and gaps, in sequence.
    pub entries: Vec<LogEntry>,
    /// The highest `seq` stored for the claim, whatever the cursor; `None` when nothing is.
    pub last_seq: Option<u64>,
}

/// The last `n` records of `entries`, with the gaps after the first of them kept (a gap is
/// stored before the records it precedes, so one that sits among the kept records stays).
#[must_use]
pub fn tail_entries(entries: Vec<LogEntry>, n: usize) -> Vec<LogEntry> {
    let records = entries.iter().filter(|e| e.seq().is_some()).count();
    let mut skip = records.saturating_sub(n);
    entries
        .into_iter()
        .skip_while(|e| {
            if skip > 0 && e.seq().is_some() {
                skip -= 1;
                return true;
            }
            skip > 0
        })
        .collect()
}

/// Storage of a workload's output (ADR-0045 decisions 4, 6, 7 and 8): a bounded ring per
/// claim, written by the claim's node through the broker, read by the claim's owner, swept
/// after the claim's retention. [`ClaimStore`] requires it, so the one store object serves
/// both; the broker's `logs.enabled` decides whether anything is ever written.
#[async_trait]
pub trait LogStore: Send + Sync + 'static {
    /// Append a batch to the ring of `rec`'s claim. Records at or below the highest stored
    /// `seq` are ignored (a retried batch is a no-op). When at least one record is new and
    /// the batch carries dropped counts, a [`LogEntry::Gap`] is stored before its records.
    /// The oldest records beyond `limits.max_bytes` are dropped and counted. The batch is
    /// the caller's to validate (`LogBatch::validate`); the store trusts its shape.
    async fn append_logs(
        &self,
        rec: &ClaimRecord,
        batch: &LogBatch,
        limits: &LogLimits,
    ) -> Result<LogAppend, StoreError>;
    /// The claim's stored output: everything, or with `since` the records whose `seq` is
    /// greater, together with the gaps immediately before the first of them. A claim with
    /// nothing stored is an empty chunk, not an error.
    async fn read_logs(&self, claim_uid: Uuid, since: Option<u64>) -> Result<LogChunk, StoreError>;
    /// [`read_logs`](Self::read_logs) cut to the last `n` records (and the gaps among them).
    /// A store that must pay to read each stored piece overrides it to read from the newest;
    /// the default reads everything and cuts (ADR-0052 decision 4).
    async fn read_logs_tail(
        &self,
        claim_uid: Uuid,
        since: Option<u64>,
        n: usize,
    ) -> Result<LogChunk, StoreError> {
        let mut chunk = self.read_logs(claim_uid, since).await?;
        chunk.entries = tail_entries(chunk.entries, n);
        Ok(chunk)
    }
    /// Remove the claim's output; nothing stored is success.
    async fn delete_logs(&self, claim_uid: Uuid) -> Result<(), StoreError>;
    /// The output stored for every claim together, in the bytes each claim's ring counts
    /// against `limits.max_bytes` (ADR-0045 decision 4, amended 2026-12-11): what the broker's
    /// `logs.max_total_bytes` is checked against before it takes a batch. Every replica reads
    /// the same total, since it is read from what is stored.
    async fn logs_total_bytes(&self) -> Result<u64, StoreError>;
    /// Remove the output of every claim whose record is gone or ended
    /// ([`ClaimRecord::ended_at`]) before `before` (ADR-0045 decision 7). Returns how many
    /// claims' output went.
    async fn sweep_logs(&self, before: Timestamp) -> Result<usize, StoreError>;
}

/// Storage contract.
#[async_trait]
pub trait ClaimStore: LogStore {
    /// Insert a new claim. Fails with `Conflict` if the UID exists. The record is written
    /// before any envelope it carries (ADR-0057 decision 4); `rec.version` is ignored.
    async fn put_claim(&self, rec: ClaimRecord) -> Result<(), StoreError>;
    /// Fetch by UID.
    async fn get_claim(&self, uid: Uuid) -> Result<ClaimRecord, StoreError>;
    /// Fetch by namespace and Kubernetes name: a name in one namespace never returns another's
    /// record (ADR-0046 decision 9).
    async fn get_claim_by_name(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<ClaimRecord, StoreError>;
    /// Replace an existing claim record, compare and set (ADR-0057 decision 2): written only
    /// while the stored record is still at the version `rec` was read at. `Conflict`, with
    /// nothing written, when the stored record has moved since, when `rec` carries no version
    /// (a record that was not read from the store: a caller's bug), and when the stored record
    /// is released, whatever version `rec` names: a released record is final, so a writer
    /// holding a copy read before the release can neither clear `revoked_at` nor put back the
    /// envelopes the release dropped. An update never creates an envelope's storage: one
    /// that is gone stays gone, and the update is a `Conflict` (the record is written before
    /// the envelopes, so the record's part of that one update, decided from the current
    /// version, may have landed). Read again and decide again ([`modify_claim`]).
    async fn update_claim(&self, rec: ClaimRecord) -> Result<(), StoreError>;
    /// Mark revoked and drop the refresh envelope and every delegation. No precondition
    /// (ADR-0057 decision 3): it lands over whatever was written before it, moves the
    /// record's version so that whatever was decided before it is refused after it, and needs
    /// no sealer. Idempotent: a release of a record read as released keeps the first
    /// timestamp and still drops whatever envelope is left.
    async fn revoke_claim(&self, uid: Uuid, at: Timestamp) -> Result<(), StoreError>;
    /// The live claim bound to a node (by the node's SPIRE agent SPIFFE ID).
    async fn get_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError>;
    /// [`get_claim_by_node`](Self::get_claim_by_node), held for up to `hold` while the node has
    /// no live claim (ADR-0092 decision 3): the claim as soon as one is bound to it, or
    /// `NotFound` once `hold` has passed with none. Any other error ends the wait with it.
    ///
    /// The default reads again every 250 ms, which suits a store held in memory; a store on a
    /// cluster overrides it with a watch, so that an idle node costs no read at all.
    async fn wait_for_claim_by_node(
        &self,
        node_id: &str,
        hold: std::time::Duration,
    ) -> Result<ClaimRecord, StoreError> {
        const EVERY: std::time::Duration = std::time::Duration::from_millis(250);
        let until = tokio::time::Instant::now() + hold;
        loop {
            match self.get_claim_by_node(node_id).await {
                Err(StoreError::NotFound(_)) => {}
                found => return found,
            }
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(StoreError::NotFound(node_id.to_owned()));
            }
            tokio::time::sleep(EVERY.min(left)).await;
        }
    }
    /// The newest claim ever bound to a node, live or ended, while its record is kept:
    /// [`get_claim_by_node`](Self::get_claim_by_node) answers live ones only, and a trip
    /// report can arrive after its claim ended (ADR-0069 decision 9). `NotFound` when the
    /// node never had one, or every record of one has been swept.
    async fn last_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError>;
    /// Merge `delta` into the claim's trip summary with [`TripSummary::fold`] (ADR-0069
    /// decision 9), apart from the record: no field of the record changes (a store may move
    /// its version), and a record that is released takes a fold all the same. Two folds that
    /// race both land (a store reads again and merges again). An empty `delta` writes
    /// nothing. `NotFound` when the claim has no record. The summary goes when the record is
    /// swept.
    async fn fold_trips(
        &self,
        claim_uid: Uuid,
        delta: &[TripEntry],
        now: Timestamp,
    ) -> Result<(), StoreError>;
    /// The claim's trip summary; `None` when nothing was ever folded for it, and when the
    /// claim has no record.
    async fn trips(&self, claim_uid: Uuid) -> Result<Option<TripSummary>, StoreError>;
    /// Write `cut` as the record's `tripped.gateway_cut` (ADR-0102 decision 2): a gateway's
    /// confirmation that the tripped claim's established tunnels are cut. The one field a
    /// released record takes after its release, and only once: `Ok(true)` when written,
    /// `Ok(false)` when the record has no `tripped` or already a confirmation (nothing moves).
    /// Two writers that race land one confirmation. `NotFound` when the claim has no record.
    /// A store that does not implement it says so as an error, so no hold waits on it.
    async fn confirm_gateway_cut(
        &self,
        claim_uid: Uuid,
        cut: mediatore_proto::trip::GatewayCut,
    ) -> Result<bool, StoreError> {
        let _ = (claim_uid, cut);
        Err(StoreError::Backend(
            "this store does not record a gateway's confirmed cut".into(),
        ))
    }
    /// All claims.
    async fn list_claims(&self) -> Result<Vec<ClaimRecord>, StoreError>;

    /// Register a node. Fails with `Conflict` if the node key is known with a different DMI
    /// UUID or under a different agent ID ([`NodeRecord::registration_conflict`]); the same
    /// node again is success and keeps the first record.
    async fn put_node(&self, rec: NodeRecord) -> Result<(), StoreError>;
    /// Fetch by node key ([`NodeRecord::ek_hash`]).
    async fn get_node(&self, ek_hash: &str) -> Result<NodeRecord, StoreError>;
    /// Fetch by DMI UUID.
    async fn get_node_by_dmi(&self, dmi_uuid: Uuid) -> Result<NodeRecord, StoreError>;
    /// Ban a node, by node key.
    async fn ban_node(&self, ek_hash: &str) -> Result<(), StoreError>;
    /// All registered nodes.
    async fn list_nodes(&self) -> Result<Vec<NodeRecord>, StoreError>;
    /// Remove a node by node key (ADR-0039: its VM is gone). A node that is not there is
    /// success, so a retried or racing collection is harmless; no other row is touched.
    async fn delete_node(&self, ek_hash: &str) -> Result<(), StoreError>;

    /// Remove every claim record that ended ([`ClaimRecord::ended_at`]) before `before`,
    /// after the retention window (ADR-0034 decision 4: the audit is the log line the
    /// store writes as it does so). Returns how many.
    async fn sweep(&self, before: Timestamp) -> Result<usize, StoreError>;
    /// Park a delegated session until the reconciler creates the record. `Conflict` if
    /// the sandbox already has one.
    async fn put_session(&self, rec: SessionRecord) -> Result<(), StoreError>;
    /// Remove and return the issuer's session for `sandbox_uid`, if any (one transaction).
    async fn take_session(&self, sandbox_uid: Uuid) -> Result<Option<SessionRecord>, StoreError>;
    /// Remove and return every delegated credential parked for `sandbox_uid` (ADR-0035),
    /// each taken once, in audience order.
    async fn take_delegations(&self, sandbox_uid: Uuid) -> Result<Vec<SessionRecord>, StoreError>;
    /// Remove every session parked for `sandbox_uid`, the issuer's and the delegations;
    /// nothing to remove is fine.
    async fn delete_session(&self, sandbox_uid: Uuid) -> Result<(), StoreError>;
    /// Remove every parked session delegated before `before`, every envelope past its expiry
    /// (the issuer's session included, parked or on a record; a live claim's is kept to the
    /// claim's own deadline), and every envelope still on a record whose claim has ended.
    /// Returns how many.
    async fn sweep_sessions(&self, before: Timestamp) -> Result<usize, StoreError>;
    /// The floor held for a policy, if one was ever recorded.
    async fn get_policy_floor(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<PolicyFloor>, StoreError>;
    /// Move a policy's floor from `held`, what the caller read and decided from (`None` for no
    /// floor yet), to `next`, which names the same policy. Compare and set: `Conflict` when the
    /// stored floor is no longer `held`, because another replica moved it in between; read it
    /// again and decide again. So no two writers can move a floor down.
    async fn advance_policy_floor(
        &self,
        held: Option<&PolicyFloor>,
        next: PolicyFloor,
    ) -> Result<(), StoreError>;

    /// Write a block on a subject's next claims (ADR-0099 decision 4), replacing any block
    /// of the same subject. Refused as [`SubjectBlock::check`] refuses.
    async fn put_subject_block(&self, block: SubjectBlock) -> Result<(), StoreError>;
    /// The block of `subject` at `issuer`, expired or not, if one is held.
    async fn get_subject_block(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<SubjectBlock>, StoreError>;
    /// Every block held, expired ones included.
    async fn list_subject_blocks(&self) -> Result<Vec<SubjectBlock>, StoreError>;
    /// Remove the block of `subject` at `issuer`; `NotFound` when there is none.
    async fn lift_subject_block(&self, issuer: &str, subject: &str) -> Result<(), StoreError>;

    /// A round trip to the backend; what `/healthz` reports.
    async fn ping(&self) -> Result<(), StoreError>;
}

/// How many times [`modify_claim`] reads, decides and writes before it gives up (ADR-0057
/// decision 5).
pub const MODIFY_ATTEMPTS: usize = 4;

/// What [`modify_claim`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modified {
    /// The record the closure returned was written.
    Written,
    /// The closure had nothing to write for the record as it now is.
    Unchanged,
    /// The record is released: nothing was decided and nothing written.
    Released,
}

/// Read the record of claim `uid`, hand it to `decide`, write what `decide` returns, and on a
/// `Conflict` start again from a fresh read, at most [`MODIFY_ATTEMPTS`] times (ADR-0057
/// decision 5). `decide` sees the fresh record every time, so deciding again is the same code
/// as deciding; it returns `None` when the record needs no write. A released record is never
/// handed to `decide`: the answer is [`Modified::Released`]. A record that is gone is
/// `NotFound`; attempts that all lost are a `Conflict`.
pub async fn modify_claim<F>(
    store: &dyn ClaimStore,
    uid: Uuid,
    mut decide: F,
) -> Result<Modified, StoreError>
where
    F: FnMut(ClaimRecord) -> Option<ClaimRecord> + Send,
{
    for _ in 0..MODIFY_ATTEMPTS {
        let fresh = store.get_claim(uid).await?;
        if fresh.revoked_at.is_some() {
            return Ok(Modified::Released);
        }
        let Some(next) = decide(fresh) else {
            return Ok(Modified::Unchanged);
        };
        match store.update_claim(next).await {
            Ok(()) => return Ok(Modified::Written),
            Err(StoreError::Conflict(_)) => {}
            Err(e) => return Err(e),
        }
    }
    // The last attempt may have lost to a release: say so, a caller treats the two apart.
    if store.get_claim(uid).await?.revoked_at.is_some() {
        return Ok(Modified::Released);
    }
    Err(StoreError::Conflict(format!(
        "claim {uid}: {MODIFY_ATTEMPTS} attempts each lost to another write"
    )))
}

/// `Conflict` when `next` names another policy than `held`: a caller bug, never written.
fn same_policy(held: Option<&PolicyFloor>, next: &PolicyFloor) -> Result<(), StoreError> {
    match held {
        Some(h)
            if (h.namespace.as_str(), h.name.as_str())
                != (next.namespace.as_str(), next.name.as_str()) =>
        {
            Err(StoreError::Conflict(format!(
                "floor of {}/{} written as {}/{}",
                h.namespace, h.name, next.namespace, next.name
            )))
        }
        _ => Ok(()),
    }
}

/// In-memory store. Not durable; for `dev_mode` and tests.
#[derive(Default)]
pub struct MemoryStore {
    claims: RwLock<HashMap<Uuid, ClaimRecord>>,
    nodes: RwLock<HashMap<String, NodeRecord>>,
    sessions: RwLock<HashMap<(Uuid, Option<String>), SessionRecord>>,
    floors: RwLock<HashMap<(String, String), PolicyFloor>>,
    /// Subject blocks by `(issuer, subject id)` (ADR-0099 decision 4).
    blocks: RwLock<HashMap<(String, String), SubjectBlock>>,
    logs: RwLock<HashMap<Uuid, LogRing>>,
    /// Each claim's trip summary (ADR-0069 decision 9), apart from its record as
    /// `status.tripwires` is on the cluster: kept while the record is, bounded by the fold.
    trips: RwLock<HashMap<Uuid, TripSummary>>,
    /// The last record version handed out (ADR-0057 decision 1): every write of a record
    /// takes the next, so a stored record's version is its own and moves with each write.
    versions: AtomicU64,
}

/// One claim's output in memory (ADR-0045 decision 11): the same cap, ownership and sweep
/// rules as the Secret ring, so the fake is no more permissive than the real thing.
#[derive(Debug, Default)]
struct LogRing {
    entries: VecDeque<LogEntry>,
    /// Record text bytes in `entries`.
    bytes: usize,
    truncated_before: u64,
    last_seq: Option<u64>,
}

impl LogRing {
    /// Append the new records of `batch` (those above `last_seq`), the gap first when any is
    /// new and bytes were dropped, then drop the oldest beyond `max_bytes`.
    fn append(&mut self, batch: &LogBatch, max_bytes: usize) -> LogAppend {
        let new: Vec<&mediatore_proto::LogRecord> = batch
            .records
            .iter()
            .filter(|r| self.last_seq.is_none_or(|l| r.seq > l))
            .collect();
        let ignored = batch.records.len() - new.len();
        if new.is_empty() {
            return LogAppend {
                stored: 0,
                ignored,
                dropped: 0,
            };
        }
        if batch.dropped_stdout > 0 || batch.dropped_stderr > 0 {
            self.entries.push_back(LogEntry::Gap(LogGap {
                lost_stdout: batch.dropped_stdout,
                lost_stderr: batch.dropped_stderr,
                unreadable: 0,
            }));
        }
        let before = self.truncated_before;
        for r in &new {
            self.bytes += r.text.len();
            self.last_seq = Some(r.seq);
            self.entries.push_back(LogEntry::Record((*r).clone()));
        }
        while self.bytes > max_bytes {
            let Some(front) = self.entries.pop_front() else {
                break;
            };
            let n = front.text_bytes();
            self.bytes -= n;
            self.truncated_before += n as u64;
        }
        LogAppend {
            stored: new.len(),
            ignored,
            dropped: self.truncated_before - before,
        }
    }

    /// Everything, or what follows `since` with the gaps right before it (see
    /// [`LogStore::read_logs`]).
    fn read(&self, since: Option<u64>) -> LogChunk {
        let entries: Vec<LogEntry> = match since {
            None => self.entries.iter().cloned().collect(),
            Some(since) => {
                let first = self
                    .entries
                    .iter()
                    .position(|e| e.seq().is_some_and(|s| s > since));
                match first {
                    None => Vec::new(),
                    Some(mut start) => {
                        while start > 0 && self.entries[start - 1].seq().is_none() {
                            start -= 1;
                        }
                        self.entries.iter().skip(start).cloned().collect()
                    }
                }
            }
        };
        LogChunk {
            truncated_before: self.truncated_before,
            entries,
            last_seq: self.last_seq,
        }
    }
}

#[async_trait]
impl LogStore for MemoryStore {
    async fn append_logs(
        &self,
        rec: &ClaimRecord,
        batch: &LogBatch,
        limits: &LogLimits,
    ) -> Result<LogAppend, StoreError> {
        let mut m = self.logs.write().await;
        let ring = m.entry(rec.uid).or_default();
        let before = ring.truncated_before;
        let outcome = ring.append(batch, limits.max_bytes);
        if ring.truncated_before > before {
            // The same event `KubeStore` logs: counts, never a byte of the output.
            tracing::info!(
                claim_uid = %rec.uid,
                dropped = ring.truncated_before - before,
                truncated_before = ring.truncated_before,
                "output ring over its cap; oldest records dropped (ADR-0045 decision 4)"
            );
        }
        Ok(outcome)
    }

    async fn read_logs(&self, claim_uid: Uuid, since: Option<u64>) -> Result<LogChunk, StoreError> {
        Ok(self
            .logs
            .read()
            .await
            .get(&claim_uid)
            .map(|r| r.read(since))
            .unwrap_or_default())
    }

    async fn delete_logs(&self, claim_uid: Uuid) -> Result<(), StoreError> {
        self.logs.write().await.remove(&claim_uid);
        Ok(())
    }

    async fn logs_total_bytes(&self) -> Result<u64, StoreError> {
        let total: usize = self.logs.read().await.values().map(|r| r.bytes).sum();
        Ok(u64::try_from(total).unwrap_or(u64::MAX))
    }

    async fn sweep_logs(&self, before: Timestamp) -> Result<usize, StoreError> {
        let claims = self.claims.read().await;
        let mut logs = self.logs.write().await;
        let n = logs.len();
        logs.retain(|uid, _| {
            claims
                .get(uid)
                .is_some_and(|rec| rec.ended_at().is_none_or(|e| e >= before))
        });
        Ok(n - logs.len())
    }
}

impl MemoryStore {
    /// Construct an empty store behind an `Arc`.
    #[must_use]
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// What a store over sandbox objects reads once the claim's sandbox is asked to be
    /// deleted and its release has not landed: [`ClaimRecord::deleting_since`] set on every
    /// later read, the record otherwise as it was. Nothing in the memory store deletes, so
    /// tests say when it happened.
    ///
    /// # Errors
    /// `NotFound` for a claim the store does not hold.
    pub async fn mark_deleting(&self, uid: Uuid, at: Timestamp) -> Result<(), StoreError> {
        let mut m = self.claims.write().await;
        let rec = m
            .get_mut(&uid)
            .ok_or_else(|| StoreError::NotFound(uid.to_string()))?;
        rec.deleting_since.get_or_insert(at);
        Ok(())
    }

    /// The version the next write of a record leaves on it.
    fn next_version(&self) -> RecordVersion {
        let n = self.versions.fetch_add(1, Ordering::Relaxed) + 1;
        RecordVersion(n.to_string())
    }
}

#[async_trait]
impl ClaimStore for MemoryStore {
    async fn put_claim(&self, rec: ClaimRecord) -> Result<(), StoreError> {
        let mut m = self.claims.write().await;
        if m.contains_key(&rec.uid) {
            return Err(StoreError::Conflict(rec.uid.to_string()));
        }
        let mut rec = rec;
        rec.version = Some(self.next_version());
        // Read from the object, never stored: a new record is never being deleted.
        rec.deleting_since = None;
        m.insert(rec.uid, rec);
        Ok(())
    }

    async fn get_claim(&self, uid: Uuid) -> Result<ClaimRecord, StoreError> {
        self.claims
            .read()
            .await
            .get(&uid)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(uid.to_string()))
    }

    async fn get_claim_by_name(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<ClaimRecord, StoreError> {
        self.claims
            .read()
            .await
            .values()
            .find(|c| c.namespace == namespace && c.name == name)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(name.to_string()))
    }

    async fn update_claim(&self, rec: ClaimRecord) -> Result<(), StoreError> {
        let mut m = self.claims.write().await;
        let Some(held) = m.get(&rec.uid) else {
            return Err(StoreError::NotFound(rec.uid.to_string()));
        };
        // A released record is final, the same rule as `KubeStore`: the copy in `rec` may
        // have been read before the release, and writing it would clear `revoked_at` and put
        // the refresh material back. Checked and written under the one lock.
        if held.revoked_at.is_some() {
            return Err(StoreError::Conflict(format!(
                "claim {} is released",
                rec.uid
            )));
        }
        // Compare and set (ADR-0057 decision 2), the same refusals as `KubeStore`: a copy
        // that was not read from the store, and a copy read before another write landed.
        let Some(read_at) = rec.version.as_ref() else {
            return Err(StoreError::Conflict(format!(
                "claim {}: an update of a record that carries no version",
                rec.uid
            )));
        };
        if held.version.as_ref() != Some(read_at) {
            return Err(StoreError::Conflict(format!(
                "claim {} moved since it was read",
                rec.uid
            )));
        }
        let mut rec = rec;
        rec.version = Some(self.next_version());
        // Never written by an update: a delete, once asked, stays asked.
        rec.deleting_since = held.deleting_since;
        m.insert(rec.uid, rec);
        Ok(())
    }

    async fn revoke_claim(&self, uid: Uuid, at: Timestamp) -> Result<(), StoreError> {
        let mut m = self.claims.write().await;
        let rec = m
            .get_mut(&uid)
            .ok_or_else(|| StoreError::NotFound(uid.to_string()))?;
        // No precondition (ADR-0057 decision 3), and the version moves: a copy read before
        // this is refused after it.
        rec.revoked_at.get_or_insert(at);
        rec.refresh = None;
        rec.delegations.clear();
        rec.version = Some(self.next_version());
        let sandbox_uid = rec.sandbox_uid;
        // The claims lock is released before the sessions are locked: the sweep takes the
        // two in the other order.
        drop(m);
        // Whatever is still kept for the sandbox goes too, on every release: `KubeStore`
        // deletes every Secret labelled with the sandbox's UID (ADR-0057 decision 4).
        if let Some(sandbox_uid) = sandbox_uid {
            self.sessions
                .write()
                .await
                .retain(|(uid, _), _| *uid != sandbox_uid);
        }
        Ok(())
    }

    async fn get_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError> {
        let now = Timestamp::now();
        self.claims
            .read()
            .await
            .values()
            .filter(|c| c.node_id.as_deref() == Some(node_id) && c.is_live(now))
            .max_by_key(|c| c.created_at)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(node_id.to_owned()))
    }

    async fn last_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError> {
        self.claims
            .read()
            .await
            .values()
            .filter(|c| c.node_id.as_deref() == Some(node_id))
            .max_by_key(|c| c.created_at)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(node_id.to_owned()))
    }

    async fn fold_trips(
        &self,
        claim_uid: Uuid,
        delta: &[TripEntry],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        // The claims lock is held across the write, so a sweep cannot remove the record
        // between the check and the fold (claims before trips, as the sweep takes them).
        let claims = self.claims.read().await;
        if !claims.contains_key(&claim_uid) {
            return Err(StoreError::NotFound(claim_uid.to_string()));
        }
        if delta.is_empty() {
            return Ok(());
        }
        self.trips
            .write()
            .await
            .entry(claim_uid)
            .or_default()
            .fold(delta, now);
        Ok(())
    }

    async fn trips(&self, claim_uid: Uuid) -> Result<Option<TripSummary>, StoreError> {
        Ok(self.trips.read().await.get(&claim_uid).cloned())
    }

    async fn confirm_gateway_cut(
        &self,
        claim_uid: Uuid,
        cut: mediatore_proto::trip::GatewayCut,
    ) -> Result<bool, StoreError> {
        let mut m = self.claims.write().await;
        let rec = m
            .get_mut(&claim_uid)
            .ok_or_else(|| StoreError::NotFound(claim_uid.to_string()))?;
        let Some(tripped) = rec.tripped.as_mut() else {
            return Ok(false);
        };
        if tripped.gateway_cut.is_some() {
            return Ok(false);
        }
        tripped.gateway_cut = Some(cut);
        rec.version = Some(self.next_version());
        Ok(true)
    }

    async fn list_claims(&self) -> Result<Vec<ClaimRecord>, StoreError> {
        Ok(self.claims.read().await.values().cloned().collect())
    }

    async fn put_node(&self, rec: NodeRecord) -> Result<(), StoreError> {
        let mut m = self.nodes.write().await;
        if let Some(existing) = m.get(&rec.ek_hash) {
            // Refused loudly, or the same node again: the first record is kept either way.
            return existing
                .registration_conflict(&rec)
                .map_or(Ok(()), |why| Err(StoreError::Conflict(why)));
        }
        m.insert(rec.ek_hash.clone(), rec);
        Ok(())
    }

    async fn get_node(&self, ek_hash: &str) -> Result<NodeRecord, StoreError> {
        self.nodes
            .read()
            .await
            .get(ek_hash)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(ek_hash.to_string()))
    }

    async fn get_node_by_dmi(&self, dmi_uuid: Uuid) -> Result<NodeRecord, StoreError> {
        self.nodes
            .read()
            .await
            .values()
            .find(|n| n.dmi_uuid == dmi_uuid)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(dmi_uuid.to_string()))
    }

    async fn ban_node(&self, ek_hash: &str) -> Result<(), StoreError> {
        let mut m = self.nodes.write().await;
        let n = m
            .get_mut(ek_hash)
            .ok_or_else(|| StoreError::NotFound(ek_hash.to_string()))?;
        n.banned = true;
        Ok(())
    }

    async fn list_nodes(&self) -> Result<Vec<NodeRecord>, StoreError> {
        Ok(self.nodes.read().await.values().cloned().collect())
    }

    async fn delete_node(&self, ek_hash: &str) -> Result<(), StoreError> {
        self.nodes.write().await.remove(ek_hash);
        Ok(())
    }

    async fn sweep(&self, before: Timestamp) -> Result<usize, StoreError> {
        let mut claims = self.claims.write().await;
        let gone: Vec<Uuid> = claims
            .values()
            .filter(|c| c.ended_at().is_some_and(|e| e < before))
            .map(|c| c.uid)
            .collect();
        for uid in &gone {
            let c = claims.remove(uid).expect("selected above");
            tracing::info!(claim_uid = %c.uid, name = %c.name, subject = %c.subject.id, "claim swept after its retention");
        }
        // The summary goes with its record, as `status.tripwires` goes with the sandbox.
        if !gone.is_empty() {
            self.trips
                .write()
                .await
                .retain(|uid, _| !gone.contains(uid));
        }
        Ok(gone.len())
    }

    async fn put_session(&self, rec: SessionRecord) -> Result<(), StoreError> {
        let mut m = self.sessions.write().await;
        let key = (rec.sandbox_uid, rec.audience.clone());
        if m.contains_key(&key) {
            return Err(StoreError::Conflict(rec.sandbox_uid.to_string()));
        }
        m.insert(key, rec);
        Ok(())
    }

    async fn take_session(&self, sandbox_uid: Uuid) -> Result<Option<SessionRecord>, StoreError> {
        Ok(self.sessions.write().await.remove(&(sandbox_uid, None)))
    }

    async fn take_delegations(&self, sandbox_uid: Uuid) -> Result<Vec<SessionRecord>, StoreError> {
        let mut m = self.sessions.write().await;
        let keys: Vec<(Uuid, Option<String>)> = m
            .keys()
            .filter(|(uid, audience)| *uid == sandbox_uid && audience.is_some())
            .cloned()
            .collect();
        let mut out: Vec<SessionRecord> = keys.iter().filter_map(|k| m.remove(k)).collect();
        out.sort_by(|a, b| a.audience.cmp(&b.audience));
        Ok(out)
    }

    async fn delete_session(&self, sandbox_uid: Uuid) -> Result<(), StoreError> {
        self.sessions
            .write()
            .await
            .retain(|(uid, _), _| *uid != sandbox_uid);
        Ok(())
    }

    async fn sweep_sessions(&self, before: Timestamp) -> Result<usize, StoreError> {
        let now = Timestamp::now();
        let mut m = self.sessions.write().await;
        let n = m.len();
        // Old (the grace period) or expired (ADR-0043 decision 4: a credential stops being useful when it expires).
        m.retain(|_, s| s.created_at >= before && s.expires_at.is_none_or(|e| e > now));
        let mut swept = n - m.len();
        // The same rule for an envelope already on a bound claim's record: stored no longer than it is useful
        // (the operator's rule, ADR-0043 decision 4), which can be before the claim ends.
        for rec in self.claims.write().await.values_mut() {
            let held = rec.delegations.len();
            let mut gone = 0;
            if rec.is_live(now) {
                rec.delegations
                    .retain(|_, d| d.expires_at.is_none_or(|e| e > now));
            } else {
                // An ended claim (revoked, or past its deadline) keeps no envelope, the issuer's session included:
                // `KubeStore` deletes the Secrets of one. A live claim's session stays, however old it is.
                gone += usize::from(rec.refresh.take().is_some());
                rec.delegations.clear();
            }
            gone += held - rec.delegations.len();
            if gone > 0 {
                // An envelope the sweep removed is not put back by a copy read before it
                // (ADR-0057 decision 4: `KubeStore` never creates a Secret in an update).
                rec.version = Some(self.next_version());
            }
            swept += gone;
        }
        Ok(swept)
    }

    async fn get_policy_floor(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<Option<PolicyFloor>, StoreError> {
        Ok(self
            .floors
            .read()
            .await
            .get(&(namespace.to_string(), name.to_string()))
            .cloned())
    }

    async fn advance_policy_floor(
        &self,
        held: Option<&PolicyFloor>,
        next: PolicyFloor,
    ) -> Result<(), StoreError> {
        same_policy(held, &next)?;
        let mut m = self.floors.write().await;
        let key = (next.namespace.clone(), next.name.clone());
        if m.get(&key) != held {
            return Err(StoreError::Conflict(format!(
                "the floor of {}/{} moved",
                key.0, key.1
            )));
        }
        m.insert(key, next);
        Ok(())
    }

    async fn put_subject_block(&self, block: SubjectBlock) -> Result<(), StoreError> {
        block.check()?;
        self.blocks
            .write()
            .await
            .insert((block.issuer.clone(), block.subject.clone()), block);
        Ok(())
    }

    async fn get_subject_block(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<SubjectBlock>, StoreError> {
        Ok(self
            .blocks
            .read()
            .await
            .get(&(issuer.to_owned(), subject.to_owned()))
            .cloned())
    }

    async fn list_subject_blocks(&self) -> Result<Vec<SubjectBlock>, StoreError> {
        let mut all: Vec<SubjectBlock> = self.blocks.read().await.values().cloned().collect();
        all.sort_by(|a, b| (&a.issuer, &a.subject).cmp(&(&b.issuer, &b.subject)));
        Ok(all)
    }

    async fn lift_subject_block(&self, issuer: &str, subject: &str) -> Result<(), StoreError> {
        self.blocks
            .write()
            .await
            .remove(&(issuer.to_owned(), subject.to_owned()))
            .map(|_| ())
            .ok_or_else(|| StoreError::NotFound(format!("no block of {subject} at {issuer}")))
    }

    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::conformance::suite!(memory, MemoryStore::default());

    /// ADR-0057 decision 6: the cases `mediatore-claims` runs over the Kubernetes store too.
    mod shared_memory {
        use super::*;

        crate::shared_suite!(MemoryStore::default());
    }

    /// ADR-0092 decision 3: a wait for a node's claim answers the moment one is bound to it, and
    /// is `NotFound` once the hold is over with none, never before.
    #[tokio::test]
    async fn a_wait_for_a_nodes_claim_ends_when_one_is_bound_or_the_hold_is_over() {
        use std::time::{Duration, Instant};
        let node = "spiffe://sandbox.test/spire/agent/tpm/ek-wait";
        let store = Arc::new(MemoryStore::default());

        // Nothing is ever bound: the whole hold passes, then `NotFound`.
        let began = Instant::now();
        let unbound = store
            .wait_for_claim_by_node(node, Duration::from_millis(300))
            .await;
        assert!(
            matches!(unbound, Err(StoreError::NotFound(_))),
            "{unbound:?}"
        );
        assert!(began.elapsed() >= Duration::from_millis(300));

        // A claim is bound to the node while the wait is held: it is answered long before the
        // hold's end.
        let uid = Uuid::new_v4();
        let binder = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut rec = conformance::claim(uid);
            rec.node_id = Some(node.into());
            rec.expires_at = Some(Timestamp::now() + jiff::SignedDuration::from_hours(1));
            binder.put_claim(rec).await.unwrap();
        });
        let began = Instant::now();
        let got = store
            .wait_for_claim_by_node(node, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(got.uid, uid);
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "answered at the bind, not at the hold's end: {:?}",
            began.elapsed()
        );

        // A claim that is already there is answered at once.
        let began = Instant::now();
        store
            .wait_for_claim_by_node(node, Duration::from_secs(10))
            .await
            .unwrap();
        assert!(began.elapsed() < Duration::from_millis(100));
    }

    /// The summary is kept while the record is and no longer: the memory store's own half of
    /// the rule (on the cluster the status goes with the object).
    #[tokio::test]
    async fn a_swept_claims_trip_summary_goes_with_its_record() {
        use mediatore_proto::trip::{TripEffect, TripKind, TripSource, TripTarget};
        let store = MemoryStore::default();
        let uid = Uuid::new_v4();
        store.put_claim(conformance::claim(uid)).await.unwrap();
        let at = Timestamp::from_second(1_700_000_000).unwrap();
        let entry = TripEntry {
            effect: TripEffect::Tripped,
            kind: TripKind::Port,
            trap: Some("redis".into()),
            class: None,
            target: Some(TripTarget::Port(6379)),
            source: TripSource::Drawn,
            source_address: None,
            containment_ms: Some(41),
            count: 1,
            first_at: at,
            last_at: at,
            process: None,
        };
        store.fold_trips(uid, &[entry], at).await.unwrap();
        store.revoke_claim(uid, at).await.unwrap();
        assert!(store.trips(uid).await.unwrap().is_some());
        let later = Timestamp::from_second(1_700_000_100).unwrap();
        assert_eq!(store.sweep(later).await.unwrap(), 1);
        assert_eq!(store.trips(uid).await.unwrap(), None);
    }

    /// ADR-0069 decision 9: the cases of `tripped` and the trip summary, which
    /// `mediatore-claims` runs over the Kubernetes store too.
    mod shared_trips_memory {
        use super::*;

        crate::shared_trip_suite!(MemoryStore::default());
    }

    /// ADR-0099 decision 4: the subject blocks, held to the same cases as the Kubernetes store.
    mod shared_blocks_memory {
        use super::*;

        crate::shared_block_suite!(MemoryStore::default());
    }
}
