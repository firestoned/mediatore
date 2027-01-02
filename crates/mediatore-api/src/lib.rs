// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! HTTP surface.
//!
//! Two routers, meant to be served on two listeners:
//! * [`user_router`]: `POST/GET/DELETE /v1/claims`, authenticated by an upstream bearer token.
//!   Outside `dev_mode` the record of a request is an `AgentSandbox` resource (ADR-0008):
//!   `POST` creates one with the token's subject, `GET` answers from its status, `DELETE`
//!   deletes it and the reconciler's finalizer does the rest.
//! * [`sandbox_router`]: `POST /v1/nodes`, `GET /v1/me`, `POST /v1/token`, authenticated by
//!   the peer's SPIFFE ID from mTLS, and the gateway's two routes, `GET /v1/gateway/claims/{uid}`
//!   and `POST /v1/gateway/claims/{uid}/credential` (ADR-0028, ADR-0040), which only the
//!   gateway identity may call.
//!
//! The sandbox router takes the peer identity from the [`PeerSpiffeId`] extension that
//! `mediatore_tls::serve` attaches after verifying the client certificate (ADR-0007). Only a
//! `dev_mode` server, on a plain loopback listener, reads it from `x-mediatore-peer-spiffe-id`
//! instead.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{FromRequest as _, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use banlieue_api::common::LocalObjectReference;
use base64::Engine as _;
use jiff::{SignedDuration, Timestamp};
use mediatore_claims::sandbox::{
    AgentSandbox, AgentSandboxSpec, FRONT_DOOR_ANNOTATION, FRONT_DOOR_API, FrontDoorError,
    PARK_PENDING_ANNOTATION, SandboxFrontDoor, SandboxSubject, SandboxWorkload, claim_selection_of,
    label_selector_of,
};
use mediatore_claims::{Reconciler, Release};
use mediatore_entra::{IdpError, Validated, Validator};
use mediatore_proto::ek::is_ek_hash;
use mediatore_proto::image::ImageReference;
use mediatore_proto::{
    ClaimEgress, ClaimPhase, ClaimReport, ClaimRequest, ClaimResponse, Credential, Delegation,
    DelegationPlain, Endpoint, EndpointRule, ErrorBody, GatewayCredential,
    GatewayCredentialRequest, GatewayDecisions, GuestExit, GuestReport, HeaderPair, HostTable,
    InjectRoute, LOG_KEEPALIVE_SECS, LOG_RETRY_AFTER_SECS, LogBatch, LogEnd, LogEndLine, LogEntry,
    LogGap, LogHeader, MAX_LOG_BATCH_BYTES, Me, NodeRegistered, NodeRegistration,
    RegistryCredential, Route, Secret, Subject, TokenRequest, TokenResponse, WorkloadExit,
    error_code,
};
use mediatore_spire::{EntryManager, Naming, NodeAttestation, NodeIdentity};
use mediatore_store::seal::{SealError, Sealed, Sealer, Slot};
use mediatore_store::{
    ClaimRecord, ClaimStore, DelegatedSession, LogLimits, Modified, NodeRecord, SessionRecord,
    StoreError, modify_claim,
};
use mediatore_sts::{MintRequest, Sts};
use mediatore_tls::PeerSpiffeId;
use uuid::Uuid;

mod audiences;
mod classify;
mod follow;
pub mod front;
mod load;
pub mod openapi;
mod telemetry;
pub mod trapslice;
mod trip;
pub mod tripwires;
pub use audiences::{AudienceCatalogSource, AudienceView, CatalogView};
pub use classify::{flush as flush_classified, sandbox_authorizer_classified, spawn_flush};
pub use load::Load;
pub use mediatore_telemetry::Telemetry;
pub use tripwires::Tripwires;

/// The routes of the sandbox listener, each as its method and its template: what an audit
/// line names a route by (ADR-0070 decision 8), never the path of a request.
mod route {
    pub(crate) const HEALTHZ: &str = "GET /healthz";
    pub(crate) const NODES: &str = "POST /v1/nodes";
    pub(crate) const ME: &str = "GET /v1/me";
    pub(crate) const ME_REPORT: &str = "POST /v1/me/report";
    pub(crate) const ME_EXIT: &str = "POST /v1/me/exit";
    pub(crate) const ME_TRIP: &str = "POST /v1/me/trip";
    pub(crate) const ME_LOGS: &str = "POST /v1/me/logs";
    pub(crate) const TOKEN: &str = "POST /v1/token";
    pub(crate) const GATEWAY_CLAIM: &str = "GET /v1/gateway/claims/{uid}";
    pub(crate) const GATEWAY_DECISIONS: &str = "POST /v1/gateway/decisions";
    pub(crate) const GATEWAY_CREDENTIAL: &str = "POST /v1/gateway/claims/{uid}/credential";
}

/// Hex characters of the claim UID used in the generated object name.
const CLAIM_NAME_SUFFIX_LEN: usize = 8;

// ADR-0100: a follow stream's keepalive line comes well inside the idle bound of a listener
// (the sandbox listener's, and the 30 s a front end commonly allows), so a workload silent for
// minutes keeps its follower connected. Checked at compile time.
const _: () = assert!(LOG_KEEPALIVE_SECS <= 30);
const _: () = assert!(LOG_KEEPALIVE_SECS * 2 <= mediatore_tls::IDLE_TIMEOUT.as_secs());

/// Everything a handler needs.
pub struct AppState {
    /// Persistence.
    pub store: Arc<dyn ClaimStore>,
    /// SPIRE entries.
    pub spire: Arc<dyn EntryManager>,
    /// SPIFFE naming.
    pub naming: Naming,
    /// Upstream token validation.
    pub validator: Validator,
    /// Self-issued tokens, when the `sts` backend is configured.
    pub sts: Option<Sts>,
    /// Audiences we are allowed to serve, from config.
    pub audiences: Vec<String>,
    /// The subset of `audiences` served by Entra On-Behalf-Of (ADR-0016): a token for one
    /// is Entra's, minted from the claim's Entra session, never the STS's.
    pub obo_audiences: Vec<String>,
    /// Per audience, where the workload reaches its API from the jail (`audiences[].egress`);
    /// `GET /v1/me` returns the union over the claim's audiences (ADR-0020).
    pub egress: BTreeMap<String, Vec<Endpoint>>,
    /// Per audience, the egress proxy's rules (`audiences[].rules`, ADR-0025); `GET /v1/me`
    /// returns one route per audience and endpoint of the claim, carrying them.
    pub rules: BTreeMap<String, Vec<EndpointRule>>,
    /// ADR-0053: for an audience scoped to namespaces (`audiences[].namespaces`), its rules per
    /// namespace. An audience in this map is usable only from a namespace it lists, with that
    /// namespace's rules; one absent from it is unscoped and uses `rules`/`inject` as before.
    pub scopes: BTreeMap<String, BTreeMap<String, Vec<EndpointRule>>>,
    /// Per audience, the PEM of the CA the egress proxy trusts for its endpoints
    /// (`audiences[].ca_file`, ADR-0025 amended); absent, the Mozilla roots. Public material,
    /// validated at start, carried on the route.
    pub cas: BTreeMap<String, String>,
    /// The audiences set `key_exchange: hybrid-only` (`audiences[].key_exchange`, roadmap 19
    /// register row K-2): their routes carry it, so the egress proxy offers X25519MLKEM768 alone
    /// to their endpoints. Every other audience of the file, and every bundle-defined one, is
    /// `hybrid-first`.
    pub key_exchanges: BTreeMap<String, mediatore_proto::tls::KeyExchange>,
    /// The audiences declared `via: none` (ADR-0025 decision 8): their routes carry
    /// `credential: none` and `POST /v1/token` refuses them.
    pub no_credential: std::collections::BTreeSet<String>,
    /// The audiences declared `via: secret` (ADR-0032): the operator's credential, read from
    /// the mounted Secret at start, handed to the proxy by `POST /v1/token` with the header
    /// it goes in. Prints redacted; never written anywhere.
    pub secrets: BTreeMap<String, AudienceSecret>,
    /// The audiences served from the caller's own credential, delegated with the claim
    /// (`via: delegated`, ADR-0035): the header it goes in and what travels beside it.
    pub delegated: BTreeMap<String, DelegatedAudience>,
    /// Per registry host (as the API reaches it), the operator's pull credential
    /// (`registries[]`); `GET /v1/me` hands the guest the one its claim's image names
    /// (ADR-0022).
    pub registries: BTreeMap<String, RegistryCredential>,
    /// Per audience of `role: registry` (ADR-0063 decision 2), the registries it serves by the name an image
    /// reference carries: its routes are pull-only (decision 5), and a claim's image must be on a registry one of the
    /// claim's audiences in this map serves, or the claim is refused `registry_not_granted`. `None` in an environment
    /// without gateways, which pulls as it always did (decision 4).
    pub registry_audiences: Option<BTreeMap<String, std::collections::BTreeSet<String>>>,
    /// The verified bundles and the `policy.egress` switch (ADR-0030): a claim's direct
    /// egress joins its allowlist in `enforce`. `None` without a `policy` section, or under
    /// `dev_mode`, where no bundle is read: the audience endpoints alone.
    pub policy_egress: Option<PolicyEgress>,
    /// `AgentSandbox` resources through the Kubernetes API (ADR-0008); `None` under
    /// `dev_mode`, where the store and the dev binder stand in. Absent outside `dev_mode`,
    /// the claim endpoints fail closed with `501`.
    pub sandboxes: Option<Arc<dyn SandboxFrontDoor>>,
    /// Where `POST /v1/claims` may create sandboxes, and who may reach them (ADR-0046); the
    /// pool must live in the resolved namespace.
    pub namespaces: Namespaces,
    /// `sandboxes.max_ttl_seconds` (ADR-0008 decision 9, amended 2026-11-26): the longest
    /// lifetime `POST /v1/claims` admits, with or without a policy
    /// (`mediatore_proto::DEFAULT_MAX_TTL_SECONDS`, one day, unless configured). Above it the
    /// answer is `400 ttl_exceeds_maximum` and nothing is created or parked.
    pub max_ttl_seconds: u32,
    /// Seals refresh material before it reaches the store (ADR-0012 decision 3); `None`
    /// until `store.sealing` is configured. Roadmap 04 brings its first caller.
    pub sealer: Option<Arc<dyn Sealer>>,
    /// Per-claim limit on `POST /v1/token` (ADR-0013 decision 5).
    pub limiter: Limiter,
    /// Accept a peer-identity header instead of mTLS. Never in production.
    pub dev_mode: bool,
    /// The environment's egress gateways in the broker's order (`gateways`, ADR-0028
    /// decision 6), handed to every guest on `GET /v1/me`.
    pub gateways: Vec<Endpoint>,
    /// The audiences declared `inject: gateway` (ADR-0040): per audience, the routes the
    /// gateway places, one per exact upstream authority, with the rules it enforces and the
    /// header names it writes (`AudienceConfig::inject_routes()`). An audience in this map has
    /// its credential placed at the gateway: `POST /v1/token` refuses it (`placed_at_gateway`),
    /// its routes on `GET /v1/me` say `credential: gateway`, and the gateway asks for it on
    /// `POST /v1/gateway/claims/{uid}/credential`. Empty: every audience is placed in the proxy.
    pub inject: BTreeMap<String, Vec<InjectRoute>>,
    /// `gateway_inject_port` (ADR-0040 decision 7): the port of the gateways' inject listener,
    /// carried on every route of a gateway-placed audience on `GET /v1/me`.
    pub inject_port: Option<u16>,
    /// ADR-0055: under `policy.audience_definitions.mode: bundles`, the audience catalog and its
    /// credentials, which then serve in place of the per-audience maps above (empty in that
    /// mode). `None` under `config` and `shadow`: the maps serve. Read through
    /// [`AppState::view`], never directly.
    pub audience_catalog: Option<AudienceCatalogSource>,
    /// A workload's output at the broker (ADR-0045 decisions 4 and 11): the cap of each claim's
    /// ring when `logs.enabled`, `None` when it is not. `None` fails closed: `POST /v1/me/logs`
    /// and `GET /v1/claims/{name}/logs` answer `501`, and a claim with `workload.logs: true` is
    /// refused at creation.
    pub logs: Option<LogLimits>,
    /// Two batches per second per claim on `POST /v1/me/logs` (ADR-0045 decision 4, amended
    /// 2026-11-20: `Limiter::per_second(2)`), so a workload cannot turn the broker into a
    /// write amplifier; `429` with `Retry-After` beyond it.
    pub log_limiter: Limiter,
    /// What wakes the followers of a claim's output when a batch for it is stored (ADR-0045
    /// decision 9, amended 2026-11-20). Starts empty: [`LogWakes::default`].
    pub log_wakes: LogWakes,
    /// What one caller can make this replica do (ADR-0100): a bucket per node on the node
    /// routes, a bucket per subject on `POST /v1/claims`, the follower caps, and the line a
    /// refused token request leaves. [`Load::default`] holds the shipped bounds.
    pub load: Load,
    /// `logs.max_total_bytes` (ADR-0045 decision 4, amended 2026-12-11): every claim's stored
    /// output together; past it `POST /v1/me/logs` answers `429 log_storage_full`.
    pub log_budget: LogBudget,
    /// `accept_shared_gateway_authorizer` (ADR-0103 decision 1): while gateways move to an
    /// authorizer identity each, the gateway routes also answer the shared
    /// `spiffe://<td>/gateway/authorizer`, each ask a `warn` line, and a batch under it names
    /// its gateway in its body. `false` everywhere but an environment in the middle of moving
    /// its gateways' entries.
    pub accept_shared_gateway_authorizer: bool,
    /// Tripwires (ADR-0069, ADR-0070): the mode, what each class does, the limiter of
    /// `POST /v1/me/trip` and the two bounded tables. [`Tripwires::default`] is `off` with
    /// every class at `report`: the trip route answers `501` and `GET /v1/me` carries no traps.
    pub tripwires: Tripwires,
    /// Telemetry export (ADR-0086): the request spans and RED metrics of both routers and the
    /// trip signals of ADR-0069 decision 11. [`Telemetry::disabled`] (no `telemetry` section)
    /// exports nothing and adds no layer.
    pub telemetry: Telemetry,
}

impl AppState {
    /// ADR-0053 decision 4: may a claim in `namespace` use `audience`? An unscoped audience is usable
    /// from every namespace; a scoped one only from a namespace it lists. Whether the audience exists
    /// is a separate question (`audiences`).
    #[must_use]
    pub fn scope_allows(&self, audience: &str, namespace: &str) -> bool {
        self.scopes
            .get(audience)
            .is_none_or(|per| per.contains_key(namespace))
    }

    /// The rules the proxy applies to `audience` for a claim in `namespace`: the namespace's own
    /// for a scoped audience, the audience's for an unscoped one.
    #[must_use]
    pub fn rules_in(&self, audience: &str, namespace: &str) -> Vec<EndpointRule> {
        match self.scopes.get(audience) {
            Some(per) => per.get(namespace).cloned().unwrap_or_default(),
            None => self.rules.get(audience).cloned().unwrap_or_default(),
        }
    }
}

/// ADR-0055: under the catalog, `503 audiences_not_synced` until the platform namespace and
/// `namespace` have completed their first list. A broker just started has not read every
/// definition yet, and "unknown audience" then would be wrong, and for a guest's routes lasting.
fn audiences_ready(st: &AppState, namespace: &str) -> Result<(), ApiError> {
    match &st.audience_catalog {
        Some(c) if !c.live.ready_for(namespace) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audiences_not_synced",
            Some("the broker has not read every audience definition yet; retry".to_owned()),
        )),
        _ => Ok(()),
    }
}

/// Whether `policy.audiences` is `enforce` and there is a `policy` section to enforce
/// (ADR-0053 decision 9).
fn enforcing(st: &AppState) -> Option<&PolicyEgress> {
    st.policy_egress
        .as_ref()
        .filter(|pe| pe.audiences == mediatore_claims::policy::EgressMode::Enforce)
}

/// ADR-0053 decision 10: what `POST /v1/claims` requires under `policy.audiences: enforce`, after the
/// namespace check of ADR-0046. Returns the policy's `uid` to record (the dev path writes the record
/// itself; the reconciler records it for a sandbox), `None` when nothing is enforced.
///
/// - the claim names a policy (`400 policy_required`);
/// - every policy source of the namespace has completed its first list, or `503 policy_not_synced`
///   and nothing is created: "no bundle yet" is never read as "no policy";
/// - the policy resolves to a verified, unexpired bundle in the namespace's sources (ADR-0054;
///   `400 unknown_policy`, the same answer for a name nowhere, outside them or held twice);
/// - the bundle grants every audience asked for, in a way the ceiling leaves usable (`400
///   unknown_audience`, the same answer as an audience that does not exist);
/// - `ttl_seconds` fits the bundle's lease (`400 ttl_exceeds_policy`).
fn admit_under_policy(
    st: &AppState,
    req: &ClaimRequest,
    namespace: &str,
) -> Result<Option<String>, ApiError> {
    let Some(pe) = enforcing(st) else {
        return Ok(None);
    };
    let Some(name) = req.policy_ref.as_deref() else {
        return Err(ApiError::bad_request(
            "policy_required",
            "name the policy this sandbox is under (policy_ref)",
        ));
    };
    // In the namespace's sources alone (ADR-0054): a grant comes only from a policy this
    // namespace draws from. One answer whether the name is nowhere, outside the sources or
    // held twice. A source of this namespace not yet listed on this replica is `503` and
    // nothing is created: "no bundle yet" is never read as "no policy". Another namespace's
    // unread source does not hold this one (ADR-0054 decision 4).
    let bundle = match pe
        .bundles
        .resolve(&pe.sources, namespace, name, Timestamp::now())
    {
        mediatore_claims::policy::Resolution::Found(bundle) => bundle,
        mediatore_claims::policy::Resolution::NotRead => {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "policy_not_synced",
                Some("the policy bundles have not all been read yet; try again shortly".to_owned()),
            ));
        }
        mediatore_claims::policy::Resolution::NotFound
        | mediatore_claims::policy::Resolution::Ambiguous => {
            return Err(ApiError::bad_request("unknown_policy", name.to_owned()));
        }
    };
    if let Some(bad) = req
        .audiences
        .iter()
        .find(|a| effective_in(st, namespace, a, Some(&bundle)).is_none())
    {
        tracing::info!(%namespace, policy = name, audience = %bad, "claim refused: the policy does not grant the audience (ADR-0053)");
        return Err(ApiError::bad_request("unknown_audience", bad.clone()));
    }
    if i64::from(req.ttl_seconds) > i64::from(bundle.content.lease.max_duration_seconds) {
        tracing::info!(%namespace, policy = name, "claim refused: ttl above the policy's lease (ADR-0053)");
        return Err(ApiError::bad_request(
            "ttl_exceeds_policy",
            "ttl_seconds is above the policy's lease",
        ));
    }
    Ok(Some(bundle.content.policy.uid.clone()))
}

/// The broker's own ceiling on a claim's lifetime (`sandboxes.max_ttl_seconds`; ADR-0008
/// decision 9, amended 2026-11-26): `400 ttl_exceeds_maximum` for a `ttl_seconds` above it,
/// whether or not the claim names a policy. A policy's lease ([`admit_under_policy`]) only
/// narrows it, so the effective bound is the smaller of the two. Asked at creation and only
/// then: a claim already bound under a higher ceiling is not released when the key is lowered,
/// it runs to the TTL it was admitted with. The detail names the ceiling, which is
/// configuration, so the caller knows what would fit.
fn refuse_above_maximum(
    st: &AppState,
    req: &ClaimRequest,
    namespace: &str,
) -> Result<(), ApiError> {
    if req.ttl_seconds <= st.max_ttl_seconds {
        return Ok(());
    }
    tracing::info!(%namespace, ttl_seconds = req.ttl_seconds, max_ttl_seconds = st.max_ttl_seconds, "claim refused: ttl above the broker's maximum (sandboxes.max_ttl_seconds)");
    Err(ApiError::bad_request(
        "ttl_exceeds_maximum",
        format!(
            "ttl_seconds is above the broker's maximum of {} seconds",
            st.max_ttl_seconds
        ),
    ))
}

/// What a claim in `namespace` may do with `audience` (ADR-0053 decisions 4, 5 and 11): `None`
/// when it may not use it. Without `enforce` that is the namespace's scope (phase 1); under
/// `enforce` it is also the bundle's grant, bounded by the audience's own `rules` (the ceiling),
/// and `bundle` is the claim's verified bundle, `None` when it has none or it is unusable now.
fn effective_in(
    st: &AppState,
    namespace: &str,
    audience: &str,
    bundle: Option<&mediatore_policy::BundlePayload>,
) -> Option<mediatore_claims::policy::EffectiveAudience> {
    let v = st.view(namespace);
    if !v.scope_allows(audience) {
        return None;
    }
    let egress = v.egress(audience);
    // ADR-0055 decision 6: a catalog definition's `maxTtlSeconds` caps every credential.
    let max_ttl = v.max_ttl(audience);
    if enforcing(st).is_none() {
        return Some(mediatore_claims::policy::EffectiveAudience {
            rules: v.rules_in(audience),
            egress: egress.to_vec(),
            ttl_cap: max_ttl,
        });
    }
    let bundle = bundle?;
    // ADR-0055 decision 3: a team audience is granted only by a policy of its own namespace,
    // never by one reached through `policy.sources`.
    if let Some(home) = v.team_namespace(audience)
        && bundle.content.policy.namespace != home
    {
        return None;
    }
    let grant = bundle
        .content
        .audiences
        .iter()
        .find(|g| g.name == audience)?;
    let mut eff = mediatore_claims::policy::effective_grant(
        v.ceiling(audience),
        v.file_grant(audience),
        egress,
        grant,
    )?;
    eff.ttl_cap = match (eff.ttl_cap, max_ttl) {
        (Some(g), Some(m)) => Some(g.min(m)),
        (g, m) => g.or(m),
    };
    Some(eff)
}

/// The claim's current verified bundle (ADR-0053 decision 12): found by the policy `uid` the
/// record holds, never the version it was created under; `None` for a claim with no policy, for
/// a bundle that is missing, expired or no longer verified, and for one signed for a namespace
/// outside the record's policy sources ([`claims_bundle`], ADR-0054 decision 6).
fn claim_bundle(st: &AppState, rec: &ClaimRecord) -> Option<Arc<mediatore_policy::BundlePayload>> {
    let pe = enforcing(st)?;
    claims_bundle(pe, rec)
}

/// What the claim may do with `audience` now: [`effective_in`] on its own namespace and its
/// current bundle.
fn effective(
    st: &AppState,
    rec: &ClaimRecord,
    audience: &str,
) -> Option<mediatore_claims::policy::EffectiveAudience> {
    effective_in(
        st,
        &rec.namespace,
        audience,
        claim_bundle(st, rec).as_deref(),
    )
}

/// The audiences a claim may use now: the ones it names that its namespace lists and, under
/// `enforce`, its bundle grants (ADR-0053 decisions 4 and 12). Every mint, route and allowlist
/// for a claim reads this, never `rec.audiences` directly.
fn claim_audiences<'a>(st: &'a AppState, rec: &'a ClaimRecord) -> impl Iterator<Item = &'a String> {
    let bundle = claim_bundle(st, rec);
    rec.audiences
        .iter()
        .filter(move |a| effective_in(st, &rec.namespace, a, bundle.as_deref()).is_some())
}

/// Which namespaces the user API serves and who may use each (ADR-0046 decisions 3 to 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Namespaces {
    /// Today's form: `sandboxes.namespace` only; every caller who passed the issuer gate may
    /// claim here.
    Single(String),
    /// `sandboxes.namespaces`: namespace -> the groups (any-of, exact) and the issuers whose
    /// tokens they are read from (ADR-0074). With the map set there is no default namespace.
    Map(BTreeMap<String, NamespaceGrant>),
    /// `sandboxes.source: objects` (ADR-0121): the same map, from the `SandboxNamespace`s as
    /// they are when asked.
    Live(Arc<mediatore_claims::teams::LiveTeams>),
}

/// One entry of the namespace map (ADR-0046 decision 3, ADR-0074 decision 1): a token
/// qualifies when its issuer is one of `issuers` and its groups intersect `groups`. There is
/// no form without issuers, so no caller can match groups without saying where they came
/// from; the configuration fills in the one issuer when it is the only one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceGrant {
    /// Groups of which a caller must hold at least one, matched exactly.
    pub groups: Vec<String>,
    /// The issuers (`issuers[].url`, byte for byte) whose tokens `groups` are read from.
    pub issuers: Vec<String>,
}

/// Why a namespace was refused. One rendering per variant, so the response carries nothing
/// that separates an unlisted namespace from an unqualified one (ADR-0046 decision 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsDenied {
    /// A map is set and the request named no namespace: `400 namespace_required`.
    Required,
    /// Not an RFC 1123 label: `400 invalid_namespace`.
    Invalid,
    /// Create only: unlisted or unqualified, carrying the value the caller sent: `403`.
    Forbidden(String),
    /// Get and delete only: unlisted or unqualified, the answer for "no such sandbox": `404`.
    NotFound,
    /// The teams have not been listed on this replica yet: `503`, whatever was asked, so it
    /// says nothing of the namespace.
    NotRead,
}

impl NsDenied {
    /// The `4xx` answer.
    fn into_error(self) -> ApiError {
        match self {
            Self::Required => ApiError::bad_request(
                error_code::NAMESPACE_REQUIRED,
                "this broker needs a namespace; send `namespace`",
            ),
            Self::Invalid => ApiError::bad_request(
                error_code::INVALID_NAMESPACE,
                "namespace must be a lowercase RFC 1123 label",
            ),
            Self::Forbidden(ns) => ApiError::forbidden(format!(
                "not permitted to create sandboxes in namespace {ns}"
            )),
            Self::NotFound => no_such_sandbox(),
            Self::NotRead => teams_not_read(),
        }
    }
}

/// ADR-0121 decision 4: "not read yet" is never answered as "no such namespace".
fn teams_not_read() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "namespaces_not_synced",
        Some("the broker has not read which namespaces are open yet; retry".to_owned()),
    )
}

impl Namespaces {
    /// Whether the teams still have to be listed.
    fn unread(&self) -> bool {
        matches!(self, Self::Live(t) if !t.snapshot().listed())
    }

    /// Whether `namespace` is still served for tokens of `issuer`: always in the single form.
    fn serves(&self, namespace: &str, issuer: &str) -> bool {
        let lists = |issuers: &[String]| issuers.iter().any(|i| i == issuer);
        match self {
            Self::Single(_) => true,
            Self::Map(m) => m.get(namespace).is_some_and(|g| lists(&g.issuers)),
            Self::Live(t) => t
                .snapshot()
                .get(namespace)
                .is_some_and(|t| lists(&t.issuers)),
        }
    }

    /// The namespace a create targets (decision 4). A malformed name is refused first, from
    /// the string alone.
    ///
    /// `issuer` is the one the caller's token was validated as: an entry's groups are read
    /// only from the issuers it lists (ADR-0074), and a token of another issuer gets the
    /// answer of a caller who holds none of them.
    ///
    /// # Errors
    /// [`NsDenied`] when the name is malformed, missing with a map, unlisted, or the token's
    /// issuer and groups do not qualify for the namespace.
    pub fn resolve_for_create(
        &self,
        requested: Option<&str>,
        issuer: &str,
        groups: &[String],
    ) -> Result<String, NsDenied> {
        if let Some(r) = requested
            && !mediatore_proto::is_dns_label(r)
        {
            return Err(NsDenied::Invalid);
        }
        match (self, requested) {
            (Self::Single(ns), None) => Ok(ns.clone()),
            (Self::Single(ns), Some(r)) if r == ns => Ok(ns.clone()),
            (Self::Single(_), Some(r)) => Err(NsDenied::Forbidden(r.to_owned())),
            (Self::Map(_) | Self::Live(_), None) => Err(NsDenied::Required),
            (Self::Live(_), Some(_)) if self.unread() => Err(NsDenied::NotRead),
            (Self::Map(_) | Self::Live(_), Some(r)) => {
                if self.matched_group(r, issuer, groups).is_some() {
                    Ok(r.to_owned())
                } else {
                    Err(NsDenied::Forbidden(r.to_owned()))
                }
            }
        }
    }

    /// The namespace an existing claim is looked up in (decision 5): the same resolution, but
    /// unlisted and unqualified are both [`NsDenied::NotFound`].
    ///
    /// # Errors
    /// [`NsDenied`] as for a create, with `NotFound` in place of `Forbidden`.
    pub fn authorise_existing(
        &self,
        requested: Option<&str>,
        issuer: &str,
        groups: &[String],
    ) -> Result<String, NsDenied> {
        self.resolve_for_create(requested, issuer, groups)
            .map_err(|d| match d {
                NsDenied::Forbidden(_) => NsDenied::NotFound,
                other => other,
            })
    }

    /// The listed group of `namespace` the caller holds, for the audit line: a configuration
    /// value, never the caller's group list. `None` when unlisted or unqualified, when the
    /// token's `issuer` is not one the entry lists (ADR-0074), and for the single form, which
    /// has no listed group.
    #[must_use]
    pub fn matched_group(
        &self,
        namespace: &str,
        issuer: &str,
        groups: &[String],
    ) -> Option<String> {
        let matched = |listed: &[String], issuers: &[String]| {
            if !issuers.iter().any(|i| i == issuer) {
                return None;
            }
            listed
                .iter()
                .find(|l| mediatore_entra::groups_intersect(groups, std::slice::from_ref(l)))
                .cloned()
        };
        match self {
            Self::Single(_) => None,
            Self::Map(m) => {
                let grant = m.get(namespace)?;
                matched(&grant.groups, &grant.issuers)
            }
            Self::Live(teams) => {
                let now = teams.snapshot();
                let team = now.get(namespace)?;
                matched(&team.groups, &team.issuers)
            }
        }
    }
}

/// The per-claim gate on `POST /v1/token`: a token bucket (`per_minute` issues a minute,
/// the same number as the burst) and a lock that serialises the upstream refresh, since
/// the issuer rotates the refresh token and two concurrent issues must not both spend
/// the same one. In process memory, per replica.
pub struct Limiter {
    /// The bucket's capacity, also the burst.
    cap: u32,
    /// Seconds in which the bucket refills from empty to `cap`.
    period_secs: f64,
    buckets: std::sync::Mutex<Pruned<(f64, std::time::Instant)>>,
    locks: std::sync::Mutex<Pruned<Arc<tokio::sync::Mutex<()>>>>,
    /// When each claim's session last passed its check upstream (ADR-0099 decision 1): a
    /// success only, never a failure.
    checked: std::sync::Mutex<Pruned<std::time::Instant>>,
    /// How long a success stands in for the next `secret` or `delegated` issue:
    /// [`SESSION_VERDICT_WINDOW`], and in a test what [`Limiter::with_verdict_window`] sets.
    verdict_window: std::time::Duration,
}

/// How long a session check that passed stands in for the next `secret` or `delegated` issue
/// of the same claim on this replica (ADR-0099 decision 1). Fixed, not configuration: the
/// revocation bound the ADR states is the proxy's hold time plus this.
pub const SESSION_VERDICT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// A per-claim table and when it was last pruned, under one mutex.
struct Pruned<V> {
    map: HashMap<Uuid, V>,
    last_pruned: std::time::Instant,
}

impl<V> Pruned<V> {
    fn new(now: std::time::Instant) -> Self {
        Self {
            map: HashMap::new(),
            last_pruned: now,
        }
    }

    /// Whether to prune now: past [`BUCKET_PRUNE_AT`] entries and [`BUCKET_PRUNE_EVERY`] since
    /// the last prune, which it records. A table that stays over the threshold after a prune
    /// (every entry still live) is then walked once an interval, not on every call.
    fn prune_due(&mut self, now: std::time::Instant) -> bool {
        if self.map.len() <= BUCKET_PRUNE_AT
            || now.saturating_duration_since(self.last_pruned) < BUCKET_PRUNE_EVERY
        {
            return false;
        }
        self.last_pruned = now;
        true
    }
}

/// Buckets idle this long are dropped when the table is pruned.
const BUCKET_IDLE: std::time::Duration = std::time::Duration::from_secs(600);
/// Prune the table past this many claims.
const BUCKET_PRUNE_AT: usize = 4096;
/// The least time between two prunes of one table.
const BUCKET_PRUNE_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

impl Limiter {
    /// `per_minute` issues a minute per claim (at least 1).
    #[must_use]
    pub fn new(per_minute: u32) -> Self {
        Self::with_period(per_minute, 60.0)
    }

    /// `per_second` calls a second per claim (at least 1), the burst the same: the shape of
    /// the batch limit of ADR-0045 decision 4 (two a second since the amendment of 2026-11-20).
    #[must_use]
    pub fn per_second(per_second: u32) -> Self {
        Self::with_period(per_second, 1.0)
    }

    /// `per_second` calls a second sustained (at least 1), and a burst of `burst` (at least
    /// `per_second`): a bucket of `burst` refilled at `per_second` (ADR-0100 decision 3).
    #[must_use]
    pub fn with_burst(per_second: u32, burst: u32) -> Self {
        let rate = per_second.max(1);
        let burst = burst.max(rate);
        Self::with_period(burst, f64::from(burst) / f64::from(rate))
    }

    fn with_period(cap: u32, period_secs: f64) -> Self {
        let now = std::time::Instant::now();
        Self {
            cap: cap.max(1),
            period_secs,
            buckets: std::sync::Mutex::new(Pruned::new(now)),
            locks: std::sync::Mutex::new(Pruned::new(now)),
            checked: std::sync::Mutex::new(Pruned::new(now)),
            verdict_window: SESSION_VERDICT_WINDOW,
        }
    }

    /// The same limiter with another window for a passed session check. For tests, which
    /// cannot wait a minute; the broker always runs with [`SESSION_VERDICT_WINDOW`].
    #[must_use]
    pub fn with_verdict_window(mut self, window: std::time::Duration) -> Self {
        self.verdict_window = window;
        self
    }

    /// Whether `claim_uid`'s session passed its check upstream within the window (ADR-0099
    /// decision 1).
    #[must_use]
    pub fn session_checked_recently(&self, claim_uid: Uuid) -> bool {
        self.session_checked_recently_at(claim_uid, std::time::Instant::now())
    }

    fn session_checked_recently_at(&self, claim_uid: Uuid, now: std::time::Instant) -> bool {
        let checked = self
            .checked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        checked
            .map
            .get(&claim_uid)
            .is_some_and(|at| now.saturating_duration_since(*at) < self.verdict_window)
    }

    /// Record that `claim_uid`'s session passed its check upstream now. Called on a success
    /// only: a refusal or an outage records nothing, so the next issue asks again.
    pub fn session_checked(&self, claim_uid: Uuid) {
        self.session_checked_at(claim_uid, std::time::Instant::now());
    }

    fn session_checked_at(&self, claim_uid: Uuid, now: std::time::Instant) {
        let window = self.verdict_window;
        let mut checked = self
            .checked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if checked.prune_due(now) {
            checked
                .map
                .retain(|_, at| now.saturating_duration_since(*at) < window);
        }
        checked.map.insert(claim_uid, now);
    }

    /// Forget a claim's passed check: the claim was released, or its check failed.
    pub fn session_unchecked(&self, claim_uid: Uuid) {
        self.checked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .remove(&claim_uid);
    }

    /// The lock a refresh for `claim_uid` runs under.
    pub fn refresh_lock(&self, claim_uid: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        self.refresh_lock_at(claim_uid, std::time::Instant::now())
    }

    /// [`Self::refresh_lock`] at `now`, which only the prune reads.
    fn refresh_lock_at(
        &self,
        claim_uid: Uuid,
        now: std::time::Instant,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if locks.prune_due(now) {
            locks.map.retain(|_, l| Arc::strong_count(l) > 1);
        }
        locks.map.entry(claim_uid).or_default().clone()
    }

    /// Spend one issue for `claim_uid` if the bucket has it.
    pub fn allow(&self, claim_uid: Uuid) -> bool {
        self.allow_at(claim_uid, std::time::Instant::now())
    }

    /// [`Self::allow`] at `now`.
    fn allow_at(&self, claim_uid: Uuid, now: std::time::Instant) -> bool {
        let cap = f64::from(self.cap);
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if buckets.prune_due(now) {
            buckets
                .map
                .retain(|_, (_, last)| now.saturating_duration_since(*last) < BUCKET_IDLE);
        }
        let (tokens, last) = buckets.map.entry(claim_uid).or_insert((cap, now));
        let refill = now.saturating_duration_since(*last).as_secs_f64() / self.period_secs * cap;
        *tokens = (*tokens + refill).min(cap);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The bound on every claim's stored output together, `logs.max_total_bytes` (ADR-0045
/// decision 4, amended 2026-12-11). The total is read from the store, so every replica sees
/// the same one; between reads a replica adds what it took itself, and reads again at most
/// every [`LOG_TOTAL_REFRESH`]. A batch that would pass the bound is refused only on a total
/// read no longer ago than [`LOG_TOTAL_RECHECK`], so a ring trimmed or swept since the last
/// read is seen before the refusal. Several replicas may each take up to one refresh
/// interval's worth of batches over the bound before they read it; at two batches a second
/// per claim that excess is small and bounded.
pub struct LogBudget {
    max_total_bytes: u64,
    /// The last total read, plus what this replica took since, and when it was read.
    seen: std::sync::Mutex<Option<(u64, std::time::Instant)>>,
}

/// Longest a replica goes between two reads of the stored total while it admits batches.
pub const LOG_TOTAL_REFRESH: std::time::Duration = std::time::Duration::from_secs(10);
/// A refusal stands on a total read at most this long ago; older, the total is read again.
pub const LOG_TOTAL_RECHECK: std::time::Duration = std::time::Duration::from_secs(1);

impl Default for LogBudget {
    /// The default bound, [`mediatore_proto::DEFAULT_LOG_MAX_TOTAL_BYTES`].
    fn default() -> Self {
        Self::new(mediatore_proto::DEFAULT_LOG_MAX_TOTAL_BYTES)
    }
}

impl LogBudget {
    /// A budget of `max_total_bytes` over every claim's stored output.
    #[must_use]
    pub fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total_bytes,
            seen: std::sync::Mutex::new(None),
        }
    }

    /// Whether `bytes` more may be stored, counting them taken when they may. A store that
    /// cannot say its total fails the call: nothing is taken on a total nobody read.
    ///
    /// # Errors
    /// The store's, from reading the total.
    pub async fn admit(&self, store: &dyn ClaimStore, bytes: u64) -> Result<bool, StoreError> {
        self.admit_at(store, bytes, std::time::Instant::now()).await
    }

    async fn admit_at(
        &self,
        store: &dyn ClaimStore,
        bytes: u64,
        now: std::time::Instant,
    ) -> Result<bool, StoreError> {
        let cached = *self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (total, read_at) = match cached {
            Some((total, at)) if now.saturating_duration_since(at) < LOG_TOTAL_REFRESH => {
                (total, at)
            }
            _ => (store.logs_total_bytes().await?, now),
        };
        let (total, read_at) = if total.saturating_add(bytes) > self.max_total_bytes
            && now.saturating_duration_since(read_at) >= LOG_TOTAL_RECHECK
        {
            (store.logs_total_bytes().await?, now)
        } else {
            (total, read_at)
        };
        let admitted = total.saturating_add(bytes) <= self.max_total_bytes;
        let kept = if admitted {
            total.saturating_add(bytes)
        } else {
            total
        };
        *self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((kept, read_at));
        Ok(admitted)
    }
}

/// What wakes the followers of `GET /v1/claims/{name}/logs?follow=true` (ADR-0045 decision 9,
/// amended 2026-11-20): for each claim that has a follower on this replica, a counter that
/// `POST /v1/me/logs` moves once the store has accepted a batch. A follower that sees it move
/// reads the store from its cursor, as it does at every poll; nothing but "read now" travels
/// here, never a record.
///
/// Bounded by the followers, not by the claims: an entry is made by the first follower of a
/// claim ([`LogWakes::follow`]) and removed when the last one goes ([`LogWake`]'s drop), and
/// a batch for a claim nobody follows on this replica makes none. In process memory, per
/// replica: a follower on the replica that did not take the write is served by its poll.
///
/// It also ends them: at shutdown ([`LogWakes::close`]) every follower on this replica sends
/// its end line (`client`, which a reader takes as "connect again") and its stream closes, so a
/// restart is not held for its grace period by streams that would never end on their own
/// (ADR-0045 decision 9, amended 2026-12-04).
pub struct LogWakes {
    claims: std::sync::Mutex<HashMap<Uuid, tokio::sync::watch::Sender<u64>>>,
    /// `true` once the broker is shutting down; never set back.
    closing: tokio::sync::watch::Sender<bool>,
}

impl Default for LogWakes {
    fn default() -> Self {
        Self {
            claims: std::sync::Mutex::default(),
            closing: tokio::sync::watch::channel(false).0,
        }
    }
}

impl LogWakes {
    /// The broker is shutting down: every follower, now and later, ends its stream.
    pub fn close(&self) {
        self.closing.send_replace(true);
    }

    /// Whether [`Self::close`] was called.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        *self.closing.borrow()
    }

    /// Wait until [`Self::close`] is called; at once if it was.
    pub async fn closed(&self) {
        let mut closing = self.closing.subscribe();
        // The sender lives as long as `self`, so the wait cannot fail while it is borrowed.
        let _ = closing.wait_for(|c| *c).await;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, tokio::sync::watch::Sender<u64>>> {
        self.claims
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A follower's hold on the wake of `claim_uid`, made if this is the claim's first
    /// follower. Only a wake after this call is seen.
    #[must_use]
    pub fn follow(&self, claim_uid: Uuid) -> LogWake<'_> {
        let counter = self
            .lock()
            .entry(claim_uid)
            .or_insert_with(|| tokio::sync::watch::channel(0).0)
            .subscribe();
        LogWake {
            table: self,
            claim_uid,
            counter,
        }
    }

    /// A batch for `claim_uid` was stored: wake its followers, if it has any here. Wakes are
    /// counted, not queued: however many arrive while a follower reads, it reads once more.
    pub fn wake(&self, claim_uid: Uuid) {
        let claims = self.lock();
        if let Some(sender) = claims.get(&claim_uid) {
            sender.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// How many claims have a follower on this replica: the size of the table.
    #[must_use]
    pub fn followed(&self) -> usize {
        self.lock().len()
    }
}

/// One follower's hold on its claim's wake ([`LogWakes::follow`]). Dropped, it takes the
/// claim out of the table when no other follower holds it.
pub struct LogWake<'a> {
    table: &'a LogWakes,
    claim_uid: Uuid,
    counter: tokio::sync::watch::Receiver<u64>,
}

impl LogWake<'_> {
    /// Forget the wakes so far. Called before a read of the store: a batch stored while the
    /// read is in flight moves the counter again, so the next [`Self::woken`] returns at once
    /// and the wake is not lost between the read and the wait.
    pub fn mark_seen(&mut self) {
        drop(self.counter.borrow_and_update());
    }

    /// Wait until a batch was stored since [`Self::mark_seen`] (or since the last return of
    /// this). Never returns when the table is gone: the caller's poll is what is left.
    pub async fn woken(&mut self) {
        if self.counter.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for LogWake<'_> {
    fn drop(&mut self) {
        let mut claims = self.table.lock();
        // This follower's receiver still counts: one means no other.
        if claims
            .get(&self.claim_uid)
            .is_some_and(|sender| sender.receiver_count() <= 1)
        {
            claims.remove(&self.claim_uid);
        }
    }
}

/// Shared handle.
pub type Shared = Arc<AppState>;

/// Error type that renders as `{ "error": ..., "detail": ... }`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: ErrorBody,
}

impl ApiError {
    fn new(status: StatusCode, error: &str, detail: impl Into<Option<String>>) -> Self {
        Self {
            status,
            body: ErrorBody {
                error: error.to_owned(),
                detail: detail.into(),
            },
        }
    }
    fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            Some(detail.into()),
        )
    }
    fn forbidden(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "forbidden", Some(detail.into()))
    }
    fn bad_request(error: &str, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error, Some(detail.into()))
    }
    fn not_implemented(what: &str) -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            "not_implemented",
            Some(what.to_owned()),
        )
    }
    fn internal(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            Some(detail.into()),
        )
    }
    fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", Some(detail.into()))
    }
    /// The store could not be read: never a stale or partial success (ADR-0045 decision 7).
    fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            Some(detail.into()),
        )
    }
    /// The error code, for a refusal's audit line.
    fn code(&self) -> &str {
        &self.body.error
    }
}

impl From<FrontDoorError> for ApiError {
    fn from(e: FrontDoorError) -> Self {
        match e {
            FrontDoorError::Conflict(d) => Self::new(StatusCode::CONFLICT, "conflict", Some(d)),
            FrontDoorError::Denied(d) => Self::forbidden(d),
            FrontDoorError::Invalid(d) => Self::bad_request("invalid_request", d),
            FrontDoorError::Api(d) => Self::internal(d),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

/// Health for probes: a broker that cannot reach its store is not ready (ADR-0012).
#[utoipa::path(
    get,
    path = "/healthz",
    summary = "Liveness: the broker can reach its store.",
    tag = "probes",
    responses(
        (status = 200, description = "The broker can reach its store.", body = String, content_type = "text/plain"),
        (status = 503, description = "The store is unreachable (`store_unavailable`), or the broker's own SVID is expiring with no update (`not_ready`).", body = ErrorBody),
    )
)]
async fn healthz(State(st): State<Shared>) -> Result<&'static str, ApiError> {
    st.store.ping().await.map_err(|e| {
        tracing::warn!(error = %e, "store unreachable");
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "store_unavailable",
            Some("store unreachable".to_owned()),
        )
    })?;
    Ok("ok")
}

/// Public JWKS for the STS backend.
#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    summary = "The public keys of the STS backend.",
    tag = "probes",
    responses(
        (status = 200, description = "The public keys of the STS backend (a JWK Set).", body = serde_json::Value),
        (status = 501, description = "No STS backend is configured.", body = ErrorBody),
    )
)]
async fn jwks(State(st): State<Shared>) -> Result<Json<serde_json::Value>, ApiError> {
    st.sts
        .as_ref()
        .map(|s| Json(s.jwks().clone()))
        .ok_or_else(|| ApiError::not_implemented("sts backend not configured"))
}

fn bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::unauthorized("missing bearer token"))
}

/// Peer SPIFFE ID from mTLS (or the dev header).
/// The caller's SPIFFE ID. On an mTLS connection it is the verified client certificate's
/// URI SAN, attached by the listener as a [`PeerSpiffeId`] extension; the header is never
/// consulted then. Without one, only a `dev_mode` server reads the header (ADR-0007
/// decision 3); anything else has no peer identity and is refused.
fn peer_spiffe_id(
    st: &AppState,
    peer: Option<&PeerSpiffeId>,
    headers: &HeaderMap,
) -> Result<String, ApiError> {
    if let Some(peer) = peer {
        return Ok(peer.0.clone());
    }
    if st.dev_mode {
        return headers
            .get("x-mediatore-peer-spiffe-id")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .ok_or_else(|| ApiError::unauthorized("no peer identity (dev header missing)"));
    }
    Err(ApiError::unauthorized(
        "no peer identity: not an mTLS connection",
    ))
}

/// The transition switch of the gateway identities, as the handshake and the gateway routes
/// read it: off is the configuration this release is built for. The listeners' ID has no
/// switch any more (ADR-0053 decision 7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GatewaySwitches {
    /// `accept_shared_gateway_authorizer` (ADR-0103 decision 1): the shared authorizer ID too.
    pub shared: bool,
}

/// Who may complete a handshake with the sandbox listener: node and claim identities of
/// this trust domain, parsed by the same rules the handlers apply, and one gateway's
/// authorizer identity, `spiffe://<td>/gateway/authorizer/<name>` (ADR-0103 decision 1,
/// amending ADR-0053 decision 3), and nothing else, not even another broker. The shared
/// `spiffe://<td>/gateway/authorizer` is admitted only while `switches.shared` is on. The
/// listeners' identity, `spiffe://<td>/gateway`, is a name the sandboxes verify and no peer of
/// the broker: it is never admitted (the transition switch of ADR-0053 decision 7 is removed).
/// Which routes each may use is the handlers' business: the authorizer reaches its own routes
/// and nothing a node or a claim reaches.
pub fn sandbox_authorizer(naming: Naming, switches: GatewaySwitches) -> mediatore_tls::Authorizer {
    Arc::new(move |id: &mediatore_tls::SpiffeId| {
        let id = id.to_string();
        naming.node_ek_from(&id).is_some()
            || naming.claim_uid_from(&id).is_some()
            || naming.is_gateway_authorizer(&id)
            || (switches.shared && naming.is_shared_gateway_authorizer(&id))
    })
}

/// ADR-0100 decision 3, ADR-0103 decision 3: a gateway identity's own bucket, far larger than a
/// node's, spent once the identity is accepted and before anything is read. Each gateway's
/// authorizer ID has a bucket sized for one gateway; the shared ID, accepted only under
/// `accept_shared_gateway_authorizer`, is every gateway still on it and keeps the fleet's
/// budget on this replica.
fn gateway_bucket(
    st: &Shared,
    peer: &str,
    route: &'static str,
    gateway: &GatewayPeer,
) -> Result<(), ApiError> {
    let (bucket, per_second, burst) = if gateway.name.is_some() {
        (
            &st.load.gateway,
            load::GATEWAY_CALLS_PER_SECOND,
            load::GATEWAY_BURST,
        )
    } else {
        (
            &st.load.shared_gateway,
            load::SHARED_GATEWAY_CALLS_PER_SECOND,
            load::SHARED_GATEWAY_BURST,
        )
    };
    if bucket.allow(load::key_of(&[peer])) {
        return Ok(());
    }
    tracing::warn!(%peer, gateway = %gateway.label(), route, per_second, burst, "gateway call rate-limited");
    Err(ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        Some("too many calls from the gateway authorizer".to_owned()),
    ))
}

/// A peer the gateway routes answered: the gateway's name when its certificate carries one
/// (ADR-0103 decision 2), `None` under the shared identity, which names no gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GatewayPeer {
    name: Option<String>,
}

impl GatewayPeer {
    /// The name for a line: the certificate's, or `-` under the shared identity.
    fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("-")
    }
}

/// The guard of the gateway routes (ADR-0053 decision 3, ADR-0103 decision 1): the peer must
/// be one gateway's authorizer identity, `spiffe://<td>/gateway/authorizer/<name>`. Anything
/// else, the listeners' `spiffe://<td>/gateway` included, is `403 forbidden`, and the caller
/// runs this before it parses or looks up the claim, so a refusal says nothing about whether a
/// claim exists. With `accept_shared_gateway_authorizer` on the shared
/// `spiffe://<td>/gateway/authorizer` is answered too; every such ask is a `warn` line naming
/// the peer, the route and the claim UID asked about, when the path named one. Either way the
/// identity's bucket is spent before anything is read (ADR-0100 decision 3).
fn require_gateway_authorizer(
    st: &Shared,
    peer: &str,
    route: &'static str,
    claim_uid: &str,
) -> Result<GatewayPeer, ApiError> {
    if let Some(name) = st.naming.gateway_authorizer_name(peer) {
        let gateway = GatewayPeer {
            name: Some(name.to_owned()),
        };
        gateway_bucket(st, peer, route, &gateway)?;
        return Ok(gateway);
    }
    if st.accept_shared_gateway_authorizer && st.naming.is_shared_gateway_authorizer(peer) {
        // The uid is a segment of the request's path: named only when it is one (ADR-0069
        // decision 12, no line carries what a peer put in a path).
        let claim_uid = Uuid::parse_str(claim_uid)
            .map(|u| u.to_string())
            .unwrap_or_default();
        tracing::warn!(
            %peer,
            route,
            claim_uid,
            "a gateway asked under the shared authorizer identity, accepted because accept_shared_gateway_authorizer is on: give this gateway's authorizer entry its own ID, spiffe://<td>/gateway/authorizer/<name> (ADR-0103 decision 1)"
        );
        let gateway = GatewayPeer { name: None };
        gateway_bucket(st, peer, route, &gateway)?;
        return Ok(gateway);
    }
    // ADR-0070: a node or a claim on a gateway route. The answer below is the same either way.
    classify::foreign_route(st, peer, route);
    Err(ApiError::forbidden(
        "peer is not the gateway authorizer's identity",
    ))
}

// ---------- user-facing ----------

/// Validate the caller's bearer token.
///
/// The answer to a caller who is not yet anyone carries fixed text only: the validator's
/// error names the issuer's discovery URL and quotes the HTTP and JWT libraries, and that goes
/// to the log. An issuer that did not answer is `503 upstream_unavailable` (the caller's token
/// may be good; try again), a token that did not validate is `401`.
async fn caller(st: &AppState, headers: &HeaderMap) -> Result<Validated, ApiError> {
    let token = bearer(headers)?;
    st.validator.validate(token).await.map_err(|e| match e {
        IdpError::Forbidden(d) => ApiError::forbidden(d),
        IdpError::NotImplemented(w) => ApiError::not_implemented(w),
        IdpError::Upstream(why) => {
            tracing::warn!(error = %why, "login refused: the identity provider did not answer");
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_unavailable",
                Some("the identity provider did not answer".to_owned()),
            )
        }
        IdpError::Credential(why) => {
            tracing::error!(error = %why, "login refused: the broker's issuer configuration is unusable");
            ApiError::internal("the broker could not validate the token")
        }
        // Whatever an unauthenticated caller sent: said at `debug`, so it cannot fill the log.
        refused @ (IdpError::UnknownIssuer
        | IdpError::Invalid(_)
        | IdpError::SessionRevoked(_)) => {
            tracing::debug!(error = %refused, "login refused: the bearer token did not validate");
            ApiError::unauthorized("invalid token")
        }
    })
}

/// The reconciler over this state's store and SPIRE boundary.
fn reconciler(st: &AppState) -> Reconciler {
    Reconciler {
        store: st.store.clone(),
        spire: st.spire.clone(),
        naming: st.naming.clone(),
    }
}

/// A registered, unbanned node with no live claim bound to it.
async fn free_node(st: &AppState) -> Result<Option<NodeRecord>, ApiError> {
    let nodes = st
        .store
        .list_nodes()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    for node in nodes {
        if node.banned {
            continue;
        }
        match st.store.get_claim_by_node(&node.node_id).await {
            Err(StoreError::NotFound(_)) => return Ok(Some(node)),
            Err(e) => return Err(ApiError::internal(e.to_string())),
            Ok(_) => {}
        }
    }
    Ok(None)
}

/// Phase as mirrored to the caller.
fn phase_of(rec: &ClaimRecord) -> ClaimPhase {
    if rec.revoked_at.is_some() {
        return ClaimPhase::Releasing;
    }
    if rec.entry_id.is_some() {
        ClaimPhase::Bound
    } else {
        ClaimPhase::Pending
    }
}

/// The ADR-0099 refusals of a new claim: nothing would bind one while no replica renews the
/// watcher's Lease (decision 3), and a subject a responder blocked claims nothing until the
/// block ends (decision 4).
async fn refuse_while_stale_or_blocked(st: &Shared, validated: &Validated) -> Result<(), ApiError> {
    if let Some(why) = st.sandboxes.as_ref().and_then(|f| f.refuse_new_claims()) {
        tracing::warn!(subject = %validated.subject.id, %why, "claim refused: the watcher's Lease is stale (ADR-0099)");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            error_code::LEASE_STALE,
            Some(why),
        ));
    }
    if let Some(block) = active_block_of(st, &validated.subject).await? {
        tracing::warn!(issuer = %validated.subject.issuer, subject = %validated.subject.id, expires_at = %block.expires_at, "claim refused: the subject is blocked (ADR-0099)");
        return Err(subject_blocked(&block));
    }
    Ok(())
}

#[utoipa::path(
    post,
    path = "/v1/claims",
    summary = "Request a sandbox.",
    description = "Creates an `AgentSandbox` for the caller in a namespace their groups admit. Exactly one of `pool_ref` and `pool_selector` names the pool (`pool_selector: {}` means any pool in the namespace). The body is checked before anything is created: a refusal leaves no resource and no stored credential.",
    tag = "claims",
    security(("bearer" = [])),
    request_body = ClaimRequest,
    responses(
        (status = 201, description = "The sandbox was created; the claim binds as the pool allows.", body = ClaimResponse),
        (status = 400, description = "The body is malformed or names neither or both of pool_ref and pool_selector.", body = ErrorBody),
        (status = 401, description = "No bearer token, or one that does not validate.", body = ErrorBody),
        (status = 403, description = "The caller's groups do not admit the request (the group gate, the namespace, the policy), or an operator blocked the subject (`subject_blocked`).", body = ErrorBody),
        (status = 404, description = "The pool, the policy or the namespace is not found.", body = ErrorBody),
        (status = 422, description = "A field is not acceptable (for example ttl_exceeds_maximum or an unknown issuer).", body = ErrorBody),
        (status = 429, description = "The caller asked for more sandboxes a minute than one subject may (rate_limited), or already holds as many live sandboxes as one subject may in that namespace (too_many_sandboxes; the sandbox reconciler applies the same cap to sandboxes created through the Kubernetes API).", body = ErrorBody),
        (status = 501, description = "A path this broker does not implement; never a permissive default.", body = ErrorBody),
        (status = 503, description = "The store or the Kubernetes API cannot be reached, or no replica has renewed the watcher's Lease for `watcher.refuse_claims_after_stale_lease_secs` (`lease_stale`).", body = ErrorBody),
    )
)]
async fn create_claim(
    State(st): State<Shared>,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> axum::response::Response {
    // Who is asking, before a byte of the body is read: an unauthenticated caller costs a
    // header parse and a token check, never a buffered and parsed body.
    let bearer_token = match bearer(&headers) {
        Ok(token) => token.to_owned(),
        Err(e) => return e.into_response(),
    };
    let validated = match caller(&st, &headers).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let req = match Json::<ClaimRequest>::from_request(request, &()).await {
        Ok(Json(req)) => req,
        Err(rejection) => return rejection.into_response(),
    };
    create_claim_for(st, bearer_token, validated, req)
        .await
        .into_response()
}

/// `POST /v1/claims` once the caller is known and the body read.
async fn create_claim_for(
    st: Shared,
    bearer_token: String,
    validated: Validated,
    req: ClaimRequest,
) -> Result<(StatusCode, Json<ClaimResponse>), ApiError> {
    // ADR-0100 decision 5: a bucket per subject before anything else is read or written.
    let subject_key = load::key_of(&[&validated.subject.issuer, &validated.subject.id]);
    if !st.load.creates.allow(subject_key) {
        tracing::info!(subject = %validated.subject.id, per_minute = load::CREATES_PER_MINUTE, "sandbox create rate-limited");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            Some(format!(
                "more than {} sandbox requests a minute from this subject",
                load::CREATES_PER_MINUTE
            )),
        ));
    }
    refuse_while_stale_or_blocked(&st, &validated).await?;
    // The namespace first (ADR-0046 decision 4): nothing is parked or written for a refusal.
    // In `dev_mode` the same check runs on the dev token's groups (decision 12): the testkit's
    // fake IdP puts the groups it was given in the token, and no header supplies any.
    let namespace = resolve_create(&st, &validated, req.namespace.as_deref())?;
    // ADR-0100 decision 9: the subject's cap, once the namespace that sets it is known.
    subject_cap(&st, &validated, &namespace).await?;
    audiences_ready(&st, &namespace)?;
    // Exactly one of pool_ref and pool_selector (ADR-0044 decision 2): the CRD would refuse
    // the sandbox; say so now, and never read "neither" as "any pool".
    req.pool()
        .map_err(|e| ApiError::bad_request("invalid_pool", e.to_string()))?;
    // An audience this namespace may not use is answered as one that does not exist (ADR-0053
    // decision 4): the response does not say which audiences exist elsewhere.
    let view = st.view(&namespace);
    if let Some(bad) = req.audiences.iter().find(|a| !view.usable(a)) {
        return Err(ApiError::bad_request("unknown_audience", bad.clone()));
    }
    // ADR-0053 decision 10: under `policy.audiences: enforce`, a verified bundle that grants it all.
    admit_under_policy(&st, &req, &namespace)?;
    // The broker's own ceiling, policy or no policy, before a session is built or anything is
    // parked (ADR-0008 decision 9, amended 2026-11-26).
    refuse_above_maximum(&st, &req, &namespace)?;
    // The guest would refuse it at bind (ADR-0021); say so now (ADR-0022 decision 4).
    let image = req
        .workload
        .image
        .parse::<ImageReference>()
        .map_err(|e| ApiError::bad_request("invalid_workload_image", e))?;
    // With gateways, a claim pulls only from a registry one of its own audiences of `role: registry` serves (ADR-0063
    // decision 2): one answer whether the registry is another namespace's or nobody's.
    if let Some(reason) = mediatore_proto::image::ungranted_registry(
        view.registry_audiences(),
        &req.audiences,
        &image,
    ) {
        return Err(ApiError::bad_request("registry_not_granted", reason));
    }
    // The requester asked for the workload's output and this broker stores none (ADR-0045
    // decision 11): refused before anything exists, never a claim whose output is silently
    // dropped.
    if req.workload.logs && st.logs.is_none() {
        return Err(ApiError::not_implemented(
            "logs are not enabled on this broker",
        ));
    }
    // A policy that does not resolve in the namespace's sources (ADR-0054 decision 4): said
    // now, before a session is built or parked. The reconciler remains the control.
    refuse_unresolved_policy(&st, &validated, &namespace, req.policy_ref.as_deref())?;
    // ADR-0066 in shadow: recorded, never acted on. It returns nothing the answer could use.
    record_eligibility(&st, &validated, &namespace, req.policy_ref.as_deref());
    let session = session_for(&st, &validated, &req, &namespace, &bearer_token).await?;
    let delegations = delegations_for(&st, &req, &namespace)?;
    let sealer = match (
        session.is_some() || !delegations.is_empty(),
        st.sealer.as_ref(),
    ) {
        (true, None) => return Err(ApiError::not_implemented("sealing")),
        (true, Some(s)) => Some(s.clone()),
        (false, _) => None,
    };
    if req.ttl_seconds == 0 {
        return Err(ApiError::bad_request(
            "invalid_ttl",
            "ttl_seconds must be positive",
        ));
    }
    let name = format!(
        "sandbox-{}",
        &Uuid::new_v4().simple().to_string()[..CLAIM_NAME_SUFFIX_LEN]
    );
    if !st.dev_mode {
        return create_sandbox(
            &st,
            &validated,
            &name,
            &namespace,
            &req,
            sealer.as_deref(),
            session.as_ref(),
            &delegations,
        )
        .await;
    }

    dev_claim(
        &st,
        &validated,
        &req,
        name,
        namespace,
        sealer.as_deref(),
        session.as_ref(),
        &delegations,
    )
    .await
}

/// The front door's early answer of ADR-0054 decision 4: under `policy.egress: enforce`, a
/// `policy_ref` that does not resolve in the sources of the resolved namespace is
/// `400 policy_not_resolved`, with the sentence the reconciler puts in `status.reason`
/// (`mediatore_claims::policy::not_resolved`, the one function for both). The answer is the
/// same for a policy that exists nowhere, one in a namespace this one does not draw from and
/// one held twice; where the name is held goes to the broker's log alone. When this replica
/// has not read the sources it does not guess: the sandbox is created and the reconciler
/// holds it. Under `shadow` nothing is refused and the log says what `enforce` would refuse.
/// Nothing to do without a `policy` section, under `dev_mode` (no bundle is read), or for a
/// request naming no policy.
fn refuse_unresolved_policy(
    st: &AppState,
    validated: &Validated,
    namespace: &str,
    policy: Option<&str>,
) -> Result<(), ApiError> {
    use mediatore_claims::policy::{EgressMode, POLICY_NOT_RESOLVED, Resolution, not_resolved};
    let (Some(pe), Some(policy)) = (st.policy_egress.as_ref(), policy) else {
        return Ok(());
    };
    let now = Timestamp::now();
    let resolution = pe.bundles.resolve(&pe.sources, namespace, policy, now);
    if matches!(resolution, Resolution::Found(_) | Resolution::NotRead) {
        return Ok(());
    }
    // Names from configuration and the cache, for the operator: never part of the answer.
    let held_outside = pe
        .bundles
        .held_outside(&pe.sources, namespace, policy, now)
        .join(", ");
    let sources = pe.sources.sources_of(namespace).join(", ");
    let ambiguous = matches!(resolution, Resolution::Ambiguous);
    match pe.mode {
        EgressMode::Enforce => {
            tracing::warn!(subject = %validated.subject.id, issuer = %validated.subject.issuer, %namespace, %policy, %sources, %held_outside, ambiguous, "claim refused: the policy named does not resolve in the namespace's policy sources (ADR-0054)");
            Err(ApiError::bad_request(
                POLICY_NOT_RESOLVED,
                not_resolved(policy, namespace),
            ))
        }
        EgressMode::Shadow => {
            tracing::info!(subject = %validated.subject.id, issuer = %validated.subject.issuer, %namespace, %policy, %sources, %held_outside, ambiguous, "policy.egress is shadow: enforce would refuse this claim, the policy named does not resolve in the namespace's policy sources (ADR-0054)");
            Ok(())
        }
    }
}

/// ADR-0066, built in shadow only (amendments of 2026-11-28): under `policy.eligibility:
/// shadow`, whether the requester's validated groups hold one of the groups the policy's
/// verified v4 bundle lists, in one line ([`mediatore_claims::eligibility::record`]). Runs
/// after the namespace gate, so under a namespace map the token's issuer is one the entry
/// lists (ADR-0074); the groups are the token's, in the issuer's own spelling (ADR-0073
/// decision 4). Returns nothing: no verdict can reach the answer, which is the same byte for
/// byte with the check off. Under `off`, without a `policy` section, nothing is read.
fn record_eligibility(st: &AppState, validated: &Validated, namespace: &str, policy: Option<&str>) {
    use mediatore_claims::eligibility::{EligibilityMode, Lookup, Path, Requester, record};
    use mediatore_claims::policy::Resolution;
    let Some(pe) = st
        .policy_egress
        .as_ref()
        .filter(|pe| pe.eligibility != EligibilityMode::Off)
    else {
        return;
    };
    let found = policy.map(|name| {
        pe.bundles
            .resolve(&pe.sources, namespace, name, Timestamp::now())
    });
    let lookup = match &found {
        None => Lookup::NoPolicy,
        Some(Resolution::Found(bundle)) => Lookup::Found(bundle),
        Some(Resolution::NotFound | Resolution::Ambiguous | Resolution::NotRead) => {
            Lookup::NotResolved
        }
    };
    record(
        pe.eligibility,
        Path::FrontDoor,
        namespace,
        None,
        &Requester {
            issuer: &validated.subject.issuer,
            subject: &validated.subject.id,
            groups: Some(&validated.groups),
        },
        policy,
        lookup,
    );
}

/// Resolve a create's namespace and write the audit line (ADR-0046 decision 13): subject,
/// issuer, requested (`omitted` when none), resolved, decision and the listed group matched.
/// Never a token and never the caller's group list.
fn resolve_create(
    st: &AppState,
    validated: &Validated,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let result =
        st.namespaces
            .resolve_for_create(requested, &validated.subject.issuer, &validated.groups);
    let shown = requested.unwrap_or("omitted");
    match &result {
        Ok(ns) => {
            let matched = st
                .namespaces
                .matched_group(ns, &validated.subject.issuer, &validated.groups)
                .unwrap_or_else(|| "open".to_owned());
            tracing::info!(subject = %validated.subject.id, issuer = %validated.subject.issuer, requested = %shown, namespace = %ns, decision = "allowed", matched_group = %matched, "namespace decision");
        }
        Err(_) => {
            tracing::info!(subject = %validated.subject.id, issuer = %validated.subject.issuer, requested = %shown, decision = "denied", "namespace decision");
        }
    }
    result.map_err(NsDenied::into_error)
}

/// The namespace of an existing claim, for `GET` and `DELETE` (decision 5), before any read.
fn resolve_existing(
    st: &AppState,
    validated: &Validated,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    st.namespaces
        .authorise_existing(requested, &validated.subject.issuer, &validated.groups)
        .map_err(NsDenied::into_error)
}

/// `?namespace=` on `GET` and `DELETE /v1/claims/{name}`.
#[derive(serde::Deserialize, Default, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct NamespaceQuery {
    /// The sandbox's namespace; a namespace the caller's groups do not admit answers `404`.
    namespace: Option<String>,
}

/// Which pool a validated request asks for, for the log line (ADR-0044 decision 5): a name,
/// a selector in `kubectl` spelling, or `any pool`. Pools are not secrets.
fn pool_of(req: &ClaimRequest) -> String {
    req.pool().map_or_else(|e| e.to_string(), |p| p.to_string())
}

/// Which strategy a request asks for, for the log line (ADR-0047 decision 5): the value as
/// written, or `default` when absent. Strategies are not secrets.
fn strategy_of(req: &ClaimRequest) -> String {
    req.selection
        .map_or_else(|| "default".to_owned(), |s| s.strategy.to_string())
}

/// ADR-0100 decision 9, at the request, in every mode: a subject holding its cap of live
/// sandboxes is answered `429 too_many_sandboxes` before anything is parked or created. Under
/// `dev_mode`, where no reconciler runs, the count is the store's live records of the subject;
/// outside it, the front door's cache of the sandboxes ([`SandboxFrontDoor::live_of`]), so the
/// answer costs the API server nothing. Until that cache has listed once the request goes on
/// and the sandbox reconciler, which counts for both front doors, decides alone.
async fn subject_cap(
    st: &AppState,
    validated: &Validated,
    namespace: &str,
) -> Result<(), ApiError> {
    let subject = &validated.subject;
    let cap = st.load.subject_caps.cap_for(namespace, &subject.id);
    let live = if st.dev_mode {
        let now = Timestamp::now();
        st.store
            .list_claims()
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .iter()
            .filter(|r| r.subject.issuer == subject.issuer && r.subject.id == subject.id)
            .filter(|r| r.revoked_at.is_none() && r.expires_at.is_none_or(|e| e > now))
            .count()
    } else {
        let counted = st
            .sandboxes
            .as_ref()
            .and_then(|f| f.live_of(&subject.issuer, &subject.id));
        let Some(live) = counted else {
            tracing::debug!(subject = %subject.id, %namespace, "live sandboxes not counted yet at the API; the reconciler applies the cap (ADR-0100)");
            return Ok(());
        };
        live
    };
    if live < usize::try_from(cap).unwrap_or(usize::MAX) {
        return Ok(());
    }
    tracing::info!(subject = %subject.id, %namespace, live, cap, "sandbox refused: its subject holds its cap of live sandboxes (ADR-0100)");
    Err(ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_sandboxes",
        Some(format!(
            "this subject holds {live} live sandboxes, and this namespace allows {cap}; end one and retry"
        )),
    ))
}

/// `dev_mode`: the record written by the API itself and bound by the dev binder, no
/// resource; the envelopes bind to the record's UID.
// One argument over the limit: the resolved namespace joins the request's parts.
#[allow(clippy::too_many_arguments)]
async fn dev_claim(
    st: &AppState,
    validated: &Validated,
    req: &ClaimRequest,
    name: String,
    namespace: String,
    sealer: Option<&dyn Sealer>,
    session: Option<&Secret>,
    delegations: &[Delegation],
) -> Result<(StatusCode, Json<ClaimResponse>), ApiError> {
    let uid = Uuid::new_v4();
    // The record carries the policy the claim was admitted under, as the reconciler writes it for a
    // sandbox (ADR-0026 decision 6); the check is the same and cheap.
    let policy_uid = admit_under_policy(st, req, &namespace)?;
    // The dev binder writes the record itself, so the envelope binds to the record's UID.
    let refresh = match (sealer, session) {
        (Some(sealer), Some(token)) => Some(
            sealer
                .seal_session(Slot::Issuer, uid, token.0.as_bytes())
                .await
                .map_err(seal_error)?,
        ),
        _ => None,
    };
    let mut dev_delegations = BTreeMap::new();
    if let Some(sealer) = sealer {
        for d in delegations {
            let sealed_until = parked_expiry(d.expires_at, Timestamp::now(), req.ttl_seconds);
            dev_delegations.insert(
                d.audience.clone(),
                DelegatedSession {
                    envelope: seal_delegation(sealer, uid, d, sealed_until).await?,
                    expires_at: d.expires_at,
                },
            );
        }
    }
    st.store
        .put_claim(ClaimRecord {
            tripped: None,
            rendered: None,
            follow: None,
            uid,
            name: name.clone(),
            subject: validated.subject.clone(),
            entry_id: None,
            node_id: None,
            audiences: req.audiences.clone(),
            workload: req.workload.clone(),
            ttl_seconds: req.ttl_seconds,
            refresh,
            created_at: Timestamp::now(),
            expires_at: None,
            revoked_at: None,
            sandbox_uid: None,
            policy_uid,
            bundle_version: None,
            report: None,
            exit: None,
            delegations: dev_delegations,
            namespace,
            deleting_since: None,
            version: None,
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tracing::info!(subject = %validated.subject.id, pool = %pool_of(req), strategy = %strategy_of(req), %uid, "claim created");

    // Dev binder: stands in for banlieue's claim controller and pool. A registered free
    // node is "Ready pool member"; binding is immediate.
    if let Some(node) = free_node(st).await? {
        reconciler(st)
            .bind(
                uid,
                &NodeIdentity::stored(&node.ek_hash, &node.node_id),
                node.user_scheme(),
            )
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }

    let rec = st
        .store
        .get_claim(uid)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(record_response(&rec))))
}

/// The response for a claim the store alone describes (`dev_mode`): no addresses, since
/// no pool binds a member there; the report and the exit as the record holds them.
fn record_response(rec: &ClaimRecord) -> ClaimResponse {
    ClaimResponse {
        tripped: None,
        tripwires: None,
        quarantined_until: None,
        reason: None,
        name: rec.name.clone(),
        uid: Some(rec.uid),
        phase: phase_of(rec),
        ready: rec.entry_id.is_some() && rec.revoked_at.is_none(),
        pool: None,
        expires_at: rec.expires_at,
        addresses: vec![],
        report: rec.report.clone(),
        exit: rec.exit.clone(),
        sandbox_uid: rec.sandbox_uid,
        namespace: Some(rec.namespace.clone()),
    }
}

/// The session a claim is created with (ADR-0013 decision 1, ADR-0016 decision 1): a
/// session issuer requires the caller's delegated refresh token and any other refuses
/// one; an Entra issuer delegates nothing, the bearer is exchanged On-Behalf-Of for the
/// first audience Entra serves, else for mediatore itself. An audience Entra serves needs
/// an Entra login.
async fn session_for(
    st: &AppState,
    validated: &Validated,
    req: &ClaimRequest,
    namespace: &str,
    bearer_token: &str,
) -> Result<Option<Secret>, ApiError> {
    let view = st.view(namespace);
    match (&validated.issuer.session, &req.refresh_token) {
        (Some(_), None) => {
            return Err(ApiError::bad_request(
                "session_required",
                "this issuer requires a refresh_token to be delegated with the claim",
            ));
        }
        (None, Some(_)) => {
            return Err(ApiError::bad_request(
                "session_unexpected",
                "this issuer takes no refresh_token",
            ));
        }
        _ => {}
    }
    if validated.issuer.entra.is_none() {
        if let Some(bad) = req.audiences.iter().find(|a| view.is_obo(a)) {
            return Err(ApiError::bad_request(
                "audience_needs_entra",
                format!("audience {bad} is served On-Behalf-Of and needs an Entra login"),
            ));
        }
        return Ok(req.refresh_token.clone());
    }
    let resource = req
        .audiences
        .iter()
        .find(|a| view.is_obo(a))
        .cloned()
        .unwrap_or_else(|| validated.issuer.client_id.clone());
    let refresh = st
        .validator
        .exchange(&validated.issuer, bearer_token, &resource)
        .await
        .map_err(|e| exchange_error(validated, &resource, &e))?;
    tracing::info!(subject = %validated.subject.id, issuer = %validated.subject.issuer, %resource, "session obtained on behalf of the caller");
    Ok(Some(refresh))
}

/// The delegations a claim carries, checked against the audiences it names (ADR-0035
/// decision 2): a `delegated` audience needs exactly one with a bearer, nothing else may
/// carry one, a bearer the caller says dies before the claim's deadline is refused, and a
/// pending one (the transit shape) is not served yet.
fn delegations_for(
    st: &AppState,
    req: &ClaimRequest,
    namespace: &str,
) -> Result<Vec<Delegation>, ApiError> {
    let view = st.view(namespace);
    let mut out = Vec::new();
    for d in &req.delegations {
        if view.delegated(&d.audience).is_none() || !req.audiences.contains(&d.audience) {
            return Err(ApiError::bad_request(
                "delegation_refused",
                format!(
                    "audience {} takes no delegation: it is not a via: delegated audience of this claim",
                    d.audience
                ),
            ));
        }
        if out.iter().any(|o: &Delegation| o.audience == d.audience) {
            return Err(ApiError::bad_request(
                "delegation_refused",
                format!("audience {} is delegated twice", d.audience),
            ));
        }
        if d.pending {
            return Err(ApiError::not_implemented(
                "a pending delegation (the envelope sealed on the caller's machine)",
            ));
        }
        if d.token.as_ref().is_none_or(|t| t.0.is_empty()) {
            return Err(ApiError::bad_request(
                "delegation_required",
                format!("audience {} is delegated without a token", d.audience),
            ));
        }
        if view.delegated(&d.audience).is_some_and(|a| a.basic)
            && let Some(t) = d.token.as_ref()
            && let Err(why) = basic_parts(&t.0)
        {
            return Err(ApiError::bad_request(
                "delegation_refused",
                format!(
                    "audience {} takes a user name and a secret: {why}",
                    d.audience
                ),
            ));
        }
        if let Some(expires_at) = d.expires_at
            && expires_at < Timestamp::now() + SignedDuration::from_secs(i64::from(req.ttl_seconds))
        {
            return Err(ApiError::bad_request(
                "delegation_expires_first",
                format!(
                    "the credential delegated for {} expires at {expires_at}, before a claim of {} s would",
                    d.audience, req.ttl_seconds
                ),
            ));
        }
        // A refresh token beside the bearer has no reader: nothing renews a delegated bearer
        // yet (ADR-0035 decision 5). It is dropped here, so it is never sealed or stored, and a
        // client that still sends one (Claude Code's, before the CLI stopped reading it) is not
        // refused for it.
        let mut kept = d.clone();
        if kept.refresh_token.take().is_some() {
            tracing::debug!(audience = %d.audience, "delegated refresh token dropped: nothing reads it");
        }
        out.push(kept);
    }
    if let Some(missing) = req
        .audiences
        .iter()
        .find(|a| view.delegated(a).is_some() && !out.iter().any(|d| &d.audience == *a))
    {
        return Err(ApiError::bad_request(
            "delegation_required",
            format!(
                "audience {missing} is served from your own credential: delegate it with the claim"
            ),
        ));
    }
    Ok(out)
}

/// The user name and secret of a `credential: basic` delegation, which carries them as
/// `user:secret` (ADR-0041 decision 3). The user name has no `:` (RFC 7617: it ends at the first),
/// neither part is empty and neither holds a control character, so a value that could split the
/// header or be dropped by Envoy never leaves here. The message names the rule, never the value.
fn basic_parts(token: &str) -> Result<(&str, &str), &'static str> {
    let Some((user, secret)) = token.split_once(':') else {
        return Err("the token must be user:secret");
    };
    if user.is_empty() || secret.is_empty() {
        return Err("the user name and the secret must not be empty");
    }
    if token.chars().any(char::is_control) {
        return Err("the user name and the secret must not hold a control character");
    }
    Ok((user, secret))
}

/// Seal a delegation's plaintext for `binding` (ADR-0035 decision 3), under its audience's
/// slot (ADR-0057 decision 9), so it opens as that audience's and as nothing else, with
/// `expires_at` inside (decision 11): the instant the issue path bounds the credential by,
/// whatever is kept in clear beside the envelope.
async fn seal_delegation(
    sealer: &dyn Sealer,
    binding: Uuid,
    d: &Delegation,
    expires_at: Timestamp,
) -> Result<Sealed, ApiError> {
    let plain = DelegationPlain {
        token: d.token.clone().unwrap_or_else(|| Secret(String::new())),
        refresh_token: d.refresh_token.clone(),
        expires_at: Some(expires_at),
    };
    let bytes = serde_json::to_vec(&plain).map_err(|e| ApiError::internal(e.to_string()))?;
    sealer
        .seal_session(Slot::Delegation(&d.audience), binding, &bytes)
        .await
        .map_err(seal_error)
}

/// The production front door (ADR-0008 decision 4): the request becomes an `AgentSandbox`
/// in the configured namespace, `spec.subject` from the validated token. mediatore's
/// `ServiceAccount` is exempt from the subject admission check for exactly this, so the
/// token validation above is the control.
// One argument over the limit: the resolved namespace joins the request's parts.
#[allow(clippy::too_many_arguments)]
async fn create_sandbox(
    st: &AppState,
    validated: &Validated,
    name: &str,
    namespace: &str,
    req: &ClaimRequest,
    sealer: Option<&dyn Sealer>,
    session: Option<&Secret>,
    delegations: &[Delegation],
) -> Result<(StatusCode, Json<ClaimResponse>), ApiError> {
    let Some(front) = st.sandboxes.as_ref() else {
        return Err(ApiError::not_implemented(
            "claim creation via the kubernetes api",
        ));
    };
    let mut sandbox = AgentSandbox::new(
        name,
        AgentSandboxSpec {
            subject: SandboxSubject::from(&validated.subject),
            pool_ref: req
                .pool_ref
                .clone()
                .map(|name| LocalObjectReference { name }),
            pool_selector: req.pool_selector.as_ref().map(label_selector_of),
            selection: req.selection.as_ref().map(claim_selection_of),
            ttl_seconds: req.ttl_seconds,
            audiences: req.audiences.clone(),
            workload: SandboxWorkload::from(&req.workload),
            policy_ref: req
                .policy_ref
                .clone()
                .map(|name| LocalObjectReference { name }),
        },
    );
    sandbox.metadata.namespace = Some(namespace.to_owned());
    // ADR-0072 decision 3: the broker's mark, which the subject admission policy admits from
    // the broker's username alone and makes immutable. The reconciler reads it through
    // `created_through_the_api`: this sandbox's issuer is the one that validated the token.
    let mut annotations =
        BTreeMap::from([(FRONT_DOOR_ANNOTATION.to_owned(), FRONT_DOOR_API.to_owned())]);
    // ADR-0035, amended 2026-12-23: the session and delegations can only be parked once the
    // sandbox exists (the seal takes its UID), and the reconciler writes a record once, with
    // whatever is parked by then. So a sandbox with something to park is created marked, and
    // the mark is cleared only after everything is parked; until then no record is written.
    let parks = sealer.is_some() && (session.is_some() || !delegations.is_empty());
    if parks {
        annotations.insert(PARK_PENDING_ANNOTATION.to_owned(), "true".to_owned());
    }
    sandbox.metadata.annotations = Some(annotations);
    let created = front.create(sandbox).await?;
    // The policy the sandbox is under, so an audit reads which policy a member named.
    let policy = req.policy_ref.as_deref().unwrap_or("-");
    tracing::info!(subject = %validated.subject.id, pool = %pool_of(req), strategy = %strategy_of(req), sandbox = %name, %namespace, policy = %policy, "sandbox created");
    // ADR-0013 decision 2: the session is parked under the sandbox's UID, sealed with it,
    // before the caller hears back; a failure here undoes the resource. ADR-0035: each
    // delegation the same way, one Secret per audience.
    let parked = match (sealer, session) {
        (Some(sealer), Some(token)) => park_session(st, sealer, &created, validated, token).await,
        _ => Ok(()),
    };
    let parked = match (parked, sealer) {
        (Ok(()), Some(sealer)) => {
            park_delegations(st, sealer, &created, validated, delegations).await
        }
        (r, _) => r,
    };
    // The mark comes off last, and only when everything above is stored: a clearing write that
    // fails is a park that did not finish, handled as one (the sandbox is withdrawn below).
    let parked = match parked {
        Ok(()) if parks => front
            .clear_park_pending(namespace, name)
            .await
            .map_err(anyhow::Error::from),
        r => r,
    };
    if let Err(e) = parked {
        tracing::warn!(sandbox = %name, error = %e, "session not parked; sandbox withdrawn");
        if let Err(d) = front.delete(namespace, name).await {
            tracing::warn!(sandbox = %name, error = %d, "sandbox withdrawal failed");
        }
        return Err(match e.downcast::<SealError>() {
            Ok(seal) => seal_error(seal),
            Err(_) => ApiError::internal("session could not be stored"),
        });
    }
    let mut resp = response_of(&created);
    resp.namespace = Some(namespace.to_owned());
    Ok((StatusCode::CREATED, Json(resp)))
}

/// When a parked delegation's envelope stops being stored (the operator's rule, 2026-11-15, ADR-0043
/// decision 4): the least of the credential's own expiry, when the caller said one, and the claim's creation plus
/// its TTL. The sweep removes an envelope past this, so a secret is never stored longer than the claim it was
/// delegated for, and a use after it is refused (the credential route checks the same instant).
fn parked_expiry(
    credential_expires_at: Option<Timestamp>,
    created_at: Timestamp,
    ttl_seconds: u32,
) -> Timestamp {
    let claim_end = created_at + SignedDuration::from_secs(i64::from(ttl_seconds));
    credential_expires_at.map_or(claim_end, |e| e.min(claim_end))
}

/// Seal each delegation with the sandbox's UID and park it, one Secret per audience, until
/// the reconciler creates the record (ADR-0035 decision 3).
async fn park_delegations(
    st: &AppState,
    sealer: &dyn Sealer,
    created: &AgentSandbox,
    validated: &Validated,
    delegations: &[Delegation],
) -> anyhow::Result<()> {
    let sandbox_uid = created
        .metadata
        .uid
        .as_deref()
        .and_then(|u| Uuid::parse_str(u).ok())
        .ok_or_else(|| anyhow::anyhow!("the created sandbox has no UUID uid"))?;
    for d in delegations {
        let created_at = Timestamp::now();
        let expires_at = parked_expiry(d.expires_at, created_at, created.spec.ttl_seconds);
        // The same instant inside the envelope and in clear beside it: the issue path
        // believes the sealed one, the sweep reads the clear one (ADR-0057 decision 11).
        let refresh = seal_delegation(sealer, sandbox_uid, d, expires_at)
            .await
            .map_err(|e| anyhow::anyhow!("sealing the delegation failed: {}", e.body.error))?;
        st.store
            .put_session(SessionRecord {
                sandbox_uid,
                subject: validated.subject.clone(),
                issuer: String::new(),
                refresh,
                created_at,
                audience: Some(d.audience.clone()),
                expires_at: Some(expires_at),
            })
            .await?;
        tracing::info!(%sandbox_uid, subject = %validated.subject.id, audience = %d.audience, %expires_at, "delegation parked");
    }
    Ok(())
}

/// Seal `token` with the sandbox's UID and park it until the reconciler creates the record. Parked with an expiry
/// like a delegation (ADR-0043 decision 4): the claim's creation plus its TTL, so the sweep removes the envelope
/// of a sandbox that never got a record. Once the claim is bound the store keeps it to the claim's own deadline.
async fn park_session(
    st: &AppState,
    sealer: &dyn Sealer,
    created: &AgentSandbox,
    validated: &Validated,
    token: &Secret,
) -> anyhow::Result<()> {
    let sandbox_uid = created
        .metadata
        .uid
        .as_deref()
        .and_then(|u| Uuid::parse_str(u).ok())
        .ok_or_else(|| anyhow::anyhow!("the created sandbox has no UUID uid"))?;
    let refresh = sealer
        .seal_session(Slot::Issuer, sandbox_uid, token.0.as_bytes())
        .await?;
    let created_at = Timestamp::now();
    let expires_at = parked_expiry(None, created_at, created.spec.ttl_seconds);
    st.store
        .put_session(SessionRecord {
            sandbox_uid,
            subject: validated.subject.clone(),
            issuer: validated.issuer.url.clone(),
            refresh,
            created_at,
            audience: None,
            expires_at: Some(expires_at),
        })
        .await?;
    tracing::info!(%sandbox_uid, subject = %validated.subject.id, %expires_at, "session parked");
    Ok(())
}

/// What the user sees of a sandbox: its status, mirrored from the claim (decision 11).
fn response_of(sb: &AgentSandbox) -> ClaimResponse {
    let st = sb.status.clone().unwrap_or_default();
    ClaimResponse {
        tripped: None,
        tripwires: None,
        // ADR-0079 decision 10: the owner is told the operator holds the VM, and until when.
        quarantined_until: st.quarantine.as_ref().map(|q| q.until),
        // Why it ended or was refused, as the reconciler wrote it: made of a code, the trip's
        // kind, the deadline, or names from the owner's own spec and the broker's
        // configuration; never a token, a bait value or a trap's target.
        reason: st.reason.clone(),
        name: sb.metadata.name.clone().unwrap_or_default(),
        uid: st
            .claim_uid
            .as_deref()
            .and_then(|u| Uuid::parse_str(u).ok()),
        phase: st.phase.into(),
        ready: st.ready,
        pool: st.pool_ref.map(|p| p.name),
        expires_at: st.expires_at.as_ref().map(|t| t.0),
        addresses: st.addresses,
        report: None,
        exit: None,
        sandbox_uid: sb
            .metadata
            .uid
            .as_deref()
            .and_then(|u| Uuid::parse_str(u).ok()),
        namespace: sb.metadata.namespace.clone(),
    }
}

/// The `{name}` of a claims route, checked from the string alone before anything is asked
/// about it. A sandbox's name is an RFC 1123 label; anything else (a `/`, a `?`, a `%`) would
/// choose the path and the query of a Kubernetes API request made with the broker's own
/// account. Refused as a name nobody has (`404`), and never echoed.
fn require_sandbox_name(name: &str) -> Result<(), ApiError> {
    if mediatore_proto::is_dns_label(name) {
        Ok(())
    } else {
        Err(NsDenied::NotFound.into_error())
    }
}

/// The one answer for a sandbox the caller may not see (ADR-0116): a name that is not an RFC
/// 1123 label, a namespace the caller's groups do not admit, a name with no sandbox, and another
/// subject's sandbox are all this `404`, byte for byte, so the answer does not say whether a name
/// is taken.
fn no_such_sandbox() -> ApiError {
    ApiError::not_found("no such sandbox")
}

/// Fetch a sandbox by name in its namespace and require the caller to be in that namespace's
/// groups and to be its subject (ADR-0046 decision 5). A name that is not an RFC 1123 label
/// and a namespace the caller may not use are `404`, before any read; a sandbox that does not
/// exist and one that belongs to someone else are the same `404` (ADR-0116, which replaced the
/// `403` this check answered): the broker's log tells them apart, the response does not.
async fn owned_sandbox(
    st: &AppState,
    headers: &HeaderMap,
    namespace: Option<&str>,
    name: &str,
) -> Result<(String, AgentSandbox), ApiError> {
    let validated = caller(st, headers).await?;
    require_sandbox_name(name)?;
    let namespace = resolve_existing(st, &validated, namespace)?;
    let Some(front) = st.sandboxes.as_ref() else {
        return Err(ApiError::not_implemented(
            "claim lookup via the kubernetes api",
        ));
    };
    let sb = front
        .get(&namespace, name)
        .await?
        .ok_or_else(no_such_sandbox)?;
    if sb.spec.subject.issuer != validated.subject.issuer
        || sb.spec.subject.id != validated.subject.id
    {
        tracing::warn!(sandbox = %name, %namespace, subject = %validated.subject.id, issuer = %validated.subject.issuer, "sandbox refused: it belongs to another subject; answered as no such sandbox");
        return Err(no_such_sandbox());
    }
    Ok((namespace, sb))
}

/// `dev_mode`: the same checks over the store's record.
async fn owned_claim(
    st: &AppState,
    headers: &HeaderMap,
    namespace: Option<&str>,
    name: &str,
) -> Result<ClaimRecord, ApiError> {
    let validated = caller(st, headers).await?;
    require_sandbox_name(name)?;
    let namespace = resolve_existing(st, &validated, namespace)?;
    let rec = st
        .store
        .get_claim_by_name(&namespace, name)
        .await
        .map_err(|e| match e {
            StoreError::NotFound(_) => no_such_sandbox(),
            other => store_error(other),
        })?;
    if rec.subject.issuer != validated.subject.issuer || rec.subject.id != validated.subject.id {
        tracing::warn!(sandbox = %name, %namespace, subject = %validated.subject.id, issuer = %validated.subject.issuer, "sandbox refused: it belongs to another subject; answered as no such sandbox");
        return Err(no_such_sandbox());
    }
    Ok(rec)
}

#[utoipa::path(
    get,
    path = "/v1/claims/{name}",
    summary = "Read a sandbox's status.",
    description = "Only the sandbox's subject may read it, in a namespace their groups admit. A namespace they do not admit, and another subject's sandbox, answer `404` as a sandbox that does not exist.",
    tag = "claims",
    security(("bearer" = [])),
    params(("name" = String, Path, description = "The sandbox's name."), NamespaceQuery),
    responses(
        (status = 200, description = "The sandbox's status.", body = ClaimResponse),
        (status = 401, description = "No bearer token, or one that does not validate.", body = ErrorBody),
        (status = 404, description = "No sandbox the caller may see by that name (`not_found`, detail `no such sandbox`): none in the namespace, a sandbox there that belongs to another subject, a name that is not an RFC 1123 label, or a namespace the caller's groups do not admit. One answer, byte for byte, for all four, so it does not say whether the name is taken.", body = ErrorBody),
        (status = 503, description = "The store or the Kubernetes API cannot be reached.", body = ErrorBody),
    )
)]
async fn get_claim(
    State(st): State<Shared>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<NamespaceQuery>,
) -> Result<Json<ClaimResponse>, ApiError> {
    if !st.dev_mode {
        let (namespace, sb) = owned_sandbox(&st, &headers, q.namespace.as_deref(), &name).await?;
        let mut resp = response_of(&sb);
        resp.namespace = Some(namespace.clone());
        // The guest's report lives on the record (ADR-0029 decision 5), not on the
        // resource; a record not yet written is simply no report.
        if let Ok(rec) = st.store.get_claim_by_name(&namespace, &name).await {
            trip::shown(&st, &rec, &mut resp).await;
            resp.report = rec.report;
            resp.exit = rec.exit;
        }
        return Ok(Json(resp));
    }
    let rec = owned_claim(&st, &headers, q.namespace.as_deref(), &name).await?;
    let mut resp = record_response(&rec);
    trip::shown(&st, &rec, &mut resp).await;
    Ok(Json(resp))
}

#[utoipa::path(
    delete,
    path = "/v1/claims/{name}",
    summary = "Delete a sandbox.",
    description = "Deletes the `AgentSandbox`; its finalizer retracts the registration entry, revokes the record and releases the claim. The same namespace and subject checks as reading it: a namespace the caller's groups do not admit, and another subject's sandbox, are `404` as a sandbox that does not exist.",
    tag = "claims",
    security(("bearer" = [])),
    params(("name" = String, Path, description = "The sandbox's name."), NamespaceQuery),
    responses(
        (status = 204, description = "The sandbox is deleted; its finalizer releases the claim."),
        (status = 401, description = "No bearer token, or one that does not validate.", body = ErrorBody),
        (status = 404, description = "No sandbox the caller may see by that name (`not_found`, detail `no such sandbox`): none in the namespace, a sandbox there that belongs to another subject, a name that is not an RFC 1123 label, or a namespace the caller's groups do not admit. One answer, byte for byte, for all four, so it does not say whether the name is taken.", body = ErrorBody),
        (status = 501, description = "Deletion through the Kubernetes API is not available.", body = ErrorBody),
    )
)]
async fn delete_claim(
    State(st): State<Shared>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<NamespaceQuery>,
) -> Result<StatusCode, ApiError> {
    if !st.dev_mode {
        let (namespace, sb) = owned_sandbox(&st, &headers, q.namespace.as_deref(), &name).await?;
        // The reconciler's finalizer retracts the entry, revokes the record and deletes
        // the claim (ADR-0008 decision 10); the API only asks.
        st.sandboxes
            .as_ref()
            .ok_or_else(|| ApiError::not_implemented("claim deletion via the kubernetes api"))?
            .delete(&namespace, &name)
            .await?;
        tracing::info!(sandbox = %name, %namespace, subject = %sb.spec.subject.id, "sandbox deleted by its subject");
        return Ok(StatusCode::NO_CONTENT);
    }
    let rec = owned_claim(&st, &headers, q.namespace.as_deref(), &name).await?;
    reconciler(&st)
        .release(rec.uid, Release::new("deleted", "subject"))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tracing::info!(uid = %rec.uid, namespace = %rec.namespace, "claim released by its subject");
    Ok(StatusCode::NO_CONTENT)
}

/// Router for humans and agents.
pub fn user_router(state: Shared) -> Router {
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/v1/claims", post(create_claim))
        .route("/v1/claims/{name}", get(get_claim).delete(delete_claim))
        .route("/v1/claims/{name}/logs", get(read_logs))
        // The listener's bounds (`front`): a body no larger than a claim request needs, and a
        // request that does not finish in time is answered `408`.
        .layer(axum::extract::DefaultBodyLimit::max(front::USER_BODY_LIMIT))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            front::USER_REQUEST_TIMEOUT,
        ));
    let telemetry = state.telemetry.clone();
    telemetry::observed(router, &telemetry, mediatore_telemetry::Api::User)
        .layer(request_trace())
        .with_state(state)
}

/// What else `/healthz` answers for besides the store: `Err` with the reason while the broker
/// must not be ready (its own SVID expiring with no update, `mediatore_tls::TlsConfigs::readiness`).
pub type Readiness = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// `router` (the [`user_router`]) whose `/healthz` also answers `503 not_ready` while `ready`
/// says no, so the probe takes the replica out of its Services before every guest and
/// gateway is refused at the handshake. Every other route is untouched.
pub fn with_readiness(router: Router, ready: Readiness) -> Router {
    router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let ready = ready.clone();
            async move {
                if req.uri().path() == "/healthz"
                    && let Err(why) = ready()
                {
                    tracing::warn!(%why, "not ready");
                    return ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "not_ready", Some(why))
                        .into_response();
                }
                next.run(req).await
            }
        },
    ))
}

/// The trace layer of both routers, with the span of [`classify::request_span`].
type RequestTrace = tower_http::trace::TraceLayer<
    tower_http::classify::SharedClassifier<tower_http::classify::ServerErrorsAsFailures>,
    fn(&axum::http::Request<axum::body::Body>) -> tracing::Span,
>;

/// The trace layer of both routers: tower-http's, with a span that names the method and the
/// matched route's template and never the URI ([`classify::request_span`]). Its default span
/// carries the path and the query of every request.
pub(crate) fn request_trace() -> RequestTrace {
    tower_http::trace::TraceLayer::new_for_http().make_span_with(
        classify::request_span::<axum::body::Body>
            as fn(&axum::http::Request<axum::body::Body>) -> tracing::Span,
    )
}

// ---------- the workload's output (ADR-0045) ----------

/// `?follow=&since=&tail=&namespace=` on `GET /v1/claims/{name}/logs` (ADR-0045 decision 9).
#[derive(serde::Deserialize, Default, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct LogsQuery {
    /// The sandbox's namespace.
    namespace: Option<String>,
    /// Keep the stream open and send each batch as it is stored.
    #[serde(default)]
    follow: bool,
    /// Only records after this sequence number.
    since: Option<u64>,
    /// Only the newest this many records.
    tail: Option<usize>,
}

/// The longest a follower waits between two reads of the store (ADR-0045 decision 9, amended:
/// a bounded poll of the store in place of a watch on the segments). Since the amendment of
/// 2026-11-20 a batch stored through this replica wakes the follower sooner ([`LogWakes`]);
/// the poll is what serves a follower of a claim whose node writes through another replica,
/// and what notices the claim ending.
const LOG_FOLLOW_POLL: std::time::Duration = std::time::Duration::from_secs(2);

/// One NDJSON line, terminated.
fn ndjson_line<T: serde::Serialize>(value: &T) -> axum::body::Bytes {
    let mut text = serde_json::to_vec(value).unwrap_or_default();
    text.push(b'\n');
    axum::body::Bytes::from(text)
}

/// The claim behind `GET /v1/claims/{name}/logs`: the same owner check as `GET
/// /v1/claims/{name}` (ADR-0045 decision 5), the record (the claim UID the output is keyed by)
/// and the phase the header reports. Outside `dev_mode` a sandbox whose claim never bound has
/// no record and no output: `None`.
async fn owned_record_for_logs(
    st: &AppState,
    headers: &HeaderMap,
    namespace: Option<&str>,
    name: &str,
) -> Result<(Option<ClaimRecord>, ClaimPhase, Subject), ApiError> {
    if st.dev_mode {
        let rec = owned_claim(st, headers, namespace, name).await?;
        let phase = phase_of(&rec);
        let subject = rec.subject.clone();
        return Ok((Some(rec), phase, subject));
    }
    let (namespace, sb) = owned_sandbox(st, headers, namespace, name).await?;
    let phase = response_of(&sb).phase;
    let subject = Subject::from(&sb.spec.subject);
    match st.store.get_claim_by_name(&namespace, name).await {
        Ok(rec) => Ok((Some(rec), phase, subject)),
        Err(StoreError::NotFound(_)) => Ok((None, phase, subject)),
        Err(e) => Err(ApiError::unavailable(e.to_string())),
    }
}

/// Whether a claim's output can still grow: its record is live and bound.
fn claim_has_ended(rec: &ClaimRecord, phase: ClaimPhase) -> bool {
    rec.revoked_at.is_some() || matches!(phase, ClaimPhase::Releasing | ClaimPhase::Failed)
}

/// A store error as the API answers it: an outage of something the store depends on (the
/// sealer's `OpenBao`, ADR-0052) is `503`, which the guest retries and the owner can retry;
/// anything else is `500`.
fn store_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Unavailable(_) => ApiError::unavailable(e.to_string()),
        other => ApiError::internal(other.to_string()),
    }
}

/// One read's outgoing side: the channel the body drains, and what went down it for the audit
/// line (decision 10): counts, never content.
struct Outgoing {
    tx: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, std::convert::Infallible>>,
    bytes: u64,
    records: u64,
}

impl Outgoing {
    /// Send one line; `false` once the reader is gone.
    async fn emit<T: serde::Serialize>(&mut self, value: &T) -> bool {
        // Serialised before the first await: the future holds the line, not the value.
        let line = ndjson_line(value);
        self.emit_raw(line).await
    }

    /// Send one raw line, waiting for room in the channel: a full channel is a reader that
    /// has not caught up, not a reader that left. `false` only once the receiver is dropped,
    /// which is the body being dropped, which is the reader gone.
    async fn emit_raw(&mut self, line: axum::body::Bytes) -> bool {
        self.bytes += line.len() as u64;
        self.tx.send(Ok(line)).await.is_ok()
    }

    /// Send every entry, counting the records; `false` once the reader is gone.
    async fn emit_entries(&mut self, entries: &[LogEntry]) -> bool {
        for e in entries {
            if e.seq().is_some() {
                self.records += 1;
            }
            if !self.emit(e).await {
                return false;
            }
        }
        true
    }

    /// The last line, and why.
    async fn end(&mut self, reason: LogEnd) -> LogEnd {
        self.emit(&LogEndLine::new(reason)).await;
        reason
    }
}

/// `GET /v1/claims/{name}/logs` (ADR-0045 decisions 5, 7, 9 and 10): the claim's stored output
/// to its owner, as NDJSON: a `LogHeader`, each record or gap on its own line, and a last line
/// `{"end": true, "reason": ...}`. With `follow` the broker keeps reading the store, when a
/// batch is stored ([`LogWakes`]) and at least every [`LOG_FOLLOW_POLL`], until the claim ends
/// (`claim_ended`), its record is swept (`ttl`) or the
/// reader goes (`client`, logged, not sent), with an empty line every [`LOG_KEEPALIVE_SECS`]
/// of silence. Without it the stored output is sent and the stream ends: `claim_ended` for a
/// claim that has ended, `client` for a live one, whose output may still grow.
///
/// Only the claim's owner reads (the same check as `GET /v1/claims/{name}`); there is no role
/// that widens it. `501` when the broker stores no output, `503` when the store cannot be read.
/// Every read is one audit line before the first byte and one at the end, with counts and never
/// a byte of the output (decision 10).
#[utoipa::path(
    get,
    path = "/v1/claims/{name}/logs",
    summary = "Read the workload's output.",
    description = "The sandbox's redacted output as NDJSON, for a sandbox created with `workload.logs: true`: a header line, each record or gap on its own line, and a last line `{\"end\": true, \"reason\": ...}`. With `follow` the stream stays open and a batch is sent when it is stored, until the claim ends, its record is swept or the reader goes. Without it the stored output is sent and the stream ends. Only the sandbox's subject reads it, with the same namespace and subject checks as reading its status, and the broker's `logs.enabled` must be on (checked first: `501` before the token is read).",
    tag = "claims",
    security(("bearer" = [])),
    params(("name" = String, Path, description = "The sandbox's name."), LogsQuery),
    responses(
        (status = 200, description = "The workload's redacted output as NDJSON: a header, the records and gaps in sequence, an end line.", body = mediatore_proto::LogLine, content_type = "application/x-ndjson"),
        (status = 401, description = "No bearer token, or one that does not validate.", body = ErrorBody),
        (status = 404, description = "No sandbox the caller may see by that name (`not_found`, detail `no such sandbox`): none in the namespace, a sandbox there that belongs to another subject, a name that is not an RFC 1123 label, or a namespace the caller's groups do not admit. One answer, byte for byte, for all four, so it does not say whether the name is taken.", body = ErrorBody),
        (status = 429, description = "A follow past the followers one sandbox's output, or the broker, holds at once.", body = ErrorBody),
        (status = 501, description = "The broker's logs.enabled is off.", body = ErrorBody),
        (status = 503, description = "The store cannot be read.", body = ErrorBody),
    )
)]
async fn read_logs(
    State(st): State<Shared>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<LogsQuery>,
) -> Result<Response, ApiError> {
    if st.logs.is_none() {
        tracing::warn!(%name, reason = "not_implemented", "workload output read refused");
        return Err(ApiError::not_implemented(
            "logs are not enabled on this broker",
        ));
    }
    let (rec, phase, subject) =
        match owned_record_for_logs(&st, &headers, q.namespace.as_deref(), &name).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(%name, reason = %e.code(), "workload output read refused");
                return Err(e);
            }
        };
    let claim_uid = rec.as_ref().map(|r| r.uid);
    let shown_uid = claim_uid.map_or_else(|| "-".to_owned(), |u| u.to_string());
    // ADR-0100 decision 4: a follower holds a place from here to the end of its stream, and a
    // claim or a replica that holds the most refuses the next before anything is read.
    let slot = match (q.follow, claim_uid) {
        (true, Some(uid)) => {
            let Some(slot) = st.load.follows.admit(uid) else {
                tracing::warn!(claim_uid = %shown_uid, subject = %subject.id, %name, reason = "too_many_followers", "workload output read refused");
                return Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_followers",
                    Some("this sandbox's output has as many followers as the broker holds; close one and retry".to_owned()),
                ));
            };
            Some(slot)
        }
        _ => None,
    };
    let started = std::time::Instant::now();
    tracing::info!(
        claim_uid = %shown_uid,
        subject = %subject.id,
        %name,
        follow = q.follow,
        since = ?q.since,
        tail = ?q.tail,
        "workload output read"
    );
    // The first read before the response starts, so a store that cannot be read is a `503`,
    // never a stream that ends in nothing (decision 7).
    let first = match (claim_uid, q.tail) {
        // With a tail the store reads from the newest, so a long ring is not unsealed whole.
        (Some(uid), Some(n)) => st.store.read_logs_tail(uid, q.since, n).await,
        (Some(uid), None) => st.store.read_logs(uid, q.since).await,
        (None, _) => Ok(mediatore_store::LogChunk::default()),
    }
    .map_err(|e| ApiError::unavailable(e.to_string()))?;
    let (tx, rx) =
        tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::convert::Infallible>>(32);
    let state = st.clone();
    tokio::spawn(async move {
        let (reason, out) = stream_logs(&state, tx, rec, phase, first, &q).await;
        drop(slot);
        tracing::info!(
            claim_uid = %shown_uid,
            subject = %subject.id,
            %name,
            bytes_sent = out.bytes,
            records_sent = out.records,
            duration_ms = started.elapsed().as_millis(),
            reason = ?reason,
            "workload output read ended"
        );
    });
    let body = axum::body::Body::from_stream(futures::stream::unfold(rx, |mut rx| async {
        rx.recv().await.map(|item| (item, rx))
    }));
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response())
}

/// The lines of one read, sent as produced; returns why it ended and what was sent.
async fn stream_logs(
    st: &AppState,
    tx: tokio::sync::mpsc::Sender<Result<axum::body::Bytes, std::convert::Infallible>>,
    rec: Option<ClaimRecord>,
    phase: ClaimPhase,
    first: mediatore_store::LogChunk,
    q: &LogsQuery,
) -> (LogEnd, Outgoing) {
    let mut out = Outgoing {
        tx,
        bytes: 0,
        records: 0,
    };
    let header = LogHeader {
        truncated_before: first.truncated_before,
        claim_phase: format!("{phase:?}"),
    };
    if !out.emit(&header).await {
        return (LogEnd::Client, out);
    }
    let entries = match q.tail {
        Some(n) => mediatore_store::tail_entries(first.entries, n),
        None => first.entries,
    };
    if !out.emit_entries(&entries).await {
        return (LogEnd::Client, out);
    }
    let Some(rec) = rec else {
        // No record: the claim never bound, nothing can arrive.
        let reason = out.end(LogEnd::ClaimEnded).await;
        return (reason, out);
    };
    let ended = claim_has_ended(&rec, phase);
    if !q.follow || ended {
        let reason = out
            .end(if ended {
                LogEnd::ClaimEnded
            } else {
                LogEnd::Client
            })
            .await;
        return (reason, out);
    }
    // Following: the cursor is the ring's highest seq, whatever `tail` cut.
    let cursor = first.last_seq.or(q.since);
    let reason = follow_logs(st, &mut out, rec, cursor, first.truncated_before).await;
    (reason, out)
}

/// The `follow` loop (decision 9, amended 2026-11-20): read the store from `cursor` when a
/// batch for the claim is stored through this replica ([`LogWakes`]) or after
/// [`LOG_FOLLOW_POLL`], whichever comes first, send what is new, end with the claim
/// (`claim_ended`), with its record's sweep (`ttl`), with the reader (`client`, not sent) or with
/// the broker's shutdown (`client`, sent: [`LogWakes::close`]); an empty line every
/// [`LOG_KEEPALIVE_SECS`] of silence. A wake carries nothing: what a follower is sent is always
/// what a read of the store returned.
async fn follow_logs(
    st: &AppState,
    out: &mut Outgoing,
    mut rec: ClaimRecord,
    mut cursor: Option<u64>,
    mut truncated: u64,
) -> LogEnd {
    let mut last_sent = std::time::Instant::now();
    let mut wake = st.log_wakes.follow(rec.uid);
    // The first read is at once: a batch stored between the read that opened the stream and
    // the line above woke nobody.
    let mut waits = false;
    loop {
        if waits {
            tokio::select! {
                () = wake.woken() => {}
                () = tokio::time::sleep(LOG_FOLLOW_POLL) => {}
                () = st.log_wakes.closed() => {}
            }
        }
        waits = true;
        if st.log_wakes.is_closing() {
            // The broker is going: the reader is told to connect again, and resumes after the
            // last record it printed (`since`) at whichever replica answers.
            return out.end(LogEnd::Client).await;
        }
        // Before the read, so a batch stored during it is one more read and not a lost wake.
        wake.mark_seen();
        if out.tx.is_closed() {
            return LogEnd::Client;
        }
        rec = match st.store.get_claim(rec.uid).await {
            Ok(r) => r,
            Err(StoreError::NotFound(_)) => {
                // Swept while being followed: the retention ran out (decision 7).
                return out.end(LogEnd::Ttl).await;
            }
            Err(e) => {
                tracing::warn!(claim_uid = %rec.uid, error = %e, "store unreadable while following output");
                continue;
            }
        };
        let ended = claim_has_ended(&rec, phase_of(&rec));
        let chunk = match st.store.read_logs(rec.uid, cursor).await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(claim_uid = %rec.uid, error = %e, "store unreadable while following output");
                continue;
            }
        };
        // The ring dropped stored records since the last read, and the first new record is
        // not the cursor's successor: records this follower never saw are gone. The count is
        // what the ring dropped in between, an upper bound on what was missed.
        let first_seq = chunk.entries.iter().find_map(LogEntry::seq);
        if chunk.truncated_before > truncated
            && let (Some(c), Some(f)) = (cursor, first_seq)
            && f > c + 1
        {
            let gap = LogGap {
                lost_stdout: chunk.truncated_before - truncated,
                lost_stderr: 0,
                unreadable: 0,
            };
            if !out.emit(&LogEntry::Gap(gap)).await {
                return LogEnd::Client;
            }
            tracing::info!(claim_uid = %rec.uid, dropped = gap.lost_stdout, "a follower missed output the ring dropped");
        }
        truncated = chunk.truncated_before;
        if !chunk.entries.is_empty() {
            if !out.emit_entries(&chunk.entries).await {
                return LogEnd::Client;
            }
            last_sent = std::time::Instant::now();
        }
        if let Some(l) = chunk.last_seq {
            cursor = Some(cursor.map_or(l, |c| c.max(l)));
        }
        if ended {
            return out.end(LogEnd::ClaimEnded).await;
        }
        if last_sent.elapsed() >= std::time::Duration::from_secs(LOG_KEEPALIVE_SECS) {
            if !out.emit_raw(axum::body::Bytes::from_static(b"\n")).await {
                return LogEnd::Client;
            }
            last_sent = std::time::Instant::now();
        }
    }
}

/// The claim a node's output batch is for: its live claim, or the claim a trap ended on it
/// while [`tripwires::LOGS_AFTER_A_TRIP`] has not passed since `tripped.recorded_at`, so that
/// the final line naming the trap and the workload's last output reach the owner (ADR-0069
/// decision 7 step 4, amended 2026-11-27). Only the node's own claim, the live one or else
/// the last it was bound to; `None` for anything else, a store that fails included.
async fn logs_claim_of(st: &AppState, node: &NodeRecord) -> Option<ClaimRecord> {
    let rec = match st.store.get_claim_by_node(&node.node_id).await {
        Ok(rec) if rec.tripped.is_none() => return Some(rec),
        Ok(rec) => rec,
        // No live claim: only one a trap ended is still taken.
        Err(_) => st.store.last_claim_by_node(&node.node_id).await.ok()?,
    };
    let tripped = rec.tripped.as_ref()?;
    let grace = SignedDuration::try_from(tripwires::LOGS_AFTER_A_TRIP).ok()?;
    let within = Timestamp::now().duration_since(tripped.recorded_at) <= grace;
    (within && rec.node_id.as_deref() == Some(node.node_id.as_str())).then_some(rec)
}

/// `POST /v1/me/logs` (ADR-0045 decisions 4, 8 and 9): the claim's node, over the node SVID,
/// ships a batch of the workload's output, redacted in the VM. The broker re-validates the
/// shape and the sizes and does not redact again: it cannot know which secrets the jail was
/// given, so redaction is the guest's, before the output left the VM. A node with no live
/// claim (the guest flushing after the claim ended) is `204` and the batch is dropped, as a
/// late exit is, but for a claim a trap ended, whose node may ship for a grace after the trip
/// ([`logs_claim_of`]). `501` when the broker stores no output; `400 logs_not_requested` for a claim
/// that did not opt in; `413` over [`MAX_LOG_BATCH_BYTES`]; `429` with `Retry-After` beyond two
/// batches a second. A batch is stored before it is acknowledged, and once it is stored the
/// claim's followers on this replica are woken ([`LogWakes`]). The text is never logged, only
/// counts.
async fn ingest_logs(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(body): Json<LogBatch>,
) -> Result<Response, ApiError> {
    let Some(limits) = st.logs else {
        return Err(ApiError::not_implemented(
            "logs are not enabled on this broker",
        ));
    };
    let peer = peer.as_ref().map(|e| &e.0);
    let node = node_of_peer(&st, &headers, peer, route::ME_LOGS).await?;
    let Some(rec) = logs_claim_of(&st, &node).await else {
        tracing::debug!("a node shipped output with no live claim bound; dropped");
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    if !rec.workload.logs {
        return Err(ApiError::bad_request(
            "logs_not_requested",
            "this claim did not opt in to output capture (workload.logs)",
        ));
    }
    body.validate()
        .map_err(|e| ApiError::bad_request("invalid_log_batch", e))?;
    let bytes = body.text_bytes();
    if bytes > MAX_LOG_BATCH_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "batch_too_large",
            Some(format!(
                "{bytes} bytes of record text, over the {MAX_LOG_BATCH_BYTES} limit"
            )),
        ));
    }
    if !st.log_limiter.allow(rec.uid) {
        tracing::info!(claim_uid = %rec.uid, records = body.records.len(), bytes, "output batch rate-limited (ADR-0045 decision 4)");
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, LOG_RETRY_AFTER_SECS.to_string())],
            Json(ErrorBody {
                error: "too_many_batches".into(),
                detail: Some("two batches per second per claim".into()),
            }),
        )
            .into_response());
    }
    // Every claim's output together (decision 4, amended 2026-12-11): past the bound the node
    // is asked to wait, as for the rate, and keeps counting what it cannot queue meanwhile, so
    // the loss reaches the owner as a gap once room comes back.
    let wanted = u64::try_from(bytes).unwrap_or(u64::MAX);
    if !st
        .log_budget
        .admit(st.store.as_ref(), wanted)
        .await
        .map_err(store_error)?
    {
        tracing::warn!(
            claim_uid = %rec.uid,
            records = body.records.len(),
            bytes,
            "output batch refused: the stored output of every claim is at logs.max_total_bytes (ADR-0045 decision 4)"
        );
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(
                header::RETRY_AFTER,
                mediatore_proto::LOG_FULL_RETRY_AFTER_SECS.to_string(),
            )],
            Json(ErrorBody {
                error: "log_storage_full".into(),
                detail: Some("the broker's store of workload output is full".into()),
            }),
        )
            .into_response());
    }
    // The store logs a ring that dropped its oldest records (decision 4): it knows without
    // reading the ring again.
    let outcome = st
        .store
        .append_logs(&rec, &body, &limits)
        .await
        .map_err(store_error)?;
    tracing::debug!(
        claim_uid = %rec.uid,
        records = body.records.len(),
        stored = outcome.stored,
        ignored = outcome.ignored,
        bytes,
        dropped_stdout = body.dropped_stdout,
        dropped_stderr = body.dropped_stderr,
        "output batch stored"
    );
    // After the store took it, never before: a follower reads the store, and must find it.
    if outcome.stored > 0 {
        st.log_wakes.wake(rec.uid);
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---------- sandbox-facing ----------

/// The body of `POST /v1/nodes`, read in two steps so that what is wrong with an
/// attestation is said as that (ADR-0049 decision 8): an `attestation` that is not one of
/// the known kinds, or carries a field its kind does not have, is `400 invalid_attestation`
/// and never ignored. Anything else that does not fit the registration is `422`, as the
/// body extractor answered before there was an attestation to read.
fn node_registration(body: serde_json::Value) -> Result<NodeRegistration, ApiError> {
    if let Some(attestation) = body.get("attestation").filter(|a| !a.is_null())
        && let Err(e) = serde_json::from_value::<mediatore_proto::Attestation>(attestation.clone())
    {
        return Err(ApiError::bad_request(
            error_code::INVALID_ATTESTATION,
            format!("attestation: {e}"),
        ));
    }
    serde_json::from_value(body).map_err(|e| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_registration",
            Some(e.to_string()),
        )
    })
}

/// The node a registration is for: its key and its agent ID, derived from the attestation
/// it names with the one pair of functions the watcher declares node entries with
/// (ADR-0049 decision 8). Every refusal is a `400`; nothing is derived from a registration
/// that names no single attestation or an invalid one.
fn registered_identity(naming: &Naming, reg: &NodeRegistration) -> Result<NodeIdentity, ApiError> {
    let invalid_ek_hash = || {
        ApiError::bad_request(
            error_code::INVALID_EK_HASH,
            "ek_hash must be 64 lowercase hex characters",
        )
    };
    let attestation = reg.resolve().map_err(|e| match e {
        // Absent means tpm, read from the top-level ek_hash: an empty one is the bad hash
        // it always was.
        mediatore_proto::AttestationError::Missing => invalid_ek_hash(),
        other => ApiError::bad_request(error_code::INVALID_ATTESTATION, other.to_string()),
    })?;
    if let mediatore_proto::Attestation::Tpm { ek_hash } = &attestation
        && !is_ek_hash(ek_hash)
    {
        return Err(invalid_ek_hash());
    }
    // What is left to refuse is an x509pop name outside the path-segment alphabet.
    NodeIdentity::of(naming, &NodeAttestation::from(&attestation))
        .map_err(|e| ApiError::bad_request(error_code::INVALID_ATTESTATION, e.to_string()))
}

async fn register_node(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<NodeRegistered>, ApiError> {
    let peer = peer_spiffe_id(&st, peer.as_ref().map(|e| &e.0), &headers)?;
    let reg = node_registration(body)?;
    let node = registered_identity(&st.naming, &reg)?;
    // The peer's SVID is the node entry's, and the node entry was declared by the watcher
    // for exactly one attestation: a guest can register only the attestation whose key SPIRE
    // issued it. For an x509pop node the key is a hash of the agent ID, so the names sent
    // must be the names attested under.
    let expected = st.naming.node_id(&node.key);
    if peer != expected {
        // ADR-0070: a claim or the authorizer registering a node. A node registering another
        // node's EK is not a class.
        classify::foreign_route(&st, &peer, route::NODES);
        return Err(ApiError::forbidden(format!(
            "peer {peer} may not register {expected}"
        )));
    }
    // The sandbox username width the guest says it creates (ADR-0101 decision 3): the 96-bit
    // name, or nothing from a guest that predates the declaration. Anything else would bind
    // claims to entries no process of the node matches.
    if mediatore_proto::username_hash_len(reg.username_hash_len).is_none() {
        return Err(ApiError::bad_request(
            error_code::INVALID_USERNAME_HASH_LEN,
            format!(
                "username_hash_len must be {} or absent",
                mediatore_proto::USERNAME_HASH_LEN
            ),
        ));
    }
    // The proxy's own user (ADR-0110 decision 3): only a guest that creates the wide sandbox
    // name declares it, and the entry would select an `sp-` name no such guest pairs with the
    // legacy one.
    if reg.proxy_user && reg.username_hash_len != Some(mediatore_proto::USERNAME_HASH_LEN_DECLARED)
    {
        return Err(ApiError::bad_request(
            error_code::INVALID_PROXY_USER,
            format!(
                "proxy_user may be declared only beside username_hash_len {}",
                mediatore_proto::USERNAME_HASH_LEN
            ),
        ));
    }
    // A key already registered under another agent ID (first presented under the other
    // attestor): answering 200 with the ID derived here would tell the guest something the
    // record does not say, and its claims would be parented to the stored one. Refused, and
    // nothing changes; the store refuses the same on its own (a race, another replica).
    match st.store.get_node(&node.key).await {
        Ok(existing) if existing.node_id != node.agent_id => {
            tracing::warn!(node_key = %node.key, stored_agent_id = %existing.node_id, agent_id = %node.agent_id, "node registration refused: the key is registered under another agent ID");
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                error_code::NODE_IDENTITY_CONFLICT,
                Some(format!(
                    "node key {} is registered under another agent ID; an operator deletes the SandboxNode of that name to let it register again",
                    node.key
                )),
            ));
        }
        Ok(_) | Err(StoreError::NotFound(_)) => {}
        Err(e) => return Err(ApiError::internal(e.to_string())),
    }
    // The node's SPIRE *agent* ID is what parents its entries and keys claim lookups. It is
    // stored as derived here and never recomputed from the key.
    st.store
        .put_node(NodeRecord {
            ek_hash: node.key.clone(),
            node_id: node.agent_id.clone(),
            dmi_uuid: reg.dmi_uuid,
            hostname: reg.hostname,
            provider: reg.provider,
            banned: false,
            registered_at: Timestamp::now(),
            username_hash_len: reg.username_hash_len,
            proxy_user: reg.proxy_user,
        })
        .await
        .map_err(|e| match e {
            StoreError::Conflict(d) => ApiError::new(StatusCode::CONFLICT, "duplicate_ek", Some(d)),
            other => ApiError::internal(other.to_string()),
        })?;
    // The first record stands (a reboot changes nothing), its width and proxy user included:
    // what the node's entries select and GET /v1/me names is the stored scheme, not this
    // request's.
    let scheme = st
        .store
        .get_node(&node.key)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .user_scheme();
    tracing::info!(node_key = %node.key, agent_id = %node.agent_id, dmi = %reg.dmi_uuid, username_hash_len = ?scheme.username_hash_len, proxy_user = scheme.proxy_user, "node registered");
    if scheme.username_hash_len.is_none() {
        tracing::warn!(
            node_key = %node.key,
            "node registered by a guest that declares no sandbox username width: its claims select the 48-bit name until the pool member is replaced with a current image; the next release refuses it (ADR-0101)"
        );
    }
    if !scheme.proxy_user {
        tracing::warn!(
            node_key = %node.key,
            "node registered by a guest that declares no proxy user: its claim entries select the sandbox user, whose uid the jailed workload shares, until the pool member is replaced with a current image; the next release refuses it (ADR-0110)"
        );
    }

    // Dev binder, other direction: a pending claim may have been waiting for a node.
    if st.dev_mode
        && st.store.get_claim_by_node(&node.agent_id).await.is_err()
        && let Ok(claims) = st.store.list_claims().await
        && let Some(pending) = claims
            .iter()
            .filter(|c| c.entry_id.is_none() && c.revoked_at.is_none())
            .min_by_key(|c| c.created_at)
        && let Err(e) = reconciler(&st).bind(pending.uid, &node, scheme).await
    {
        tracing::warn!(uid = %pending.uid, error = %e, "dev bind on registration failed");
    }

    Ok(Json(NodeRegistered {
        node_id: node.agent_id,
    }))
}

/// The registered node the peer is: a node identity of this trust domain whose node key (a TPM
/// node's EK hash, an x509pop node's hash of its agent ID) is in the register. Every route of the node surface starts here; `POST /v1/me/trip` stops here,
/// since a trip report can come from a node whose claim has ended, or that has none
/// (ADR-0069 decision 9, ADR-0070 decision 8).
///
/// `route` is the template of the route asking, for the audit line of a refusal ADR-0070
/// classifies: a claim or the authorizer here is `foreign_route`, and a node the register does
/// not hold is `no_record`. Neither changes the refusal.
async fn node_of_peer(
    st: &Shared,
    headers: &HeaderMap,
    peer: Option<&PeerSpiffeId>,
    route: &'static str,
) -> Result<NodeRecord, ApiError> {
    let peer = peer_spiffe_id(st, peer, headers)?;
    // The node key: a TPM node's EK hash, an x509pop node's hash of its agent ID.
    let Some(node_key) = st.naming.node_ek_from(&peer) else {
        classify::foreign_route(st, &peer, route);
        return Err(ApiError::forbidden("peer is not a node identity"));
    };
    // ADR-0100 decision 3: a bucket per node before the register is read, so a node asking in
    // a loop costs the API server nothing past it. The exit is sent once and must land, as on
    // the per-claim bucket (`node_report_allowed`).
    if route != route::ME_EXIT && !st.load.node.allow(load::key_of(&[node_key.as_str()])) {
        tracing::debug!(%node_key, route, "node call rate-limited");
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            Some("too many calls from this node".to_owned()),
        ));
    }
    st.store.get_node(&node_key).await.map_err(|e| {
        // Only a node the register does not hold: a store that failed says nothing of it.
        if matches!(e, StoreError::NotFound(_)) {
            classify::no_record(st, &peer, route);
        }
        ApiError::forbidden("node not registered")
    })
}

/// The live claim bound to the node the peer is: the node identity, registered, with a
/// claim (`GET /v1/me` and `POST /v1/me/report` share it). A claim a trap ended is no claim
/// here from the moment `tripped` is on its record, before its release lands (ADR-0069
/// decision 9): its guest is handed nothing to start or restart a workload with.
async fn claim_of_node_peer(
    st: &Shared,
    headers: &HeaderMap,
    peer: Option<&PeerSpiffeId>,
    route: &'static str,
) -> Result<ClaimRecord, ApiError> {
    let node = node_of_peer(st, headers, peer, route).await?;
    let rec = st
        .store
        .get_claim_by_node(&node.node_id)
        .await
        .map_err(|_| no_claim())?;
    if rec.tripped.is_some() {
        return Err(no_claim());
    }
    Ok(rec)
}

/// What a node with no live claim is told.
fn no_claim() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "no_claim",
        Some("no live claim bound to this node".into()),
    )
}

/// ADR-0092 decision 1: the longest a `GET /v1/me` is held, whatever it asks for. Below the guest's
/// 30 second read bound and well below a load balancer's idle timeout.
const ME_MAX_HOLD_SECS: u64 = 25;
/// ADR-0092 decision 4: the most `GET /v1/me` held in a process at once. A request past it is
/// answered at once, as if it had asked for no hold.
const ME_MAX_HELD: usize = 1024;

/// The nodes whose `GET /v1/me` is held now (ADR-0092 decision 4), by node ID: one hold per node,
/// and `ME_MAX_HELD` in all. A process-wide set, as [`WITHHELD_WARNINGS`] is a process-wide
/// limiter: it holds nothing of any size, and a request that finds it full is simply not held.
static ME_HELD: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

/// A node's place among the held calls, given back when it is dropped.
struct MeHold(String);

impl MeHold {
    /// A place for `node_id`, or `None` when it holds one already or the process holds the most.
    fn take(node_id: &str) -> Option<Self> {
        let mut held = ME_HELD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (held.len() < ME_MAX_HELD && held.insert(node_id.to_owned()))
            .then(|| Self(node_id.to_owned()))
    }
}

impl Drop for MeHold {
    fn drop(&mut self) {
        ME_HELD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

/// ADR-0092 decision 1: the whole seconds a `Prefer: wait=<seconds>` asks for, `None` when there
/// is none, it is `0`, or it is not a whole number. Other preferences in the header are ignored.
fn wait_asked(headers: &HeaderMap) -> Option<u64> {
    headers
        .get_all(header::HeaderName::from_static("prefer"))
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|token| token.split_once('='))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("wait"))
        .find_map(|(_, value)| value.trim().trim_matches('"').parse::<u64>().ok())
        .filter(|secs| *secs > 0)
}

/// The per-claim limit on what a node writes to its claim's record with `POST /v1/me/report`:
/// each is a store write and a log line, so it spends from the claim's bucket, the one
/// `POST /v1/token` spends from, and is `429 rate_limited` beyond it. `POST /v1/me/exit` is
/// not limited: the guest sends it once, a refused one would leave the claim to its deadline,
/// and it releases the claim, so a second one finds no live claim.
fn node_report_allowed(st: &AppState, claim_uid: Uuid) -> Result<(), ApiError> {
    if st.limiter.allow(claim_uid) {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        Some("too many reports for this claim".to_owned()),
    ))
}

/// `POST /v1/me/exit` (ADR-0033 decision 2): the guest, over the node SVID, says the
/// workload exited and its restart policy ends the claim, or, with a `reason` (ADR-0076), that
/// the claim's image could not be pulled and no workload ran. The exit goes on the record (and
/// the audit line with it), and the claim is released as `DELETE /v1/claims/{name}` releases
/// it: through the `AgentSandbox` with a cluster, directly in `dev_mode`. A node with no
/// live claim (the guest late, the claim already released) is `204` all the same.
///
/// A claim a trap ended is not released here, whenever its `tripped` lands (ADR-0069 decision
/// 9, amended 2026-11-27): an exit that finds it on the record writes nothing and deletes
/// nothing, and one whose write landed first reads the record again before the delete and
/// stops there if `tripped` is on it by then. The trip releases the claim itself, and its
/// `AgentSandbox`, with the status that says why it ended, goes only with the retention sweep.
async fn exit(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(body): Json<GuestExit>,
) -> Result<StatusCode, ApiError> {
    let peer = peer.as_ref().map(|e| &e.0);
    let rec = match claim_of_node_peer(&st, &headers, peer, route::ME_EXIT).await {
        Ok(rec) => rec,
        Err(e) if e.status == StatusCode::NOT_FOUND => {
            tracing::debug!("a node reported an exit with no live claim bound; nothing to end");
            return Ok(StatusCode::NO_CONTENT);
        }
        Err(e) => return Err(e),
    };
    match body.reason {
        // The guest ended the claim before any workload ran (ADR-0076): the reason is a closed
        // set, so the line carries the kind of the failure and nothing the registry said.
        Some(mediatore_proto::ExitReason::PullFailed { attempts, error }) => tracing::warn!(
            claim_uid = %rec.uid,
            subject = %rec.subject.id,
            reason = "pull_failed",
            attempts,
            error = error.as_str(),
            image = %rec.workload.image,
            "the claim's image could not be pulled and the guest ends the claim (ADR-0076)"
        ),
        // The guest verifies policy bundles and did not accept what it was handed (ADR-0119).
        Some(mediatore_proto::ExitReason::PolicyRefused { error }) => tracing::warn!(
            claim_uid = %rec.uid,
            subject = %rec.subject.id,
            reason = "policy_refused",
            error = error.as_str(),
            policy_uid = rec.policy_uid.as_deref(),
            "the guest refused the claim against its signed policy bundle and ends it (ADR-0119)"
        ),
        None => tracing::info!(
            claim_uid = %rec.uid,
            subject = %rec.subject.id,
            code = ?body.code,
            signal = ?body.signal,
            restarts = body.restarts,
            restart = %rec.workload.restart,
            "workload exited and its restart policy ends the claim (ADR-0033)"
        ),
    }
    let exited = WorkloadExit {
        exited_at: Timestamp::now(),
        exit: body,
    };
    // The exit is put on the record as it is when it is written (ADR-0057 decision 5), and
    // nothing else of the copy read above is carried over; never on a record a trap ended.
    let mut tripped = false;
    let written = modify_claim(st.store.as_ref(), rec.uid, |mut fresh| {
        tripped = fresh.tripped.is_some();
        if tripped {
            return None;
        }
        fresh.exit = Some(exited.clone());
        Some(fresh)
    })
    .await;
    match written {
        Ok(Modified::Unchanged) if tripped => {
            tracing::info!(claim_uid = %rec.uid, "exit for a claim a trap ended: nothing written, nothing deleted (ADR-0069 decision 9)");
            return Ok(StatusCode::NO_CONTENT);
        }
        Ok(Modified::Written | Modified::Unchanged) => {}
        Ok(Modified::Released) | Err(StoreError::NotFound(_)) => {
            // Ended already: the exit is in the line above and not on the record.
            tracing::debug!(claim_uid = %rec.uid, "exit for a claim that has ended already; nothing to end");
            return Ok(StatusCode::NO_CONTENT);
        }
        Err(e) => {
            // The record was busy, or the write failed. The release goes ahead all the
            // same: a claim is never left to its deadline because its record could not
            // take the exit. A release carries no precondition.
            tracing::warn!(claim_uid = %rec.uid, error = %e, "the exit could not be put on the record; the claim is released all the same");
        }
    }
    if st.dev_mode {
        reconciler(&st)
            .release(rec.uid, Release::new("workload_exited", "guest"))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else {
        let front = st
            .sandboxes
            .as_ref()
            .ok_or_else(|| ApiError::not_implemented("claim release via the kubernetes api"))?;
        if tripped_since(&st, rec.uid).await? {
            tracing::info!(claim_uid = %rec.uid, "a trap ended the claim while its exit was written: its sandbox is not deleted (ADR-0069 decision 9)");
            return Ok(StatusCode::NO_CONTENT);
        }
        front.delete(&rec.namespace, &rec.name).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Whether claim `uid`'s record carries `tripped` now: read again just before an exit deletes
/// the claim's `AgentSandbox`. A record that is gone has nothing to keep. One that cannot be
/// read is not deleted on a guess (a `tripped` this build cannot read makes the record
/// unreadable): the exit fails, the guest may send it again, and the deadline ends the claim
/// otherwise.
async fn tripped_since(st: &AppState, uid: Uuid) -> Result<bool, ApiError> {
    match st.store.get_claim(uid).await {
        Ok(rec) => Ok(rec.tripped.is_some()),
        Err(StoreError::NotFound(_)) => Ok(false),
        Err(e) => {
            tracing::warn!(claim_uid = %uid, error = %e, "the record could not be read again before an exit's release; the sandbox is not deleted");
            Err(store_error(e))
        }
    }
}

/// `POST /v1/me/report` (ADR-0029 decision 5): the guest, over the node SVID, says what it
/// pulled and loaded before the workload started; kept on the claim's record, shown to the
/// subject on `GET /v1/claims/{name}`, logged in the audit line when the claim is swept. One line
/// per report; a host table missing where gateways exist is said at `warn`.
async fn report(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(body): Json<GuestReport>,
) -> Result<StatusCode, ApiError> {
    let peer = peer.as_ref().map(|e| &e.0);
    let rec = claim_of_node_peer(&st, &headers, peer, route::ME_REPORT).await?;
    node_report_allowed(&st, rec.uid)?;
    body.validate()
        .map_err(|e| ApiError::bad_request("invalid_report", e))?;
    if body.host_table == HostTable::Missing {
        tracing::warn!(claim_uid = %rec.uid, "the guest found no host table where the environment has gateways (ADR-0029)");
    }
    tracing::info!(
        claim_uid = %rec.uid,
        image_digest = %body.image_digest,
        sandbox_ruleset_sha256 = %body.sandbox_ruleset_sha256,
        host_table = ?body.host_table,
        stages = body.stages.len(),
        "guest report recorded"
    );
    let report = ClaimReport {
        reported_at: Timestamp::now(),
        report: body,
    };
    // The report is put on the record as it is when it is written (ADR-0057 decision 5);
    // nothing else of the copy read above is carried over.
    let written = modify_claim(st.store.as_ref(), rec.uid, |mut fresh| {
        fresh.report = Some(report.clone());
        Some(fresh)
    })
    .await;
    match written {
        Ok(Modified::Written | Modified::Unchanged) => Ok(StatusCode::NO_CONTENT),
        // Released or gone since the lookup: what a node with no live claim is told.
        Ok(Modified::Released) | Err(StoreError::NotFound(_)) => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "no_claim",
            Some("no live claim bound to this node".into()),
        )),
        // Every attempt lost to another write: nothing was written, the guest may send it
        // again.
        Err(StoreError::Conflict(_)) => Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "record_busy",
            Some("the claim's record is being written; send the report again".into()),
        )),
        Err(e) => Err(store_error(e)),
    }
}

/// What `GET /v1/me` hands the guest for `rec` now: the ruleset's destinations and the
/// proxy's routes. One function, so ADR-0061's comparison reads exactly what a guest would be
/// given.
fn handed(st: &AppState, rec: &ClaimRecord) -> (Vec<Endpoint>, Vec<Route>) {
    // The destinations are the claim's audiences' (ADR-0020 decision 2): an audience that
    // declares none contributes none, and the jail reaches the broker only. Plus, in
    // `policy.egress: enforce`, the direct egress of its bundle the gateway serves
    // (ADR-0030), the same list the gateway is given.
    let audience_endpoints = audience_egress(st, rec);
    let direct = served_direct_egress(st, rec, &audience_endpoints);
    let mut egress = audience_endpoints;
    egress.extend(direct.iter().map(|(e, _)| e.clone()));
    // A registry audience's endpoints are the puller's, never the workload's (ADR-0063 decision 5): the jail's
    // destinations leave them out, and their routes are pull-only.
    let pull = pull_endpoints(st, rec);
    egress.retain(|e| !pull.contains(e));
    egress.sort();
    egress.dedup();
    // The proxy's routes (ADR-0025 decision 4): the same destinations, each with its
    // audience and that audience's rules; the config guarantees one audience per endpoint.
    // A direct entry gets a route with no audience and no credential (decision 8): the
    // proxy forwards bare, and the gateway, not the proxy, is what admits it.
    let view = st.view(&rec.namespace);
    let mut routes: Vec<Route> = claim_audiences(st, rec)
        // `effective` reads the catalog again: a definition withdrawn in between is skipped,
        // never assumed present (ADR-0055 decision 2). An audience whose CA is not held has no
        // route rather than one pinned to the public roots (ADR-0084 decision 4).
        .filter(|a| !view.ca_withheld(a))
        .filter_map(|a| effective(st, rec, a).map(|eff| (a, eff)))
        .flat_map(|(a, eff)| {
            let rules = eff.rules;
            eff.egress.into_iter().map(move |e| (a, e, rules.clone()))
        })
        .map(|(a, e, rules)| Route {
            // ADR-0069 decision 6: an audience that carries the agent's own conversation is
            // marked, and the proxy then matches bait in its headers, path and query only. The
            // mark is the file's, or under `bundles` the one signed in the audience bundle.
            traps_body: view.traps_body(a),
            audience: Some(a.clone()),
            endpoint: e,
            rules,
            ca_pem: view.ca(a),
            credential: if view.no_credential(a) {
                Credential::None
            } else if view.inject(a).is_some() {
                // ADR-0040: the gateway places it; the proxy never asks for a token.
                Credential::Gateway
            } else {
                Credential::Token
            },
            // ADR-0032 decision 2 and ADR-0035: where a `via: secret` or a delegated
            // credential goes, when not `Authorization`; the proxy owns that header on
            // every route (ADR-0025 decision 3).
            credential_header: view
                .secret(a)
                .filter(|sec| sec.header != "authorization")
                .map(|sec| sec.header.clone())
                .or_else(|| {
                    view.delegated(a)
                        .filter(|d| d.header != "authorization")
                        .map(|d| d.header.clone())
                }),
            // ADR-0040: the gateways' inject port, on the routes of an audience placed
            // there; every other route is placed by the proxy.
            inject_port: view.inject(a).is_some().then_some(st.inject_port).flatten(),
            pull_only: view.is_registry(a),
            // Roadmap 19, register row K-2: the file's `key_exchange`, or the bundle's signed
            // `keyExchange` (ADR-0089 decision 2).
            key_exchange: view.key_exchange(a),
        })
        .chain(direct.into_iter().map(|(e, key_exchange)| Route {
            // A policy bundle's direct egress: the entry's signed `keyExchange` (ADR-0089
            // decision 4).
            key_exchange,
            traps_body: mediatore_proto::trip::TrapsBody::Match,
            audience: None,
            endpoint: e,
            rules: vec![],
            ca_pem: None,
            credential: Credential::None,
            credential_header: None,
            inject_port: None,
            pull_only: false,
        }))
        .collect();
    routes.sort_by(|a, b| {
        a.endpoint
            .cmp(&b.endpoint)
            .then(a.audience.cmp(&b.audience))
    });
    routes.dedup();
    (egress, routes)
}

/// One warning a minute per claim at most for a withheld route (ADR-0088 decision 2): the
/// per-claim bucket of `POST /v1/token` (ADR-0013 decision 5), an instance of its own.
static WITHHELD_WARNINGS: std::sync::LazyLock<Limiter> =
    std::sync::LazyLock::new(|| Limiter::new(1));

/// ADR-0088 decision 2: a guest that does not list `key_exchange` in `Mediatore-Route-Fields`
/// would ignore the field and dial hybrid-first, so it is handed no `hybrid-only` route, and
/// the jail none of those routes' endpoints (one another kept route reaches stays). Every other
/// route is unchanged. Logs the withheld audiences, never a token.
fn withhold_undeclared(
    rec: &ClaimRecord,
    headers: &HeaderMap,
    egress: Vec<Endpoint>,
    routes: Vec<Route>,
) -> (Vec<Endpoint>, Vec<Route>) {
    use mediatore_proto::tls::KeyExchange;
    let declared = guest_declares(headers, mediatore_proto::ROUTE_FIELD_KEY_EXCHANGE);
    if declared
        || routes
            .iter()
            .all(|r| r.key_exchange != KeyExchange::HybridOnly)
    {
        return (egress, routes);
    }
    let (withheld, kept): (Vec<Route>, Vec<Route>) = routes
        .into_iter()
        .partition(|r| r.key_exchange == KeyExchange::HybridOnly);
    if WITHHELD_WARNINGS.allow(rec.uid) {
        let audiences: std::collections::BTreeSet<&str> =
            withheld.iter().map(Route::audience_label).collect();
        for audience in audiences {
            tracing::warn!(claim_uid = %rec.uid, %audience, "a hybrid-only route is withheld from a guest that does not declare key_exchange (Mediatore-Route-Fields; ADR-0088, roadmap 19, register row K-2)");
        }
    }
    let egress = egress
        .into_iter()
        .filter(|e| {
            !withheld.iter().any(|r| &r.endpoint == e) || kept.iter().any(|r| &r.endpoint == e)
        })
        .collect();
    (egress, kept)
}

/// `GET /v1/me`. With `Prefer: wait=<seconds>` a node with no live claim is held for up to
/// [`ME_MAX_HOLD_SECS`] and answered the moment one is bound to it (ADR-0092); the answer to a
/// request that was held, a `404` at the end included, carries `Preference-Applied: wait=<n>`.
async fn me(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
) -> Response {
    let mut applied = None;
    let answer = me_answer(&st, &headers, peer.as_ref().map(|e| &e.0), &mut applied).await;
    let mut response = match answer {
        Ok(me) => Json(me).into_response(),
        Err(e) => e.into_response(),
    };
    if let Some(secs) = applied
        && let Ok(value) = header::HeaderValue::from_str(&format!("wait={secs}"))
    {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("preference-applied"), value);
    }
    response
}

/// What `GET /v1/me` answers, and in `applied` the seconds it held the call for, if it did.
async fn me_answer(
    st: &Shared,
    headers: &HeaderMap,
    peer: Option<&PeerSpiffeId>,
    applied: &mut Option<u64>,
) -> Result<Me, ApiError> {
    let st = st.clone();
    // The caller is known before anything is held (ADR-0092 decision 2).
    let node = node_of_peer(&st, headers, peer, route::ME).await?;
    let rec = match st.store.get_claim_by_node(&node.node_id).await {
        Ok(rec) => rec,
        Err(StoreError::NotFound(_)) if wait_asked(headers).is_some() => {
            // A place among the held calls, or the call is answered at once as ever.
            let secs = wait_asked(headers).map_or(0, |s| s.min(ME_MAX_HOLD_SECS));
            let hold = MeHold::take(&node.node_id).ok_or_else(no_claim)?;
            *applied = Some(secs);
            let found = st
                .store
                .wait_for_claim_by_node(&node.node_id, std::time::Duration::from_secs(secs))
                .await;
            drop(hold);
            found.map_err(|_| no_claim())?
        }
        Err(_) => return Err(no_claim()),
    };
    if rec.tripped.is_some() {
        return Err(no_claim());
    }
    audiences_ready(&st, &rec.namespace)?;
    let expires_at = rec
        .expires_at
        .ok_or_else(|| ApiError::internal("bound claim has no deadline".to_owned()))?;
    // The users the claim entry selects from, from the same record the bind read (ADR-0101
    // decision 3, ADR-0110 decision 3). A scheme no registration could have stored is
    // refused, never guessed.
    let users = node
        .user_scheme()
        .claim_users(&rec.subject)
        .ok_or_else(|| {
            ApiError::internal(format!(
                "node {} holds users this release does not take (ADR-0101, ADR-0110)",
                node.ek_hash
            ))
        })?;
    let rendering = rec.rendered.is_none();
    follow::gate(&st, &rec, rendering).await?;
    let ((egress, every_route), policy_bundle) = handed_with_bundle(&st, &rec, headers);
    // ADR-0088 decision 2: the slice is drawn from every route, so a decoy never lands on a
    // withheld upstream and one claim gets one slice whichever guest asks.
    let traps = st.tripwires.policy_for(rec.uid, &every_route);
    let (egress, routes) = withhold_undeclared(&rec, headers, egress, every_route);
    if rendering {
        follow::record_rendered(&st, &rec, &egress, &routes).await;
    }
    // The credential for the registry the image names, and no other (ADR-0022 decision 2).
    let registry_credential = rec
        .workload
        .image
        .parse::<ImageReference>()
        .ok()
        .and_then(|r| st.registries.get(&r.registry).cloned());
    if let Some(c) = &registry_credential {
        tracing::debug!(claim_uid = %rec.uid, registry = %c.host, "registry credential attached");
    }
    Ok(Me {
        traps,
        claim_uid: rec.uid,
        subject: rec.subject,
        expires_at,
        workload: rec.workload,
        egress,
        routes,
        registry_credential,
        gateways: st.gateways.clone(),
        sandbox_user: Some(users.sandbox),
        proxy_user: users.proxy,
        policy_bundle,
    })
}

/// [`handed`], and for a guest that lists `policy_bundle` in `Mediatore-Route-Fields` the signed
/// bundle it was computed from (ADR-0119 decision 2). A bundle replaced while the routes were
/// computed would make the guest refuse a good answer, so they are computed again under the new
/// one; one that moves twice in that time is left to the guest's next ask.
fn handed_with_bundle(
    st: &AppState,
    rec: &ClaimRecord,
    headers: &HeaderMap,
) -> ((Vec<Endpoint>, Vec<Route>), Option<String>) {
    if !guest_declares(headers, mediatore_proto::ROUTE_FIELD_POLICY_BUNDLE) {
        return (handed(st, rec), None);
    }
    let envelope = || {
        let pe = st.policy_egress.as_ref()?;
        claims_signed_bundle(pe, rec).map(|(_, envelope)| envelope)
    };
    let before = envelope();
    let answer = handed(st, rec);
    let after = envelope();
    let answer = if before == after {
        answer
    } else {
        handed(st, rec)
    };
    (answer, after.map(|e| e.to_string()))
}

/// Whether the guest lists `field` in `Mediatore-Route-Fields` (ADR-0088 decision 1).
fn guest_declares(headers: &HeaderMap, field: &str) -> bool {
    mediatore_proto::route_fields_declare(
        headers
            .get_all(mediatore_proto::ROUTE_FIELDS_HEADER)
            .iter()
            .filter_map(|v| v.to_str().ok()),
        field,
    )
}

/// An operator-held credential for an audience `via: secret` (ADR-0032), as the broker
/// holds it in memory: the value, where the proxy puts it, what travels beside it, and how
/// long a proxy may keep its copy (`max_ttl`).
#[derive(Clone, Debug)]
pub struct AudienceSecret {
    /// The credential; `Debug` prints `[redacted]`.
    pub value: Secret,
    /// The request header, lowercase: `authorization` sends `Bearer <value>`, any other
    /// name the bare value (decision 2).
    pub header: String,
    /// Headers the proxy adds beside the credential; public material.
    pub extra_headers: Vec<HeaderPair>,
    /// How long the proxy may keep its copy before asking again (decision 4).
    pub ttl: SignedDuration,
    /// Whether a claim made at an issuer with no session may have it (ADR-0099 decision 2).
    pub sessionless: Sessionless,
}

/// What a `via: secret` audience answers a claim made at an issuer with no `session` (or
/// `entra`) block, whose subject nothing re-checks after the claim is made (ADR-0099
/// decision 2). Stated per audience; required at start when such an issuer is configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sessionless {
    /// Hand the credential as before.
    Allow,
    /// `403 sessionless_refused`: only a claim whose session is re-checked gets it.
    Refuse,
}

/// How a `via: delegated` audience's credential is handed to the proxy (ADR-0035 decision 4).
#[derive(Clone, Debug)]
pub struct DelegatedAudience {
    /// The request header, lowercase: `authorization` sends `Bearer <value>`, any other
    /// name the bare value.
    pub header: String,
    /// Headers the proxy adds beside the credential; public material.
    pub extra_headers: Vec<HeaderPair>,
    /// How long the proxy may keep its copy before asking again.
    pub ttl: SignedDuration,
    /// The credential is a user name and a secret (`user:secret` in the delegation's token), placed
    /// as `Authorization: Basic` at the gateway (ADR-0041); false for a bearer.
    pub basic: bool,
}

impl AudienceSecret {
    /// The answer to `POST /v1/token` for this audience: the credential as it is, the
    /// header it goes in (absent for `authorization`, a bearer), what travels beside it,
    /// and an expiry `ttl` from now so the proxy asks again.
    #[must_use]
    pub fn response(&self, audience: String, subject: mediatore_proto::Subject) -> TokenResponse {
        let bearer = self.header == "authorization";
        TokenResponse {
            access_token: self.value.0.clone(),
            token_type: if bearer { "Bearer" } else { "Header" }.into(),
            expires_at: Timestamp::now() + self.ttl,
            audience,
            subject,
            header: (!bearer).then(|| self.header.clone()),
            extra_headers: self.extra_headers.clone(),
        }
    }
}

/// What the broker needs to serve a policy's direct egress (ADR-0030).
#[derive(Clone)]
pub struct PolicyEgress {
    /// The reflector's cache of verified bundles (ADR-0026).
    pub bundles: Arc<mediatore_claims::policy::BundleCache>,
    /// `policy.egress`.
    pub mode: mediatore_claims::policy::EgressMode,
    /// `policy.audiences` (ADR-0053 decisions 9 to 16): under `Enforce` a claim is admitted, minted
    /// for and routed only under a verified bundle that grants what it uses.
    pub audiences: mediatore_claims::policy::EgressMode,
    /// `policy.follow` (ADR-0061): under `Enforce`, with `audiences` `Enforce` too, a running
    /// claim no longer inside its policy's current bundle is refused; otherwise recorded.
    pub follow: mediatore_claims::policy::EgressMode,
    /// `policy.sources` (ADR-0054): which policy namespaces each sandbox namespace draws
    /// from. What a record is served is checked against it again at the time it is served.
    pub sources: mediatore_claims::policy::PolicySources,
    /// `policy.eligibility` (ADR-0066, built in shadow only): under `Shadow` every claim
    /// request's eligibility by the policy's signed groups is recorded in one line and acted
    /// on nowhere; under `Off` nothing is read or written.
    pub eligibility: mediatore_claims::eligibility::EligibilityMode,
}

/// The claim's bundle, usable for what the broker serves (ADR-0030 decision 2, ADR-0054
/// decision 6): found by the `policy_uid` on the record, verified and unexpired, and signed
/// for a namespace the record's own namespace draws its policies from. A bundle outside
/// those sources is treated as missing, with one `warn` line: a record written before
/// ADR-0054 or by an older replica may hold a uid found across the watched namespaces, and
/// a source the operator removed stops serving on the next ask.
fn claims_bundle(
    pe: &PolicyEgress,
    rec: &ClaimRecord,
) -> Option<Arc<mediatore_claims::policy::BundlePayload>> {
    claims_signed_bundle(pe, rec).map(|(bundle, _)| bundle)
}

/// [`claims_bundle`] with the envelope it was verified from, as notaio published it (ADR-0119
/// decision 2).
fn claims_signed_bundle(
    pe: &PolicyEgress,
    rec: &ClaimRecord,
) -> Option<(Arc<mediatore_claims::policy::BundlePayload>, Arc<str>)> {
    let uid = rec.policy_uid.as_deref()?;
    let (bundle, envelope) = pe.bundles.signed_by_uid(uid, Timestamp::now())?;
    let policy_namespace = bundle.content.policy.namespace.as_str();
    if !pe.sources.draws_from(&rec.namespace, policy_namespace) {
        tracing::warn!(
            claim_uid = %rec.uid,
            policy_uid = uid,
            sandbox_namespace = %rec.namespace,
            %policy_namespace,
            "the claim's bundle is outside its namespace's policy sources: treated as missing, nothing is served from it (ADR-0054)"
        );
        return None;
    }
    Some((bundle, envelope))
}

/// The `host:port` pairs a claim may reach: the union of its audiences' `egress` and, when
/// `policy.egress` is `enforce`, the direct egress of its policy's verified, unexpired bundle
/// (ADR-0030), sorted and deduplicated. The same list for the guest's ruleset and for the
/// gateway's answer. A claim with no policy, or whose bundle is missing, expired or not
/// verified, gets the audience endpoints only.
fn egress_of(st: &AppState, rec: &ClaimRecord) -> Vec<Endpoint> {
    let mut egress = audience_egress(st, rec);
    let direct = served_direct_egress(st, rec, &egress);
    egress.extend(direct.into_iter().map(|(e, _)| e));
    // A policy's direct egress must not bring a placed host back into the tunnel list.
    let placed = placed_endpoints(st, rec);
    egress.retain(|e| !placed.contains(e));
    egress.sort();
    egress.dedup();
    egress
}

/// The direct egress of the claim's bundle that the broker serves beyond `audience`
/// (ADR-0030 decisions 1 to 4): in `enforce`, the servable entries not already an
/// audience's, sorted; in `shadow`, none, with the log line saying what enforce would add.
/// Empty without a `policy` section, a policy on the record or a usable bundle
/// ([`claims_bundle`]: one signed for a namespace outside the record's sources is not).
fn served_direct_egress(
    st: &AppState,
    rec: &ClaimRecord,
    audience: &[Endpoint],
) -> Vec<(Endpoint, mediatore_proto::tls::KeyExchange)> {
    let Some(pe) = st.policy_egress.as_ref() else {
        return vec![];
    };
    let Some(uid) = rec.policy_uid.as_deref() else {
        return vec![];
    };
    let Some(bundle) = claims_bundle(pe, rec) else {
        return vec![];
    };
    let direct = mediatore_claims::policy::direct_egress(&bundle);
    for n in &direct.not_served {
        tracing::debug!(claim_uid = %rec.uid, policy_uid = uid, endpoint = %n.endpoint, reason = n.reason, "direct egress not served");
    }
    let added: Vec<(Endpoint, mediatore_proto::tls::KeyExchange)> = direct
        .served
        .into_iter()
        .filter(|e| !audience.contains(e))
        .map(|e| {
            // ADR-0089 decision 4: the entry's signed `keyExchange`.
            let kx = if direct.hybrid_only.contains(&e) {
                mediatore_proto::tls::KeyExchange::HybridOnly
            } else {
                mediatore_proto::tls::KeyExchange::HybridFirst
            };
            (e, kx)
        })
        .collect();
    match pe.mode {
        mediatore_claims::policy::EgressMode::Enforce => added,
        mediatore_claims::policy::EgressMode::Shadow => {
            if !added.is_empty() {
                tracing::info!(
                    claim_uid = %rec.uid,
                    policy_uid = uid,
                    bundle_version = bundle.meta.version,
                    would_add = %added.iter().map(|(e, _)| e.to_string()).collect::<Vec<_>>().join(","),
                    "policy.egress is shadow: direct egress not served"
                );
            }
            vec![]
        }
    }
}

/// The endpoints of the claim's audiences of `role: registry` (ADR-0063 decision 5): the guest's puller reaches them,
/// through the proxy's pull listener and a gateway, and the workload does not.
fn pull_endpoints(st: &AppState, rec: &ClaimRecord) -> Vec<Endpoint> {
    let view = st.view(&rec.namespace);
    claim_audiences(st, rec)
        .filter(|a| view.is_registry(a))
        .filter_map(|a| effective(st, rec, a))
        .flat_map(|e| e.egress)
        .collect()
}

/// The endpoints of the claim's gateway-placed audiences (ADR-0040): reachable through the
/// inject listener, where the rules are enforced and the credential is placed, and through no
/// other path.
fn placed_endpoints(st: &AppState, rec: &ClaimRecord) -> Vec<Endpoint> {
    let view = st.view(&rec.namespace);
    claim_audiences(st, rec)
        .filter_map(|a| view.inject(a).map(|routes| (a, routes)))
        .flat_map(|(a, routes)| {
            let allowed = effective(st, rec, a).map(|e| e.egress).unwrap_or_default();
            routes
                .iter()
                .map(|r| r.endpoint.clone())
                .filter(move |e| allowed.contains(e))
        })
        .collect()
}

/// The union of the claim's audiences' `egress`, sorted and deduplicated, without the hosts a
/// gateway-placed audience binds to the inject path: a `CONNECT` tunnel to such a host would go
/// around the rules the inject listener enforces (ADR-0040). Under `enforce` an audience's
/// endpoints are those its bundle grants (ADR-0053 decision 11).
fn audience_egress(st: &AppState, rec: &ClaimRecord) -> Vec<Endpoint> {
    let placed = placed_endpoints(st, rec);
    let mut egress: Vec<Endpoint> = claim_audiences(st, rec)
        .filter_map(|a| effective(st, rec, a))
        .flat_map(|e| e.egress)
        .filter(|e| !placed.contains(e))
        .collect();
    egress.sort();
    egress.dedup();
    egress
}

/// `GET /v1/gateway/claims/{uid}`: what a gateway may let the claim reach (ADR-0028
/// decision 4). The peer must be the gateway authorizer's identity,
/// `spiffe://<td>/gateway/authorizer` (ADR-0053 decision 3): a node, a claim, even the claim
/// asked about, and the gateway's own listeners are `403`. A claim the store does not know, one not
/// bound (no deadline yet, so no identity for a tunnel to carry), one released or past its
/// deadline is `404`, the one answer the gateway takes as "deny, and drop what was cached".
async fn claim_egress(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Path(uid): Path<String>,
) -> Result<Json<ClaimEgress>, ApiError> {
    let peer = peer_spiffe_id(&st, peer.as_ref().map(|e| &e.0), &headers)?;
    let gateway = require_gateway_authorizer(&st, &peer, route::GATEWAY_CLAIM, &uid)?;
    let uid = Uuid::parse_str(&uid)
        .map_err(|_| ApiError::bad_request("invalid_claim_uid", "claim uid must be a UUID"))?;
    let unknown = || ApiError::not_found("no live claim with this uid");
    let rec = st.store.get_claim(uid).await.map_err(|e| match e {
        StoreError::NotFound(_) => {
            // ADR-0070: a uid the store holds no record of, live or ended.
            classify::claim_never_issued(&st, &peer, route::GATEWAY_CLAIM);
            unknown()
        }
        other => ApiError::internal(other.to_string()),
    })?;
    let now = Timestamp::now();
    // A claim a trap ended is not live from the moment `tripped` is on its record (ADR-0069
    // decision 9): the gateway drops what it cached, as for a released claim.
    // ... and so is one whose sandbox is being deleted, before its release lands.
    let Some(expires_at) = rec.expires_at.filter(|_| rec.issues(now)) else {
        tracing::debug!(claim_uid = %uid, gateway = %gateway.label(), "gateway asked about a claim that is not live");
        return Err(unknown());
    };
    audiences_ready(&st, &rec.namespace)?;
    // ADR-0061 decision 4: refused, the claim is denied as a released one is, so the gateway
    // drops what it cached.
    if follow::gate(&st, &rec, false).await.is_err() {
        return Err(unknown());
    }
    let egress = egress_of(&st, &rec);
    tracing::debug!(claim_uid = %uid, gateway = %gateway.label(), endpoints = egress.len(), "claim egress answered to the gateway");
    Ok(Json(ClaimEgress {
        claim_uid: uid,
        expires_at,
        egress,
        inject: inject_of(&st, &rec),
    }))
}

/// The limiter's key for a gateway identity on `POST /v1/gateway/decisions` (ADR-0103
/// decision 3): the first 16 bytes of the SHA-256 of the peer's ID, so each gateway's
/// authorizer has a bucket of its own and the shared identity, where it is accepted, one more.
/// Nothing the batch says picks the bucket, and only an identity that completed a handshake
/// and passed the route's guard reaches it, so no peer can make the table grow.
fn gateway_key(peer: &str) -> Uuid {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, peer.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest.as_ref()[..16]);
    Uuid::from_bytes(key)
}

/// `POST /v1/gateway/decisions`: one gateway's tunnel and inject decisions, each written as one
/// `info` line naming the gateway and the host (ADR-0062). The peer must be the gateway
/// authorizer's identity, as on the other gateway routes. A batch whose shape is off is refused
/// whole, before any of it is logged; nothing is stored and no claim is looked up. Past
/// [`tripwires::GATEWAY_BATCHES_PER_SECOND`] batches a second from one gateway identity,
/// `429 too_many_batches` with `Retry-After` and nothing of the batch is logged or judged; a
/// refused batch spends nothing.
async fn gateway_decisions(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(batch): Json<GatewayDecisions>,
) -> Result<Response, ApiError> {
    let peer = peer_spiffe_id(&st, peer.as_ref().map(|e| &e.0), &headers)?;
    let gateway = require_gateway_authorizer(&st, &peer, route::GATEWAY_DECISIONS, "")?;
    batch
        .check()
        .map_err(|why| ApiError::bad_request("invalid_decisions", why))?;
    // ADR-0103 decision 2: the gateway's name is its certificate's. A body that says another
    // is refused whole, before anything of it is logged.
    if let Some(name) = &gateway.name
        && batch.gateway != *name
    {
        return Err(ApiError::bad_request(
            "invalid_decisions",
            "gateway must be the name in the peer's certificate",
        ));
    }
    if !st.tripwires.decisions.allow(gateway_key(&peer)) {
        tracing::info!(
            gateway = %batch.gateway,
            decisions = batch.decisions.len(),
            probes = batch.probes.len(),
            per_second = tripwires::GATEWAY_BATCHES_PER_SECOND,
            "gateway decisions rate-limited: the batch is neither logged nor judged"
        );
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, "1")],
            Json(ErrorBody {
                error: "too_many_batches".into(),
                detail: Some(
                    "too many batches of decisions per second for this gateway identity".into(),
                ),
            }),
        )
            .into_response());
    }
    for d in &batch.decisions {
        let kind = match d.kind {
            mediatore_proto::DecisionKind::Tunnel => "tunnel",
            mediatore_proto::DecisionKind::Inject => "inject",
        };
        let verdict = match d.verdict {
            mediatore_proto::DecisionVerdict::Allow => "allow",
            mediatore_proto::DecisionVerdict::Deny => "deny",
        };
        tracing::info!(
            claim_uid = %d.claim_uid,
            gateway = %batch.gateway,
            kind,
            authority = %d.authority,
            audience = d.audience.as_deref().unwrap_or_default(),
            verdict,
            reason = d.reason.as_deref().unwrap_or_default(),
            served = d.served.as_deref().unwrap_or_default(),
            at = %d.at,
            "gateway decision"
        );
    }
    // ADR-0070 decisions 4, 5 and 8: what the gateway's host table dropped, one line a probe,
    // the word of whoever holds the authorizer's identity. Folded nowhere, on no claim, and no
    // class here ends anything whatever the configuration says. ADR-0078: the line names the
    // holder of the source address from the machine cache, a hint read from memory alone.
    for p in &batch.probes {
        let who = tripwires::Who::of(&st, p.source_address.as_deref());
        tracing::warn!(
            kind = "segment",
            class = p.class.as_str(),
            gateway = %batch.gateway,
            count = p.count,
            port = %p.port.map(|port| port.to_string()).unwrap_or_default(),
            source_address = p.source_address.as_deref().unwrap_or_default(),
            attribution = who.attribution,
            source_vm = %who.vm,
            source_namespace = %who.namespace,
            source_node = %who.node,
            source_claim_uid = %who.claim_uid,
            source_host = %who.host,
            user = p.user.as_deref().unwrap_or_default(),
            at = %p.at,
            "gateway probe"
        );
    }
    // ADR-0102 decision 2: the claims whose established tunnels this gateway's table now
    // drops. The first confirmation for a tripped claim is written onto its record.
    for uid in &batch.cut {
        record_gateway_cut(&st, *uid, &batch.gateway).await;
    }
    // The answer is decided: what the denies say of their claims is judged after it
    // (ADR-0070 decision 2).
    classify::reported_denies(&st, &peer, &batch);
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Write `gateway`'s confirmation that `uid`'s established tunnels are cut onto the claim's
/// record (ADR-0102 decision 2): only for a claim a trap ended, only the first confirmation
/// (the store's [`ClaimStore::confirm_gateway_cut`]). A claim no trap ended, an unknown one
/// and one already confirmed store nothing; a store fault is a `warn` line and no
/// confirmation, so the hold that waits on it is refused, never granted.
async fn record_gateway_cut(st: &AppState, uid: Uuid, gateway: &str) {
    let cut = mediatore_proto::trip::GatewayCut {
        gateway: gateway.to_owned(),
        at: Timestamp::now(),
    };
    match st.store.confirm_gateway_cut(uid, cut).await {
        Ok(true) => {
            tracing::info!(claim_uid = %uid, gateway, "a gateway confirmed the tripped claim's established tunnels cut (ADR-0102 decision 2)");
        }
        Ok(false) => {
            tracing::debug!(claim_uid = %uid, gateway, "a gateway cut a released claim's tunnels; nothing to record");
        }
        Err(StoreError::NotFound(_)) => {
            tracing::debug!(claim_uid = %uid, gateway, "a gateway confirmed a cut for a claim the store does not hold");
        }
        Err(e) => {
            tracing::warn!(claim_uid = %uid, gateway, error = %e, "a gateway's confirmed cut could not be recorded on its claim");
        }
    }
}

/// The claim's gateway-placed routes (ADR-0040 decision 2): one per exact upstream authority
/// of each audience it names that is declared `inject: gateway`, sorted by audience then
/// endpoint. Empty for a claim with no such audience. Carries no credential.
fn inject_of(st: &AppState, rec: &ClaimRecord) -> Vec<InjectRoute> {
    // A scoped audience's routes carry the rules of the claim's namespace, and under `enforce` the
    // bundle's grant bounded by the ceiling; only the endpoints the grant lists are routed
    // (ADR-0053 decisions 5 and 11).
    let rewrite = enforcing(st).is_some();
    let view = st.view(&rec.namespace);
    let mut routes: Vec<InjectRoute> = claim_audiences(st, rec)
        .filter_map(|a| view.inject(a).map(|rs| (a, rs)))
        // A definition withdrawn between the two reads is skipped (ADR-0055 decision 2).
        .filter_map(|(a, rs)| effective(st, rec, a).map(|eff| (a, rs, eff)))
        .flat_map(|(a, rs, eff)| {
            let scoped = rewrite || view.is_scoped(a);
            rs.iter()
                .filter(|r| !rewrite || eff.egress.contains(&r.endpoint))
                .map(|r| {
                    let mut r = r.clone();
                    if scoped {
                        r.rules.clone_from(&eff.rules);
                    }
                    r
                })
                .collect::<Vec<_>>()
        })
        .collect();
    routes.sort_by(|a, b| {
        a.audience
            .cmp(&b.audience)
            .then_with(|| a.endpoint.cmp(&b.endpoint))
    });
    routes.dedup();
    routes
}

/// What the issuer answered a refresh with: the refresh token to keep, the validated
/// identity when the fresh token is one mediatore can read, the token for an audience
/// Entra serves.
type RefreshOutcome = (String, Option<Validated>, Option<(Secret, Timestamp)>);

/// What a refresh left for the issue: the groups to mint (empty when the fresh token was
/// not one mediatore can read), and for an audience Entra serves, its token.
#[derive(Default)]
struct Fresh {
    groups: Vec<String>,
    obo: Option<(Secret, Timestamp)>,
}

/// Refresh the session behind `rec` and re-seal the rotated token into it. On the Dex
/// path the fresh ID token is validated like a login (ADR-0013 decision 4); on the Entra
/// path the session is refreshed for `audience`'s resource when Entra serves it (`obo`),
/// else for mediatore's own, whose token is validated like a login (ADR-0016 decision 2).
/// A refusal upstream, a fresh token that fails the gate or names another subject
/// releases the claim (entry retracted, record revoked) and answers `403`; an issuer
/// outage answers `503` and releases nothing.
async fn refresh_session(
    st: &AppState,
    rec: &ClaimRecord,
    issuer: &mediatore_entra::IssuerConfig,
    audience: &str,
    obo: bool,
) -> Result<Fresh, ApiError> {
    let Some(envelope) = rec.refresh.as_ref() else {
        return Err(ApiError::forbidden("no delegated session for this claim"));
    };
    let Some(sealer) = st.sealer.as_ref() else {
        return Err(ApiError::not_implemented("sealing"));
    };
    let plaintext = sealer
        .unseal_session(Slot::Issuer, rec.seal_binding(), envelope)
        .await
        .map_err(|e| {
            // An outage at the sealer is an outage: the envelope stays, nothing is revoked.
            if let SealError::Unavailable(_) = e {
                tracing::warn!(claim_uid = %rec.uid, error = %e, "sealer unavailable");
                seal_error(e)
            } else {
                tracing::warn!(claim_uid = %rec.uid, error = %e, "session envelope did not open");
                ApiError::forbidden("delegated session unreadable")
            }
        })?;
    let token = std::str::from_utf8(&plaintext)
        .map_err(|_| ApiError::forbidden("delegated session unreadable"))?;
    let outcome: Result<RefreshOutcome, IdpError> = if issuer.entra.is_some() {
        let resource = if obo {
            audience
        } else {
            issuer.client_id.as_str()
        };
        st.validator
            .refresh_entra(issuer, token, resource)
            .await
            .map(|r| {
                let obo = obo.then_some((r.access_token, r.expires_at));
                (r.refresh_token.0, r.validated, obo)
            })
    } else {
        st.validator
            .refresh(issuer, token)
            .await
            .map(|r| (r.refresh_token, Some(r.validated), None))
    };
    let (refresh_token, validated, obo) = match outcome {
        Ok(out) => out,
        Err(IdpError::SessionRevoked(why) | IdpError::Forbidden(why)) => {
            tracing::warn!(claim_uid = %rec.uid, subject = %rec.subject.id, %why, "upstream session refused; claim released");
            release_quietly(st, rec.uid).await;
            return Err(session_revoked());
        }
        Err(e) => {
            tracing::warn!(claim_uid = %rec.uid, error = %e, "upstream refresh unavailable");
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_unavailable",
                Some("the identity provider did not answer the refresh".to_owned()),
            ));
        }
    };
    if let Some(v) = &validated
        && v.subject.id != rec.subject.id
    {
        tracing::warn!(claim_uid = %rec.uid, "refreshed session names another subject; claim released");
        release_quietly(st, rec.uid).await;
        return Err(session_revoked());
    }
    // ADR-0046: the namespace map is read again with the refreshed groups, as the issuer's
    // gate is. A subject who no longer holds a group the claim's namespace lists, at the
    // issuer the claim was made under, loses the claim as one who left the gated group does.
    if let Some(v) = &validated
        && !matches!(st.namespaces, Namespaces::Single(_))
        // Teams not read yet release nothing: only a team that was read can refuse.
        && !st.namespaces.unread()
        && st
            .namespaces
            .matched_group(&rec.namespace, &rec.subject.issuer, &v.groups)
            .is_none()
    {
        tracing::warn!(claim_uid = %rec.uid, subject = %rec.subject.id, namespace = %rec.namespace, "refreshed session no longer qualifies for the claim's namespace; claim released");
        release_quietly(st, rec.uid).await;
        return Err(ApiError::forbidden(
            "the subject no longer qualifies for the claim's namespace; the claim is released",
        ));
    }
    // Sealed again at every refresh, always as format 2 (ADR-0057 decision 10): a session
    // stored as format 1 becomes 2 here.
    let envelope = sealer
        .seal_session(Slot::Issuer, rec.seal_binding(), refresh_token.as_bytes())
        .await
        .map_err(seal_error)?;
    store_refreshed(st, rec.uid, &envelope).await?;
    Ok(Fresh {
        groups: validated.map(|v| v.groups).unwrap_or_default(),
        obo,
    })
}

/// The session check before an issue (ADR-0013 decision 4, ADR-0099 decision 1): the session
/// of claim `claim_uid` refreshed upstream and gated again, one refresh at a time per claim,
/// over the record as it is once the lock is held (the previous one may have rotated the
/// envelope, or released the claim). When the issue `reuses` (a `secret` or `delegated`
/// audience), a check that passed within the window stands for it and nothing is called. A
/// pass starts the window; a failure ends it.
async fn checked_session(
    st: &AppState,
    claim_uid: Uuid,
    issuer: &mediatore_entra::IssuerConfig,
    audience: &str,
    obo: bool,
    reuses: bool,
    route: &'static str,
) -> Result<Fresh, ApiError> {
    if reuses && st.limiter.session_checked_recently(claim_uid) {
        return Ok(Fresh::default());
    }
    let lock = st.limiter.refresh_lock(claim_uid);
    let _held = lock.lock().await;
    let rec = st
        .store
        .get_claim(claim_uid)
        .await
        .map_err(|_| ApiError::forbidden("unknown claim"))?;
    if let Some(why) = load::Refusal::of(&rec, Timestamp::now()) {
        st.load.refused(claim_uid, route, why);
        return Err(ApiError::forbidden("claim revoked or expired"));
    }
    if reuses && st.limiter.session_checked_recently(claim_uid) {
        // Another issue of this claim checked while this one waited for the lock.
        return Ok(Fresh::default());
    }
    match refresh_session(st, &rec, issuer, audience, obo).await {
        Ok(fresh) => {
            st.limiter.session_checked(claim_uid);
            Ok(fresh)
        }
        Err(e) => {
            st.limiter.session_unchecked(claim_uid);
            Err(e)
        }
    }
}

/// Put a freshly sealed session envelope on the record of claim `claim_uid` as it is when it
/// is written (ADR-0057 decision 5). A claim released or gone in the meantime gets the answer
/// a released claim gets: the envelope is dropped unstored and the caller mints nothing. When
/// every attempt lost to another write the answer is `503`, nothing is minted and the
/// envelope is dropped; the rotated token it held is then not stored anywhere.
async fn store_refreshed(
    st: &AppState,
    claim_uid: Uuid,
    envelope: &Sealed,
) -> Result<(), ApiError> {
    let written = modify_claim(st.store.as_ref(), claim_uid, |mut fresh| {
        fresh.refresh = Some(envelope.clone());
        Some(fresh)
    })
    .await;
    match written {
        Ok(Modified::Written | Modified::Unchanged) => Ok(()),
        Ok(Modified::Released) | Err(StoreError::NotFound(_)) => {
            tracing::info!(%claim_uid, "claim released during a session refresh; nothing stored, nothing minted");
            Err(ApiError::forbidden("claim revoked or expired"))
        }
        Err(StoreError::Conflict(_)) => {
            tracing::warn!(%claim_uid, "the refreshed session could not be stored: the record was busy; nothing minted");
            Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "record_busy",
                Some("the claim's record is being written; ask again".to_owned()),
            ))
        }
        Err(e) => Err(store_error(e)),
    }
}

/// A failed On-Behalf-Of exchange at claim creation (ADR-0016 decision 1): Entra's
/// refusal is `403 session_refused` with its code, anything else is the broker's or
/// Entra's problem and `503`.
fn exchange_error(validated: &Validated, resource: &str, e: &IdpError) -> ApiError {
    match e {
        IdpError::SessionRevoked(code) => {
            tracing::warn!(subject = %validated.subject.id, issuer = %validated.subject.issuer, %resource, %code, "on-behalf-of exchange refused");
            ApiError::new(
                StatusCode::FORBIDDEN,
                "session_refused",
                Some(format!(
                    "the identity provider refused the exchange: {code}"
                )),
            )
        }
        other => {
            tracing::warn!(subject = %validated.subject.id, issuer = %validated.subject.issuer, %resource, error = %other, "on-behalf-of exchange unavailable");
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream_unavailable",
                Some("the identity provider did not answer the exchange".to_owned()),
            )
        }
    }
}

/// `403 session_revoked`: the delegated session is gone and so is the claim.
/// A sealing failure as an API error: the sealer's backend being away is `503
/// sealer_unavailable` (ADR-0015), anything else is the broker's own fault.
fn seal_error(e: SealError) -> ApiError {
    match e {
        SealError::Unavailable(why) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sealer_unavailable",
            Some(format!("the sealer did not answer: {why}")),
        ),
        other => ApiError::internal(other.to_string()),
    }
}

fn session_revoked() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "session_revoked",
        Some("the upstream session was refused; the claim is released".to_owned()),
    )
}

/// `Reconciler::release` for a refusal, logged rather than surfaced: the caller is told
/// `403` either way, and a store or entry error here must not hide the revocation.
async fn release_quietly(st: &AppState, claim_uid: Uuid) {
    st.limiter.session_unchecked(claim_uid);
    if let Err(e) = reconciler(st)
        .release(claim_uid, Release::new("session_refused", "broker"))
        .await
    {
        tracing::error!(%claim_uid, error = %e, "release after an upstream refusal failed");
    }
}

/// `403 sessionless_refused` (ADR-0099 decision 2): a `secret` audience set `sessionless:
/// refuse`, asked for by a claim whose issuer has no session. Nothing is released.
fn sessionless_refused(rec: &ClaimRecord, audience: &str, claim_uid: Uuid) -> ApiError {
    tracing::warn!(%claim_uid, %audience, issuer = %rec.subject.issuer, "token refused: the audience refuses claims of an issuer with no session (ADR-0099)");
    ApiError::new(
        StatusCode::FORBIDDEN,
        error_code::SESSIONLESS_REFUSED,
        Some(
            "this audience is served only to claims whose session the broker re-checks".to_owned(),
        ),
    )
}

/// `403 subject_blocked`: the answer for a subject under an active block (ADR-0099 decision 4).
fn subject_blocked(block: &mediatore_store::SubjectBlock) -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        error_code::SUBJECT_BLOCKED,
        Some(format!(
            "the subject is blocked by an operator until {}",
            block.expires_at
        )),
    )
}

/// The block that refuses `subject` now, read from the store (ADR-0099 decision 4). A store
/// that cannot be read is `503`: a block that cannot be read is never taken as none.
async fn active_block_of(
    st: &AppState,
    subject: &mediatore_proto::Subject,
) -> Result<Option<mediatore_store::SubjectBlock>, ApiError> {
    mediatore_store::active_block(st.store.as_ref(), subject, Timestamp::now())
        .await
        .map_err(|e| {
            tracing::warn!(issuer = %subject.issuer, subject = %subject.id, error = %e, "subject block unreadable; refused");
            ApiError::unavailable(format!("the subject blocks cannot be read: {e}"))
        })
}

/// Every issue checks the subject's block (ADR-0099 decision 4): a blocked subject's claim is
/// released and answered `403 subject_blocked`.
async fn subject_not_blocked(
    st: &AppState,
    rec: &ClaimRecord,
    claim_uid: Uuid,
) -> Result<(), ApiError> {
    let Some(block) = active_block_of(st, &rec.subject).await? else {
        return Ok(());
    };
    tracing::warn!(%claim_uid, issuer = %rec.subject.issuer, subject = %rec.subject.id, expires_at = %block.expires_at, "token refused: the subject is blocked; claim released (ADR-0099)");
    release_quietly(st, claim_uid).await;
    Err(subject_blocked(&block))
}

async fn token(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Json(req): Json<TokenRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let (peer, claim_uid, rec) =
        token_claim(&st, peer.as_ref().map(|e| &e.0), &headers, &req.audience).await?;
    issue_token(&st, &peer, claim_uid, rec, req.audience, Placement::Proxy)
        .await
        .map(Json)
}

/// Where an issued credential is going (ADR-0040): to the proxy on the pool VM, which gets it
/// as the `POST /v1/token` answer and for which each backend logs its own audit line, or to the
/// gateway, whose route logs one line of its own once the credential is built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Placement {
    Proxy,
    Gateway,
}

impl Placement {
    /// The route a credential so placed is asked on, for the refusal line (ADR-0100 decision 6).
    const fn route(self) -> &'static str {
        match self {
            Self::Proxy => route::TOKEN,
            Self::Gateway => route::GATEWAY_CREDENTIAL,
        }
    }
}

/// The backend that serves `audience`, for the audit line, in the order `issue_token` tries them.
fn backend_of(view: &AudienceView<'_>, audience: &str) -> &'static str {
    if view.delegated(audience).is_some() {
        "delegated"
    } else if view.secret(audience).is_some() || view.credential_unavailable(audience) {
        "secret"
    } else if view.is_obo(audience) {
        "entra-obo"
    } else {
        "sts"
    }
}

/// A claim outlives the configuration it was made under: an operator who removes an issuer
/// (a compromised one, say) or an audience expects the claims that rest on it to get nothing
/// more. The issuer the claim's subject logged in at, when it is still configured and the
/// audience still is; `403` otherwise, before any backend is looked at.
fn still_configured<'a>(
    st: &'a AppState,
    rec: &ClaimRecord,
    audience: &str,
    claim_uid: Uuid,
) -> Result<&'a mediatore_entra::IssuerConfig, ApiError> {
    let Some(issuer) = st.validator.issuer_named(&rec.subject.issuer) else {
        tracing::warn!(%claim_uid, %audience, issuer = %rec.subject.issuer, "token refused: the claim's issuer is no longer configured");
        return Err(ApiError::forbidden(
            "the claim's issuer is no longer configured",
        ));
    };
    // ADR-0046: under the map, the claim's namespace must still be listed for its issuer.
    if st.namespaces.unread() {
        return Err(teams_not_read());
    }
    if !st.namespaces.serves(&rec.namespace, &rec.subject.issuer) {
        tracing::warn!(%claim_uid, %audience, namespace = %rec.namespace, "token refused: the claim's namespace is no longer served for its issuer");
        return Err(ApiError::forbidden(
            "the claim's namespace is no longer served for its issuer",
        ));
    }
    if !st.view(&rec.namespace).exists(audience) {
        tracing::warn!(%claim_uid, %audience, "token refused: the audience is no longer configured");
        return Err(ApiError::forbidden("the audience is no longer configured"));
    }
    Ok(issuer)
}

/// ADR-0055 decision 5: a `secret` audience whose credential has not been read, or not within two
/// refresh periods, has nothing to hand out until a read succeeds: `503 credential_unavailable`.
/// The same for a `caRef` audience whose CA is not held (ADR-0084 decision 4).
fn credential_available(
    view: &AudienceView<'_>,
    audience: &str,
    claim_uid: Uuid,
) -> Result<(), ApiError> {
    if view.ca_withheld(audience) {
        tracing::warn!(%claim_uid, %audience, "token refused: the audience's CA is not held (ADR-0084)");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "credential_unavailable",
            Some("the audience's CA cannot be read now".to_owned()),
        ));
    }
    if !view.credential_unavailable(audience) {
        return Ok(());
    }
    tracing::warn!(%claim_uid, %audience, "token refused: the audience's credential is unavailable (ADR-0055)");
    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "credential_unavailable",
        Some("the audience's credential cannot be read now".to_owned()),
    ))
}

/// A credential's stated expiry, never later than the claim's own deadline: nothing the
/// broker hands out for a claim is said to outlive it. A claim with no deadline (never bound)
/// has nothing to clamp to.
fn within_claim(expires_at: Timestamp, claim_end: Option<Timestamp>) -> Timestamp {
    claim_end.map_or(expires_at, |end| expires_at.min(end))
}

/// A claim's credential for `audience`, once the claim has passed its gate: the one
/// per-backend code (delegated, secret, Entra On-Behalf-Of, STS) that `POST /v1/token` and the
/// gateway's credential route both run (ADR-0040 decision 2). `actor` is the SPIFFE ID the
/// token is minted for: the claim identity on `/v1/token`, and the same claim identity when the
/// gateway asks, so an STS token carries the same `act` either way.
async fn issue_token(
    st: &AppState,
    actor: &str,
    claim_uid: Uuid,
    rec: ClaimRecord,
    audience: String,
    placement: Placement,
) -> Result<TokenResponse, ApiError> {
    // ADR-0053 decision 11: under `enforce` a credential lives at most the bundle grant's
    // `ttlSeconds`. The STS mints with it; every other backend's expiry is the proxy's or the
    // gateway's cache bound, so it is clamped on the way out.
    let cap = effective(st, &rec, &audience)
        .and_then(|e| e.ttl_cap)
        .map(SignedDuration::from_secs);
    let mut issued =
        issue_token_capped(st, actor, claim_uid, rec, audience, placement, cap).await?;
    if let Some(cap) = cap {
        issued.expires_at = issued.expires_at.min(Timestamp::now() + cap);
    }
    Ok(issued)
}

async fn issue_token_capped(
    st: &AppState,
    actor: &str,
    claim_uid: Uuid,
    rec: ClaimRecord,
    audience: String,
    placement: Placement,
    cap: Option<SignedDuration>,
) -> Result<TokenResponse, ApiError> {
    // ADR-0099 decision 4: a subject a responder blocked gets nothing more, and its claim goes.
    subject_not_blocked(st, &rec, claim_uid).await?;
    // Before any backend, the operator's `via: secret` included: nothing is handed to a claim
    // whose issuer or audience has left the configuration.
    let issuer = still_configured(st, &rec, &audience, claim_uid)?;
    // No backend states an expiry later than the claim's own deadline.
    let claim_end = rec.expires_at;
    let view = st.view(&rec.namespace);
    credential_available(&view, &audience, claim_uid)?;
    let delegated = view.delegated(&audience);
    let secret = delegated
        .is_none()
        .then(|| view.secret(&audience))
        .flatten();
    let has_session = issuer.session.is_some() || issuer.entra.is_some();
    // ADR-0099 decision 2: an operator secret the operator kept from session-less issuers.
    if let Some(sec) = secret
        && !has_session
        && sec.sessionless == Sessionless::Refuse
    {
        return Err(sessionless_refused(&rec, &audience, claim_uid));
    }
    let obo = view.is_obo(&audience);
    if obo && issuer.entra.is_none() {
        return Err(ApiError::forbidden(
            "audience is served On-Behalf-Of and this claim has no Entra session",
        ));
    }
    // ADR-0013 decision 4, ADR-0016 decision 2, ADR-0099 decision 1: a session issuer's record
    // is refreshed upstream before every backend, for the audience's resource. A `secret` or
    // `delegated` issue within a minute of a check that passed reuses it; the STS and Entra
    // paths refresh every time. One refresh at a time per claim, over the record as it is once
    // the lock is held: the previous one may have rotated the envelope, or released the claim.
    let reuses = delegated.is_some() || secret.is_some();
    let fresh = if has_session {
        let route = placement.route();
        checked_session(st, claim_uid, issuer, &audience, obo, reuses, route).await?
    } else {
        Fresh::default()
    };
    // ADR-0035: the caller's own credential, opened from the record's envelope for this
    // audience, handed with the header it goes in; it dies with the credential, the claim or
    // `max_ttl`, whichever is first.
    if let Some(d) = delegated {
        return delegated_token(st, &rec, d, audience, claim_uid, placement).await;
    }
    // ADR-0032: an operator-held credential is handed as it is, with the header it goes in;
    // the proxy keeps it for `max_ttl` and asks again, through this same gate.
    if let Some(sec) = secret {
        if placement == Placement::Proxy {
            tracing::info!(%claim_uid, %audience, subject = %rec.subject.id, backend = "secret", header = %sec.header, "token issued");
        }
        let mut answer = sec.response(audience, rec.subject);
        answer.expires_at = within_claim(answer.expires_at, claim_end);
        return Ok(answer);
    }
    if let Some((token, expires_at)) = fresh.obo {
        // Entra's token lives as long as Entra says; what the proxy is told to keep it for
        // ends with the claim.
        let expires_at = within_claim(expires_at, claim_end);
        if placement == Placement::Proxy {
            tracing::info!(%claim_uid, %audience, subject = %rec.subject.id, %expires_at, "token issued on behalf of the subject");
        }
        return Ok(TokenResponse {
            access_token: token.0,
            token_type: "Bearer".into(),
            expires_at,
            audience,
            subject: rec.subject,
            header: None,
            extra_headers: vec![],
        });
    }
    let Some(sts) = st.sts.as_ref() else {
        return Err(ApiError::not_implemented("sts backend not configured"));
    };
    // The first of fifteen minutes, this audience's own maximum and the time the claim has
    // left, measured and minted at the same instant so the token's `exp` is never past the
    // claim's deadline.
    let now = Timestamp::now();
    let mut ttl = SignedDuration::from_mins(15).min(sts.max_ttl_for(&audience));
    if let Some(cap) = cap {
        ttl = ttl.min(cap);
    }
    if let Some(end) = claim_end {
        ttl = ttl.min(end.duration_since(now));
    }
    if ttl <= SignedDuration::ZERO {
        st.load
            .refused(claim_uid, placement.route(), load::Refusal::Expired);
        return Err(ApiError::forbidden("claim revoked or expired"));
    }
    let minted = sts
        .mint_at(
            &MintRequest {
                subject: &rec.subject,
                actor_spiffe_id: actor,
                claim_uid,
                audience: &audience,
                groups: fresh.groups,
                ttl,
            },
            now,
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if placement == Placement::Proxy {
        tracing::info!(%claim_uid, %audience, subject = %rec.subject.id, "token issued");
    }
    Ok(TokenResponse {
        access_token: minted.token,
        token_type: "Bearer".into(),
        expires_at: minted.expires_at,
        audience,
        subject: rec.subject,
        header: None,
        extra_headers: vec![],
    })
}

/// What every token request establishes first: the peer is a claim identity, the claim is
/// live, it names the audience, the audience is served with a credential, and the claim
/// is under its rate limit.
async fn token_claim(
    st: &Shared,
    peer: Option<&PeerSpiffeId>,
    headers: &HeaderMap,
    audience: &str,
) -> Result<(String, Uuid, ClaimRecord), ApiError> {
    let peer = peer_spiffe_id(st, peer, headers)?;
    let Some(claim_uid) = st.naming.claim_uid_from(&peer) else {
        // ADR-0070: a node or the authorizer asking for a token.
        classify::foreign_route(st, &peer, route::TOKEN);
        return Err(ApiError::forbidden("peer is not a claim identity"));
    };
    let rec = st.store.get_claim(claim_uid).await.map_err(|e| {
        // ADR-0070: a claim identity with no record at all; a store that failed says nothing.
        if matches!(e, StoreError::NotFound(_)) {
            classify::no_record(st, &peer, route::TOKEN);
        }
        ApiError::forbidden("unknown claim")
    })?;
    // A claim a trap ended issues nothing from the moment `tripped` is on its record, before
    // its release lands (ADR-0069 decision 9): the answer a released claim gets. The same
    // for a claim whose sandbox is being deleted: its release waits for the Lease holder,
    // and this answer does not. Each such refusal is a line (ADR-0100 decision 6).
    if let Some(why) = load::Refusal::of(&rec, Timestamp::now()) {
        st.load.refused(claim_uid, route::TOKEN, why);
        return Err(ApiError::forbidden("claim revoked or expired"));
    }
    audiences_ready(st, &rec.namespace)?;
    // ADR-0061: a running claim no longer inside its policy's current bundle mints nothing.
    follow::gate(st, &rec, false).await?;
    if !claim_audiences(st, &rec).any(|a| a == audience) {
        // ADR-0070: an audience in no route the claim's guest was handed.
        classify::audience_refused(st, &peer, &rec, audience);
        return Err(ApiError::bad_request(
            "unknown_audience",
            audience.to_owned(),
        ));
    }
    // ADR-0025 decision 8: an audience reached without a credential has no token to give;
    // the proxy never asks, and nothing else holding the claim SVID gets one either.
    let view = st.view(&rec.namespace);
    if view.no_credential(audience) {
        tracing::debug!(%claim_uid, audience = %audience.to_owned(), "token refused: the audience is served without a credential");
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "no_credential",
            Some("the audience is reached without a credential (via: none)".to_owned()),
        ));
    }
    // ADR-0040 decision 2: an audience whose credential the gateway places is not the pool
    // VM's to hold, so the claim SVID that is asking gets none, however the proxy is built.
    // Refused before the rate limit: a refusal spends no token.
    if view.inject(audience).is_some() {
        tracing::debug!(%claim_uid, audience = %audience.to_owned(), "token refused: the credential is placed at the gateway");
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            error_code::PLACED_AT_GATEWAY,
            Some("the credential for this audience is placed at the gateway".to_owned()),
        ));
    }
    if !st.limiter.allow(claim_uid) {
        st.load
            .refused(claim_uid, route::TOKEN, load::Refusal::RateLimited);
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            Some("too many token requests for this claim".to_owned()),
        ));
    }
    Ok((peer, claim_uid, rec))
}

/// A `via: delegated` audience's credential (ADR-0035 decision 4), for `POST /v1/token` and,
/// placed at the gateway, for its credential route (ADR-0040).
async fn delegated_token(
    st: &AppState,
    rec: &ClaimRecord,
    d: &DelegatedAudience,
    audience: String,
    claim_uid: Uuid,
    placement: Placement,
) -> Result<TokenResponse, ApiError> {
    let Some(sealer) = st.sealer.as_ref() else {
        return Err(ApiError::not_implemented("sealing"));
    };
    let Some(held) = rec.delegations.get(&audience) else {
        return Err(ApiError::forbidden(
            "no credential was delegated for this audience, or it was revoked",
        ));
    };
    // Opened under the audience that was asked for (ADR-0057 decision 9): nothing in clear
    // chooses the context, so an envelope of another audience of this sandbox, or its
    // issuer's session, put in this one's place does not open.
    let plain = sealer
        .unseal_session(Slot::Delegation(&audience), rec.seal_binding(), &held.envelope)
        .await
        .map_err(|e| {
            if let SealError::Unavailable(_) = e {
                return seal_error(e);
            }
            tracing::warn!(%claim_uid, %audience, error = %e, "delegation envelope did not open for this audience");
            ApiError::forbidden("the delegated credential does not open for this audience")
        })?;
    let plain: DelegationPlain = serde_json::from_slice(&plain)
        .map_err(|_| ApiError::internal("the delegation envelope is not what was sealed"))?;
    // The expiry that bounds the credential (decision 11): the one sealed with it. No clear
    // value is read, and an envelope that carries no expiry inside is not what this broker
    // seals: refused. A format 1 envelope, which had none inside, no longer opens.
    let stored_expiry = plain
        .expires_at
        .ok_or_else(|| ApiError::internal("the delegation envelope carries no expiry"))?;
    let now = Timestamp::now();
    let mut expires_at = (now + d.ttl).min(stored_expiry);
    if let Some(e) = rec.expires_at {
        expires_at = expires_at.min(e);
    }
    if expires_at <= now {
        return Err(ApiError::forbidden("the delegated credential has expired"));
    }
    if d.basic {
        // ADR-0041 decision 8: `Authorization: Basic base64(user:secret)`, whole, so the gateway places
        // it as it is (a response with a header carries the value bare).
        basic_parts(&plain.token.0).map_err(|_| {
            ApiError::internal("the delegation envelope is not a user name and a secret")
        })?;
        let value = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(plain.token.0.as_bytes())
        );
        return Ok(TokenResponse {
            access_token: value,
            token_type: "Header".into(),
            expires_at,
            audience,
            subject: rec.subject.clone(),
            header: Some("authorization".into()),
            extra_headers: d.extra_headers.clone(),
        });
    }
    let bearer = d.header == "authorization";
    if placement == Placement::Proxy {
        tracing::info!(%claim_uid, %audience, subject = %rec.subject.id, backend = "delegated", header = %d.header, %expires_at, "token issued");
    }
    Ok(TokenResponse {
        access_token: plain.token.0,
        token_type: if bearer { "Bearer" } else { "Header" }.into(),
        expires_at,
        audience,
        subject: rec.subject.clone(),
        header: (!bearer).then(|| d.header.clone()),
        extra_headers: d.extra_headers.clone(),
    })
}

/// Whether the claim's policy admits `audience` for a gateway-placed credential (ADR-0040
/// decision 2). Without a `policy` section there is nothing to compare. Under
/// `policy.egress: enforce` the claim must name a policy whose verified, unexpired bundle
/// lists the audience, and fails closed otherwise (no policy on the claim, no bundle, a bundle
/// outside the sources of the claim's namespace (ADR-0054 decision 6), or an audience the
/// bundle omits); under `shadow` the gap is logged and nothing is refused.
fn policy_admits(st: &AppState, rec: &ClaimRecord, audience: &str) -> Result<(), ApiError> {
    let Some(pe) = st.policy_egress.as_ref() else {
        return Ok(());
    };
    let admitted = claims_bundle(pe, rec)
        .is_some_and(|b| b.content.audiences.iter().any(|g| g.name == audience));
    match pe.mode {
        mediatore_claims::policy::EgressMode::Enforce if !admitted => {
            tracing::warn!(claim_uid = %rec.uid, %audience, "gateway credential refused: the claim's policy does not admit the audience");
            Err(ApiError::forbidden(
                "the claim's policy does not admit this audience",
            ))
        }
        mediatore_claims::policy::EgressMode::Shadow if !admitted => {
            tracing::info!(claim_uid = %rec.uid, %audience, "policy.egress is shadow: the bundle would not admit this audience for the gateway credential");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// `POST /v1/gateway/claims/{uid}/credential`: the credential of a gateway-placed audience, for
/// the gateway's authorizer alone (ADR-0040 decision 2). The peer must be the authorizer's
/// identity (ADR-0053 decision 3), as for `GET /v1/gateway/claims/{uid}`: a node, a claim, even
/// the claim asked about, and a gateway's listener are `403`. A claim that is unknown, unbound, released or past its deadline is `404`, the answer
/// the gateway takes as "drop what was cached". The gate then is `POST /v1/token`'s (the claim
/// names the audience, the per-claim rate limit) plus the policy bundle under `enforce`, the
/// audience must be gateway-placed, and the credential comes from the same per-backend code.
/// It is built for this answer and kept nowhere; each issue is one audit line that names the
/// claim, audience, subject, backend, expiry and the peer that asked, never the credential.
async fn gateway_credential(
    State(st): State<Shared>,
    headers: HeaderMap,
    peer: Option<Extension<PeerSpiffeId>>,
    Path(uid): Path<String>,
    Json(req): Json<GatewayCredentialRequest>,
) -> Result<Json<GatewayCredential>, ApiError> {
    let peer = peer_spiffe_id(&st, peer.as_ref().map(|e| &e.0), &headers)?;
    let gateway = require_gateway_authorizer(&st, &peer, route::GATEWAY_CREDENTIAL, &uid)?;
    let claim_uid = Uuid::parse_str(&uid)
        .map_err(|_| ApiError::bad_request("invalid_claim_uid", "claim uid must be a UUID"))?;
    let unknown = || ApiError::not_found("no live claim with this uid");
    let rec = st.store.get_claim(claim_uid).await.map_err(|e| match e {
        StoreError::NotFound(_) => {
            // ADR-0070: a uid the store holds no record of, live or ended.
            classify::claim_never_issued(&st, &peer, route::GATEWAY_CREDENTIAL);
            unknown()
        }
        other => ApiError::internal(other.to_string()),
    })?;
    if rec.expires_at.is_none() || !rec.issues(Timestamp::now()) {
        // An ended claim is a refusal line (ADR-0100 decision 6); one never bound is not.
        if let Some(why) = load::Refusal::of(&rec, Timestamp::now()) {
            st.load.refused(claim_uid, route::GATEWAY_CREDENTIAL, why);
        }
        tracing::debug!(%claim_uid, "gateway asked for a credential of a claim that is not live");
        return Err(unknown());
    }
    audiences_ready(&st, &rec.namespace)?;
    if follow::gate(&st, &rec, false).await.is_err() {
        return Err(unknown());
    }
    let audience = req.audience;
    if !claim_audiences(&st, &rec).any(|a| a == &audience) {
        // ADR-0070: an audience that is not gateway-placed for this claim.
        classify::credential_outside_inject(&st, &peer);
        return Err(ApiError::bad_request("unknown_audience", audience));
    }
    let view = st.view(&rec.namespace);
    if view.inject(&audience).is_none() {
        classify::credential_outside_inject(&st, &peer);
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            error_code::NOT_PLACED_AT_GATEWAY,
            Some("the audience's credential is placed in the proxy, not at the gateway".to_owned()),
        ));
    }
    policy_admits(&st, &rec, &audience)?;
    if !st.limiter.allow(claim_uid) {
        st.load.refused(
            claim_uid,
            route::GATEWAY_CREDENTIAL,
            load::Refusal::RateLimited,
        );
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            Some("too many credential requests for this claim".to_owned()),
        ));
    }
    let backend = backend_of(&view, &audience);
    let actor = st.naming.claim_id(claim_uid);
    let issued = issue_token(&st, &actor, claim_uid, rec, audience, Placement::Gateway).await?;
    let credential = GatewayCredential::from_token_response(issued, Timestamp::now());
    tracing::info!(%claim_uid, audience = %credential.audience, subject = %credential.subject.id, backend, expires_at = %credential.expires_at, %peer, gateway = %gateway.label(), "gateway credential issued");
    Ok(Json(credential))
}

/// One route of the sandbox listener: who it is for, its method and template, its handler.
pub(crate) struct Served {
    /// The role whose honest request set the route is in (ADR-0070).
    pub(crate) role: classify::Role,
    /// `METHOD /template`, one of [`route`].
    pub(crate) route: &'static str,
    handler: axum::routing::MethodRouter<Shared>,
}

impl Served {
    /// The route's path template.
    pub(crate) fn path(&self) -> &'static str {
        self.route.split_once(' ').map_or(self.route, |(_, p)| p)
    }
}

/// Every route the sandbox listener serves, each in the honest request set of exactly one
/// role (ADR-0070, roadmap 18 phase 0): [`sandbox_router`] is built from this list and from
/// nothing else, so a route cannot be served without a role here, and a request for anything
/// that is not here is `unknown_route`. A new route is a new line and a decision: which role
/// sends it, and so which identities are `foreign_route` on it.
pub(crate) fn sandbox_routes() -> Vec<Served> {
    use classify::Role::{Any, Authorizer, Claim, Node};
    let served = |role, route, handler| Served {
        role,
        route,
        handler,
    };
    vec![
        served(Any, route::HEALTHZ, get(healthz)),
        served(Node, route::NODES, post(register_node)),
        served(Node, route::ME, get(me)),
        served(Node, route::ME_REPORT, post(report)),
        served(Node, route::ME_EXIT, post(exit)),
        served(Node, route::ME_TRIP, post(trip::trip)),
        served(Node, route::ME_LOGS, post(ingest_logs)),
        served(Claim, route::TOKEN, post(token)),
        served(Authorizer, route::GATEWAY_CLAIM, get(claim_egress)),
        served(
            Authorizer,
            route::GATEWAY_DECISIONS,
            post(gateway_decisions),
        ),
        served(
            Authorizer,
            route::GATEWAY_CREDENTIAL,
            post(gateway_credential),
        ),
    ]
}

/// The role each route of [`sandbox_routes`] is for, by its `METHOD /template`: what decides
/// which identities are `foreign_route` on it. Read from the list the router is built from,
/// once.
pub(crate) fn honest_role(route: &str) -> Option<classify::Role> {
    static HONEST: std::sync::LazyLock<Vec<(&'static str, classify::Role)>> =
        std::sync::LazyLock::new(|| {
            sandbox_routes()
                .into_iter()
                .map(|served| (served.route, served.role))
                .collect()
        });
    HONEST
        .iter()
        .find(|(served, _)| *served == route)
        .map(|(_, role)| *role)
}

/// Router for attested VMs and their jailed workloads: the routes of [`sandbox_routes`], and a
/// fallback that answers a path none of them serves with the router's own empty `404` and
/// counts it as `unknown_route` (ADR-0070 decision 3). A known path under another method is
/// still the router's `405`, and no class.
pub fn sandbox_router(state: Shared) -> Router {
    let router = sandbox_routes()
        .into_iter()
        .fold(Router::new(), |router, served| {
            router.route(served.path(), served.handler)
        })
        // As a service, not as a handler: the router sets `content-length` on a handler's
        // answer and not on its own `404`, and this one must be the router's own, byte for byte.
        .fallback_service(axum::handler::Handler::with_state(
            classify::unknown_route,
            state.clone(),
        ));
    let telemetry = state.telemetry.clone();
    telemetry::observed(router, &telemetry, mediatore_telemetry::Api::Sandbox)
        .layer(request_trace())
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limiter_allows_the_burst_then_refuses_per_claim() {
        let l = Limiter::new(3);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert!(l.allow(a) && l.allow(a) && l.allow(a));
        assert!(!l.allow(a), "the burst is spent");
        assert!(l.allow(b), "another claim has its own bucket");
        assert!(
            Limiter::new(0).allow(a),
            "zero means one a minute, never none"
        );
    }

    #[test]
    fn the_batch_limiter_takes_two_a_second_and_refuses_the_third() {
        // ADR-0045 decision 4, amended 2026-11-20: two batches per second per claim, the
        // burst the same, one more every half second.
        let l = Limiter::per_second(2);
        let a = Uuid::new_v4();
        let t0 = l.buckets.lock().unwrap().last_pruned;
        assert!(l.allow_at(a, t0));
        assert!(l.allow_at(a, t0), "the burst is two");
        assert!(!l.allow_at(a, t0), "the third within the second is refused");
        let half = t0 + std::time::Duration::from_millis(500);
        assert!(l.allow_at(a, half), "half a second gives one back");
        assert!(!l.allow_at(a, half), "and only one");
        let later = half + std::time::Duration::from_secs(1);
        assert!(l.allow_at(a, later));
        assert!(l.allow_at(a, later), "a second refills the burst");
        assert!(!l.allow_at(a, later), "and no more than the burst");
    }

    #[test]
    fn the_per_second_limiter_takes_one_batch_and_refuses_the_next_within_the_second() {
        // The shape of ADR-0045 decision 4 at one a second, as it was first built.
        let l = Limiter::per_second(1);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert!(l.allow(a));
        assert!(!l.allow(a), "the second batch within the second is refused");
        assert!(l.allow(b), "another claim has its own bucket");
        assert!(
            Limiter::per_second(0).allow(a),
            "zero means one a second, never none"
        );
    }

    #[test]
    fn the_tables_are_pruned_past_the_threshold_and_no_more_than_once_an_interval() {
        let l = Limiter::new(3);
        let size = |l: &Limiter| l.locks.lock().unwrap().map.len();
        let fill = |l: &Limiter, at: std::time::Instant| {
            for _ in 0..=BUCKET_PRUNE_AT {
                // The handle is dropped at once: nothing holds the lock, it may be pruned.
                drop(l.refresh_lock_at(Uuid::new_v4(), at));
            }
        };
        let t0 = l.locks.lock().unwrap().last_pruned;
        fill(&l, t0);
        assert_eq!(size(&l), BUCKET_PRUNE_AT + 1, "over the threshold");
        drop(l.refresh_lock_at(Uuid::new_v4(), t0));
        assert_eq!(
            size(&l),
            BUCKET_PRUNE_AT + 2,
            "within the interval nothing is pruned"
        );
        let t1 = t0 + BUCKET_PRUNE_EVERY;
        let held = l.refresh_lock_at(Uuid::new_v4(), t1);
        assert_eq!(size(&l), 1, "the interval passed: the unheld locks went");
        fill(&l, t1);
        assert_eq!(
            size(&l),
            BUCKET_PRUNE_AT + 2,
            "over the threshold again, and the prune waits for its interval"
        );
        drop(l.refresh_lock_at(Uuid::new_v4(), t1 + BUCKET_PRUNE_EVERY));
        assert_eq!(size(&l), 2, "the held lock survives the next prune");
        drop(held);

        // The buckets: an idle one goes with the prune, and never before its interval.
        let b = Limiter::new(3);
        let buckets = |b: &Limiter| b.buckets.lock().unwrap().map.len();
        let t0 = b.buckets.lock().unwrap().last_pruned;
        for _ in 0..=BUCKET_PRUNE_AT {
            assert!(b.allow_at(Uuid::new_v4(), t0));
        }
        assert!(b.allow_at(Uuid::new_v4(), t0 + BUCKET_PRUNE_EVERY));
        assert_eq!(
            buckets(&b),
            BUCKET_PRUNE_AT + 2,
            "a prune that finds no idle bucket drops none"
        );
        assert!(b.allow_at(Uuid::new_v4(), t0 + BUCKET_IDLE + BUCKET_PRUNE_EVERY));
        assert_eq!(buckets(&b), 1, "the idle buckets went with the prune");
    }

    // ---------- ADR-0040: the gateway places an audience's credential ----------

    use axum::body::Body;
    use axum::http::Request;
    use mediatore_proto::{
        GatewayCredential, GatewayCredentialRequest, InjectRoute, Workload, error_code,
    };
    use tower::ServiceExt as _;

    const TD: &str = "sandbox.test";
    const SECRET_VALUE: &str = "sk-ant-SECRETVALUE-0123456789";
    const SESSION_TOKEN: &str = "claude-session-TOKEN-9876543210";

    fn naming() -> Naming {
        Naming {
            trust_domain: TD.into(),
        }
    }

    fn pair(name: &str, value: &str) -> HeaderPair {
        HeaderPair {
            name: name.into(),
            value: value.into(),
        }
    }

    fn inject_route(audience: &str, host: &str, header: &str) -> InjectRoute {
        InjectRoute {
            audience: audience.into(),
            endpoint: Endpoint {
                host: host.into(),
                port: 443,
            },
            rules: vec![EndpointRule {
                method: "POST".into(),
                path: "/v1/messages".into(),
            }],
            header: header.into(),
            extra_headers: if header == "x-api-key" {
                vec![pair("anthropic-version", "2023-06-01")]
            } else {
                vec![]
            },
        }
    }

    /// A state with nothing configured; `dev_mode` so the tests name the peer in a header.
    pub(super) fn base_state() -> AppState {
        AppState {
            key_exchanges: std::collections::BTreeMap::new(),
            tripwires: crate::Tripwires::default(),
            store: mediatore_store::MemoryStore::shared(),
            spire: Arc::new(mediatore_spire::MemoryEntries::default()),
            naming: naming(),
            validator: Validator::new(vec![subject_issuer()]),
            sts: None,
            audiences: vec![],
            obo_audiences: vec![],
            egress: BTreeMap::new(),
            rules: BTreeMap::new(),
            cas: BTreeMap::new(),
            no_credential: std::collections::BTreeSet::new(),
            secrets: BTreeMap::new(),
            delegated: BTreeMap::new(),
            registries: BTreeMap::new(),
            registry_audiences: None,
            policy_egress: None,
            sandboxes: None,
            namespaces: Namespaces::Single("sandboxes".into()),
            max_ttl_seconds: mediatore_proto::DEFAULT_MAX_TTL_SECONDS,
            sealer: None,
            limiter: Limiter::new(10),
            dev_mode: true,
            gateways: vec![],
            telemetry: crate::Telemetry::disabled(),
            inject: BTreeMap::new(),
            inject_port: None,
            audience_catalog: None,
            logs: None,
            log_limiter: Limiter::per_second(2),
            log_budget: crate::LogBudget::default(),
            log_wakes: LogWakes::default(),
            load: Load::default(),
            accept_shared_gateway_authorizer: false,
            scopes: std::collections::BTreeMap::new(),
        }
    }

    /// The broker as ADR-0040 configures it: `anthropic` (a `via: secret` audience, header
    /// `x-api-key`) and `claude` (delegated, `authorization`) placed at the gateway, `sts-gw`
    /// (minted) placed at the gateway, and `grafana` (secret) and `grafana-sts` placed in the
    /// proxy as before.
    pub(super) fn placed_state() -> AppState {
        let mut st = base_state();
        st.audiences = ["anthropic", "claude", "sts-gw", "grafana", "grafana-sts"]
            .map(String::from)
            .to_vec();
        for (a, host) in [
            ("anthropic", "api.anthropic.example"),
            ("claude", "api.claude.example"),
            ("sts-gw", "api.sts-gw.example"),
            ("grafana", "grafana.example"),
            ("grafana-sts", "grafana-sts.example"),
        ] {
            st.egress
                .insert(a.into(), vec![format!("{host}:443").parse().unwrap()]);
        }
        st.secrets.insert(
            "anthropic".into(),
            AudienceSecret {
                value: Secret(SECRET_VALUE.into()),
                header: "x-api-key".into(),
                extra_headers: vec![pair("anthropic-version", "2023-06-01")],
                ttl: SignedDuration::from_mins(15),
                sessionless: Sessionless::Allow,
            },
        );
        st.secrets.insert(
            "grafana".into(),
            AudienceSecret {
                value: Secret("grafana-key".into()),
                header: "authorization".into(),
                extra_headers: vec![],
                ttl: SignedDuration::from_mins(15),
                sessionless: Sessionless::Allow,
            },
        );
        st.delegated.insert(
            "claude".into(),
            DelegatedAudience {
                header: "authorization".into(),
                extra_headers: vec![],
                ttl: SignedDuration::from_mins(15),
                basic: false,
            },
        );
        st.sts = Some(
            Sts::new(
                "https://mediatore.test",
                "t-1",
                // A key made for this test: no key lives in the source (the testkit's generator).
                mediatore_testkit::entra::fresh_p256_key_pem().as_bytes(),
                SignedDuration::from_mins(15),
            )
            .expect("sts"),
        );
        st.inject.insert(
            "anthropic".into(),
            vec![inject_route(
                "anthropic",
                "api.anthropic.example",
                "x-api-key",
            )],
        );
        st.inject.insert(
            "claude".into(),
            vec![inject_route(
                "claude",
                "api.claude.example",
                "authorization",
            )],
        );
        st.inject.insert(
            "sts-gw".into(),
            vec![inject_route(
                "sts-gw",
                "api.sts-gw.example",
                "authorization",
            )],
        );
        st.inject_port = Some(3133);
        st
    }

    fn subject() -> mediatore_proto::Subject {
        mediatore_proto::Subject {
            issuer: "https://idp.example".into(),
            id: "octocat".into(),
            display: None,
        }
    }

    /// The issuer [`subject`] logged in at, as the configuration names it. No session, so an
    /// issue asks nothing upstream.
    fn subject_issuer() -> IssuerConfig {
        IssuerConfig {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            url: subject().issuer,
            backend: Backend::Sts,
            client_id: "mediatore".into(),
            subject_claim: "preferred_username".into(),
            required_group: None,
            required_groups: None,
            allow_any_authenticated: true,
            session: None,
            ca_file: None,
            entra: None,
            groups_claim: None,
            subject_prefix: None,
            subject_qualifier: None,
            single_account_system: false,
            authorized_parties: None,
            allow_any_authorized_party: false,
        }
    }

    pub(super) fn claim(audiences: &[&str], node_id: Option<String>) -> ClaimRecord {
        let uid = Uuid::new_v4();
        ClaimRecord {
            tripped: None,
            rendered: None,
            follow: None,
            uid,
            name: format!("claim-{uid}"),
            subject: subject(),
            entry_id: Some("entry-1".into()),
            node_id,
            audiences: audiences.iter().map(|a| (*a).to_owned()).collect(),
            workload: Workload::default(),
            ttl_seconds: 900,
            refresh: None,
            created_at: Timestamp::now(),
            expires_at: Some(Timestamp::now() + SignedDuration::from_mins(15)),
            revoked_at: None,
            sandbox_uid: None,
            policy_uid: None,
            bundle_version: None,
            report: None,
            exit: None,
            delegations: BTreeMap::new(),
            namespace: "sandboxes".into(),
            deleting_since: None,
            version: None,
        }
    }

    pub(super) async fn stored(st: &Shared, rec: ClaimRecord) -> ClaimRecord {
        st.store.put_claim(rec.clone()).await.expect("put claim");
        rec
    }

    /// One request through the sandbox router; the body as JSON (null when it is not) and as text.
    pub(super) async fn call(
        st: &Shared,
        method: &str,
        uri: &str,
        peer: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value, String) {
        call_with(st, method, uri, peer, &[], body).await
    }

    /// [`call`] with `headers` added to the request.
    pub(super) async fn call_with(
        st: &Shared,
        method: &str,
        uri: &str,
        peer: Option<&str>,
        headers: &[(&str, &str)],
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value, String) {
        let (status, body, text, _) = call_full(st, method, uri, peer, headers, body).await;
        (status, body, text)
    }

    /// [`call_with`], and the response's headers too.
    pub(super) async fn call_full(
        st: &Shared,
        method: &str,
        uri: &str,
        peer: Option<&str>,
        headers: &[(&str, &str)],
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value, String, HeaderMap) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(p) = peer {
            req = req.header("x-mediatore-peer-spiffe-id", p);
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = sandbox_router(st.clone())
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let response_headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        (
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
            text,
            response_headers,
        )
    }

    /// The peer of the gateway routes: one gateway's authorizer identity (ADR-0053 decision 3,
    /// ADR-0103 decision 1), the gateway every test batch names.
    pub(super) fn gateway_peer() -> String {
        naming()
            .gateway_authorizer_id_for("gateway-02")
            .expect("a label")
    }

    /// `POST /v1/gateway/claims/{uid}/credential` as `peer`.
    async fn ask(
        st: &Shared,
        uid: impl std::fmt::Display,
        peer: Option<&str>,
        audience: &str,
    ) -> (StatusCode, serde_json::Value, String) {
        call(
            st,
            "POST",
            &format!("/v1/gateway/claims/{uid}/credential"),
            peer,
            serde_json::to_value(GatewayCredentialRequest {
                audience: audience.into(),
            })
            .unwrap(),
        )
        .await
    }

    pub(super) fn code(body: &serde_json::Value) -> &str {
        body["error"].as_str().unwrap_or_default()
    }

    // ----- the route: what it hands the gateway -----

    #[tokio::test]
    async fn the_gateway_gets_a_secret_audiences_credential_whole_with_its_headers_and_a_capped_expiry()
     {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        let before = Timestamp::now();
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert_eq!(c.audience, "anthropic");
        assert_eq!(c.subject.id, "octocat");
        assert_eq!(c.header, "x-api-key");
        assert_eq!(
            c.value.0, SECRET_VALUE,
            "a non-authorization header gets the bare value"
        );
        assert_eq!(
            c.extra_headers,
            vec![pair("anthropic-version", "2023-06-01")]
        );
        let cap = mediatore_proto::GATEWAY_CREDENTIAL_MAX_TTL_SECS;
        assert!(
            c.expires_at > before
                && c.expires_at <= Timestamp::now() + SignedDuration::from_secs(cap),
            "the 15 minute secret ttl is cut to the 300 second cap: {}",
            c.expires_at
        );
    }

    #[tokio::test]
    async fn a_delegated_credential_is_opened_from_its_envelope_for_the_gateway_with_a_bearer() {
        let mut st = placed_state();
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        let mut rec = claim(&["claude"], None);
        let plain = serde_json::to_vec(&DelegationPlain {
            token: Secret(SESSION_TOKEN.into()),
            refresh_token: None,
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
        })
        .unwrap();
        let envelope = sealer
            .seal_session(Slot::Delegation("claude"), rec.seal_binding(), &plain)
            .await
            .unwrap();
        rec.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope,
                expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
            },
        );
        st.sealer = Some(sealer);
        let st: Shared = Arc::new(st);
        let rec = stored(&st, rec).await;
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "claude").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert_eq!(c.header, "authorization");
        assert_eq!(c.value.0, format!("Bearer {SESSION_TOKEN}"));
        assert!(c.expires_at <= Timestamp::now() + SignedDuration::from_secs(300));
    }

    #[tokio::test]
    async fn a_basic_delegation_is_placed_as_authorization_basic_of_user_colon_secret() {
        use base64::Engine as _;
        let mut st = placed_state();
        st.delegated.insert(
            "claude".into(),
            DelegatedAudience {
                header: "authorization".into(),
                extra_headers: vec![],
                ttl: SignedDuration::from_mins(15),
                basic: true,
            },
        );
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        let mut rec = claim(&["claude"], None);
        let plain = serde_json::to_vec(&DelegationPlain {
            token: Secret("alice:p@ss:word".into()),
            refresh_token: None,
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
        })
        .unwrap();
        let envelope = sealer
            .seal_session(Slot::Delegation("claude"), rec.seal_binding(), &plain)
            .await
            .unwrap();
        rec.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope,
                expires_at: None,
            },
        );
        st.sealer = Some(sealer);
        let st: Shared = Arc::new(st);
        let rec = stored(&st, rec).await;
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "claude").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert_eq!(c.header, "authorization");
        let want = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("alice:p@ss:word")
        );
        assert_eq!(
            c.value.0, want,
            "the user ends at the first colon; the secret may hold more"
        );
        assert!(c.expires_at <= Timestamp::now() + SignedDuration::from_secs(300));
    }

    #[test]
    fn a_parked_credential_never_outlives_the_claims_ttl() {
        // The operator's rule, 2026-11-15: a delegated secret is stored no longer than the claim's TTL. The envelope's own
        // expiry is the least of the credential's (when the caller knows it) and the claim's creation plus its TTL.
        let created = Timestamp::from_second(1_800_000_000).unwrap();
        let ttl_end = created + SignedDuration::from_secs(900);
        assert_eq!(
            parked_expiry(None, created, 900),
            ttl_end,
            "no expiry known: the claim's TTL"
        );
        assert_eq!(
            parked_expiry(Some(created + SignedDuration::from_hours(5)), created, 900),
            ttl_end,
            "a credential that outlives the claim is still stored only that long"
        );
        let sooner = created + SignedDuration::from_secs(300);
        assert_eq!(
            parked_expiry(Some(sooner), created, 900),
            sooner,
            "a credential that dies first is stored only until it does"
        );
    }

    #[tokio::test]
    async fn the_issuers_session_is_parked_with_the_claims_ttl_as_its_expiry() {
        // The issuer's session is an envelope like a delegation: parked open-ended, the sweep would never remove
        // it when its sandbox went away without a release.
        let st = base_state();
        let sealer = mediatore_store::seal::LocalKeySealer::new([7; 32]);
        let mut created = sandbox_in("team-a", "sb-1");
        let sandbox_uid = Uuid::new_v4();
        created.metadata.uid = Some(sandbox_uid.to_string());
        let ttl = SignedDuration::from_secs(i64::from(created.spec.ttl_seconds));
        let validated = Validated {
            subject: subject(),
            issuer: subject_issuer(),
            groups: vec![],
            expires_at: Timestamp::now(),
        };
        let token = Secret("refresh-material-placeholder".into());
        let before = Timestamp::now();
        park_session(&st, &sealer, &created, &validated, &token)
            .await
            .expect("parked");
        let after = Timestamp::now();
        let parked = st.store.take_session(sandbox_uid).await.unwrap();
        let is_the_issuers = parked.as_ref().is_some_and(|s| s.audience.is_none());
        assert!(is_the_issuers, "one session, the issuer's");
        let bounded = parked
            .and_then(|s| s.expires_at)
            .is_some_and(|e| e >= before + ttl && e <= after + ttl);
        assert!(
            bounded,
            "stored until the claim's creation plus its TTL, no longer"
        );
    }

    #[test]
    fn a_basic_token_is_a_user_a_colon_and_a_secret_with_no_control_character() {
        assert_eq!(basic_parts("alice:s3cret"), Ok(("alice", "s3cret")));
        assert_eq!(basic_parts("alice:a:b"), Ok(("alice", "a:b")));
        for bad in [
            "nocolon",
            ":secret",
            "user:",
            "us\ner:secret",
            "user:sec\r\nret",
            "user:sec\0ret",
        ] {
            assert!(basic_parts(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[tokio::test]
    async fn an_audience_minted_by_the_sts_is_minted_for_the_claim_and_placed_at_the_gateway() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["sts-gw"], None)).await;
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "sts-gw").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert_eq!(c.header, "authorization");
        let jwt = c.value.0.strip_prefix("Bearer ").expect("a bearer");
        assert_eq!(jwt.split('.').count(), 3, "a compact JWT: {jwt}");
        assert!(c.expires_at <= Timestamp::now() + SignedDuration::from_secs(300));
    }

    #[tokio::test]
    async fn issuing_stores_nothing_the_record_is_unchanged() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        let (status, ..) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::OK);
        let after = st.store.get_claim(rec.uid).await.unwrap();
        assert_eq!(
            serde_json::to_value(&after).unwrap(),
            serde_json::to_value(&rec).unwrap(),
            "the credential is never cached or stored"
        );
    }

    // ----- who may ask, and for what -----

    #[tokio::test]
    async fn only_the_authorizers_identity_may_ask_and_a_refusal_never_carries_the_credential() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        let n = naming();
        let not_authorizers = [
            n.claim_id(rec.uid),
            n.node_id("ekhash"),
            n.broker_id(),
            n.gateway_id(),
            "spiffe://other.test/gateway".to_owned(),
            "spiffe://other.test/gateway/authorizer".to_owned(),
            format!("spiffe://{TD}/gateway/extra"),
            format!("spiffe://{TD}/gateway/authorizer/Extra"),
            naming().gateway_authorizer_id(),
        ];
        for (case, peer) in not_authorizers.iter().enumerate() {
            let (status, body, text) = ask(&st, rec.uid, Some(peer), "anthropic").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "case {case}");
            assert_eq!(code(&body), "forbidden", "case {case}");
            assert!(!text.contains(SECRET_VALUE), "case {case}");
        }
        let (status, _, text) = ask(&st, rec.uid, None, "anthropic").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no peer identity: {text}");
        assert!(!text.contains(SECRET_VALUE));
        let (status, _, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(
            status,
            StatusCode::OK,
            "the authorizer is answered: {status}"
        );
        assert!(text.contains(SECRET_VALUE), "and with the credential");
    }

    /// `GET /v1/gateway/claims/{uid}` as `peer`.
    async fn ask_egress(
        st: &Shared,
        uid: impl std::fmt::Display,
        peer: &str,
    ) -> (StatusCode, serde_json::Value, String) {
        call(
            st,
            "GET",
            &format!("/v1/gateway/claims/{uid}"),
            Some(peer),
            serde_json::Value::Null,
        )
        .await
    }

    #[tokio::test]
    async fn the_plain_gateway_identity_is_refused_on_both_gateway_routes_before_the_claim_is_looked_up()
     {
        // ADR-0053 decision 3: a listener's name gets the one answer whatever it asks about, a
        // live claim, a UID the store never held, or text that is no UID at all. The
        // authorizer's answers to the same three differ (200, 404, 400), so the refusal comes
        // before the claim is parsed or read and says nothing about whether it exists.
        let st: Shared = Arc::new(placed_state());
        let live = stored(&st, claim(&["anthropic"], None)).await;
        let plain = naming().gateway_id();
        let authorizer = gateway_peer();
        let asked = [
            (live.uid.to_string(), StatusCode::OK),
            (Uuid::new_v4().to_string(), StatusCode::NOT_FOUND),
            ("not-a-uuid".to_owned(), StatusCode::BAD_REQUEST),
        ];
        for (case, (uid, as_authorizer)) in asked.iter().enumerate() {
            let (status, body, text) = ask(&st, uid, Some(&plain), "anthropic").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "credential, case {case}");
            assert_eq!(code(&body), "forbidden", "credential, case {case}");
            assert!(!text.contains(SECRET_VALUE), "credential, case {case}");
            let (status, body, _) = ask_egress(&st, uid, &plain).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "egress, case {case}");
            assert_eq!(code(&body), "forbidden", "egress, case {case}");
            let (status, _, _) = ask(&st, uid, Some(&authorizer), "anthropic").await;
            assert_eq!(
                status, *as_authorizer,
                "the authorizer's credential ask, case {case}"
            );
            let (status, _, _) = ask_egress(&st, uid, &authorizer).await;
            assert_eq!(
                status, *as_authorizer,
                "the authorizer's egress ask, case {case}"
            );
        }
    }

    /// `POST /v1/gateway/decisions` as `peer` (ADR-0062).
    async fn report(
        st: &Shared,
        peer: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value, String) {
        call(st, "POST", "/v1/gateway/decisions", Some(peer), body).await
    }

    fn decisions(authority: &str) -> serde_json::Value {
        serde_json::json!({
            "gateway": "gateway-02",
            "decisions": [
                { "at": "2026-11-22T14:41:58Z", "claim_uid": "08799118-4721-4406-85ce-21fcfb09f75b",
                  "kind": "tunnel", "authority": authority, "verdict": "allow", "served": "cache" },
                { "at": "2026-11-22T14:41:59Z", "claim_uid": "08799118-4721-4406-85ce-21fcfb09f75b",
                  "kind": "inject", "authority": "api.anthropic.com", "audience": "anthropic",
                  "verdict": "deny", "reason": "not_allowed" }
            ]
        })
    }

    #[tokio::test]
    async fn each_reported_decision_is_one_line_naming_the_gateway_and_the_host() {
        // ADR-0062 decision 5: the authorizer's batch, logged one line per decision, stored
        // nowhere, the claim not looked up (this one was never stored).
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let (status, _, text) = report(&st, &gateway_peer(), decisions("pypi.org:443")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
        let logs = captured();
        let lines: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("gateway decision"))
            .collect();
        assert_eq!(lines.len(), 2, "{logs}");
        for want in [
            "claim_uid=08799118-4721-4406-85ce-21fcfb09f75b",
            "gateway=gateway-02",
            "kind=\"tunnel\"",
            "authority=pypi.org:443",
            "verdict=\"allow\"",
            "served=\"cache\"",
        ] {
            assert!(lines[0].contains(want), "{want} in {}", lines[0]);
        }
        for want in [
            "kind=\"inject\"",
            "authority=api.anthropic.com",
            "audience=\"anthropic\"",
            "verdict=\"deny\"",
            "reason=\"not_allowed\"",
        ] {
            assert!(lines[1].contains(want), "{want} in {}", lines[1]);
        }
    }

    #[tokio::test]
    async fn decisions_from_anything_but_the_authorizer_or_of_a_bad_shape_write_nothing() {
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let uid = Uuid::new_v4();
        for (case, peer) in [
            naming().gateway_id(),
            naming().claim_id(uid),
            naming().node_id("ekhash"),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, body, _) = report(&st, &peer, decisions("pypi.org:443")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "case {case}");
            assert_eq!(code(&body), "forbidden", "case {case}");
        }
        let (status, body, text) =
            report(&st, &gateway_peer(), decisions("pypi.org:443\nforged")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(code(&body), "invalid_decisions");
        assert!(
            !captured().contains("gateway decision"),
            "a refused batch is refused whole: {}",
            captured()
        );
    }

    #[test]
    fn the_sandbox_listener_admits_a_gateways_authorizer_and_no_longer_the_plain_or_shared_identity()
     {
        // ADR-0053 decision 3 and ADR-0103 decision 1, the outer refusal: the handshake's list.
        let n = naming();
        let id = |s: &str| mediatore_tls::SpiffeId::new(s).expect("a SPIFFE ID");
        let strict = sandbox_authorizer(n.clone(), GatewaySwitches::default());
        assert!(strict(&id(&gateway_peer())));
        assert!(strict(&id(&n
            .gateway_authorizer_id_for("gateway-03")
            .unwrap())));
        assert!(strict(&id(&n.node_id("ekhash"))));
        assert!(strict(&id(&n.claim_id(Uuid::new_v4()))));
        for stranger in [
            n.gateway_id(),
            n.gateway_authorizer_id(),
            n.broker_id(),
            format!("spiffe://{TD}/gateway/authorizer/Extra"),
            format!("spiffe://{TD}/gateway/authorizer/a/b"),
            format!("spiffe://{TD}/gateway/extra"),
            "spiffe://other.test/gateway/authorizer/gateway-02".to_owned(),
        ] {
            assert!(!strict(&id(&stranger)), "{stranger}");
        }
        // The switch widens the list by the shared identity and by nothing else.
        let shared = sandbox_authorizer(n.clone(), GatewaySwitches { shared: true });
        assert!(shared(&id(&n.gateway_authorizer_id())));
        assert!(!shared(&id(&n.gateway_id())));
        assert!(shared(&id(&gateway_peer())));
        assert!(!shared(&id(&n.broker_id())));
        assert!(!shared(&id(&format!("spiffe://{TD}/gateway/extra"))));
    }

    #[tokio::test]
    async fn the_shared_authorizer_identity_is_refused_by_default_and_answered_with_a_warning_under_its_switch()
     {
        // ADR-0103 decision 1 and question 3.
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        let shared = naming().gateway_authorizer_id();
        let (status, _, _) = ask_egress(&st, rec.uid, &shared).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "off by default");
        let (status, _, _) = ask(&st, rec.uid, Some(&shared), "anthropic").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = report(&st, &shared, decisions("pypi.org:443")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let mut on = placed_state();
        on.accept_shared_gateway_authorizer = true;
        let st: Shared = Arc::new(on);
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        capture_logs();
        let (status, _, text) = ask_egress(&st, rec.uid, &shared).await;
        assert_eq!(status, StatusCode::OK, "{text}");
        // Under the shared identity the batch names its gateway in its body, as before.
        let mut body = decisions("pypi.org:443");
        body["gateway"] = "any-gateway".into();
        let (status, _, text) = report(&st, &shared, body).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
        let logs = captured();
        let warned: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("accept_shared_gateway_authorizer"))
            .collect();
        assert_eq!(warned.len(), 2, "one warning per ask: {logs}");
        assert!(warned[0].contains(&rec.uid.to_string()));
        // A gateway's own identity is no warning, and the plain one stays refused.
        capture_logs();
        let (status, _, _) = ask_egress(&st, rec.uid, &gateway_peer()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!captured().contains("accept_shared_gateway_authorizer"));
        let (status, _, _) = ask_egress(&st, rec.uid, &naming().gateway_id()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_batch_naming_another_gateway_than_its_certificate_is_refused_whole() {
        // ADR-0103 decision 2: the name comes from the certificate, never the body.
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let mut body = decisions("pypi.org:443");
        body["gateway"] = "gateway-03".into();
        let (status, refusal, text) = report(&st, &gateway_peer(), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(code(&refusal), "invalid_decisions");
        assert!(
            !captured().contains("gateway decision"),
            "nothing of it is logged"
        );
        let (status, _, text) = report(&st, &gateway_peer(), decisions("pypi.org:443")).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "its own name: {text}");
    }

    #[tokio::test]
    async fn a_confirmed_cut_is_recorded_once_on_a_tripped_claim_and_nowhere_else() {
        // ADR-0102 decision 2.
        let st: Shared = Arc::new(placed_state());
        let tripped = stored(&st, claim(&["anthropic"], None)).await;
        let mut rec = st.store.get_claim(tripped.uid).await.unwrap();
        rec.tripped = Some(mediatore_proto::trip::Tripped {
            id: Uuid::new_v4(),
            at: Timestamp::now(),
            recorded_at: Timestamp::now(),
            kind: mediatore_proto::trip::TripKind::Port,
            trap: Some("redis".into()),
            class: None,
            target: Some(mediatore_proto::trip::TripTarget::Port(6379)),
            source: mediatore_proto::trip::TripSource::Drawn,
            contained: true,
            process: None,
            gateway_cut: None,
        });
        st.store.update_claim(rec).await.unwrap();
        st.store
            .revoke_claim(tripped.uid, Timestamp::now())
            .await
            .unwrap();
        let released = stored(&st, claim(&["anthropic"], None)).await;
        let cut_body = |uids: &[Uuid]| serde_json::json!({ "gateway": "gateway-02", "decisions": [], "cut": uids });
        let (status, _, text) = report(
            &st,
            &gateway_peer(),
            cut_body(&[tripped.uid, released.uid, Uuid::new_v4()]),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
        let cut = st
            .store
            .get_claim(tripped.uid)
            .await
            .unwrap()
            .tripped
            .unwrap()
            .gateway_cut
            .expect("recorded");
        assert_eq!(cut.gateway, "gateway-02", "the certificate's name");
        assert!(
            st.store
                .get_claim(released.uid)
                .await
                .unwrap()
                .tripped
                .is_none(),
            "a claim no trap ended stores nothing"
        );
        // A second gateway's confirmation changes nothing.
        let other = naming().gateway_authorizer_id_for("gateway-03").unwrap();
        let mut body = cut_body(&[tripped.uid]);
        body["gateway"] = "gateway-03".into();
        let (status, _, _) = report(&st, &other, body).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let again = st.store.get_claim(tripped.uid).await.unwrap();
        assert_eq!(again.tripped.unwrap().gateway_cut, Some(cut));
        // A batch that names a claim twice, or more than 64, is refused whole.
        let (status, _, _) = report(
            &st,
            &gateway_peer(),
            cut_body(&[released.uid, released.uid]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let many: Vec<Uuid> = (0..65).map(|_| Uuid::new_v4()).collect();
        let (status, _, _) = report(&st, &gateway_peer(), cut_body(&many)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_audit_line_names_the_peer_that_asked() {
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic"], None)).await;
        let gw = gateway_peer();
        let (status, _, _) = ask(&st, rec.uid, Some(&gw), "anthropic").await;
        assert_eq!(status, StatusCode::OK);
        let logs = captured();
        let line = logs
            .lines()
            .find(|l| l.contains("gateway credential issued") && l.contains(&rec.uid.to_string()))
            .unwrap_or_else(|| panic!("no audit line in: {logs}"));
        assert!(line.contains(&gw), "the peer's SPIFFE ID in {line}");
        // ADR-0103 decision 4: and the gateway that asked, from its certificate.
        assert!(
            line.contains("gateway=gateway-02"),
            "the gateway's name in {line}"
        );
        assert!(!logs.contains(SECRET_VALUE), "and never the credential");
    }

    #[tokio::test]
    async fn a_claim_that_is_unknown_revoked_expired_or_unbound_is_404_and_a_bad_uid_is_400() {
        let st: Shared = Arc::new(placed_state());
        let gw = gateway_peer();
        let (status, body, _) = ask(&st, Uuid::new_v4(), Some(&gw), "anthropic").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::NOT_FOUND, "not_found"),
            "unknown"
        );
        let mut revoked = claim(&["anthropic"], None);
        revoked.revoked_at = Some(Timestamp::now());
        let revoked = stored(&st, revoked).await;
        let mut expired = claim(&["anthropic"], None);
        expired.expires_at = Some(Timestamp::now() - SignedDuration::from_secs(1));
        let expired = stored(&st, expired).await;
        let mut unbound = claim(&["anthropic"], None);
        unbound.expires_at = None;
        let unbound = stored(&st, unbound).await;
        for (case, (_what, uid)) in [
            ("revoked", revoked.uid),
            ("expired", expired.uid),
            ("unbound", unbound.uid),
        ]
        .into_iter()
        .enumerate()
        {
            let (status, _, text) = ask(&st, uid, Some(&gw), "anthropic").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "case {case}");
            assert!(!text.contains(SECRET_VALUE), "case {case}");
        }
        let (status, body, _) = ask(&st, "not-a-uuid", Some(&gw), "anthropic").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "invalid_claim_uid")
        );
    }

    #[tokio::test]
    async fn an_audience_the_claim_does_not_name_is_unknown_audience() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["grafana"], None)).await;
        let (status, body, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "unknown_audience")
        );
        assert!(!text.contains(SECRET_VALUE));
    }

    #[tokio::test]
    async fn an_audience_placed_in_the_proxy_is_not_placed_at_the_gateway() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["grafana", "grafana-sts"], None)).await;
        for a in ["grafana", "grafana-sts"] {
            let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), a).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{a}");
            assert_eq!(code(&body), error_code::NOT_PLACED_AT_GATEWAY, "{a}");
        }
    }

    // ----- a credential never outlives its claim, an STS token never its audience's maximum -----

    /// A claim for `audiences` with a minute left, stored, and when it ends.
    async fn claim_with_a_minute_left(st: &Shared, audiences: &[&str]) -> (ClaimRecord, Timestamp) {
        let dies_at = Timestamp::now() + SignedDuration::from_secs(60);
        let mut rec = claim(audiences, None);
        rec.expires_at = Some(dies_at);
        (stored(st, rec).await, dies_at)
    }

    /// The `expires_at` of a `200` from `POST /v1/token`; the body is never printed.
    async fn issued_until(st: &Shared, rec: &ClaimRecord, audience: &str) -> Timestamp {
        let (status, body, _) = token_for(st, rec, audience).await;
        assert_eq!(status, StatusCode::OK, "{audience}");
        let answer: TokenResponse = serde_json::from_value(body).expect("a token response");
        answer.expires_at
    }

    #[tokio::test]
    async fn an_sts_token_expires_no_later_than_a_claim_with_a_minute_left() {
        let st: Shared = Arc::new(placed_state());
        let (rec, dies_at) = claim_with_a_minute_left(&st, &["grafana-sts", "sts-gw"]).await;
        let expires_at = issued_until(&st, &rec, "grafana-sts").await;
        assert!(expires_at <= dies_at, "the token outlives its claim");
        assert!(
            expires_at > Timestamp::now(),
            "and it is still a usable one"
        );
        // The same minting code behind the gateway's route.
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "sts-gw").await;
        assert_eq!(status, StatusCode::OK);
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert!(c.expires_at <= dies_at, "the credential outlives its claim");
    }

    #[tokio::test]
    async fn an_operator_secrets_expiry_is_clamped_to_the_claims() {
        let st: Shared = Arc::new(placed_state());
        let (rec, dies_at) = claim_with_a_minute_left(&st, &["grafana", "anthropic"]).await;
        assert!(issued_until(&st, &rec, "grafana").await <= dies_at);
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::OK);
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert!(c.expires_at <= dies_at, "the credential outlives its claim");
        // A claim with longer left than the audience's `max_ttl` is told `max_ttl`, as before.
        let mut long = claim(&["grafana"], None);
        long.expires_at = Some(Timestamp::now() + SignedDuration::from_hours(1));
        let long = stored(&st, long).await;
        let expires_at = issued_until(&st, &long, "grafana").await;
        assert!(expires_at > Timestamp::now() + SignedDuration::from_mins(14));
        assert!(expires_at <= Timestamp::now() + SignedDuration::from_mins(15));
    }

    #[tokio::test]
    async fn an_audiences_own_maximum_bounds_its_sts_token_beside_a_longer_one() {
        let mut st = placed_state();
        st.audiences.push("other-sts".into());
        st.sts = st
            .sts
            .map(|sts| sts.with_audience_max_ttl("grafana-sts", SignedDuration::from_mins(2)));
        let st: Shared = Arc::new(st);
        let rec = stored(&st, claim(&["grafana-sts", "other-sts"], None)).await;
        let short = issued_until(&st, &rec, "grafana-sts").await;
        assert!(short <= Timestamp::now() + SignedDuration::from_mins(2));
        let other = issued_until(&st, &rec, "other-sts").await;
        assert!(
            other > Timestamp::now() + SignedDuration::from_mins(10),
            "the other audience keeps the longer lifetime"
        );
        assert!(other <= Timestamp::now() + SignedDuration::from_mins(15));
    }

    // ----- what an unauthenticated caller is told -----

    /// `GET /v1/claims/sandbox-x` on the user router with `bearer`.
    async fn as_user(st: &Shared, bearer: &str) -> (StatusCode, serde_json::Value, String) {
        let req = Request::builder()
            .method("GET")
            .uri("/v1/claims/sandbox-x")
            .header("authorization", format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        let resp = user_router(st.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        (
            status,
            serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
            text,
        )
    }

    #[tokio::test]
    async fn an_issuer_outage_at_login_is_503_and_says_nothing_of_the_issuer() {
        // An issuer on a port nothing listens on: its discovery fetch is refused at once.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let down = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut issuer = subject_issuer();
        issuer.url.clone_from(&down);
        let mut st = base_state();
        st.validator = Validator::new(vec![issuer]);
        let st: Shared = Arc::new(st);
        let bearer = mediatore_testkit::mint(
            &down,
            serde_json::json!({ "aud": "mediatore", "preferred_username": "octocat" }),
        );
        let (status, body, text) = as_user(&st, &bearer).await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::SERVICE_UNAVAILABLE, "upstream_unavailable")
        );
        assert_eq!(body["detail"], "the identity provider did not answer");
        for internal in [
            "127.0.0.1",
            "openid-configuration",
            "discovery",
            "error sending",
        ] {
            assert!(
                !text.contains(internal),
                "the answer carries the validator's own error text"
            );
        }
    }

    #[tokio::test]
    async fn a_bearer_that_does_not_validate_is_401_with_fixed_text() {
        let st: Shared = Arc::new(base_state());
        let elsewhere = mediatore_testkit::mint(
            "https://elsewhere.example",
            serde_json::json!({ "aud": "mediatore", "preferred_username": "octocat" }),
        );
        for bearer in ["not-a-jwt", "a.b.c", elsewhere.as_str()] {
            let (status, body, _) = as_user(&st, bearer).await;
            assert_eq!(
                (status, code(&body)),
                (StatusCode::UNAUTHORIZED, "unauthorized")
            );
            assert_eq!(body["detail"], "invalid token");
        }
    }

    // ----- the node's writes to its claim are rate limited -----

    #[tokio::test]
    async fn a_burst_of_reports_from_a_node_is_rate_limited_per_claim_and_its_exit_is_not() {
        let mut st = placed_state();
        st.limiter = Limiter::new(2);
        let st: Shared = Arc::new(st);
        let node = st.naming.node_id("ek1");
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let rec = stored(&st, claim(&["grafana"], Some(st.naming.agent_id("ek1")))).await;
        let report = serde_json::to_value(GuestReport {
            image_digest: format!("sha256:{}", "a".repeat(64)),
            sandbox_ruleset_sha256: "b".repeat(64),
            host_table: HostTable::NotLoaded,
            stages: vec![],
        })
        .unwrap();
        for _ in 0..2 {
            let (status, ..) =
                call(&st, "POST", "/v1/me/report", Some(&node), report.clone()).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
        }
        let (status, body, _) = call(&st, "POST", "/v1/me/report", Some(&node), report).await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        );
        // The exit is sent once and must land: a spent bucket does not refuse it.
        let (status, ..) = call(
            &st,
            "POST",
            "/v1/me/exit",
            Some(&node),
            serde_json::json!({ "code": 0, "restarts": 0 }),
        )
        .await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
        let ended = st.store.get_claim(rec.uid).await.expect("the claim");
        assert!(ended.exit.is_some());
    }

    #[tokio::test]
    async fn the_claims_rate_limit_applies_and_a_refused_ask_does_not_spend_it() {
        let mut st = placed_state();
        st.limiter = Limiter::new(2);
        let st: Shared = Arc::new(st);
        let rec = stored(&st, claim(&["anthropic", "grafana"], None)).await;
        let gw = gateway_peer();
        for _ in 0..3 {
            let (status, ..) = ask(&st, rec.uid, Some(&gw), "grafana").await;
            assert_eq!(
                status,
                StatusCode::FORBIDDEN,
                "not placed: refused before the limit"
            );
        }
        assert_eq!(
            ask(&st, rec.uid, Some(&gw), "anthropic").await.0,
            StatusCode::OK
        );
        assert_eq!(
            ask(&st, rec.uid, Some(&gw), "anthropic").await.0,
            StatusCode::OK
        );
        let (status, body, _) = ask(&st, rec.uid, Some(&gw), "anthropic").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        );
    }

    #[tokio::test]
    async fn a_delegated_credential_that_expired_or_was_never_delegated_is_refused() {
        let mut st = placed_state();
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        let mut expired = claim(&["claude"], None);
        let plain = serde_json::to_vec(&DelegationPlain {
            token: Secret(SESSION_TOKEN.into()),
            refresh_token: None,
            expires_at: Some(Timestamp::now() - SignedDuration::from_secs(5)),
        })
        .unwrap();
        expired.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope: sealer
                    .seal_session(Slot::Delegation("claude"), expired.seal_binding(), &plain)
                    .await
                    .unwrap(),
                expires_at: Some(Timestamp::now() - SignedDuration::from_secs(5)),
            },
        );
        st.sealer = Some(sealer);
        let st: Shared = Arc::new(st);
        let expired = stored(&st, expired).await;
        let none = stored(&st, claim(&["claude"], None)).await;
        let gw = gateway_peer();
        for (case, (_what, uid)) in [("expired", expired.uid), ("never delegated", none.uid)]
            .into_iter()
            .enumerate()
        {
            let (status, body, text) = ask(&st, uid, Some(&gw), "claude").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "case {case}");
            assert_eq!(code(&body), "forbidden", "case {case}");
            assert!(!text.contains(SESSION_TOKEN), "case {case}");
        }
    }

    #[tokio::test]
    async fn a_delegated_audience_without_a_sealer_fails_closed_501() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["claude"], None)).await;
        let (status, ..) = ask(&st, rec.uid, Some(&gateway_peer()), "claude").await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    }

    // ----- the policy bundle under `policy.egress: enforce` -----

    /// The mapping under which the records of [`claim`] (namespace `sandboxes`) draw their
    /// policies from `policy_namespace` (ADR-0054 decision 2).
    fn sandboxes_draw_from(policy_namespace: &str) -> mediatore_claims::policy::PolicySources {
        mediatore_claims::policy::PolicySources::new(BTreeMap::from([(
            "sandboxes".to_owned(),
            vec![policy_namespace.to_owned()],
        )]))
    }

    /// An admitted bundle for the conformance policy listing exactly `audiences`, and the policy's uid.
    /// The records of these tests live in `sandboxes` and the policy in its own namespace, so
    /// the broker is configured with the `policy.sources` entry that says so.
    async fn bundle_for(
        audiences: &[&str],
        mode: mediatore_claims::policy::EgressMode,
    ) -> (PolicyEgress, String) {
        bundle_shaped(audiences, None, mode).await
    }

    /// [`bundle_for`], with the bundle's direct `egress[]` replaced by `direct` when given.
    async fn bundle_shaped(
        audiences: &[&str],
        direct: Option<&[&str]>,
        mode: mediatore_claims::policy::EgressMode,
    ) -> (PolicyEgress, String) {
        let direct: Option<Vec<(&str, bool)>> =
            direct.map(|d| d.iter().map(|e| (*e, false)).collect());
        bundle_shaped_kx(audiences, direct.as_deref(), mode).await
    }

    /// [`bundle_shaped`], each direct entry `(endpoint, hybrid_only)`: signed `keyExchange:
    /// hybrid-only` when `true` (notaio ADR-0034, ADR-0089 decision 4).
    async fn bundle_shaped_kx(
        audiences: &[&str],
        direct: Option<&[(&str, bool)]>,
        mode: mediatore_claims::policy::EgressMode,
    ) -> (PolicyEgress, String) {
        let now = Timestamp::now();
        let base = mediatore_testkit::policy::fresh_bundle(now, 1).payload;
        let mut content = base.content.clone();
        content
            .audiences
            .retain(|a| audiences.contains(&a.name.as_str()));
        if let Some(direct) = direct {
            content.egress = direct
                .iter()
                .map(|(endpoint, hybrid_only)| {
                    mediatore_policy::types::EgressRule {
                        endpoint: (*endpoint).into(),
                        rules: vec![],
                        key_exchange: if *hybrid_only {
                            mediatore_policy::types::KeyExchange::HybridOnly
                        } else {
                            mediatore_policy::types::KeyExchange::HybridFirst
                        },
                    }
                    .into()
                })
                .collect();
        }
        let signed = mediatore_testkit::policy::signed_bundle(now, 2, content);
        let uid = signed.payload.content.policy.uid.clone();
        let namespace = signed.payload.content.policy.namespace.clone();
        let reflector = mediatore_claims::policy::BundleReflector::new(
            mediatore_store::MemoryStore::shared(),
            signed.keys.into(),
            vec![namespace.clone()],
        );
        let cm = mediatore_testkit::policy::bundle_configmap(
            &namespace,
            "agent-bundle",
            &signed.envelope,
        );
        let outcome = reflector.applied_at(&cm, now).await;
        assert!(
            matches!(outcome, mediatore_claims::policy::Outcome::Admitted { .. }),
            "{outcome:?}"
        );
        // The namespace's first list completed: a name asked of it is answered.
        reflector.resynced(
            &namespace,
            &std::collections::HashSet::from(["agent-bundle".to_owned()]),
        );
        (
            PolicyEgress {
                eligibility: mediatore_claims::eligibility::EligibilityMode::Off,
                follow: mediatore_claims::policy::EgressMode::Shadow,
                bundles: reflector.cache(),
                mode,
                sources: sandboxes_draw_from(&namespace),
                audiences: mediatore_claims::policy::EgressMode::Shadow,
            },
            uid,
        )
    }

    /// `internal-git` is the audience the conformance bundle lists; make it a placed secret one.
    fn placed_internal_git(mut st: AppState) -> AppState {
        st.audiences.push("internal-git".into());
        st.egress.insert(
            "internal-git".into(),
            vec!["git.example:443".parse().unwrap()],
        );
        st.secrets.insert(
            "internal-git".into(),
            AudienceSecret {
                value: Secret(SECRET_VALUE.into()),
                header: "x-api-key".into(),
                extra_headers: vec![],
                ttl: SignedDuration::from_mins(5),
                sessionless: Sessionless::Allow,
            },
        );
        st.inject.insert(
            "internal-git".into(),
            vec![inject_route("internal-git", "git.example", "x-api-key")],
        );
        st
    }

    #[tokio::test]
    async fn under_enforce_the_claims_bundle_must_admit_the_audience() {
        use mediatore_claims::policy::EgressMode;
        let gw = gateway_peer();
        // The bundle lists the audience: allowed.
        let (pe, uid) = bundle_for(&["internal-git"], EgressMode::Enforce).await;
        let mut st = placed_internal_git(placed_state());
        st.policy_egress = Some(pe);
        let st: Shared = Arc::new(st);
        let mut rec = claim(&["internal-git"], None);
        rec.policy_uid = Some(uid.clone());
        let rec = stored(&st, rec).await;
        assert_eq!(
            ask(&st, rec.uid, Some(&gw), "internal-git").await.0,
            StatusCode::OK,
            "admitted by the bundle"
        );
        // A claim naming no policy, under enforce: refused, fail closed.
        let nopolicy = stored(&st, claim(&["internal-git"], None)).await;
        let (status, body, text) = ask(&st, nopolicy.uid, Some(&gw), "internal-git").await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, "forbidden"));
        assert!(!text.contains(SECRET_VALUE));
        // A policy whose bundle does not list the audience: refused.
        let (pe, uid) = bundle_for(&[], EgressMode::Enforce).await;
        let mut st = placed_internal_git(placed_state());
        st.policy_egress = Some(pe);
        let st: Shared = Arc::new(st);
        let mut rec = claim(&["internal-git"], None);
        rec.policy_uid = Some(uid);
        let rec = stored(&st, rec).await;
        let (status, body, text) = ask(&st, rec.uid, Some(&gw), "internal-git").await;
        assert_eq!((status, code(&body)), (StatusCode::FORBIDDEN, "forbidden"));
        assert!(!text.contains(SECRET_VALUE));
        // A policy uid with no cached bundle (expired, deleted): refused.
        let mut gone = claim(&["internal-git"], None);
        gone.policy_uid = Some("no-such-policy-uid".into());
        let gone = stored(&st, gone).await;
        assert_eq!(
            ask(&st, gone.uid, Some(&gw), "internal-git").await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn in_shadow_or_without_a_policy_section_the_bundle_refuses_nothing() {
        use mediatore_claims::policy::EgressMode;
        let gw = gateway_peer();
        let (pe, uid) = bundle_for(&[], EgressMode::Shadow).await;
        let mut st = placed_internal_git(placed_state());
        st.policy_egress = Some(pe);
        let st: Shared = Arc::new(st);
        let mut rec = claim(&["internal-git"], None);
        rec.policy_uid = Some(uid);
        let rec = stored(&st, rec).await;
        assert_eq!(
            ask(&st, rec.uid, Some(&gw), "internal-git").await.0,
            StatusCode::OK,
            "shadow logs the gap and refuses nothing"
        );
        let st: Shared = Arc::new(placed_internal_git(placed_state()));
        let rec = stored(&st, claim(&["internal-git"], None)).await;
        assert_eq!(
            ask(&st, rec.uid, Some(&gw), "internal-git").await.0,
            StatusCode::OK,
            "no policy section, nothing to compare"
        );
    }

    // ----- POST /v1/token for a placed audience -----

    #[tokio::test]
    async fn the_pool_vm_cannot_get_a_placed_audiences_credential_from_token_but_a_proxy_audience_is_unchanged()
     {
        let mut st = placed_state();
        st.limiter = Limiter::new(1);
        let st: Shared = Arc::new(st);
        let rec = stored(
            &st,
            claim(&["anthropic", "claude", "sts-gw", "grafana"], None),
        )
        .await;
        let claim_peer = naming().claim_id(rec.uid);
        for a in ["anthropic", "claude", "sts-gw"] {
            let (status, body, text) = call(
                &st,
                "POST",
                "/v1/token",
                Some(&claim_peer),
                serde_json::json!({ "audience": a }),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{a}: {text}");
            assert_eq!(code(&body), error_code::PLACED_AT_GATEWAY, "{a}");
            assert!(!text.contains(SECRET_VALUE), "{a}");
        }
        // The three refusals spent no token: the one-a-minute bucket is still full for a proxy audience.
        let (status, body, _) = call(
            &st,
            "POST",
            "/v1/token",
            Some(&claim_peer),
            serde_json::json!({ "audience": "grafana" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["access_token"], "grafana-key");
    }

    // ----- a claim whose issuer or audience left the configuration -----

    /// `POST /v1/token` as the claim's own identity.
    async fn token_for(
        st: &Shared,
        rec: &ClaimRecord,
        audience: &str,
    ) -> (StatusCode, serde_json::Value, String) {
        call(
            st,
            "POST",
            "/v1/token",
            Some(&naming().claim_id(rec.uid)),
            serde_json::json!({ "audience": audience }),
        )
        .await
    }

    #[tokio::test]
    async fn a_claim_whose_issuer_left_the_configuration_gets_no_credential_from_any_backend() {
        // The claim was made while its issuer was configured, and issues.
        let configured: Shared = Arc::new(placed_state());
        let rec = stored(
            &configured,
            claim(&["anthropic", "grafana", "grafana-sts"], None),
        )
        .await;
        for a in ["grafana", "grafana-sts"] {
            assert_eq!(
                token_for(&configured, &rec, a).await.0,
                StatusCode::OK,
                "{a}"
            );
        }
        // The operator removes the issuer: the same record, in the same store, gets nothing.
        let mut st = placed_state();
        st.store = configured.store.clone();
        st.validator = Validator::new(vec![]);
        let st: Shared = Arc::new(st);
        // The operator's secret, the STS, and the secret the gateway places.
        for a in ["grafana", "grafana-sts"] {
            let (status, body, text) = token_for(&st, &rec, a).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{a}: {body}");
            assert_eq!(code(&body), "forbidden", "{a}");
            assert!(body.get("access_token").is_none(), "{a}");
            assert!(!text.contains("grafana-key"), "{a}");
        }
        let (status, body, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), "forbidden");
        assert!(!text.contains(SECRET_VALUE));
    }

    /// The namespace map is read at every issue: a claim whose namespace the operator took out
    /// of the map, or no longer lists for the claim's issuer, gets nothing from any backend.
    #[tokio::test]
    async fn a_claim_whose_namespace_left_the_map_gets_no_credential() {
        let grant = |issuer: &str| NamespaceGrant {
            groups: vec!["team".into()],
            issuers: vec![issuer.to_owned()],
        };
        let issuer = subject().issuer;
        let mut listed = placed_state();
        listed.namespaces =
            Namespaces::Map(BTreeMap::from([("sandboxes".to_owned(), grant(&issuer))]));
        let listed: Shared = Arc::new(listed);
        let rec = stored(&listed, claim(&["grafana", "grafana-sts"], None)).await;
        for a in ["grafana", "grafana-sts"] {
            assert_eq!(token_for(&listed, &rec, a).await.0, StatusCode::OK, "{a}");
        }
        for map in [
            BTreeMap::from([("team-b".to_owned(), grant(&issuer))]),
            BTreeMap::from([("sandboxes".to_owned(), grant("https://other.test"))]),
        ] {
            let mut st = placed_state();
            st.store = listed.store.clone();
            st.namespaces = Namespaces::Map(map);
            let st: Shared = Arc::new(st);
            for a in ["grafana", "grafana-sts"] {
                let (status, body, text) = token_for(&st, &rec, a).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{a}: {body}");
                assert!(!text.contains("grafana-key"), "{a}");
            }
        }
    }

    /// ADR-0121 decisions 4 and 5: a broker that has not listed the teams yet answers `503` and
    /// keeps the claim; one that read there is no such team refuses.
    #[tokio::test]
    async fn a_running_claim_waits_for_unread_teams_and_is_refused_once_its_team_is_gone() {
        let teams = Arc::new(mediatore_claims::teams::LiveTeams::new(
            vec![subject().issuer],
            [],
        ));
        let mut st = placed_state();
        st.namespaces = Namespaces::Live(teams.clone());
        let st: Shared = Arc::new(st);
        let rec = stored(&st, claim(&["grafana"], None)).await;
        let status = || async { token_for(&st, &rec, "grafana").await.0 };
        assert_eq!(status().await, StatusCode::SERVICE_UNAVAILABLE);
        let kept = st.store.get_claim(rec.uid).await.unwrap();
        assert!(kept.revoked_at.is_none(), "nothing is released on a guess");
        let team = serde_json::from_value(serde_json::json!({
            "apiVersion": "mediatore.io/v1alpha1", "kind": "SandboxNamespace",
            "metadata": { "name": "sandboxes" }, "spec": { "groups": ["team"] },
        }))
        .unwrap();
        teams.replace(&[team]);
        assert_eq!(status().await, StatusCode::OK);
        teams.delete("sandboxes");
        assert_eq!(status().await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn healthz_is_503_while_the_readiness_check_says_no_and_nothing_else_moves() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let st: Shared = Arc::new(base_state());
        let ok = Arc::new(AtomicBool::new(true));
        let flag = ok.clone();
        let router = with_readiness(
            user_router(st),
            Arc::new(move || {
                if flag.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err("the svid expires in 60 s".to_owned())
                }
            }),
        );
        let get = |router: Router, uri: &'static str| async move {
            let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            router.oneshot(req).await.unwrap().status()
        };
        assert_eq!(get(router.clone(), "/healthz").await, StatusCode::OK);
        ok.store(false, Ordering::SeqCst);
        assert_eq!(
            get(router.clone(), "/healthz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            get(router, "/.well-known/jwks.json").await,
            StatusCode::NOT_IMPLEMENTED,
            "another route answers as it did"
        );
    }

    /// A sandbox being deleted hands out nothing from the moment of the delete, before its
    /// release lands: that release needs the Lease holder, and none may be running.
    #[tokio::test]
    async fn a_claim_whose_sandbox_is_being_deleted_gets_nothing_before_its_release_lands() {
        let memory = mediatore_store::MemoryStore::shared();
        let mut st = placed_state();
        st.store = memory.clone();
        let st: Shared = Arc::new(st);
        let rec = stored(&st, claim(&["anthropic", "grafana", "grafana-sts"], None)).await;
        let egress = |st: Shared| async move {
            call(
                &st,
                "GET",
                &format!("/v1/gateway/claims/{}", rec.uid),
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await
            .0
        };
        for a in ["grafana", "grafana-sts"] {
            assert_eq!(token_for(&st, &rec, a).await.0, StatusCode::OK, "{a}");
        }
        assert_eq!(
            ask(&st, rec.uid, Some(&gateway_peer()), "anthropic")
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(egress(st.clone()).await, StatusCode::OK);

        memory
            .mark_deleting(rec.uid, Timestamp::now())
            .await
            .unwrap();
        for a in ["grafana", "grafana-sts"] {
            let (status, body, text) = token_for(&st, &rec, a).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{a}: {body}");
            assert!(body.get("access_token").is_none(), "{a}");
            assert!(!text.contains("grafana-key"), "{a}");
        }
        let (status, _, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "the gateway drops what it cached"
        );
        assert!(!text.contains(SECRET_VALUE));
        assert_eq!(egress(st.clone()).await, StatusCode::NOT_FOUND);
        let held = st.store.get_claim(rec.uid).await.unwrap();
        assert!(
            held.revoked_at.is_none(),
            "nothing was released here: the gate refuses on its own"
        );
    }

    /// ADR-0099 decision 2: an operator secret set `sessionless: refuse` is not handed to a claim
    /// whose issuer has no session; nothing is released and the claim's other audiences issue.
    #[tokio::test]
    async fn a_secret_audience_set_to_refuse_is_kept_from_a_session_less_issuers_claim() {
        let mut st = placed_state();
        st.secrets.get_mut("grafana").unwrap().sessionless = Sessionless::Refuse;
        st.secrets.get_mut("anthropic").unwrap().sessionless = Sessionless::Refuse;
        let st: Shared = Arc::new(st);
        let rec = stored(&st, claim(&["grafana", "grafana-sts", "anthropic"], None)).await;
        let (status, body, text) = token_for(&st, &rec, "grafana").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), error_code::SESSIONLESS_REFUSED);
        assert!(!text.contains("grafana-key"));
        let (status, _, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_ne!(status, StatusCode::OK, "the gateway places nothing either");
        assert!(!text.contains(SECRET_VALUE));
        assert_eq!(token_for(&st, &rec, "grafana-sts").await.0, StatusCode::OK);
        let held = st.store.get_claim(rec.uid).await.unwrap();
        assert!(
            held.revoked_at.is_none(),
            "a refusal by audience releases nothing"
        );
    }

    /// ADR-0099 decision 4: on every issue the subject's block is read; a blocked subject gets
    /// nothing from any backend and its claim is released. Another subject is not touched.
    #[tokio::test]
    async fn a_blocked_subject_gets_no_credential_from_any_backend_and_its_claim_is_released() {
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["grafana", "grafana-sts", "anthropic"], None)).await;
        let mut other = claim(&["grafana"], None);
        other.subject.id = "hexley".into();
        let other = stored(&st, other).await;
        assert_eq!(token_for(&st, &rec, "grafana").await.0, StatusCode::OK);
        let now = Timestamp::now();
        st.store
            .put_subject_block(mediatore_store::SubjectBlock {
                issuer: subject().issuer,
                subject: "octocat".into(),
                blocked_at: now,
                expires_at: now + SignedDuration::from_hours(1),
                reason: None,
            })
            .await
            .unwrap();
        let (status, body, text) = token_for(&st, &rec, "grafana-sts").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), error_code::SUBJECT_BLOCKED);
        assert!(body.get("access_token").is_none());
        assert!(!text.contains("grafana-key"));
        let held = st.store.get_claim(rec.uid).await.unwrap();
        assert!(
            held.revoked_at.is_some(),
            "the blocked subject's claim is released"
        );
        for a in ["grafana", "grafana-sts"] {
            assert_eq!(
                token_for(&st, &rec, a).await.0,
                StatusCode::FORBIDDEN,
                "{a}"
            );
        }
        let (status, _, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_ne!(status, StatusCode::OK);
        assert!(!text.contains(SECRET_VALUE));
        assert_eq!(
            token_for(&st, &other, "grafana").await.0,
            StatusCode::OK,
            "another subject issues as before"
        );
    }

    /// A block that cannot be read is never taken as none: `503`, and nothing is released.
    #[tokio::test]
    async fn an_unreadable_block_answers_503_and_hands_out_nothing() {
        let (st, inner, _, rec) = contended_broker(contended::OnUpdate::BlocksUnreadable).await;
        let (status, body, text) = token_for(&st, &rec, "grafana").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(!text.contains("grafana-key"));
        assert!(inner.get_claim(rec.uid).await.unwrap().revoked_at.is_none());
    }

    /// ADR-0099 decision 1: a passed session check stands for a minute, a failure for nothing.
    #[test]
    fn the_limiter_remembers_a_passed_check_for_its_window_and_forgets_on_demand() {
        let l = Limiter::new(10);
        let uid = Uuid::new_v4();
        let t0 = std::time::Instant::now();
        assert!(
            !l.session_checked_recently_at(uid, t0),
            "nothing checked yet"
        );
        l.session_checked_at(uid, t0);
        let within = t0
            + SESSION_VERDICT_WINDOW
                .checked_sub(std::time::Duration::from_millis(1))
                .unwrap();
        assert!(l.session_checked_recently_at(uid, within));
        assert!(!l.session_checked_recently_at(uid, t0 + SESSION_VERDICT_WINDOW));
        assert!(
            !l.session_checked_recently_at(Uuid::new_v4(), t0),
            "per claim"
        );
        l.session_unchecked(uid);
        assert!(!l.session_checked_recently_at(uid, t0));
        assert_eq!(SESSION_VERDICT_WINDOW, std::time::Duration::from_secs(60));
    }

    #[tokio::test]
    async fn a_claim_naming_an_audience_that_left_the_configuration_gets_no_credential() {
        let configured: Shared = Arc::new(placed_state());
        let rec = stored(
            &configured,
            claim(&["anthropic", "grafana", "grafana-sts"], None),
        )
        .await;
        // The operator removes three audiences; the record still names them. `grafana` leaves
        // with its secret, so what is left to serve it is the STS, which must not mint;
        // `anthropic` leaves the list alone, so the secret is still at hand and must not be
        // given.
        let mut st = placed_state();
        st.store = configured.store.clone();
        st.audiences.retain(|a| a == "claude" || a == "sts-gw");
        st.secrets.remove("grafana");
        let st: Shared = Arc::new(st);
        for a in ["grafana", "grafana-sts"] {
            let (status, body, text) = token_for(&st, &rec, a).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{a}: {body}");
            assert_eq!(code(&body), "forbidden", "{a}");
            assert!(body.get("access_token").is_none(), "{a}");
            assert!(!text.contains("grafana-key"), "{a}");
        }
        let (status, body, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), "forbidden");
        assert!(!text.contains(SECRET_VALUE));
    }

    // ----- ADR-0053: an audience scoped to namespaces, each with its own rules -----

    fn rule(method: &str, path: &str) -> EndpointRule {
        EndpointRule {
            method: method.into(),
            path: path.into(),
        }
    }

    /// `placed_state()` with `anthropic` scoped to `team-a` and `team-b`, each with its own rules.
    fn scoped_state() -> AppState {
        let mut st = placed_state();
        st.scopes.insert(
            "anthropic".into(),
            [
                ("team-a".to_owned(), vec![rule("GET", "/a/**")]),
                ("team-b".to_owned(), vec![rule("GET", "/b/**")]),
            ]
            .into_iter()
            .collect(),
        );
        st
    }

    fn claim_in(namespace: &str, audiences: &[&str], node: Option<String>) -> ClaimRecord {
        let mut c = claim(audiences, node);
        c.namespace = namespace.into();
        c
    }

    async fn gateway_answer(st: &Shared, uid: Uuid) -> mediatore_proto::ClaimEgress {
        let (status, body, text) = call(
            st,
            "GET",
            &format!("/v1/gateway/claims/{uid}"),
            Some(&gateway_peer()),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        serde_json::from_value(body).unwrap()
    }

    #[tokio::test]
    async fn the_gateways_claim_answer_carries_the_rules_of_the_claims_namespace() {
        let st: Shared = Arc::new(scoped_state());
        let a = stored(&st, claim_in("team-a", &["anthropic"], None)).await;
        let b = stored(&st, claim_in("team-b", &["anthropic"], None)).await;
        let a = gateway_answer(&st, a.uid).await;
        let b = gateway_answer(&st, b.uid).await;
        assert_eq!(a.inject.len(), 1);
        assert_eq!(a.inject[0].rules, vec![rule("GET", "/a/**")]);
        assert_eq!(b.inject[0].rules, vec![rule("GET", "/b/**")]);
    }

    #[tokio::test]
    async fn a_claim_in_a_namespace_the_audience_does_not_list_gets_nothing_of_it() {
        // ADR-0053 decision 4: a claim that was bound before the entry was removed (or whose record names it
        // some other way) loses the audience at the gateway and at the mint, and its host leaves the allowlist.
        let st: Shared = Arc::new(scoped_state());
        let rec = stored(&st, claim_in("team-c", &["anthropic", "grafana"], None)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert!(answer.inject.is_empty(), "no placed route: {answer:?}");
        let hosts: Vec<&str> = answer.egress.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(
            hosts,
            ["grafana.example"],
            "only the unscoped audience's host"
        );
        let (status, body, text) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "unknown_audience"),
            "the gateway's credential ask is refused: {text}"
        );
        assert!(!text.contains(SECRET_VALUE));
    }

    #[tokio::test]
    async fn a_scoped_audiences_credential_is_still_placed_for_a_listed_namespace() {
        let st: Shared = Arc::new(scoped_state());
        let rec = stored(&st, claim_in("team-b", &["anthropic"], None)).await;
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "anthropic").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn an_unscoped_audience_is_unchanged_in_every_namespace() {
        let st: Shared = Arc::new(scoped_state());
        for ns in ["sandboxes", "team-a", "team-z"] {
            let rec = stored(&st, claim_in(ns, &["claude"], None)).await;
            let answer = gateway_answer(&st, rec.uid).await;
            assert_eq!(answer.inject.len(), 1, "{ns}");
            assert_eq!(answer.inject[0].audience, "claude", "{ns}");
        }
    }

    /// A broker with `grafana` set `key_exchange: hybrid-only` and `grafana-sts` left
    /// `hybrid-first`, and a claim of both bound to the node `ek1`.
    async fn hybrid_only_claim() -> (Shared, ClaimRecord) {
        use mediatore_proto::tls::KeyExchange;
        let mut st = placed_state();
        st.key_exchanges
            .insert("grafana".into(), KeyExchange::HybridOnly);
        let st = Arc::new(st);
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let st: Shared = st;
        let rec = stored(
            &st,
            claim_in(
                "sandboxes",
                &["grafana", "grafana-sts"],
                Some(st.naming.agent_id("ek1")),
            ),
        )
        .await;
        (st, rec)
    }

    /// `GET /v1/me` from the node `ek1`, with `route_fields` as `Mediatore-Route-Fields` when
    /// given (ADR-0088).
    async fn me_declaring(st: &Shared, route_fields: Option<&str>) -> Me {
        let headers: Vec<(&str, &str)> = route_fields
            .map(|v| (mediatore_proto::ROUTE_FIELDS_HEADER, v))
            .into_iter()
            .collect();
        let (status, body, _) = call_with(
            st,
            "GET",
            "/v1/me",
            Some(&st.naming.node_id("ek1")),
            &headers,
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_value(body).unwrap()
    }

    fn route_of<'m>(me: &'m Me, audience: &str) -> Option<&'m Route> {
        me.routes
            .iter()
            .find(|r| r.audience.as_deref() == Some(audience))
    }

    #[tokio::test]
    async fn me_routes_carry_the_key_exchange_of_their_audience() {
        use mediatore_proto::tls::KeyExchange;
        let (st, _) = hybrid_only_claim().await;
        let me = me_declaring(&st, Some(mediatore_proto::ROUTE_FIELDS_ENFORCED)).await;
        let of = |name: &str| {
            route_of(&me, name)
                .unwrap_or_else(|| panic!("the {name} route"))
                .key_exchange
        };
        assert_eq!(of("grafana"), KeyExchange::HybridOnly);
        assert_eq!(of("grafana-sts"), KeyExchange::HybridFirst);
    }

    #[tokio::test]
    async fn me_withholds_a_hybrid_only_route_from_a_guest_that_does_not_declare_key_exchange() {
        // ADR-0088 decision 2: a guest that does not list `key_exchange` would ignore it and dial
        // hybrid-first, so it is not handed the route, nor the route's endpoint for the jail.
        let grafana: Endpoint = "grafana.example:443".parse().unwrap();
        let grafana_sts: Endpoint = "grafana-sts.example:443".parse().unwrap();
        for undeclared in [
            None,
            Some(""),
            Some("future_field"),
            Some("key_exchange_v2"),
        ] {
            let (st, _) = hybrid_only_claim().await;
            let me = me_declaring(&st, undeclared).await;
            assert!(
                route_of(&me, "grafana").is_none(),
                "withheld ({undeclared:?})"
            );
            assert!(!me.egress.contains(&grafana), "{undeclared:?}");
            let kept = route_of(&me, "grafana-sts").expect("a hybrid-first route is kept");
            assert_eq!(
                kept.key_exchange,
                mediatore_proto::tls::KeyExchange::HybridFirst
            );
            assert!(me.egress.contains(&grafana_sts), "{undeclared:?}");
        }
        // Declared, alone or among other tokens: handed.
        for declared in ["key_exchange", "future_field, key_exchange"] {
            let (st, _) = hybrid_only_claim().await;
            let me = me_declaring(&st, Some(declared)).await;
            assert!(route_of(&me, "grafana").is_some(), "handed ({declared})");
            assert!(me.egress.contains(&grafana), "{declared}");
            assert!(route_of(&me, "grafana-sts").is_some());
        }
    }

    #[tokio::test]
    async fn a_withheld_route_is_one_warning_per_claim_naming_the_audience_and_k_2() {
        capture_logs();
        let (st, rec) = hybrid_only_claim().await;
        me_declaring(&st, None).await;
        me_declaring(&st, None).await;
        let logs = captured();
        let warned: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("withheld"))
            .collect();
        assert_eq!(warned.len(), 1, "one line for the claim: {logs}");
        let uid = rec.uid.to_string();
        for needle in [
            uid.as_str(),
            "audience=grafana",
            "register row K-2",
            "Mediatore-Route-Fields",
        ] {
            assert!(warned[0].contains(needle), "{needle} in {}", warned[0]);
        }
        assert!(
            !warned[0].contains("grafana-sts"),
            "only the withheld audience"
        );
        // A declaring guest is not warned about.
        capture_logs();
        let (st, _) = hybrid_only_claim().await;
        me_declaring(&st, Some("key_exchange")).await;
        assert!(!captured().contains("withheld"), "{}", captured());
    }

    #[tokio::test]
    async fn the_trap_slice_is_drawn_from_every_route_whether_or_not_one_is_withheld() {
        // ADR-0088 decision 2: a decoy never lands on the withheld upstream, and one claim gets
        // one slice whichever guest asks. Two stems is below the slice's floor, so every stem
        // that does not name a route is handed.
        let (st, _) = hybrid_only_claim().await;
        let mut inner = Arc::try_unwrap(st).ok().expect("one owner");
        let catalogue = mediatore_proto::trip::TrapCatalogue {
            host_stems: vec!["grafana".into(), "decoy".into()],
            ..mediatore_proto::trip::TrapCatalogue::default()
        };
        let key = trapslice::SliceKey::from_bytes(&[7; trapslice::SLICE_KEY_LEN]).unwrap();
        inner.tripwires = Tripwires {
            mode: mediatore_proto::trip::TrapsMode::Shadow,
            catalogue: Some(Arc::new(
                trapslice::DeploymentCatalogue::from_catalogue(catalogue, key).unwrap(),
            )),
            ..Tripwires::default()
        };
        let st: Shared = Arc::new(inner);
        let stems = |me: &Me| {
            me.traps
                .as_ref()
                .and_then(|t| t.catalogue.as_ref())
                .expect("a slice")
                .host_stems
                .clone()
        };
        let undeclared = me_declaring(&st, None).await;
        assert!(route_of(&undeclared, "grafana").is_none(), "withheld");
        assert_eq!(stems(&undeclared), vec!["decoy".to_owned()]);
        let declared = me_declaring(&st, Some("key_exchange")).await;
        assert_eq!(stems(&declared), stems(&undeclared));
    }

    #[tokio::test]
    async fn me_routes_carry_the_rules_of_the_claims_namespace() {
        let st = Arc::new(scoped_state());
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let st: Shared = st;
        stored(
            &st,
            claim_in("team-b", &["anthropic"], Some(st.naming.agent_id("ek1"))),
        )
        .await;
        let (status, body, _) = call(
            &st,
            "GET",
            "/v1/me",
            Some(&st.naming.node_id("ek1")),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let me: Me = serde_json::from_value(body).unwrap();
        let route = me
            .routes
            .iter()
            .find(|r| r.audience.as_deref() == Some("anthropic"))
            .expect("the anthropic route");
        assert_eq!(route.rules, vec![rule("GET", "/b/**")]);
    }

    // ----- ADR-0053 phase 2: the verified bundle as the source of the grants -----

    fn grant_of(
        rules: &[(&str, &str)],
        endpoints: &[&str],
        ttl: Option<u32>,
    ) -> mediatore_policy::types::AudienceGrant {
        let mut g = mediatore_testkit::policy::fresh_bundle(Timestamp::now(), 1)
            .payload
            .content
            .audiences[0]
            .grant
            .clone();
        g.name = "internal-git".into();
        g.rules = rules
            .iter()
            .map(|(m, p)| mediatore_policy::types::EndpointRule {
                method: (*m).into(),
                path: (*p).into(),
            })
            .collect();
        g.endpoints = endpoints.iter().map(|e| (*e).to_owned()).collect();
        g.ttl_seconds = ttl;
        g
    }

    /// A reflector holding one bundle (policy uid returned) whose only grant is `grant`, the
    /// first list of its namespace done, and the state `placed_internal_git` under `enforce`
    /// with `ceiling` as the audience's own rules.
    struct Enforced {
        st: AppState,
        uid: String,
        reflector: mediatore_claims::policy::BundleReflector,
        payload: mediatore_policy::BundlePayload,
        namespace: String,
    }

    impl Enforced {
        async fn new(
            ceiling: &[(&str, &str)],
            grant: mediatore_policy::types::AudienceGrant,
            mode: mediatore_claims::policy::EgressMode,
        ) -> Self {
            let now = Timestamp::now();
            let mut content = mediatore_testkit::policy::fresh_bundle(now, 1)
                .payload
                .content;
            content.audiences = vec![grant.into()];
            let signed = mediatore_testkit::policy::signed_bundle(now, 2, content);
            let uid = signed.payload.content.policy.uid.clone();
            let namespace = signed.payload.content.policy.namespace.clone();
            let reflector = mediatore_claims::policy::BundleReflector::new(
                mediatore_store::MemoryStore::shared(),
                signed.keys.into(),
                vec![namespace.clone()],
            );
            reflector.resynced(&namespace, &std::collections::HashSet::new());
            let cm = mediatore_testkit::policy::bundle_configmap(
                &namespace,
                "agent-bundle",
                &signed.envelope,
            );
            let outcome = reflector.applied_at(&cm, now).await;
            assert!(
                matches!(outcome, mediatore_claims::policy::Outcome::Admitted { .. }),
                "{outcome:?}"
            );
            let mut st = placed_internal_git(placed_state());
            st.rules.insert(
                "internal-git".into(),
                ceiling.iter().map(|(m, p)| rule(m, p)).collect(),
            );
            st.policy_egress = Some(PolicyEgress {
                eligibility: mediatore_claims::eligibility::EligibilityMode::Off,
                follow: mediatore_claims::policy::EgressMode::Shadow,
                bundles: reflector.cache(),
                mode: mediatore_claims::policy::EgressMode::Shadow,
                audiences: mode,
                // The records live in `sandboxes`, the bundle in its own namespace (ADR-0054).
                sources: sandboxes_draw_from(&namespace),
            });
            Self {
                st,
                uid,
                reflector,
                payload: signed.payload,
                namespace,
            }
        }

        /// The same policy at `version`, `grant` replacing the old one.
        async fn tighten(&self, version: u64, grant: mediatore_policy::types::AudienceGrant) {
            let mut content = self.payload.content.clone();
            content.audiences = vec![grant.into()];
            let now = Timestamp::now();
            let signed = mediatore_testkit::policy::signed_bundle(now, version, content);
            let cm = mediatore_testkit::policy::bundle_configmap(
                &self.namespace,
                "agent-bundle",
                &signed.envelope,
            );
            let outcome = self.reflector.applied_at(&cm, now).await;
            assert!(
                matches!(outcome, mediatore_claims::policy::Outcome::Admitted { .. }),
                "{outcome:?}"
            );
        }
    }

    fn under(uid: &str) -> ClaimRecord {
        let mut rec = claim(&["internal-git"], None);
        rec.policy_uid = Some(uid.to_owned());
        rec
    }

    #[tokio::test]
    async fn the_effective_rules_are_the_bundles_inside_the_ceiling_on_the_gateways_answer() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(
            &[("GET", "/repos/team-a/**"), ("GET", "/other/**")],
            &["git.example:443"],
            None,
        );
        let e = Enforced::new(&[("GET", "/repos/**")], grant, Enforce).await;
        let uid = e.uid.clone();
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, under(&uid)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert_eq!(answer.inject.len(), 1);
        assert_eq!(
            answer.inject[0].rules,
            vec![rule("GET", "/repos/team-a/**")],
            "the rule the ceiling does not cover is dropped"
        );
    }

    /// ADR-0053's grants and ADR-0054 together: under `policy.audiences: enforce` a record whose
    /// bundle is signed for a namespace outside its namespace's sources is granted nothing from
    /// it. The same bundle and record as above; only the `policy.sources` entry is gone, so
    /// `sandboxes` draws from itself alone.
    #[tokio::test]
    async fn a_grant_from_a_bundle_outside_the_records_sources_is_not_served() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(&[("GET", "/repos/team-a/**")], &["git.example:443"], None);
        let e = Enforced::new(&[("GET", "/repos/**")], grant, Enforce).await;
        let uid = e.uid.clone();
        let mut st = e.st;
        st.policy_egress.as_mut().expect("a policy section").sources =
            mediatore_claims::policy::PolicySources::default();
        let st: Shared = Arc::new(st);
        let rec = stored(&st, under(&uid)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert!(
            answer.inject.is_empty(),
            "no placed route from a bundle outside the sources: {answer:?}"
        );
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "internal-git").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "unknown_audience"),
            "the answer of an audience the policy does not grant"
        );
    }

    #[tokio::test]
    async fn a_grant_none_of_whose_rules_survive_the_ceiling_leaves_the_audience_unusable() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(&[("GET", "/other/**")], &["git.example:443"], None);
        let e = Enforced::new(&[("GET", "/repos/**")], grant, Enforce).await;
        let uid = e.uid.clone();
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, under(&uid)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert!(
            answer.inject.is_empty(),
            "never an empty (every path) rule list: {answer:?}"
        );
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "internal-git").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "unknown_audience")
        );
    }

    #[tokio::test]
    async fn an_endpoint_the_grant_omits_is_not_routed_and_not_in_the_allowlist() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(&[("GET", "/repos/**")], &["elsewhere.example:443"], None);
        let e = Enforced::new(&[], grant, Enforce).await;
        let uid = e.uid.clone();
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, under(&uid)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert!(answer.inject.is_empty(), "{answer:?}");
        assert!(answer.egress.is_empty(), "{answer:?}");
    }

    #[tokio::test]
    async fn a_credential_lives_at_most_the_grants_ttl() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(&[("GET", "/repos/**")], &["git.example:443"], Some(60));
        let e = Enforced::new(&[], grant, Enforce).await;
        let uid = e.uid.clone();
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, under(&uid)).await;
        let (status, body, _) = ask(&st, rec.uid, Some(&gateway_peer()), "internal-git").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let c: GatewayCredential = serde_json::from_value(body).unwrap();
        assert!(
            c.expires_at <= Timestamp::now() + SignedDuration::from_secs(61),
            "the 5 minute secret ttl is cut to the grant's 60 seconds: {}",
            c.expires_at
        );
    }

    #[tokio::test]
    async fn a_tightened_bundle_narrows_a_running_claims_routes_at_its_next_ask() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let wide = grant_of(&[("GET", "/repos/**")], &["git.example:443"], None);
        let e = Enforced::new(&[], wide, Enforce).await;
        let uid = e.uid.clone();
        e.tighten(
            3,
            grant_of(&[("GET", "/repos/team-a/**")], &["git.example:443"], None),
        )
        .await;
        // The claim was created under version 2; the current bundle is version 3.
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, under(&uid)).await;
        let answer = gateway_answer(&st, rec.uid).await;
        assert_eq!(
            answer.inject[0].rules,
            vec![rule("GET", "/repos/team-a/**")]
        );
    }

    #[tokio::test]
    async fn an_expired_or_missing_bundle_takes_the_audiences_away() {
        use mediatore_claims::policy::EgressMode::Enforce;
        let grant = grant_of(&[("GET", "/repos/**")], &["git.example:443"], None);
        let e = Enforced::new(&[], grant, Enforce).await;
        let uid = e.uid.clone();
        // Expired: the sweep drops it for every reader at once.
        let dropped = e
            .reflector
            .sweep(Timestamp::now() + SignedDuration::from_hours(2));
        assert_eq!(dropped, 1);
        let st: Shared = Arc::new(e.st);
        let expired = stored(&st, under(&uid)).await;
        assert_eq!(gateway_answer(&st, expired.uid).await.inject, vec![]);
        let (status, body, _) = ask(&st, expired.uid, Some(&gateway_peer()), "internal-git").await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::BAD_REQUEST, "unknown_audience")
        );
        // No policy on the claim: the same.
        let none = stored(&st, claim(&["internal-git"], None)).await;
        assert_eq!(gateway_answer(&st, none.uid).await.inject, vec![]);
    }

    #[tokio::test]
    async fn shadow_serves_phase_1_whatever_the_bundle_says() {
        use mediatore_claims::policy::EgressMode::Shadow;
        let grant = grant_of(
            &[("GET", "/other/**")],
            &["elsewhere.example:443"],
            Some(60),
        );
        let e = Enforced::new(&[("GET", "/repos/**")], grant, Shadow).await;
        let st: Shared = Arc::new(e.st);
        let rec = stored(&st, claim(&["internal-git"], None)).await; // no policy at all
        let answer = gateway_answer(&st, rec.uid).await;
        assert_eq!(answer.inject.len(), 1, "unchanged: {answer:?}");
        let (status, ..) = ask(&st, rec.uid, Some(&gateway_peer()), "internal-git").await;
        assert_eq!(status, StatusCode::OK);
    }

    // ----- what the guest and the gateway are told -----

    #[tokio::test]
    async fn me_carries_credential_gateway_and_the_inject_port_on_a_placed_audiences_routes_only() {
        let st = Arc::new(placed_state());
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let st: Shared = st;
        let rec = stored(
            &st,
            claim(&["anthropic", "grafana"], Some(st.naming.agent_id("ek1"))),
        )
        .await;
        let (status, body, _) = call(
            &st,
            "GET",
            "/v1/me",
            Some(&st.naming.node_id("ek1")),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let me: Me = serde_json::from_value(body).unwrap();
        assert_eq!(me.claim_uid, rec.uid);
        let anthropic = me
            .routes
            .iter()
            .find(|r| r.audience.as_deref() == Some("anthropic"))
            .expect("the anthropic route");
        assert_eq!(anthropic.credential, Credential::Gateway);
        assert!(anthropic.placed_at_gateway());
        assert_eq!(anthropic.inject_port, Some(3133));
        let grafana = me
            .routes
            .iter()
            .find(|r| r.audience.as_deref() == Some("grafana"))
            .expect("the grafana route");
        assert_eq!(
            grafana.credential,
            Credential::Token,
            "placed in the proxy, as before"
        );
        assert_eq!(grafana.inject_port, None);
    }

    #[tokio::test]
    async fn a_registry_audiences_routes_are_pull_only_and_left_out_of_the_jails_egress() {
        // ADR-0063 decision 5: the puller reaches a registry audience, the workload does not; the gateway still admits
        // it, because the pull goes through it.
        let mut st = placed_state();
        st.registry_audiences = Some(
            [(
                "grafana".to_owned(),
                ["grafana.example".to_owned()].into_iter().collect(),
            )]
            .into_iter()
            .collect(),
        );
        let st = Arc::new(st);
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let st: Shared = st;
        let rec = stored(
            &st,
            claim(&["grafana", "grafana-sts"], Some(st.naming.agent_id("ek1"))),
        )
        .await;
        let (status, body, _) = call(
            &st,
            "GET",
            "/v1/me",
            Some(&st.naming.node_id("ek1")),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let me: Me = serde_json::from_value(body).unwrap();
        let route = |a: &str| {
            me.routes
                .iter()
                .find(|r| r.audience.as_deref() == Some(a))
                .unwrap_or_else(|| panic!("the {a} route"))
                .clone()
        };
        assert!(route("grafana").pull_only, "a registry audience's route");
        assert!(!route("grafana-sts").pull_only, "an api audience's route");
        let hosts: Vec<&str> = me.egress.iter().map(|e| e.host.as_str()).collect();
        assert_eq!(
            hosts,
            ["grafana-sts.example"],
            "the jail does not reach the registry"
        );
        let (status, body, _) = call(
            &st,
            "GET",
            &format!("/v1/gateway/claims/{}", rec.uid),
            Some(&gateway_peer()),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let egress: mediatore_proto::ClaimEgress = serde_json::from_value(body).unwrap();
        assert!(
            egress.egress.iter().any(|e| e.host == "grafana.example"),
            "the gateway admits the pull: {egress:?}"
        );
    }

    #[tokio::test]
    async fn the_gateways_claim_answer_lists_the_inject_routes_of_the_claims_placed_audiences_only()
    {
        let st: Shared = Arc::new(placed_state());
        let both = stored(&st, claim(&["claude", "anthropic", "grafana"], None)).await;
        let none = stored(&st, claim(&["grafana"], None)).await;
        let (status, body, _) = call(
            &st,
            "GET",
            &format!("/v1/gateway/claims/{}", both.uid),
            Some(&gateway_peer()),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let egress: mediatore_proto::ClaimEgress = serde_json::from_value(body).unwrap();
        let audiences: Vec<&str> = egress.inject.iter().map(|r| r.audience.as_str()).collect();
        assert_eq!(
            audiences,
            ["anthropic", "claude"],
            "sorted, only the claim's placed audiences"
        );
        let anthropic = &egress.inject[0];
        assert_eq!(anthropic.endpoint.host, "api.anthropic.example");
        assert_eq!(anthropic.header, "x-api-key");
        assert_eq!(
            anthropic.extra_headers,
            vec![pair("anthropic-version", "2023-06-01")]
        );
        assert!(!anthropic.rules.is_empty(), "a placed route carries rules");
        let (_, body, text) = call(
            &st,
            "GET",
            &format!("/v1/gateway/claims/{}", none.uid),
            Some(&gateway_peer()),
            serde_json::Value::Null,
        )
        .await;
        assert!(
            body.get("inject").is_none(),
            "absent on the wire when empty: {text}"
        );
        assert!(
            !text.contains(SECRET_VALUE),
            "the answer carries no credential"
        );
    }

    #[tokio::test]
    async fn a_placed_audiences_host_is_not_in_the_tunnel_lists_only_the_injecting_path_reaches_it()
    {
        // ADR-0040: a host bound to the rule-enforcing inject path must not also be reachable through a CONNECT
        // tunnel the claim's SVID could open, or the rules and the placement are decorative for that host.
        let st: Shared = Arc::new(placed_state());
        let rec = stored(&st, claim(&["anthropic", "grafana"], None)).await;
        let (status, body, _) = call(
            &st,
            "GET",
            &format!("/v1/gateway/claims/{}", rec.uid),
            Some(&gateway_peer()),
            serde_json::Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let egress: mediatore_proto::ClaimEgress = serde_json::from_value(body).unwrap();
        let hosts: Vec<&str> = egress.egress.iter().map(|e| e.host.as_str()).collect();
        assert!(
            !hosts.contains(&"api.anthropic.example"),
            "the placed host is not tunnelable: {hosts:?}"
        );
        assert!(
            hosts.contains(&"grafana.example"),
            "a proxy-placed audience keeps its tunnel entry: {hosts:?}"
        );
        assert_eq!(
            egress
                .inject
                .iter()
                .map(|r| r.audience.as_str())
                .collect::<Vec<_>>(),
            ["anthropic"],
            "and the placed host is reachable through its inject route"
        );
    }

    // ----- the audit line, and only the audit line -----

    // One process-wide subscriber, installed once, writing into a buffer per thread: a scoped
    // `set_default` is not reliable under the parallel test runner, because tracing caches each
    // callsite's interest and another test's first event, with no subscriber, can disable it. Each
    // `#[tokio::test]` runs on its own thread, so a thread-local buffer isolates the tests.
    thread_local! {
        static LOGS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    struct ThreadLogs;

    impl std::io::Write for ThreadLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            LOGS.with(|l| l.borrow_mut().extend_from_slice(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ThreadLogs {
        type Writer = ThreadLogs;
        fn make_writer(&'a self) -> ThreadLogs {
            ThreadLogs
        }
    }

    /// Start capturing this thread's log lines from nothing.
    pub(super) fn capture_logs() {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_writer(|| ThreadLogs)
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .finish(),
            );
        });
        LOGS.with(|l| l.borrow_mut().clear());
    }

    /// What this thread has logged since [`capture_logs`].
    pub(super) fn captured() -> String {
        LOGS.with(|l| String::from_utf8_lossy(&l.borrow()).into_owned())
    }

    #[tokio::test]
    async fn each_issue_is_one_audit_line_with_claim_audience_subject_backend_and_expiry_and_never_the_credential()
     {
        capture_logs();
        let mut st = placed_state();
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        let mut delegated = claim(&["claude"], None);
        let plain = serde_json::to_vec(&DelegationPlain {
            token: Secret(SESSION_TOKEN.into()),
            refresh_token: None,
            expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
        })
        .unwrap();
        delegated.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope: sealer
                    .seal_session(Slot::Delegation("claude"), delegated.seal_binding(), &plain)
                    .await
                    .unwrap(),
                expires_at: Some(Timestamp::now() + SignedDuration::from_hours(1)),
            },
        );
        st.sealer = Some(sealer);
        let st: Shared = Arc::new(st);
        let secret = stored(&st, claim(&["anthropic"], None)).await;
        let minted = stored(&st, claim(&["sts-gw"], None)).await;
        let delegated = stored(&st, delegated).await;
        let gw = gateway_peer();
        let mut jwt = String::new();
        for (rec, audience, backend) in [
            (&secret, "anthropic", "secret"),
            (&minted, "sts-gw", "sts"),
            (&delegated, "claude", "delegated"),
        ] {
            let (status, body, _) = ask(&st, rec.uid, Some(&gw), audience).await;
            assert_eq!(status, StatusCode::OK, "{audience}: {body}");
            if audience == "sts-gw" {
                jwt = body["value"].as_str().unwrap().replace("Bearer ", "");
            }
            let logs = captured();
            let issued: Vec<&str> = logs
                .lines()
                .filter(|l| {
                    l.contains("gateway credential issued") && l.contains(&rec.uid.to_string())
                })
                .collect();
            assert_eq!(issued.len(), 1, "one audit line for {audience}: {logs}");
            let line = issued[0];
            for needle in [audience, "octocat", backend, "expires_at"] {
                assert!(line.contains(needle), "{needle} in {line}");
            }
        }
        let logs = captured();
        assert_ne!(jwt, "", "the minted token was captured for the check");
        for (case, secret_bytes) in [SECRET_VALUE, SESSION_TOKEN, jwt.as_str()]
            .into_iter()
            .enumerate()
        {
            assert!(
                !logs.contains(secret_bytes),
                "the credential must never reach a log line (secret {case})"
            );
        }
    }

    // ----- ADR-0046: who may claim where --------------------------------------------------------------------------

    use mediatore_claims::sandbox::SandboxFrontDoor;
    use mediatore_entra::{Backend, IssuerConfig};
    use mediatore_testkit::FakeIdp;
    use mediatore_testkit::sandboxes::MemorySandboxes;

    const TEAM_A: &str = "APP_EXAMPLE_TEAM_A_USER";
    const ADMIN: &str = "example-org:APP_EXAMPLE_ADMIN";

    /// Stands for the fake issuer's URL in a fixture written before it listens: [`broker`]
    /// replaces it with the URL the fake took (ADR-0074, every entry names its issuers).
    const FIXTURE_ISSUER: &str = "https://fixture-issuer.test";
    /// Stands for the second issuer of [`with_second_issuer`], replaced the same way.
    const SECOND_ISSUER: &str = "https://second-issuer.test";

    /// An entry of the namespace map reading `groups` from `issuers`.
    fn grant(groups: &[&str], issuers: &[&str]) -> NamespaceGrant {
        NamespaceGrant {
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            issuers: issuers.iter().map(|i| (*i).to_owned()).collect(),
        }
    }

    fn tenant_map() -> Namespaces {
        Namespaces::Map(BTreeMap::from([
            ("infra".to_owned(), grant(&[ADMIN], &[FIXTURE_ISSUER])),
            ("team-a".to_owned(), grant(&[TEAM_A], &[FIXTURE_ISSUER])),
        ]))
    }

    /// `namespaces` with each placeholder issuer replaced by the URL it stands for.
    fn with_issuers(namespaces: Namespaces, placeholder: &str, issuer: &str) -> Namespaces {
        match namespaces {
            Namespaces::Map(map) => Namespaces::Map(
                map.into_iter()
                    .map(|(ns, mut g)| {
                        for i in &mut g.issuers {
                            if i == placeholder {
                                issuer.clone_into(i);
                            }
                        }
                        (ns, g)
                    })
                    .collect(),
            ),
            other @ (Namespaces::Single(_) | Namespaces::Live(_)) => other,
        }
    }

    /// The broker `b` trusting a second issuer beside its own, with the same gate, and the
    /// map's [`SECOND_ISSUER`] standing for it. Returns the second issuer's fake.
    async fn with_second_issuer(mut b: Broker) -> (Broker, FakeIdp) {
        let second = FakeIdp::start().await;
        let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
        let issuer = |url: &str| IssuerConfig {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            url: url.to_owned(),
            backend: Backend::Sts,
            client_id: "mediatore".into(),
            subject_claim: "preferred_username".into(),
            required_group: None,
            required_groups: None,
            allow_any_authenticated: true,
            session: None,
            ca_file: None,
            entra: None,
            groups_claim: None,
            subject_prefix: None,
            subject_qualifier: None,
            single_account_system: false,
            authorized_parties: None,
            allow_any_authorized_party: false,
        };
        st.validator = Validator::new(vec![issuer(&b.idp.issuer), issuer(&second.issuer)]);
        st.namespaces = with_issuers(st.namespaces.clone(), SECOND_ISSUER, &second.issuer);
        (b, second)
    }

    /// A front door that counts the reads it is asked for and forwards to the in-memory API.
    struct Counting {
        inner: Arc<MemorySandboxes>,
        gets: std::sync::atomic::AtomicUsize,
        /// What [`SandboxFrontDoor::refuse_new_claims`] answers (ADR-0099 decision 3).
        stale: std::sync::Mutex<Option<String>>,
    }

    #[async_trait::async_trait]
    impl SandboxFrontDoor for Counting {
        async fn create(&self, sandbox: AgentSandbox) -> Result<AgentSandbox, FrontDoorError> {
            self.inner.create(sandbox).await
        }
        async fn get(&self, ns: &str, name: &str) -> Result<Option<AgentSandbox>, FrontDoorError> {
            self.gets.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.get(ns, name).await
        }
        async fn delete(&self, ns: &str, name: &str) -> Result<(), FrontDoorError> {
            self.inner.delete(ns, name).await
        }
        async fn clear_park_pending(&self, ns: &str, name: &str) -> Result<(), FrontDoorError> {
            self.inner.clear_park_pending(ns, name).await
        }
        fn refuse_new_claims(&self) -> Option<String> {
            self.stale.lock().unwrap().clone()
        }
        fn live_of(&self, issuer: &str, subject: &str) -> Option<usize> {
            self.inner.live_of(issuer, subject)
        }
    }

    struct Broker {
        idp: FakeIdp,
        st: Shared,
        front: Arc<MemorySandboxes>,
        counting: Arc<Counting>,
    }

    async fn broker(namespaces: Namespaces, dev_mode: bool) -> Broker {
        broker_with_logs(namespaces, dev_mode, None).await
    }

    /// [`broker`] with the output store on or off (ADR-0045 decision 11).
    async fn broker_with_logs(
        namespaces: Namespaces,
        dev_mode: bool,
        logs: Option<LogLimits>,
    ) -> Broker {
        let idp = FakeIdp::start().await;
        let front = Arc::new(MemorySandboxes::default());
        let counting = Arc::new(Counting {
            inner: front.clone(),
            gets: std::sync::atomic::AtomicUsize::new(0),
            stale: std::sync::Mutex::new(None),
        });
        let mut st = base_state();
        st.validator = Validator::new(vec![IssuerConfig {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            url: idp.issuer.clone(),
            backend: Backend::Sts,
            client_id: "mediatore".into(),
            subject_claim: "preferred_username".into(),
            required_group: None,
            required_groups: None,
            allow_any_authenticated: true,
            session: None,
            ca_file: None,
            entra: None,
            groups_claim: None,
            subject_prefix: None,
            subject_qualifier: None,
            single_account_system: false,
            authorized_parties: None,
            allow_any_authorized_party: false,
        }]);
        st.namespaces = with_issuers(namespaces, FIXTURE_ISSUER, &idp.issuer);
        st.dev_mode = dev_mode;
        st.logs = logs;
        if !dev_mode {
            st.sandboxes = Some(counting.clone());
        }
        Broker {
            idp,
            st: Arc::new(st),
            front,
            counting,
        }
    }

    impl Broker {
        fn token(&self, login: &str, groups: &[&str]) -> String {
            self.idp.token(serde_json::json!({
                "aud": "mediatore",
                "sub": login,
                "preferred_username": login,
                "groups": groups,
            }))
        }

        fn reads(&self) -> usize {
            self.counting.gets.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn user(
            &self,
            method: &str,
            uri: &str,
            token: &str,
            extra: &[(&str, &str)],
            body: serde_json::Value,
        ) -> (StatusCode, serde_json::Value, String) {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"));
            for (k, v) in extra {
                req = req.header(*k, *v);
            }
            let resp = user_router(self.st.clone())
                .oneshot(req.body(Body::from(body.to_string())).unwrap())
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&bytes).into_owned();
            (
                status,
                serde_json::from_str(&text).unwrap_or(serde_json::Value::Null),
                text,
            )
        }

        async fn create(
            &self,
            token: &str,
            namespace: Option<&str>,
        ) -> (StatusCode, serde_json::Value, String) {
            self.user("POST", "/v1/claims", token, &[], request(namespace))
                .await
        }

        async fn get(
            &self,
            token: &str,
            name: &str,
            namespace: Option<&str>,
        ) -> (StatusCode, serde_json::Value, String) {
            self.user(
                "GET",
                &claim_uri(name, namespace),
                token,
                &[],
                serde_json::Value::Null,
            )
            .await
        }

        async fn delete(
            &self,
            token: &str,
            name: &str,
            namespace: Option<&str>,
        ) -> (StatusCode, serde_json::Value, String) {
            self.user(
                "DELETE",
                &claim_uri(name, namespace),
                token,
                &[],
                serde_json::Value::Null,
            )
            .await
        }
    }

    fn claim_uri(name: &str, namespace: Option<&str>) -> String {
        namespace.map_or_else(
            || format!("/v1/claims/{name}"),
            |ns| format!("/v1/claims/{name}?namespace={ns}"),
        )
    }

    fn request(namespace: Option<&str>) -> serde_json::Value {
        request_for_pool(
            namespace,
            None,
            Some(mediatore_proto::PoolSelector::default()),
        )
    }

    fn request_for_pool(
        namespace: Option<&str>,
        pool_ref: Option<&str>,
        pool_selector: Option<mediatore_proto::PoolSelector>,
    ) -> serde_json::Value {
        serde_json::to_value(ClaimRequest {
            namespace: namespace.map(str::to_owned),
            pool_ref: pool_ref.map(str::to_owned),
            pool_selector,
            selection: None,
            ttl_seconds: 600,
            audiences: vec![],
            workload: mediatore_proto::Workload {
                image: "registry.example/sandbox:1".into(),
                ..mediatore_proto::Workload::default()
            },
            refresh_token: None,
            policy_ref: None,
            delegations: vec![],
        })
        .unwrap()
    }

    /// The name of the claim a `201` answered.
    fn created(r: &(StatusCode, serde_json::Value, String)) -> String {
        assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
        r.1["name"].as_str().unwrap().to_owned()
    }

    /// ADR-0099 decision 3: once the Lease is stale past the threshold, a new claim is `503
    /// lease_stale` and nothing is created; renewed, claims go through again.
    #[tokio::test]
    async fn a_stale_lease_refuses_new_claims_and_creates_nothing() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        let token = b.token("octocat", &[]);
        *b.counting.stale.lock().unwrap() = Some("no replica has renewed the Lease".into());
        let (status, body, _) = b.create(&token, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(code(&body), error_code::LEASE_STALE);
        assert_eq!(b.front.all().len(), 0, "nothing created");
        *b.counting.stale.lock().unwrap() = None;
        created(&b.create(&token, None).await);
    }

    /// ADR-0099 decision 4: a blocked subject is refused at the front door before anything is
    /// created or parked; an expired block, or another subject, is not.
    #[tokio::test]
    async fn a_blocked_subject_is_refused_a_claim_and_nothing_is_created() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        let now = Timestamp::now();
        let block = |id: &str, until: Timestamp| mediatore_store::SubjectBlock {
            issuer: b.idp.issuer.clone(),
            subject: id.into(),
            blocked_at: now - SignedDuration::from_hours(2),
            expires_at: until,
            reason: Some("incident 42".into()),
        };
        b.st.store
            .put_subject_block(block("octocat", now + SignedDuration::from_hours(1)))
            .await
            .unwrap();
        b.st.store
            .put_subject_block(block("hexley", now - SignedDuration::from_hours(1)))
            .await
            .unwrap();
        let (status, body, _) = b.create(&b.token("octocat", &[]), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(code(&body), error_code::SUBJECT_BLOCKED);
        assert_eq!(b.front.all().len(), 0, "nothing created");
        created(&b.create(&b.token("hexley", &[]), None).await);
        b.st.store
            .lift_subject_block(&b.idp.issuer, "octocat")
            .await
            .unwrap();
        created(&b.create(&b.token("octocat", &[]), None).await);
    }

    // ----- Namespaces, on their own -----

    #[test]
    fn the_single_form_resolves_an_omitted_or_equal_namespace_and_refuses_any_other() {
        let n = Namespaces::Single("sandboxes".into());
        let i = FIXTURE_ISSUER;
        assert_eq!(
            n.resolve_for_create(None, i, &[]).as_deref(),
            Ok("sandboxes")
        );
        assert_eq!(
            n.resolve_for_create(Some("sandboxes"), i, &[]).as_deref(),
            Ok("sandboxes")
        );
        assert_eq!(
            n.resolve_for_create(Some("team-a"), i, &[]),
            Err(NsDenied::Forbidden("team-a".into()))
        );
        assert_eq!(
            n.authorise_existing(None, i, &[]).as_deref(),
            Ok("sandboxes")
        );
        assert_eq!(
            n.authorise_existing(Some("team-a"), i, &[]),
            Err(NsDenied::NotFound)
        );
    }

    fn held(groups: &[&str]) -> Vec<String> {
        groups.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_map_form_needs_a_named_listed_namespace_and_a_listed_group() {
        let n = tenant_map();
        let i = FIXTURE_ISSUER;
        assert_eq!(
            n.resolve_for_create(None, i, &held(&[TEAM_A])),
            Err(NsDenied::Required)
        );
        assert_eq!(
            n.resolve_for_create(Some("team-a"), i, &held(&[TEAM_A]))
                .as_deref(),
            Ok("team-a")
        );
        assert_eq!(
            n.resolve_for_create(Some("team-a"), i, &held(&[ADMIN])),
            Err(NsDenied::Forbidden("team-a".into()))
        );
        assert_eq!(
            n.resolve_for_create(Some("Team_A"), i, &held(&[TEAM_A])),
            Err(NsDenied::Invalid)
        );
        assert_eq!(
            n.matched_group("team-a", i, &held(&["x", TEAM_A]))
                .as_deref(),
            Some(TEAM_A)
        );
        assert_eq!(n.matched_group("team-a", i, &held(&["x"])).as_deref(), None);
        assert_eq!(
            n.authorise_existing(None, i, &held(&[TEAM_A])),
            Err(NsDenied::Required)
        );
        assert_eq!(
            n.authorise_existing(Some("infra"), i, &held(&[TEAM_A])),
            Err(NsDenied::NotFound)
        );
    }

    // ----- ADR-0074: a namespace's groups are read only from the issuers it names -----

    #[test]
    fn the_map_form_matches_a_group_only_from_a_listed_issuer() {
        let n = tenant_map();
        assert_eq!(
            n.matched_group("team-a", FIXTURE_ISSUER, &held(&[TEAM_A]))
                .as_deref(),
            Some(TEAM_A)
        );
        assert_eq!(
            n.matched_group("team-a", SECOND_ISSUER, &held(&[TEAM_A]))
                .as_deref(),
            None,
            "the same name at an issuer the entry does not list"
        );
        assert_eq!(
            n.resolve_for_create(Some("team-a"), SECOND_ISSUER, &held(&[TEAM_A])),
            Err(NsDenied::Forbidden("team-a".into()))
        );
        assert_eq!(
            n.authorise_existing(Some("team-a"), SECOND_ISSUER, &held(&[TEAM_A])),
            Err(NsDenied::NotFound)
        );
        // The issuer is compared byte for byte.
        for near in [
            "https://fixture-issuer.test/",
            "https://FIXTURE-ISSUER.test",
            "",
        ] {
            assert_eq!(
                n.matched_group("team-a", near, &held(&[TEAM_A])).as_deref(),
                None,
                "{near:?}"
            );
        }
    }

    #[test]
    fn the_single_form_reads_no_issuer_and_no_group() {
        let n = Namespaces::Single("sandboxes".into());
        for issuer in [FIXTURE_ISSUER, SECOND_ISSUER, ""] {
            assert_eq!(
                n.resolve_for_create(None, issuer, &held(&[])).as_deref(),
                Ok("sandboxes")
            );
            assert_eq!(
                n.authorise_existing(Some("sandboxes"), issuer, &held(&["anything"]))
                    .as_deref(),
                Ok("sandboxes")
            );
            assert_eq!(
                n.matched_group("sandboxes", issuer, &held(&[TEAM_A]))
                    .as_deref(),
                None
            );
        }
    }

    #[tokio::test]
    async fn a_group_of_the_same_name_at_an_unlisted_issuer_does_not_qualify() {
        let (b, second) = with_second_issuer(broker(tenant_map(), false).await).await;
        let own = b.token("alice", &[TEAM_A]);
        let name = created(&b.create(&own, Some("team-a")).await);
        // The same login and the same group name, at the issuer team-a does not list.
        let elsewhere = second.token(serde_json::json!({
            "aud": "mediatore",
            "sub": "alice",
            "preferred_username": "alice",
            "groups": [TEAM_A],
        }));
        let (status, body, _) = b.create(&elsewhere, Some("team-a")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(code(&body), "forbidden");
        assert_eq!(
            b.get(&elsewhere, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&elsewhere, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(b.front.all().len(), 1, "nothing created, nothing deleted");
        assert_eq!(b.get(&own, &name, Some("team-a")).await.0, StatusCode::OK);
    }

    /// ADR-0121: the teams as objects answer as the map does, as they are at each request.
    #[tokio::test]
    async fn a_team_is_opened_changed_and_closed_without_a_restart() {
        use mediatore_claims::teams::LiveTeams;
        let team = |groups: &[&str]| {
            serde_json::from_value(serde_json::json!({
                "apiVersion": "mediatore.io/v1alpha1", "kind": "SandboxNamespace",
                "metadata": { "name": "team-a" }, "spec": { "groups": groups },
            }))
            .unwrap()
        };
        let mut b = broker(tenant_map(), false).await;
        let issuer = {
            let Namespaces::Map(m) = &b.st.namespaces else {
                unreachable!("the map")
            };
            m["team-a"].issuers[0].clone()
        };
        let teams = Arc::new(LiveTeams::new(vec![issuer], []));
        Arc::get_mut(&mut b.st).expect("not shared").namespaces = Namespaces::Live(teams.clone());
        let bearer = b.token("alice", &[TEAM_A]);
        assert_eq!(
            b.create(&bearer, Some("team-a")).await.0,
            StatusCode::SERVICE_UNAVAILABLE,
            "not read yet is never no such namespace"
        );
        teams.replace(&[]);
        assert_eq!(
            b.create(&bearer, Some("team-a")).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(b.create(&bearer, None).await.0, StatusCode::BAD_REQUEST);
        teams.apply(&team(&[TEAM_A]));
        let name = created(&b.create(&bearer, Some("team-a")).await);
        assert_eq!(
            b.get(&bearer, &name, Some("team-a")).await.0,
            StatusCode::OK
        );
        teams.apply(&team(&[ADMIN]));
        assert_eq!(
            b.create(&bearer, Some("team-a")).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            b.get(&bearer, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        teams.delete("team-a");
        let admin = b.token("root", &[ADMIN]);
        assert_eq!(
            b.create(&admin, Some("team-a")).await.0,
            StatusCode::FORBIDDEN
        );
        assert!(!b.st.namespaces.serves("team-a", &b.idp.issuer));
    }

    #[tokio::test]
    async fn an_entry_listing_two_issuers_reads_its_groups_from_each() {
        let both = Namespaces::Map(BTreeMap::from([(
            "infra".to_owned(),
            grant(&[ADMIN], &[FIXTURE_ISSUER, SECOND_ISSUER]),
        )]));
        let (b, second) = with_second_issuer(broker(both, false).await).await;
        let at_first = b.token("alice", &[ADMIN]);
        let at_second = second.token(serde_json::json!({
            "aud": "mediatore",
            "sub": "bob",
            "preferred_username": "bob",
            "groups": [ADMIN],
        }));
        created(&b.create(&at_first, Some("infra")).await);
        created(&b.create(&at_second, Some("infra")).await);
        assert_eq!(b.front.all().len(), 2);
    }

    #[tokio::test]
    async fn the_refusal_for_an_unlisted_issuer_equals_the_refusal_for_an_unlisted_group() {
        let (b, second) = with_second_issuer(broker(tenant_map(), false).await).await;
        // The listed issuer, a group the entry does not list ...
        let unqualified = b
            .create(&b.token("alice", &["SOME_OTHER_GROUP"]), Some("team-a"))
            .await;
        // ... and the listed group, from an issuer the entry does not list.
        let unlisted = b
            .create(
                &second.token(serde_json::json!({
                    "aud": "mediatore",
                    "sub": "alice",
                    "preferred_username": "alice",
                    "groups": [TEAM_A],
                })),
                Some("team-a"),
            )
            .await;
        assert_eq!(unqualified.0, StatusCode::FORBIDDEN);
        assert_eq!(unqualified.0, unlisted.0);
        assert_eq!(unqualified.2, unlisted.2, "byte-equal bodies");
        assert!(!unlisted.2.contains(&b.idp.issuer), "{}", unlisted.2);
        assert!(!unlisted.2.contains(&second.issuer), "{}", unlisted.2);
    }

    // ----- create -----

    #[tokio::test]
    async fn omitting_namespace_without_a_map_targets_the_single_namespace() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        let t = b.token("alice", &[]);
        let r = b.create(&t, None).await;
        created(&r);
        assert_eq!(r.1["namespace"], "sandboxes");
        assert_eq!(
            b.front.all()[0].metadata.namespace.as_deref(),
            Some("sandboxes")
        );
        // The one namespace may also be named; any other is the 403 of decision 6.
        created(&b.create(&t, Some("sandboxes")).await);
        let (status, body, _) = b.create(&t, Some("team-a")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(code(&body), "forbidden");
        assert_eq!(b.front.all().len(), 2, "the refused request wrote nothing");
    }

    /// ADR-0072 decision 3: what `POST /v1/claims` writes says it came through the API, with
    /// the one key and the one value the admission policy reserves to the broker.
    #[tokio::test]
    async fn a_sandbox_created_through_the_api_carries_the_front_door_annotation() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        created(&b.create(&b.token("alice", &[]), None).await);
        let all = b.front.all();
        assert_eq!(all.len(), 1);
        assert_eq!(
            all[0].metadata.annotations,
            Some(BTreeMap::from([(
                "mediatore.io/front-door".to_owned(),
                "api".to_owned()
            )])),
            "that annotation and no other"
        );
        assert!(mediatore_claims::sandbox::created_through_the_api(&all[0]));
    }

    // ADR-0046 decision 8. The broker does not match pools (banlieue does, in the sandbox's own
    // namespace, ADR-0132 there): what it controls, and what these two tests pin, is that the
    // `AgentSandbox` it writes lands in the one resolved namespace and carries the pool fields
    // exactly as sent, so a selector or a name can only ever be read against that namespace.

    #[tokio::test]
    async fn a_selector_in_team_a_matches_only_team_as_pools() {
        let b = broker(tenant_map(), false).await;
        let selector = mediatore_proto::PoolSelector {
            match_labels: BTreeMap::from([("tier".to_owned(), "gpu".to_owned())]),
            match_expressions: vec![],
        };
        let r = b
            .user(
                "POST",
                "/v1/claims",
                &b.token("alice", &[TEAM_A, ADMIN]),
                &[],
                request_for_pool(Some("team-a"), None, Some(selector.clone())),
            )
            .await;
        created(&r);
        let all = b.front.all();
        assert_eq!(all.len(), 1);
        let sb = &all[0];
        assert_eq!(sb.metadata.namespace.as_deref(), Some("team-a"));
        assert_eq!(sb.spec.pool_selector, Some(label_selector_of(&selector)));
        assert!(sb.spec.pool_ref.is_none());
        assert!(
            b.front
                .all()
                .iter()
                .all(|s| s.metadata.namespace.as_deref() != Some("infra")),
            "nothing was written for the other listed namespace"
        );
    }

    #[tokio::test]
    async fn a_pool_ref_naming_another_namespaces_pool_is_carried_as_a_plain_name_in_the_resolved_namespace_only()
     {
        // The broker has no pool lookup: a name is a plain `LocalObjectReference`, resolved by
        // banlieue in the sandbox's namespace, where a pool that exists only elsewhere is its
        // `PoolNotFound`. So a name that tries to reach across (`team-b/pool`, `pool.team-b`)
        // is carried verbatim into team-a and nowhere else; the broker writes nothing in team-b.
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A, ADMIN]);
        for name in ["pool-b", "team-b/pool", "pool.team-b"] {
            let r = b
                .user(
                    "POST",
                    "/v1/claims",
                    &t,
                    &[],
                    request_for_pool(Some("team-a"), Some(name), None),
                )
                .await;
            created(&r);
        }
        let all = b.front.all();
        assert_eq!(all.len(), 3);
        for sb in &all {
            assert_eq!(sb.metadata.namespace.as_deref(), Some("team-a"));
            assert!(sb.spec.pool_selector.is_none());
        }
        let mut names: Vec<_> = all
            .iter()
            .map(|s| s.spec.pool_ref.clone().unwrap().name)
            .collect();
        names.sort();
        assert_eq!(names, ["pool-b", "pool.team-b", "team-b/pool"]);
    }

    // ADR-0046 decision 14: the broker cannot know a listed namespace exists; the API server's
    // refusal of the create is what says so. The real mapping (`front_door_error`) sends a 404
    // to `FrontDoorError::Api`, which is a `500 internal`, not a `502` (the ADR said 502; the
    // ADR text is corrected).

    /// An API server for which the listed namespace does not exist.
    struct NamespaceMissing;

    #[async_trait::async_trait]
    impl SandboxFrontDoor for NamespaceMissing {
        async fn create(&self, _: AgentSandbox) -> Result<AgentSandbox, FrontDoorError> {
            Err(FrontDoorError::Api(
                "ApiError: namespaces \"team-a\" not found: NotFound (404)".into(),
            ))
        }
        async fn get(&self, _: &str, _: &str) -> Result<Option<AgentSandbox>, FrontDoorError> {
            Ok(None)
        }
        async fn delete(&self, _: &str, _: &str) -> Result<(), FrontDoorError> {
            Ok(())
        }
        async fn clear_park_pending(&self, _: &str, _: &str) -> Result<(), FrontDoorError> {
            Ok(())
        }
        fn live_of(&self, _: &str, _: &str) -> Option<usize> {
            Some(0)
        }
    }

    #[tokio::test]
    async fn a_listed_namespace_that_does_not_exist_fails_the_create_and_parks_nothing() {
        let mut b = broker(tenant_map(), false).await;
        {
            let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
            st.sandboxes = Some(Arc::new(NamespaceMissing));
            st.sealer = Some(Arc::new(mediatore_store::seal::LocalKeySealer::new(
                [3; 32],
            )));
            // A session issuer, so the create has a refresh token to park were it to get that far.
            st.validator = Validator::new(vec![IssuerConfig {
                key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
                url: b.idp.issuer.clone(),
                backend: Backend::Sts,
                client_id: "mediatore".into(),
                subject_claim: "preferred_username".into(),
                required_group: None,
                required_groups: None,
                allow_any_authenticated: true,
                session: Some(mediatore_entra::SessionConfig {
                    client_id: "mediatore".into(),
                    client_secret_file: None,
                }),
                ca_file: None,
                entra: None,
                groups_claim: None,
                subject_prefix: None,
                subject_qualifier: None,
                single_account_system: false,
                authorized_parties: None,
                allow_any_authorized_party: false,
            }]);
        }
        let mut body = request(Some("team-a"));
        body["refresh_token"] = serde_json::json!("refresh-material-placeholder");
        let (status, resp, text) = b
            .user(
                "POST",
                "/v1/claims",
                &b.token("alice", &[TEAM_A]),
                &[],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
        assert_eq!(code(&resp), "internal");
        assert!(!text.contains("refresh-material-placeholder"), "{text}");
        // Nothing parked: the sandbox never got a UID for a session to be sealed under.
        let far = Timestamp::now() + SignedDuration::from_hours(24);
        assert_eq!(
            b.st.store.sweep_sessions(far).await.unwrap(),
            0,
            "no session or delegation Secret is left behind"
        );
        assert_eq!(b.front.all().len(), 0);
    }

    // ----- the park-pending mark (ADR-0035, amended 2026-12-23) ---------------------------------------------------------

    fn has_park_mark(sb: &AgentSandbox) -> bool {
        sb.metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(mediatore_claims::sandbox::PARK_PENDING_ANNOTATION))
    }

    /// A front door that records whether each create carried the park-pending mark, and can fail
    /// the clearing of it.
    struct Marking {
        inner: Arc<MemorySandboxes>,
        marked_at_create: std::sync::Mutex<Vec<bool>>,
        fail_clear: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl SandboxFrontDoor for Marking {
        async fn create(&self, sandbox: AgentSandbox) -> Result<AgentSandbox, FrontDoorError> {
            self.marked_at_create
                .lock()
                .unwrap()
                .push(has_park_mark(&sandbox));
            self.inner.create(sandbox).await
        }
        async fn get(&self, ns: &str, name: &str) -> Result<Option<AgentSandbox>, FrontDoorError> {
            self.inner.get(ns, name).await
        }
        async fn delete(&self, ns: &str, name: &str) -> Result<(), FrontDoorError> {
            self.inner.delete(ns, name).await
        }
        async fn clear_park_pending(&self, ns: &str, name: &str) -> Result<(), FrontDoorError> {
            if self.fail_clear.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(FrontDoorError::Api("the clearing write was lost".into()));
            }
            self.inner.clear_park_pending(ns, name).await
        }
        fn live_of(&self, issuer: &str, subject: &str) -> Option<usize> {
            self.inner.live_of(issuer, subject)
        }
    }

    /// `b` with the sealer and a session issuer, and a [`Marking`] front door over its sandboxes.
    fn with_marking(b: &mut Broker, session: bool) -> Arc<Marking> {
        let marking = Arc::new(Marking {
            inner: b.front.clone(),
            marked_at_create: std::sync::Mutex::new(Vec::new()),
            fail_clear: std::sync::atomic::AtomicBool::new(false),
        });
        let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
        st.sandboxes = Some(marking.clone());
        st.sealer = Some(Arc::new(mediatore_store::seal::LocalKeySealer::new(
            [3; 32],
        )));
        st.validator = Validator::new(vec![IssuerConfig {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            url: b.idp.issuer.clone(),
            backend: Backend::Sts,
            client_id: "mediatore".into(),
            subject_claim: "preferred_username".into(),
            required_group: None,
            required_groups: None,
            allow_any_authenticated: true,
            session: session.then(|| mediatore_entra::SessionConfig {
                client_id: "mediatore".into(),
                client_secret_file: None,
            }),
            ca_file: None,
            entra: None,
            groups_claim: None,
            subject_prefix: None,
            subject_qualifier: None,
            single_account_system: false,
            authorized_parties: None,
            allow_any_authorized_party: false,
        }]);
        marking
    }

    /// Found live (2026-12-23): the sandbox exists before its session and delegations are parked
    /// (the seal needs its UID), and the reconciler wrote the record in between. The front door
    /// creates the sandbox marked, and clears the mark only after everything is parked.
    #[tokio::test]
    async fn a_create_that_parks_marks_the_sandbox_and_clears_the_mark_once_parked() {
        let mut b = broker(tenant_map(), false).await;
        let marking = with_marking(&mut b, true);
        let mut body = request(Some("team-a"));
        body["refresh_token"] = serde_json::json!("refresh-material-placeholder");
        let (status, _, text) = b
            .user(
                "POST",
                "/v1/claims",
                &b.token("alice", &[TEAM_A]),
                &[],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
        assert_eq!(
            *marking.marked_at_create.lock().unwrap(),
            vec![true],
            "the sandbox was created with the park-pending mark"
        );
        let all = b.front.all();
        assert_eq!(all.len(), 1);
        assert!(
            !has_park_mark(&all[0]),
            "the mark is cleared once the session is parked"
        );
    }

    /// A clearing write that fails leaves a marked sandbox that would be refused after its grace:
    /// the create withdraws it and tells the caller now (fail closed), as it does a park that fails.
    #[tokio::test]
    async fn a_create_whose_mark_cannot_be_cleared_withdraws_the_sandbox() {
        let mut b = broker(tenant_map(), false).await;
        let marking = with_marking(&mut b, true);
        marking
            .fail_clear
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut body = request(Some("team-a"));
        body["refresh_token"] = serde_json::json!("refresh-material-placeholder");
        let (status, resp, text) = b
            .user(
                "POST",
                "/v1/claims",
                &b.token("alice", &[TEAM_A]),
                &[],
                body,
            )
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{text}");
        assert_eq!(code(&resp), "internal");
        assert!(!text.contains("refresh-material-placeholder"), "{text}");
        assert_eq!(b.front.all().len(), 0, "the sandbox is withdrawn");
    }

    /// Nothing to park, nothing to wait for: a create with no session and no delegation carries
    /// no mark, so the reconciler is never held for a park that will not happen.
    #[tokio::test]
    async fn a_create_with_nothing_to_park_carries_no_mark() {
        let mut b = broker(tenant_map(), false).await;
        let marking = with_marking(&mut b, false);
        // No refresh_token in the body: no session to park, and no delegation.
        let (status, _, text) = b
            .user(
                "POST",
                "/v1/claims",
                &b.token("alice", &[TEAM_A]),
                &[],
                request(Some("team-a")),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
        assert_eq!(*marking.marked_at_create.lock().unwrap(), vec![false]);
    }

    // ----- a claim's lifetime has a broker-wide ceiling (ADR-0008 decision 9, amended 2026-11-26) ---------------------

    /// A create of `ttl` seconds as `octocat` in the one namespace, naming `policy` when given.
    async fn create_for(
        b: &Broker,
        ttl: u32,
        policy: Option<&str>,
    ) -> (StatusCode, serde_json::Value, String) {
        let mut body = request(None);
        body["ttl_seconds"] = serde_json::json!(ttl);
        if let Some(policy) = policy {
            body["policy_ref"] = serde_json::json!(policy);
        }
        b.user("POST", "/v1/claims", &b.token("octocat", &[]), &[], body)
            .await
    }

    #[test]
    fn the_ceiling_of_a_state_with_nothing_configured_is_one_day() {
        assert_eq!(base_state().max_ttl_seconds, 86_400);
        assert_eq!(mediatore_proto::DEFAULT_MAX_TTL_SECONDS, 86_400);
    }

    #[tokio::test]
    async fn a_claim_at_the_ceiling_is_created_and_one_second_above_is_400() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        let ceiling = b.st.max_ttl_seconds;
        let (status, body, text) = create_for(&b, ceiling + 1, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(code(&body), "ttl_exceeds_maximum");
        assert_eq!(
            body["detail"].as_str(),
            Some("ttl_seconds is above the broker's maximum of 86400 seconds")
        );
        assert_eq!(b.front.all().len(), 0, "no sandbox above the ceiling");

        let (status, _, text) = create_for(&b, ceiling, None).await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
        let all = b.front.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].spec.ttl_seconds, ceiling);

        // `dev_mode` writes the record itself: the same refusal, and no record.
        let dev = broker(Namespaces::Single("sandboxes".into()), true).await;
        let (status, body, text) = create_for(&dev, ceiling + 1, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
        assert_eq!(code(&body), "ttl_exceeds_maximum");
        assert!(
            dev.st.store.list_claims().await.unwrap().is_empty(),
            "no record above the ceiling"
        );
    }

    #[tokio::test]
    async fn a_claim_above_the_ceiling_is_refused_before_its_session_is_built_or_parked() {
        let mut b = broker(Namespaces::Single("sandboxes".into()), false).await;
        {
            let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
            st.sealer = Some(Arc::new(mediatore_store::seal::LocalKeySealer::new(
                [3; 32],
            )));
            // A session issuer, so the create has a refresh token to park were it to get that far.
            st.validator = Validator::new(vec![IssuerConfig {
                key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
                url: b.idp.issuer.clone(),
                backend: Backend::Sts,
                client_id: "mediatore".into(),
                subject_claim: "preferred_username".into(),
                required_group: None,
                required_groups: None,
                allow_any_authenticated: true,
                session: Some(mediatore_entra::SessionConfig {
                    client_id: "mediatore".into(),
                    client_secret_file: None,
                }),
                ca_file: None,
                entra: None,
                groups_claim: None,
                subject_prefix: None,
                subject_qualifier: None,
                single_account_system: false,
                authorized_parties: None,
                allow_any_authorized_party: false,
            }]);
        }
        let mut body = request(None);
        body["ttl_seconds"] = serde_json::json!(b.st.max_ttl_seconds + 1);
        body["refresh_token"] = serde_json::json!("refresh-material-placeholder");
        let (status, resp, text) = b
            .user("POST", "/v1/claims", &b.token("alice", &[]), &[], body)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code(&resp), "ttl_exceeds_maximum");
        // Compared to a bool first, so a failure prints nothing of the request.
        let silent = !text.contains("refresh-material-placeholder");
        assert!(silent, "the refusal carries nothing of the request");
        let far = Timestamp::now() + SignedDuration::from_hours(48);
        assert_eq!(
            b.st.store.sweep_sessions(far).await.unwrap(),
            0,
            "no session or delegation Secret is left behind"
        );
        assert_eq!(b.front.all().len(), 0);
    }

    /// The policy's lease still applies on top of the ceiling: the effective bound is the
    /// smaller of the two, whichever that is.
    #[tokio::test]
    async fn the_smaller_of_the_policys_lease_and_the_ceiling_bounds_a_claim() {
        use mediatore_claims::policy::EgressMode;
        let conformance = mediatore_testkit::policy::fresh_bundle(Timestamp::now(), 1).payload;
        let lease = conformance.content.lease.max_duration_seconds;
        let policy = conformance.content.policy.name.clone();
        assert!(lease > 2, "the conformance lease leaves room below it");
        for (ceiling, ttl, refused) in [
            // The ceiling above the lease: the lease still wins.
            (lease + 10, lease + 1, Some("ttl_exceeds_policy")),
            // The ceiling below the lease: it wins, for a TTL the lease would admit.
            (lease - 2, lease - 1, Some("ttl_exceeds_maximum")),
            // Inside both.
            (lease - 2, lease - 2, None),
        ] {
            let (pe, _) = bundle_for(&[], EgressMode::Shadow).await;
            let mut b = broker(Namespaces::Single("sandboxes".into()), false).await;
            {
                let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
                st.policy_egress = Some(PolicyEgress {
                    audiences: EgressMode::Enforce,
                    ..pe
                });
                st.max_ttl_seconds = ceiling;
            }
            let (status, body, text) = create_for(&b, ttl, Some(&policy)).await;
            if let Some(wanted) = refused {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
                assert_eq!(code(&body), wanted);
                assert_eq!(b.front.all().len(), 0, "{wanted}: no sandbox is created");
            } else {
                assert_eq!(status, StatusCode::CREATED, "{text}");
                assert_eq!(b.front.all().len(), 1, "inside both bounds");
            }
        }
    }

    /// The line a create writes names the policy the sandbox is under, and `-` for none.
    #[tokio::test]
    async fn the_sandbox_created_line_names_the_policy() {
        use mediatore_claims::policy::EgressMode;
        let conformance = mediatore_testkit::policy::fresh_bundle(Timestamp::now(), 1).payload;
        let policy = conformance.content.policy.name.clone();
        let (pe, _) = bundle_for(&[], EgressMode::Shadow).await;
        let mut b = broker(Namespaces::Single("sandboxes".into()), false).await;
        Arc::get_mut(&mut b.st)
            .expect("the state is not shared yet")
            .policy_egress = Some(PolicyEgress {
            audiences: EgressMode::Enforce,
            ..pe
        });
        capture_logs();
        let ttl = conformance.content.lease.max_duration_seconds.min(60);
        let (status, _, text) = create_for(&b, ttl, Some(&policy)).await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
        let logs = captured();
        let line = logs
            .lines()
            .find(|l| l.contains("sandbox created"))
            .unwrap_or_else(|| panic!("no sandbox created line: {logs}"));
        assert!(line.contains(&format!("policy={policy}")), "{line}");
    }

    #[tokio::test]
    async fn omitting_namespace_with_a_map_is_400_namespace_required() {
        let b = broker(tenant_map(), false).await;
        let (status, body, _) = b.create(&b.token("alice", &[TEAM_A]), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code(&body), "namespace_required");
        assert_eq!(b.front.all().len(), 0);
    }

    #[tokio::test]
    async fn the_400_for_a_missing_namespace_names_no_namespace() {
        let b = broker(tenant_map(), false).await;
        let (_, _, text) = b.create(&b.token("alice", &[TEAM_A, ADMIN]), None).await;
        for listed in ["infra", "team-a", TEAM_A, ADMIN] {
            assert!(!text.contains(listed), "{listed} in {text}");
        }
    }

    #[tokio::test]
    async fn a_caller_in_two_namespaces_must_name_one() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A, ADMIN]);
        assert_eq!(b.create(&t, None).await.0, StatusCode::BAD_REQUEST);
        let r = b.create(&t, Some("team-a")).await;
        created(&r);
        assert_eq!(r.1["namespace"], "team-a");
        let r = b.create(&t, Some("infra")).await;
        created(&r);
        assert_eq!(r.1["namespace"], "infra");
        let mut at: Vec<_> = b
            .front
            .all()
            .iter()
            .map(|s| s.metadata.namespace.clone().unwrap())
            .collect();
        at.sort();
        assert_eq!(at, ["infra", "team-a"]);
    }

    #[tokio::test]
    async fn a_namespace_outside_the_map_is_403_whatever_the_groups() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A, ADMIN]);
        for ns in ["kube-system", "sandboxes", "team-b"] {
            let (status, body, _) = b.create(&t, Some(ns)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{ns}");
            assert_eq!(code(&body), "forbidden");
        }
        assert_eq!(b.front.all().len(), 0);
    }

    #[tokio::test]
    async fn a_namespace_value_that_is_not_a_dns_label_is_400() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A]);
        for bad in ["Team_A", "", "a/b", "-a", &"a".repeat(64)] {
            let (status, body, _) = b.create(&t, Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
            assert_eq!(code(&body), "invalid_namespace");
            let (status, body, _) = b.get(&t, "sandbox-x", Some(bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "get {bad:?}");
            assert_eq!(code(&body), "invalid_namespace");
        }
        assert_eq!(
            b.reads(),
            0,
            "a malformed name is refused before any lookup"
        );
    }

    #[tokio::test]
    async fn the_403_for_an_unlisted_namespace_equals_the_403_for_an_unqualified_one() {
        // "infra" is listed here and the caller does not qualify ...
        let unqualified = broker(tenant_map(), false).await;
        let a = unqualified
            .create(&unqualified.token("alice", &[TEAM_A]), Some("infra"))
            .await;
        // ... and not listed here.
        let only_a = Namespaces::Map(BTreeMap::from([(
            "team-a".to_owned(),
            grant(&[TEAM_A], &[FIXTURE_ISSUER]),
        )]));
        let unlisted = broker(only_a, false).await;
        let b = unlisted
            .create(&unlisted.token("alice", &[TEAM_A, ADMIN]), Some("infra"))
            .await;
        assert_eq!(a.0, StatusCode::FORBIDDEN);
        assert_eq!(a.0, b.0);
        assert_eq!(a.2, b.2, "byte-equal bodies");
        assert_eq!(
            a.1["detail"],
            "not permitted to create sandboxes in namespace infra"
        );
    }

    #[tokio::test]
    async fn the_403_body_contains_no_group_and_no_other_namespace() {
        let b = broker(tenant_map(), false).await;
        let (status, _, text) = b
            .create(&b.token("alice", &["SOME_OTHER_GROUP"]), Some("infra"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for leak in [TEAM_A, ADMIN, "SOME_OTHER_GROUP", "team-a"] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
    }

    // ----- get and delete -----

    #[tokio::test]
    async fn get_and_delete_find_a_claim_in_its_own_namespace() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A]);
        let name = created(&b.create(&t, Some("team-a")).await);
        let (status, body, _) = b.get(&t, &name, Some("team-a")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["namespace"], "team-a");
        // The same name in a namespace it is not in is not found, even for a caller who qualifies.
        let both = b.token("alice", &[TEAM_A, ADMIN]);
        assert_eq!(
            b.get(&both, &name, Some("infra")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&t, &name, Some("team-a")).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(b.front.all().len(), 0);
    }

    #[tokio::test]
    async fn get_without_a_namespace_and_no_map_reads_the_single_namespace() {
        let b = broker(Namespaces::Single("sandboxes".into()), false).await;
        let t = b.token("alice", &[]);
        let name = created(&b.create(&t, None).await);
        assert_eq!(b.get(&t, &name, None).await.0, StatusCode::OK);
        assert_eq!(b.delete(&t, &name, None).await.0, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn get_without_namespace_with_a_map_is_400_namespace_required() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A]);
        let name = created(&b.create(&t, Some("team-a")).await);
        for r in [
            b.get(&t, &name, None).await,
            b.delete(&t, &name, None).await,
        ] {
            assert_eq!(r.0, StatusCode::BAD_REQUEST);
            assert_eq!(code(&r.1), "namespace_required");
        }
        assert_eq!(b.reads(), 0);
        assert_eq!(b.front.all().len(), 1);
    }

    #[tokio::test]
    async fn another_subject_in_the_same_namespace_is_no_such_sandbox() {
        // ADR-0116: the answer for another subject's sandbox is the answer for a name that
        // does not exist, body included.
        let b = broker(tenant_map(), false).await;
        let name = created(&b.create(&b.token("alice", &[TEAM_A]), Some("team-a")).await);
        let bob = b.token("bob", &[TEAM_A]);
        let missing = b.get(&bob, "sandbox-nope", Some("team-a")).await;
        assert_eq!(missing.0, StatusCode::NOT_FOUND);
        for r in [
            b.get(&bob, &name, Some("team-a")).await,
            b.delete(&bob, &name, Some("team-a")).await,
            b.delete(&bob, "sandbox-nope", Some("team-a")).await,
        ] {
            assert_eq!(r.0, StatusCode::NOT_FOUND);
            assert_eq!(r.1, missing.1, "the same body as no such sandbox");
            assert_eq!(r.1["detail"], "no such sandbox");
        }
        assert_eq!(b.front.all().len(), 1);
    }

    #[tokio::test]
    async fn a_caller_who_left_the_group_can_no_longer_read_or_delete_their_claim() {
        let b = broker(tenant_map(), false).await;
        let name = created(&b.create(&b.token("alice", &[TEAM_A]), Some("team-a")).await);
        let left = b.token("alice", &["SOME_OTHER_GROUP"]);
        b.counting
            .gets
            .store(0, std::sync::atomic::Ordering::SeqCst);
        for r in [
            b.get(&left, &name, Some("team-a")).await,
            b.delete(&left, &name, Some("team-a")).await,
        ] {
            assert_eq!(r.0, StatusCode::NOT_FOUND);
            assert_eq!(code(&r.1), "not_found");
        }
        assert_eq!(
            b.reads(),
            0,
            "no read is issued for a namespace the caller may not use"
        );
        assert_eq!(b.front.all().len(), 1, "the claim is still there");
    }

    #[tokio::test]
    async fn a_namespace_outside_the_map_is_404_on_get_and_delete() {
        let b = broker(tenant_map(), false).await;
        let t = b.token("alice", &[TEAM_A, ADMIN]);
        let unlisted = [
            b.get(&t, "sandbox-x", Some("team-z")).await,
            b.delete(&t, "sandbox-x", Some("team-z")).await,
        ];
        // The same answer as a listed namespace with no such sandbox.
        let absent = [
            b.get(&t, "sandbox-x", Some("team-a")).await,
            b.delete(&t, "sandbox-x", Some("team-a")).await,
        ];
        // Delete of a listed namespace with nothing there is the existing owner-lookup 404.
        for (u, a) in unlisted.iter().zip(&absent) {
            assert_eq!(u.0, StatusCode::NOT_FOUND);
            assert_eq!(code(&u.1), "not_found");
            assert_eq!(u.0, a.0);
            assert_eq!(code(&u.1), code(&a.1));
        }
    }

    /// Path segments that decode to something other than an RFC 1123 label: a `/`, a `?`, a
    /// `%`, uppercase, a leading hyphen, and one byte over the longest label.
    fn not_sandbox_names() -> Vec<String> {
        vec![
            "a%2Fb".to_owned(),
            "..%2F..%2Fsecrets".to_owned(),
            "a%3Fwatch=1".to_owned(),
            "a%25b".to_owned(),
            "Sandbox-X".to_owned(),
            "-sandbox".to_owned(),
            "a".repeat(64),
        ]
    }

    #[tokio::test]
    async fn a_name_that_is_not_a_dns_label_is_404_and_never_reaches_the_front_door() {
        let b = broker_with_logs(
            tenant_map(),
            false,
            Some(LogLimits {
                max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
            }),
        )
        .await;
        let t = b.token("alice", &[TEAM_A]);
        created(&b.create(&t, Some("team-a")).await);
        for name in not_sandbox_names() {
            let logs = format!("/v1/claims/{name}/logs?namespace=team-a");
            let answers = [
                b.get(&t, &name, Some("team-a")).await,
                b.delete(&t, &name, Some("team-a")).await,
                b.user("GET", &logs, &t, &[], serde_json::Value::Null).await,
            ];
            for (status, body, _) in &answers {
                assert_eq!(*status, StatusCode::NOT_FOUND, "{name}");
                assert_eq!(code(body), "not_found", "{name}");
                assert_eq!(body["detail"], "no such sandbox", "{name}");
            }
        }
        // No name at all is no route.
        let empty = b
            .user(
                "GET",
                "/v1/claims/?namespace=team-a",
                &t,
                &[],
                serde_json::Value::Null,
            )
            .await;
        assert_eq!(empty.0, StatusCode::NOT_FOUND);
        assert_eq!(b.reads(), 0, "no read is issued for a name that is not one");
        assert_eq!(b.front.all().len(), 1, "the claim is still there");
        // A caller with no token learns nothing from the name: `401` first.
        let anonymous = b.get("not-a-token", "a%2Fb", Some("team-a")).await;
        assert_eq!(anonymous.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn dev_mode_refuses_a_name_that_is_not_a_dns_label_the_same_way() {
        let b = broker(Namespaces::Single("sandboxes".into()), true).await;
        let t = b.token("alice", &[]);
        for name in not_sandbox_names() {
            for (status, body, _) in [
                b.get(&t, &name, None).await,
                b.delete(&t, &name, None).await,
            ] {
                assert_eq!(status, StatusCode::NOT_FOUND, "{name}");
                assert_eq!(code(&body), "not_found", "{name}");
                assert_eq!(body["detail"], "no such sandbox", "{name}");
            }
        }
    }

    #[tokio::test]
    async fn an_admin_namespace_member_cannot_get_or_delete_a_tenants_claim() {
        let b = broker(tenant_map(), false).await;
        let name = created(&b.create(&b.token("alice", &[TEAM_A]), Some("team-a")).await);
        // An infra admin who is not in team-a's groups: not found, as for any unqualified caller.
        let admin = b.token("carol", &[ADMIN]);
        assert_eq!(
            b.get(&admin, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&admin, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        // One who is in both is qualified for team-a and is still not the claim's subject:
        // the same not found (ADR-0116).
        let both = b.token("carol", &[ADMIN, TEAM_A]);
        assert_eq!(
            b.get(&both, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&both, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(b.front.all().len(), 1, "the claim still exists");
    }

    // ----- exit: the claim's own namespace -----

    fn sandbox_in(namespace: &str, name: &str) -> AgentSandbox {
        let mut sb = AgentSandbox::new(
            name,
            AgentSandboxSpec {
                subject: SandboxSubject::from(&subject()),
                pool_ref: None,
                pool_selector: Some(label_selector_of(&mediatore_proto::PoolSelector::default())),
                selection: None,
                ttl_seconds: 600,
                audiences: vec![],
                workload: SandboxWorkload::from(&mediatore_proto::Workload {
                    image: "registry.example/sandbox:1".into(),
                    ..mediatore_proto::Workload::default()
                }),
                policy_ref: None,
            },
        );
        sb.metadata.namespace = Some(namespace.into());
        sb
    }

    #[tokio::test]
    async fn exit_releases_a_claim_through_the_records_namespace() {
        let b = broker(tenant_map(), false).await;
        let ek = "ab".repeat(32);
        b.st.store
            .put_node(NodeRecord {
                ek_hash: ek.clone(),
                node_id: b.st.naming.agent_id(&ek),
                dmi_uuid: Uuid::new_v4(),
                hostname: "vm".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        // The same name in two namespaces: only the record's namespace is released.
        b.front
            .create(sandbox_in("team-a", "sandbox-x"))
            .await
            .unwrap();
        b.front
            .create(sandbox_in("infra", "sandbox-x"))
            .await
            .unwrap();
        let mut rec = claim(&[], Some(b.st.naming.agent_id(&ek)));
        rec.name = "sandbox-x".into();
        rec.namespace = "team-a".into();
        stored(&b.st, rec).await;
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/me/exit")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"code": 0, "restarts": 0}).to_string(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(PeerSpiffeId(b.st.naming.node_id(&ek)));
        let resp = sandbox_router(b.st.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        let left: Vec<_> = b
            .front
            .all()
            .iter()
            .map(|s| s.metadata.namespace.clone().unwrap())
            .collect();
        assert_eq!(
            left,
            ["infra"],
            "team-a's sandbox was released, infra's was not"
        );
    }

    // ----- dev_mode -----

    #[tokio::test]
    async fn dev_mode_enforces_the_namespace_groups() {
        // Two issuers from the start, the map's entries listing the first (ADR-0074).
        let (b, second) = with_second_issuer(broker(tenant_map(), true).await).await;
        let (status, _, _) = b
            .create(&b.token("alice", &["SOME_OTHER_GROUP"]), Some("team-a"))
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            b.create(&b.token("alice", &[TEAM_A]), None).await.0,
            StatusCode::BAD_REQUEST
        );
        let t = b.token("alice", &[TEAM_A]);
        let r = b.create(&t, Some("team-a")).await;
        let name = created(&r);
        assert_eq!(r.1["namespace"], "team-a");
        let rec = b.st.store.get_claim_by_name("team-a", &name).await.unwrap();
        assert_eq!(rec.namespace, "team-a");
        assert_eq!(b.get(&t, &name, Some("team-a")).await.0, StatusCode::OK);
        assert_eq!(b.get(&t, &name, None).await.0, StatusCode::BAD_REQUEST);
        let left = b.token("alice", &["SOME_OTHER_GROUP"]);
        assert_eq!(
            b.get(&left, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&left, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        // ADR-0074: a dev token of an issuer the entry does not list, with the listed group.
        let unlisted = second.token(serde_json::json!({
            "aud": "mediatore",
            "sub": "alice",
            "preferred_username": "alice",
            "groups": [TEAM_A],
        }));
        assert_eq!(
            b.create(&unlisted, Some("team-a")).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            b.get(&unlisted, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&unlisted, &name, Some("team-a")).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            b.delete(&t, &name, Some("team-a")).await.0,
            StatusCode::NO_CONTENT
        );
    }

    #[tokio::test]
    async fn no_header_can_select_a_namespace_or_supply_groups() {
        let b = broker(tenant_map(), true).await;
        let t = b.token("alice", &["SOME_OTHER_GROUP"]);
        let headers = [
            ("x-mediatore-namespace", "team-a"),
            ("x-mediatore-groups", TEAM_A),
            ("x-mediatore-peer-spiffe-id", "spiffe://sandbox.test/x"),
        ];
        let r = b
            .user("POST", "/v1/claims", &t, &headers, request(None))
            .await;
        assert_eq!(
            r.0,
            StatusCode::BAD_REQUEST,
            "a header names no namespace: {}",
            r.2
        );
        let r = b
            .user("POST", "/v1/claims", &t, &headers, request(Some("team-a")))
            .await;
        assert_eq!(
            r.0,
            StatusCode::FORBIDDEN,
            "a header supplies no groups: {}",
            r.2
        );
    }

    // ----- the audit line -----

    /// ADR-0052 decision 7 (a defect the first live run found): the stored output is sent
    /// through a channel the body drains, and a stored ring larger than the channel was cut
    /// where the channel filled and reported as a departed reader.
    #[tokio::test]
    async fn a_read_of_more_records_than_the_channel_holds_returns_every_one() {
        let b = broker_with_logs(
            Namespaces::Single("sandboxes".into()),
            true,
            Some(LogLimits {
                max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
            }),
        )
        .await;
        let mut rec = claim(&[], None);
        rec.subject = Subject {
            issuer: b.idp.issuer.clone(),
            id: "alice".into(),
            display: None,
        };
        rec.workload.logs = true;
        let rec = stored(&b.st, rec).await;
        let batch = LogBatch {
            records: (1..=500u64)
                .map(|seq| mediatore_proto::LogRecord {
                    seq,
                    stream: mediatore_proto::LogStream::Stdout,
                    ts: Timestamp::now(),
                    text: format!("line-{seq}"),
                    partial: false,
                    source: mediatore_proto::LogSource::Workload,
                })
                .collect(),
            ..LogBatch::default()
        };
        b.st.store
            .append_logs(&rec, &batch, &b.st.logs.unwrap())
            .await
            .unwrap();
        let token = b.token("alice", &[]);
        let (status, _, text) = b
            .user(
                "GET",
                &format!("/v1/claims/{}/logs", rec.name),
                &token,
                &[],
                serde_json::Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let lines: Vec<&str> = text.lines().filter(|l| !l.is_empty()).collect();
        let records: Vec<&&str> = lines.iter().filter(|l| l.contains("\"seq\"")).collect();
        assert_eq!(records.len(), 500, "every record, not the first 31");
        assert!(records[499].contains("line-500"));
        assert!(
            lines.last().unwrap().contains("\"end\""),
            "the stream ends with its end line: {}",
            lines.last().unwrap()
        );
    }

    /// ADR-0052 decision 4: a store that cannot reach its sealer is a `503` the owner can
    /// retry, and the guest's retry on ingest, never a `500` and never a partial answer.
    #[test]
    fn a_store_outage_is_a_503_and_other_store_errors_are_not() {
        let outage = store_error(StoreError::Unavailable("sealer: connection refused".into()));
        assert_eq!(outage.status, StatusCode::SERVICE_UNAVAILABLE);
        let other = store_error(StoreError::Backend("boom".into()));
        assert_eq!(other.status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// ADR-0045 decision 10: a read of a workload's output is one line before the first byte
    /// and one at the end, with the claim UID, the subject and counts, and never a byte of the
    /// output; a refusal is one `warn` line with its reason.
    #[tokio::test]
    async fn a_read_of_workload_output_logs_the_claim_and_the_subject_and_never_the_text() {
        const PRINTED: &str = "the-workload-printed-this-s3cret-looking-line";
        capture_logs();
        let b = broker_with_logs(
            Namespaces::Single("sandboxes".into()),
            true,
            Some(LogLimits {
                max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
            }),
        )
        .await;
        let mut rec = claim(&[], None);
        rec.subject = Subject {
            issuer: b.idp.issuer.clone(),
            id: "alice".into(),
            display: None,
        };
        rec.workload.logs = true;
        let rec = stored(&b.st, rec).await;
        let batch = LogBatch {
            records: vec![mediatore_proto::LogRecord {
                seq: 1,
                stream: mediatore_proto::LogStream::Stdout,
                ts: Timestamp::now(),
                text: PRINTED.into(),
                partial: false,
                source: mediatore_proto::LogSource::Workload,
            }],
            ..LogBatch::default()
        };
        b.st.store
            .append_logs(&rec, &batch, &b.st.logs.unwrap())
            .await
            .unwrap();
        let token = b.token("alice", &[]);
        let (status, _, text) = b
            .user(
                "GET",
                &format!("/v1/claims/{}/logs?tail=1", rec.name),
                &token,
                &[],
                serde_json::Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{text}");
        assert!(text.contains(PRINTED), "the owner gets the output: {text}");
        // The end line is written by the streaming task: give it a moment.
        let mut logs = String::new();
        for _ in 0..50 {
            logs = captured();
            if logs.contains("workload output read ended") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let start = logs
            .lines()
            .find(|l| l.contains("workload output read") && !l.contains("ended"))
            .expect("the line before the first byte");
        // The needles are never printed: a failure names the line, which carries no secret.
        for needle in [&rec.uid.to_string(), "alice", &rec.name, "tail=Some(1)"] {
            assert!(start.contains(needle), "a field is missing from {start}");
        }
        let end = logs
            .lines()
            .find(|l| l.contains("workload output read ended"))
            .expect("the line at the end");
        for needle in [
            &rec.uid.to_string(),
            "alice",
            "records_sent=1",
            "bytes_sent=",
            "duration_ms=",
        ] {
            assert!(end.contains(needle), "a field is missing from {end}");
        }
        assert!(
            !logs.contains(PRINTED) && !logs.contains("s3cret"),
            "no byte of the output reaches a log line"
        );
        assert!(!logs.contains(token.as_str()), "a token reached a log line");
        // A refusal: another subject, one warn line with the reason.
        let other = b.token("mallory", &[]);
        let (status, _, _) = b
            .user(
                "GET",
                &format!("/v1/claims/{}/logs", rec.name),
                &other,
                &[],
                serde_json::Value::Null,
            )
            .await;
        // ADR-0116: answered as no such sandbox; the log line says it was another subject.
        assert_eq!(status, StatusCode::NOT_FOUND);
        let logs = captured();
        let refused = logs
            .lines()
            .find(|l| l.contains("workload output read refused"))
            .map(str::to_owned)
            .expect("a refusal line");
        assert!(
            refused.contains("WARN") && refused.contains("reason=not_found"),
            "{refused}"
        );
        assert!(logs.contains("it belongs to another subject") && !logs.contains(other.as_str()));
    }

    /// ADR-0045 decision 9: a read sends every stored record and then the end line, however
    /// many there are. The lines go down a bounded channel; a full channel is a reader that
    /// has not caught up, never a reader that left.
    #[tokio::test]
    async fn a_read_of_more_lines_than_the_channel_holds_sends_them_all_and_the_end_line() {
        const RECORDS: u64 = 40;
        let b = broker_with_logs(
            Namespaces::Single("sandboxes".into()),
            true,
            Some(LogLimits {
                max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
            }),
        )
        .await;
        let mut rec = claim(&[], None);
        rec.subject = Subject {
            issuer: b.idp.issuer.clone(),
            id: "alice".into(),
            display: None,
        };
        rec.workload.logs = true;
        let rec = stored(&b.st, rec).await;
        let batch = LogBatch {
            records: (1..=RECORDS)
                .map(|seq| mediatore_proto::LogRecord {
                    seq,
                    stream: mediatore_proto::LogStream::Stdout,
                    ts: Timestamp::now(),
                    text: format!("output line {seq}"),
                    partial: false,
                    source: mediatore_proto::LogSource::Workload,
                })
                .collect(),
            ..LogBatch::default()
        };
        b.st.store
            .append_logs(&rec, &batch, &b.st.logs.unwrap())
            .await
            .unwrap();
        let token = b.token("alice", &[]);
        let (status, _, text) = b
            .user(
                "GET",
                &format!("/v1/claims/{}/logs", rec.name),
                &token,
                &[],
                serde_json::Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let lines: Vec<serde_json::Value> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("every line is JSON"))
            .collect();
        let seqs: Vec<u64> = lines
            .iter()
            .filter_map(|l| l.get("seq").and_then(serde_json::Value::as_u64))
            .collect();
        assert_eq!(
            seqs,
            (1..=RECORDS).collect::<Vec<u64>>(),
            "every stored record is sent, in order"
        );
        let last = lines.last().expect("at least the end line");
        assert_eq!(
            last.get("end").and_then(serde_json::Value::as_bool),
            Some(true),
            "the stream ends with its end line"
        );
        assert_eq!(
            lines.len(),
            seqs.len() + 2,
            "the header, the records and the end line"
        );
    }

    #[tokio::test]
    async fn a_create_logs_subject_namespace_and_decision_and_never_a_token() {
        capture_logs();
        let b = broker(tenant_map(), false).await;
        let ok = b.token("alice", &[TEAM_A, "SOME_OTHER_GROUP"]);
        created(&b.create(&ok, Some("team-a")).await);
        let line_for = |decision: &str| {
            captured()
                .lines()
                .find(|l| l.contains("namespace decision") && l.contains(decision))
                .map(str::to_owned)
        };
        let allowed = line_for("allowed").expect("an allowed line");
        for needle in ["alice", "team-a", &b.idp.issuer, TEAM_A] {
            assert!(allowed.contains(needle), "{needle} in {allowed}");
        }
        assert!(!allowed.contains("SOME_OTHER_GROUP"), "{allowed}");

        let denied_token = b.token("mallory", &["SOME_OTHER_GROUP"]);
        assert_eq!(
            b.create(&denied_token, Some("infra")).await.0,
            StatusCode::FORBIDDEN
        );
        let omitted = b.token("mallory", &[]);
        assert_eq!(b.create(&omitted, None).await.0, StatusCode::BAD_REQUEST);
        let logs = captured();
        let denied = line_for("denied").expect("a denied line");
        for needle in ["mallory", "infra"] {
            assert!(denied.contains(needle), "{needle} in {denied}");
        }
        assert!(
            logs.contains("omitted"),
            "an omitted namespace is logged as omitted"
        );
        assert!(
            !logs.contains("SOME_OTHER_GROUP"),
            "the caller's groups are not logged"
        );
        for token in [&ok, &denied_token, &omitted] {
            assert!(!logs.contains(token.as_str()), "a token reached a log line");
        }
    }

    // ----- ADR-0057: compare-and-set callers, the slot, the sealed expiry -----

    // ----- ADR-0054: which policies a namespace may name ----------------------------------------------------------

    mod policy_sources {
        use super::*;
        use mediatore_claims::policy::{BundleCache, EgressMode, PolicySources};

        /// A host only the bundle's direct `egress[]` names.
        const POLICY_DIRECT: &str = "repo.home.example:443";
        /// The namespace the testkit's conformance policy is signed for.
        const POLICY_NS: &str = "conformance";
        /// The conformance policy's name.
        const POLICY: &str = "agent";

        /// What the gateway is answered for `rec` (`GET /v1/gateway/claims/{uid}`): its tunnels.
        async fn tunnels(st: &Shared, rec: &ClaimRecord) -> Vec<String> {
            let (status, body, _) = call(
                st,
                "GET",
                &format!("/v1/gateway/claims/{}", rec.uid),
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "the gateway's ask is answered");
            let answer: mediatore_proto::ClaimEgress = serde_json::from_value(body).unwrap();
            answer.egress.iter().map(ToString::to_string).collect()
        }

        /// A broker whose bundle (signed for `conformance`) holds [`POLICY_DIRECT`], with a stored
        /// record in `sandboxes` carrying that policy's uid, under `sources`.
        async fn serving(mode: EgressMode, sources: PolicySources) -> (Shared, ClaimRecord) {
            let (pe, uid) = bundle_shaped(&["internal-git"], Some(&[POLICY_DIRECT]), mode).await;
            let mut st = base_state();
            st.policy_egress = Some(PolicyEgress { sources, ..pe });
            let st: Shared = Arc::new(st);
            let mut rec = claim(&[], None);
            rec.policy_uid = Some(uid);
            let rec = stored(&st, rec).await;
            (st, rec)
        }

        #[tokio::test]
        async fn a_record_holding_a_uid_from_outside_its_sources_gets_the_audience_endpoints_only()
        {
            capture_logs();
            // The record is in `sandboxes`, its uid is a policy of `conformance`, and nothing says
            // `sandboxes` draws from there: what the fallback of ADR-0026 wrote before ADR-0054.
            let (st, rec) = serving(EgressMode::Enforce, PolicySources::default()).await;
            assert_eq!(
                tunnels(&st, &rec).await,
                Vec::<String>::new(),
                "no audience, and nothing from the bundle"
            );
            assert_eq!(
                egress_of(&st, &rec),
                Vec::<Endpoint>::new(),
                "the guest's list is the same"
            );
            let logs = captured();
            let line = logs
                .lines()
                .find(|l| l.contains("outside its namespace's policy sources"))
                .expect("the warn line of decision 6");
            assert!(line.contains("WARN"), "a warning");
            assert!(
                line.contains("sandbox_namespace=sandboxes")
                    && line.contains(&format!("policy_namespace={POLICY_NS}")),
                "the line names the two namespaces"
            );
            assert!(
                line.contains("claim_uid=") && line.contains("policy_uid="),
                "and the claim and the policy"
            );
            // A record in the policy's own namespace needs no entry.
            let mut own = claim(&[], None);
            own.namespace = POLICY_NS.into();
            own.policy_uid.clone_from(&rec.policy_uid);
            let own = stored(&st, own).await;
            assert_eq!(tunnels(&st, &own).await, [POLICY_DIRECT]);
        }

        #[tokio::test]
        async fn a_direct_entry_signed_hybrid_only_is_a_hybrid_only_route_withheld_from_an_old_guest()
         {
            use mediatore_proto::tls::KeyExchange;
            // ADR-0089 decision 4: the entry's signed `keyExchange` is its direct route's; the
            // gateway's list is unchanged.
            let (pe, uid) = bundle_shaped_kx(
                &["internal-git"],
                Some(&[(POLICY_DIRECT, true)]),
                EgressMode::Enforce,
            )
            .await;
            let mut st = base_state();
            st.policy_egress = Some(PolicyEgress {
                sources: sandboxes_draw_from(POLICY_NS),
                ..pe
            });
            let st: Shared = Arc::new(st);
            let mut rec = claim(&[], None);
            rec.policy_uid = Some(uid);
            let rec = stored(&st, rec).await;
            assert_eq!(tunnels(&st, &rec).await, [POLICY_DIRECT]);
            let (egress, routes) = handed(&st, &rec);
            let direct: Endpoint = POLICY_DIRECT.parse().unwrap();
            let route = routes
                .iter()
                .find(|r| r.endpoint == direct)
                .expect("the direct route");
            assert_eq!(route.audience, None);
            assert_eq!(route.key_exchange, KeyExchange::HybridOnly);
            // Decision 5: ADR-0088 withholds it, and its endpoint, from a guest that does not
            // declare `key_exchange`, as it does a file audience's.
            let (egress, routes) = withhold_undeclared(&rec, &HeaderMap::new(), egress, routes);
            assert!(routes.iter().all(|r| r.endpoint != direct), "{routes:?}");
            assert!(!egress.contains(&direct), "{egress:?}");
            // Unset, the same entry is `hybrid-first`.
            let (pe, uid) = bundle_shaped_kx(
                &["internal-git"],
                Some(&[(POLICY_DIRECT, false)]),
                EgressMode::Enforce,
            )
            .await;
            let mut st = base_state();
            st.policy_egress = Some(PolicyEgress {
                sources: sandboxes_draw_from(POLICY_NS),
                ..pe
            });
            let st: Shared = Arc::new(st);
            let mut rec = claim(&[], None);
            rec.policy_uid = Some(uid);
            let rec = stored(&st, rec).await;
            let (_, routes) = handed(&st, &rec);
            let route = routes.iter().find(|r| r.endpoint == direct).unwrap();
            assert_eq!(route.key_exchange, KeyExchange::HybridFirst);
        }

        #[tokio::test]
        async fn a_mapped_policy_namespace_serves_its_direct_egress_under_enforce() {
            let (st, rec) = serving(EgressMode::Enforce, sandboxes_draw_from(POLICY_NS)).await;
            assert_eq!(tunnels(&st, &rec).await, [POLICY_DIRECT]);
            // An entry is the whole of the sources: one naming another namespace serves nothing,
            // even though `conformance` is watched.
            let (st, rec) = serving(EgressMode::Enforce, sandboxes_draw_from("team-b")).await;
            assert_eq!(tunnels(&st, &rec).await, Vec::<String>::new());
            // Shadow serves no direct egress whatever the mapping (ADR-0030).
            let (st, rec) = serving(EgressMode::Shadow, sandboxes_draw_from(POLICY_NS)).await;
            assert_eq!(tunnels(&st, &rec).await, Vec::<String>::new());
        }

        #[tokio::test]
        async fn removing_a_source_withdraws_the_direct_egress_on_the_next_ask() {
            // One store, one record, one cache; the broker as it ran with the entry, then as it
            // runs after the operator removed it.
            let (with_entry, rec) =
                serving(EgressMode::Enforce, sandboxes_draw_from(POLICY_NS)).await;
            assert_eq!(tunnels(&with_entry, &rec).await, [POLICY_DIRECT]);
            let pe = with_entry.policy_egress.clone().expect("a policy section");
            let mut restarted = base_state();
            restarted.store = with_entry.store.clone();
            restarted.policy_egress = Some(PolicyEgress {
                follow: mediatore_claims::policy::EgressMode::Shadow,
                sources: PolicySources::default(),
                audiences: mediatore_claims::policy::EgressMode::Shadow,
                ..pe
            });
            let restarted: Shared = Arc::new(restarted);
            assert_eq!(
                tunnels(&restarted, &rec).await,
                Vec::<String>::new(),
                "a running sandbox loses the reach on the gateway's next ask"
            );
        }

        #[tokio::test]
        async fn a_placed_audience_is_refused_when_the_bundle_is_outside_the_records_sources() {
            let gw = gateway_peer();
            // The bundle lists the audience; only the sources differ between the two brokers.
            for (sources, expected) in [
                (sandboxes_draw_from(POLICY_NS), StatusCode::OK),
                (PolicySources::default(), StatusCode::FORBIDDEN),
            ] {
                let (pe, uid) = bundle_for(&["internal-git"], EgressMode::Enforce).await;
                let mut st = placed_internal_git(placed_state());
                st.policy_egress = Some(PolicyEgress { sources, ..pe });
                let st: Shared = Arc::new(st);
                let mut rec = claim(&["internal-git"], None);
                rec.policy_uid = Some(uid);
                let rec = stored(&st, rec).await;
                let (status, body, text) = ask(&st, rec.uid, Some(&gw), "internal-git").await;
                assert_eq!(status, expected);
                if expected == StatusCode::FORBIDDEN {
                    assert_eq!(code(&body), "forbidden");
                    assert!(!text.contains(SECRET_VALUE), "no credential in a refusal");
                    assert!(
                        !text.contains(POLICY_NS),
                        "the refusal names no other namespace"
                    );
                }
            }
        }

        /// A front door over `namespaces` with the conformance bundle read from `conformance`.
        async fn policed_broker(
            namespaces: Namespaces,
            mode: EgressMode,
            sources: PolicySources,
        ) -> Broker {
            let (pe, _) = bundle_for(&["internal-git"], mode).await;
            with_policy(
                broker(namespaces, false).await,
                PolicyEgress { sources, ..pe },
            )
        }

        fn with_policy(mut b: Broker, pe: PolicyEgress) -> Broker {
            Arc::get_mut(&mut b.st)
                .expect("the state is not shared yet")
                .policy_egress = Some(pe);
            b
        }

        /// A create in `namespace` naming `policy`.
        async fn create_naming(
            b: &Broker,
            token: &str,
            namespace: &str,
            policy: &str,
        ) -> (StatusCode, serde_json::Value, String) {
            let mut body = request(Some(namespace));
            body["policy_ref"] = serde_json::Value::String(policy.to_owned());
            b.user("POST", "/v1/claims", token, &[], body).await
        }

        #[tokio::test]
        async fn under_enforce_a_claim_naming_a_policy_outside_its_sources_is_400_and_parks_nothing()
         {
            capture_logs();
            let b =
                policed_broker(tenant_map(), EgressMode::Enforce, PolicySources::default()).await;
            let token = b.token("octocat", &[TEAM_A]);
            let (status, body, _) = create_naming(&b, &token, "team-a", POLICY).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(code(&body), "policy_not_resolved");
            // The one sentence, the reconciler's `status.reason` after its code.
            let detail = body["detail"].as_str().unwrap_or_default();
            assert_eq!(
                detail,
                "no verified bundle for policy agent in the namespaces team-a draws its policies from"
            );
            assert_eq!(
                detail,
                mediatore_claims::policy::not_resolved(POLICY, "team-a")
            );
            assert_eq!(
                b.front.all().len(),
                0,
                "no sandbox is created, so nothing is parked under one"
            );
            // Where the name is held is the operator's to read, in the broker's log.
            let logs = captured();
            let line = logs
                .lines()
                .find(|l| l.contains("claim refused: the policy named does not resolve"))
                .expect("the operator's line");
            assert!(line.contains(&format!("held_outside={POLICY_NS}")));
            // A policy the namespace does draw from is admitted by the same door.
            let b = policed_broker(
                tenant_map(),
                EgressMode::Enforce,
                PolicySources::new(BTreeMap::from([(
                    "team-a".to_owned(),
                    vec![POLICY_NS.to_owned()],
                )])),
            )
            .await;
            let token = b.token("octocat", &[TEAM_A]);
            let made = create_naming(&b, &token, "team-a", POLICY).await;
            assert_eq!(made.0, StatusCode::CREATED);
            let all = b.front.all();
            assert_eq!(all.len(), 1);
            assert_eq!(
                all[0].spec.policy_ref.as_ref().map(|p| p.name.as_str()),
                Some(POLICY)
            );
            // A request naming no policy is not this check's business.
            assert_eq!(
                b.create(&token, Some("team-a")).await.0,
                StatusCode::CREATED
            );
        }

        #[tokio::test]
        async fn the_400_names_no_other_namespace() {
            // Elsewhere: `agent` is a verified policy of `conformance`. Nowhere: no bundle at all.
            let elsewhere =
                policed_broker(tenant_map(), EgressMode::Enforce, PolicySources::default()).await;
            let nowhere = with_policy(
                broker(tenant_map(), false).await,
                PolicyEgress {
                    eligibility: mediatore_claims::eligibility::EligibilityMode::Off,
                    follow: mediatore_claims::policy::EgressMode::Shadow,
                    bundles: Arc::new(BundleCache::watching(vec![POLICY_NS.to_owned()])),
                    mode: EgressMode::Enforce,
                    sources: PolicySources::default(),
                    audiences: mediatore_claims::policy::EgressMode::Shadow,
                },
            );
            let mut answers = Vec::new();
            for b in [&elsewhere, &nowhere] {
                let token = b.token("octocat", &[TEAM_A]);
                let (status, _, text) = create_naming(b, &token, "team-a", POLICY).await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert!(
                    !text.contains(POLICY_NS) && !text.contains("infra"),
                    "no namespace but the requester's own"
                );
                answers.push(text);
            }
            assert_eq!(
                answers[0], answers[1],
                "a policy elsewhere and a policy nowhere are told apart by nobody outside"
            );
        }

        #[tokio::test]
        async fn a_replica_that_has_not_read_the_sources_does_not_guess_at_the_front_door() {
            // `team-a` is watched and its first list has not completed here: neither a 400 nor
            // a verdict; the sandbox is created and the reconciler holds it.
            let b = with_policy(
                broker(tenant_map(), false).await,
                PolicyEgress {
                    eligibility: mediatore_claims::eligibility::EligibilityMode::Off,
                    follow: mediatore_claims::policy::EgressMode::Shadow,
                    bundles: Arc::new(BundleCache::watching(vec!["team-a".to_owned()])),
                    mode: EgressMode::Enforce,
                    sources: PolicySources::default(),
                    audiences: mediatore_claims::policy::EgressMode::Shadow,
                },
            );
            let token = b.token("octocat", &[TEAM_A]);
            let made = create_naming(&b, &token, "team-a", POLICY).await;
            assert_eq!(made.0, StatusCode::CREATED);
            assert_eq!(b.front.all().len(), 1);
        }

        #[tokio::test]
        async fn under_shadow_nothing_is_refused_and_the_log_says_what_enforce_would_refuse() {
            capture_logs();
            // At the front door: created, with the line an operator reads before switching.
            let b =
                policed_broker(tenant_map(), EgressMode::Shadow, PolicySources::default()).await;
            let token = b.token("octocat", &[TEAM_A]);
            let made = create_naming(&b, &token, "team-a", POLICY).await;
            assert_eq!(made.0, StatusCode::CREATED);
            assert_eq!(b.front.all().len(), 1);
            let logs = captured();
            let line = logs
                .lines()
                .find(|l| l.contains("enforce would refuse this claim"))
                .expect("the shadow line of the front door");
            assert!(line.contains("namespace=team-a") && line.contains("policy=agent"));
            assert!(line.contains(&format!("held_outside={POLICY_NS}")));
            // At the gateway: a placed credential under a bundle outside the record's sources is
            // issued, and both gaps are logged.
            capture_logs();
            let (pe, uid) = bundle_for(&["internal-git"], EgressMode::Shadow).await;
            let mut st = placed_internal_git(placed_state());
            st.policy_egress = Some(PolicyEgress {
                follow: mediatore_claims::policy::EgressMode::Shadow,
                sources: PolicySources::default(),
                audiences: mediatore_claims::policy::EgressMode::Shadow,
                ..pe
            });
            let st: Shared = Arc::new(st);
            let mut rec = claim(&["internal-git"], None);
            rec.policy_uid = Some(uid);
            let rec = stored(&st, rec).await;
            assert_eq!(
                ask(&st, rec.uid, Some(&gateway_peer()), "internal-git")
                    .await
                    .0,
                StatusCode::OK,
                "shadow refuses nothing"
            );
            let logs = captured();
            assert!(logs.contains("outside its namespace's policy sources"));
            assert!(logs.contains("the bundle would not admit this audience"));
        }
    }

    // ----- ADR-0066: eligibility by group, built in shadow only --------------------------------------------------

    mod eligibility_shadow {
        use super::*;
        use mediatore_claims::eligibility::EligibilityMode;
        use mediatore_claims::policy::{EgressMode, PolicySources};

        /// The conformance policy's name.
        const POLICY: &str = "agent";
        /// The message of the eligibility line.
        const LINE: &str = mediatore_claims::eligibility::LINE;

        /// The conformance policy signed for `conformance` as schema v4 listing `groups` (or v3
        /// when `None`), admitted, with `sandboxes` and `team-a` drawing from `conformance`.
        async fn policy(groups: Option<&[&str]>, eligibility: EligibilityMode) -> PolicyEgress {
            let now = Timestamp::now();
            let content = mediatore_testkit::policy::fresh_bundle(now, 1)
                .payload
                .content;
            let signed = match groups {
                Some(g) => mediatore_testkit::policy::signed_bundle_v4(now, 2, content, g),
                None => mediatore_testkit::policy::signed_bundle(now, 2, content),
            };
            let namespace = signed.payload.content.policy.namespace.clone();
            let reflector = mediatore_claims::policy::BundleReflector::new(
                mediatore_store::MemoryStore::shared(),
                signed.keys.into(),
                vec![namespace.clone()],
            );
            let cm = mediatore_testkit::policy::bundle_configmap(
                &namespace,
                "agent-bundle",
                &signed.envelope,
            );
            let outcome = reflector.applied_at(&cm, now).await;
            assert!(
                matches!(outcome, mediatore_claims::policy::Outcome::Admitted { .. }),
                "{outcome:?}"
            );
            reflector.resynced(
                &namespace,
                &std::collections::HashSet::from(["agent-bundle".to_owned()]),
            );
            PolicyEgress {
                bundles: reflector.cache(),
                mode: EgressMode::Shadow,
                audiences: EgressMode::Shadow,
                follow: EgressMode::Shadow,
                sources: PolicySources::new(BTreeMap::from([
                    ("sandboxes".to_owned(), vec![namespace.clone()]),
                    ("team-a".to_owned(), vec![namespace]),
                ])),
                eligibility,
            }
        }

        fn with(mut b: Broker, pe: PolicyEgress) -> Broker {
            Arc::get_mut(&mut b.st)
                .expect("the state is not shared yet")
                .policy_egress = Some(pe);
            b
        }

        /// A create body naming `policy` with `ttl` in `namespace`.
        fn body(namespace: Option<&str>, policy: Option<&str>, ttl: u32) -> serde_json::Value {
            let mut body = request(namespace);
            if let Some(p) = policy {
                body["policy_ref"] = p.into();
            }
            body["ttl_seconds"] = ttl.into();
            body
        }

        /// The whole answer to one create: status, every header, every byte of the body.
        async fn answer(
            b: &Broker,
            token: &str,
            body: &serde_json::Value,
        ) -> (StatusCode, HeaderMap, Vec<u8>) {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/claims")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(body.to_string()))
                .unwrap();
            let resp = user_router(b.st.clone()).oneshot(req).await.unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec();
            (status, headers, bytes)
        }

        /// The body with the values the broker draws fresh for each claim (the name and the
        /// UIDs) put back to one spelling: the only bytes two creates may differ in.
        fn drawn_fresh(body: &[u8]) -> String {
            let mut text = String::from_utf8(body.to_vec()).unwrap();
            let v: serde_json::Value = serde_json::from_slice(body).unwrap();
            for key in ["name", "uid", "sandbox_uid"] {
                if let Some(fresh) = v[key].as_str() {
                    text = text.replace(fresh, &"x".repeat(fresh.len()));
                }
            }
            text
        }

        fn decision_lines() -> Vec<String> {
            captured()
                .lines()
                .filter(|l| l.contains(LINE))
                .map(str::to_owned)
                .collect()
        }

        #[tokio::test]
        async fn the_answer_is_byte_identical_with_the_check_judging_not_eligible_and_with_it_off()
        {
            capture_logs();
            let single = || Namespaces::Single("sandboxes".into());
            let judged = with(
                broker(single(), false).await,
                policy(Some(&["team-a"]), EligibilityMode::Shadow).await,
            );
            let absent = with(
                broker(single(), false).await,
                policy(Some(&["team-a"]), EligibilityMode::Off).await,
            );
            let mut answers = Vec::new();
            // A claim that is created, and one refused after the check ran (`ttl_seconds: 0`).
            for (req, created) in [
                (body(None, Some(POLICY), 600), true),
                (body(None, Some(POLICY), 0), false),
            ] {
                let a = answer(&judged, &judged.token("mallory", &["team-b"]), &req).await;
                let b = answer(&absent, &absent.token("mallory", &["team-b"]), &req).await;
                assert_eq!(a.0, b.0, "status");
                assert_eq!(a.1, b.1, "every header");
                if created {
                    assert_eq!(a.0, StatusCode::CREATED, "not eligible, and created");
                    assert_eq!(drawn_fresh(&a.2), drawn_fresh(&b.2), "the body");
                    assert_eq!(a.2.len(), b.2.len());
                } else {
                    assert_eq!(a.0, StatusCode::BAD_REQUEST);
                    assert_eq!(a.2, b.2, "the body, byte for byte");
                }
                answers.push((a, b));
            }
            // The check judged both requests, and the broker with it off wrote nothing.
            let lines = decision_lines();
            assert_eq!(lines.len(), 2, "{lines:#?}");
            for line in &lines {
                assert!(
                    line.contains("eligibility=\"not_eligible\"") && line.contains("code=P015"),
                    "{line}"
                );
            }
            // And the same was created on each side: one sandbox, nothing more.
            assert_eq!(judged.front.all().len(), 1);
            assert_eq!(absent.front.all().len(), 1);
        }

        #[tokio::test]
        async fn each_create_is_one_line_with_its_verdict_and_never_a_token_or_the_callers_groups()
        {
            capture_logs();
            let b = with(
                broker(Namespaces::Single("sandboxes".into()), false).await,
                policy(Some(&["team-a", "team-z"]), EligibilityMode::Shadow).await,
            );
            let eligible = b.token("alice", &["CALLER-GROUP-CANARY", "team-a"]);
            let outside = b.token("mallory", &["CALLER-GROUP-CANARY"]);
            for (token, policy) in [
                (&eligible, Some(POLICY)),
                (&outside, Some(POLICY)),
                (&eligible, None),
                (&eligible, Some("no-such-policy")),
            ] {
                let (status, _, text) = b
                    .user("POST", "/v1/claims", token, &[], body(None, policy, 600))
                    .await;
                assert_eq!(
                    status,
                    StatusCode::CREATED,
                    "shadow refuses nothing: {text}"
                );
            }
            let lines = decision_lines();
            assert_eq!(lines.len(), 4, "{lines:#?}");
            let want = [
                ("eligibility=\"eligible\"", "matched_group=\"team-a\""),
                ("eligibility=\"not_eligible\"", "code=P015"),
                ("eligibility=\"not_judged\"", "reason=\"no_policy_ref\""),
                (
                    "eligibility=\"not_judged\"",
                    "reason=\"policy_not_resolved\"",
                ),
            ];
            for (line, (verdict, detail)) in lines.iter().zip(want) {
                assert!(line.contains(verdict) && line.contains(detail), "{line}");
                assert!(line.contains(&format!("issuer={}", b.idp.issuer)), "{line}");
                assert!(line.contains("path=\"front_door\""), "{line}");
                assert!(!line.contains("CALLER-GROUP-CANARY"), "{line}");
                assert!(!line.contains("team-z"), "the policy's list: {line}");
            }
            assert!(lines[0].contains("subject=alice") && lines[1].contains("subject=mallory"));
            assert!(lines[0].contains("policy_groups=Some(2)"), "{}", lines[0]);
            let logs = captured();
            for token in [&eligible, &outside] {
                assert!(!logs.contains(token.as_str()), "a token reached a log line");
            }
        }

        // A v3 bundle never reaches the judgment since the notaio v0.10.0 pin: it is refused at
        // admission and its policy does not resolve (e2e
        // `a_v3_bundle_is_refused_so_its_policy_is_not_judged_and_off_writes_nothing`).
        #[tokio::test]
        async fn off_writes_nothing() {
            capture_logs();
            let off = with(
                broker(Namespaces::Single("sandboxes".into()), false).await,
                policy(Some(&["team-a"]), EligibilityMode::Off).await,
            );
            let token = off.token("alice", &["team-a"]);
            created(
                &off.user(
                    "POST",
                    "/v1/claims",
                    &token,
                    &[],
                    body(None, Some(POLICY), 600),
                )
                .await,
            );
            assert_eq!(decision_lines(), Vec::<String>::new(), "off writes nothing");
        }

        #[tokio::test]
        async fn two_prefixed_issuers_are_read_in_their_own_spelling_and_the_line_names_the_issuer()
        {
            capture_logs();
            // Both issuers qualify minted tokens (`dex:`, `gh:`); neither prefix is in the
            // groups the broker decides on (ADR-0073 decision 4). The entry lists both issuers,
            // so the bundle's names are read from each (ADR-0074 decision 4).
            let both = Namespaces::Map(BTreeMap::from([(
                "team-a".to_owned(),
                grant(&["sandbox-users"], &[FIXTURE_ISSUER, SECOND_ISSUER]),
            )]));
            let (mut b, second) = with_second_issuer(broker(both, false).await).await;
            {
                let st = Arc::get_mut(&mut b.st).expect("the state is not shared yet");
                let issuer = |url: &str, prefix: &str| IssuerConfig {
                    key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
                    url: url.to_owned(),
                    backend: Backend::Sts,
                    client_id: "mediatore".into(),
                    subject_claim: "preferred_username".into(),
                    required_group: None,
                    required_groups: None,
                    allow_any_authenticated: true,
                    session: None,
                    ca_file: None,
                    entra: None,
                    groups_claim: None,
                    subject_prefix: Some(prefix.to_owned()),
                    subject_qualifier: None,
                    single_account_system: false,
                    authorized_parties: None,
                    allow_any_authorized_party: false,
                };
                st.validator = Validator::new(vec![
                    issuer(&b.idp.issuer, "dex:"),
                    issuer(&second.issuer, "gh:"),
                ]);
            }
            let b = with(
                b,
                policy(Some(&["dex:platform", "platform"]), EligibilityMode::Shadow).await,
            );
            let at_second = second.token(serde_json::json!({
                "aud": "mediatore",
                "sub": "bob",
                "preferred_username": "bob",
                "groups": ["sandbox-users", "platform"],
            }));
            for token in [b.token("alice", &["sandbox-users", "platform"]), at_second] {
                created(
                    &b.user(
                        "POST",
                        "/v1/claims",
                        &token,
                        &[],
                        body(Some("team-a"), Some(POLICY), 600),
                    )
                    .await,
                );
            }
            let lines = decision_lines();
            assert_eq!(lines.len(), 2, "{lines:#?}");
            // The bare name matched, never the qualified twin, at either issuer.
            for (line, issuer, subject) in [
                (&lines[0], &b.idp.issuer, "alice"),
                (&lines[1], &second.issuer, "bob"),
            ] {
                assert!(line.contains("matched_group=\"platform\""), "{line}");
                assert!(line.contains(&format!("issuer={issuer}")), "{line}");
                assert!(line.contains(&format!("subject={subject}")), "{line}");
                assert!(line.contains("namespace=team-a"), "{line}");
            }
            // A bundle listing only the qualified spelling admits neither.
            capture_logs();
            let only_qualified = with(
                broker(Namespaces::Single("sandboxes".into()), false).await,
                policy(Some(&["dex:platform"]), EligibilityMode::Shadow).await,
            );
            let token = only_qualified.token("alice", &["platform"]);
            created(
                &only_qualified
                    .user(
                        "POST",
                        "/v1/claims",
                        &token,
                        &[],
                        body(None, Some(POLICY), 600),
                    )
                    .await,
            );
            let lines = decision_lines();
            assert!(
                lines.len() == 1 && lines[0].contains("eligibility=\"not_eligible\""),
                "{lines:#?}"
            );
        }
    }

    /// A store whose records are contended: every `update_claim` meets `on_update`, and
    /// everything else is the in-memory store's.
    mod contended {
        use super::*;
        use mediatore_store::{LogAppend, LogChunk, LogStore, MemoryStore, PolicyFloor};

        /// What a contended record does to an update (ADR-0057 decision 5).
        #[derive(Clone, Copy)]
        pub(super) enum OnUpdate {
            /// Every update loses to another write.
            Conflict,
            /// A release lands first, and the update is then refused.
            Release,
            /// As `Conflict`, and the subject blocks cannot be read (ADR-0099 decision 4).
            BlocksUnreadable,
        }

        pub(super) struct Contended {
            pub(super) inner: Arc<MemoryStore>,
            pub(super) on_update: OnUpdate,
        }

        #[async_trait::async_trait]
        impl LogStore for Contended {
            async fn append_logs(
                &self,
                rec: &ClaimRecord,
                batch: &LogBatch,
                limits: &LogLimits,
            ) -> Result<LogAppend, StoreError> {
                self.inner.append_logs(rec, batch, limits).await
            }
            async fn read_logs(
                &self,
                claim_uid: Uuid,
                since: Option<u64>,
            ) -> Result<LogChunk, StoreError> {
                self.inner.read_logs(claim_uid, since).await
            }
            async fn delete_logs(&self, claim_uid: Uuid) -> Result<(), StoreError> {
                self.inner.delete_logs(claim_uid).await
            }

            async fn logs_total_bytes(&self) -> Result<u64, StoreError> {
                self.inner.logs_total_bytes().await
            }
            async fn sweep_logs(&self, before: Timestamp) -> Result<usize, StoreError> {
                self.inner.sweep_logs(before).await
            }
        }

        #[async_trait::async_trait]
        impl ClaimStore for Contended {
            async fn put_claim(&self, rec: ClaimRecord) -> Result<(), StoreError> {
                self.inner.put_claim(rec).await
            }
            async fn get_claim(&self, uid: Uuid) -> Result<ClaimRecord, StoreError> {
                self.inner.get_claim(uid).await
            }
            async fn get_claim_by_name(
                &self,
                namespace: &str,
                name: &str,
            ) -> Result<ClaimRecord, StoreError> {
                self.inner.get_claim_by_name(namespace, name).await
            }
            async fn update_claim(&self, rec: ClaimRecord) -> Result<(), StoreError> {
                if let OnUpdate::Release = self.on_update {
                    self.inner.revoke_claim(rec.uid, Timestamp::now()).await?;
                }
                Err(StoreError::Conflict("contended".into()))
            }
            async fn revoke_claim(&self, uid: Uuid, at: Timestamp) -> Result<(), StoreError> {
                self.inner.revoke_claim(uid, at).await
            }
            async fn get_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError> {
                self.inner.get_claim_by_node(node_id).await
            }
            async fn last_claim_by_node(&self, node_id: &str) -> Result<ClaimRecord, StoreError> {
                self.inner.last_claim_by_node(node_id).await
            }
            async fn fold_trips(
                &self,
                claim_uid: Uuid,
                delta: &[mediatore_proto::trip::TripEntry],
                now: Timestamp,
            ) -> Result<(), StoreError> {
                self.inner.fold_trips(claim_uid, delta, now).await
            }
            async fn trips(
                &self,
                claim_uid: Uuid,
            ) -> Result<Option<mediatore_proto::trip::TripSummary>, StoreError> {
                self.inner.trips(claim_uid).await
            }
            async fn list_claims(&self) -> Result<Vec<ClaimRecord>, StoreError> {
                self.inner.list_claims().await
            }
            async fn put_node(&self, rec: NodeRecord) -> Result<(), StoreError> {
                self.inner.put_node(rec).await
            }
            async fn get_node(&self, ek_hash: &str) -> Result<NodeRecord, StoreError> {
                self.inner.get_node(ek_hash).await
            }
            async fn get_node_by_dmi(&self, dmi_uuid: Uuid) -> Result<NodeRecord, StoreError> {
                self.inner.get_node_by_dmi(dmi_uuid).await
            }
            async fn ban_node(&self, ek_hash: &str) -> Result<(), StoreError> {
                self.inner.ban_node(ek_hash).await
            }
            async fn list_nodes(&self) -> Result<Vec<NodeRecord>, StoreError> {
                self.inner.list_nodes().await
            }
            async fn delete_node(&self, ek_hash: &str) -> Result<(), StoreError> {
                self.inner.delete_node(ek_hash).await
            }
            async fn sweep(&self, before: Timestamp) -> Result<usize, StoreError> {
                self.inner.sweep(before).await
            }
            async fn put_session(&self, rec: SessionRecord) -> Result<(), StoreError> {
                self.inner.put_session(rec).await
            }
            async fn take_session(
                &self,
                sandbox_uid: Uuid,
            ) -> Result<Option<SessionRecord>, StoreError> {
                self.inner.take_session(sandbox_uid).await
            }
            async fn take_delegations(
                &self,
                sandbox_uid: Uuid,
            ) -> Result<Vec<SessionRecord>, StoreError> {
                self.inner.take_delegations(sandbox_uid).await
            }
            async fn delete_session(&self, sandbox_uid: Uuid) -> Result<(), StoreError> {
                self.inner.delete_session(sandbox_uid).await
            }
            async fn sweep_sessions(&self, before: Timestamp) -> Result<usize, StoreError> {
                self.inner.sweep_sessions(before).await
            }
            async fn get_policy_floor(
                &self,
                namespace: &str,
                name: &str,
            ) -> Result<Option<PolicyFloor>, StoreError> {
                self.inner.get_policy_floor(namespace, name).await
            }
            async fn advance_policy_floor(
                &self,
                held: Option<&PolicyFloor>,
                next: PolicyFloor,
            ) -> Result<(), StoreError> {
                self.inner.advance_policy_floor(held, next).await
            }
            async fn put_subject_block(
                &self,
                block: mediatore_store::SubjectBlock,
            ) -> Result<(), StoreError> {
                self.inner.put_subject_block(block).await
            }
            async fn get_subject_block(
                &self,
                issuer: &str,
                subject: &str,
            ) -> Result<Option<mediatore_store::SubjectBlock>, StoreError> {
                if let OnUpdate::BlocksUnreadable = self.on_update {
                    return Err(StoreError::Unavailable("the API server is away".into()));
                }
                self.inner.get_subject_block(issuer, subject).await
            }
            async fn list_subject_blocks(
                &self,
            ) -> Result<Vec<mediatore_store::SubjectBlock>, StoreError> {
                self.inner.list_subject_blocks().await
            }
            async fn lift_subject_block(
                &self,
                issuer: &str,
                subject: &str,
            ) -> Result<(), StoreError> {
                self.inner.lift_subject_block(issuer, subject).await
            }
            async fn ping(&self) -> Result<(), StoreError> {
                self.inner.ping().await
            }
        }
    }

    /// A broker over a contended store, with one registered node and its bound, live claim:
    /// the state, the store beneath it, the node's SPIFFE ID and the claim's record.
    async fn contended_broker(
        on_update: contended::OnUpdate,
    ) -> (
        Shared,
        Arc<mediatore_store::MemoryStore>,
        String,
        ClaimRecord,
    ) {
        let inner = mediatore_store::MemoryStore::shared();
        let mut st = placed_state();
        st.store = Arc::new(contended::Contended {
            inner: inner.clone(),
            on_update,
        });
        let st: Shared = Arc::new(st);
        let node = st.naming.node_id("ek1");
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let rec = stored(&st, claim(&["grafana"], Some(st.naming.agent_id("ek1")))).await;
        (st, inner, node, rec)
    }

    /// ADR-0092: a broker with one registered node, `ek`, and no claim bound to it. Each test
    /// names its own node: the registry of held requests is the process's.
    async fn broker_with_an_idle_node(ek: &str) -> (Shared, String) {
        let st: Shared = Arc::new(placed_state());
        st.store
            .put_node(NodeRecord {
                ek_hash: ek.into(),
                node_id: st.naming.agent_id(ek),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let node = st.naming.node_id(ek);
        (st, node)
    }

    /// `GET /v1/me` as `node`, asking the broker to hold the call for `wait` seconds.
    async fn held_me(
        st: &Shared,
        node: &str,
        wait: &str,
    ) -> (StatusCode, serde_json::Value, HeaderMap) {
        let (status, body, _, headers) = call_full(
            st,
            "GET",
            "/v1/me",
            Some(node),
            &[("prefer", wait)],
            serde_json::Value::Null,
        )
        .await;
        (status, body, headers)
    }

    fn applied(headers: &HeaderMap) -> Option<&str> {
        headers
            .get("preference-applied")
            .and_then(|v| v.to_str().ok())
    }

    #[tokio::test]
    async fn a_call_that_asks_for_no_hold_is_answered_at_once_as_ever() {
        let (st, node) = broker_with_an_idle_node("ek-hold-none").await;
        for headers in [&[][..], &[("prefer", "wait=0")], &[("prefer", "wait=soon")]] {
            let began = std::time::Instant::now();
            let (status, body, _, out) = call_full(
                &st,
                "GET",
                "/v1/me",
                Some(&node),
                headers,
                serde_json::Value::Null,
            )
            .await;
            assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "no_claim"));
            assert_eq!(applied(&out), None, "{headers:?}: nothing was held");
            assert!(began.elapsed() < std::time::Duration::from_millis(500));
        }
    }

    #[tokio::test]
    async fn a_held_call_with_no_claim_ends_in_the_same_404_and_says_it_was_held() {
        let (st, node) = broker_with_an_idle_node("ek-hold-timeout").await;
        let began = std::time::Instant::now();
        let (status, body, out) = held_me(&st, &node, "wait=1").await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "no_claim"));
        assert_eq!(applied(&out), Some("wait=1"));
        assert!(
            began.elapsed() >= std::time::Duration::from_secs(1),
            "held for the whole hold: {:?}",
            began.elapsed()
        );
    }

    #[tokio::test]
    async fn a_held_call_is_answered_the_moment_a_claim_is_bound_to_the_node() {
        let (st, node) = broker_with_an_idle_node("ek-hold-bind").await;
        let binder = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            stored(
                &binder,
                claim(&["grafana"], Some(binder.naming.agent_id("ek-hold-bind"))),
            )
            .await;
        });
        let began = std::time::Instant::now();
        // Asks for far more than the broker holds: the answer says how much it did.
        let (status, _, out) = held_me(&st, &node, "wait=999").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            applied(&out),
            Some("wait=25"),
            "the hold is bounded at 25 s"
        );
        assert!(
            began.elapsed() < std::time::Duration::from_secs(3),
            "answered at the bind, not at the hold's end: {:?}",
            began.elapsed()
        );
    }

    #[tokio::test]
    async fn a_node_holds_one_call_at_a_time() {
        let (st, node) = broker_with_an_idle_node("ek-hold-one").await;
        let first = {
            let (st, node) = (st.clone(), node.clone());
            tokio::spawn(async move { held_me(&st, &node, "wait=2").await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        // The second finds the first holding: answered at once, not held, and not marked as held.
        let began = std::time::Instant::now();
        let (status, body, out) = held_me(&st, &node, "wait=2").await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "no_claim"));
        assert_eq!(applied(&out), None);
        assert!(began.elapsed() < std::time::Duration::from_millis(500));
        let (status, _, out) = first.await.unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(applied(&out), Some("wait=2"));
        // The first one's end frees the node: a later call is held again.
        let (_, _, out) = held_me(&st, &node, "wait=1").await;
        assert_eq!(applied(&out), Some("wait=1"));
    }

    #[tokio::test]
    async fn nothing_is_held_for_a_caller_that_is_not_a_registered_node() {
        let (st, _) = broker_with_an_idle_node("ek-hold-auth").await;
        let stranger = st.naming.node_id("ek-never-registered");
        let began = std::time::Instant::now();
        let (status, _, out) = held_me(&st, &stranger, "wait=5").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "node not registered");
        assert_eq!(applied(&out), None);
        assert!(began.elapsed() < std::time::Duration::from_millis(500));
        // No peer identity at all: refused as it is without a hold.
        let (status, _, _, _) = call_full(
            &st,
            "GET",
            "/v1/me",
            None,
            &[("prefer", "wait=5")],
            serde_json::Value::Null,
        )
        .await;
        assert_ne!(status, StatusCode::OK);
        assert!(began.elapsed() < std::time::Duration::from_secs(1));
    }

    fn a_guest_report() -> serde_json::Value {
        serde_json::to_value(GuestReport {
            image_digest: format!("sha256:{}", "a".repeat(64)),
            sandbox_ruleset_sha256: "b".repeat(64),
            host_table: HostTable::NotLoaded,
            stages: vec![],
        })
        .unwrap()
    }

    #[tokio::test]
    async fn a_report_after_a_release_is_no_claim_and_writes_nothing() {
        // Released between the lookup of the node's claim and the write of the report.
        let (st, inner, node, rec) = contended_broker(contended::OnUpdate::Release).await;
        let (status, body, _) =
            call(&st, "POST", "/v1/me/report", Some(&node), a_guest_report()).await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::NOT_FOUND, "no_claim"),
            "what a node with no live claim is told"
        );
        let after = inner.get_claim(rec.uid).await.unwrap();
        let untouched = after.revoked_at.is_some() && after.report.is_none();
        assert!(untouched, "released, and no report was written");
        // Released before the report arrives: the same answer.
        let (status, body, _) =
            call(&st, "POST", "/v1/me/report", Some(&node), a_guest_report()).await;
        assert_eq!((status, code(&body)), (StatusCode::NOT_FOUND, "no_claim"));

        // A record too busy to take it: 503, nothing written, to be sent again.
        let (st, inner, node, rec) = contended_broker(contended::OnUpdate::Conflict).await;
        let (status, body, _) =
            call(&st, "POST", "/v1/me/report", Some(&node), a_guest_report()).await;
        assert_eq!(
            (status, code(&body)),
            (StatusCode::SERVICE_UNAVAILABLE, "record_busy")
        );
        let after = inner.get_claim(rec.uid).await.unwrap();
        let untouched = after.revoked_at.is_none() && after.report.is_none();
        assert!(
            untouched,
            "nothing was written, and the claim is still live"
        );
    }

    #[tokio::test]
    async fn an_exit_whose_record_write_conflicts_still_releases_the_claim() {
        let the_exit = || serde_json::json!({ "code": 0, "restarts": 0 });
        let (st, inner, node, rec) = contended_broker(contended::OnUpdate::Conflict).await;
        let (status, ..) = call(&st, "POST", "/v1/me/exit", Some(&node), the_exit()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let ended = inner.get_claim(rec.uid).await.unwrap();
        assert!(
            ended.revoked_at.is_some(),
            "the claim is released though its record never took the exit"
        );
        assert!(
            ended.exit.is_none(),
            "the exit is in the log line, not on the record"
        );

        // An exit that finds the claim released under it has nothing left to end: 204.
        let (st, inner, node, rec) = contended_broker(contended::OnUpdate::Release).await;
        let (status, ..) = call(&st, "POST", "/v1/me/exit", Some(&node), the_exit()).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let ended = inner.get_claim(rec.uid).await.unwrap();
        let released_once = ended.revoked_at.is_some() && ended.exit.is_none();
        assert!(released_once, "ended already; nothing was written over it");
    }

    /// A claim under `claude` whose delegation is sealed as the claim API seals one, with
    /// `inside` as the expiry in the envelope and `clear` as the one kept beside it.
    async fn delegated_claim(
        sealer: &dyn Sealer,
        inside: Option<Timestamp>,
        clear: Timestamp,
    ) -> ClaimRecord {
        let mut rec = claim(&["claude"], None);
        let plain = serde_json::to_vec(&DelegationPlain {
            token: Secret(SESSION_TOKEN.into()),
            refresh_token: None,
            expires_at: inside,
        })
        .unwrap();
        let envelope = sealer
            .seal_session(Slot::Delegation("claude"), rec.seal_binding(), &plain)
            .await
            .unwrap();
        rec.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope,
                expires_at: Some(clear),
            },
        );
        rec
    }

    #[tokio::test]
    async fn a_delegated_refresh_token_is_dropped_before_the_delegation_is_sealed() {
        let st = placed_state();
        let mut req: ClaimRequest =
            serde_json::from_value(request_for_pool(None, Some("pool-a"), None)).unwrap();
        req.audiences = vec!["claude".into()];
        req.delegations = vec![Delegation {
            audience: "claude".into(),
            token: Some(Secret(SESSION_TOKEN.into())),
            refresh_token: Some(Secret("refresh-material-placeholder".into())),
            expires_at: None,
            pending: false,
        }];
        let kept = delegations_for(&st, &req, "sandboxes").unwrap();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].refresh_token.is_none(), "dropped, never kept");
        assert_eq!(kept[0].token.as_ref().unwrap().0, SESSION_TOKEN);

        let sealer = mediatore_store::seal::LocalKeySealer::new([7; 32]);
        let binding = Uuid::new_v4();
        let until = Timestamp::now() + SignedDuration::from_hours(1);
        let envelope = seal_delegation(&sealer, binding, &kept[0], until)
            .await
            .unwrap();
        let plain = sealer
            .unseal_session(Slot::Delegation("claude"), binding, &envelope)
            .await
            .unwrap();
        let plain: DelegationPlain = serde_json::from_slice(&plain).unwrap();
        assert!(plain.refresh_token.is_none(), "nothing of it is sealed");
    }

    #[tokio::test]
    async fn a_delegation_presented_under_another_audience_of_its_sandbox_is_refused() {
        let mut st = placed_state();
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        st.sealer = Some(sealer.clone());
        let d = st.delegated["claude"].clone();
        let until = Timestamp::now() + SignedDuration::from_hours(1);
        let mut rec = delegated_claim(sealer.as_ref(), Some(until), until).await;
        let uid = rec.uid;
        let own = delegated_token(&st, &rec, &d, "claude".into(), uid, Placement::Gateway).await;
        assert!(own.is_ok(), "its own audience opens it");

        // The contents of `claude`'s Secret put where another audience's are read from.
        let moved = rec.delegations["claude"].clone();
        rec.delegations.insert("other".into(), moved);
        let other = delegated_token(&st, &rec, &d, "other".into(), uid, Placement::Gateway).await;
        let refused = other.is_err_and(|e| e.status == StatusCode::FORBIDDEN);
        assert!(
            refused,
            "another audience of the same sandbox does not open it"
        );

        // The issuer's session put where a delegation is read from.
        let session = sealer
            .seal_session(Slot::Issuer, rec.seal_binding(), b"refresh-token")
            .await
            .unwrap();
        rec.delegations.insert(
            "claude".into(),
            DelegatedSession {
                envelope: session,
                expires_at: Some(until),
            },
        );
        let as_session =
            delegated_token(&st, &rec, &d, "claude".into(), uid, Placement::Gateway).await;
        let refused = as_session.is_err_and(|e| e.status == StatusCode::FORBIDDEN);
        assert!(refused, "the issuer's session is no delegation");
    }

    #[tokio::test]
    async fn a_delegations_clear_expiry_moved_later_issues_nothing_past_the_sealed_one() {
        let mut st = placed_state();
        let sealer: Arc<dyn Sealer> = Arc::new(mediatore_store::seal::LocalKeySealer::new([7; 32]));
        st.sealer = Some(sealer.clone());
        let d = st.delegated["claude"].clone();
        // The clear expiry, on the Secret and the status, says an hour from now.
        let clear = Timestamp::now() + SignedDuration::from_hours(1);

        // Sealed with a minute left: the credential is bounded by that minute.
        let soon = Timestamp::now() + SignedDuration::from_mins(1);
        let rec = delegated_claim(sealer.as_ref(), Some(soon), clear).await;
        let issued =
            delegated_token(&st, &rec, &d, "claude".into(), rec.uid, Placement::Gateway).await;
        let bounded = issued.is_ok_and(|t| t.expires_at <= soon);
        assert!(bounded, "bounded by the sealed expiry, not the clear one");

        // Sealed expiry passed: nothing is issued, whatever the clear one says.
        let past = Timestamp::now() - SignedDuration::from_secs(5);
        let rec = delegated_claim(sealer.as_ref(), Some(past), clear).await;
        let issued =
            delegated_token(&st, &rec, &d, "claude".into(), rec.uid, Placement::Gateway).await;
        let refused = issued.is_err_and(|e| e.status == StatusCode::FORBIDDEN);
        assert!(refused, "the sealed expiry has passed");

        // A format 2 envelope with no expiry inside is not one this broker sealed: never
        // issued from, and the clear value is not read in its place.
        let rec = delegated_claim(sealer.as_ref(), None, clear).await;
        let issued =
            delegated_token(&st, &rec, &d, "claude".into(), rec.uid, Placement::Gateway).await;
        assert!(issued.is_err(), "no expiry inside: fail closed");
    }

    // ----- ADR-0045 decisions 4 and 9, amended 2026-11-20: a follower woken by the ingest -----

    /// A broker that stores output, a registered node and a claim bound to it that opted in:
    /// the broker, the claim's record and the node's peer identity.
    async fn followed_claim() -> (Broker, ClaimRecord, String) {
        let b = broker_with_logs(
            Namespaces::Single("sandboxes".into()),
            true,
            Some(LogLimits {
                max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
            }),
        )
        .await;
        let ek = "cd".repeat(32);
        let agent = b.st.naming.agent_id(&ek);
        b.st.store
            .put_node(NodeRecord {
                ek_hash: ek.clone(),
                node_id: agent.clone(),
                dmi_uuid: Uuid::new_v4(),
                hostname: "vm".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        let mut rec = claim(&[], Some(agent));
        rec.workload.logs = true;
        let rec = stored(&b.st, rec).await;
        let peer = b.st.naming.node_id(&ek);
        (b, rec, peer)
    }

    /// A batch of one stdout line.
    fn one_line(seq: u64, text: &str) -> LogBatch {
        LogBatch {
            records: vec![mediatore_proto::LogRecord {
                seq,
                stream: mediatore_proto::LogStream::Stdout,
                ts: Timestamp::now(),
                text: text.into(),
                partial: false,
                source: mediatore_proto::LogSource::Workload,
            }],
            ..LogBatch::default()
        }
    }

    /// The lines a follower is sent.
    type Lines = tokio::sync::mpsc::Receiver<Result<axum::body::Bytes, std::convert::Infallible>>;

    /// Run [`follow_logs`] for `rec` from the start of its output, and wait until it holds
    /// its claim's wake and its first read, of an empty ring, is behind it.
    async fn follower(st: &Shared, rec: &ClaimRecord) -> (tokio::task::JoinHandle<LogEnd>, Lines) {
        let (tx, lines) = tokio::sync::mpsc::channel(32);
        let (shared, followed) = (st.clone(), rec.clone());
        let task = tokio::spawn(async move {
            let mut out = Outgoing {
                tx,
                bytes: 0,
                records: 0,
            };
            follow_logs(&shared, &mut out, followed, None, 0).await
        });
        for _ in 0..200 {
            if st.log_wakes.followed() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(st.log_wakes.followed(), 1, "the follower holds its wake");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        (task, lines)
    }

    #[tokio::test]
    async fn a_follower_is_sent_a_batch_when_it_is_ingested_not_at_the_next_poll() {
        let (b, rec, peer) = followed_claim().await;
        let started = std::time::Instant::now();
        let (task, mut lines) = follower(&b.st, &rec).await;
        let body = serde_json::to_value(one_line(1, "woken-by-the-ingest")).unwrap();
        let (status, _, text) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
        let line = tokio::time::timeout(LOG_FOLLOW_POLL / 2, lines.recv())
            .await
            .expect("the batch came before a poll could have run")
            .expect("the stream is open")
            .unwrap();
        assert!(
            started.elapsed() < LOG_FOLLOW_POLL,
            "sooner than the follower's first poll"
        );
        let sent: LogEntry = serde_json::from_slice(&line).unwrap();
        assert!(
            matches!(&sent, LogEntry::Record(r) if r.seq == 1 && r.text == "woken-by-the-ingest"),
            "what the store holds, read from the cursor"
        );
        // A retried batch stores nothing and wakes nobody: no line follows.
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let body = serde_json::to_value(one_line(1, "woken-by-the-ingest")).unwrap();
        let (status, _, _) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let quiet = tokio::time::timeout(std::time::Duration::from_millis(100), lines.recv()).await;
        assert!(quiet.is_err(), "a replay is not sent twice");
        task.abort();
    }

    #[tokio::test]
    async fn a_follower_nobody_wakes_still_gets_the_batch_at_the_poll() {
        let (b, rec, _peer) = followed_claim().await;
        let started = std::time::Instant::now();
        let (task, mut lines) = follower(&b.st, &rec).await;
        // Stored as the other replica would have: through the store, with no wake here.
        b.st.store
            .append_logs(&rec, &one_line(1, "found-by-the-poll"), &b.st.logs.unwrap())
            .await
            .unwrap();
        let line = tokio::time::timeout(LOG_FOLLOW_POLL * 2, lines.recv())
            .await
            .expect("the poll found it")
            .expect("the stream is open")
            .unwrap();
        assert!(
            started.elapsed() >= LOG_FOLLOW_POLL,
            "nothing woke it: it waited for its poll"
        );
        let sent: LogEntry = serde_json::from_slice(&line).unwrap();
        assert!(matches!(&sent, LogEntry::Record(r) if r.text == "found-by-the-poll"));
        task.abort();
    }

    #[tokio::test]
    async fn a_follow_stream_is_ended_with_its_end_line_at_shutdown() {
        // The roll-stall finding: a restart took the old pod's whole grace period, held by
        // `logs -f` streams that end only with their claim.
        let (b, rec, _peer) = followed_claim().await;
        let (task, mut lines) = follower(&b.st, &rec).await;
        let started = std::time::Instant::now();
        b.st.log_wakes.close();
        let ended = tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("the follower ends within a second of the shutdown, not at its poll or never")
            .unwrap();
        assert_eq!(ended, LogEnd::Client, "the reader is told to connect again");
        assert!(
            started.elapsed() < LOG_FOLLOW_POLL,
            "{:?}",
            started.elapsed()
        );
        let mut last = None;
        while let Ok(Some(line)) =
            tokio::time::timeout(std::time::Duration::from_millis(100), lines.recv()).await
        {
            last = Some(line.unwrap());
        }
        let last: serde_json::Value = serde_json::from_slice(&last.expect("an end line")).unwrap();
        assert_eq!(last["end"], true);
        assert_eq!(last["reason"], "client");
        // A follower that starts while the broker is going ends at once, the same way.
        let (tx, _lines) = tokio::sync::mpsc::channel(32);
        let mut out = Outgoing {
            tx,
            bytes: 0,
            records: 0,
        };
        let late = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            follow_logs(&b.st, &mut out, rec, None, 0),
        )
        .await
        .expect("at once");
        assert_eq!(late, LogEnd::Client);
    }

    #[tokio::test]
    async fn a_wake_between_a_read_and_the_wait_is_kept_and_many_wakes_are_one() {
        let soon = std::time::Duration::from_millis(50);
        let wakes = LogWakes::default();
        let uid = Uuid::new_v4();
        let mut mine = wakes.follow(uid);
        let idle = tokio::time::timeout(soon, mine.woken()).await;
        assert!(idle.is_err(), "nothing stored, nothing to wake for");
        // The read starts, and three batches are stored while it is in flight.
        mine.mark_seen();
        for _ in 0..3 {
            wakes.wake(uid);
        }
        // The wait that follows the read returns at once, and once.
        let kept = tokio::time::timeout(soon, mine.woken()).await;
        assert!(kept.is_ok(), "a wake during the read is not lost");
        let again = tokio::time::timeout(soon, mine.woken()).await;
        assert!(again.is_err(), "three wakes cost one more read, not three");
        // Another claim's batch wakes nobody here.
        wakes.wake(Uuid::new_v4());
        let other = tokio::time::timeout(soon, mine.woken()).await;
        assert!(other.is_err(), "a wake is its own claim's");
    }

    #[test]
    fn the_wake_table_holds_only_the_claims_that_are_followed() {
        let wakes = LogWakes::default();
        // A batch for a claim nobody follows makes no entry, however many arrive.
        for _ in 0..1000 {
            wakes.wake(Uuid::new_v4());
        }
        assert_eq!(wakes.followed(), 0);
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let first = wakes.follow(one);
        let second = wakes.follow(one);
        let third = wakes.follow(two);
        assert_eq!(wakes.followed(), 2, "an entry per claim, not per follower");
        drop(first);
        assert_eq!(
            wakes.followed(),
            2,
            "a claim stays while a follower holds it"
        );
        drop(second);
        assert_eq!(wakes.followed(), 1, "and goes with its last follower");
        drop(third);
        assert_eq!(wakes.followed(), 0);
        // Followers that come and go leave nothing behind.
        for _ in 0..1000 {
            drop(wakes.follow(Uuid::new_v4()));
        }
        assert_eq!(wakes.followed(), 0);
    }

    #[tokio::test]
    async fn two_batches_a_second_are_taken_and_the_third_is_told_to_wait() {
        let (b, _rec, peer) = followed_claim().await;
        for seq in 1..=2 {
            let body = serde_json::to_value(one_line(seq, "line")).unwrap();
            let (status, _, text) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "batch {seq}: {text}");
        }
        let body = serde_json::to_value(one_line(3, "line")).unwrap();
        let (status, refusal, _) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refusal["error"], "too_many_batches");
        assert_eq!(refusal["detail"], "two batches per second per claim");
        assert_eq!(
            b.st.log_wakes.followed(),
            0,
            "a batch for a claim nobody follows makes no entry"
        );
    }

    /// ADR-0045 decision 4, amended 2026-12-11: past `logs.max_total_bytes` a batch is told to
    /// wait (`429 log_storage_full`) and nothing of it is stored; the node keeps counting what
    /// it cannot queue meanwhile, which reaches the owner as a gap.
    #[tokio::test]
    async fn a_batch_past_the_bound_on_every_claims_output_is_told_to_wait_and_not_stored() {
        let (b, rec, peer) = followed_claim().await;
        let Broker {
            idp,
            st,
            front,
            counting,
        } = b;
        let mut st = Arc::into_inner(st).expect("the only holder");
        st.log_budget = LogBudget::new(10);
        let b = Broker {
            idp,
            st: Arc::new(st),
            front,
            counting,
        };
        let body = serde_json::to_value(one_line(1, "0123456789")).unwrap();
        let (status, _, text) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "up to the bound: {text}");
        let body = serde_json::to_value(one_line(2, "x")).unwrap();
        let (status, refusal, _) = call(&b.st, "POST", "/v1/me/logs", Some(&peer), body).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refusal["error"], "log_storage_full");
        let stored = b.st.store.read_logs(rec.uid, None).await.unwrap();
        assert_eq!(stored.last_seq, Some(1), "the refused batch stored nothing");
    }

    /// The bound reads the total from the store, adds what this replica took since, and
    /// refuses only on a read at most `LOG_TOTAL_RECHECK` old, so room freed by a sweep or a
    /// release is seen within a second of the first refusal.
    #[tokio::test]
    async fn the_output_bound_reads_the_store_again_before_a_refusal_stands() {
        use mediatore_store::LogStore as _;
        let store = mediatore_store::MemoryStore::shared();
        let mut rec = claim(&[], None);
        rec.workload.logs = true;
        store.put_claim(rec.clone()).await.unwrap();
        let roomy = LogLimits {
            max_bytes: mediatore_proto::DEFAULT_LOG_MAX_BYTES,
        };
        store
            .append_logs(&rec, &one_line(1, "0123456789"), &roomy)
            .await
            .unwrap();
        let budget = LogBudget::new(15);
        let t0 = std::time::Instant::now();
        assert!(
            budget.admit_at(store.as_ref(), 5, t0).await.unwrap(),
            "10 + 5"
        );
        assert!(
            !budget.admit_at(store.as_ref(), 1, t0).await.unwrap(),
            "what this replica took counts before the next read"
        );
        store.delete_logs(rec.uid).await.unwrap();
        let soon = t0 + std::time::Duration::from_millis(500);
        assert!(
            !budget.admit_at(store.as_ref(), 1, soon).await.unwrap(),
            "within the recheck interval the last read stands"
        );
        let later = t0 + LOG_TOTAL_RECHECK + std::time::Duration::from_millis(1);
        assert!(
            budget.admit_at(store.as_ref(), 1, later).await.unwrap(),
            "read again before refusing: the room is back"
        );
        assert!(
            !budget.admit_at(store.as_ref(), 15, later).await.unwrap(),
            "1 taken + 15 is past 15"
        );
    }

    // ----- ADR-0055: the audience catalog serves -----

    mod catalog {
        use std::collections::HashMap;
        use std::sync::Mutex;

        use mediatore_claims::audience::AudienceReflector;
        use mediatore_claims::credential::{
            CaReader, CredentialCache, CredentialReader, Material, ReadError,
        };
        use mediatore_policy::types::{
            AudienceCredential, AudienceDefinition, Backend as B, CredentialFormat,
            CredentialSource, Placement as P, SecretRef,
        };
        use mediatore_testkit::policy::{
            audience_configmap, signed_audience, signed_audience_pinned,
        };

        use super::*;

        const PLATFORM: &str = "sandbox-platform";

        /// Answers each CA bundle by `(namespace, ConfigMap)` from the same table (ADR-0084).
        #[async_trait::async_trait]
        impl CaReader for Table {
            async fn read_ca(
                &self,
                namespace: &str,
                r: &mediatore_policy::types::ConfigMapKeyRef,
            ) -> Result<Vec<u8>, ReadError> {
                self.0
                    .lock()
                    .unwrap()
                    .get(&(namespace.to_owned(), r.name.clone()))
                    .map(|v| v.clone().into_bytes())
                    .ok_or(ReadError::NotFound)
            }
        }

        /// Answers each Secret by `(namespace, name)` from a table the test changes.
        #[derive(Default)]
        struct Table(Mutex<HashMap<(String, String), String>>);

        impl Table {
            fn set(&self, ns: &str, name: &str, value: &str) {
                self.0
                    .lock()
                    .unwrap()
                    .insert((ns.into(), name.into()), value.into());
            }
            fn clear(&self) {
                self.0.lock().unwrap().clear();
            }
        }

        #[async_trait::async_trait]
        impl CredentialReader for Table {
            async fn read(
                &self,
                namespace: &str,
                source: &CredentialSource,
                _f: CredentialFormat,
            ) -> Result<Material, ReadError> {
                let CredentialSource::SecretRef(r) = source else {
                    return Err(ReadError::NoReader);
                };
                self.0
                    .lock()
                    .unwrap()
                    .get(&(namespace.to_owned(), r.name.clone()))
                    .map(|v| Material {
                        secret: Secret(v.clone()),
                        username: None,
                    })
                    .ok_or(ReadError::NotFound)
            }
        }

        fn def(backend: B, placement: P, endpoint: &str) -> AudienceDefinition {
            AudienceDefinition {
                role: mediatore_policy::types::AudienceRole::Api,
                credential: AudienceCredential {
                    backend,
                    placement,
                    format: CredentialFormat::Bearer,
                    source: (backend == B::Secret).then(|| {
                        CredentialSource::SecretRef(SecretRef {
                            name: "cred".into(),
                            token_key: "token".into(),
                            username_key: None,
                        })
                    }),
                    header: None,
                    extra_headers: Vec::new(),
                    refresh: None,
                },
                endpoints: vec![endpoint.into()],
                rules: vec![mediatore_policy::types::EndpointRule {
                    method: "GET".into(),
                    path: "/**".into(),
                }],
                max_ttl_seconds: 120,
                ca_ref: None,
                key_exchange: mediatore_policy::types::KeyExchange::HybridFirst,
            }
        }

        struct Rig {
            st: Shared,
            reflector: AudienceReflector,
            cache: Arc<CredentialCache>,
            table: Table,
        }

        impl Rig {
            /// A catalog whose namespaces have all completed their first list.
            fn new() -> Self {
                let rig = Self::unlisted();
                for ns in [PLATFORM, "team-a", "team-b", "conformance"] {
                    rig.reflector
                        .resynced(ns, &std::collections::HashSet::new());
                }
                rig
            }

            /// A catalog whose namespaces have not been listed yet: a broker just started.
            fn unlisted() -> Self {
                let keys = signed_audience(
                    Timestamp::now(),
                    1,
                    PLATFORM,
                    "x",
                    def(B::None, P::Proxy, "x.example.com:443"),
                )
                .keys;
                let reflector = AudienceReflector::new(
                    mediatore_store::MemoryStore::shared(),
                    keys.into(),
                    PLATFORM.into(),
                    vec![
                        PLATFORM.into(),
                        "team-a".into(),
                        "team-b".into(),
                        "conformance".into(),
                    ],
                );
                let cache = Arc::new(CredentialCache::new(SignedDuration::from_secs(60)));
                let mut st = base_state();
                st.audience_catalog = Some(AudienceCatalogSource {
                    live: reflector.live(),
                    credentials: cache.clone(),
                    sessionless: Sessionless::Allow,
                });
                Self {
                    st: Arc::new(st),
                    reflector,
                    cache,
                    table: Table::default(),
                }
            }

            async fn define(&self, ns: &str, name: &str, d: AudienceDefinition) {
                self.define_pinned(ns, name, d, None).await;
            }

            async fn define_pinned(
                &self,
                ns: &str,
                name: &str,
                d: AudienceDefinition,
                ca_sha256: Option<String>,
            ) {
                let a = signed_audience_pinned(Timestamp::now(), 1, ns, name, d, ca_sha256);
                let out = self
                    .reflector
                    .applied(&audience_configmap(ns, name, &a.envelope))
                    .await;
                assert!(
                    matches!(
                        out,
                        mediatore_claims::audience::AudienceOutcome::Admitted { .. }
                    ),
                    "{out:?}"
                );
            }

            async fn define_marked(&self, ns: &str, name: &str, d: AudienceDefinition) {
                let a = mediatore_testkit::policy::signed_audience_marked(
                    Timestamp::now(),
                    1,
                    ns,
                    name,
                    d,
                    None,
                    mediatore_policy::types::AudienceTraps::SKIP_BODY,
                );
                let out = self
                    .reflector
                    .applied(&audience_configmap(ns, name, &a.envelope))
                    .await;
                assert!(
                    matches!(
                        out,
                        mediatore_claims::audience::AudienceOutcome::Admitted { .. }
                    ),
                    "{out:?}"
                );
            }

            async fn refresh(&self) {
                let snapshot = self.reflector.live().snapshot();
                self.cache
                    .refresh(&snapshot, &self.table, Timestamp::now())
                    .await;
                self.cache
                    .refresh_cas(&snapshot, &self.table, Timestamp::now())
                    .await;
            }

            /// The routes `GET /v1/me` hands the pool VM `ek` for its claim.
            async fn routes(&self, ek: &str) -> Vec<Route> {
                self.routes_declaring(ek, None).await
            }

            /// [`Self::routes`], the request listing `fields` in `Mediatore-Route-Fields`
            /// (ADR-0088) when given.
            async fn routes_declaring(&self, ek: &str, fields: Option<&str>) -> Vec<Route> {
                let headers: Vec<(&str, &str)> = fields
                    .map(|v| (mediatore_proto::ROUTE_FIELDS_HEADER, v))
                    .into_iter()
                    .collect();
                let (status, body, _) = call_with(
                    &self.st,
                    "GET",
                    "/v1/me",
                    Some(&self.st.naming.node_id(ek)),
                    &headers,
                    serde_json::Value::Null,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{body}");
                serde_json::from_value::<Me>(body).unwrap().routes
            }

            /// `d` signed at `version` and applied, its outcome returned.
            async fn apply(
                &self,
                ns: &str,
                name: &str,
                version: u64,
                d: AudienceDefinition,
            ) -> mediatore_claims::audience::AudienceOutcome {
                let a = signed_audience_pinned(Timestamp::now(), version, ns, name, d, None);
                self.reflector
                    .applied(&audience_configmap(ns, name, &a.envelope))
                    .await
            }
        }

        fn ca_pem() -> String {
            mediatore_testkit::pem::fixture_ca_pem()
        }

        fn with_ca(mut d: AudienceDefinition, configmap: &str) -> AudienceDefinition {
            d.ca_ref = Some(mediatore_policy::types::ConfigMapKeyRef {
                name: configmap.into(),
                key: "ca.pem".into(),
            });
            d
        }

        #[tokio::test]
        async fn a_ca_audience_is_routed_with_its_ca_only_while_the_signed_ca_is_held() {
            // ADR-0084 decisions 2 and 4.
            let rig = Rig::new();
            let pem = ca_pem();
            let digest = mediatore_claims::credential::sha256_hex(pem.as_bytes());
            rig.define_pinned(
                "team-a",
                "internal",
                with_ca(
                    def(B::Secret, P::Proxy, "git.internal.example:443"),
                    "private-ca",
                ),
                Some(digest),
            )
            .await;
            rig.st
                .store
                .put_node(NodeRecord {
                    ek_hash: "ek1".into(),
                    node_id: rig.st.naming.agent_id("ek1"),
                    dmi_uuid: Uuid::new_v4(),
                    hostname: "pool-1".into(),
                    provider: None,
                    banned: false,
                    registered_at: Timestamp::now(),
                    username_hash_len: None,
                    proxy_user: false,
                })
                .await
                .unwrap();
            let rec = stored(
                &rig.st,
                claim_in("team-a", &["internal"], Some(rig.st.naming.agent_id("ek1"))),
            )
            .await;
            rig.table.set("team-a", "cred", "internal-token");
            // The ConfigMap rewritten by someone who cannot sign: no route, no credential.
            rig.table.set("team-a", "private-ca", &ca_pem());
            rig.refresh().await;
            assert!(
                rig.routes("ek1")
                    .await
                    .iter()
                    .all(|r| r.audience.as_deref() != Some("internal")),
                "never a route pinned to the public roots"
            );
            let (status, body, text) = token_for(&rig.st, &rec, "internal").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(code(&body), "credential_unavailable");
            assert!(!text.contains("internal-token"));
            // The signed bytes: the route carries them, and the credential is served.
            rig.table.set("team-a", "private-ca", &pem);
            rig.refresh().await;
            let routes = rig.routes("ek1").await;
            let route = routes
                .iter()
                .find(|r| r.audience.as_deref() == Some("internal"))
                .expect("the internal route");
            assert_eq!(route.ca_pem.as_deref(), Some(pem.as_str()));
            let again = stored(&rig.st, claim_in("team-a", &["internal"], None)).await;
            let (status, body, _) = token_for(&rig.st, &again, "internal").await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }

        #[tokio::test]
        async fn a_ca_audience_signed_without_a_digest_is_never_routed() {
            let rig = Rig::new();
            rig.define_pinned(
                "team-a",
                "loose",
                with_ca(
                    def(B::None, P::Proxy, "loose.internal.example:443"),
                    "private-ca",
                ),
                None,
            )
            .await;
            rig.table.set("team-a", "private-ca", &ca_pem());
            rig.refresh().await;
            let view = rig.st.view("team-a");
            assert!(view.ca_withheld("loose"));
            assert_eq!(view.ca("loose"), None);
        }

        #[tokio::test]
        async fn a_signed_tripwire_mark_reaches_the_route_and_an_unmarked_audience_is_matched() {
            // ADR-0069 decision 6 as amended: under `bundles` the mark is the bundle's (notaio
            // ADR-0029), never the file's, which lists no audience.
            let rig = Rig::new();
            rig.define_marked(
                "team-a",
                "model",
                def(B::None, P::Proxy, "model.example:443"),
            )
            .await;
            rig.define(
                "team-a",
                "plain",
                def(B::None, P::Proxy, "plain.example:443"),
            )
            .await;
            rig.refresh().await;
            let view = rig.st.view("team-a");
            assert_eq!(
                view.traps_body("model"),
                mediatore_proto::trip::TrapsBody::Skip
            );
            assert_eq!(
                view.traps_body("plain"),
                mediatore_proto::trip::TrapsBody::Match
            );
            // From another namespace the team audience does not resolve: never marked there.
            assert_eq!(
                rig.st.view("team-b").traps_body("model"),
                mediatore_proto::trip::TrapsBody::Match
            );
        }

        #[tokio::test]
        async fn a_bundle_audience_signed_hybrid_only_is_routed_hybrid_only_to_a_declaring_guest() {
            use mediatore_proto::tls::KeyExchange;
            // ADR-0089 decision 2: under `bundles` the key exchange is the signed definition's.
            capture_logs();
            let rig = Rig::new();
            let mut model = def(B::None, P::Proxy, "model.example:443");
            model.key_exchange = mediatore_policy::types::KeyExchange::HybridOnly;
            rig.define("team-a", "model", model).await;
            rig.define(
                "team-a",
                "plain",
                def(B::None, P::Proxy, "plain.example:443"),
            )
            .await;
            rig.refresh().await;
            let view = rig.st.view("team-a");
            assert_eq!(view.key_exchange("model"), KeyExchange::HybridOnly);
            assert_eq!(view.key_exchange("plain"), KeyExchange::HybridFirst);
            // The admission line says which, so an operator (and the kind tier) can read it.
            let logs = captured();
            let admitted = |a: &str| {
                logs.lines()
                    .find(|l| {
                        l.contains("audience definition admitted")
                            && l.contains(&format!("audience={a} "))
                    })
                    .unwrap_or_else(|| panic!("no admission line for {a}: {logs}"))
                    .to_owned()
            };
            assert!(admitted("model").contains("key_exchange=hybrid-only"));
            assert!(admitted("plain").contains("key_exchange=hybrid-first"));
            rig.st
                .store
                .put_node(NodeRecord {
                    ek_hash: "ek1".into(),
                    node_id: rig.st.naming.agent_id("ek1"),
                    dmi_uuid: Uuid::new_v4(),
                    hostname: "pool-1".into(),
                    provider: None,
                    banned: false,
                    registered_at: Timestamp::now(),
                    username_hash_len: None,
                    proxy_user: false,
                })
                .await
                .unwrap();
            stored(
                &rig.st,
                claim_in(
                    "team-a",
                    &["model", "plain"],
                    Some(rig.st.naming.agent_id("ek1")),
                ),
            )
            .await;
            let of = |routes: &[Route], a: &str| {
                routes
                    .iter()
                    .find(|r| r.audience.as_deref() == Some(a))
                    .map(|r| r.key_exchange)
            };
            let declared = rig
                .routes_declaring("ek1", Some(mediatore_proto::ROUTE_FIELDS_ENFORCED))
                .await;
            assert_eq!(of(&declared, "model"), Some(KeyExchange::HybridOnly));
            assert_eq!(of(&declared, "plain"), Some(KeyExchange::HybridFirst));
            // Decision 5: withheld from a guest that does not declare the field (ADR-0088).
            let undeclared = rig.routes("ek1").await;
            assert_eq!(of(&undeclared, "model"), None, "withheld");
            assert_eq!(of(&undeclared, "plain"), Some(KeyExchange::HybridFirst));
        }

        #[tokio::test]
        async fn a_bundle_audience_signed_hybrid_only_with_gateway_placement_is_withdrawn() {
            // ADR-0089 decision 3: inadmissible, and the version held before is withdrawn rather
            // than left serving with the inject Envoy's classical fallback.
            let rig = Rig::new();
            let first = rig
                .apply(
                    "team-a",
                    "git",
                    1,
                    def(B::Secret, P::Gateway, "git.example:443"),
                )
                .await;
            assert!(
                matches!(
                    first,
                    mediatore_claims::audience::AudienceOutcome::Admitted { .. }
                ),
                "{first:?}"
            );
            rig.refresh().await;
            assert!(rig.st.view("team-a").exists("git"));
            let mut only = def(B::Secret, P::Gateway, "git.example:443");
            only.key_exchange = mediatore_policy::types::KeyExchange::HybridOnly;
            let second = rig.apply("team-a", "git", 2, only).await;
            assert!(
                !matches!(
                    second,
                    mediatore_claims::audience::AudienceOutcome::Admitted { .. }
                ),
                "{second:?}"
            );
            rig.refresh().await;
            assert!(!rig.st.view("team-a").exists("git"), "withdrawn");
        }

        #[tokio::test]
        async fn a_team_audience_serves_its_own_namespace_and_is_unknown_from_another() {
            let rig = Rig::new();
            rig.define(
                "team-a",
                "registry",
                def(B::Secret, P::Proxy, "r.team-a.example:443"),
            )
            .await;
            rig.table.set("team-a", "cred", "team-a-token");
            rig.refresh().await;

            let mine = stored(&rig.st, claim_in("team-a", &["registry"], None)).await;
            let (status, body, _) = token_for(&rig.st, &mine, "registry").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["access_token"], "team-a-token");

            let theirs = stored(&rig.st, claim_in("team-b", &["registry"], None)).await;
            let (status, body, text) = token_for(&rig.st, &theirs, "registry").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(code(&body), "unknown_audience");
            assert!(!text.contains("team-a-token"));
            assert!(!rig.st.view("team-b").usable("registry"));
            assert!(rig.st.view("team-a").usable("registry"));
        }

        #[tokio::test]
        async fn a_platform_audience_serves_every_namespace_with_its_ttl_cap() {
            let rig = Rig::new();
            rig.define(
                PLATFORM,
                "shared",
                def(B::Secret, P::Proxy, "shared.example:443"),
            )
            .await;
            rig.table.set(PLATFORM, "cred", "platform-token");
            rig.refresh().await;
            for ns in ["team-a", "team-b"] {
                let rec = stored(&rig.st, claim_in(ns, &["shared"], None)).await;
                let (status, body, _) = token_for(&rig.st, &rec, "shared").await;
                assert_eq!(status, StatusCode::OK, "{ns}: {body}");
                assert_eq!(body["access_token"], "platform-token");
                let expires: Timestamp = body["expires_at"].as_str().unwrap().parse().unwrap();
                assert!(
                    expires <= Timestamp::now() + SignedDuration::from_secs(121),
                    "maxTtlSeconds caps the credential: {expires}"
                );
            }
        }

        #[tokio::test]
        async fn a_credential_not_read_is_a_503_and_a_rotation_is_served_next() {
            let rig = Rig::new();
            rig.define(
                "team-a",
                "registry",
                def(B::Secret, P::Proxy, "r.example:443"),
            )
            .await;
            let rec = stored(&rig.st, claim_in("team-a", &["registry"], None)).await;
            let (status, body, _) = token_for(&rig.st, &rec, "registry").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(code(&body), "credential_unavailable");

            rig.table.set("team-a", "cred", "v1");
            rig.refresh().await;
            assert_eq!(
                token_for(&rig.st, &rec, "registry").await.1["access_token"],
                "v1"
            );
            rig.table.set("team-a", "cred", "v2");
            rig.refresh().await;
            // The proxy's bucket allows one a minute per claim: a fresh claim asks again.
            let again = stored(&rig.st, claim_in("team-a", &["registry"], None)).await;
            assert_eq!(
                token_for(&rig.st, &again, "registry").await.1["access_token"],
                "v2"
            );
            // A source that stops answering keeps the last value within the window.
            rig.table.clear();
            rig.refresh().await;
            let third = stored(&rig.st, claim_in("team-a", &["registry"], None)).await;
            assert_eq!(
                token_for(&rig.st, &third, "registry").await.1["access_token"],
                "v2"
            );
        }

        #[tokio::test]
        async fn a_gateway_placed_team_audience_is_placed_for_its_namespaces_claims_only() {
            let rig = Rig::new();
            rig.define(
                "team-a",
                "git",
                def(B::Secret, P::Gateway, "git.team-a.example:443"),
            )
            .await;
            rig.table.set("team-a", "cred", "git-token");
            rig.refresh().await;

            let mine = stored(&rig.st, claim_in("team-a", &["git"], None)).await;
            let answer = gateway_answer(&rig.st, mine.uid).await;
            assert_eq!(answer.inject.len(), 1);
            assert_eq!(answer.inject[0].endpoint.host, "git.team-a.example");
            let (status, body, _) = ask(&rig.st, mine.uid, Some(&gateway_peer()), "git").await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["value"], "Bearer git-token");
            // The pool VM never gets it.
            let (status, body, _) = token_for(&rig.st, &mine, "git").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

            let theirs = stored(&rig.st, claim_in("team-b", &["git"], None)).await;
            assert_eq!(gateway_answer(&rig.st, theirs.uid).await.inject, vec![]);
            let (status, body, text) = ask(&rig.st, theirs.uid, Some(&gateway_peer()), "git").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert!(!text.contains("git-token"));
        }

        #[tokio::test]
        async fn until_the_namespaces_are_listed_the_answer_is_a_503_not_a_refusal() {
            let rig = Rig::unlisted();
            let rec = stored(&rig.st, claim_in("team-a", &["registry"], None)).await;
            let (status, body, _) = token_for(&rig.st, &rec, "registry").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            assert_eq!(code(&body), "audiences_not_synced");
            let (status, body, _) = ask(&rig.st, rec.uid, Some(&gateway_peer()), "registry").await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
            let (status, body, _) = call(
                &rig.st,
                "GET",
                &format!("/v1/gateway/claims/{}", rec.uid),
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        }

        /// ADR-0055 decision 3: under `enforce`, a team audience is granted only by a policy of its
        /// own namespace; a policy reached through `policy.sources` grants it nothing, as it may a
        /// platform audience.
        #[tokio::test]
        async fn a_team_audience_is_granted_only_by_a_policy_of_its_own_namespace() {
            let (pe, _) = bundle_for(
                &["internal-git"],
                mediatore_claims::policy::EgressMode::Shadow,
            )
            .await;
            let bundle = mediatore_testkit::policy::fresh_bundle(Timestamp::now(), 1).payload;
            assert_eq!(bundle.content.policy.namespace, "conformance");
            let endpoint = bundle.content.audiences[0].endpoints[0].clone();
            let enforce = |st: &mut AppState| {
                st.policy_egress = Some(PolicyEgress {
                    follow: mediatore_claims::policy::EgressMode::Shadow,
                    audiences: mediatore_claims::policy::EgressMode::Enforce,
                    ..pe.clone()
                });
            };

            // team-a's own internal-git, granted by the policy of `conformance`: nothing.
            let rig = Rig::new();
            rig.define("team-a", "internal-git", def(B::None, P::Proxy, &endpoint))
                .await;
            let mut st = base_state();
            st.audience_catalog = rig.st.audience_catalog.clone();
            enforce(&mut st);
            assert!(effective_in(&st, "team-a", "internal-git", Some(&bundle)).is_none());

            // The team audience of `conformance` itself, granted by its own policy: granted.
            let rig = Rig::new();
            rig.define(
                "conformance",
                "internal-git",
                def(B::None, P::Proxy, &endpoint),
            )
            .await;
            let mut st = base_state();
            st.audience_catalog = rig.st.audience_catalog.clone();
            enforce(&mut st);
            assert!(effective_in(&st, "conformance", "internal-git", Some(&bundle)).is_some());

            // A platform audience of that name, granted by the mapped policy: granted.
            let rig = Rig::new();
            rig.define(PLATFORM, "internal-git", def(B::None, P::Proxy, &endpoint))
                .await;
            let mut st = base_state();
            st.audience_catalog = rig.st.audience_catalog.clone();
            enforce(&mut st);
            assert!(effective_in(&st, "team-a", "internal-git", Some(&bundle)).is_some());
        }

        #[tokio::test]
        async fn a_team_audience_with_a_platform_name_breaks_it_in_that_namespace_only() {
            let rig = Rig::new();
            rig.define(
                PLATFORM,
                "shared",
                def(B::None, P::Proxy, "shared.example:443"),
            )
            .await;
            rig.define(
                "team-a",
                "shared",
                def(B::None, P::Proxy, "mine.example:443"),
            )
            .await;
            assert!(!rig.st.view("team-a").usable("shared"));
            assert!(rig.st.view("team-b").usable("shared"));
        }

        #[tokio::test]
        async fn a_withdrawn_definition_is_gone_at_the_next_ask() {
            let rig = Rig::new();
            rig.define("team-a", "open", def(B::None, P::Proxy, "o.example:443"))
                .await;
            let rec = stored(&rig.st, claim_in("team-a", &["open"], None)).await;
            assert_eq!(gateway_answer(&rig.st, rec.uid).await.egress.len(), 1);
            let cm = audience_configmap(
                "team-a",
                "open",
                &signed_audience(
                    Timestamp::now(),
                    1,
                    "team-a",
                    "open",
                    def(B::None, P::Proxy, "o.example:443"),
                )
                .envelope,
            );
            assert!(rig.reflector.deleted(&cm));
            assert_eq!(gateway_answer(&rig.st, rec.uid).await.egress, vec![]);
        }
    }

    /// ADR-0061: a running claim follows a newer bundle only while it is still inside it.
    mod follow_rule {
        use super::*;
        use mediatore_claims::policy::{BundleReflector, EgressMode, Outcome};
        use mediatore_policy::BundleContent;
        use mediatore_proto::FollowReason;

        const AUDIENCE: &str = "internal-git";

        /// A change a test publishes as the policy's next version.
        type Change<'a> = &'a dyn Fn(&Policy) -> BundleContent;

        /// The conformance policy, admitted at version 2 on a reflector a test publishes
        /// newer versions on.
        struct Policy {
            reflector: BundleReflector,
            content: BundleContent,
            namespace: String,
            uid: String,
        }

        impl Policy {
            async fn new() -> Self {
                let now = Timestamp::now();
                let mut content = mediatore_testkit::policy::fresh_bundle(now, 1)
                    .payload
                    .content;
                content.audiences.retain(|a| a.name == AUDIENCE);
                content.lease.max_duration_seconds = 3600;
                let signed = mediatore_testkit::policy::signed_bundle(now, 2, content.clone());
                let namespace = content.policy.namespace.clone();
                let p = Self {
                    reflector: BundleReflector::new(
                        mediatore_store::MemoryStore::shared(),
                        signed.keys.into(),
                        vec![namespace.clone()],
                    ),
                    uid: content.policy.uid.clone(),
                    content,
                    namespace,
                };
                p.publish(2, p.content.clone()).await;
                p.reflector.resynced(
                    &p.namespace,
                    &std::collections::HashSet::from(["agent-bundle".to_owned()]),
                );
                p
            }

            async fn publish(&self, version: u64, content: BundleContent) {
                let now = Timestamp::now();
                let signed = mediatore_testkit::policy::signed_bundle(now, version, content);
                let cm = mediatore_testkit::policy::bundle_configmap(
                    &self.namespace,
                    "agent-bundle",
                    &signed.envelope,
                );
                let outcome = self.reflector.applied_at(&cm, now).await;
                assert!(matches!(outcome, Outcome::Admitted { .. }), "{outcome:?}");
            }

            fn narrowed(&self) -> BundleContent {
                let mut c = self.content.clone();
                c.audiences[0].rules = vec![mediatore_policy::types::EndpointRule {
                    method: "GET".into(),
                    path: "/narrowed/only".into(),
                }];
                c
            }

            fn state(&self, follow: EgressMode, audiences: EgressMode) -> Shared {
                let mut st = base_state();
                let endpoint: Endpoint = self.content.audiences[0].endpoints[0].parse().unwrap();
                st.audiences.push(AUDIENCE.into());
                st.egress.insert(AUDIENCE.into(), vec![endpoint]);
                st.no_credential.insert(AUDIENCE.into());
                st.policy_egress = Some(PolicyEgress {
                    eligibility: mediatore_claims::eligibility::EligibilityMode::Off,
                    bundles: self.reflector.cache(),
                    mode: EgressMode::Shadow,
                    audiences,
                    follow,
                    sources: sandboxes_draw_from(&self.namespace),
                });
                Arc::new(st)
            }
        }

        /// A claim under the policy at version 2, bound to node `ek`.
        async fn running(st: &Shared, p: &Policy, ek: &str) -> ClaimRecord {
            st.store
                .put_node(NodeRecord {
                    ek_hash: ek.into(),
                    node_id: st.naming.agent_id(ek),
                    dmi_uuid: Uuid::new_v4(),
                    hostname: format!("pool-{ek}"),
                    provider: None,
                    banned: false,
                    registered_at: Timestamp::now(),
                    username_hash_len: None,
                    proxy_user: false,
                })
                .await
                .unwrap();
            let mut rec = claim(&[AUDIENCE], Some(st.naming.agent_id(ek)));
            rec.policy_uid = Some(p.uid.clone());
            rec.bundle_version = Some(2);
            stored(st, rec).await
        }

        async fn me(st: &Shared, ek: &str) -> StatusCode {
            call(
                st,
                "GET",
                "/v1/me",
                Some(&st.naming.node_id(ek)),
                serde_json::Value::Null,
            )
            .await
            .0
        }

        async fn gateway(st: &Shared, rec: &ClaimRecord) -> StatusCode {
            call(
                st,
                "GET",
                &format!("/v1/gateway/claims/{}", rec.uid),
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await
            .0
        }

        /// The mint's answer code: `no_credential` is a claim that is served (the audience
        /// is reached without one), `policy_changed` one the rule refuses.
        async fn mint(st: &Shared, rec: &ClaimRecord) -> String {
            let (_, body, _) = token_for(st, rec, AUDIENCE).await;
            code(&body).to_owned()
        }

        async fn record(st: &Shared, rec: &ClaimRecord) -> ClaimRecord {
            st.store.get_claim(rec.uid).await.unwrap()
        }

        #[tokio::test]
        async fn the_first_answer_records_what_the_guest_was_handed_once() {
            let p = Policy::new().await;
            let st = p.state(EgressMode::Enforce, EgressMode::Enforce);
            let rec = running(&st, &p, "ek1").await;
            assert_eq!(me(&st, "ek1").await, StatusCode::OK);
            let rendered = record(&st, &rec).await.rendered.expect("recorded");
            assert_eq!(rendered.bundle_version, 2);
            assert!(
                rendered.bundle_digest.starts_with("sha256:") || !rendered.bundle_digest.is_empty()
            );
            assert!(
                rendered
                    .routes
                    .iter()
                    .any(|r| r.audience.as_deref() == Some(AUDIENCE))
            );
            assert_eq!(rendered.egress.len(), 1);
            // Written once: a later answer under a newer version does not replace it.
            p.publish(3, p.content.clone()).await;
            assert_eq!(me(&st, "ek1").await, StatusCode::OK);
            assert_eq!(record(&st, &rec).await.rendered, Some(rendered));
            assert_eq!(mint(&st, &rec).await, "no_credential", "inside v3: served");
        }

        #[tokio::test]
        async fn under_enforce_a_narrowing_the_guest_rendered_wider_ends_the_claim() {
            let p = Policy::new().await;
            let st = p.state(EgressMode::Enforce, EgressMode::Enforce);
            let rec = running(&st, &p, "ek1").await;
            assert_eq!(me(&st, "ek1").await, StatusCode::OK);
            assert_eq!(mint(&st, &rec).await, "no_credential");
            p.publish(3, p.narrowed()).await;
            assert_eq!(mint(&st, &rec).await, error_code::POLICY_CHANGED);
            assert_eq!(gateway(&st, &rec).await, StatusCode::NOT_FOUND);
            let follow = record(&st, &rec)
                .await
                .follow
                .expect("the refusal is recorded");
            assert_eq!(
                (
                    follow.reason,
                    follow.rendered_version,
                    follow.current_version,
                    follow.enforced
                ),
                (FollowReason::RenderedWider, Some(2), 3, true)
            );
            // Final for the claim: a later version that would admit it again does not.
            p.publish(4, p.content.clone()).await;
            assert_eq!(mint(&st, &rec).await, error_code::POLICY_CHANGED);
        }

        #[tokio::test]
        async fn under_shadow_the_refusal_is_recorded_and_nothing_is_refused() {
            // `follow: enforce` with `audiences: shadow` is shadow too (decision 5). There the
            // file, not the bundle, decides the routes, so a narrowed bundle narrows nothing the
            // guest was handed; the lease leg still reports.
            let narrowed = |p: &Policy| p.narrowed();
            let shorter = |p: &Policy| {
                let mut c = p.content.clone();
                c.lease.max_duration_seconds = 60;
                c
            };
            let cases: [(EgressMode, EgressMode, Change<'_>, FollowReason); 2] = [
                (
                    EgressMode::Shadow,
                    EgressMode::Enforce,
                    &narrowed,
                    FollowReason::RenderedWider,
                ),
                (
                    EgressMode::Enforce,
                    EgressMode::Shadow,
                    &shorter,
                    FollowReason::LeaseExceeded,
                ),
            ];
            for (follow, audiences, change, reason) in cases {
                let p = Policy::new().await;
                let st = p.state(follow, audiences);
                let rec = running(&st, &p, "ek1").await;
                assert_eq!(me(&st, "ek1").await, StatusCode::OK);
                p.publish(3, change(&p)).await;
                assert_ne!(
                    mint(&st, &rec).await,
                    error_code::POLICY_CHANGED,
                    "{follow} {audiences}"
                );
                assert_eq!(gateway(&st, &rec).await, StatusCode::OK);
                let seen = record(&st, &rec)
                    .await
                    .follow
                    .expect("recorded under shadow");
                assert_eq!(
                    (seen.reason, seen.enforced),
                    (reason, false),
                    "{follow} {audiences}"
                );
                // Back inside: the report is cleared.
                p.publish(4, p.content.clone()).await;
                assert_ne!(mint(&st, &rec).await, error_code::POLICY_CHANGED);
                assert_eq!(record(&st, &rec).await.follow, None, "{follow} {audiences}");
            }
        }

        #[tokio::test]
        async fn a_lease_shortened_below_the_claims_lifetime_ends_it() {
            let p = Policy::new().await;
            let st = p.state(EgressMode::Enforce, EgressMode::Enforce);
            let rec = running(&st, &p, "ek1").await;
            assert_eq!(me(&st, "ek1").await, StatusCode::OK);
            let mut shorter = p.content.clone();
            shorter.lease.max_duration_seconds = 60;
            p.publish(3, shorter).await;
            assert_eq!(mint(&st, &rec).await, error_code::POLICY_CHANGED);
            assert_eq!(
                record(&st, &rec).await.follow.map(|f| f.reason),
                Some(FollowReason::LeaseExceeded)
            );
        }

        #[tokio::test]
        async fn a_claim_from_before_the_adr_is_served_until_its_version_changes() {
            let p = Policy::new().await;
            let st = p.state(EgressMode::Enforce, EgressMode::Enforce);
            // Its guest rendered under a broker without ADR-0061: nothing is recorded.
            let rec = running(&st, &p, "ek1").await;
            assert_eq!(mint(&st, &rec).await, "no_credential");
            p.publish(3, p.content.clone()).await;
            assert_eq!(mint(&st, &rec).await, error_code::POLICY_CHANGED);
            assert_eq!(
                record(&st, &rec).await.follow.map(|f| f.reason),
                Some(FollowReason::RenderedUnknown)
            );
        }

        #[tokio::test]
        async fn a_claim_with_no_policy_or_no_policy_section_is_not_touched() {
            let p = Policy::new().await;
            let st = p.state(EgressMode::Enforce, EgressMode::Shadow);
            let mut rec = running(&st, &p, "ek1").await;
            rec.policy_uid = None;
            rec.bundle_version = None;
            let mut fresh = record(&st, &rec).await;
            fresh.policy_uid = None;
            fresh.bundle_version = None;
            st.store.update_claim(fresh).await.unwrap();
            assert_eq!(me(&st, "ek1").await, StatusCode::OK);
            let after = record(&st, &rec).await;
            assert!(after.rendered.is_none() && after.follow.is_none());
        }
    }

    // ----- what one caller can make the broker do (ADR-0100) -----

    /// A node registered as `ek1`, the fixture the node-route tests share.
    async fn registered_node(st: &Shared) -> String {
        st.store
            .put_node(NodeRecord {
                ek_hash: "ek1".into(),
                node_id: st.naming.agent_id("ek1"),
                dmi_uuid: Uuid::new_v4(),
                hostname: "pool-1".into(),
                provider: None,
                banned: false,
                registered_at: Timestamp::now(),
                username_hash_len: None,
                proxy_user: false,
            })
            .await
            .unwrap();
        st.naming.node_id("ek1")
    }

    #[tokio::test]
    async fn a_node_asking_past_its_bucket_is_refused_before_the_register_and_its_exit_is_not() {
        let st: Shared = Arc::new(placed_state());
        let node = registered_node(&st).await;
        let start = std::time::Instant::now();
        // The burst, not the sustained rate, is what a node may spend at once.
        for i in 0..load::NODE_BURST {
            let (status, ..) =
                call(&st, "GET", "/v1/me", Some(&node), serde_json::Value::Null).await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "call {i}: no claim, inside the bucket"
            );
        }
        // Past the burst only the sustained rate refills it: on a slow or busy runner a token
        // may have come back meanwhile, so the refusal comes within that many more calls.
        let mut extra = 0_u32;
        let (status, body) = loop {
            let (status, body, _) =
                call(&st, "GET", "/v1/me", Some(&node), serde_json::Value::Null).await;
            if status != StatusCode::NOT_FOUND || extra >= 1000 {
                break (status, body);
            }
            extra += 1;
        };
        let refilled = start.elapsed().as_secs_f64() * f64::from(load::NODE_CALLS_PER_SECOND) + 1.0;
        assert!(
            f64::from(extra) <= refilled,
            "{extra} calls past the burst, {refilled} tokens refilled"
        );
        assert_eq!(
            (status, code(&body)),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        );
        let (status, ..) = call(
            &st,
            "POST",
            "/v1/me/exit",
            Some(&node),
            serde_json::json!({ "code": 0, "restarts": 0 }),
        )
        .await;
        assert_ne!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the exit spends nothing"
        );
    }

    #[test]
    fn the_node_bucket_is_twenty_a_second_with_a_burst_of_forty_and_the_gateways_is_far_larger() {
        assert_eq!((load::NODE_CALLS_PER_SECOND, load::NODE_BURST), (20, 40));
        // ADR-0103: one gateway's, and the shared ID's, which is every gateway still on it.
        assert_eq!(
            (load::GATEWAY_CALLS_PER_SECOND, load::GATEWAY_BURST),
            (200, 1200)
        );
        assert_eq!(
            (
                load::SHARED_GATEWAY_CALLS_PER_SECOND,
                load::SHARED_GATEWAY_BURST
            ),
            (500, 3000)
        );
        const { assert!(load::GATEWAY_CALLS_PER_SECOND >= 10 * load::NODE_CALLS_PER_SECOND) };
        // One ask per claim of 3,000 sandboxes under the shared ID.
        const { assert!(load::SHARED_GATEWAY_BURST >= 3000) };
        // A burst of 40 refilled at 20 a second: empty, then two tokens 100 ms later.
        let l = Limiter::with_burst(20, 40);
        let k = Uuid::new_v4();
        let t0 = std::time::Instant::now();
        assert_eq!((0..50).filter(|_| l.allow_at(k, t0)).count(), 40);
        let t1 = t0 + std::time::Duration::from_millis(100);
        assert_eq!((0..5).filter(|_| l.allow_at(k, t1)).count(), 2);
    }

    #[tokio::test]
    async fn the_gateway_authorizer_is_not_held_to_a_nodes_bucket_but_has_one_of_its_own() {
        // Past a node's burst, the gateway's asks are answered on their merits (here 404).
        let st: Shared = Arc::new(placed_state());
        let uri = format!("/v1/gateway/claims/{}", Uuid::new_v4());
        for i in 0..(load::NODE_BURST * 3) {
            let (status, ..) = call(
                &st,
                "GET",
                &uri,
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await;
            assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "ask {i}");
        }
        // Its own bucket, made small here, refuses past it with `429 rate_limited`.
        let mut small = placed_state();
        small.load = Load::with_gateway_rate(1, 2);
        let st: Shared = Arc::new(small);
        let mut last = StatusCode::OK;
        let mut code_seen = String::new();
        for _ in 0..3 {
            let (status, body, _) = call(
                &st,
                "GET",
                &uri,
                Some(&gateway_peer()),
                serde_json::Value::Null,
            )
            .await;
            last = status;
            code_seen = code(&body).to_owned();
        }
        assert_eq!(
            (last, code_seen.as_str()),
            (StatusCode::TOO_MANY_REQUESTS, "rate_limited")
        );
    }

    #[tokio::test]
    async fn each_gateway_spends_its_own_bucket_and_the_shared_id_one_of_its_own() {
        // ADR-0103 decision 3 over ADR-0100 decision 3: one gateway past its bucket refuses
        // no other gateway, and the shared ID, under its switch, draws from neither.
        let mut small = placed_state();
        small.load = Load::with_gateway_rate(1, 2);
        small.accept_shared_gateway_authorizer = true;
        let st: Shared = Arc::new(small);
        let uri = format!("/v1/gateway/claims/{}", Uuid::new_v4());
        let ask_as = |peer: String| {
            let st = st.clone();
            let uri = uri.clone();
            async move {
                let (status, body, _) =
                    call(&st, "GET", &uri, Some(&peer), serde_json::Value::Null).await;
                (status, code(&body).to_owned())
            }
        };
        let limited = (StatusCode::TOO_MANY_REQUESTS, "rate_limited".to_owned());
        for _ in 0..2 {
            assert_ne!(ask_as(gateway_peer()).await, limited);
        }
        assert_eq!(
            ask_as(gateway_peer()).await,
            limited,
            "gateway-02 is past its bucket"
        );
        let other = naming().gateway_authorizer_id_for("gateway-03").unwrap();
        assert_ne!(ask_as(other).await, limited, "gateway-03 has its own");
        let shared = naming().gateway_authorizer_id();
        assert_ne!(ask_as(shared).await, limited, "the shared ID has its own");
    }

    #[tokio::test]
    async fn a_token_refused_for_a_tripped_claim_is_one_info_line_with_the_claim_and_the_reason() {
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let mut rec = claim(&["grafana"], None);
        rec.tripped = Some(mediatore_proto::trip::Tripped {
            id: Uuid::new_v4(),
            at: Timestamp::now(),
            recorded_at: Timestamp::now(),
            kind: mediatore_proto::trip::TripKind::Port,
            trap: Some("redis".into()),
            class: None,
            target: Some(mediatore_proto::trip::TripTarget::Port(6379)),
            source: mediatore_proto::trip::TripSource::Drawn,
            contained: false,
            process: None,
            gateway_cut: None,
        });
        let rec = stored(&st, rec).await;
        let peer = st.naming.claim_id(rec.uid);
        let (status, ..) = call(
            &st,
            "POST",
            "/v1/token",
            Some(&peer),
            serde_json::json!({ "audience": "grafana" }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let logs = captured();
        let lines: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("token request refused"))
            .collect();
        assert_eq!(lines.len(), 1, "one line for one refusal");
        let line = lines[0];
        assert!(line.contains(" INFO "), "at info");
        assert!(
            line.contains(&format!("claim_uid={}", rec.uid)),
            "names the claim"
        );
        assert!(
            line.contains("tripped") && line.contains("/v1/token"),
            "names the reason and the route"
        );
        assert!(
            !line.contains("Bearer") && !line.contains("access_token"),
            "and nothing of a token"
        );
    }

    #[tokio::test]
    async fn refusal_lines_of_one_claim_are_bounded_a_minute() {
        capture_logs();
        let st: Shared = Arc::new(placed_state());
        let mut rec = claim(&["grafana"], None);
        rec.revoked_at = Some(Timestamp::now());
        let rec = stored(&st, rec).await;
        let peer = st.naming.claim_id(rec.uid);
        for _ in 0..20 {
            let (status, ..) = call(
                &st,
                "POST",
                "/v1/token",
                Some(&peer),
                serde_json::json!({ "audience": "grafana" }),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        let logs = captured();
        let lines = logs
            .lines()
            .filter(|l| l.contains("token request refused") && l.contains("revoked"))
            .count();
        assert!((1..20).contains(&lines), "{lines} lines for 20 refusals");
    }
}
