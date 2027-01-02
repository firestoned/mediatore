// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Server configuration (`mediatore.yaml`).

use std::path::{Path, PathBuf};

use mediatore_api::{NamespaceGrant, Namespaces, Tripwires};
use mediatore_entra::{Backend, IssuerConfig};
use mediatore_proto::image::canonical_registry;
use mediatore_proto::trip::{ClassAction, DeniedSwitches, TrapsBody, TrapsMode, TripClass};
use mediatore_proto::{
    DEFAULT_LOG_MAX_BYTES, Endpoint, EndpointRule, GATEWAY_CREDENTIAL_MAX_TTL_SECS, HeaderPair,
    InjectRoute, LOG_MAX_BYTES_CEILING, LOG_SEGMENT_BYTES,
};
use mediatore_store::LogLimits;
use mediatore_store::seal::TransitConfig;
use mediatore_sts::{SubjectPrefixError, SubjectPrefixes};
use mediatore_telemetry::{PostureControl, PostureMode};
use serde::Deserialize;

mod strict;

/// What an audience is for (ADR-0063 decision 2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AudienceRole {
    /// An API the workload calls: today's audience, and the default.
    #[default]
    Api,
    /// An image registry the claim's image may be pulled from: its `egress` names the registries, its routes are
    /// pull-only (the guest's puller reaches them through the claim's proxy, the workload never does), and its
    /// `rules`, when any, admit only `GET` and `HEAD` under `/v2/`.
    Registry,
}

/// Where an audience's credential is placed on the request (ADR-0040 decision 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Inject {
    /// The guest's egress proxy places it, outside the jail (ADR-0025): today's behaviour, byte
    /// for byte, and the default.
    #[default]
    Proxy,
    /// The gateway places it (ADR-0040): `POST /v1/token` refuses the audience, the gateway's
    /// authorizer asks the broker for the credential and `envoy-inject` writes it, so the pool VM
    /// never holds it. Needs `gateways` and `gateway_inject_port`, `max_ttl` at most 300, exact
    /// `host:port` egress of one upstream and `rules`.
    Gateway,
}

/// What a `via: delegated` audience's credential is (ADR-0041 decision 1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Credential {
    /// A bearer, placed as `Authorization: Bearer <token>` (ADR-0035): the default.
    #[default]
    Bearer,
    /// A user name and a secret (a password or a personal access token), placed as
    /// `Authorization: Basic base64(user:secret)`. Gateway-placed only: a password never reaches a
    /// pool VM (ADR-0041 decision 2).
    Basic,
}

/// One downstream audience and which backend serves it. An unknown key stops the start: the settings here decide where
/// a credential is placed, and a misspelled `inject` must not fall back to the default silently (ADR-0040).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceConfig {
    /// Audience value as written into `aud`.
    pub name: String,
    /// Backend that mints for it; `none` for an audience reached without a credential
    /// (ADR-0025 decision 8): its route carries `credential: none`, `POST /v1/token`
    /// refuses it, and `egress`, `rules` and `ca_file` apply as for any other.
    pub via: Backend,
    /// Maximum token lifetime in seconds (default 900).
    #[serde(default = "default_max_ttl")]
    pub max_ttl: i64,
    /// Where the workload reaches this audience's API from the jail: `host:port` pairs the
    /// guest admits for the sandbox uid, returned by `GET /v1/me` (ADR-0020). Empty means
    /// tokens with nowhere to spend them: the jail reaches the broker only.
    #[serde(default, deserialize_with = "endpoints")]
    pub egress: Vec<Endpoint>,
    /// What the workload may ask of this audience through the egress proxy (ADR-0025
    /// decision 4): `{ method, path }` rules in nono's `endpoint_rules` shape, `method` an
    /// HTTP method or `*`, `path` a glob (`*` one segment, `**` zero or more). Empty admits
    /// every method and path; once any rule exists, a request outside them is refused.
    #[serde(default, deserialize_with = "strict::rules")]
    pub rules: Vec<EndpointRule>,
    /// A PEM file of CA certificates the egress proxy trusts for this audience's endpoints
    /// instead of the Mozilla roots (ADR-0025 amended): an upstream on a private PKI. Read
    /// at start, refused if it holds no certificate, carried to the guest on the route.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// `via: secret` (ADR-0032): the file holding the operator's credential for this
    /// audience and nothing else, a mounted Secret. Read once at start; missing or empty
    /// refuses the start. Required with `via: secret`, refused with any other backend.
    #[serde(default)]
    pub secret_file: Option<PathBuf>,
    /// `via: secret`: the request header the proxy sets, lowercase. `authorization` (the
    /// default) sends `Bearer <credential>`; any other name (`x-api-key`) sends the bare
    /// credential, and the proxy recognises the phantom in that header too.
    #[serde(default = "default_secret_header")]
    pub secret_header: String,
    /// `via: secret`: headers the proxy adds beside the credential on every credentialed
    /// request (Anthropic's `anthropic-beta: oauth-2025-04-20` for an OAuth token). Public
    /// material, carried to the proxy with the token.
    #[serde(default, deserialize_with = "strict::headers")]
    pub secret_extra_headers: Vec<HeaderPair>,
    /// `via: delegated` (ADR-0035): the request header the proxy sets for the caller's
    /// delegated credential, lowercase; `authorization` (the default) sends a bearer.
    #[serde(default = "default_secret_header")]
    pub header: String,
    /// `via: delegated`: headers the proxy adds beside the delegated credential (Anthropic's
    /// `anthropic-beta: oauth-2025-04-20` for a session token). Public material.
    #[serde(default, deserialize_with = "strict::headers")]
    pub extra_headers: Vec<HeaderPair>,
    /// `via: delegated`: how the broker renews the delegated bearer from its refresh token
    /// (ADR-0035 decision 5). Absent, the claim cannot outlast the bearer.
    #[serde(default)]
    pub refresh: Option<DelegationRefresh>,
    /// Where the credential is placed (ADR-0040): `proxy` (default) or `gateway`. For `gateway`
    /// the broker checks at start what decision 1 requires; the credential is bound to the exact
    /// authorities of this audience's `egress`.
    #[serde(default)]
    pub inject: Inject,
    /// What the audience is for (ADR-0063 decision 2): `api` (default) or `registry`, a registry the claim's image
    /// may be pulled from and nothing the workload may call.
    #[serde(default)]
    pub role: AudienceRole,
    /// What the delegated credential is (ADR-0041): `bearer` (default) or `basic`.
    #[serde(default)]
    pub credential: Credential,
    /// ADR-0053: the namespaces this audience is usable from, each with its own `rules`. Absent,
    /// the audience is usable from every namespace with the top-level `rules` (unchanged).
    /// Present, the map is the whole of where it is usable, and the top-level `rules` must be empty.
    #[serde(default)]
    pub namespaces: Option<std::collections::BTreeMap<String, NamespaceRules>>,
    /// Whether the egress proxy matches bait in the request bodies of this audience's routes
    /// (ADR-0069 decision 6): `match` (the default) or `skip`, for an audience whose bodies
    /// carry the agent's own conversation, a model API, where a bait value the agent read
    /// and quoted would end its run. Under `skip` the headers, the path and the query are
    /// still matched. For the audiences of this file; a bundle-defined audience has no mark.
    #[serde(default)]
    pub traps_body: TrapsBody,
    /// How the egress proxy negotiates the TLS key exchange with this audience's endpoints
    /// (roadmap 19, register row K-2): `hybrid-first` (the default) or `hybrid-only`, which
    /// refuses an upstream that does not negotiate X25519MLKEM768. Carried on the route. Refused
    /// with `inject: gateway`, whose upstream TLS the gateway originates. For the audiences of
    /// this file; a bundle-defined audience carries notaio's signed `keyExchange` (ADR-0089).
    #[serde(default)]
    pub key_exchange: mediatore_proto::tls::KeyExchange,
    /// `via: secret` (ADR-0099 decision 2): what the audience answers a claim made at an issuer
    /// with no `session` or `entra` block, whose subject nothing re-checks after the claim is
    /// made: `allow` (the earlier behaviour) or `refuse` (`403 sessionless_refused`). Required
    /// when any configured issuer is session-less; refused with any other backend.
    #[serde(default)]
    pub sessionless: Option<mediatore_api::Sessionless>,
    /// The operator's statement that this audience's credential may be handed to the egress
    /// proxy on the pool VM (ADR-0098): required for `via: secret` and `via: delegated` under
    /// `inject: proxy`, where the credential itself (an API key until it is rotated, a session
    /// as long as its issuer keeps it) reaches the VM, not a token that lives fifteen minutes.
    /// Refused where it states nothing: under `inject: gateway` and for any other backend.
    #[serde(default)]
    pub allow_long_lived_on_vm: bool,
}

/// One namespace of an audience's `namespaces` (ADR-0053 decision 1). A typo in the field is a
/// start error, never an entry with no rules.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceRules {
    /// What the workload may ask of the audience from this namespace. Must be non-empty: an
    /// empty list means every method and path (ADR-0053 decision 3).
    #[serde(default, deserialize_with = "strict::rules")]
    pub rules: Vec<EndpointRule>,
}

impl AudienceConfig {
    /// The per-namespace rules of a scoped audience, `None` for an unscoped one (ADR-0053 decision 4). The one
    /// place the broker reads them from: the API, the proxy's routes, the gateway's routes and the watcher
    /// each hold this map and ask it for the claim's namespace; a namespace it lacks is not usable there.
    #[must_use]
    pub fn scoped_rules(&self) -> Option<std::collections::BTreeMap<String, Vec<EndpointRule>>> {
        self.namespaces.as_ref().map(|m| {
            m.iter()
                .map(|(ns, n)| (ns.clone(), n.rules.clone()))
                .collect()
        })
    }

    /// The request header this audience's credential goes in, lowercase: `secret_header` for
    /// `via: secret`, `header` for `via: delegated`, `authorization` (a bearer) otherwise.
    fn credential_header(&self) -> &str {
        match self.via {
            Backend::Secret => &self.secret_header,
            Backend::Delegated => &self.header,
            _ => "authorization",
        }
    }

    /// What the shadow comparison compares with a signed definition (ADR-0055 decision 8).
    #[must_use]
    pub fn shape(&self) -> mediatore_claims::audience::Shape {
        let backend = match self.via {
            Backend::Sts => "sts",
            Backend::Secret => "secret",
            Backend::Delegated => "delegated",
            Backend::EntraObo => "entra-obo",
            Backend::None => "none",
        };
        let placement = match self.inject {
            Inject::Proxy => "proxy",
            Inject::Gateway => "gateway",
        };
        let format = match (self.via, self.credential) {
            (Backend::Delegated, Credential::Basic) => "basic",
            _ => "bearer",
        };
        let role = match self.role {
            AudienceRole::Api => "api",
            AudienceRole::Registry => "registry",
        };
        mediatore_claims::audience::Shape::new(
            role,
            backend,
            placement,
            format,
            self.credential_header(),
            self.public_extra_headers().iter().map(|h| h.name.clone()),
            self.egress.iter().map(ToString::to_string),
            self.rules
                .iter()
                .map(|r| (r.method.clone(), r.path.clone())),
            self.max_ttl,
        )
        .with_traps_body_skip(self.traps_body == TrapsBody::Skip)
        .with_hybrid_only(self.key_exchange == mediatore_proto::tls::KeyExchange::HybridOnly)
    }

    /// The public headers placed beside the credential (`secret_extra_headers`, `extra_headers`).
    fn public_extra_headers(&self) -> &[HeaderPair] {
        match self.via {
            Backend::Secret => &self.secret_extra_headers,
            Backend::Delegated => &self.extra_headers,
            _ => &[],
        }
    }

    /// What the gateway places for this audience (ADR-0040 decisions 2 and 4): one route per
    /// exact authority of `egress`, with the rules, the credential header and the public extra
    /// headers. Empty unless the audience is `inject: gateway`. A credential is added only for a
    /// request whose authority is one of these and that one of the rules admits.
    #[must_use]
    pub fn inject_routes(&self) -> Vec<InjectRoute> {
        if self.inject != Inject::Gateway {
            return Vec::new();
        }
        self.egress
            .iter()
            .map(|e| InjectRoute {
                audience: self.name.clone(),
                endpoint: e.clone(),
                rules: self.rules.clone(),
                header: self.credential_header().to_owned(),
                extra_headers: self.public_extra_headers().to_vec(),
            })
            .collect()
    }
}

/// Where a delegated credential is refreshed (ADR-0035 decision 5): the operator's values,
/// never a default of the broker's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRefresh {
    /// The OAuth token endpoint; `https` outside `dev_mode`.
    pub token_endpoint: String,
    /// The public client the refresh token was issued to.
    pub client_id: String,
    /// The scope to ask for, if the endpoint wants one.
    #[serde(default)]
    pub scope: Option<String>,
}

fn default_secret_header() -> String {
    "authorization".to_owned()
}

fn default_max_ttl() -> i64 {
    900
}

/// The longest `max_ttl` an audience may have, in seconds, wherever its credential is placed.
/// `max_ttl` bounds how long a proxy keeps the credential it was handed before it asks the
/// broker again, so the claim's release reaches it within this; a value above it is refused at
/// start (ADR-0098). A credential the gateway places has its own lower cap (ADR-0040).
pub const AUDIENCE_MAX_TTL_CEILING_SECS: i64 = 3600;

/// `host:port` strings into endpoints; one malformed entry fails the whole config.
fn endpoints<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Endpoint>, D::Error> {
    let raw: Vec<String> = Vec::deserialize(d)?;
    raw.iter()
        .map(|s| s.parse::<Endpoint>().map_err(serde::de::Error::custom))
        .collect()
}

/// A registry the pool's images live in and the operator's credential for pulling from it
/// (ADR-0022): handed by `GET /v1/me` to the guest whose claim names that registry. Since
/// ADR-0029 also where the pool reaches it from: with `gateways` set every entry needs a
/// `reach`, and an entry may carry no credential at all (an anonymous mirror on the
/// segment or behind a gateway's registry leg, ADR-0038), declared by its host and its reach
/// alone.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryConfig {
    /// The registry as a reference names it (`ghcr.io`, `registry.internal:5000`,
    /// `docker.io`).
    pub host: String,
    /// The login; with `password_file`, or neither.
    #[serde(default)]
    pub username: Option<String>,
    /// File holding the password or token, read at start; with `username`, or neither.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// How a gateway-era pool reaches this registry (ADR-0029 decision 2). Required once
    /// `gateways` is set; a claim naming a registry with none is refused.
    #[serde(default)]
    pub reach: Option<RegistryReach>,
}

/// Where a pool VM on the routeless sandbox segment finds a registry (ADR-0029 decision 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryReach {
    /// A registry or pull-through mirror with an address on the segment, reached at layer
    /// 2; the pool's host table admits its address (`/etc/mediatore/registries`).
    Segment,
    /// A registry behind a gateway's registry leg (ADR-0038): the guest dials the gateway at
    /// the leg's port with the registry's own name, `MEDIATORE_RELAY_REGISTRIES`, and the
    /// host table admits that destination to root alone. A credential may be carried: the TLS
    /// is the registry's, end to end.
    Relay,
}

impl RegistryConfig {
    /// The login and the password file, when the entry carries a credential.
    #[must_use]
    pub fn credential(&self) -> Option<(&str, &Path)> {
        match (&self.username, &self.password_file) {
            (Some(u), Some(p)) => Some((u.as_str(), p.as_path())),
            _ => None,
        }
    }
}

/// STS signing material.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StsConfig {
    /// `iss` for self-issued tokens.
    pub issuer: String,
    /// Key id written into the JWS header.
    pub kid: String,
    /// PEM file with the EC P-256 private key. The public JWKS is derived from it.
    pub signing_key_file: PathBuf,
    /// A JWKS document of earlier signing keys, published after the current one and never
    /// signed with: across a rotation, the document `/.well-known/jwks.json` served before it,
    /// kept for at least the longest `max_ttl` so tokens minted under the old key verify until
    /// they expire. Public keys only; a key with private members refuses the start.
    #[serde(default)]
    pub previous_jwks_file: Option<PathBuf>,
}

/// Listeners.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    /// User-facing HTTPS (terminated upstream by Traefik) or plain HTTP in dev.
    #[serde(default = "default_user_addr")]
    pub user: String,
    /// Sandbox-facing mTLS listener.
    #[serde(default = "default_sandbox_addr")]
    pub sandbox: String,
}

fn default_user_addr() -> String {
    "0.0.0.0:8080".into()
}
fn default_sandbox_addr() -> String {
    "0.0.0.0:8443".into()
}

/// Where entries are declared (ADR-0006): the cluster that hosts the downstream SPIRE
/// server's controller manager.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntriesSection {
    /// `spec.className` on every `ClusterStaticEntry`; must equal the controller manager's
    /// class (the hardened chart ignores classless resources).
    pub class_name: String,
    /// Kubeconfig for that cluster; unset means in-cluster (the homelab collapse).
    #[serde(default)]
    pub kubeconfig: Option<PathBuf>,
    /// Seconds a declaration may take to become `set` before the bind fails (default 30).
    #[serde(default = "default_ready_timeout_secs")]
    pub ready_timeout_secs: u64,
    /// `x509SVIDTTL` on claim entries, a Go duration (default `15m`, the most it may be:
    /// ADR-0027 decision 7; admission caps any entry at `4h`). Never more than the claim
    /// has left.
    #[serde(default = "default_claim_svid_ttl")]
    pub claim_svid_ttl: String,
}

fn default_ready_timeout_secs() -> u64 {
    30
}
fn default_claim_svid_ttl() -> String {
    "15m".into()
}

impl EntriesSection {
    /// The TTL parsed and bounded (ADR-0027 decision 7).
    ///
    /// # Errors
    /// Not a duration of hours, minutes and seconds, zero, or more than
    /// [`mediatore_spire::MAX_CLAIM_SVID_TTL`].
    pub fn claim_svid_ttl(&self) -> anyhow::Result<std::time::Duration> {
        let ttl = mediatore_spire::parse_go_duration(&self.claim_svid_ttl)
            .map_err(|e| anyhow::anyhow!("spire.entries.claim_svid_ttl: {e}"))?;
        anyhow::ensure!(
            ttl <= mediatore_spire::MAX_CLAIM_SVID_TTL,
            "spire.entries.claim_svid_ttl: {} is more than {}s, the most a claim SVID may live (ADR-0027 decision 7)",
            self.claim_svid_ttl,
            mediatore_spire::MAX_CLAIM_SVID_TTL.as_secs()
        );
        Ok(ttl)
    }
}

impl TryFrom<&EntriesSection> for mediatore_spire::EntriesConfig {
    type Error = anyhow::Error;

    fn try_from(e: &EntriesSection) -> anyhow::Result<Self> {
        Ok(Self {
            class_name: e.class_name.clone(),
            ready_timeout: std::time::Duration::from_secs(e.ready_timeout_secs),
            claim_svid_ttl: e.claim_svid_ttl()?,
        })
    }
}

/// SPIRE-facing configuration. Required outside `dev_mode`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpireConfig {
    /// Workload API socket the broker fetches its own SVID from (ADR-0007), e.g.
    /// `unix:///run/spire/sockets/spire-agent.sock`.
    pub workload_api_socket: String,
    /// Registration entries.
    pub entries: EntriesSection,
}

/// The claim watcher (ADR-0011). Runs only outside `dev_mode`; every field has a default.
// The `_secs` suffix is the unit, part of the config file's contract (as in `EntriesSection`).
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatcherSection {
    /// Seconds between resyncs: records whose claim is gone are released and orphan
    /// entries swept (default 300).
    #[serde(default = "default_resync_secs")]
    pub resync_secs: u64,
    /// Seconds a `Bound` claim may stay unresolved (no certificate, no registered node)
    /// before it is failed and deleted (default 60).
    #[serde(default = "default_resolve_timeout_secs")]
    pub resolve_timeout_secs: u64,
    /// Lease duration in seconds for leader election; renewed every third (default 15).
    #[serde(default = "default_lease_duration_secs")]
    pub lease_duration_secs: u64,
    /// The pools whose machines attest with `x509pop` and not with a TPM (ADR-0049
    /// decision 9), each as `<namespace>/<pool>`: the operator's statement, per pool, of the
    /// trust extended to its hosts. A machine of a listed pool gets an `x509pop` node entry
    /// from its `attestationSubject` and its Provider's identity (ADR-0104), and never a TPM
    /// one; every other machine is `tpm`. Empty by default: every machine is `tpm`.
    #[serde(default)]
    pub x509pop_pools: Vec<String>,
    /// Where a machine's `Provider` is read when the machine's own namespace holds none
    /// (ADR-0049 decision 10): banlieue's `--provider-namespace` (banlieue ADR-0133). Unset
    /// by default: a Provider is read in the machine's namespace only. Read only for the
    /// machines of `x509pop_pools`.
    #[serde(default)]
    pub provider_namespace: Option<String>,
    /// Seconds the watcher's Lease may go unrenewed before `POST /v1/claims` refuses new claims
    /// with `503 lease_stale` (ADR-0099 decision 3): nothing would bind them. Default 300; `0`
    /// turns the refusal off; otherwise at least twice `lease_duration_secs`.
    #[serde(default = "default_refuse_claims_after_stale_lease_secs")]
    pub refuse_claims_after_stale_lease_secs: u64,
}

impl WatcherSection {
    /// Refuse an `x509pop_pools` entry that is not `<namespace>/<pool>` or is listed twice,
    /// and a `provider_namespace` that is no namespace. A pool silently not matched would
    /// leave its machines on the TPM attestor: the opposite of what the operator stated.
    fn validate(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.x509pop_pools {
            let named = entry.split_once('/').filter(|(namespace, pool)| {
                mediatore_proto::is_dns_label(namespace) && is_pool_name(pool)
            });
            if named.is_none() {
                anyhow::bail!(
                    "watcher.x509pop_pools: {entry:?} is not <namespace>/<pool> (a namespace, one slash, a pool name)"
                );
            }
            if !seen.insert(entry.as_str()) {
                anyhow::bail!("watcher.x509pop_pools lists {entry:?} twice");
            }
        }
        if let Some(namespace) = &self.provider_namespace
            && !mediatore_proto::is_dns_label(namespace)
        {
            anyhow::bail!("watcher.provider_namespace: {namespace:?} is not a namespace name");
        }
        let stale = self.refuse_claims_after_stale_lease_secs;
        if stale != 0 && stale < self.lease_duration_secs.saturating_mul(2) {
            anyhow::bail!(
                "watcher.refuse_claims_after_stale_lease_secs ({stale}) must be 0 (off) or at least twice lease_duration_secs ({}): below it a renewal's normal jitter refuses claims (ADR-0099 decision 3)",
                self.lease_duration_secs
            );
        }
        Ok(())
    }

    /// The stale-Lease threshold as the front door reads it: `None` when off.
    #[must_use]
    pub fn stale_lease_refusal(&self) -> Option<std::time::Duration> {
        (self.refuse_claims_after_stale_lease_secs != 0)
            .then(|| std::time::Duration::from_secs(self.refuse_claims_after_stale_lease_secs))
    }

    /// `x509pop_pools` as the watcher reads it.
    #[must_use]
    pub fn x509pop_pool_set(&self) -> std::collections::BTreeSet<String> {
        self.x509pop_pools.iter().cloned().collect()
    }
}

/// A `VirtualMachinePool` name as a machine's `banlieue.io/pool` label carries it: at most
/// 63 of lowercase letters, digits, dashes and dots, beginning and ending with a letter or a
/// digit (a resource name short enough to be a label value).
fn is_pool_name(s: &str) -> bool {
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&s.len())
        && s.bytes().all(|b| edge(b) || b == b'-' || b == b'.')
        && s.bytes().next().is_some_and(edge)
        && s.bytes().last().is_some_and(edge)
}

fn default_resync_secs() -> u64 {
    300
}
fn default_resolve_timeout_secs() -> u64 {
    60
}
fn default_lease_duration_secs() -> u64 {
    15
}
const fn default_refuse_claims_after_stale_lease_secs() -> u64 {
    300
}

impl Default for WatcherSection {
    fn default() -> Self {
        Self {
            resync_secs: default_resync_secs(),
            resolve_timeout_secs: default_resolve_timeout_secs(),
            lease_duration_secs: default_lease_duration_secs(),
            x509pop_pools: Vec::new(),
            provider_namespace: None,
            refuse_claims_after_stale_lease_secs: default_refuse_claims_after_stale_lease_secs(),
        }
    }
}

/// `AgentSandbox` resources the user API creates (ADR-0008 decision 4, ADR-0046).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxesSection {
    /// Where the teams are defined (ADR-0121 decision 9): `objects`, one `SandboxNamespace` each,
    /// read live; or `file`, the default and deprecated outside `dev_mode`: `namespaces`,
    /// `pools`, `policy.namespaces`, `policy.sources` and `watcher.x509pop_pools`, read once.
    /// Never both.
    #[serde(default)]
    pub source: TeamSource,
    /// Namespace `POST /v1/claims` creates sandboxes in, the single-namespace form. The
    /// `VirtualMachinePool` a request names must live there (the claim's `poolRef` is a
    /// same-namespace reference). `None` is "not written": the default is `sandboxes`, and
    /// with `namespaces` set the key must not be written at all (ADR-0046 decisions 3, 14).
    #[serde(default)]
    pub namespace: Option<String>,
    /// Namespace to the groups whose members may create sandboxes there (ADR-0046 decision 3).
    /// Exclusive with `namespace`; with it set there is no default namespace.
    #[serde(default)]
    pub namespaces: Option<std::collections::BTreeMap<String, NamespaceEntry>>,
    /// The longest lifetime a claim may ask for, in seconds, through either front door
    /// (`ttl_seconds` on `POST /v1/claims`, `spec.ttlSeconds` on an `AgentSandbox`), with or
    /// without a policy: above it the API answers `400 ttl_exceeds_maximum` and the reconciler
    /// fails the sandbox, before anything exists (ADR-0008 decision 9, amended 2026-11-26). A
    /// policy's lease only narrows it. Positive. Default `86400`, one day. The gateways'
    /// tunnel cap (`TUNNEL_MAX_SECS`, `image/gateway/env.example`, 900 s by default) bounds one
    /// tunnel, not a claim: a claim's client opens a new one, which is checked again. Read at
    /// creation only: a claim already bound is not released when the key is lowered.
    #[serde(default = "default_max_ttl_seconds")]
    pub max_ttl_seconds: u32,
    /// The issuers an `AgentSandbox` created through the Kubernetes API (not by
    /// `POST /v1/claims`) may name in `spec.subject.issuer` (ADR-0072 decision 4): the issuers
    /// the API server's users come from. Each must equal an `issuers[].url` byte for byte and
    /// appear once. Not written: the one issuer when there is one, none when there are two
    /// or more ([`Config::declarative_issuers`]). `[]` closes the declarative path.
    #[serde(default)]
    pub declarative_issuers: Option<Vec<String>>,
    /// The live sandboxes (`Pending` and `Bound`) one issuer-qualified subject may hold at once,
    /// counted in every namespace, through either front door (ADR-0100). Positive. Default
    /// `10`. A namespace may set its own value, and one for `ServiceAccount` subjects
    /// ([`NamespaceEntry`]). A soft cap: see ADR-0100 for the overshoot.
    #[serde(default = "default_max_live_per_subject")]
    pub max_live_per_subject: u32,
    /// How long a claim may stay `Pending`, in seconds from its creation, before the broker
    /// releases it and fails its sandbox with `PendingTimeout` (ADR-0100). Positive and below
    /// `max_ttl_seconds`. Default `600`. A pool may set its own (`pools`). A claim never waits
    /// longer than its own `ttlSeconds`, whichever value applies.
    #[serde(default = "default_pending_timeout_secs")]
    pub pending_timeout_secs: u32,
    /// Per pool, as `<namespace>/<pool>`: what a pool sets for itself (ADR-0100). A claim that
    /// selects its pool by label takes the default until a pool is chosen.
    #[serde(default)]
    pub pools: Option<std::collections::BTreeMap<String, PoolEntry>>,
}

/// `sandboxes.source` (ADR-0121 decision 9).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TeamSource {
    /// This file.
    #[default]
    File,
    /// The cluster's `SandboxNamespace`s.
    Objects,
}

impl Default for SandboxesSection {
    fn default() -> Self {
        Self {
            source: TeamSource::File,
            namespace: None,
            namespaces: None,
            max_ttl_seconds: default_max_ttl_seconds(),
            declarative_issuers: None,
            max_live_per_subject: default_max_live_per_subject(),
            pending_timeout_secs: default_pending_timeout_secs(),
            pools: None,
        }
    }
}

fn default_max_live_per_subject() -> u32 {
    mediatore_claims::limits::DEFAULT_MAX_LIVE_PER_SUBJECT
}

fn default_pending_timeout_secs() -> u32 {
    mediatore_claims::limits::DEFAULT_PENDING_TIMEOUT_SECS
}

/// One pool of `sandboxes.pools` (ADR-0100). A typo in the field is a start error.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolEntry {
    /// This pool's `pending_timeout_secs`: a pool that boots in a second may set `60`, one that
    /// clones a VM in minutes more than the default. Positive and below `max_ttl_seconds`.
    pub pending_timeout_secs: u32,
}

fn default_max_ttl_seconds() -> u32 {
    mediatore_proto::DEFAULT_MAX_TTL_SECONDS
}

/// One namespace of `sandboxes.namespaces`. A typo in the field is a start error, never an
/// entry with no groups (ADR-0046 decision 3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceEntry {
    /// Groups of which a caller must hold at least one, matched exactly (ADR-0046 decision 2).
    /// Required and non-empty.
    pub groups: Vec<String>,
    /// The issuers whose tokens `groups` are read from (ADR-0074): each an `issuers[].url`,
    /// byte for byte, once. Required when the broker trusts two or more issuers; with one,
    /// optional and read as that issuer.
    #[serde(default)]
    pub issuers: Option<Vec<String>>,
    /// This namespace's `sandboxes.max_live_per_subject` for a person (ADR-0100). Not written:
    /// the section's value. Positive.
    #[serde(default)]
    pub max_live_per_subject: Option<u32>,
    /// This namespace's cap for a `ServiceAccount` subject (`system:serviceaccount:...`), such as
    /// one CI identity creating sandboxes for a team (ADR-0100). Not written: the namespace's
    /// `max_live_per_subject`, then the section's. Positive.
    #[serde(default)]
    pub max_live_per_service_account: Option<u32>,
}

fn default_sandbox_namespace() -> String {
    "sandboxes".into()
}

impl SandboxesSection {
    /// The single namespace: the one written, or `sandboxes`. Meaningful only without
    /// `namespaces`, which [`Config::parse`] guarantees by refusing both.
    #[must_use]
    pub fn single_namespace(&self) -> String {
        self.namespace
            .clone()
            .unwrap_or_else(default_sandbox_namespace)
    }

    /// What the user API serves (ADR-0046 decision 3): the map when `namespaces` is set,
    /// otherwise the single open namespace, exactly as before. `issuers` are the configured
    /// `issuers[].url`: an entry without `issuers` is read from them, which [`Self::validate`]
    /// allows only when there is one (ADR-0074 decision 3).
    #[must_use]
    pub fn resolve(&self, issuers: &[String]) -> Namespaces {
        // This file opens none: the broker reads them from the objects.
        if self.source == TeamSource::Objects {
            return Namespaces::Map(std::collections::BTreeMap::new());
        }
        match &self.namespaces {
            Some(map) => Namespaces::Map(
                map.iter()
                    .map(|(ns, e)| {
                        (
                            ns.clone(),
                            NamespaceGrant {
                                groups: e.groups.clone(),
                                issuers: e.issuers.clone().unwrap_or_else(|| issuers.to_vec()),
                            },
                        )
                    })
                    .collect(),
            ),
            None => Namespaces::Single(self.single_namespace()),
        }
    }

    /// ADR-0074 decision 2: with two or more issuers every entry lists its issuers; any list
    /// written is non-empty, names configured issuers byte for byte and each once.
    fn validate_namespace_issuers(
        ns: &str,
        entry: &NamespaceEntry,
        issuers: &[String],
    ) -> anyhow::Result<()> {
        let Some(listed) = &entry.issuers else {
            if issuers.len() >= 2 {
                anyhow::bail!(
                    "sandboxes.namespaces.{ns}.issuers is not set: with {} issuers a namespace's groups must say which issuers they are read from, or a group of the same name at another issuer would admit its members (ADR-0074)",
                    issuers.len()
                );
            }
            return Ok(());
        };
        if listed.is_empty() {
            anyhow::bail!(
                "sandboxes.namespaces.{ns}.issuers is empty: list the issuers (issuers[].url) whose tokens this namespace's groups are read from, or leave the key out with a single issuer (ADR-0074)"
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for issuer in listed {
            if !issuers.iter().any(|i| i == issuer) {
                anyhow::bail!(
                    "sandboxes.namespaces.{ns}.issuers: {issuer:?} is not the url of a configured issuer, byte for byte (ADR-0074)"
                );
            }
            if !seen.insert(issuer.as_str()) {
                anyhow::bail!(
                    "sandboxes.namespaces.{ns}.issuers: {issuer:?} is listed twice (ADR-0074)"
                );
            }
        }
        Ok(())
    }

    /// ADR-0072 decision 4: `declarative_issuers`, when written, names configured issuers byte
    /// for byte and each once, so a typo is a start error and not a silently closed path.
    fn validate_declarative_issuers(&self, issuers: &[String]) -> anyhow::Result<()> {
        let Some(listed) = &self.declarative_issuers else {
            return Ok(());
        };
        let mut seen = std::collections::BTreeSet::new();
        for issuer in listed {
            if !issuers.iter().any(|i| i == issuer) {
                anyhow::bail!(
                    "sandboxes.declarative_issuers: {issuer:?} is not the url of a configured issuer, byte for byte (ADR-0072)"
                );
            }
            if !seen.insert(issuer.as_str()) {
                anyhow::bail!(
                    "sandboxes.declarative_issuers: {issuer:?} is listed twice (ADR-0072)"
                );
            }
        }
        Ok(())
    }

    /// ADR-0046 decision 14, each refusal naming the key and the value; the ceiling of
    /// ADR-0008 decision 9 (amended 2026-11-26), which zero would turn into "no claim at all";
    /// the issuers of each entry (ADR-0074) and the declarative issuers (ADR-0072), against
    /// the configured `issuers[].url`.
    /// ADR-0100: the per-subject caps are positive, and every pending timeout is positive and
    /// below `max_ttl_seconds`, the longest deadline a claim may have; a pool key is
    /// `<namespace>/<pool>`.
    fn validate_load_bounds(&self) -> anyhow::Result<()> {
        if self.max_live_per_subject == 0 {
            anyhow::bail!(
                "sandboxes.max_live_per_subject must be positive: the live sandboxes one subject may hold (default {}, ADR-0100)",
                default_max_live_per_subject()
            );
        }
        for (ns, entry) in self.namespaces.iter().flatten() {
            for (key, value) in [
                ("max_live_per_subject", entry.max_live_per_subject),
                (
                    "max_live_per_service_account",
                    entry.max_live_per_service_account,
                ),
            ] {
                if value == Some(0) {
                    anyhow::bail!(
                        "sandboxes.namespaces.{ns}.{key} must be positive; leave it out for the section's value (ADR-0100)"
                    );
                }
            }
        }
        let max = self.max_ttl_seconds;
        let check = |at: &str, secs: u32| {
            if secs == 0 || secs >= max {
                anyhow::bail!(
                    "{at} is {secs}: a pending timeout must be positive and below sandboxes.max_ttl_seconds ({max}), the longest deadline a claim may have (ADR-0100)"
                );
            }
            Ok(())
        };
        check("sandboxes.pending_timeout_secs", self.pending_timeout_secs)?;
        for (key, pool) in self.pools.iter().flatten() {
            let well_formed = key.split_once('/').is_some_and(|(ns, name)| {
                mediatore_proto::is_dns_label(ns) && mediatore_proto::is_dns_label(name)
            });
            if !well_formed {
                anyhow::bail!(
                    "sandboxes.pools: key {key:?} is not <namespace>/<pool>, each an RFC 1123 label (ADR-0100)"
                );
            }
            check(
                &format!("sandboxes.pools.{key}.pending_timeout_secs"),
                pool.pending_timeout_secs,
            )?;
        }
        Ok(())
    }

    /// The per-subject caps as the reconciler applies them (ADR-0100).
    #[must_use]
    pub fn subject_caps(&self) -> mediatore_claims::limits::SubjectCaps {
        mediatore_claims::limits::SubjectCaps {
            teams: None,
            default: self.max_live_per_subject,
            namespaces: self
                .namespaces
                .iter()
                .flatten()
                .map(|(ns, e)| {
                    (
                        ns.clone(),
                        mediatore_claims::limits::NamespaceCaps {
                            per_subject: e.max_live_per_subject,
                            per_service_account: e.max_live_per_service_account,
                        },
                    )
                })
                .collect(),
        }
    }

    /// The pending timeouts as the reconciler applies them (ADR-0100).
    #[must_use]
    pub fn pending_timeouts(&self) -> mediatore_claims::limits::PendingTimeouts {
        let secs = |s: u32| std::time::Duration::from_secs(u64::from(s));
        mediatore_claims::limits::PendingTimeouts {
            teams: None,
            default: secs(self.pending_timeout_secs),
            pools: self
                .pools
                .iter()
                .flatten()
                .map(|(k, p)| (k.clone(), secs(p.pending_timeout_secs)))
                .collect(),
        }
    }

    fn validate(&self, issuers: &[String]) -> anyhow::Result<()> {
        self.validate_declarative_issuers(issuers)?;
        if self.max_ttl_seconds == 0 {
            anyhow::bail!(
                "sandboxes.max_ttl_seconds must be positive: it is the longest lifetime a claim may ask for, in seconds (default {})",
                default_max_ttl_seconds()
            );
        }
        self.validate_load_bounds()?;
        if self.source == TeamSource::Objects {
            for (key, written) in [
                ("namespace", self.namespace.is_some()),
                ("namespaces", self.namespaces.is_some()),
                ("pools", self.pools.is_some()),
            ] {
                anyhow::ensure!(!written, only_objects(&format!("sandboxes.{key}")));
            }
            return Ok(());
        }
        let Some(map) = &self.namespaces else {
            if self.single_namespace().trim().is_empty() {
                anyhow::bail!("sandboxes.namespace must not be empty");
            }
            return Ok(());
        };
        if let Some(ns) = &self.namespace {
            anyhow::bail!(
                "sandboxes.namespace ({ns:?}) is written together with sandboxes.namespaces: the two are exclusive, and with the map set there is no default namespace (ADR-0046 decision 3)"
            );
        }
        if map.is_empty() {
            anyhow::bail!(
                "sandboxes.namespaces is empty: list at least one namespace, or leave the key out for the single-namespace form (ADR-0046 decision 14)"
            );
        }
        for (ns, entry) in map {
            if !mediatore_proto::is_dns_label(ns) {
                anyhow::bail!(
                    "sandboxes.namespaces: key {ns:?} is not an RFC 1123 label (lowercase letters, digits and `-`, at most 63) (ADR-0046 decision 14)"
                );
            }
            if entry.groups.is_empty() {
                anyhow::bail!(
                    "sandboxes.namespaces.{ns}.groups is empty: list the groups whose members may claim there (ADR-0046 decision 14)"
                );
            }
            let mut seen = std::collections::BTreeSet::new();
            for g in &entry.groups {
                if g.trim().is_empty() || g.trim() != g {
                    anyhow::bail!(
                        "sandboxes.namespaces.{ns}.groups: {g:?} is empty or has leading or trailing whitespace (ADR-0046 decision 14)"
                    );
                }
                if !seen.insert(g.as_str()) {
                    anyhow::bail!(
                        "sandboxes.namespaces.{ns}.groups: {g:?} is listed twice (ADR-0046 decision 14)"
                    );
                }
            }
            Self::validate_namespace_issuers(ns, entry, issuers)?;
        }
        Ok(())
    }
}

/// The refusal of a key that says of a team what its object says (ADR-0121 decision 9).
fn only_objects(key: &str) -> String {
    format!(
        "{key} is written while sandboxes.source is objects: the teams are the cluster's SandboxNamespaces, never both; move it to the team's object and remove it here (ADR-0121)"
    )
}

/// One switch that weakens a control (ADR-0100 decision 7): its name in this file, its value
/// (or the issuer or audience it is set on), and what is not in force because of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakening {
    /// The setting, as this file spells it.
    pub switch: &'static str,
    /// Its value, or the issuer or audience it is set on.
    pub value: String,
    /// What is not in force.
    pub effect: &'static str,
}

impl Weakening {
    fn new(switch: &'static str, value: impl Into<String>, effect: &'static str) -> Self {
        Self {
            switch,
            value: value.into(),
            effect,
        }
    }
}

/// One `warn` line per weakening switch, the same fields every time so that a log query can
/// alert on any of them (ADR-0100 decision 7).
pub fn log_weakened(weakened: &[Weakening]) {
    for w in weakened {
        tracing::warn!(
            switch = w.switch,
            value = %w.value,
            effect = w.effect,
            "posture: a control is weakened by configuration"
        );
    }
}

/// The posture once, at start (ADR-0100, amending ADR-0086): one `info` line,
/// `posture at start`, with one field per control and its mode, the same pairs the
/// `mediatore.posture` gauge exports.
pub fn log_posture(posture: &[(PostureControl, PostureMode)]) {
    let pairs = posture
        .iter()
        .map(|(c, m)| format!("{}={}", c.as_str(), m.as_str()))
        .collect::<Vec<_>>()
        .join(" ");
    tracing::info!(posture = %pairs, "posture at start");
}

/// notaio's policy bundles, read, verified and compared with each sandbox in shadow
/// (ADR-0026). Absent, the broker reads no bundle and compares nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySection {
    /// The keys notaio signs bundles with (decision 2): from this file only, never from the
    /// cluster. List two versions of the key while notaio re-signs during a rotation.
    #[serde(default)]
    pub trusted_keys: Vec<mediatore_policy::TrustedKey>,
    /// Which signatures a bundle must carry (ADR-0085 decision 2): `hybrid` (the default since
    /// notaio v0.13.0), a valid Ed25519 **and** a valid ML-DSA-65 signature, each from a
    /// trusted key, or `any`, one valid signature from a trusted key. `hybrid` needs a trusted
    /// key of each algorithm, or the start is refused. Policy and audience bundles alike. The
    /// default is written here, not inherited from notaio's, so a notaio release never moves it.
    #[serde(default = "hybrid_signatures")]
    pub signatures: mediatore_policy::SignatureRequirement,
    /// Namespaces whose bundle `ConfigMap`s are read (decision 3). Empty means
    /// `[sandboxes.namespace]`, filled in at load.
    #[serde(default)]
    pub namespaces: Vec<String>,
    /// Whether a bundle's direct `egress[]` reaches the gateway (ADR-0030 decision 4):
    /// `shadow` (the default) serves today's answer and logs the difference, `enforce`
    /// serves the union. Per broker deployment, so per environment.
    #[serde(default)]
    pub egress: mediatore_claims::policy::EgressMode,
    /// Whether a claim must be under a verified bundle that grants what it asks for (ADR-0053
    /// decisions 9 to 16): `shadow` (the default) logs each refusal `enforce` would make,
    /// `enforce` refuses. Per broker deployment, so per environment.
    #[serde(default)]
    pub audiences: mediatore_claims::policy::EgressMode,
    /// Whether a running claim follows a newer bundle only while it is still inside it
    /// (ADR-0061 decision 5): `shadow` (the default) logs and records each refusal, `enforce`
    /// refuses, and only while `audiences` is `enforce` too.
    #[serde(default)]
    pub follow: mediatore_claims::policy::EgressMode,
    /// Whether each claim request's eligibility by the policy's signed groups is recorded
    /// (ADR-0066, built in shadow only): `off` (the default) reads and writes nothing,
    /// `shadow` writes one line per request and refuses nothing. `enforce` is not built and
    /// does not start, nor does any other value.
    #[serde(default)]
    pub eligibility: mediatore_claims::eligibility::EligibilityMode,
    /// Sandbox namespace to the policy namespaces it draws from (ADR-0054 decision 2).
    /// Optional: a namespace with no entry finds a policy in itself and nowhere else, and an
    /// entry is the whole of that namespace's sources (its own included only if listed).
    /// `namespaces` above says where bundles are read; this says who may run under them.
    /// No mapping is spelled by leaving the key out: present and empty does not start.
    #[serde(default)]
    pub sources: Option<std::collections::BTreeMap<String, PolicySourceEntry>>,
    /// Where audience definitions come from (ADR-0055 decision 8). Absent means `config`:
    /// `audiences[]` in this file, and no audience bundle is read.
    #[serde(default)]
    pub audience_definitions: Option<AudienceDefinitionsSection>,
    /// Tripwires on the VM (ADR-0069 decision 5): `off` (the default), `shadow` or `enforce`,
    /// for the whole broker. Under `off` the guests are handed no traps and
    /// `POST /v1/me/trip` answers `501`; under `shadow` a trip is recorded and ends nothing;
    /// under `enforce` it ends the claim. Any other value does not start. Under
    /// `audience_definitions.mode: bundles` an audience's `traps_body` is its bundle's signed
    /// `traps.body` (notaio ADR-0029).
    #[serde(default)]
    pub traps: TrapsMode,
    /// What each `denied` class does under `enforce` (ADR-0069 decision 10): `report` (the
    /// default) or `trip`, for `loopback_port`, `private_range` and `unknown_host`. Served to
    /// the guest with the mode. An unknown class or value does not start.
    #[serde(default)]
    pub traps_denied: DeniedSwitches,
}

/// `policy.signatures` when left out (ADR-0085): both halves of notaio's hybrid signature.
fn hybrid_signatures() -> mediatore_policy::SignatureRequirement {
    mediatore_policy::SignatureRequirement::Hybrid
}

/// The `tripwires` section (ADR-0070 decision 7): what each class decided past the jail does,
/// `report` (the default) or `trip`. There is no `off`: recording arms nothing. An unknown
/// class or value does not start, and neither does `trip` on a class that decisions 5 and 6
/// hold to `report` ([`TripClass::may_trip`]): the four `segment` classes, the authorizer's
/// two, `deny_outside_rendered` (a claim the authorizer names), and the two scoped to nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TripwiresSection {
    /// A handshake under a valid SVID of no admitted shape. `report` only.
    #[serde(default)]
    pub identity_shape: ClassAction,
    /// An admitted identity on a route of another kind.
    #[serde(default)]
    pub foreign_route: ClassAction,
    /// A path the sandbox listener does not serve.
    #[serde(default)]
    pub unknown_route: ClassAction,
    /// A claim identity with no record, a node identity not registered. `report` only.
    #[serde(default)]
    pub no_record: ClassAction,
    /// `POST /v1/token` for an audience in no route the claim's guest was handed.
    #[serde(default)]
    pub audience_outside_rendered: ClassAction,
    /// The authorizer asking about a uid the store never held. `report` only.
    #[serde(default)]
    pub claim_never_issued: ClassAction,
    /// The authorizer asking for a credential that is not gateway-placed. `report` only.
    #[serde(default)]
    pub credential_outside_inject: ClassAction,
    /// A gateway's reported deny for an authority the claim was never handed. `report` only:
    /// the claim is the one the authorizer's batch names (ADR-0070 decision 6, amended).
    #[serde(default)]
    pub deny_outside_rendered: ClassAction,
    /// A connection to a port a gateway does not serve. `report` only.
    #[serde(default)]
    pub gateway_port: ClassAction,
    /// A gateway user's connection outside its allowlist. `report` only.
    #[serde(default)]
    pub gateway_output: ClassAction,
    /// An inbound connection to a pool VM. `report` only.
    #[serde(default)]
    pub pool_inbound: ClassAction,
    /// A connection from a pool VM that its host table drops. `report` only.
    #[serde(default)]
    pub pool_output: ClassAction,
    /// ADR-0078 decision 5: the machines on the sandbox segment that are not pool members (the
    /// hosts' bridges, the gateways), by a name of `[a-z0-9.-]` to the addresses it holds there.
    /// A probe from one of these addresses reads `attribution=host` with that name. Empty by
    /// default; an address that does not parse, a name outside the grammar, a name with no
    /// address, an address under two names, more than 64 names or more than 16 addresses under
    /// one refuse the start.
    #[serde(default)]
    pub segment_hosts: std::collections::BTreeMap<String, Vec<std::net::IpAddr>>,
    /// ADR-0080: the deployment's trap catalogue, read by the broker alone, each claim handed
    /// a slice of it in `GET /v1/me`. Absent by default: no catalogue, the guest draws from
    /// its seeds, generated and derived entries as before.
    #[serde(default)]
    pub catalogue: Option<TrapCatalogueSection>,
    /// ADR-0079: a tripped VM held for its operator, running and cut, for a bounded time. Off
    /// by default (`hold_secs: 0`).
    #[serde(default)]
    pub quarantine: QuarantineSection,
}

/// `tripwires.quarantine` (ADR-0079 decisions 1 and 6): the operator's setting alone, never a
/// sandbox's, a bundle's or an audience's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineSection {
    /// How long a VM that contained its own trip is held before its claim is deleted, in
    /// seconds, and never past the claim's deadline. `0` (the default) is off. Above
    /// [`mediatore_proto::trip::MAX_QUARANTINE_SECS`] (four hours), or anything but `0` under
    /// `policy.traps: off`, refuses the start.
    #[serde(default)]
    pub hold_secs: u64,
    /// How many VMs this broker holds at once; a trip past it is destroyed at once. Default
    /// `2`, between `1` and [`mediatore_proto::trip::MAX_QUARANTINE_HELD`] (16).
    #[serde(default = "default_quarantine_max_held")]
    pub max_held: u32,
}

fn default_quarantine_max_held() -> u32 {
    2
}

impl Default for QuarantineSection {
    fn default() -> Self {
        Self {
            hold_secs: 0,
            max_held: default_quarantine_max_held(),
        }
    }
}

impl QuarantineSection {
    /// Whether the hold is on.
    #[must_use]
    pub const fn is_on(&self) -> bool {
        self.hold_secs > 0
    }

    /// The refusals of ADR-0079 decision 1, naming the key; `traps` is `policy.traps`.
    ///
    /// # Errors
    /// `hold_secs` above four hours, `hold_secs` set under `policy.traps: off`, or `max_held`
    /// outside `1..=16`.
    pub fn check(&self, traps: TrapsMode) -> anyhow::Result<()> {
        use mediatore_proto::trip::{MAX_QUARANTINE_HELD, MAX_QUARANTINE_SECS};
        if self.hold_secs > MAX_QUARANTINE_SECS {
            anyhow::bail!(
                "tripwires.quarantine.hold_secs is {}, above {MAX_QUARANTINE_SECS} (four hours): a longer hold is a forensic image, the hypervisor's job (ADR-0079 decision 1)",
                self.hold_secs
            );
        }
        if self.is_on() && traps == TrapsMode::Off {
            anyhow::bail!(
                "tripwires.quarantine.hold_secs is {} but policy.traps is off: no trip ever happens, so the hold would do nothing; set it to 0 or arm the traps (ADR-0079 decision 1)",
                self.hold_secs
            );
        }
        if !(1..=MAX_QUARANTINE_HELD).contains(&self.max_held) {
            anyhow::bail!(
                "tripwires.quarantine.max_held is {}, outside 1 to {MAX_QUARANTINE_HELD} (ADR-0079 decision 6)",
                self.max_held
            );
        }
        Ok(())
    }

    /// The hold as the reconciler takes it (`WatcherConfig::quarantine`).
    #[must_use]
    pub fn watcher(&self) -> mediatore_claims::watch::QuarantineConfig {
        mediatore_claims::watch::QuarantineConfig {
            hold: std::time::Duration::from_secs(self.hold_secs),
            max_held: self.max_held,
        }
    }
}

/// Where the deployment's trap catalogue comes from (ADR-0080 decision 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrapCatalogueSource {
    /// An operator's JSON `TrapCatalogue`, unsigned, mounted from a Secret of the broker's
    /// namespace.
    File,
    /// A `SandboxTrapCatalogue` signed by notaio (notaio ADR-0033), read from the Secret
    /// `<name>-traps` in notaio's namespace, verified under `policy.trusted_keys` and held to
    /// the floor `traps/<name>`.
    Bundle,
}

/// `tripwires.catalogue` (ADR-0080 decision 2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrapCatalogueSection {
    /// `file` or `bundle`.
    pub source: TrapCatalogueSource,
    /// Under `source: file`, the JSON catalogue's path.
    #[serde(default)]
    pub file: Option<PathBuf>,
    /// Under `source: bundle`, notaio's namespace, where the catalogue's Secret is.
    #[serde(default)]
    pub namespace: Option<String>,
    /// Under `source: bundle`, the `SandboxTrapCatalogue`'s name; the Secret is `<name>-traps`.
    #[serde(default)]
    pub name: Option<String>,
    /// The slice key (decision 4): 32 raw bytes or 64 hex characters, from the Secret
    /// `mediatore-traps-slice`. Required with any source.
    #[serde(default)]
    pub slice_key_file: Option<PathBuf>,
}

impl TripwiresSection {
    /// What `class` does. A `denied` class is not of this section (`policy.traps_denied`).
    #[must_use]
    pub const fn action(&self, class: TripClass) -> ClassAction {
        match class {
            TripClass::IdentityShape => self.identity_shape,
            TripClass::ForeignRoute => self.foreign_route,
            TripClass::UnknownRoute => self.unknown_route,
            TripClass::NoRecord => self.no_record,
            TripClass::AudienceOutsideRendered => self.audience_outside_rendered,
            TripClass::ClaimNeverIssued => self.claim_never_issued,
            TripClass::CredentialOutsideInject => self.credential_outside_inject,
            TripClass::DenyOutsideRendered => self.deny_outside_rendered,
            TripClass::GatewayPort => self.gateway_port,
            TripClass::GatewayOutput => self.gateway_output,
            TripClass::PoolInbound => self.pool_inbound,
            TripClass::PoolOutput => self.pool_output,
            TripClass::LoopbackPort | TripClass::PrivateRange | TripClass::UnknownHost => {
                ClassAction::Report
            }
        }
    }
}

/// Where the broker's audience definitions come from (ADR-0055 decision 8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AudienceMode {
    /// `audiences[]` in this file; audience bundles are not read. The default.
    #[default]
    Config,
    /// Both are read and the file serves; each audience's comparison is logged when it changes.
    Shadow,
    /// notaio's signed audience bundles serve; `audiences[]` must be empty.
    Bundles,
}

impl std::fmt::Display for AudienceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Config => "config",
            Self::Shadow => "shadow",
            Self::Bundles => "bundles",
        })
    }
}

/// `policy.audience_definitions` (ADR-0055 decisions 1 and 10). A typo in a field is a start error.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceDefinitionsSection {
    /// `config` (default), `shadow` or `bundles`.
    #[serde(default)]
    pub mode: AudienceMode,
    /// The namespace platform audiences live in: must match notaio's
    /// `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE`. An RFC 1123 label; no default.
    pub platform_namespace: String,
    /// Between reads of an audience's credential source (decision 5); a failed read keeps the
    /// last good value for two of these.
    #[serde(default = "default_credential_refresh_secs")]
    pub credential_refresh_secs: u64,
    /// The platform's `OpenBao`, for platform audiences whose credential is a KV v2 path
    /// (decision 5), logged in to as the broker's `ServiceAccount`. Absent, such an audience has
    /// no credential and says so in the log.
    #[serde(default)]
    pub openbao: Option<mediatore_openbao::KvConfig>,
    /// What every bundle-defined `secret` audience answers a claim made at an issuer with no
    /// session (ADR-0099 decision 2): `allow` or `refuse`. Required under `mode: bundles` when
    /// any configured issuer is session-less; a bundle carries no such field.
    #[serde(default)]
    pub sessionless: Option<mediatore_api::Sessionless>,
    /// Whether a team audience may name a cluster-internal host as an endpoint: a single
    /// label, `localhost`, or a name under `.localhost`, `.svc` or `.cluster.local`. `false`
    /// (the default) refuses such a definition at admission; a platform audience is never
    /// refused on that account.
    #[serde(default)]
    pub team_internal_endpoints: bool,
}

const fn default_credential_refresh_secs() -> u64 {
    60
}

/// One sandbox namespace of `policy.sources`. A struct, not a bare list, so a typo in the
/// field is a start error (ADR-0054 decision 2).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySourceEntry {
    /// The policy namespaces this sandbox namespace draws from: required, non-empty, each
    /// one of `policy.namespaces`, none listed twice.
    pub namespaces: Vec<String>,
}

/// ADR-0054 decision 8, each refusal naming the key and the value: `policy.sources` present
/// and empty, a key or a listed namespace that is not an RFC 1123 label, an empty list, a
/// namespace listed twice in one entry, and a listed namespace the reflector does not read
/// (`policy.namespaces`, already filled in and checked). A duplicate key, a missing
/// `namespaces` and an unknown field are refused by the parse.
fn check_policy_sources(policy: &PolicySection) -> anyhow::Result<()> {
    let Some(sources) = policy.sources.as_ref() else {
        return Ok(());
    };
    if sources.is_empty() {
        anyhow::bail!(
            "policy.sources is empty: list at least one sandbox namespace, or leave the key out so that each namespace draws its policies from itself (ADR-0054 decision 8)"
        );
    }
    for (ns, entry) in sources {
        if !mediatore_proto::is_dns_label(ns) {
            anyhow::bail!(
                "policy.sources: key {ns:?} is not an RFC 1123 label (lowercase letters, digits and `-`, at most 63) (ADR-0054 decision 8)"
            );
        }
        if entry.namespaces.is_empty() {
            anyhow::bail!(
                "policy.sources.{ns}.namespaces is empty: an empty list is neither \"no policies\" nor \"any\"; list the policy namespaces {ns} draws from, or remove the entry (ADR-0054 decision 8)"
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        for source in &entry.namespaces {
            if !mediatore_proto::is_dns_label(source) {
                anyhow::bail!(
                    "policy.sources.{ns}.namespaces: {source:?} is not an RFC 1123 label (ADR-0054 decision 8)"
                );
            }
            if !seen.insert(source.as_str()) {
                anyhow::bail!(
                    "policy.sources.{ns}.namespaces: {source} is listed twice (ADR-0054 decision 8)"
                );
            }
            if !policy.namespaces.contains(source) {
                anyhow::bail!(
                    "policy.sources.{ns}.namespaces: {source} is not in policy.namespaces, so no bundle is read there and the entry could never resolve: add it to policy.namespaces (with its Role) or correct the name (ADR-0054 decision 8)"
                );
            }
        }
    }
    Ok(())
}

/// The wrapping key for refresh material (ADR-0012 decision 3): exactly one of the local
/// key file (the homelab shape) or `OpenBao` transit (the work shape, ADR-0015).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealingSection {
    /// File holding the 32-byte key (raw, or 64 hex characters): a Secret volume. Read at
    /// startup; a missing or malformed key stops the process.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// With `key_file`, the files of the keys it replaced: what they sealed still opens,
    /// nothing new is sealed under them. A rotation lists the old key here until every
    /// envelope it sealed has ended (the longest claim lifetime). Not with `transit`, whose
    /// key versions rotate in `OpenBao`.
    #[serde(default)]
    pub previous_key_files: Vec<PathBuf>,
    /// `OpenBao` transit: the key stays there, the broker logs in as its `ServiceAccount`.
    #[serde(default)]
    pub transit: Option<TransitConfig>,
}

/// The claim store (ADR-0012, ADR-0034): the Kubernetes API outside `dev_mode`, in memory
/// under it; nothing to point at. What remains to configure is how long an ended claim is
/// kept, and the sealer.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// Seconds an ended claim stays on its `AgentSandbox` before the resync sweeps it,
    /// logging the audit line (default 3600; ADR-0034 decision 4).
    #[serde(default = "default_retention_secs")]
    pub retention_secs: u64,
    /// Seconds a registered node is protected from collection (default 600; ADR-0039). The
    /// broker removes a `SandboxNode` once no banlieue VM publishes its EK hash, but never
    /// one younger than this: a registration may precede its VM's published certificate.
    #[serde(default = "default_node_grace_secs")]
    pub node_grace_secs: u64,
    /// The local sealer's key. Unset means refresh material cannot be persisted, which
    /// fails the claim that needs it rather than storing plaintext.
    #[serde(default)]
    pub sealing: Option<SealingSection>,
    /// The namespace the store's objects live in (ADR-0096 decision 1): the session,
    /// delegation and output Secrets, the `SandboxNode`s and the `PolicyFloor`s, read and
    /// written there and nowhere else. An RFC 1123 label; `deploy/base` ships
    /// `mediatore-store` and its Roles. Required outside `dev_mode` since v0.6.4: unset, the
    /// start is refused (ADR-0096, decided 2026-12-11). Under `dev_mode` the store is in
    /// memory and the key may be absent. A sandbox namespace, a namespace this file names for
    /// another purpose, a platform namespace or `default` refuses the start.
    #[serde(default)]
    pub namespace: Option<String>,
}

/// Namespaces the store's own namespace may never be (ADR-0096 decision 1): Kubernetes' own,
/// and the defaults of the platform the broker runs beside (banlieue, notaio, SPIRE and its
/// controller manager). A Secret grant there would cover what is theirs.
const PLATFORM_NAMESPACES: &[&str] = &[
    "default",
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "banlieue-system",
    "notaio-system",
    "spire-system",
    "spire-server",
    "spire-mgmt",
];

impl Config {
    /// The audiences of this file set `key_exchange: hybrid-only` (roadmap 19, register row
    /// K-2), for their routes; every other one is `hybrid-first`.
    #[must_use]
    pub fn audience_key_exchanges(
        &self,
    ) -> std::collections::BTreeMap<String, mediatore_proto::tls::KeyExchange> {
        self.audiences
            .iter()
            .filter(|a| !a.key_exchange.is_hybrid_first())
            .map(|a| (a.name.clone(), a.key_exchange))
            .collect()
    }

    /// Where a `key_exchange: hybrid-only` (roadmap 19, register row K-2) can hold: an issuer
    /// reached over `https`, and an audience whose endpoints the egress proxy reaches itself.
    /// An `inject: gateway` audience's upstream TLS is the gateway's Envoy's, which offers the
    /// hybrid first with a classical fallback whatever this says, so the setting is refused
    /// there rather than promising what nothing enforces.
    fn check_key_exchange(&self) -> anyhow::Result<()> {
        use mediatore_proto::tls::KeyExchange;
        for issuer in &self.issuers {
            hybrid_only_needs_https(
                &format!("issuer {}", issuer.url),
                &issuer.url,
                issuer.key_exchange,
            )?;
        }
        for a in &self.audiences {
            if a.key_exchange == KeyExchange::HybridOnly && a.inject == Inject::Gateway {
                anyhow::bail!(
                    "audience {:?}: key_exchange: hybrid-only with inject: gateway: the gateway, not the egress proxy, originates this audience's upstream TLS, and it keeps a classical fallback (roadmap 19, register row K-2)",
                    a.name
                );
            }
        }
        Ok(())
    }
}

/// An endpoint set `key_exchange: hybrid-only` (roadmap 19, register row K-2) must be reached
/// over TLS: over plain `http` there is no key exchange to require, and the setting would
/// promise what nothing enforces. Refused at start, `dev_mode` or not.
fn hybrid_only_needs_https(
    what: &str,
    url: &str,
    kx: mediatore_proto::tls::KeyExchange,
) -> anyhow::Result<()> {
    if kx == mediatore_proto::tls::KeyExchange::HybridOnly && !url.starts_with("https://") {
        anyhow::bail!(
            "{what}.key_exchange is hybrid-only but {what}.url is not https: there is no TLS key exchange to require; got {url}"
        );
    }
    Ok(())
}

fn default_retention_secs() -> u64 {
    3600
}

fn default_node_grace_secs() -> u64 {
    600
}

impl Default for StoreSection {
    fn default() -> Self {
        Self {
            retention_secs: default_retention_secs(),
            node_grace_secs: default_node_grace_secs(),
            sealing: None,
            namespace: None,
        }
    }
}

/// A workload's output at the broker (ADR-0045 decisions 4 and 11): whether it is stored at
/// all, how much of it, and for how long after the claim ends.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsSection {
    /// Store and serve output (default `false`). Off, `POST /v1/me/logs` and
    /// `GET /v1/claims/{name}/logs` answer `501 not_implemented`, a claim with
    /// `workload.logs: true` is refused at creation, and the guest keeps the console copy.
    /// On, it needs `store.sealing`: the output is sealed per batch before it is stored and
    /// is never kept in clear (ADR-0052).
    #[serde(default)]
    pub enabled: bool,
    /// The newest output kept per claim, in bytes of record text plus 256 bytes per stored
    /// batch (default 1 MiB, ceiling 4 MiB, floor one 64 KiB segment); the oldest whole
    /// segments beyond it are dropped and their text counted (ADR-0045, ADR-0052).
    #[serde(default = "default_log_max_bytes")]
    pub max_bytes: usize,
    /// The stored output of every claim together, in the bytes each ring counts (default
    /// 256 MiB, at least `max_bytes`). Past it the broker takes no new batch, answers `429
    /// log_storage_full`, and the nodes count what they cannot queue as a gap until the
    /// retention sweep or a release frees room (ADR-0045 decision 4, amended 2026-12-11).
    #[serde(default = "default_log_max_total_bytes")]
    pub max_total_bytes: u64,
    /// Seconds a claim's output outlives the claim's end before the resync sweeps it. Default:
    /// `store.retention_secs`, the ended claim's own window.
    #[serde(default)]
    pub retention_secs: Option<u64>,
}

fn default_log_max_bytes() -> usize {
    DEFAULT_LOG_MAX_BYTES
}

fn default_log_max_total_bytes() -> u64 {
    mediatore_proto::DEFAULT_LOG_MAX_TOTAL_BYTES
}

impl Default for LogsSection {
    fn default() -> Self {
        Self {
            enabled: false,
            max_bytes: default_log_max_bytes(),
            max_total_bytes: default_log_max_total_bytes(),
            retention_secs: None,
        }
    }
}

/// `POST /v1/token` limits (ADR-0013 decision 5).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenSection {
    /// Issues one claim may ask for per minute, and the burst it may spend at once
    /// (default 10). Checked before any upstream refresh.
    #[serde(default = "default_rate_per_minute")]
    pub rate_per_minute: u32,
}

fn default_rate_per_minute() -> u32 {
    10
}

impl Default for TokenSection {
    fn default() -> Self {
        Self {
            rate_per_minute: default_rate_per_minute(),
        }
    }
}

/// Top-level config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// SPIFFE trust domain.
    pub trust_domain: String,
    /// SPIRE: own identity and entries. Optional only in `dev_mode`.
    #[serde(default)]
    pub spire: Option<SpireConfig>,
    /// Trusted upstream issuers.
    pub issuers: Vec<IssuerConfig>,
    /// Audiences mediatore will mint for. Absent is none: under
    /// `policy.audience_definitions.mode: bundles` the file lists none (ADR-0055 decision 8).
    #[serde(default)]
    pub audiences: Vec<AudienceConfig>,
    /// STS material; required when any audience uses `sts`.
    #[serde(default)]
    pub sts: Option<StsConfig>,
    /// Pull credentials, one per registry (ADR-0022). Empty means every pull is anonymous.
    #[serde(default)]
    pub registries: Vec<RegistryConfig>,
    /// Listeners.
    #[serde(default = "default_listen")]
    pub listen: ListenConfig,
    /// Accept a peer-identity header instead of mTLS and use the in-memory store.
    #[serde(default)]
    pub dev_mode: bool,
    /// Claim watcher timings (ADR-0011).
    #[serde(default)]
    pub watcher: WatcherSection,
    /// Where the user API's sandboxes go (ADR-0008).
    #[serde(default)]
    pub sandboxes: SandboxesSection,
    /// The claim store (ADR-0012).
    #[serde(default)]
    pub store: StoreSection,
    /// Token issuance limits (ADR-0013).
    #[serde(default)]
    pub token: TokenSection,
    /// A workload's output, stored and served to its owner (ADR-0045 decisions 4 and 11).
    /// Off by default: both routes answer `501` and a claim that opts in is refused.
    #[serde(default)]
    pub logs: LogsSection,
    /// notaio's policy bundles, in shadow (ADR-0026). Absent: none of it.
    #[serde(default)]
    pub policy: Option<PolicySection>,
    /// The egress gateways of this environment (ADR-0028 decision 6): each gateway's
    /// `sandbox` address and data-plane port, `host:port`, in the order `GET /v1/me` hands
    /// the guest. Addresses, not names: the segment has no resolver (ADR-0028 decision 7).
    /// Empty until the gateways exist; the jail then reaches `audiences[].egress` directly.
    #[serde(default, deserialize_with = "endpoints")]
    pub gateways: Vec<Endpoint>,
    /// The port of each gateway's `envoy-inject` listener, on the same addresses as `gateways`
    /// (ADR-0040 decision 3, `INJECT_PORT` on the gateway). Required by `inject: gateway`; its
    /// own port, never a gateway's data-plane port.
    #[serde(default)]
    pub gateway_inject_port: Option<u16>,
    /// The transition switch of ADR-0103 decision 1: when `true`, the sandbox listener's
    /// handshake and the gateway routes also accept the shared authorizer identity,
    /// `spiffe://<td>/gateway/authorizer`, that every gateway held before each had its own,
    /// `spiffe://<td>/gateway/authorizer/<name>`, and every such ask is a `warn` line. `false`
    /// by default: an install whose gateways still hold the shared identity turns it on before
    /// it rolls this broker, and off once every entry names its gateway (the deploying guide).
    /// The key is removed two minor releases after the one that brings it, where a config
    /// still carrying it is refused as an unknown field.
    #[serde(default)]
    pub accept_shared_gateway_authorizer: bool,
    /// What each class of ADR-0070 does: `report` or `trip`, `report` by default. Absent:
    /// every class at `report`.
    #[serde(default)]
    pub tripwires: TripwiresSection,
    /// Telemetry export (ADR-0086, roadmap 15). Absent, the default: nothing is exported, no
    /// exporter, thread or task exists, and the broker behaves as it did without it (I-11).
    #[serde(default)]
    pub telemetry: Option<TelemetrySection>,
}

/// `telemetry` (ADR-0086 decision 6): OTLP over HTTP with protobuf bodies, to a collector the
/// broker reaches over mutual TLS with its own SVID and accepts only under
/// `collector_spiffe_id`. Every key but the first two has a default; any unknown key, a plaintext
/// endpoint, a missing or refused collector ID and a value out of bounds stop the start.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySection {
    /// `https://host:port` of the collector's OTLP/HTTP receiver; `/v1/traces` and
    /// `/v1/metrics` are appended. `http://` is refused: there is no plaintext export.
    pub endpoint: String,
    /// The collector's SPIFFE ID, in this trust domain, and none of the identities the broker
    /// trusts for anything else (`/mediatore`, `/gateway...`, `/banlieue/...`, `/spire/...`).
    pub collector_spiffe_id: String,
    /// Head sampling of the broker's root spans, 0 to 1 (default 1). Metrics are never sampled.
    #[serde(default = "default_sampling_ratio")]
    pub sampling_ratio: f64,
    /// Finished spans held for export before one is dropped and counted (default 2048,
    /// 64 to 65536).
    #[serde(default = "default_telemetry_queue")]
    pub queue_size: usize,
    /// Spans in one export (default 512, 16 to 4096, at most `queue_size`).
    #[serde(default = "default_telemetry_batch")]
    pub batch_size: usize,
    /// One export, its capped retries included (default 10, 1 to 30).
    #[serde(default = "default_export_timeout_secs")]
    pub export_timeout_secs: u64,
    /// Seconds between two metric exports (default 60, 10 to 3600).
    #[serde(default = "default_metrics_interval_secs")]
    pub metrics_interval_secs: u64,
    /// Export the subject behind a claim (`enduser.id`) where a signal knows it (default
    /// `false`, roadmap 15 I-13): the telemetry backend is a lower-trust store than the audit log.
    #[serde(default)]
    pub include_subject: bool,
}

const fn default_sampling_ratio() -> f64 {
    1.0
}

const fn default_telemetry_queue() -> usize {
    2048
}

const fn default_telemetry_batch() -> usize {
    512
}

const fn default_export_timeout_secs() -> u64 {
    10
}

const fn default_metrics_interval_secs() -> u64 {
    60
}

fn default_listen() -> ListenConfig {
    ListenConfig {
        user: default_user_addr(),
        sandbox: default_sandbox_addr(),
    }
}

impl Config {
    /// What `credential: basic` needs (ADR-0041 decisions 1, 2 and 8); nothing for a bearer.
    fn check_basic(a: &AudienceConfig) -> anyhow::Result<()> {
        if a.credential != Credential::Basic {
            return Ok(());
        }
        if a.via != Backend::Delegated {
            anyhow::bail!(
                "audience {:?}: `credential: basic` goes with via: delegated (ADR-0041 decision 1)",
                a.name
            );
        }
        if a.inject != Inject::Gateway {
            anyhow::bail!(
                "audience {:?}: `credential: basic` is placed at the gateway only, `inject: gateway`: a password never reaches a pool VM (ADR-0041 decision 2)",
                a.name
            );
        }
        if a.refresh.is_some() {
            anyhow::bail!(
                "audience {:?}: `credential: basic` has nothing to renew, so no `refresh` (ADR-0041 decision 1)",
                a.name
            );
        }
        if a.header != "authorization" {
            anyhow::bail!(
                "audience {:?}: `credential: basic` is the `authorization` header (ADR-0041 decision 8)",
                a.name
            );
        }

        Ok(())
    }

    /// The egress proxy chooses the token by the endpoint a request names (ADR-0025
    /// decision 4), so an endpoint may belong to one audience only; and a rule must be
    /// a method or `*` with an absolute path.
    fn check_routes(&self) -> anyhow::Result<()> {
        let mut owner: std::collections::BTreeMap<&Endpoint, &str> =
            std::collections::BTreeMap::new();
        for a in &self.audiences {
            for e in &a.egress {
                if let Some(other) = owner.insert(e, &a.name)
                    && other != a.name
                    && !self.audiences_may_share(other, &a.name)
                {
                    anyhow::bail!(
                        "egress endpoint {e} is declared by audiences {other:?} and {:?}: the egress proxy must choose one token per endpoint (ADR-0025); two audiences may share one only when both are scoped by `namespaces` to disjoint sets and neither is `inject: gateway` (ADR-0053 decision 6)",
                        a.name
                    );
                }
            }
            if a.via == Backend::Secret && a.secret_file.is_none() {
                anyhow::bail!(
                    "audience {:?}: via: secret needs `secret_file`, the mounted Secret holding the credential (ADR-0032)",
                    a.name
                );
            }
            if a.via != Backend::Secret && a.secret_file.is_some() {
                anyhow::bail!(
                    "audience {:?}: `secret_file` goes with via: secret only (ADR-0032)",
                    a.name
                );
            }
            Self::check_basic(a)?;
            let header_ok = |h: &str| {
                !h.is_empty()
                    && h.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            };
            if a.via != Backend::Delegated
                && (a.header != "authorization"
                    || !a.extra_headers.is_empty()
                    || a.refresh.is_some())
            {
                anyhow::bail!(
                    "audience {:?}: `header`, `extra_headers` and `refresh` go with via: delegated only (ADR-0035)",
                    a.name
                );
            }
            if !header_ok(&a.header) {
                anyhow::bail!(
                    "audience {:?}: header {:?} must be a lowercase header name (ADR-0035)",
                    a.name,
                    a.header
                );
            }
            if let Some(r) = &a.refresh
                && !self.dev_mode
                && !r.token_endpoint.starts_with("https://")
            {
                anyhow::bail!(
                    "audience {:?}: refresh.token_endpoint must be https outside dev_mode (ADR-0035 decision 5)",
                    a.name
                );
            }
            if !header_ok(&a.secret_header) {
                anyhow::bail!(
                    "audience {:?}: secret_header {:?} must be a lowercase header name (ADR-0032)",
                    a.name,
                    a.secret_header
                );
            }
            for h in &a.secret_extra_headers {
                if !header_ok(&h.name) || h.name == "authorization" || h.name == a.secret_header {
                    anyhow::bail!(
                        "audience {:?}: secret_extra_headers {:?} must be lowercase names other than the credential's (ADR-0032)",
                        a.name,
                        h.name
                    );
                }
            }
            for r in &a.rules {
                Self::check_rule(&a.name, r)?;
            }
        }
        Ok(())
    }

    /// A rule is a method or `*` with an absolute path glob.
    fn check_rule(audience: &str, r: &EndpointRule) -> anyhow::Result<()> {
        let method_ok = r.method == "*"
            || (!r.method.is_empty() && r.method.chars().all(|c| c.is_ascii_alphabetic()));
        if !method_ok || !r.path.starts_with('/') {
            anyhow::bail!(
                "audience {audience:?}: rule {{ method: {:?}, path: {:?} }} needs an HTTP method or `*` and an absolute path glob",
                r.method,
                r.path
            );
        }
        if let Err(e) = r.validate() {
            anyhow::bail!(
                "audience {audience:?}: rule {{ method: {:?}, path: {:?} }}: {e}",
                r.method,
                r.path
            );
        }
        Ok(())
    }

    /// ADR-0053 decision 6: two audiences may declare one endpoint only when both are scoped to
    /// disjoint namespaces, so a claim never has two for one endpoint. A gateway-placed audience
    /// never shares: the registry-by-host map of ADR-0043 names one audience per host.
    fn audiences_may_share(&self, a: &str, b: &str) -> bool {
        let find = |n: &str| self.audiences.iter().find(|x| x.name == n);
        let (Some(a), Some(b)) = (find(a), find(b)) else {
            return false;
        };
        if a.inject == Inject::Gateway || b.inject == Inject::Gateway {
            return false;
        }
        match (&a.namespaces, &b.namespaces) {
            (Some(x), Some(y)) => x.keys().all(|k| !y.contains_key(k)),
            _ => false,
        }
    }

    /// ADR-0053 decisions 3 and 6, refused at start: the shape of every `namespaces`. The keys are
    /// checked against the claimable namespaces of `sandboxes` (the map's keys, or the one namespace).
    fn check_audience_scopes(&self) -> anyhow::Result<()> {
        let claimable: Vec<String> = match &self.sandboxes.namespaces {
            Some(m) => m.keys().cloned().collect(),
            None => vec![self.sandboxes.single_namespace()],
        };
        for a in &self.audiences {
            let Some(map) = &a.namespaces else { continue };
            let name = &a.name;
            if map.is_empty() {
                anyhow::bail!(
                    "audience {name:?}: `namespaces` is empty: list at least one namespace, or leave the key out for an audience usable from every namespace (ADR-0053 decision 3)"
                );
            }
            for (ns, entry) in map {
                if !mediatore_proto::is_dns_label(ns) {
                    anyhow::bail!(
                        "audience {name:?}: namespaces key {ns:?} is not an RFC 1123 label (ADR-0053 decision 6)"
                    );
                }
                // The teams come and go as objects: a key none opens is simply never used.
                if !self.teams_are_objects() && !claimable.contains(ns) {
                    anyhow::bail!(
                        "audience {name:?}: namespaces key {ns:?} is not a namespace `sandboxes` lets anyone claim in: a typo, not a policy (ADR-0053 decision 6)"
                    );
                }
                if entry.rules.is_empty() {
                    anyhow::bail!(
                        "audience {name:?}: namespaces.{ns}.rules is empty: an empty list admits every method and path; write `{{method: \"*\", path: \"/**\"}}` to say so (ADR-0053 decision 3)"
                    );
                }
                for r in &entry.rules {
                    Self::check_rule(name, r)?;
                    // The top-level `rules` is the platform's ceiling (ADR-0053 decision 3): a grant a
                    // ceiling does not cover is refused, so a mistaken or hostile grant is bounded. An
                    // empty ceiling is no ceiling, as an empty `rules` has always meant every path.
                    if !a.rules.is_empty()
                        && !a
                            .rules
                            .iter()
                            .any(|c| mediatore_claims::shadow::rule_covers(c, r))
                    {
                        anyhow::bail!(
                            "audience {name:?}: namespaces.{ns} rule {{ method: {:?}, path: {:?} }} is outside the audience's `rules`, its ceiling; widen the ceiling or narrow the grant (ADR-0053 decision 3)",
                            r.method,
                            r.path
                        );
                    }
                }
            }
        }
        Ok(())
    }

    /// The audiences declared `inject: gateway` (ADR-0040), in file order.
    #[must_use]
    pub fn gateway_placed(&self) -> Vec<&AudienceConfig> {
        self.audiences
            .iter()
            .filter(|a| a.inject == Inject::Gateway)
            .collect()
    }

    /// ADR-0098: a credential that outlives the claim (`via: secret`, `via: delegated`) reaches
    /// the pool VM under `inject: proxy` only when the audience says
    /// `allow_long_lived_on_vm: true`; the key is refused where it would state nothing.
    fn check_long_lived_on_vm(&self) -> anyhow::Result<()> {
        for a in &self.audiences {
            let name = &a.name;
            let long_lived = matches!(a.via, Backend::Secret | Backend::Delegated);
            let via = if a.via == Backend::Secret {
                "secret"
            } else {
                "delegated"
            };
            match (long_lived, a.inject, a.allow_long_lived_on_vm) {
                (true, Inject::Proxy, false) => anyhow::bail!(
                    "audience {name:?}: via: {via} under inject: proxy hands the credential itself to the pool VM's egress proxy, where it stays good after the claim ends; place it at the gateway (inject: gateway) or say allow_long_lived_on_vm: true (ADR-0098)"
                ),
                (true, Inject::Gateway, true) => anyhow::bail!(
                    "audience {name:?}: allow_long_lived_on_vm is set under inject: gateway, where the credential never reaches the pool VM; remove it (ADR-0098)"
                ),
                (false, _, true) => anyhow::bail!(
                    "audience {name:?}: allow_long_lived_on_vm is for via: secret and via: delegated, whose credential outlives the claim; remove it (ADR-0098)"
                ),
                _ => {}
            }
        }
        Ok(())
    }

    /// ADR-0098: every audience's `max_ttl` is positive and at most
    /// [`AUDIENCE_MAX_TTL_CEILING_SECS`].
    fn check_max_ttl(&self) -> anyhow::Result<()> {
        for a in &self.audiences {
            if a.max_ttl <= 0 || a.max_ttl > AUDIENCE_MAX_TTL_CEILING_SECS {
                anyhow::bail!(
                    "audience {:?}: max_ttl {} is outside 1 to {AUDIENCE_MAX_TTL_CEILING_SECS} seconds: it bounds how long a proxy keeps the credential before it asks again, so how late it learns that the claim ended (ADR-0098)",
                    a.name,
                    a.max_ttl
                );
            }
        }
        Ok(())
    }

    /// ADR-0040 decision 1, refused at start: the inject port is a real port of its own, and a
    /// gateway-placed audience has a credential to place, the gateways to place it at, a life
    /// of at most 300 seconds, exact `host:port` entries of one upstream and rules (under
    /// `proxy` no rules means every method and path; a placed credential does not get that).
    fn check_inject(&self) -> anyhow::Result<()> {
        if let Some(port) = self.gateway_inject_port {
            if port == 0 {
                anyhow::bail!("gateway_inject_port must be 1 to 65535 (ADR-0040 decision 3)");
            }
            if let Some(g) = self.gateways.iter().find(|g| g.port == port) {
                anyhow::bail!(
                    "gateway_inject_port {port} is the data-plane port of gateway {g}: the inject listener has a port of its own (ADR-0040 decision 3)"
                );
            }
        }
        for a in self.gateway_placed() {
            let name = &a.name;
            match a.via {
                Backend::Secret | Backend::Delegated | Backend::Sts => {}
                Backend::None | Backend::EntraObo => {
                    let via = if a.via == Backend::None {
                        "none"
                    } else {
                        "entra-obo"
                    };
                    anyhow::bail!(
                        "audience {name:?}: `inject: gateway` places a credential and via: {via} has none to place; it goes with via: secret, delegated or sts (ADR-0040 decision 1)"
                    );
                }
            }
            if self.gateways.is_empty() {
                anyhow::bail!(
                    "audience {name:?}: `inject: gateway` needs `gateways`, the addresses the gateways' inject listeners are on (ADR-0040 decision 1)"
                );
            }
            if self.gateway_inject_port.is_none() {
                anyhow::bail!(
                    "audience {name:?}: `inject: gateway` needs `gateway_inject_port`, the port of the gateways' inject listener (ADR-0040 decision 1)"
                );
            }
            if a.max_ttl > GATEWAY_CREDENTIAL_MAX_TTL_SECS {
                anyhow::bail!(
                    "audience {name:?}: max_ttl {} exceeds the {GATEWAY_CREDENTIAL_MAX_TTL_SECS} second cap on a credential the gateway places; set `max_ttl: {GATEWAY_CREDENTIAL_MAX_TTL_SECS}` or lower (ADR-0040 decision 1)",
                    a.max_ttl
                );
            }
            if a.egress.is_empty() {
                anyhow::bail!(
                    "audience {name:?}: `inject: gateway` needs `egress`, the exact host:port the credential is placed for (ADR-0040 decision 1)"
                );
            }
            if let Some(e) = a.egress.iter().find(|e| e.host.contains('*')) {
                anyhow::bail!(
                    "audience {name:?}: egress {e} is a wildcard; a placed credential is bound to exact host:port entries (ADR-0040 decision 1)"
                );
            }
            if let Some(e) = a.egress.iter().find(|e| {
                e.host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok()
            }) {
                anyhow::bail!(
                    "audience {name:?}: egress {e} is an IP address; the gateway verifies the upstream's certificate by name, so a gateway-placed audience needs a host name (ADR-0040 decision 1)"
                );
            }
            let first = &a.egress[0].host;
            if a.egress.iter().any(|e| !e.host.eq_ignore_ascii_case(first)) {
                anyhow::bail!(
                    "audience {name:?}: egress names more than one upstream host; a gateway-placed audience has one upstream, and a credential is bound to the authority that needs it (ADR-0040 decision 1)"
                );
            }
            if a.rules.is_empty() && a.namespaces.is_none() {
                anyhow::bail!(
                    "audience {name:?}: `inject: gateway` needs `rules`; under proxy no rules means every method and path, and a placed credential does not get that default (ADR-0040 decision 1)"
                );
            }
        }
        Ok(())
    }

    /// Each gateway listed once: a repeated entry is a copy-paste, not a second gateway,
    /// and the forwarder's failover would retry the same one.
    fn check_gateways(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for g in &self.gateways {
            if !seen.insert(g) {
                anyhow::bail!("gateways: {g} is listed twice (ADR-0028)");
            }
        }
        Ok(())
    }

    /// One entry per registry host, Docker Hub's two names being one host; a credential
    /// is a login and a file together or neither; with `gateways`, every entry says how
    /// the pool reaches it (ADR-0029 decision 2).
    fn check_registries(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.registries {
            let host = r.host.trim();
            if host.is_empty() || host.contains('/') || host != r.host {
                anyhow::bail!(
                    "registries[].host must be a registry host (host[:port]), got {:?}",
                    r.host
                );
            }
            match (&r.username, &r.password_file) {
                (Some(u), Some(_)) if u.trim().is_empty() => {
                    anyhow::bail!("registries[{host}].username must not be empty");
                }
                (Some(_), None) | (None, Some(_)) => {
                    anyhow::bail!(
                        "registries[{host}]: username and password_file go together (ADR-0022); leave both out for an anonymous registry"
                    );
                }
                _ => {}
            }
            if !self.gateways.is_empty() {
                anyhow::bail!(
                    "registries[{host}]: with gateways set the pool pulls only through the claim's egress proxy and a gateway, so a registry is an audience with `role: registry`, granted per namespace; `registries[]` and its `reach` are refused (ADR-0063 decision 4)"
                );
            }
            if !seen.insert(canonical_registry(host)) {
                anyhow::bail!(
                    "registries: {host} is listed twice (docker.io and registry-1.docker.io are one host)"
                );
            }
        }
        Ok(())
    }

    /// Every registry some audience of `role: registry` serves, when the environment has gateways (ADR-0063); `None`
    /// without. Tests only: what a claim may pull is [`Self::granted_registries`], per audience.
    #[cfg(test)]
    fn reachable_registries(&self) -> Option<std::collections::BTreeSet<String>> {
        Some(self.granted_registries()?.into_values().flatten().collect())
    }

    /// [`Self::registry_audiences`] where it decides what a claim may pull: with gateways (ADR-0063 decision 4).
    /// `None` in a direct environment, which pulls as it always did and refuses nothing by registry.
    #[must_use]
    pub fn granted_registries(
        &self,
    ) -> Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>> {
        (!self.gateways.is_empty()).then(|| self.registry_audiences())
    }

    /// Per audience of `role: registry` (ADR-0063 decision 2), the registries it serves, by the name a reference to
    /// an image on them carries (the host, with the port only when it is not 443). In force only with gateways
    /// ([`Self::granted_registries`]): a direct environment pulls as it always did (decision 4).
    #[must_use]
    fn registry_audiences(
        &self,
    ) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
        {
            self.audiences
                .iter()
                .filter(|a| a.role == AudienceRole::Registry)
                .map(|a| {
                    (
                        a.name.clone(),
                        a.egress
                            .iter()
                            .map(mediatore_proto::image::registry_name)
                            .collect(),
                    )
                })
                .collect()
        }
    }

    /// An audience of `role: registry` (ADR-0063 decision 2) names at least one registry, and its rules, when it has
    /// any, admit only reading the registry API: `GET` and `HEAD` on a path under `/v2/`. A registry is pulled from,
    /// never written to.
    fn check_registry_audiences(&self) -> anyhow::Result<()> {
        for a in self
            .audiences
            .iter()
            .filter(|a| a.role == AudienceRole::Registry)
        {
            anyhow::ensure!(
                !a.egress.is_empty(),
                "audiences[{}]: role: registry names no registry in `egress` (ADR-0063 decision 2)",
                a.name
            );
            let scoped = a
                .namespaces
                .iter()
                .flat_map(|m| m.values().flat_map(|n| n.rules.iter()));
            for r in a.rules.iter().chain(scoped) {
                let method = r.method.to_ascii_uppercase();
                anyhow::ensure!(
                    (method == "GET" || method == "HEAD") && r.path.starts_with("/v2/"),
                    "audiences[{}]: role: registry admits only GET and HEAD under /v2/, got {} {} (ADR-0063 decision 2)",
                    a.name,
                    r.method,
                    r.path
                );
            }
        }
        Ok(())
    }

    /// The registries that are gateway-placed audiences (ADR-0043 decision 1), by the name a reference to an image
    /// on them carries (the host, with the port only when it is not 443), each with the audience that serves it. A
    /// claim naming an image there must name that audience and delegate a credential for it.
    #[must_use]
    pub fn placed_registries(&self) -> std::collections::BTreeMap<String, String> {
        self.audiences
            .iter()
            .filter(|a| a.inject == Inject::Gateway && a.role == AudienceRole::Registry)
            .flat_map(|a| {
                a.egress
                    .iter()
                    .map(move |e| (mediatore_proto::image::registry_name(e), a.name.clone()))
            })
            .collect()
    }

    /// Load and sanity-check.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }

    /// Parse YAML and enforce the cross-field rules.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut cfg: Self = serde_saphyr::from_str(text)?;
        if cfg.audiences.iter().any(|a| a.via == Backend::Sts) && cfg.sts.is_none() {
            anyhow::bail!("an audience uses the sts backend but no `sts` section is configured");
        }
        cfg.check_registries()?;
        cfg.check_registry_audiences()?;
        cfg.check_routes()?;
        cfg.check_max_ttl()?;
        cfg.check_inject()?;
        cfg.check_long_lived_on_vm()?;
        cfg.check_key_exchange()?;
        cfg.check_entra()?;
        cfg.check_gates()?;
        cfg.check_sessionless()?;
        cfg.check_issuer_urls()?;
        cfg.check_subject_prefixes()?;
        cfg.check_subject_keys()?;
        if !cfg.dev_mode && cfg.spire.is_none() {
            anyhow::bail!("`spire` (workload_api_socket, entries) is required outside dev_mode");
        }
        if cfg.dev_mode && !is_loopback(&cfg.listen.sandbox) {
            anyhow::bail!(
                "dev_mode accepts a peer-identity header, so listen.sandbox must be a loopback address (ADR-0007); got {}",
                cfg.listen.sandbox
            );
        }
        if cfg.watcher.resync_secs == 0
            || cfg.watcher.resolve_timeout_secs == 0
            || cfg.watcher.lease_duration_secs < 3
        {
            anyhow::bail!(
                "watcher.resync_secs and resolve_timeout_secs must be positive and lease_duration_secs at least 3"
            );
        }
        cfg.watcher.validate()?;
        cfg.sandboxes.validate(&cfg.issuer_urls())?;
        cfg.check_audience_scopes()?;
        if let Some(e) = cfg.spire.as_ref().map(|s| &s.entries) {
            if e.class_name.trim().is_empty() {
                anyhow::bail!("spire.entries.class_name must not be empty");
            }
            if e.ready_timeout_secs == 0 {
                anyhow::bail!("spire.entries.ready_timeout_secs must be positive");
            }
            e.claim_svid_ttl()?;
        }
        // The store needs no URL since ADR-0034 (the Kubernetes API, or memory under
        // dev_mode), and any retention is valid: zero means an ended claim is swept at the
        // next resync, which is how the kind tiers run. At a retention not above the claim
        // SVID's lifetime the `no_record` class is not judged (`Config::no_record_judged`).
        cfg.check_policy()?;
        cfg.check_store_namespace()?;
        cfg.check_tripwires()?;
        cfg.check_gateways()?;
        if cfg.store.node_grace_secs == 0 {
            anyhow::bail!(
                "store.node_grace_secs must be positive: a node registered before its VM's certificate is published would be collected at once (ADR-0039)"
            );
        }
        if cfg.token.rate_per_minute == 0 {
            anyhow::bail!("token.rate_per_minute must be positive");
        }
        cfg.check_logs()?;
        cfg.telemetry_settings()?;
        if let Some(i) = cfg
            .issuers
            .iter()
            .find(|i| i.session.is_some() || i.entra.is_some())
            && cfg.store.sealing.is_none()
        {
            anyhow::bail!(
                "issuer {} requires a delegated session, which is sealed before it is stored: set store.sealing.key_file or store.sealing.transit (ADR-0013, ADR-0015)",
                i.url
            );
        }
        if let Some(sealing) = &cfg.store.sealing {
            if sealing.key_file.is_none() && !sealing.previous_key_files.is_empty() {
                anyhow::bail!(
                    "store.sealing.previous_key_files goes with key_file: transit rotates its key versions in OpenBao (ADR-0015)"
                );
            }
            match (&sealing.key_file, &sealing.transit) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("store.sealing takes key_file or transit, not both (ADR-0015)")
                }
                (None, None) => {
                    anyhow::bail!("store.sealing needs key_file or transit (ADR-0015)")
                }
                (None, Some(t)) if !cfg.dev_mode && !t.url.starts_with("https://") => {
                    anyhow::bail!(
                        "store.sealing.transit.url must be https outside dev_mode (ADR-0015); got {}",
                        t.url
                    );
                }
                (None, Some(t)) => {
                    hybrid_only_needs_https("store.sealing.transit", &t.url, t.key_exchange)?;
                }
                _ => {}
            }
        }
        Ok(cfg)
    }
}

impl Config {
    /// `policy.traps` (ADR-0069 decision 5): `off` without a `policy` section.
    #[must_use]
    pub fn traps_mode(&self) -> TrapsMode {
        self.policy.as_ref().map(|p| p.traps).unwrap_or_default()
    }

    /// Whether the `no_record` class is judged (ADR-0070 decision 3, amended): only where an
    /// ended claim's record outlives its SVID, so `store.retention_secs` above
    /// [`mediatore_spire::MAX_CLAIM_SVID_TTL`]. At or below it a claim released a moment ago
    /// has no record while its SVID is still valid, and every honest request of its proxy
    /// would read as one. Not a refusal: the class is left out, and the start says so.
    #[must_use]
    pub fn no_record_judged(&self) -> bool {
        self.store.retention_secs > mediatore_spire::MAX_CLAIM_SVID_TTL.as_secs()
    }

    /// The start-up refusals of ADR-0069 decision 5 and ADR-0070 decision 7. An unknown class
    /// and an unknown value are refused by the parse; here, `trip` on a class that may not
    /// trip, and `policy.traps: enforce` where the audiences are bundle-defined.
    ///
    /// # Errors
    /// The first of them, naming the key.
    pub fn check_tripwires(&self) -> anyhow::Result<()> {
        for class in TripClass::PROTOCOL.into_iter().chain(TripClass::SEGMENT) {
            if self.tripwires.action(class) == ClassAction::Trip && !class.may_trip() {
                anyhow::bail!(
                    "tripwires.{}: trip is refused, this class records only: a segment class proves nothing about its sender, a class of the authorizer's or on its word (a reported deny names a claim any holder of the shared authorizer identity could name) must not end one, and a class with no scope has no claim to end (ADR-0070 decisions 5 and 6); set it to report or leave it out",
                    class.as_str()
                );
            }
        }
        self.machine_cache()?;
        self.check_trap_catalogue()?;
        self.tripwires.quarantine.check(self.traps_mode())?;
        Ok(())
    }

    /// What the API holds for tripwires ([`Tripwires`], the one field of its state for both
    /// ADRs), from this file: the mode, the `denied` switches, what each class does, the
    /// audiences marked `traps_body: skip`, whether `no_record` is judged, and the deployment's
    /// trap catalogue with its slice key (ADR-0080), read here.
    ///
    /// # Errors
    /// `trip` on a class that may not trip: the table refuses it as [`Self::check_tripwires`]
    /// does, so a configuration that was not checked fills no state either. A catalogue or a
    /// slice key that cannot be read or is invalid (ADR-0080 decision 2).
    /// The `telemetry` section as the exporter's settings, `None` without one (ADR-0086). Every
    /// refusal of decision 6 is an error here, so `Config::parse` refuses it and the broker does
    /// not start.
    pub fn telemetry_settings(&self) -> anyhow::Result<Option<mediatore_telemetry::Settings>> {
        let Some(t) = &self.telemetry else {
            return Ok(None);
        };
        if self.dev_mode {
            anyhow::bail!(
                "telemetry is refused under dev_mode: the export is mutual TLS on the broker's SVID, which dev_mode has none of (ADR-0086 decision 6)"
            );
        }
        let collector =
            mediatore_telemetry::check_collector_id(&t.collector_spiffe_id, &self.trust_domain)?;
        let settings = mediatore_telemetry::Settings {
            endpoint: t.endpoint.clone(),
            collector,
            sampling_ratio: t.sampling_ratio,
            queue_size: t.queue_size,
            batch_size: t.batch_size,
            export_timeout: std::time::Duration::from_secs(t.export_timeout_secs),
            metrics_interval: std::time::Duration::from_secs(t.metrics_interval_secs),
            include_subject: t.include_subject,
        };
        settings.check()?;
        Ok(Some(settings))
    }

    pub fn tripwires(&self) -> anyhow::Result<Tripwires> {
        let mut wired = Tripwires {
            mode: self.traps_mode(),
            denied: self
                .policy
                .as_ref()
                .map(|p| p.traps_denied)
                .unwrap_or_default(),
            body_skip: self
                .audiences
                .iter()
                .filter(|a| a.traps_body == TrapsBody::Skip)
                .map(|a| a.name.clone())
                .collect(),
            no_record_judged: self.no_record_judged(),
            machines: std::sync::Arc::new(self.machine_cache()?),
            catalogue: self.trap_catalogue()?.map(std::sync::Arc::new),
            quarantine: self.tripwires.quarantine.is_on(),
            ..Tripwires::default()
        };
        for class in TripClass::PROTOCOL.into_iter().chain(TripClass::SEGMENT) {
            wired
                .classes
                .set(class, self.tripwires.action(class))
                .map_err(|why| anyhow::anyhow!("tripwires.{}: {why}", class.as_str()))?;
        }
        Ok(wired)
    }

    /// ADR-0080 decision 2: `tripwires.catalogue` names a source with what that source needs,
    /// and nothing the other source takes, and a slice key.
    ///
    /// # Errors
    /// `source: file` with no `file`, or with `namespace` or `name`; `source: bundle` with
    /// `file`, without a `namespace` or `name` of the right shape, or without
    /// `policy.trusted_keys`; no `slice_key_file`. Each names the key.
    pub fn check_trap_catalogue(&self) -> anyhow::Result<()> {
        /// `<name>-traps` must itself be a label.
        const MAX_CATALOGUE_NAME: usize = 63 - mediatore_policy::TRAP_CATALOGUE_OBJECT_SUFFIX.len();
        let Some(c) = &self.tripwires.catalogue else {
            return Ok(());
        };
        match c.source {
            TrapCatalogueSource::File => {
                if c.file.is_none() {
                    anyhow::bail!(
                        "tripwires.catalogue.file: source: file needs the path of the JSON catalogue (ADR-0080 decision 2)"
                    );
                }
                if c.namespace.is_some() || c.name.is_some() {
                    anyhow::bail!(
                        "tripwires.catalogue.namespace and .name belong to source: bundle; source: file reads only tripwires.catalogue.file (ADR-0080 decision 2)"
                    );
                }
            }
            TrapCatalogueSource::Bundle => {
                if c.file.is_some() {
                    anyhow::bail!(
                        "tripwires.catalogue.file belongs to source: file; source: bundle reads notaio's Secret named by tripwires.catalogue.namespace and .name (ADR-0080 decision 2)"
                    );
                }
                if !c
                    .namespace
                    .as_deref()
                    .is_some_and(mediatore_proto::is_dns_label)
                {
                    anyhow::bail!(
                        "tripwires.catalogue.namespace: source: bundle needs notaio's namespace, a namespace name (ADR-0080 decision 2)"
                    );
                }
                if !c.name.as_deref().is_some_and(|n| {
                    n.len() <= MAX_CATALOGUE_NAME && mediatore_proto::is_dns_label(n)
                }) {
                    anyhow::bail!(
                        "tripwires.catalogue.name: source: bundle needs the SandboxTrapCatalogue's name, a label of at most {MAX_CATALOGUE_NAME} characters (the Secret is <name>-traps; ADR-0080 decision 2)"
                    );
                }
                if self
                    .policy
                    .as_ref()
                    .is_none_or(|p| p.trusted_keys.is_empty())
                {
                    anyhow::bail!(
                        "tripwires.catalogue.source: bundle verifies under policy.trusted_keys, which lists no key: add the policy section with notaio's key (ADR-0080 decision 2)"
                    );
                }
            }
        }
        if c.slice_key_file.is_none() {
            anyhow::bail!(
                "tripwires.catalogue.slice_key_file: a catalogue needs the slice key (32 random bytes, the Secret mediatore-traps-slice): without it every claim would be handed the same entries (ADR-0080 decision 4)"
            );
        }
        Ok(())
    }

    /// Under `source: bundle`: notaio's namespace, the catalogue's name, the slice key and the
    /// trusted keys, for the broker to read the bundle once it has a store and a cluster client
    /// (`main.rs`). `None` without a catalogue or under `source: file`.
    ///
    /// # Errors
    /// [`Self::check_trap_catalogue`]'s refusals; the slice key or the trusted keys cannot be
    /// read.
    pub fn trap_catalogue_bundle(
        &self,
    ) -> anyhow::Result<
        Option<(
            String,
            String,
            mediatore_api::trapslice::SliceKey,
            mediatore_policy::Trust,
        )>,
    > {
        self.check_trap_catalogue()?;
        let Some(c) = self
            .tripwires
            .catalogue
            .as_ref()
            .filter(|c| c.source == TrapCatalogueSource::Bundle)
        else {
            return Ok(None);
        };
        let (Some(ns), Some(name), Some(key_file), Some(policy)) =
            (&c.namespace, &c.name, &c.slice_key_file, &self.policy)
        else {
            anyhow::bail!("tripwires.catalogue: checked above");
        };
        let key = mediatore_api::trapslice::SliceKey::from_file(key_file).map_err(|why| {
            anyhow::anyhow!("tripwires.catalogue.slice_key_file: {why} (ADR-0080 decision 4)")
        })?;
        let trust = mediatore_policy::trust(&policy.trusted_keys, policy.signatures)
            .map_err(|e| anyhow::anyhow!("policy.trusted_keys: {e} (ADR-0080 decision 2)"))?;
        Ok(Some((ns.clone(), name.clone(), key, trust)))
    }

    /// The deployment's catalogue and its slice key, read and validated (ADR-0080 decision
    /// 2), with one line saying the source, that it is unsigned, its digest and its per-list
    /// counts: never an entry, never the key. `None` when `tripwires.catalogue` is absent.
    ///
    /// # Errors
    /// [`Self::check_trap_catalogue`]'s refusals; the key or the catalogue cannot be read or is
    /// invalid, naming the file and the field.
    fn trap_catalogue(
        &self,
    ) -> anyhow::Result<Option<mediatore_api::trapslice::DeploymentCatalogue>> {
        use mediatore_api::trapslice::{DeploymentCatalogue, SliceKey};
        self.check_trap_catalogue()?;
        // The bundle source is read by `main.rs` once the store and the cluster client exist.
        let Some(c) = self
            .tripwires
            .catalogue
            .as_ref()
            .filter(|c| c.source == TrapCatalogueSource::File)
        else {
            return Ok(None);
        };
        let (Some(file), Some(key_file)) = (&c.file, &c.slice_key_file) else {
            anyhow::bail!("tripwires.catalogue: checked above");
        };
        let key = SliceKey::from_file(key_file).map_err(|why| {
            anyhow::anyhow!("tripwires.catalogue.slice_key_file: {why} (ADR-0080 decision 4)")
        })?;
        let catalogue = DeploymentCatalogue::from_file(file, key).map_err(|why| {
            anyhow::anyhow!("tripwires.catalogue.file: {why} (ADR-0080 decision 2)")
        })?;
        let s = catalogue.summary();
        tracing::info!(
            source = "file",
            signed = false,
            digest = %s.digest,
            ports = s.ports,
            host_stems = s.host_stems,
            host_suffixes = s.host_suffixes,
            variables = s.variables,
            "the deployment's trap catalogue is read by the broker alone: each claim is handed a slice of it in GET /v1/me, never the whole (tripwires.catalogue, ADR-0080)"
        );
        if self.traps_mode() == TrapsMode::Off {
            tracing::warn!(
                "tripwires.catalogue is set but policy.traps is off: no guest is handed a slice until traps are armed (ADR-0080)"
            );
        }
        Ok(Some(catalogue))
    }

    /// The machine cache of ADR-0078, empty until its watches list: the pools whose members
    /// have no node key here (`watcher.x509pop_pools`) and the declared segment hosts.
    ///
    /// # Errors
    /// `tripwires.segment_hosts` out of bounds (decision 5), naming the key.
    fn machine_cache(&self) -> anyhow::Result<mediatore_claims::machines::MachineCache> {
        mediatore_claims::machines::MachineCache::new(
            self.watcher.x509pop_pools.iter().cloned().collect(),
            &self.tripwires.segment_hosts,
        )
        .map_err(|why| anyhow::anyhow!("tripwires.segment_hosts: {why} (ADR-0078 decision 5)"))
    }

    /// The start lines of tripwires: the mode, one line per class that ends a claim, and one
    /// when `no_record` is not judged. Configuration only.
    fn log_tripwires(&self) {
        let quarantine = &self.tripwires.quarantine;
        if quarantine.is_on() {
            tracing::warn!(
                hold_secs = quarantine.hold_secs,
                max_held = quarantine.max_held,
                "a VM that contained its own trip is held for the operator, running and cut, its sandbox files kept read-only, then destroyed; never past its claim's deadline (tripwires.quarantine, ADR-0079)"
            );
        }
        match self.traps_mode() {
            TrapsMode::Off => tracing::info!(
                traps = "off",
                "tripwires on the VM are off: guests are handed no traps and POST /v1/me/trip answers 501 (policy.traps, ADR-0069)"
            ),
            mode => tracing::warn!(
                traps = mode.as_str(),
                "tripwires on the VM are armed: under enforce a trip ends its claim, under shadow it is recorded and ends nothing (policy.traps, ADR-0069)"
            ),
        }
        let denied = self
            .policy
            .as_ref()
            .map(|p| p.traps_denied)
            .unwrap_or_default();
        let tripping = TripClass::DENIED
            .into_iter()
            .filter(|c| denied.action(*c) == ClassAction::Trip)
            .chain(
                TripClass::PROTOCOL
                    .into_iter()
                    .filter(|c| self.tripwires.action(*c) == ClassAction::Trip),
            );
        for class in tripping {
            tracing::warn!(
                class = class.as_str(),
                kind = class.kind().as_str(),
                "a class at trip: an event of this class ends the claim it is scoped to (policy.traps_denied, tripwires)"
            );
        }
        if !self.no_record_judged() {
            tracing::warn!(
                retention_secs = self.store.retention_secs,
                claim_svid_secs = mediatore_spire::MAX_CLAIM_SVID_TTL.as_secs(),
                "the no_record class is not judged: store.retention_secs is not above the claim SVID's lifetime, so a claim released a moment ago has no record while its SVID is still valid (ADR-0070 decision 3)"
            );
        }
        tracing::info!(
            segment_hosts = ?self.tripwires.segment_hosts.keys().collect::<Vec<_>>(),
            "a probe's source address is named from the machine cache and these declared hosts, a hint on its line that ends nothing (tripwires.segment_hosts, ADR-0078)"
        );
    }

    /// ADR-0046 decision 19: every issuer carries exactly one written gate. Refused at start
    /// with the issuer's `url` and the keys, never read as "no gate".
    /// ADR-0099 decision 2: `sessionless` belongs to `via: secret` alone, and wherever an issuer
    /// has no session (nothing re-checks its subjects after a claim is made), every `secret`
    /// audience states it: each of the file's, and under `mode: bundles` the section's key for
    /// the bundle-defined ones. Refused at start, naming what is missing, never defaulted.
    fn check_sessionless(&self) -> anyhow::Result<()> {
        for a in &self.audiences {
            if a.sessionless.is_some() && a.via != Backend::Secret {
                anyhow::bail!(
                    "audience {}: sessionless applies to via: secret only (ADR-0099 decision 2)",
                    a.name
                );
            }
        }
        let sessionless: Vec<&str> = self
            .issuers
            .iter()
            .filter(|i| i.session.is_none() && i.entra.is_none())
            .map(|i| i.url.as_str())
            .collect();
        if sessionless.is_empty() {
            return Ok(());
        }
        let issuers = sessionless.join(", ");
        for a in &self.audiences {
            if a.via == Backend::Secret && a.sessionless.is_none() {
                anyhow::bail!(
                    "audience {}: via: secret needs sessionless: allow or refuse, because issuer(s) {issuers} have no session and nothing re-checks their subjects after a claim is made (ADR-0099 decision 2)",
                    a.name
                );
            }
        }
        let bundles_unstated = self
            .policy
            .as_ref()
            .and_then(|p| p.audience_definitions.as_ref())
            .is_some_and(|d| d.mode == AudienceMode::Bundles && d.sessionless.is_none());
        if bundles_unstated {
            anyhow::bail!(
                "policy.audience_definitions.sessionless: allow or refuse is required under mode: bundles, because issuer(s) {issuers} have no session and a bundle-defined via: secret audience would otherwise be served to their claims unchecked (ADR-0099 decision 2)"
            );
        }
        Ok(())
    }

    /// What every bundle-defined `secret` audience answers a session-less issuer's claim
    /// (ADR-0099 decision 2): the section's `sessionless`, `refuse` when unstated (then no
    /// issuer is session-less, [`Self::check_sessionless`], and it is never asked).
    #[must_use]
    pub fn bundle_sessionless(&self) -> mediatore_api::Sessionless {
        self.policy
            .as_ref()
            .and_then(|p| p.audience_definitions.as_ref())
            .and_then(|d| d.sessionless)
            .unwrap_or(mediatore_api::Sessionless::Refuse)
    }

    fn check_gates(&self) -> anyhow::Result<()> {
        for issuer in &self.issuers {
            issuer.gate()?;
            issuer.check_authorized_parties()?;
        }
        Ok(())
    }

    /// An issuer is reached over `https` outside `dev_mode`: its discovery document names the
    /// keys every login is verified with and the endpoint refresh tokens are posted to, so a
    /// plain `http` issuer hands both to whoever sits on the path.
    fn check_issuer_urls(&self) -> anyhow::Result<()> {
        for issuer in &self.issuers {
            if !self.dev_mode && !issuer.url.starts_with("https://") {
                anyhow::bail!("issuer {}: url must be https outside dev_mode", issuer.url);
            }
        }
        Ok(())
    }

    /// ADR-0097: every issuer keyed on a display name says how its subject ids stay unique,
    /// with `subject_qualifier` or `single_account_system: true`.
    fn check_subject_keys(&self) -> anyhow::Result<()> {
        for issuer in &self.issuers {
            issuer.check_subject_key()?;
        }
        Ok(())
    }

    /// ADR-0071 decisions 1 and 3: a `subject_prefix` has the one form, and under an `sts` two
    /// or more issuers each have one, no two overlapping, so the broker never signs the same
    /// `sub` for two people who share a subject id at two issuers. Without an `sts` the
    /// broker signs no token and only the form is checked. Refused at start with the key
    /// and the issuer's `url`, never minted bare.
    fn check_subject_prefixes(&self) -> anyhow::Result<()> {
        if self.sts.is_some() {
            self.subject_prefixes()?;
            return Ok(());
        }
        for issuer in &self.issuers {
            // One issuer at a time: the form alone, not the set.
            SubjectPrefixes::new([(issuer.url.as_str(), issuer.subject_prefix.as_deref())])?;
        }
        Ok(())
    }

    /// The `sub` prefix of each issuer, checked as a set (ADR-0071): a malformed prefix is
    /// refused whatever the number of issuers, and two or more issuers need one each, no two
    /// overlapping. The STS is built with the result (`sts` in main.rs), so what was
    /// checked is what mints.
    ///
    /// # Errors
    /// The `mediatore_sts::SubjectPrefixError`, which names `issuers[<url>].subject_prefix`.
    pub fn subject_prefixes(&self) -> Result<SubjectPrefixes, SubjectPrefixError> {
        SubjectPrefixes::new(
            self.issuers
                .iter()
                .map(|i| (i.url.as_str(), i.subject_prefix.as_deref())),
        )
    }

    /// What the user API serves: the map, or the single open namespace (ADR-0046 decision 3),
    /// each entry with the issuers its groups are read from (ADR-0074).
    #[must_use]
    pub fn namespaces(&self) -> Namespaces {
        self.sandboxes.resolve(&self.issuer_urls())
    }

    /// `sandboxes.source: objects` (ADR-0121).
    #[must_use]
    pub fn teams_are_objects(&self) -> bool {
        self.sandboxes.source == TeamSource::Objects
    }

    /// The configured `issuers[].url`, in configuration order.
    #[must_use]
    pub fn issuer_urls(&self) -> Vec<String> {
        self.issuers.iter().map(|i| i.url.clone()).collect()
    }

    /// `sandboxes.declarative_issuers`, resolved (ADR-0072 decision 4): the list written; or,
    /// not written, the one issuer when there is one and none when there are two or more.
    #[must_use]
    pub fn declarative_issuers(&self) -> Vec<String> {
        match &self.sandboxes.declarative_issuers {
            Some(listed) => listed.clone(),
            None if self.issuers.len() == 1 => self.issuer_urls(),
            None => vec![],
        }
    }

    /// Whether the rule of ADR-0072 decision 4 decides anything: some configured issuer may
    /// not be named on the declarative path, so the broker's mark matters and must be proven
    /// guarded at start (decision 5).
    #[must_use]
    pub fn front_door_rule_in_force(&self) -> bool {
        self.declarative_issuers().len() < self.issuers.len()
    }

    /// ADR-0046 decision 15: a map is enforced by the broker's own Kubernetes front door. A
    /// build that has none (outside `dev_mode`) must not start with a map it cannot honour.
    ///
    /// # Errors
    /// When `sandboxes.namespaces` is set, the front is absent and this is not `dev_mode`.
    pub fn check_front(&self, front_present: bool) -> anyhow::Result<()> {
        let mapped = self.sandboxes.namespaces.is_some() || self.teams_are_objects();
        if mapped && !front_present && !self.dev_mode {
            anyhow::bail!(
                "sandboxes.namespaces (or source: objects) is set but this broker has no Kubernetes front: claim creation would answer 501 (ADR-0046 decision 15)"
            );
        }
        Ok(())
    }

    /// Every switch of this configuration that turns a control off, or leaves it recording
    /// without acting (ADR-0100 decision 7), in a fixed order. Empty when every control this
    /// file governs is in force.
    #[must_use]
    pub fn weakened(&self) -> Vec<Weakening> {
        use mediatore_claims::policy::EgressMode;
        let mut out = Vec::new();
        if self.dev_mode {
            out.push(Weakening::new(
                "dev_mode",
                "true",
                "the peer identity is read from a header and the store is in memory",
            ));
        }
        for issuer in self.issuers.iter().filter(|i| i.allow_any_authenticated) {
            out.push(Weakening::new(
                "issuers[].allow_any_authenticated",
                issuer.url.as_str(),
                "any person this issuer authenticates may request a sandbox, whatever their groups",
            ));
        }
        if self.accept_shared_gateway_authorizer {
            out.push(Weakening::new(
                "accept_shared_gateway_authorizer",
                "true",
                "the gateway routes also answer the shared authorizer identity (spiffe://<td>/gateway/authorizer), so one gateway is not told from another; set it back to false once every gateway's entry names its own (ADR-0103)",
            ));
        }
        if let Some(p) = &self.policy {
            if p.signatures == mediatore_policy::SignatureRequirement::Any {
                out.push(Weakening::new(
                    "policy.signatures",
                    "any",
                    "one valid signature admits a bundle; hybrid requires both (ADR-0085)",
                ));
            }
            for (switch, mode, what) in [
                (
                    "policy.egress",
                    p.egress,
                    "a bundle's direct egress is logged, not served (ADR-0030)",
                ),
                (
                    "policy.audiences",
                    p.audiences,
                    "a claim outside its bundle's grant is logged, not refused (ADR-0053)",
                ),
                (
                    "policy.follow",
                    p.follow,
                    "a running claim outside a newer bundle is recorded, not refused (ADR-0061)",
                ),
            ] {
                if mode != EgressMode::Enforce {
                    out.push(Weakening::new(switch, mode.as_str(), what));
                }
            }
            if p.traps != TrapsMode::Enforce {
                out.push(Weakening::new(
                    "policy.traps",
                    p.traps.as_str(),
                    "a trap that is used ends nothing (ADR-0069)",
                ));
            }
        }
        for a in self
            .audiences
            .iter()
            .filter(|a| a.traps_body == TrapsBody::Skip)
        {
            out.push(Weakening::new(
                "audiences[].traps_body",
                a.name.as_str(),
                "request bodies to this audience are not matched against traps",
            ));
        }
        out
    }

    /// The mode of every control the `mediatore.posture` gauge reports (ADR-0100, amending
    /// ADR-0086), in [`PostureControl::ALL`]'s order: what [`Self::weakened`] names one switch at
    /// a time, as one closed pair per control. Without a `policy` section the `policy.*` controls
    /// and the traps are `off`.
    #[must_use]
    pub fn posture(&self) -> Vec<(PostureControl, PostureMode)> {
        use mediatore_claims::policy::EgressMode;
        let of_egress = |m: EgressMode| match m {
            EgressMode::Shadow => PostureMode::Shadow,
            EgressMode::Enforce => PostureMode::Enforce,
        };
        let policy = self.policy.as_ref();
        let on_off = |weak: bool| {
            if weak {
                PostureMode::Off
            } else {
                PostureMode::Enforce
            }
        };
        let hybrid_only = self
            .issuers
            .iter()
            .map(|i| i.key_exchange)
            .chain(self.audiences.iter().map(|a| a.key_exchange))
            .all(|k| k == mediatore_proto::tls::KeyExchange::HybridOnly);
        PostureControl::ALL
            .into_iter()
            .map(|control| {
                let mode = match control {
                    PostureControl::PolicyEgress => {
                        policy.map_or(PostureMode::Off, |p| of_egress(p.egress))
                    }
                    PostureControl::PolicyAudiences => {
                        policy.map_or(PostureMode::Off, |p| of_egress(p.audiences))
                    }
                    PostureControl::PolicyFollow => {
                        policy.map_or(PostureMode::Off, |p| of_egress(p.follow))
                    }
                    PostureControl::PolicySignatures => policy.map_or(PostureMode::Off, |p| {
                        if p.signatures == mediatore_policy::SignatureRequirement::Any {
                            PostureMode::Enforce
                        } else {
                            PostureMode::Hybrid
                        }
                    }),
                    PostureControl::Traps => policy.map_or(PostureMode::Off, |p| match p.traps {
                        TrapsMode::Off => PostureMode::Off,
                        TrapsMode::Shadow => PostureMode::Shadow,
                        TrapsMode::Enforce => PostureMode::Enforce,
                    }),
                    PostureControl::TrapsBody => on_off(
                        self.audiences
                            .iter()
                            .any(|a| a.traps_body == TrapsBody::Skip),
                    ),
                    PostureControl::KeyExchange => {
                        if hybrid_only {
                            PostureMode::Enforce
                        } else {
                            PostureMode::Hybrid
                        }
                    }
                    // ADR-0053 decision 7 is gone; ADR-0103's switch is the one left that
                    // lets one gateway's authorizer stand for another.
                    PostureControl::GatewayCompartment => {
                        on_off(self.accept_shared_gateway_authorizer)
                    }
                    PostureControl::GroupGate => {
                        on_off(self.issuers.iter().any(|i| i.allow_any_authenticated))
                    }
                    PostureControl::PeerIdentity => on_off(self.dev_mode),
                };
                (control, mode)
            })
            .collect()
    }

    /// The startup lines (ADR-0046 decisions 14 and 18): one per issuer with its gate form,
    /// and the namespaces in force with their group values. Values are configuration, never a
    /// token.
    pub fn log_startup(&self) {
        for issuer in &self.issuers {
            // `check_gates` ran at load; a gate that does not resolve is logged as such.
            let form = issuer
                .gate_form()
                .unwrap_or_else(|e| format!("invalid ({e})"));
            tracing::info!(issuer = %issuer.url, gate = %form, "issuer gate in force");
            // ADR-0046 decision 20: the clients a login of this issuer may have been issued to.
            let parties = issuer.authorized_party_form();
            if issuer.allow_any_authorized_party {
                tracing::warn!(issuer = %issuer.url, authorized_parties = %parties, "allow_any_authorized_party: a token any client of this issuer obtained is a login when its aud names client_id (ADR-0046 decision 20)");
            } else {
                tracing::info!(issuer = %issuer.url, authorized_parties = %parties, "login tokens must have been issued to these clients (ADR-0046 decision 20)");
            }
            // ADR-0097: how this issuer's subject ids stay unique, checked at load.
            match issuer.subject_qualifier.as_deref() {
                Some(q) => {
                    tracing::info!(issuer = %issuer.url, subject_claim = %issuer.subject_claim, subject_qualifier = %q, "subject id is the qualifier, a /, then the subject claim (ADR-0097)");
                }
                None if issuer.single_account_system => {
                    tracing::info!(issuer = %issuer.url, subject_claim = %issuer.subject_claim, "subject id is the subject claim; the issuer is stated to serve one account system (ADR-0097)");
                }
                None => {}
            }
            // ADR-0071 and ADR-0073: what a resource server will read as `sub` and `groups` for
            // this issuer's people.
            if self.sts.is_some() {
                match issuer.subject_prefix.as_deref() {
                    Some(prefix) => {
                        tracing::info!(issuer = %issuer.url, subject_prefix = %prefix, "sts: sub and each of groups are the subject_prefix followed by the upstream's value (ADR-0071, ADR-0073)");
                    }
                    None => {
                        tracing::info!(issuer = %issuer.url, "sts: sub is the bare subject id and groups the upstream's names, this issuer has no subject_prefix (ADR-0071, ADR-0073)");
                    }
                }
            }
        }
        if self.logs.enabled {
            tracing::info!(
                max_bytes = self.logs.max_bytes,
                retention_secs = self.log_retention().as_secs(),
                "workload output stored and served to its owner (ADR-0045)"
            );
        } else {
            tracing::info!("workload output not stored: logs.enabled is false (ADR-0045)");
        }
        // ADR-0053 decision 7: a scoped audience says where it is usable; with the namespace map set, an
        // unscoped one is called out once, by name only.
        for a in &self.audiences {
            match &a.namespaces {
                Some(m) => {
                    let names = m.keys().cloned().collect::<Vec<_>>().join(", ");
                    tracing::info!(audience = %a.name, namespaces = %names, "audience scoped to namespaces");
                }
                None if self.sandboxes.namespaces.is_some() || self.teams_are_objects() => {
                    tracing::warn!(audience = %a.name, "audience unscoped: usable from every namespace");
                }
                None => {}
            }
        }
        match self.namespaces() {
            Namespaces::Single(ns) => {
                tracing::info!(namespaces = %format!("single open namespace {ns}"), "sandbox namespaces in force");
            }
            Namespaces::Live(_) => {}
            Namespaces::Map(_) if self.teams_are_objects() => {
                tracing::info!(
                    "sandboxes.source: objects: each team is a SandboxNamespace, read live; this file names none (ADR-0121)"
                );
            }
            Namespaces::Map(map) => {
                tracing::info!(
                    namespaces = %format!("map of {} namespaces", map.len()),
                    "sandbox namespaces in force"
                );
                for (ns, grant) in &map {
                    // ADR-0074 decision 5: the issuers each entry's groups are read from.
                    let written = self
                        .sandboxes
                        .namespaces
                        .as_ref()
                        .and_then(|m| m.get(ns))
                        .is_some_and(|e| e.issuers.is_some());
                    let issuers = if written {
                        grant.issuers.join(", ")
                    } else {
                        format!("{} (the only issuer)", grant.issuers.join(", "))
                    };
                    tracing::info!(namespace = %ns, groups = %grant.groups.join(", "), %issuers, "namespace groups");
                }
                tracing::info!(
                    "a namespace in the map that does not exist fails the create with the API server's error (502)"
                );
            }
        }
        tracing::info!(
            max_ttl_seconds = self.sandboxes.max_ttl_seconds,
            "longest lifetime a claim may ask for (sandboxes.max_ttl_seconds)"
        );
        if !self.teams_are_objects() && !self.dev_mode {
            tracing::warn!(
                "sandboxes.source is file: teams defined in this file are deprecated and take a restart to change; define each as a SandboxNamespace and set source: objects (ADR-0121)"
            );
        }
        self.log_declarative_issuers();
        self.log_policy_sources();
        self.log_tripwires();
        // ADR-0100 decision 7: the posture once, as the gauge reports it, then each switch that
        // weakens a control as a `warn` line, last, and again every hour while the broker runs
        // (`log_weakened`).
        log_posture(&self.posture());
        log_weakened(&self.weakened());
    }

    /// ADR-0072 decision 6: what an `AgentSandbox` created through the Kubernetes API may name
    /// as its subject's issuer, one line always, and a second where the admission policy's
    /// `issuerPrefixes` must tell several apart, which the start then checks (ADR-0113).
    fn log_declarative_issuers(&self) {
        let resolved = self.declarative_issuers();
        match (&self.sandboxes.declarative_issuers, self.issuers.len()) {
            (None, 1) => {
                tracing::info!(issuer = %resolved.join(", "), "an AgentSandbox created through the Kubernetes API may name this issuer (the only one configured) (ADR-0072)");
            }
            (None, 0) => {
                tracing::info!(
                    "no issuer is configured: an AgentSandbox created through the Kubernetes API is refused whatever issuer it names (ADR-0072)"
                );
            }
            (None, n) => {
                tracing::warn!(
                    issuers = n,
                    "sandboxes.declarative_issuers is not set and this broker trusts {n} issuers: an AgentSandbox created through the Kubernetes API is refused whatever issuer it names; list the issuers the API server's users come from (ADR-0072)"
                );
            }
            (Some(_), _) if resolved.is_empty() => {
                tracing::info!(
                    "sandboxes.declarative_issuers is empty: the declarative path is closed, an AgentSandbox created through the Kubernetes API is refused whatever issuer it names (ADR-0072)"
                );
            }
            (Some(_), _) => {
                tracing::info!(declarative_issuers = %resolved.join(", "), "an AgentSandbox created through the Kubernetes API may name these issuers and no other (sandboxes.declarative_issuers, ADR-0072)");
            }
        }
        if resolved.len() >= 2 {
            tracing::info!(declarative_issuers = %resolved.join(", "), "two or more issuers may be named on the declarative path: the broker reads issuerPrefixes of ConfigMap mediatore-agentsandbox-subject-policy before it serves and does not start unless each has a prefix of its own (ADR-0113)");
        }
    }

    /// ADR-0096 decision 1: `store.namespace` is required outside `dev_mode` (decided
    /// 2026-12-11, built in v0.6.4; `dev_mode` keeps its store in memory), and when set is an
    /// RFC 1123 label and none of the
    /// namespaces another party keeps objects in: a platform namespace or `default`, a
    /// namespace sandboxes are claimed in, or one this file names for another purpose (the
    /// policy and audience bundles' namespaces, the trap catalogue's, the x509pop pools' and
    /// the Providers'). The Roles that follow the store grant every Secret verb there, so
    /// sharing it would hand that reach over someone else's Secrets. Called after
    /// `check_policy`, which fills in `policy.namespaces`.
    fn check_store_namespace(&self) -> anyhow::Result<()> {
        let Some(store) = &self.store.namespace else {
            anyhow::ensure!(
                self.dev_mode,
                "store.namespace is required: the namespace the store's Secrets, SandboxNodes, PolicyFloors and SubjectBlocks live in, apart from the Secrets the broker mounts. Set `store: {{ namespace: mediatore-store }}` (the namespace and its Roles deploy/base ships), or the namespace an overlay renames it to; an install whose store is still in the broker's home names that namespace with deploy/components/store-in-home until it moves (docs/guides/deploying.md, \"Moving the store to its own namespace\"; ADR-0096)"
            );
            return Ok(());
        };
        if !mediatore_proto::is_dns_label(store) {
            anyhow::bail!("store.namespace: {store:?} is not a Kubernetes namespace name");
        }
        if PLATFORM_NAMESPACES.contains(&store.as_str()) {
            anyhow::bail!(
                "store.namespace: {store} is a namespace of Kubernetes or of the platform; the store's Secrets need a namespace of their own (deploy/base ships mediatore-store, ADR-0096)"
            );
        }
        if let Some(what) = self
            .namespaces_named_elsewhere()
            .into_iter()
            .find_map(|(ns, what)| (ns == *store).then_some(what))
        {
            anyhow::bail!(
                "store.namespace: {store} is also {what}; the store's Secrets need a namespace of their own (deploy/base ships mediatore-store, ADR-0096)"
            );
        }
        Ok(())
    }

    /// Every namespace this file names, with the key that names it: where sandboxes are
    /// claimed, where bundles are read, where the trap catalogue and the Providers are, and
    /// the x509pop pools' namespaces.
    fn namespaces_named_elsewhere(&self) -> Vec<(String, &'static str)> {
        let mut out: Vec<(String, &'static str)> = match self.namespaces() {
            Namespaces::Single(ns) => vec![(ns, "sandboxes.namespace")],
            Namespaces::Live(_) => vec![],
            Namespaces::Map(map) => map
                .into_keys()
                .map(|ns| (ns, "a key of sandboxes.namespaces"))
                .collect(),
        };
        if let Some(policy) = &self.policy {
            out.extend(
                policy
                    .namespaces
                    .iter()
                    .map(|ns| (ns.clone(), "in policy.namespaces")),
            );
            if let Some(d) = &policy.audience_definitions {
                out.push((
                    d.platform_namespace.clone(),
                    "policy.audience_definitions.platform_namespace",
                ));
            }
        }
        if let Some(ns) = self
            .tripwires
            .catalogue
            .as_ref()
            .and_then(|c| c.namespace.clone())
        {
            out.push((ns, "tripwires.catalogue.namespace"));
        }
        if let Some(ns) = &self.watcher.provider_namespace {
            out.push((ns.clone(), "watcher.provider_namespace"));
        }
        out.extend(self.watcher.x509pop_pools.iter().filter_map(|entry| {
            entry
                .split_once('/')
                .map(|(ns, _)| (ns.to_owned(), "a namespace of watcher.x509pop_pools"))
        }));
        out
    }

    /// The files this configuration reads that are, by their key's contract, mounted
    /// Secrets, with the key that names each: the STS signing key, the local sealing key,
    /// the trap slice key, an audience's `secret_file` and a registry's `password_file`. A
    /// pod mounts only Secrets of its own namespace, so each is a Secret in the broker's home
    /// (ADR-0096: the start-up warning when the store shares that namespace).
    #[must_use]
    pub fn mounted_secret_files(&self) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        if let Some(sts) = &self.sts {
            out.push((
                "sts.signing_key_file".to_owned(),
                sts.signing_key_file.clone(),
            ));
        }
        if let Some(key) = self.store.sealing.as_ref().and_then(|s| s.key_file.clone()) {
            out.push(("store.sealing.key_file".to_owned(), key));
        }
        if let Some(key) = self
            .tripwires
            .catalogue
            .as_ref()
            .and_then(|c| c.slice_key_file.clone())
        {
            out.push(("tripwires.catalogue.slice_key_file".to_owned(), key));
        }
        for a in &self.audiences {
            if let Some(file) = &a.secret_file {
                out.push((format!("audiences[{}].secret_file", a.name), file.clone()));
            }
        }
        for r in &self.registries {
            if let Some(file) = &r.password_file {
                out.push((
                    format!("registries[{}].password_file", r.host),
                    file.clone(),
                ));
            }
        }
        out
    }

    /// ADR-0045 decision 4: `logs.max_bytes` within its floor (one segment) and ceiling, checked
    /// whether or not the feature is on, so a typo is found before the switch is flipped.
    fn check_logs(&self) -> anyhow::Result<()> {
        // ADR-0052 decision 5: output is sealed before it is stored, so storing it needs a
        // sealer. dev_mode keeps its in-memory ring (memory, not a store at rest).
        if self.logs.enabled && !self.dev_mode && self.store.sealing.is_none() {
            anyhow::bail!(
                "logs.enabled needs store.sealing (key_file or transit): workload output is sealed per batch before it is stored and is never kept in clear (ADR-0052)"
            );
        }
        if self.logs.max_bytes > LOG_MAX_BYTES_CEILING {
            anyhow::bail!(
                "logs.max_bytes {} is over the ceiling of {LOG_MAX_BYTES_CEILING} bytes (ADR-0045 decision 4)",
                self.logs.max_bytes
            );
        }
        if self.logs.max_bytes < LOG_SEGMENT_BYTES {
            anyhow::bail!(
                "logs.max_bytes {} is under one segment of {LOG_SEGMENT_BYTES} bytes (ADR-0045 decision 6)",
                self.logs.max_bytes
            );
        }
        if u64::try_from(self.logs.max_bytes).unwrap_or(u64::MAX) > self.logs.max_total_bytes {
            anyhow::bail!(
                "logs.max_total_bytes {} is under logs.max_bytes {}: the bound on every claim's output together must hold at least one claim's (ADR-0045 decision 4)",
                self.logs.max_total_bytes,
                self.logs.max_bytes
            );
        }
        Ok(())
    }

    /// What bounds a claim's stored output, when output is stored at all (ADR-0045 decision 11):
    /// `None` is the feature off, and the API fails closed on it.
    #[must_use]
    pub fn log_limits(&self) -> Option<LogLimits> {
        self.logs.enabled.then_some(LogLimits {
            max_bytes: self.logs.max_bytes,
        })
    }

    /// How long a claim's output outlives the claim's end (ADR-0045 decision 4): `logs.retention_secs`,
    /// or the ended claim's own window.
    #[must_use]
    pub fn log_retention(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.logs
                .retention_secs
                .unwrap_or(self.store.retention_secs),
        )
    }

    /// ADR-0026 decisions 2 and 3: at least one key, every key a well-formed key of its
    /// algorithm with an id of its own (ADR-0085 decision 1), under `signatures: hybrid` a key of
    /// each algorithm (decision 2), and namespaces that are Kubernetes names, listed once. Fills in the
    /// default namespace. A `policy` section without keys is refused rather than read as "off":
    /// leaving the section out is how the broker is told to read no bundle.
    fn check_policy(&mut self) -> anyhow::Result<()> {
        let objects = self.teams_are_objects();
        let x509pop_pools = !self.watcher.x509pop_pools.is_empty();
        anyhow::ensure!(
            !(objects && x509pop_pools),
            only_objects("watcher.x509pop_pools")
        );
        anyhow::ensure!(
            !(objects && self.dev_mode),
            "sandboxes.source: objects reads the cluster's SandboxNamespaces, and dev_mode has no cluster: use source: file (ADR-0121)"
        );
        let single = self.sandboxes.namespaces.is_none();
        let default_ns = self.sandboxes.single_namespace();
        let Some(policy) = self.policy.as_mut() else {
            return Ok(());
        };
        if policy.trusted_keys.is_empty() {
            anyhow::bail!(
                "policy.trusted_keys must list notaio's signing key; leave the `policy` section out to read no bundle (ADR-0026)"
            );
        }
        mediatore_policy::trust(&policy.trusted_keys, policy.signatures)
            .map_err(|e| anyhow::anyhow!("policy.trusted_keys: {e} (ADR-0026, ADR-0085)"))?;
        if objects {
            anyhow::ensure!(
                policy.namespaces.is_empty(),
                only_objects("policy.namespaces")
            );
            anyhow::ensure!(policy.sources.is_none(), only_objects("policy.sources"));
        } else if policy.namespaces.is_empty() {
            // With `sandboxes.namespaces` set there is no default namespace to fall back to
            // (ADR-0046 decision 3), and the map does not widen the policy namespaces
            // (decision 8): the operator lists them.
            if !single {
                anyhow::bail!(
                    "policy.namespaces must list the namespaces whose bundles are read: with sandboxes.namespaces set there is no default namespace (ADR-0046 decisions 3 and 8)"
                );
            }
            policy.namespaces.push(default_ns);
        }
        let mut seen = std::collections::BTreeSet::new();
        for ns in &policy.namespaces {
            if !mediatore_proto::is_dns_label(ns) {
                anyhow::bail!("policy.namespaces: {ns:?} is not a Kubernetes namespace name");
            }
            if !seen.insert(ns.as_str()) {
                anyhow::bail!("policy.namespaces: {ns} is listed twice");
            }
        }
        check_policy_sources(policy)?;
        self.check_audience_definitions()
    }

    /// ADR-0055 decision 10: a platform namespace that is an RFC 1123 label, a positive refresh,
    /// and under `bundles` no `audiences[]`. `trusted_keys` is already required by the section.
    fn check_audience_definitions(&self) -> anyhow::Result<()> {
        let Some(d) = self
            .policy
            .as_ref()
            .and_then(|p| p.audience_definitions.as_ref())
        else {
            return Ok(());
        };
        if !mediatore_proto::is_dns_label(&d.platform_namespace) {
            anyhow::bail!(
                "policy.audience_definitions.platform_namespace: {:?} is not an RFC 1123 label (ADR-0055 decision 10)",
                d.platform_namespace
            );
        }
        if let Some(o) = &d.openbao
            && !self.dev_mode
            && !o.url.starts_with("https://")
        {
            anyhow::bail!(
                "policy.audience_definitions.openbao.url must be https outside dev_mode (ADR-0055); got {}",
                o.url
            );
        }
        if let Some(o) = &d.openbao {
            hybrid_only_needs_https(
                "policy.audience_definitions.openbao",
                &o.url,
                o.key_exchange,
            )?;
        }
        if d.credential_refresh_secs == 0 {
            anyhow::bail!(
                "policy.audience_definitions.credential_refresh_secs must be positive (ADR-0055 decision 5)"
            );
        }
        if d.mode == AudienceMode::Bundles && !self.audiences.is_empty() {
            anyhow::bail!(
                "policy.audience_definitions.mode is bundles but audiences[] lists {} audience(s): under bundles every definition comes from notaio; run shadow until no difference is logged, then remove audiences[] (ADR-0055 decision 8)",
                self.audiences.len()
            );
        }
        Ok(())
    }

    /// Where audience definitions come from: `config` without the section.
    #[must_use]
    pub fn audience_mode(&self) -> AudienceMode {
        self.policy
            .as_ref()
            .and_then(|p| p.audience_definitions.as_ref())
            .map_or(AudienceMode::Config, |d| d.mode)
    }

    /// The namespaces audience bundles are read in (ADR-0055 decision 1): the platform namespace,
    /// then every namespace a sandbox may live in and every policy namespace, each once. Empty
    /// without the section.
    #[must_use]
    pub fn audience_namespaces(&self) -> Vec<String> {
        let Some(d) = self
            .policy
            .as_ref()
            .and_then(|p| p.audience_definitions.as_ref())
        else {
            return Vec::new();
        };
        let mut out = vec![d.platform_namespace.clone()];
        let sandboxes = match self.namespaces() {
            Namespaces::Single(ns) => vec![ns],
            Namespaces::Live(_) => vec![],
            Namespaces::Map(m) => m.into_keys().collect(),
        };
        // A team audience is granted by a policy of its own namespace (decision 3), and the
        // watcher reconciles a sandbox in any namespace: the policy namespaces are read too.
        let policies = self
            .policy
            .as_ref()
            .map(|p| p.namespaces.clone())
            .unwrap_or_default();
        for ns in sandboxes.into_iter().chain(policies) {
            if !out.contains(&ns) {
                out.push(ns);
            }
        }
        out
    }

    /// The file's audiences as the shadow comparison sees them (ADR-0055 decision 8): what a
    /// definition can also say, never a credential or a file path.
    #[must_use]
    pub fn audience_shapes(
        &self,
    ) -> std::collections::BTreeMap<String, mediatore_claims::audience::Shape> {
        self.audiences
            .iter()
            .map(|a| (a.name.clone(), a.shape()))
            .collect()
    }

    /// `policy.sources` as the reconciler, the front door and the gateway answer read it
    /// (ADR-0054 decision 1). Without a `policy` section, or without the key, the mapping is
    /// empty: every namespace draws from itself alone.
    #[must_use]
    pub fn policy_sources(&self) -> mediatore_claims::policy::PolicySources {
        let entries = self
            .policy
            .as_ref()
            .and_then(|p| p.sources.as_ref())
            .map(|sources| {
                sources
                    .iter()
                    .map(|(ns, entry)| (ns.clone(), entry.namespaces.clone()))
                    .collect()
            })
            .unwrap_or_default();
        mediatore_claims::policy::PolicySources::new(entries)
    }

    /// The start lines of ADR-0054 decision 8: per namespace the broker knows (the claim
    /// map's, or the single namespace, and every `policy.sources` key), where it draws its
    /// policies from at `info`; and at `warn` each one whose sources include no watched
    /// namespace, since every `policyRef` there is refused under `enforce` and reported under
    /// `shadow`. A warning, never a refused start: a tenant with audiences and no policy is
    /// legitimate. Names from configuration, never a token. Nothing without a `policy`
    /// section.
    fn log_policy_sources(&self) {
        let Some(policy) = self.policy.as_ref() else {
            return;
        };
        let sources = self.policy_sources();
        let mut known: std::collections::BTreeSet<String> =
            sources.mapped().map(str::to_owned).collect();
        match self.namespaces() {
            Namespaces::Single(ns) => {
                known.insert(ns);
            }
            Namespaces::Live(_) => {}
            Namespaces::Map(map) => known.extend(map.into_keys()),
        }
        for ns in &known {
            let drawn = sources.sources_of(ns);
            tracing::info!(namespace = %ns, sources = %drawn.join(", "), "policy sources: where this namespace draws its policies from (ADR-0054)");
            if !drawn
                .iter()
                .any(|d| policy.namespaces.iter().any(|w| w == d))
            {
                tracing::warn!(namespace = %ns, sources = %drawn.join(", "), watched = %policy.namespaces.join(", "), mode = %policy.egress, "no policy source of this namespace is in policy.namespaces: every policyRef there is refused under enforce and reported (P011) under shadow; add a policy.sources entry for it, or watch its own namespace (ADR-0054)");
            }
        }
    }
}

impl Config {
    /// ADR-0016: an Entra issuer is `entra-obo` with an `entra` block and no `session`,
    /// its credential is exactly one of the three shapes, transit is `https` outside
    /// `dev_mode`, and an `entra-obo` audience has an Entra issuer to be minted from.
    fn check_entra(&self) -> anyhow::Result<()> {
        for issuer in &self.issuers {
            match (issuer.backend, &issuer.entra) {
                (Backend::EntraObo, None) => anyhow::bail!(
                    "issuer {}: the entra-obo backend needs an `entra` section (ADR-0016)",
                    issuer.url
                ),
                (Backend::Sts, Some(_)) => anyhow::bail!(
                    "issuer {}: an `entra` section needs backend entra-obo",
                    issuer.url
                ),
                (Backend::None, _) => anyhow::bail!(
                    "issuer {}: backend none is an audience's (a route without a credential, ADR-0025 decision 8), never an issuer's",
                    issuer.url
                ),
                (Backend::Secret, _) => anyhow::bail!(
                    "issuer {}: backend secret is an audience's (an operator-held credential, ADR-0032), never an issuer's",
                    issuer.url
                ),
                (Backend::Delegated, _) => anyhow::bail!(
                    "issuer {}: backend delegated is an audience's (the caller's own credential, ADR-0035), never an issuer's",
                    issuer.url
                ),
                _ => {}
            }
            let Some(entra) = &issuer.entra else {
                continue;
            };
            if issuer.session.is_some() {
                anyhow::bail!(
                    "issuer {}: `entra` and `session` are exclusive: the Entra session comes from the exchange, not from the caller",
                    issuer.url
                );
            }
            entra
                .validate()
                .map_err(|e| anyhow::anyhow!("issuer {}: entra: {e}", issuer.url))?;
            if let Some(t) = &entra.transit
                && !self.dev_mode
                && !t.url.starts_with("https://")
            {
                anyhow::bail!(
                    "issuer {}: entra.transit.url must be https outside dev_mode; got {}",
                    issuer.url,
                    t.url
                );
            }
            if let Some(t) = &entra.transit {
                hybrid_only_needs_https(
                    &format!("issuer {}: entra.transit", issuer.url),
                    &t.url,
                    t.key_exchange,
                )?;
            }
        }
        if self.audiences.iter().any(|a| a.via == Backend::EntraObo)
            && !self.issuers.iter().any(|i| i.entra.is_some())
        {
            anyhow::bail!(
                "an audience uses the entra-obo backend but no issuer has an `entra` section"
            );
        }
        Ok(())
    }
}

/// True only for a literal loopback socket address: a hostname, even `localhost`, is not
/// enough to know where the listener ends up.
fn is_loopback(addr: &str) -> bool {
    addr.parse::<std::net::SocketAddr>()
        .is_ok_and(|a| a.ip().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A broker outside `dev_mode`, which is where a `telemetry` section may be.
    const PROD: &str = "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore: { namespace: mediatore-store }\n";

    #[test]
    fn no_telemetry_section_is_off() {
        // ADR-0086 decision 2: absent, nothing is exported.
        let cfg = Config::parse(PROD).unwrap();
        assert!(cfg.telemetry.is_none());
        assert!(cfg.telemetry_settings().unwrap().is_none());
    }

    #[test]
    fn a_telemetry_section_with_its_two_keys_takes_the_defaults() {
        let cfg = Config::parse(&format!(
            "{PROD}telemetry:\n  endpoint: https://collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/telemetry/collector\n"
        ))
        .unwrap();
        let s = cfg.telemetry_settings().unwrap().expect("on");
        assert_eq!(s.endpoint, "https://collector.home.example:4318");
        assert_eq!(
            s.collector.to_string(),
            "spiffe://sandbox.test/telemetry/collector"
        );
        assert!((s.sampling_ratio - 1.0).abs() < f64::EPSILON);
        assert_eq!((s.queue_size, s.batch_size), (2048, 512));
        assert_eq!(s.export_timeout.as_secs(), 10);
        assert_eq!(s.metrics_interval.as_secs(), 60);
        assert!(!s.include_subject, "the subject is off by default (I-13)");
    }

    #[test]
    fn each_refusal_of_adr_0086_decision_6_stops_the_start() {
        let ok = "  endpoint: https://collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/telemetry/collector\n";
        let refused = [
            // plaintext
            "  endpoint: http://collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/telemetry/collector\n".to_owned(),
            // credentials, a path
            "  endpoint: https://u:p@collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/telemetry/collector\n".to_owned(),
            "  endpoint: https://collector.home.example:4318/v1/traces\n  collector_spiffe_id: spiffe://sandbox.test/telemetry/collector\n".to_owned(),
            // no collector identity
            "  endpoint: https://collector.home.example:4318\n".to_owned(),
            // another trust domain, an identity the broker trusts already
            "  endpoint: https://collector.home.example:4318\n  collector_spiffe_id: spiffe://other.test/telemetry/collector\n".to_owned(),
            "  endpoint: https://collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/mediatore\n".to_owned(),
            "  endpoint: https://collector.home.example:4318\n  collector_spiffe_id: spiffe://sandbox.test/gateway/authorizer\n".to_owned(),
            // out of bounds
            format!("{ok}  sampling_ratio: 2.0\n"),
            format!("{ok}  queue_size: 10\n"),
            format!("{ok}  export_timeout_secs: 0\n"),
            format!("{ok}  metrics_interval_secs: 1\n"),
            // an unknown key: no `insecure`, no `headers`
            format!("{ok}  insecure: true\n"),
            format!("{ok}  headers: {{ authorization: x }}\n"),
        ];
        for body in refused {
            assert!(
                Config::parse(&format!("{PROD}telemetry:\n{body}")).is_err(),
                "accepted:\n{body}"
            );
        }
        // dev_mode has no SVID to present.
        assert!(
            Config::parse(&format!("{BASE}dev_mode: true\ntelemetry:\n{ok}")).is_err(),
            "dev_mode"
        );
        assert!(Config::parse(&format!("{PROD}telemetry:\n{ok}")).is_ok());
    }

    const BASE: &str = "trust_domain: sandbox.test
issuers: []
audiences: []
listen: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }
";

    #[test]
    fn an_audience_declares_where_the_jail_reaches_it() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - { name: grafana.home.example, via: sts, egress: [\"grafana.home.example:443\", \"[2001:db8::1]:8443\"] }\n  - { name: api://trading-data, via: sts }\n",
        )
        .unwrap();
        let hosts: Vec<String> = cfg.audiences[0]
            .egress
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(hosts, ["grafana.home.example:443", "[2001:db8::1]:8443"]);
        assert_eq!(
            cfg.audiences[1].egress,
            Vec::<Endpoint>::new(),
            "no egress declared: the jail reaches the broker only"
        );
    }

    #[test]
    fn a_malformed_egress_entry_fails_the_config() {
        let err = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - { name: grafana.home.example, via: sts, egress: [\"grafana.home.example\"] }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("host:port"), "{err}");
    }

    #[test]
    fn sts_previous_jwks_file_is_optional() {
        let base = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - { name: grafana.home.example, via: sts }\n";
        let cfg = Config::parse(&format!(
            "{base}sts: {{ issuer: https://mediatore.test, kid: k2, signing_key_file: /k }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.sts.unwrap().previous_jwks_file, None);
        let cfg = Config::parse(&format!(
            "{base}sts: {{ issuer: https://mediatore.test, kid: k2, signing_key_file: /k, previous_jwks_file: /etc/mediatore-sts/previous.json }}\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.sts.unwrap().previous_jwks_file,
            Some(PathBuf::from("/etc/mediatore-sts/previous.json"))
        );
    }

    #[test]
    fn accept_shared_gateway_authorizer_defaults_to_false_and_warns_at_start_when_on() {
        // ADR-0103 question 3: off unless the operator says otherwise, in so many words.
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert!(!cfg.accept_shared_gateway_authorizer, "off when absent");
        let on = Config::parse(&format!(
            "{BASE}dev_mode: true\naccept_shared_gateway_authorizer: true\n"
        ))
        .unwrap();
        assert!(on.accept_shared_gateway_authorizer, "on only when written");
        for near in [
            "accept_shared_gateway_authorizers: true",
            "accept_shared_authorizer: true",
        ] {
            let err = Config::parse(&format!("{BASE}dev_mode: true\n{near}\n"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("unknown field"), "{near}: {err}");
        }
        // A weakening switch (ADR-0100 decision 7): said at start, and every hour.
        let logs = startup_log(&on);
        assert!(
            logs.lines().any(|l| l.contains("WARN")
                && l.contains("a control is weakened by configuration")
                && l.contains("accept_shared_gateway_authorizer")),
            "{logs}"
        );
        assert!(!startup_log(&cfg).contains("accept_shared_gateway_authorizer"));
    }

    #[test]
    fn the_removed_plain_gateway_identity_switch_is_refused_as_an_unknown_field() {
        // ADR-0053 decision 7: the transition switch lived one release and is gone. A config
        // that still carries it, `true` or `false`, stops the start, never read as a default.
        for value in ["true", "false"] {
            let err = Config::parse(&format!(
                "{BASE}dev_mode: true\naccept_plain_gateway_identity: {value}\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(err.contains("unknown field"), "{value}: {err}");
        }
    }

    #[test]
    fn gateways_are_parsed_in_order_default_to_none_and_are_listed_once() {
        let cfg = Config::parse(&format!(
            "{BASE}dev_mode: true\ngateways: [\"198.51.100.2:3128\", \"[2001:db8::2]:3128\", \"198.51.100.3:3128\"]\n"
        ))
        .unwrap();
        let listed: Vec<String> = cfg.gateways.iter().map(ToString::to_string).collect();
        assert_eq!(
            listed,
            [
                "198.51.100.2:3128",
                "[2001:db8::2]:3128",
                "198.51.100.3:3128"
            ]
        );
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.gateways, Vec::<Endpoint>::new(), "no gateway yet");
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\ngateways: [\"198.51.100.2:3128\", \"198.51.100.2:3128\"]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("listed twice"), "{err}");
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\ngateways: [\"198.51.100.2\"]\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("host:port"), "{err}");
    }

    #[test]
    fn rules_are_parsed_per_audience_and_default_to_none() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - name: internal-git\n    via: sts\n    egress: [\"git.home.example:443\"]\n    rules:\n      - { method: GET, path: \"/platform/**\" }\n      - { method: \"*\", path: \"/platform/*/git-receive-pack\" }\n  - { name: grafana.home.example, via: sts, egress: [\"grafana.home.example:443\"] }\n",
        )
        .unwrap();
        assert_eq!(cfg.audiences[0].rules.len(), 2);
        assert_eq!(cfg.audiences[0].rules[0].method, "GET");
        assert_eq!(cfg.audiences[0].rules[1].method, "*");
        assert_eq!(
            cfg.audiences[1].rules,
            Vec::<EndpointRule>::new(),
            "no rules: every method and path at that audience's endpoints"
        );
    }

    #[test]
    fn an_audience_may_name_the_ca_file_of_its_private_pki() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - { name: internal-git, via: sts, egress: [\"git.home.example:443\"], ca_file: /etc/mediatore-cas/home.pem }\n  - { name: public, via: sts, egress: [\"api.example.com:443\"] }\n",
        )
        .unwrap();
        assert_eq!(
            cfg.audiences[0].ca_file.as_deref(),
            Some(std::path::Path::new("/etc/mediatore-cas/home.pem"))
        );
        assert_eq!(cfg.audiences[1].ca_file, None, "no file: the Mozilla roots");
    }

    #[test]
    fn an_audience_via_none_is_reached_without_a_credential_and_an_issuer_cannot_be() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: api.example.com\n    via: none\n    egress: [\"api.example.com:443\"]\n    rules:\n      - { method: GET, path: \"/repos/**\" }\n",
        )
        .unwrap();
        assert_eq!(cfg.audiences[0].via, Backend::None);
        assert_eq!(cfg.audiences[0].rules.len(), 1, "the rules still apply");
        assert!(
            cfg.audiences.iter().all(|a| a.via != Backend::Sts),
            "no sts audience, so no sts section is needed"
        );
        let err = Config::parse(
            "trust_domain: sandbox.test\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences: []\nissuers:\n  - url: https://idp.example.com\n    backend: none\n    client_id: mediatore\n    subject_claim: email\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("never an issuer's"), "{err}");
    }

    #[test]
    fn an_audience_via_delegated_names_its_header_and_refresh_and_an_issuer_refuses_it() {
        let base = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nstore: { sealing: { key_file: /k } }\n";
        let cfg = Config::parse(&format!(
            "{base}audiences:\n  - name: anthropic\n    via: delegated\n    allow_long_lived_on_vm: true\n    max_ttl: 900\n    egress: [\"api.anthropic.com:443\"]\n    extra_headers:\n      - {{ name: anthropic-beta, value: oauth-2025-04-20 }}\n    refresh: {{ token_endpoint: \"https://oauth.example/token\", client_id: cli }}\n  - name: plain\n    via: delegated\n    allow_long_lived_on_vm: true\n    egress: [\"plain.example:443\"]\n"
        ))
        .unwrap();
        assert_eq!(cfg.audiences[0].via, Backend::Delegated);
        assert_eq!(
            cfg.audiences[0].header, "authorization",
            "a bearer by default"
        );
        assert_eq!(cfg.audiences[0].extra_headers[0].name, "anthropic-beta");
        assert_eq!(cfg.audiences[0].refresh.as_ref().unwrap().client_id, "cli");
        assert!(cfg.audiences[1].refresh.is_none());

        for (bad, needle) in [
            (
                "audiences:\n  - { name: a, via: sts, egress: [\"a.example.com:443\"], header: x-api-key }\nsts: { issuer: https://m, kid: k, signing_key_file: /s }\n",
                "via: delegated only",
            ),
            (
                "audiences:\n  - { name: a, via: delegated, allow_long_lived_on_vm: true, egress: [\"a.example.com:443\"], header: \"X-Api-Key\" }\n",
                "lowercase header name",
            ),
        ] {
            let err = Config::parse(&format!("{base}{bad}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{bad}: {err}");
        }
        let err = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore: { sealing: { key_file: /k } }\naudiences:\n  - { name: a, via: delegated, allow_long_lived_on_vm: true, egress: [\"a.example.com:443\"], refresh: { token_endpoint: \"http://oauth.example/token\", client_id: cli } }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("must be https"), "{err}");
        let err = Config::parse(
            "trust_domain: sandbox.test\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences: []\nissuers:\n  - { url: https://idp.example, backend: delegated, client_id: m }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("never an issuer's"), "{err}");
    }

    #[test]
    fn an_audience_via_secret_names_its_file_and_header_and_nothing_else_may() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: anthropic\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /etc/mediatore-audience-secrets/anthropic\n    secret_header: x-api-key\n    secret_extra_headers:\n      - { name: anthropic-beta, value: oauth-2025-04-20 }\n    egress: [\"api.anthropic.com:443\"]\n    rules:\n      - { method: POST, path: \"/v1/messages\" }\n  - name: bearer-api\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /etc/mediatore-audience-secrets/bearer-api\n    egress: [\"api.example.com:443\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.audiences[0].via, Backend::Secret);
        assert_eq!(cfg.audiences[0].secret_header, "x-api-key");
        assert_eq!(
            cfg.audiences[0].secret_extra_headers[0].name,
            "anthropic-beta"
        );
        assert_eq!(
            cfg.audiences[1].secret_header, "authorization",
            "the default header: a bearer"
        );
        let base = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n";
        for (bad, needle) in [
            (
                "  - { name: a, via: secret, allow_long_lived_on_vm: true, egress: [\"a.example.com:443\"] }\n",
                "needs `secret_file`",
            ),
            (
                "  - { name: a, via: sts, secret_file: /s, egress: [\"a.example.com:443\"] }\n",
                "via: secret only",
            ),
            (
                "  - { name: a, via: secret, allow_long_lived_on_vm: true, secret_file: /s, secret_header: \"X-Api-Key\" }\n",
                "lowercase header name",
            ),
            (
                "  - { name: a, via: secret, allow_long_lived_on_vm: true, secret_file: /s, secret_header: x-api-key, secret_extra_headers: [{ name: x-api-key, value: v }] }\n",
                "other than the credential's",
            ),
        ] {
            let err = Config::parse(&format!("{base}{bad}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{bad}: {err}");
        }
        let err = Config::parse(
            "trust_domain: sandbox.test\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences: []\nissuers:\n  - url: https://idp.example.com\n    backend: secret\n    client_id: mediatore\n    subject_claim: email\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("never an issuer's"), "{err}");
    }

    #[test]
    fn a_rule_without_a_method_or_an_absolute_path_fails_the_config() {
        for bad in [
            "{ method: \"\", path: \"/x\" }",
            "{ method: GET, path: \"x\" }",
            "{ method: \"G ET\", path: \"/x\" }",
        ] {
            let err = Config::parse(&format!(
                "trust_domain: sandbox.test\nissuers: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\nsts: {{ issuer: https://mediatore.test, kid: k, signing_key_file: /k }}\naudiences:\n  - {{ name: a, via: sts, egress: [\"a.home.example:443\"], rules: [{bad}] }}\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(err.contains("absolute path glob"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_rule_with_two_double_stars_fails_the_config() {
        let err = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - { name: a, via: sts, egress: [\"a.home.example:443\"], rules: [{ method: GET, path: \"/a/**/b/**\" }] }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("audience \"a\"") && err.contains("**"),
            "{err}"
        );
    }

    #[test]
    fn an_endpoint_declared_by_two_audiences_fails_the_config() {
        let err = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - { name: a, via: sts, egress: [\"api.home.example:443\"] }\n  - { name: b, via: sts, egress: [\"api.home.example:443\", \"b.home.example:443\"] }\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("api.home.example:443") && err.contains("ADR-0025"),
            "{err}"
        );
        // The same audience listing an endpoint twice is not a conflict.
        Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\naudiences:\n  - { name: a, via: sts, egress: [\"api.home.example:443\", \"api.home.example:443\"] }\n",
        )
        .unwrap();
    }

    #[test]
    fn dev_mode_needs_no_spire_section() {
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert!(cfg.spire.is_none());
    }

    #[test]
    fn dev_mode_is_refused_off_loopback() {
        for addr in [
            "0.0.0.0:8443",
            "192.0.2.10:8443",
            "localhost:8443",
            "[::]:8443",
        ] {
            let err = Config::parse(&format!(
                "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: \"{addr}\" }}\ndev_mode: true\n"
            ))
            .unwrap_err();
            assert!(err.to_string().contains("loopback"), "{addr}: {err}");
        }
        for addr in ["127.0.0.1:8443", "[::1]:8443", "127.0.0.2:0"] {
            Config::parse(&format!(
                "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: \"{addr}\" }}\ndev_mode: true\n"
            ))
            .unwrap_or_else(|e| panic!("{addr}: {e}"));
        }
    }

    #[test]
    fn production_may_listen_anywhere() {
        Config::parse(
            "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore: { namespace: mediatore-store }\n",
        )
        .unwrap();
    }

    #[test]
    fn production_refuses_to_start_without_spire() {
        let err = Config::parse(&format!("{BASE}dev_mode: false\n")).unwrap_err();
        assert!(err.to_string().contains("`spire`"), "{err}");
    }

    #[test]
    fn entries_section_has_bounded_defaults() {
        let cfg = Config::parse(&format!(
            "{BASE}spire:
  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock
  entries:
    class_name: spire-server-spire
store: {{ namespace: mediatore-store }}
"
        ))
        .unwrap();
        let e: mediatore_spire::EntriesConfig = (&cfg.spire.unwrap().entries).try_into().unwrap();
        assert_eq!(e.class_name, "spire-server-spire");
        assert_eq!(e.ready_timeout, std::time::Duration::from_secs(30));
        assert_eq!(
            e.claim_svid_ttl,
            std::time::Duration::from_mins(15),
            "ADR-0027 decision 7: 15 minutes unless told less"
        );
    }

    #[test]
    fn the_claim_svid_ttl_is_a_duration_of_at_most_fifteen_minutes() {
        let with = |ttl: &str| {
            Config::parse(&format!(
                "{BASE}spire:
  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock
  entries:
    class_name: spire-server-spire
    claim_svid_ttl: {ttl:?}
store: {{ namespace: mediatore-store }}
"
            ))
        };
        let cfg = with("5m").unwrap();
        assert_eq!(
            cfg.spire.unwrap().entries.claim_svid_ttl().unwrap(),
            std::time::Duration::from_mins(5)
        );
        assert!(with("900s").is_ok());
        for (bad, why) in [
            ("1h", "more than"),
            ("16m", "more than"),
            ("0s", "zero"),
            ("soon", "not a duration"),
        ] {
            let err = with(bad).unwrap_err().to_string();
            assert!(
                err.contains("claim_svid_ttl") && err.contains(why),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn watcher_timings_default_and_are_bounded() {
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.watcher.resync_secs, 300);
        assert_eq!(cfg.watcher.resolve_timeout_secs, 60);
        assert_eq!(cfg.watcher.lease_duration_secs, 15);
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\nwatcher: {{ lease_duration_secs: 1 }}\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("lease_duration_secs"), "{err}");
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\nwatcher: {{ resolve_timeout_secs: 0 }}\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("resolve_timeout_secs"), "{err}");
    }

    #[test]
    fn x509pop_pools_default_to_none_and_each_is_a_namespace_and_a_pool() {
        // ADR-0049 decision 9. The default is today's behaviour: no pool is x509pop.
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.watcher.x509pop_pools, Vec::<String>::new());
        assert_eq!(cfg.watcher.provider_namespace, None);
        assert_eq!(cfg.watcher.x509pop_pool_set().len(), 0);

        let cfg = Config::parse(&format!(
            "{BASE}dev_mode: true\nwatcher:\n  x509pop_pools: [team-a/firecracker, sandboxes/fc.small-1]\n  provider_namespace: banlieue-providers\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.watcher.x509pop_pool_set(),
            ["sandboxes/fc.small-1", "team-a/firecracker"]
                .map(str::to_owned)
                .into()
        );
        assert_eq!(
            cfg.watcher.provider_namespace.as_deref(),
            Some("banlieue-providers")
        );

        for bad in [
            "firecracker",
            "/firecracker",
            "team-a/",
            "team-a/firecracker/extra",
            "Team-A/firecracker",
            "team-a/Firecracker",
            "team_a/firecracker",
            "team-a/-firecracker",
            "team-a/firecracker.",
            "team-a/fire cracker",
            "team-a/*",
            "*/firecracker",
            "",
        ] {
            let err = Config::parse(&format!(
                "{BASE}dev_mode: true\nwatcher: {{ x509pop_pools: [{bad:?}] }}\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("watcher.x509pop_pools") && err.contains("<namespace>/<pool>"),
                "{bad:?}: {err}"
            );
        }
        let long = format!("team-a/{}", "p".repeat(64));
        assert!(
            Config::parse(&format!(
                "{BASE}dev_mode: true\nwatcher: {{ x509pop_pools: [{long}] }}\n"
            ))
            .is_err(),
            "a pool name no label value could carry"
        );
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\nwatcher: {{ x509pop_pools: [team-a/fc, team-b/fc, team-a/fc] }}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("twice") && err.contains("team-a/fc"), "{err}");
        // The same pool name in two namespaces is two pools.
        assert!(
            Config::parse(&format!(
                "{BASE}dev_mode: true\nwatcher: {{ x509pop_pools: [team-a/fc, team-b/fc] }}\n"
            ))
            .is_ok()
        );
        for bad in ["Banlieue", "a/b", "", "-x"] {
            let err = Config::parse(&format!(
                "{BASE}dev_mode: true\nwatcher: {{ provider_namespace: {bad:?} }}\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(err.contains("watcher.provider_namespace"), "{bad:?}: {err}");
        }
    }

    #[test]
    fn the_sandbox_namespace_defaults_and_must_not_be_empty() {
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.sandboxes.single_namespace(), "sandboxes");
        let cfg = Config::parse(&format!(
            "{BASE}dev_mode: true\nsandboxes: {{ namespace: agents }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.sandboxes.single_namespace(), "agents");
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\nsandboxes: {{ namespace: \" \" }}\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("sandboxes.namespace"), "{err}");
    }

    const SPIRE: &str = "spire:
  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock
  entries:
    class_name: spire-server-spire
";

    /// The store's namespace, which a config outside `dev_mode` names (ADR-0096).
    const STORE: &str = "store: { namespace: mediatore-store }\n";

    /// A sealer, as `store.sealing` configures one, beside the store's namespace.
    const SEALED: &str = "store: { namespace: mediatore-store, sealing: { key_file: /k } }\n";

    /// ADR-0052 decision 5: stored output is sealed, so keeping it needs a sealer; there is no
    /// option to keep it in clear. Off, nothing is asked of the operator.
    #[test]
    fn stored_output_needs_a_sealer_and_never_falls_back_to_clear() {
        let err = Config::parse(&format!("{BASE}{SPIRE}{STORE}logs: {{ enabled: true }}\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("logs.enabled")
                && err.contains("store.sealing")
                && err.contains("ADR-0052"),
            "{err}"
        );
        // A sealer makes it valid, either kind.
        Config::parse(&format!("{BASE}{SPIRE}{SEALED}logs: {{ enabled: true }}\n")).unwrap();
        Config::parse(&format!(
            "{BASE}{SPIRE}store:\n  namespace: mediatore-store\n  sealing:\n    transit: {{ url: https://openbao.home.example:8200, key: mediatore, role: mediatore }}\nlogs: {{ enabled: true }}\n"
        ))
        .unwrap();
        // Off needs nothing; dev_mode keeps its in-memory ring, which is not a store at rest.
        Config::parse(&format!("{BASE}{SPIRE}{STORE}logs: {{ enabled: false }}\n")).unwrap();
        Config::parse(&format!(
            "{BASE}dev_mode: true\nlogs: {{ enabled: true }}\n"
        ))
        .unwrap();
    }

    #[test]
    fn the_store_has_nothing_to_point_at_and_any_retention_is_valid() {
        // ADR-0034: the Kubernetes API outside dev_mode, memory under it; no URL anywhere.
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.store.retention_secs, 3600);
        assert!(cfg.store.sealing.is_none());
        // ADR-0039: a node is collected only ten minutes after its registration, by default.
        assert_eq!(cfg.store.node_grace_secs, 600);
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}store: {{ namespace: mediatore-store, node_grace_secs: 1800 }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.store.node_grace_secs, 1800);
        // Zero would collect a registration before its VM's certificate is published.
        let err = Config::parse(&format!(
            "{BASE}{SPIRE}store: {{ namespace: mediatore-store, node_grace_secs: 0 }}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("node_grace_secs") && err.contains("ADR-0039"),
            "{err}"
        );
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}store: {{ namespace: mediatore-store, retention_secs: 120 }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.store.retention_secs, 120);
        // Zero: swept at the next resync, the kind tiers' setting.
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}store: {{ namespace: mediatore-store, retention_secs: 0 }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.store.retention_secs, 0);
    }

    #[test]
    fn output_storage_is_off_by_default_and_bounded_when_on() {
        // ADR-0045 decision 11: nothing is stored unless the operator says so.
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert!(!cfg.logs.enabled);
        assert_eq!(cfg.log_limits(), None, "off: the API fails closed on None");
        assert_eq!(cfg.logs.max_bytes, DEFAULT_LOG_MAX_BYTES);
        assert_eq!(
            cfg.log_retention().as_secs(),
            cfg.store.retention_secs,
            "the default retention is the ended claim's own window"
        );
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}{SEALED}logs: {{ enabled: true, max_bytes: 131072, retention_secs: 60 }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.log_limits(), Some(LogLimits { max_bytes: 131_072 }));
        assert_eq!(cfg.log_retention().as_secs(), 60);
        // Decision 4: a ceiling, and a floor of one segment, whether or not the feature is on.
        for (max, needle) in [
            (LOG_MAX_BYTES_CEILING + 1, "ceiling"),
            (LOG_SEGMENT_BYTES - 1, "under one segment"),
        ] {
            let err = Config::parse(&format!(
                "{BASE}{SPIRE}{STORE}logs: {{ max_bytes: {max} }}\n"
            ))
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("logs.max_bytes") && err.contains(needle),
                "{max}: {err}"
            );
        }
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}{SEALED}logs: {{ enabled: true, max_bytes: {LOG_MAX_BYTES_CEILING} }}\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.logs.max_bytes, LOG_MAX_BYTES_CEILING,
            "the ceiling itself is valid"
        );
    }

    /// The example overlay's config, as shipped, with notaio's two placeholder keys replaced by
    /// real ones (a placeholder is not a key, and the file must not carry one of its own).
    fn example_config(overlay: &str) -> String {
        let path = format!(
            "{}/../../deploy/overlays/{overlay}/mediatore.yaml",
            env!("CARGO_MANIFEST_DIR")
        );
        let (ed, ml) = hybrid_conformance_keys();
        std::fs::read_to_string(&path)
            .unwrap()
            .replace("<base64 Ed25519 public key>", &ed)
            .replace("<base64 ML-DSA-65 public key>", &ml)
    }

    /// The reference overlay is the posture a production install starts from: it parses, and
    /// every control it is there to show is on. A change that turns one off here is a change
    /// to what the project recommends, not an edit of an example.
    #[test]
    fn the_reference_overlay_parses_in_the_reference_posture() {
        use mediatore_claims::policy::EgressMode;
        let cfg = Config::parse(&example_config("reference-example")).unwrap();
        assert!(!cfg.dev_mode);
        assert!(
            cfg.watcher.x509pop_pools.is_empty(),
            "every machine attests with its TPM"
        );
        assert!(
            !cfg.gateways.is_empty(),
            "every upstream through the gateways"
        );
        assert!(
            cfg.gateway_inject_port.is_some(),
            "credentials placed at the gateway"
        );
        let sealing = cfg.store.sealing.as_ref().expect("sealing");
        assert!(
            sealing.transit.is_some() && sealing.key_file.is_none(),
            "the sealing key stays in OpenBao"
        );
        assert_eq!(cfg.audience_mode(), AudienceMode::Bundles);
        assert!(cfg.audiences.is_empty());
        let policy = cfg.policy.as_ref().expect("policy");
        assert_eq!(
            policy.signatures,
            mediatore_policy::SignatureRequirement::Hybrid
        );
        for (what, mode) in [
            ("egress", policy.egress),
            ("audiences", policy.audiences),
            ("follow", policy.follow),
        ] {
            assert_eq!(mode, EgressMode::Enforce, "policy.{what}");
        }
        assert_eq!(cfg.traps_mode(), TrapsMode::Enforce);
        for class in [
            TripClass::ForeignRoute,
            TripClass::UnknownRoute,
            TripClass::AudienceOutsideRendered,
        ] {
            assert_eq!(cfg.tripwires.action(class), ClassAction::Trip, "{class:?}");
        }
        assert!(cfg.tripwires.catalogue.is_some(), "the trap catalogue");
        assert_eq!(
            cfg.store.namespace.as_deref(),
            Some("mediatore-store"),
            "the store apart from the keys mounted at home (ADR-0096)"
        );
        assert!(cfg.no_record_judged());
        assert!(
            cfg.logs.enabled
                && cfg.logs.max_total_bytes >= u64::try_from(cfg.logs.max_bytes).unwrap()
        );
    }

    /// The homelab overlay is for development, but it still parses as shipped.
    #[test]
    fn the_homelab_overlay_parses() {
        let cfg = Config::parse(&example_config("homelab-example")).unwrap();
        assert!(!cfg.dev_mode);
        assert_eq!(cfg.store.namespace.as_deref(), Some("mediatore-store"));
    }

    /// ADR-0096, decided 2026-12-11 and built in v0.6.4: outside `dev_mode` the store is the
    /// Kubernetes API, and a configuration without `store.namespace` refuses to start, naming
    /// the key and the namespace `deploy/base` ships. `dev_mode` keeps its store in memory, so
    /// the key does not apply there and a dev config without it still parses.
    #[test]
    fn a_config_outside_dev_mode_without_the_stores_namespace_is_refused() {
        let spire = "spire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries: { class_name: spire-server-spire }\n";
        let err = Config::parse(&format!("{BASE}{spire}"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("store.namespace") && err.contains("mediatore-store"),
            "{err}"
        );
        let cfg = Config::parse(&format!(
            "{BASE}{spire}store: {{ namespace: mediatore-store }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.store.namespace.as_deref(), Some("mediatore-store"));
        let dev = with("").unwrap();
        assert!(dev.dev_mode);
        assert_eq!(
            dev.store.namespace, None,
            "dev_mode: the store is in memory"
        );
    }

    /// ADR-0096 decision 1: `store.namespace` is an RFC 1123 label and never a namespace
    /// another party keeps objects in (absent only under `dev_mode`, whose store is in memory).
    #[test]
    fn the_stores_namespace_is_its_own_or_the_start_is_refused() {
        let cfg = with("").unwrap();
        assert_eq!(
            cfg.store.namespace, None,
            "absent under dev_mode: in memory"
        );
        let cfg = with("store: { namespace: mediatore-store }\n").unwrap();
        assert_eq!(cfg.store.namespace.as_deref(), Some("mediatore-store"));
        let err = refused("store: { namespace: Not_A_Label }\n");
        assert!(
            err.contains("store.namespace") && err.contains("namespace name"),
            "{err}"
        );
        for platform in [
            "default",
            "kube-system",
            "banlieue-system",
            "notaio-system",
            "spire-system",
        ] {
            let err = refused(&format!("store: {{ namespace: {platform} }}\n"));
            assert!(
                err.contains("store.namespace") && err.contains("platform"),
                "{platform}: {err}"
            );
        }
        // The single sandbox namespace, by default `sandboxes`.
        let err = refused("store: { namespace: sandboxes }\n");
        assert!(err.contains("sandboxes.namespace"), "{err}");
        // A key of the namespace map.
        let err = with("sandboxes:\n  namespaces:\n    team-a: { groups: [a] }\nstore: { namespace: team-a }\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("a key of sandboxes.namespaces"), "{err}");
        with("sandboxes:\n  namespaces:\n    team-a: { groups: [a] }\nstore: { namespace: mediatore-store }\n")
            .expect("a namespace of its own");
        // Namespaces the file names for another purpose.
        let err = refused("watcher: { provider_namespace: hosts }\nstore: { namespace: hosts }\n");
        assert!(err.contains("watcher.provider_namespace"), "{err}");
        let err =
            refused("watcher: { x509pop_pools: [pools/gateways] }\nstore: { namespace: pools }\n");
        assert!(err.contains("x509pop_pools"), "{err}");
    }

    /// ADR-0096: the files whose key says they are a mounted Secret, named by that key, and
    /// nothing that is not one (a CA file is public).
    #[test]
    fn the_mounted_secret_files_are_the_keys_that_name_a_secret() {
        let cfg = Config::parse(&format!(
            "{BASE}dev_mode: true\nsts: {{ issuer: https://mediatore.test, kid: k, signing_key_file: /etc/mediatore-sts/sts.pem }}\nstore: {{ sealing: {{ key_file: /etc/mediatore-sealing/key }} }}\n"
        ))
        .unwrap();
        let keys: Vec<String> = cfg
            .mounted_secret_files()
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(keys, ["sts.signing_key_file", "store.sealing.key_file"]);
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(cfg.mounted_secret_files(), Vec::new());
    }

    #[test]
    fn the_output_of_every_claim_together_is_bounded_and_holds_at_least_one_claims() {
        // ADR-0045 decision 4, amended 2026-12-11.
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n")).unwrap();
        assert_eq!(
            cfg.logs.max_total_bytes,
            mediatore_proto::DEFAULT_LOG_MAX_TOTAL_BYTES,
            "bounded by default, not unbounded"
        );
        let err = Config::parse(&format!(
            "{BASE}{SPIRE}{SEALED}logs: {{ enabled: true, max_bytes: 131072, max_total_bytes: 131071 }}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("logs.max_total_bytes") && err.contains("logs.max_bytes"),
            "{err}"
        );
        let cfg = Config::parse(&format!(
            "{BASE}{SPIRE}{SEALED}logs: {{ enabled: true, max_bytes: 131072, max_total_bytes: 131072 }}\n"
        ))
        .unwrap();
        assert_eq!(
            cfg.logs.max_total_bytes, 131_072,
            "one claim's worth is valid"
        );
    }

    #[test]
    fn a_session_issuer_needs_a_sealing_key_and_the_rate_limit_is_positive() {
        let issuer = "issuers:
  - url: https://dex.home.example
    backend: sts
    client_id: mediatore
    subject_claim: preferred_username
    single_account_system: true
    allow_any_authenticated: true
    session: { client_id: mediatore }
";
        let base = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\n";
        let err = Config::parse(&format!("{base}{issuer}")).unwrap_err();
        assert!(err.to_string().contains("store.sealing"), "{err}");
        let cfg = Config::parse(&format!(
            "{base}{issuer}store: {{ sealing: {{ key_file: /etc/mediatore-sealing/key }} }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.token.rate_per_minute, 10);
        assert_eq!(
            cfg.issuers[0].session.as_ref().unwrap().client_id,
            "mediatore"
        );
        let err = Config::parse(&format!(
            "{BASE}dev_mode: true\ntoken: {{ rate_per_minute: 0 }}\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("rate_per_minute"), "{err}");
    }

    #[test]
    fn the_sealing_section_is_one_of_a_key_file_or_transit_and_transit_is_https_outside_dev_mode() {
        let transit = "store:\n  sealing:\n    transit: { url: https://openbao.home.example:8200, key: mediatore, role: mediatore }\n";
        let cfg = Config::parse(&format!("{BASE}dev_mode: true\n{transit}")).unwrap();
        let t = cfg.store.sealing.unwrap().transit.unwrap();
        assert_eq!((t.mount.as_str(), t.key.as_str()), ("transit", "mediatore"));
        for (yaml, want) in [
            (
                "store:\n  sealing:\n    key_file: /k\n    transit: { url: https://b, key: k, role: r }\n",
                "not both",
            ),
            ("store:\n  sealing: {}\n", "needs key_file or transit"),
        ] {
            let err = Config::parse(&format!("{BASE}dev_mode: true\n{yaml}")).unwrap_err();
            assert!(err.to_string().contains(want), "{err}");
        }
        // http reaches OpenBao only under dev_mode.
        let plain =
            "store:\n  sealing:\n    transit: { url: http://127.0.0.1:8200, key: k, role: r }\n";
        assert!(Config::parse(&format!("{BASE}dev_mode: true\n{plain}")).is_ok());
        let prod = "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore:\n  namespace: mediatore-store\n  sealing:\n    transit: { url: http://openbao.home.example:8200, key: k, role: r }\n";
        let err = Config::parse(prod).unwrap_err();
        assert!(err.to_string().contains("must be https"), "{err}");
    }

    #[test]
    fn an_issuer_url_is_https_outside_dev_mode() {
        let issuer = |url: &str| {
            format!(
                "issuers:\n  - url: {url}\n    backend: sts\n    client_id: mediatore\n    allow_any_authenticated: true\n"
            )
        };
        let prod = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore: { namespace: mediatore-store }\n";
        let dev = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\n";
        for plain in ["http://idp.example.com", "idp.example.com"] {
            let err = Config::parse(&format!("{prod}{}", issuer(plain))).unwrap_err();
            let err = err.to_string();
            assert!(
                err.contains(&format!("issuer {plain}")) && err.contains("must be https"),
                "{err}"
            );
        }
        let cfg = Config::parse(&format!("{prod}{}", issuer("https://idp.example.com"))).unwrap();
        assert_eq!(cfg.issuers[0].url, "https://idp.example.com");
        // http reaches an issuer only under dev_mode (the demo's fake one on loopback).
        let cfg = Config::parse(&format!("{dev}{}", issuer("http://127.0.0.1:18082"))).unwrap();
        assert_eq!(cfg.issuers[0].url, "http://127.0.0.1:18082");
    }

    #[test]
    fn an_empty_class_name_is_refused() {
        let err = Config::parse(&format!(
            "{BASE}spire:
  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock
  entries:
    class_name: \"\"
"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("class_name"), "{err}");
    }

    #[test]
    fn an_issuer_may_name_its_groups_claim_and_the_secret_its_token_endpoint_wants() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nstore: { sealing: { key_file: /k } }\nissuers:\n  - url: https://accounts.google.com\n    backend: sts\n    client_id: 1234.apps.googleusercontent.com\n    subject_claim: email\n    allow_any_authenticated: true\n    session: { client_id: 1234.apps.googleusercontent.com, client_secret_file: /etc/mediatore-google/secret }\n  - url: https://tenant.us.auth0.com/\n    backend: sts\n    client_id: abc\n    subject_claim: email\n    required_group: sandbox-users\n    groups_claim: https://example.com/groups\n    session: { client_id: abc }\n",
        )
        .unwrap();
        assert_eq!(
            cfg.issuers[0]
                .session
                .as_ref()
                .unwrap()
                .client_secret_file
                .as_deref(),
            Some(Path::new("/etc/mediatore-google/secret"))
        );
        assert!(cfg.issuers[0].groups_claim.is_none());
        assert_eq!(
            cfg.issuers[1].groups_claim.as_deref(),
            Some("https://example.com/groups")
        );
    }

    #[test]
    fn an_entra_issuer_has_a_credential_in_one_shape_and_no_session() {
        let base = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nstore: { sealing: { key_file: /etc/mediatore-sealing/key } }\n";
        let entra = |body: &str| {
            format!(
                "issuers:\n  - url: https://login.microsoftonline.com/tenant/v2.0\n    backend: entra-obo\n    client_id: broker-app-id\n    allow_any_authenticated: true\n{body}"
            )
        };
        let cfg = Config::parse(&format!(
            "{base}{}",
            entra("    entra: { certificate_file: /etc/mediatore-entra/cert.pem, key_file: /etc/mediatore-entra/key.pem }\n")
        ))
        .unwrap();
        let e = cfg.issuers[0].entra.as_ref().unwrap();
        assert_eq!(
            e.key_file.as_deref(),
            Some(Path::new("/etc/mediatore-entra/key.pem"))
        );
        assert_eq!(cfg.issuers[0].subject_claim, "oid");
        for (yaml, want) in [
            (entra(""), "needs an `entra` section"),
            (
                "issuers:\n  - url: https://dex.home.example\n    backend: sts\n    client_id: mediatore\n    entra: { token_file: /t }\n".to_owned(),
                "needs backend entra-obo",
            ),
            (
                entra("    session: { client_id: x }\n    entra: { token_file: /t }\n"),
                "exclusive",
            ),
            (
                entra("    entra: { key_file: /k }\n"),
                "certificate_file is required",
            ),
            (
                entra("    entra: { certificate_file: /c, key_file: /k, token_file: /t }\n"),
                "exactly one",
            ),
        ] {
            let err = Config::parse(&format!("{base}{yaml}")).unwrap_err();
            assert!(err.to_string().contains(want), "{yaml}: {err}");
        }
        // The Entra session is sealed like a delegated one: a sealer is required.
        let unsealed = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\n";
        let err = Config::parse(&format!(
            "{unsealed}{}",
            entra("    entra: { token_file: /t }\n")
        ))
        .unwrap_err();
        assert!(err.to_string().contains("store.sealing"), "{err}");
        // An entra-obo audience needs an Entra issuer to be minted from.
        let err = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\naudiences: [{ name: api://trading-data, via: entra-obo }]\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("entra-obo backend"), "{err}");
        // transit signs over https outside dev_mode, as the sealer does.
        let prod = format!(
            "trust_domain: sandbox.test\naudiences: []\nlisten: {{ user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }}\nspire:\n  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock\n  entries:\n    class_name: spire-server-spire\nstore:\n  namespace: mediatore-store\n  sealing: {{ key_file: /k }}\n{}",
            entra(
                "    entra: { certificate_file: /c, transit: { url: http://openbao.home.example:8200, key: entra, role: mediatore } }\n"
            )
        );
        let err = Config::parse(&prod).unwrap_err();
        assert!(err.to_string().contains("must be https"), "{err}");
    }

    #[test]
    fn a_registry_credential_is_named_per_host_and_hosts_are_unique() {
        let base = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences: []\n";
        let cfg = Config::parse(&format!(
            "{base}registries:\n  - {{ host: ghcr.io, username: octocat, password_file: /run/secrets/ghcr }}\n  - {{ host: docker.io, username: octocat, password_file: /run/secrets/hub }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.registries.len(), 2);
        assert_eq!(cfg.registries[1].host, "docker.io");
        assert_eq!(
            cfg.registries[0].credential(),
            Some(("octocat", Path::new("/run/secrets/ghcr")))
        );
        assert_eq!(cfg.registries[0].reach, None);
        assert_eq!(
            cfg.reachable_registries(),
            None,
            "no gateways: nothing is restricted"
        );
        for (bad, why) in [
            (
                "registries:\n  - { host: docker.io, username: a, password_file: /x }\n  - { host: registry-1.docker.io, username: b, password_file: /y }\n",
                "listed twice",
            ),
            (
                "registries:\n  - { host: ghcr.io, username: \"\", password_file: /x }\n",
                "username must not be empty",
            ),
            (
                "registries:\n  - { host: ghcr.io/firestoned, username: a, password_file: /x }\n",
                "must be a registry host",
            ),
        ] {
            let err = Config::parse(&format!("{base}{bad}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(why), "{err}");
        }
        assert_eq!(Config::parse(base).unwrap().registries.len(), 0);
    }

    #[test]
    fn a_registry_entry_may_carry_no_credential_but_never_half_of_one() {
        let base = format!("{BASE}dev_mode: true\n");
        let cfg = Config::parse(&format!(
            "{base}registries:\n  - {{ host: \"registry.internal:5000\" }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.registries[0].credential(), None, "an anonymous mirror");
        for half in [
            "registries:\n  - { host: ghcr.io, username: octocat }\n",
            "registries:\n  - { host: ghcr.io, password_file: /x }\n",
        ] {
            let err = Config::parse(&format!("{base}{half}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("go together"), "{half}: {err}");
        }
    }

    #[test]
    fn with_gateways_the_registries_list_is_refused_at_start() {
        // ADR-0063 decision 4: with gateways, no registry is reached but through the claim's proxy and a gateway, so
        // neither reach (segment, relay) nor an operator's registry entry is accepted.
        let base = format!("{BASE}dev_mode: true\ngateways: [\"198.51.100.1:8443\"]\n");
        for entry in [
            "{ host: \"registry.internal:5000\", reach: segment }",
            "{ host: artifactory.example, username: octocat, password_file: /x, reach: relay }",
            "{ host: ghcr.io, username: octocat, password_file: /x }",
        ] {
            let err = Config::parse(&format!("{base}registries:\n  - {entry}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("role: registry") && err.contains("ADR-0063"),
                "{entry}: {err}"
            );
        }
        assert_eq!(
            Config::parse(&base).unwrap().reachable_registries(),
            Some(std::collections::BTreeSet::new()),
            "gateways and no registry audience: every image is refused, said at the claim"
        );
        // Without gateways the list stands (a direct environment, decision 4).
        let direct = format!(
            "{BASE}dev_mode: true\nregistries:\n  - {{ host: \"registry.internal:5000\" }}\n"
        );
        let cfg = Config::parse(&direct).unwrap();
        assert_eq!(cfg.registries.len(), 1);
        assert_eq!(
            cfg.granted_registries(),
            None,
            "nothing is granted by registry"
        );
        assert_eq!(cfg.reachable_registries(), None);
    }

    const REGISTRY_BASE: &str = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\ngateways: [\"198.51.100.1:8443\"]\n";

    #[test]
    fn an_audience_is_a_registry_by_its_role_and_names_the_registries_it_serves() {
        // ADR-0063 decision 2.
        let cfg = Config::parse(&format!(
            "{REGISTRY_BASE}audiences:\n  - {{ name: mirror, via: none, role: registry, egress: [\"registry.home.example:443\", \"odd.home.example:5443\"], rules: [{{ method: GET, path: \"/v2/**\" }}, {{ method: head, path: \"/v2/**\" }}] }}\n  - {{ name: api, via: none, egress: [\"api.home.example:443\"] }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.audiences[0].role, AudienceRole::Registry);
        assert_eq!(cfg.audiences[1].role, AudienceRole::Api, "the default");
        let got = cfg.granted_registries().unwrap();
        assert_eq!(got, cfg.registry_audiences());
        assert_eq!(got.len(), 1, "an api audience serves no registry: {got:?}");
        assert_eq!(
            got["mirror"].iter().cloned().collect::<Vec<_>>(),
            vec![
                "odd.home.example:5443".to_string(),
                "registry.home.example".to_string()
            ],
            "the name an image reference carries: the port only when it is not 443"
        );
        assert!(
            cfg.reachable_registries()
                .unwrap()
                .contains("registry.home.example")
        );
        let err = Config::parse(&format!(
            "{REGISTRY_BASE}audiences:\n  - {{ name: mirror, via: none, role: mirror, egress: [\"registry.home.example:443\"] }}\n"
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("unknown variant"),
            "a typo is not an api audience: {err}"
        );
    }

    #[test]
    fn a_registry_audience_reads_the_registry_api_and_nothing_else() {
        for (audience, why) in [
            (
                "{ name: mirror, via: none, role: registry }",
                "names no registry",
            ),
            (
                "{ name: mirror, via: none, role: registry, egress: [\"registry.home.example:443\"], rules: [{ method: PUT, path: \"/v2/**\" }] }",
                "only GET and HEAD",
            ),
            (
                "{ name: mirror, via: none, role: registry, egress: [\"registry.home.example:443\"], rules: [{ method: \"*\", path: \"/v2/**\" }] }",
                "only GET and HEAD",
            ),
            (
                "{ name: mirror, via: none, role: registry, egress: [\"registry.home.example:443\"], rules: [{ method: GET, path: \"/api/**\" }] }",
                "under /v2/",
            ),
        ] {
            let err = Config::parse(&format!("{REGISTRY_BASE}audiences:\n  - {audience}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(why) && err.contains("ADR-0063"),
                "{audience}: {err}"
            );
        }
    }

    /// notaio's published conformance key: a real Ed25519 key, for tests only.
    fn conformance_key() -> String {
        sandboxpolicy_bundle::conformance::suite()
            .unwrap()
            .trusted_keys[0]
            .public_key
            .clone()
    }

    /// notaio's two keys as a `trusted_keys` flow list, Ed25519 then ML-DSA-65: what a
    /// `policy` section needs under the default `signatures: hybrid` (ADR-0085).
    fn trusted_keys() -> String {
        let (ed, ml) = hybrid_conformance_keys();
        format!(
            "[{{ id: \"notaio:v1\", public_key: \"{ed}\" }}, {{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}]"
        )
    }

    fn with_policy(policy: &str) -> anyhow::Result<Config> {
        Config::parse(&format!("{BASE}dev_mode: true\n{policy}"))
    }

    #[test]
    fn without_a_policy_section_no_bundle_is_read() {
        assert!(with_policy("").unwrap().policy.is_none());
    }

    #[test]
    fn the_policy_section_takes_keys_and_defaults_to_the_sandbox_namespace() {
        let (k, ml) = hybrid_conformance_keys();
        let cfg = with_policy(&format!(
            "sandboxes: {{ namespace: team-a }}\npolicy:\n  trusted_keys:\n    - {{ id: \"notaio:v1\", public_key: \"{k}\" }}\n    - {{ id: \"notaio:v2\", public_key: \"{k}\" }}\n    - {{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}\n"
        ))
        .unwrap();
        let p = cfg.policy.unwrap();
        assert_eq!(
            p.trusted_keys.len(),
            3,
            "two Ed25519 versions during a rotation"
        );
        assert_eq!(p.namespaces, ["team-a"]);

        let cfg = with_policy(&format!(
            "policy:\n  trusted_keys: {}\n  namespaces: [sandboxes, team-b]\n",
            trusted_keys()
        ))
        .unwrap();
        assert_eq!(cfg.policy.unwrap().namespaces, ["sandboxes", "team-b"]);
    }

    #[test]
    fn the_policy_egress_switch_defaults_to_shadow_and_refuses_a_misspelling() {
        use mediatore_claims::policy::EgressMode;
        let k = trusted_keys();
        let keys = format!("  trusted_keys: {k}\n");
        let default = with_policy(&format!("policy:\n{keys}")).unwrap();
        assert_eq!(default.policy.unwrap().egress, EgressMode::Shadow);
        let on = with_policy(&format!("policy:\n{keys}  egress: enforce\n")).unwrap();
        assert_eq!(on.policy.unwrap().egress, EgressMode::Enforce);
        // Fail closed: a value the broker does not know is a refused start, not shadow.
        assert!(with_policy(&format!("policy:\n{keys}  egress: enforced\n")).is_err());
    }

    #[test]
    fn the_policy_audiences_switch_defaults_to_shadow_and_is_independent_of_the_egress_switch() {
        use mediatore_claims::policy::EgressMode;
        let k = trusted_keys();
        let keys = format!("  trusted_keys: {k}\n");
        let default = with_policy(&format!("policy:\n{keys}"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(default.audiences, EgressMode::Shadow);
        let on = with_policy(&format!("policy:\n{keys}  audiences: enforce\n"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(
            (on.audiences, on.egress),
            (EgressMode::Enforce, EgressMode::Shadow)
        );
        // Fail closed: a value the broker does not know is a refused start, not shadow.
        assert!(with_policy(&format!("policy:\n{keys}  audiences: enforced\n")).is_err());
    }

    #[test]
    fn the_policy_follow_switch_defaults_to_shadow_and_refuses_an_unknown_value() {
        use mediatore_claims::policy::EgressMode;
        let k = trusted_keys();
        let keys = format!("  trusted_keys: {k}\n");
        let default = with_policy(&format!("policy:\n{keys}"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(default.follow, EgressMode::Shadow);
        let on = with_policy(&format!("policy:\n{keys}  follow: enforce\n"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(
            (on.follow, on.audiences),
            (EgressMode::Enforce, EgressMode::Shadow)
        );
        assert!(with_policy(&format!("policy:\n{keys}  follow: enforced\n")).is_err());
    }

    #[test]
    fn the_policy_eligibility_switch_defaults_to_off_and_enforce_does_not_start() {
        use mediatore_claims::eligibility::EligibilityMode;
        let k = trusted_keys();
        let keys = format!("  trusted_keys: {k}\n");
        let default = with_policy(&format!("policy:\n{keys}"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(
            default.eligibility,
            EligibilityMode::Off,
            "ADR-0066 decision 1"
        );
        let on = with_policy(&format!("policy:\n{keys}  eligibility: shadow\n"))
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(
            (on.eligibility, on.audiences),
            (
                EligibilityMode::Shadow,
                mediatore_claims::policy::EgressMode::Shadow
            )
        );
        // Not built: refused at start, naming the ADR, never read as shadow.
        let refused = with_policy(&format!("policy:\n{keys}  eligibility: enforce\n")).unwrap_err();
        let said = format!("{refused:#}");
        assert!(
            said.contains("ADR-0066") && said.contains("enforce is not built"),
            "{said}"
        );
        assert!(with_policy(&format!("policy:\n{keys}  eligibility: shadowed\n")).is_err());
    }

    #[test]
    fn a_bad_policy_section_refuses_the_start() {
        let (k, m) = hybrid_conformance_keys();
        let key = format!("{{ id: \"notaio:v1\", public_key: \"{k}\" }}");
        let ml =
            format!("{{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{m}\" }}");
        for (policy, why) in [
            ("policy: { trusted_keys: [] }\n".to_string(), "must list"),
            (
                "policy: { namespaces: [sandboxes] }\n".to_string(),
                "must list",
            ),
            (
                "policy: { trusted_keys: [{ id: \"notaio:v1\", public_key: AAAA }] }\n".to_string(),
                "is 32 bytes, not 3",
            ),
            (
                format!("policy: {{ trusted_keys: [{key}, {key}, {ml}] }}\n"),
                "twice",
            ),
            (
                format!("policy: {{ trusted_keys: [{key}, {ml}], namespaces: [Team_A] }}\n"),
                "namespace name",
            ),
            (
                format!("policy: {{ trusted_keys: [{key}, {ml}], namespaces: [a, a] }}\n"),
                "listed twice",
            ),
        ] {
            let err = with_policy(&policy).unwrap_err().to_string();
            assert!(err.contains(why), "expected {why:?} in: {err}");
        }
    }

    /// notaio's published hybrid conformance keys, Ed25519 then ML-DSA-65: for tests only.
    fn hybrid_conformance_keys() -> (String, String) {
        let suite = sandboxpolicy_bundle::conformance::hybrid_suite().unwrap();
        let of = |a| {
            suite
                .keys
                .iter()
                .find(|k| k.algorithm == a)
                .unwrap()
                .public_key
                .clone()
        };
        (
            of(mediatore_policy::SignatureAlgorithm::Ed25519),
            of(mediatore_policy::SignatureAlgorithm::MlDsa65),
        )
    }

    /// ADR-0100 decision 7: every weakening switch is named, one entry each, and a
    /// configuration with every control in force names none.
    #[test]
    fn each_weakening_switch_is_named_and_a_configuration_in_force_names_none() {
        use mediatore_claims::policy::EgressMode;
        let (ed, ml) = hybrid_conformance_keys();
        let keys = format!(
            "[{{ id: \"notaio:v1\", public_key: \"{ed}\" }}, {{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}]"
        );
        let mut cfg = with_policy(&format!(
            "policy: {{ trusted_keys: {keys}, egress: enforce, audiences: enforce, follow: enforce }}\n"
        ))
        .unwrap();
        cfg.dev_mode = false;
        cfg.policy.as_mut().unwrap().traps = TrapsMode::Enforce;
        assert_eq!(cfg.weakened(), vec![], "every control in force");

        let switches = |c: &Config| c.weakened().iter().map(|w| w.switch).collect::<Vec<_>>();
        let mut c = cfg.clone();
        c.dev_mode = true;
        assert_eq!(switches(&c), ["dev_mode"]);
        let mut c = cfg.clone();
        c.accept_shared_gateway_authorizer = true;
        assert_eq!(switches(&c), ["accept_shared_gateway_authorizer"]);
        let mut c = cfg.clone();
        c.policy.as_mut().unwrap().signatures = mediatore_policy::SignatureRequirement::Any;
        assert_eq!(switches(&c), ["policy.signatures"]);
        for (i, name) in ["policy.egress", "policy.audiences", "policy.follow"]
            .into_iter()
            .enumerate()
        {
            let mut c = cfg.clone();
            let p = c.policy.as_mut().unwrap();
            *[&mut p.egress, &mut p.audiences, &mut p.follow][i] = EgressMode::Shadow;
            let named = c.weakened();
            assert_eq!(named.len(), 1);
            assert_eq!((named[0].switch, named[0].value.as_str()), (name, "shadow"));
        }
        for mode in [TrapsMode::Off, TrapsMode::Shadow] {
            let mut c = cfg.clone();
            c.policy.as_mut().unwrap().traps = mode;
            assert_eq!(switches(&c), ["policy.traps"]);
        }

        // An issuer with no group gate, and an audience whose bodies are not matched.
        let gateless = Config::parse(&issuer_cfg("    allow_any_authenticated: true\n")).unwrap();
        let named = gateless.weakened();
        assert!(
            named
                .iter()
                .any(|w| w.switch == "issuers[].allow_any_authenticated"
                    && w.value == "https://idp.example.com"),
            "{named:?}"
        );
        let skip = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - { name: model, via: none, egress: [\"model.example:443\"], traps_body: skip }\n",
        )
        .unwrap();
        assert!(
            skip.weakened()
                .iter()
                .any(|w| w.switch == "audiences[].traps_body" && w.value == "model")
        );
    }

    /// ADR-0100, amending ADR-0086: one mode per control, every control once, read off the
    /// same switches as the weakening lines; and the posture said once at start.
    #[test]
    fn the_posture_names_every_control_once_with_the_mode_its_switch_sets() {
        use mediatore_claims::policy::EgressMode;
        let (ed, ml) = hybrid_conformance_keys();
        let keys = format!(
            "[{{ id: \"notaio:v1\", public_key: \"{ed}\" }}, {{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}]"
        );
        let mut cfg = with_policy(&format!(
            "policy: {{ trusted_keys: {keys}, egress: enforce, audiences: shadow, follow: enforce }}\n"
        ))
        .unwrap();
        cfg.dev_mode = false;
        cfg.policy.as_mut().unwrap().traps = TrapsMode::Shadow;
        let posture = cfg.posture();
        let controls: Vec<_> = posture.iter().map(|(c, _)| *c).collect();
        assert_eq!(
            controls,
            PostureControl::ALL.to_vec(),
            "every control, once"
        );
        let mode = |p: &[(PostureControl, PostureMode)], c| {
            p.iter().find(|(x, _)| *x == c).map(|(_, m)| *m).unwrap()
        };
        assert_eq!(
            mode(&posture, PostureControl::PolicyEgress),
            PostureMode::Enforce
        );
        assert_eq!(
            mode(&posture, PostureControl::PolicyAudiences),
            PostureMode::Shadow
        );
        assert_eq!(mode(&posture, PostureControl::Traps), PostureMode::Shadow);
        assert_eq!(
            mode(&posture, PostureControl::PolicySignatures),
            PostureMode::Hybrid
        );
        assert_eq!(
            mode(&posture, PostureControl::PeerIdentity),
            PostureMode::Enforce
        );
        assert_eq!(
            mode(&posture, PostureControl::GatewayCompartment),
            PostureMode::Enforce
        );
        let mut weak = cfg.clone();
        weak.dev_mode = true;
        weak.accept_shared_gateway_authorizer = true;
        weak.policy.as_mut().unwrap().signatures = mediatore_policy::SignatureRequirement::Any;
        weak.policy.as_mut().unwrap().follow = EgressMode::Shadow;
        let p = weak.posture();
        assert_eq!(mode(&p, PostureControl::PeerIdentity), PostureMode::Off);
        assert_eq!(
            mode(&p, PostureControl::GatewayCompartment),
            PostureMode::Off
        );
        assert_eq!(
            mode(&p, PostureControl::PolicySignatures),
            PostureMode::Enforce
        );
        assert_eq!(mode(&p, PostureControl::PolicyFollow), PostureMode::Shadow);
        let mut none = cfg.clone();
        none.policy = None;
        let p = none.posture();
        for c in [
            PostureControl::PolicyEgress,
            PostureControl::PolicyAudiences,
            PostureControl::PolicyFollow,
            PostureControl::PolicySignatures,
            PostureControl::Traps,
        ] {
            assert_eq!(
                mode(&p, c),
                PostureMode::Off,
                "{c:?} without a policy section"
            );
        }
        // Said once at start, the same pairs.
        let logs = startup_log(&cfg);
        let lines: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("posture at start"))
            .collect();
        assert_eq!(lines.len(), 1, "{logs}");
        assert!(lines[0].contains("policy_audiences=shadow") && lines[0].contains("traps=shadow"));
    }

    /// ADR-0085: an algorithm per key (Ed25519 when left out) and `signatures`, `hybrid` by
    /// default since notaio v0.13.0 made `Hybrid` its own default.
    #[test]
    fn the_policy_section_reads_an_algorithm_per_key_and_a_signature_requirement() {
        use mediatore_policy::{SignatureAlgorithm, SignatureRequirement};
        let (ed, ml) = hybrid_conformance_keys();
        let ed_key = format!("{{ id: \"notaio:v1\", public_key: \"{ed}\" }}");
        let ml_key =
            format!("{{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}");

        // The default: both halves required, so both keys are trusted.
        let cfg = with_policy(&format!(
            "policy: {{ trusted_keys: [{ed_key}, {ml_key}] }}\n"
        ))
        .unwrap();
        let p = cfg.policy.unwrap();
        assert_eq!(p.signatures, SignatureRequirement::Hybrid);
        assert_eq!(p.trusted_keys[0].algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(p.trusted_keys[1].algorithm, SignatureAlgorithm::MlDsa65);

        // `any`, said out loud: one valid signature from a trusted key is enough.
        let cfg = with_policy(&format!(
            "policy: {{ trusted_keys: [{ed_key}, {ml_key}], signatures: any }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.policy.unwrap().signatures, SignatureRequirement::Any);
    }

    /// ADR-0085, the default moved with notaio v0.13.0: notaio's Ed25519 key alone, with no
    /// `signatures`, refuses the start; the same key under `signatures: any` still starts.
    #[test]
    fn an_ed25519_key_alone_refuses_the_start_unless_signatures_is_any() {
        use mediatore_policy::SignatureRequirement;
        let (ed, _) = hybrid_conformance_keys();
        let ed_key = format!("{{ id: \"notaio:v1\", public_key: \"{ed}\" }}");
        let err = format!(
            "{:#}",
            with_policy(&format!("policy: {{ trusted_keys: [{ed_key}] }}\n")).unwrap_err()
        );
        assert!(
            err.contains("none is ml-dsa-65") && err.contains("ADR-0085"),
            "{err}"
        );
        let cfg = with_policy(&format!(
            "policy: {{ trusted_keys: [{ed_key}], signatures: any }}\n"
        ))
        .unwrap();
        assert_eq!(cfg.policy.unwrap().signatures, SignatureRequirement::Any);
    }

    #[test]
    fn a_hybrid_requirement_the_keys_cannot_meet_refuses_the_start() {
        let (ed, ml) = hybrid_conformance_keys();
        let ed_key = format!("{{ id: \"notaio:v1\", public_key: \"{ed}\" }}");
        let ml_key =
            format!("{{ id: \"notaio-mldsa:v1\", algorithm: ml-dsa-65, public_key: \"{ml}\" }}");
        for (policy, why) in [
            (
                format!("policy: {{ trusted_keys: [{ed_key}], signatures: hybrid }}\n"),
                "none is ml-dsa-65",
            ),
            (
                format!("policy: {{ trusted_keys: [{ml_key}], signatures: hybrid }}\n"),
                "none is ed25519",
            ),
            // The algorithm is the configuration's: an ML-DSA-65 key left as Ed25519, and an
            // Ed25519 key called ML-DSA-65, are each refused by length.
            (
                format!(
                    "policy: {{ trusted_keys: [{{ id: \"notaio-mldsa:v1\", public_key: \"{ml}\" }}] }}\n"
                ),
                "is 32 bytes, not 1952",
            ),
            (
                format!(
                    "policy: {{ trusted_keys: [{{ id: \"notaio:v1\", algorithm: ml-dsa-65, public_key: \"{ed}\" }}] }}\n"
                ),
                "is 1952 bytes, not 32",
            ),
        ] {
            let err = format!("{:#}", with_policy(&policy).unwrap_err());
            assert!(
                err.contains(why) && err.contains("ADR-0085"),
                "expected {why:?} in: {err}"
            );
        }
        for bad in [
            format!("policy: {{ trusted_keys: [{ed_key}], signatures: both }}\n"),
            format!("policy: {{ trusted_keys: [{ed_key}], signatures: Hybrid }}\n"),
            format!(
                "policy: {{ trusted_keys: [{{ id: \"notaio:v1\", algorithm: ml-dsa-44, public_key: \"{ed}\" }}] }}\n"
            ),
        ] {
            assert!(with_policy(&bad).is_err(), "{bad}");
        }
    }

    // ----- ADR-0040: inject: gateway ------------------------------------------------------------------------------------

    const INJECT_BASE: &str = "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nstore: { sealing: { key_file: /k } }\nsts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\ngateways: [\"198.51.100.1:3128\", \"198.51.100.2:3128\"]\ngateway_inject_port: 3133\n";
    const INJECT_OK: &str = "  - name: anthropic\n    via: delegated\n    inject: gateway\n    max_ttl: 300\n    egress: [\"api.anthropic.example:443\"]\n    rules:\n      - { method: POST, path: \"/v1/messages\" }\n";

    fn inject_cfg(audiences: &str) -> String {
        format!("{INJECT_BASE}audiences:\n{audiences}")
    }

    fn inject_err(base: &str, audiences: &str) -> String {
        Config::parse(&format!("{base}audiences:\n{audiences}"))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn a_placed_registry_audience_names_its_registry_and_an_api_one_does_not() {
        // ADR-0043 decision 1 under ADR-0063: a registry the gateway places a credential for is an audience of
        // `role: registry`; a placed API audience is not a registry, whatever host it names.
        let placed = "  - name: registry\n    via: delegated\n    credential: basic\n    inject: gateway\n    role: registry\n    max_ttl: 300\n    egress: [\"registry.home.example:5443\"]\n    rules:\n      - { method: GET, path: \"/v2/**\" }\n";
        let cfg = Config::parse(&inject_cfg(placed)).unwrap();
        assert!(
            cfg.reachable_registries()
                .unwrap()
                .contains("registry.home.example:5443")
        );
        assert_eq!(
            cfg.placed_registries()
                .get("registry.home.example:5443")
                .map(String::as_str),
            Some("registry")
        );
        let cfg = Config::parse(&inject_cfg(INJECT_OK)).unwrap();
        assert!(
            cfg.placed_registries().is_empty(),
            "an api audience is no registry"
        );
        assert!(cfg.reachable_registries().unwrap().is_empty());
    }

    // ----- ADR-0041: credential: basic ----------------------------------------------------------------------------------

    #[test]
    fn a_basic_credential_is_gateway_placed_delegated_authorization_with_no_refresh() {
        let ok = INJECT_OK.replace("anthropic", "ldap") + "    credential: basic\n";
        let cfg = Config::parse(&inject_cfg(&ok)).expect("basic, delegated, gateway-placed");
        assert_eq!(cfg.audiences[0].credential, Credential::Basic);
        let bearer = Config::parse(&inject_cfg(INJECT_OK)).unwrap();
        assert_eq!(
            bearer.audiences[0].credential,
            Credential::Bearer,
            "absent is a bearer"
        );
        for (extra, why) in [
            ("    credential: basic\n    inject: proxy\n", "gateway only"),
            (
                "    credential: basic\n    header: x-auth\n",
                "authorization",
            ),
            (
                "    credential: basic\n    refresh: { token_endpoint: \"https://t.example/token\", client_id: c }\n",
                "nothing to renew",
            ),
        ] {
            let aud = INJECT_OK
                .replace("anthropic", "ldap")
                .replace("    inject: gateway\n", "")
                + "    inject: gateway\n"
                + extra;
            let aud = if extra.contains("inject: proxy") {
                INJECT_OK
                    .replace("anthropic", "ldap")
                    .replace("    inject: gateway\n", "")
                    + extra
            } else {
                aud
            };
            let err = inject_err(INJECT_BASE, &aud);
            assert!(err.contains(why), "expected {why:?} in: {err}");
        }
        let secret = "  - name: ldap\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /s\n    credential: basic\n    egress: [\"h.example:443\"]\n";
        assert!(inject_err(INJECT_BASE, secret).contains("via: delegated"));
    }

    #[test]
    fn inject_defaults_to_proxy_and_a_proxy_audience_is_unchanged() {
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: a\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /s\n    egress: [\"*.wild.example:443\", \"b.example:443\"]\n  - name: b\n    via: none\n    inject: proxy\n    egress: [\"c.example:443\"]\n"
        )
        .unwrap();
        assert_eq!(cfg.audiences[0].inject, Inject::Proxy, "absent means proxy");
        assert_eq!(cfg.audiences[1].inject, Inject::Proxy);
        assert!(cfg.audiences.iter().all(|a| a.inject_routes().is_empty()));
        assert_eq!(cfg.gateway_inject_port, None);
    }

    #[test]
    fn a_gateway_placed_audience_is_accepted_and_hands_the_gateway_its_exact_routes() {
        let cfg = Config::parse(&inject_cfg(INJECT_OK)).unwrap();
        assert_eq!(cfg.gateway_inject_port, Some(3133));
        let a = &cfg.audiences[0];
        assert_eq!(a.inject, Inject::Gateway);
        let routes = a.inject_routes();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].audience, "anthropic");
        assert_eq!(routes[0].endpoint.to_string(), "api.anthropic.example:443");
        assert_eq!(routes[0].rules.len(), 1);
        assert_eq!(
            routes[0].header, "authorization",
            "delegated: the audience's `header`"
        );
        assert_eq!(routes[0].extra_headers, Vec::<HeaderPair>::new());
        assert!(routes[0].matches_authority("api.anthropic.example", None));
        assert!(!routes[0].matches_authority("api.anthropic.example", Some(8443)));
        assert_eq!(cfg.gateway_placed().len(), 1);
    }

    #[test]
    fn each_credential_source_names_its_own_header_and_public_extras_on_the_route() {
        let cfg = Config::parse(&inject_cfg(
            "  - name: keyed\n    via: secret\n    secret_file: /s\n    secret_header: x-api-key\n    secret_extra_headers:\n      - { name: anthropic-version, value: \"2023-06-01\" }\n    inject: gateway\n    max_ttl: 300\n    egress: [\"keyed.example:443\"]\n    rules: [ { method: POST, path: \"/v1/**\" } ]\n  - name: signed\n    via: sts\n    inject: gateway\n    max_ttl: 120\n    egress: [\"signed.example:443\"]\n    rules: [ { method: GET, path: \"/**\" } ]\n  - name: session\n    via: delegated\n    header: x-session\n    extra_headers:\n      - { name: anthropic-beta, value: oauth-2025-04-20 }\n    inject: gateway\n    egress: [\"session.example:443\"]\n    max_ttl: 300\n    rules: [ { method: POST, path: \"/v1/messages\" } ]\n",
        ))
        .unwrap();
        let keyed = cfg.audiences[0].inject_routes();
        assert_eq!(keyed[0].header, "x-api-key");
        assert_eq!(keyed[0].extra_headers.len(), 1);
        assert_eq!(keyed[0].extra_headers[0].name, "anthropic-version");
        let signed = cfg.audiences[1].inject_routes();
        assert_eq!(signed[0].header, "authorization");
        assert_eq!(signed[0].extra_headers, Vec::<HeaderPair>::new());
        let session = cfg.audiences[2].inject_routes();
        assert_eq!(session[0].header, "x-session");
        assert_eq!(session[0].extra_headers[0].name, "anthropic-beta");
    }

    #[test]
    fn a_via_none_audience_has_no_credential_to_place() {
        let err = inject_err(
            INJECT_BASE,
            "  - name: open\n    via: none\n    inject: gateway\n    max_ttl: 300\n    egress: [\"open.example:443\"]\n    rules: [ { method: GET, path: \"/**\" } ]\n",
        );
        assert!(
            err.contains("\"open\"") && err.contains("via: none") && err.contains("ADR-0040"),
            "{err}"
        );
    }

    #[test]
    fn gateway_placement_needs_gateways_and_the_inject_port() {
        let no_gateways = INJECT_BASE.replace(
            "gateways: [\"198.51.100.1:3128\", \"198.51.100.2:3128\"]\n",
            "",
        );
        let err = inject_err(&no_gateways, INJECT_OK);
        assert!(
            err.contains("\"anthropic\"") && err.contains("`gateways`") && err.contains("ADR-0040"),
            "{err}"
        );
        let no_port = INJECT_BASE.replace("gateway_inject_port: 3133\n", "");
        let err = inject_err(&no_port, INJECT_OK);
        assert!(
            err.contains("`gateway_inject_port`") && err.contains("ADR-0040"),
            "{err}"
        );
    }

    #[test]
    fn the_inject_port_is_a_real_port_and_not_a_gateways_data_port() {
        let zero = INJECT_BASE.replace("gateway_inject_port: 3133", "gateway_inject_port: 0");
        let err = Config::parse(&format!("{zero}audiences: []\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("gateway_inject_port") && err.contains("1 to 65535"),
            "{err}"
        );
        let clash = INJECT_BASE.replace("gateway_inject_port: 3133", "gateway_inject_port: 3128");
        let err = Config::parse(&format!("{clash}audiences: []\n"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("gateway_inject_port") && err.contains("198.51.100.1:3128"),
            "{err}"
        );
    }

    #[test]
    fn an_audiences_max_ttl_is_positive_and_at_most_the_ceiling_wherever_it_is_placed() {
        let base = DEV.replace("audiences: []\n", "");
        let with = |ttl: &str| {
            Config::parse(&format!(
                "{base}audiences:\n  - name: keyed\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /s\n    egress: [\"keyed.example:443\"]\n{ttl}"
            ))
        };
        assert_eq!(with("").unwrap().audiences[0].max_ttl, 900, "the default");
        assert_eq!(
            with(&format!("    max_ttl: {AUDIENCE_MAX_TTL_CEILING_SECS}\n"))
                .unwrap()
                .audiences[0]
                .max_ttl,
            AUDIENCE_MAX_TTL_CEILING_SECS
        );
        for bad in [AUDIENCE_MAX_TTL_CEILING_SECS + 1, 86_400, 0, -1] {
            let err = with(&format!("    max_ttl: {bad}\n"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("\"keyed\"") && err.contains("max_ttl") && err.contains("ADR-0098"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn a_long_lived_credential_at_proxy_placement_needs_the_operators_opt_in() {
        let base = format!(
            "{}store: {{ sealing: {{ key_file: /k }} }}\n",
            DEV.replace("audiences: []\n", "")
        );
        let parse = |audience: &str| Config::parse(&format!("{base}audiences:\n{audience}"));
        let secret =
            "  - { name: keyed, via: secret, secret_file: /s, egress: [\"keyed.example:443\"]";
        let delegated = "  - { name: session, via: delegated, egress: [\"session.example:443\"]";
        for (audience, via) in [(secret, "secret"), (delegated, "delegated")] {
            // The default, and an explicit `inject: proxy`, are refused without the opt-in.
            for placement in ["", ", inject: proxy"] {
                let err = parse(&format!("{audience}{placement} }}\n"))
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains(&format!("via: {via} under inject: proxy"))
                        && err.contains("allow_long_lived_on_vm: true")
                        && err.contains("ADR-0098"),
                    "{via}{placement}: {err}"
                );
            }
            let cfg = parse(&format!("{audience}, allow_long_lived_on_vm: true }}\n")).unwrap();
            assert!(cfg.audiences[0].allow_long_lived_on_vm, "{via}");
        }
        // Off by default.
        let cfg =
            parse("  - { name: plain, via: none, egress: [\"plain.example:443\"] }\n").unwrap();
        assert!(!cfg.audiences[0].allow_long_lived_on_vm);
        // Where it states nothing it is refused: another backend, or the gateway's placement.
        for other in ["sts", "none"] {
            // INJECT_BASE has an `sts` section, so `via: sts` gets as far as this check.
            let err = inject_err(
                INJECT_BASE,
                &format!(
                    "  - {{ name: a, via: {other}, egress: [\"a.example:443\"], allow_long_lived_on_vm: true }}\n"
                ),
            );
            assert!(
                err.contains("is for via: secret and via: delegated"),
                "{other}: {err}"
            );
        }
        assert!(Config::parse(&inject_cfg(INJECT_OK)).is_ok());
        let err = inject_err(
            INJECT_BASE,
            &INJECT_OK.replace(
                "inject: gateway\n",
                "inject: gateway\n    allow_long_lived_on_vm: true\n",
            ),
        );
        assert!(
            err.contains("allow_long_lived_on_vm is set under inject: gateway"),
            "{err}"
        );
    }

    #[test]
    fn max_ttl_is_capped_at_300_for_a_placed_credential() {
        // The default (900) is refused too: the cap is not a default to override quietly.
        let default_ttl = INJECT_OK.replace("    max_ttl: 300\n", "");
        let err = inject_err(INJECT_BASE, &default_ttl);
        assert!(
            err.contains("\"anthropic\"") && err.contains("max_ttl") && err.contains("300"),
            "{err}"
        );
        let over = INJECT_OK.replace("max_ttl: 300", "max_ttl: 301");
        assert!(inject_err(INJECT_BASE, &over).contains("300"));
        assert!(
            Config::parse(&inject_cfg(
                &INJECT_OK.replace("max_ttl: 300", "max_ttl: 60")
            ))
            .is_ok()
        );
        assert!(
            Config::parse(&inject_cfg(INJECT_OK)).is_ok(),
            "exactly 300 is the cap, allowed"
        );
    }

    #[test]
    fn an_unknown_audience_key_stops_the_start_so_a_typo_cannot_leave_a_credential_in_the_proxy() {
        // `injct: gateway` is `inject: gateway` misspelled. Ignored, the audience would be placed in the proxy, the
        // default, and the credential would reach the pool VM the operator meant to keep it from.
        let typo = INJECT_OK.replace("inject: gateway", "injct: gateway");
        assert!(typo != INJECT_OK, "the fixture has the key to misspell");
        let err = inject_err(INJECT_BASE, &typo);
        assert!(
            err.contains("unknown field") && err.contains("injct"),
            "{err}"
        );
        assert!(
            Config::parse(&inject_cfg(INJECT_OK)).is_ok(),
            "the spelled key stays fine"
        );
    }

    #[test]
    fn a_placed_credential_needs_a_host_name_to_verify_not_an_ip_literal() {
        // The gateway originates TLS to the upstream and verifies it by name; an address has no name to verify.
        for lit in ["192.0.2.10:443", "[2001:db8::1]:443"] {
            let ip = INJECT_OK.replace("api.anthropic.example:443", lit);
            let err = inject_err(INJECT_BASE, &ip);
            assert!(
                err.contains("\"anthropic\"")
                    && err.contains("IP address")
                    && err.contains("ADR-0040"),
                "{lit}: {err}"
            );
        }
        assert!(
            Config::parse(&inject_cfg(INJECT_OK)).is_ok(),
            "a host name stays fine"
        );
    }

    #[test]
    fn a_placed_credential_is_bound_to_exact_host_and_port_entries() {
        let wild = INJECT_OK.replace("api.anthropic.example:443", "*.anthropic.example:443");
        let err = inject_err(INJECT_BASE, &wild);
        assert!(
            err.contains("\"anthropic\"") && err.contains("wildcard") && err.contains("ADR-0040"),
            "{err}"
        );
        let partial = INJECT_OK.replace("api.anthropic.example:443", "api.*.example:443");
        assert!(inject_err(INJECT_BASE, &partial).contains("wildcard"));
        let none = INJECT_OK.replace("    egress: [\"api.anthropic.example:443\"]\n", "");
        let err = inject_err(INJECT_BASE, &none);
        assert!(
            err.contains("`egress`") && err.contains("ADR-0040"),
            "{err}"
        );
        // A bare host (no port) or a hostless entry cannot even be an endpoint.
        let bare = INJECT_OK.replace("api.anthropic.example:443", "api.anthropic.example");
        assert!(Config::parse(&inject_cfg(&bare)).is_err());
        let hostless = INJECT_OK.replace("api.anthropic.example:443", ":443");
        assert!(Config::parse(&inject_cfg(&hostless)).is_err());
    }

    #[test]
    fn a_placed_audience_has_one_upstream_though_it_may_name_several_ports_of_it() {
        let two_hosts = INJECT_OK.replace(
            "[\"api.anthropic.example:443\"]",
            "[\"api.anthropic.example:443\", \"other.example:443\"]",
        );
        let err = inject_err(INJECT_BASE, &two_hosts);
        assert!(
            err.contains("\"anthropic\"")
                && err.contains("one upstream")
                && err.contains("ADR-0040"),
            "{err}"
        );
        let two_ports = INJECT_OK.replace(
            "[\"api.anthropic.example:443\"]",
            "[\"api.anthropic.example:443\", \"API.Anthropic.Example:8443\"]",
        );
        let cfg = Config::parse(&inject_cfg(&two_ports)).unwrap();
        assert_eq!(
            cfg.audiences[0].inject_routes().len(),
            2,
            "one route per exact authority"
        );
    }

    #[test]
    fn a_placed_credential_does_not_get_the_proxys_empty_rules_default() {
        let no_rules = INJECT_OK.replace(
            "    rules:\n      - { method: POST, path: \"/v1/messages\" }\n",
            "",
        );
        let err = inject_err(INJECT_BASE, &no_rules);
        assert!(
            err.contains("\"anthropic\"") && err.contains("`rules`") && err.contains("ADR-0040"),
            "{err}"
        );
        // Under proxy the same audience, with no rules, still means every method and path.
        let proxy = no_rules.replace(
            "inject: gateway",
            "inject: proxy\n    allow_long_lived_on_vm: true",
        );
        assert!(Config::parse(&inject_cfg(&proxy)).is_ok());
    }

    #[test]
    fn an_unknown_inject_value_is_refused_and_the_helpers_are_empty_without_gateway_placement() {
        let err = inject_err(
            INJECT_BASE,
            &INJECT_OK.replace("inject: gateway", "inject: sidecar"),
        );
        assert!(
            err.contains("unknown variant") && err.contains("sidecar"),
            "{err}"
        );
        let cfg = Config::parse(&inject_cfg(&INJECT_OK.replace(
            "inject: gateway",
            "inject: proxy\n    allow_long_lived_on_vm: true",
        )))
        .unwrap();
        assert_eq!(cfg.audiences[0].inject_routes(), Vec::<InjectRoute>::new());
        assert_eq!(cfg.gateway_placed().len(), 0);
    }

    // ----- ADR-0046: namespaces, gates, unknown keys ----------------------------------------------------------

    const DEV: &str = "trust_domain: sandbox.test\nissuers: []\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\n";

    fn with(extra: &str) -> anyhow::Result<Config> {
        Config::parse(&format!("{DEV}{extra}"))
    }

    fn refused(extra: &str) -> String {
        with(extra).unwrap_err().to_string()
    }

    #[test]
    fn a_config_without_namespaces_resolves_to_the_single_open_namespace() {
        assert_eq!(
            with("").unwrap().namespaces(),
            Namespaces::Single("sandboxes".into()),
            "neither key: the default, as before"
        );
        assert_eq!(
            with("sandboxes: { namespace: agents }\n")
                .unwrap()
                .namespaces(),
            Namespaces::Single("agents".into())
        );
    }

    #[test]
    fn namespaces_resolve_to_the_map_with_no_default() {
        let cfg = with("sandboxes:\n  namespaces:\n    infra: { groups: [\"example-org:APP_EXAMPLE_ADMIN\", APP_EXAMPLE_ADMIN] }\n    team-a: { groups: [APP_EXAMPLE_TEAM_A_USER] }\n").unwrap();
        let Namespaces::Map(m) = cfg.namespaces() else {
            panic!("a map was written");
        };
        assert_eq!(m.len(), 2);
        assert_eq!(m["team-a"].groups, ["APP_EXAMPLE_TEAM_A_USER"]);
        assert_eq!(m["infra"].groups.len(), 2);
    }

    /// ADR-0100: the per-subject cap and the pending timeout, their defaults, a namespace's and
    /// a pool's own values, and the refusals at start.
    #[test]
    fn the_subject_cap_and_the_pending_timeout_have_defaults_overrides_and_bounds() {
        let cfg = with("").unwrap();
        assert_eq!(cfg.sandboxes.max_live_per_subject, 10);
        assert_eq!(cfg.sandboxes.pending_timeout_secs, 600);
        assert_eq!(cfg.sandboxes.pending_timeouts().default.as_secs(), 600);

        let cfg = with("sandboxes:\n  pending_timeout_secs: 300\n  pools:\n    team-a/fast: { pending_timeout_secs: 60 }\n  namespaces:\n    team-a: { groups: [TEAM_A] }\n    ci: { groups: [CI], max_live_per_subject: 3, max_live_per_service_account: 200 }\n").unwrap();
        let caps = cfg.sandboxes.subject_caps();
        assert_eq!(caps.cap_for("ci", "system:serviceaccount:ci:builder"), 200);
        assert_eq!(caps.cap_for("ci", "octocat"), 3);
        assert_eq!(caps.cap_for("team-a", "octocat"), 10);
        let t = cfg.sandboxes.pending_timeouts();
        assert_eq!(t.for_pool("team-a", Some("fast")).as_secs(), 60);
        assert_eq!(t.for_pool("team-a", Some("slow")).as_secs(), 300);

        // A timeout at or past the claim's longest deadline, or zero, is refused.
        let err = refused("sandboxes: { max_ttl_seconds: 600, pending_timeout_secs: 600 }\n");
        assert!(
            err.contains("sandboxes.pending_timeout_secs") && err.contains("max_ttl_seconds (600)"),
            "{err}"
        );
        let err = refused("sandboxes: { pending_timeout_secs: 0 }\n");
        assert!(err.contains("must be positive"), "{err}");
        let err = refused(
            "sandboxes:\n  max_ttl_seconds: 900\n  pools:\n    team-a/slow: { pending_timeout_secs: 1200 }\n",
        );
        assert!(
            err.contains("sandboxes.pools.team-a/slow.pending_timeout_secs"),
            "{err}"
        );
        let err = refused("sandboxes:\n  pools:\n    fast: { pending_timeout_secs: 60 }\n");
        assert!(err.contains("<namespace>/<pool>"), "{err}");
        let err = refused("sandboxes:\n  pools:\n    team-a/fast: { pending_timeout: 60 }\n");
        assert!(err.contains("pending_timeout"), "a typo is refused: {err}");
        let err = refused("sandboxes: { max_live_per_subject: 0 }\n");
        assert!(err.contains("sandboxes.max_live_per_subject"), "{err}");
        let err = refused(
            "sandboxes:\n  namespaces:\n    ci: { groups: [CI], max_live_per_service_account: 0 }\n",
        );
        assert!(
            err.contains("sandboxes.namespaces.ci.max_live_per_service_account"),
            "{err}"
        );
    }

    #[test]
    fn a_namespaces_map_with_an_empty_groups_list_refuses_to_start() {
        let err = refused("sandboxes:\n  namespaces:\n    team-a: { groups: [] }\n");
        assert!(err.contains("sandboxes.namespaces.team-a.groups"), "{err}");
        let err = refused("sandboxes:\n  namespaces: {}\n");
        assert!(err.contains("sandboxes.namespaces is empty"), "{err}");
        let err = refused("sandboxes:\n  namespaces:\n    team-a: {}\n");
        assert!(err.contains("groups"), "an entry with no groups key: {err}");
        for bad in ["\"\"", "\" \"", "\" x\"", "\"x \""] {
            let err = refused(&format!(
                "sandboxes:\n  namespaces:\n    team-a: {{ groups: [{bad}] }}\n"
            ));
            assert!(
                err.contains("team-a") && err.contains("whitespace"),
                "{bad}: {err}"
            );
        }
        let err = refused("sandboxes:\n  namespaces:\n    team-a: { groups: [G, G] }\n");
        assert!(err.contains("listed twice"), "{err}");
    }

    #[test]
    fn a_namespaces_map_with_a_duplicate_key_refuses_to_start() {
        let err = refused(
            "sandboxes:\n  namespaces:\n    team-a: { groups: [A] }\n    team-a: { groups: [B] }\n",
        );
        assert!(
            err.contains("team-a") || err.to_lowercase().contains("duplicate"),
            "{err}"
        );
    }

    #[test]
    fn a_namespaces_map_with_a_non_dns_label_key_refuses_to_start() {
        for bad in ["Team-A", "team_a", "-a", "a-", "\"\"", "team.a"] {
            let err = refused(&format!(
                "sandboxes:\n  namespaces:\n    {bad}: {{ groups: [G] }}\n"
            ));
            assert!(err.contains("RFC 1123"), "{bad}: {err}");
        }
    }

    #[test]
    fn a_namespaces_map_together_with_sandboxes_namespace_refuses_to_start() {
        let err = refused(
            "sandboxes:\n  namespace: sandboxes\n  namespaces:\n    team-a: { groups: [G] }\n",
        );
        assert!(
            err.contains("sandboxes.namespace") && err.contains("exclusive"),
            "{err}"
        );
    }

    #[test]
    fn a_namespaces_map_with_a_typo_in_an_entry_field_refuses_to_start() {
        let err = refused("sandboxes:\n  namespaces:\n    team-a: { group: [G] }\n");
        assert!(err.contains("group"), "{err}");
        let err = refused("sandboxes:\n  namespaces:\n    team-a: { groups: [G], extra: 1 }\n");
        assert!(err.contains("extra"), "{err}");
    }

    #[test]
    fn a_group_in_two_namespaces_is_accepted() {
        let cfg = with("sandboxes:\n  namespaces:\n    team-a: { groups: [SHARED] }\n    infra: { groups: [SHARED] }\n").unwrap();
        let Namespaces::Map(m) = cfg.namespaces() else {
            panic!("a map was written");
        };
        assert_eq!(m["team-a"], m["infra"]);
    }

    #[test]
    fn a_namespace_map_without_the_kubernetes_front_refuses_to_start() {
        let cfg = with("sandboxes:\n  namespaces:\n    team-a: { groups: [G] }\n").unwrap();
        assert!(cfg.check_front(true).is_ok());
        let mut prod = cfg.clone();
        prod.dev_mode = false;
        let err = prod.check_front(false).unwrap_err().to_string();
        assert!(err.contains("no Kubernetes front"), "{err}");
        assert!(prod.check_front(true).is_ok());
        assert!(
            cfg.check_front(false).is_ok(),
            "dev_mode has the dev store and the same checks (decision 12)"
        );
        let single = with("").unwrap();
        let mut prod = single;
        prod.dev_mode = false;
        assert!(prod.check_front(false).is_ok(), "no map, nothing to refuse");
    }

    #[test]
    fn the_policy_namespaces_have_no_default_once_the_map_is_set() {
        let k = trusted_keys();
        let err = refused(&format!(
            "sandboxes:\n  namespaces:\n    team-a: {{ groups: [G] }}\npolicy:\n  trusted_keys: {k}\n"
        ));
        assert!(err.contains("policy.namespaces must list"), "{err}");
        let cfg = with(&format!("sandboxes:\n  namespaces:\n    team-a: {{ groups: [G] }}\npolicy:\n  trusted_keys: {k}\n  namespaces: [team-a]\n")).unwrap();
        assert_eq!(cfg.policy.unwrap().namespaces, ["team-a"]);
    }

    const GATELESS: &str =
        "issuers:\n  - url: https://idp.example.com\n    backend: sts\n    client_id: mediatore\n";

    fn issuer_cfg(extra: &str) -> String {
        format!(
            "trust_domain: sandbox.test\naudiences: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\n{GATELESS}{extra}"
        )
    }

    #[test]
    fn an_issuer_with_no_gate_key_refuses_to_start() {
        let err = Config::parse(&issuer_cfg("")).unwrap_err().to_string();
        assert!(
            err.contains("https://idp.example.com")
                && err.contains("required_group")
                && err.contains("required_groups")
                && err.contains("allow_any_authenticated"),
            "{err}"
        );
        // `false` counts as absent.
        let err = Config::parse(&issuer_cfg("    allow_any_authenticated: false\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("no login gate"), "{err}");
        // One gate is enough, in each of its three spellings; two are refused.
        for ok in [
            "    required_group: G\n",
            "    required_groups: [G, H]\n",
            "    allow_any_authenticated: true\n",
        ] {
            assert!(Config::parse(&issuer_cfg(ok)).is_ok(), "{ok}");
        }
        let err = Config::parse(&issuer_cfg(
            "    required_group: G\n    required_groups: [G]\n",
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("more than one"), "{err}");
        let err = Config::parse(&issuer_cfg("    required_groups: []\n"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("required_groups"), "{err}");
    }

    #[test]
    fn a_google_issuer_needs_the_explicit_marker() {
        let google = "issuers:\n  - url: https://accounts.google.com\n    backend: sts\n    client_id: 1234.apps.googleusercontent.com\n    subject_claim: email\n    session: { client_id: 1234.apps.googleusercontent.com, client_secret_file: /etc/mediatore-google/secret }\n";
        let base = "trust_domain: sandbox.test\naudiences: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\nstore: { sealing: { key_file: /k } }\n";
        let err = Config::parse(&format!("{base}{google}"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("accounts.google.com") && err.contains("allow_any_authenticated"),
            "{err}"
        );
        let marked = google.replace(
            "    session:",
            "    allow_any_authenticated: true\n    session:",
        );
        assert!(Config::parse(&format!("{base}{marked}")).is_ok());
    }

    #[test]
    fn an_issuer_with_an_unknown_key_refuses_to_start() {
        for key in ["required_groupz: [G]", "allow_any_authenticated_: true"] {
            let err = Config::parse(&issuer_cfg(&format!("    required_group: G\n    {key}\n")))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("required_groupz") || err.contains("allow_any_authenticated_"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_top_level_unknown_key_refuses_to_start() {
        let err = refused("unknown_top_level: 1\n");
        assert!(err.contains("unknown_top_level"), "{err}");
    }

    #[test]
    fn the_longest_claim_lifetime_defaults_to_one_day_and_must_be_a_positive_number() {
        // Absent section, and a section that says something else: one day either way.
        assert_eq!(with("").unwrap().sandboxes.max_ttl_seconds, 86_400);
        assert_eq!(
            with("sandboxes: { namespace: agents }\n")
                .unwrap()
                .sandboxes
                .max_ttl_seconds,
            86_400
        );
        assert_eq!(SandboxesSection::default().max_ttl_seconds, 86_400);
        assert_eq!(mediatore_proto::DEFAULT_MAX_TTL_SECONDS, 86_400);
        // Written, beside either form of the namespaces.
        assert_eq!(
            with("sandboxes: { max_ttl_seconds: 3600 }\n")
                .unwrap()
                .sandboxes
                .max_ttl_seconds,
            3600
        );
        let mapped = with(
            "sandboxes:\n  max_ttl_seconds: 172800\n  namespaces:\n    team-a: { groups: [G] }\n",
        )
        .unwrap();
        assert_eq!(mapped.sandboxes.max_ttl_seconds, 172_800);
        // Zero is "no claim at all", refused by name; and so is anything that is not a number
        // of seconds, a negative one or a misspelt key.
        let err = refused("sandboxes: { max_ttl_seconds: 0 }\n");
        assert!(
            err.contains("sandboxes.max_ttl_seconds must be positive"),
            "{err}"
        );
        let err = refused(
            "sandboxes:\n  max_ttl_seconds: 0\n  namespaces:\n    team-a: { groups: [G] }\n",
        );
        assert!(err.contains("sandboxes.max_ttl_seconds"), "{err}");
        for bad in ["one-day", "24h", "-1", "1.5", "[86400]", "4294967296"] {
            assert!(
                with(&format!("sandboxes: {{ max_ttl_seconds: {bad} }}\n")).is_err(),
                "{bad} is not a number of seconds"
            );
        }
        let err = refused("sandboxes: { max_ttl_secs: 3600 }\n");
        assert!(err.contains("max_ttl_secs"), "{err}");
    }

    #[test]
    fn startup_logs_the_longest_claim_lifetime() {
        let logs = startup_log(&two_issuers(""));
        let line = logs
            .lines()
            .find(|l| l.contains("longest lifetime a claim may ask for"))
            .unwrap_or_else(|| panic!("a line for the ceiling in {logs}"));
        assert!(line.contains("max_ttl_seconds=86400"), "{line}");
        let logs = startup_log(&two_issuers("sandboxes: { max_ttl_seconds: 3600 }\n"));
        assert!(logs.contains("max_ttl_seconds=3600"), "{logs}");
    }

    #[test]
    fn a_misspelled_sandboxes_section_refuses_to_start() {
        let err = refused("sandbox: { namespace: team-a }\n");
        assert!(err.contains("sandbox"), "{err}");
        let err = refused("sandboxes: { namespce: team-a }\n");
        assert!(err.contains("namespce"), "{err}");
    }

    #[test]
    fn every_section_rejects_an_unknown_key() {
        for extra in [
            "listen: { user: 127.0.0.1:1, sandbox: 127.0.0.1:2, typo: 1 }\n".to_owned(),
            "watcher: { typo: 1 }\n".into(),
            "store: { typo: 1 }\n".into(),
            "token: { typo: 1 }\n".into(),
            "logs: { typo: 1 }\n".into(),
            "registries: [{ host: ghcr.io, typo: 1 }]\n".into(),
            "sts: { issuer: https://m, kid: k, signing_key_file: /k, typo: 1 }\n".into(),
            "policy: { typo: 1 }\n".into(),
        ] {
            let yaml = format!(
                "trust_domain: sandbox.test\nissuers: []\naudiences: []\ndev_mode: true\n{extra}"
            );
            let yaml = if extra.starts_with("listen") {
                yaml
            } else {
                yaml.replacen(
                    "dev_mode: true\n",
                    "dev_mode: true\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\n",
                    1,
                )
            };
            let err = Config::parse(&yaml).unwrap_err().to_string();
            assert!(err.contains("typo"), "{extra}: {err}");
        }
    }

    // ----- the startup log (ADR-0046 decisions 14 and 18) ---------------------------------------------------

    // One process-wide subscriber writing into a buffer per thread, as in mediatore-api's tests: a
    // scoped `set_default` is not reliable under the parallel runner.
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

    fn startup_log(cfg: &Config) -> String {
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
        cfg.log_startup();
        LOGS.with(|l| String::from_utf8_lossy(&l.borrow()).into_owned())
    }

    fn two_issuers(extra: &str) -> Config {
        let dev = if extra.contains("audiences:") {
            DEV.replace("audiences: []\n", "")
        } else {
            DEV.to_owned()
        };
        Config::parse(&format!(
            "{dev}issuers:\n  - {{ url: \"https://dex.example.com\", backend: sts, client_id: m, required_groups: [\"example-org:APP_EXAMPLE_ADMIN\", APP_EXAMPLE_ADMIN] }}\n  - {{ url: \"https://accounts.example.com\", backend: sts, client_id: m, allow_any_authenticated: true }}\n  - {{ url: \"https://old.example.com\", backend: sts, client_id: m, required_group: LEGACY }}\n{extra}"
        ).replace("issuers: []\n", ""))
        .unwrap()
    }

    // ----- ADR-0054: policy.sources ---------------------------------------------------------------------------------

    /// A `policy` section reading `watched`, with `rest` appended under it (two-space indent).
    fn policy_reading(watched: &str, rest: &str) -> String {
        format!(
            "policy:\n  trusted_keys: {}\n  namespaces: [{watched}]\n{rest}",
            trusted_keys()
        )
    }

    const TENANTS: &str = "sandboxes:\n  namespaces:\n    infra: { groups: [ADMIN] }\n    team-a: { groups: [A] }\n    team-b: { groups: [B] }\n";

    /// ADR-0121 decision 9: the teams are the objects or this file's, never both.
    #[test]
    fn teams_as_objects_leave_no_team_key_in_the_file() {
        let policy = format!("policy:\n  trusted_keys: {}\n", trusted_keys());
        let objects = "sandboxes:\n  source: objects\n";
        let cfg = Config::parse(&format!("{BASE}{SPIRE}{STORE}{objects}{policy}")).unwrap();
        assert!(cfg.teams_are_objects());
        assert_eq!(
            cfg.namespaces(),
            Namespaces::Map([].into()),
            "the file opens none"
        );
        for (key, text) in [
            (
                "sandboxes.namespace",
                format!("{objects}  namespace: a\n{policy}"),
            ),
            (
                "sandboxes.namespaces",
                format!("{objects}  namespaces: {{ a: {{ groups: [A] }} }}\n{policy}"),
            ),
            (
                "sandboxes.pools",
                format!("{objects}  pools: {{ a/p: {{ pending_timeout_secs: 60 }} }}\n{policy}"),
            ),
            (
                "policy.namespaces",
                format!("{objects}{policy}  namespaces: [a]\n"),
            ),
            (
                "policy.sources",
                format!("{objects}{policy}  sources: {{ a: {{ namespaces: [a] }} }}\n"),
            ),
            (
                "watcher.x509pop_pools",
                format!("{objects}{policy}watcher: {{ x509pop_pools: [a/p] }}\n"),
            ),
            ("dev_mode", format!("{objects}{policy}dev_mode: true\n")),
        ] {
            let err = Config::parse(&format!("{BASE}{SPIRE}{STORE}{text}"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(key) && err.contains("ADR-0121"),
                "{key}: {err}"
            );
        }
    }

    #[test]
    fn a_config_without_policy_sources_draws_each_namespace_from_itself() {
        let cfg = with(&policy_reading("sandboxes, team-b", "")).unwrap();
        assert!(cfg.policy.as_ref().unwrap().sources.is_none());
        let sources = cfg.policy_sources();
        assert_eq!(sources, mediatore_claims::policy::PolicySources::default());
        assert_eq!(sources.sources_of("sandboxes"), ["sandboxes"]);
        assert_eq!(sources.sources_of("team-b"), ["team-b"]);
        assert!(!sources.draws_from("sandboxes", "team-b"));
        // And without a policy section at all there is nothing to draw from or to map.
        assert_eq!(
            with("").unwrap().policy_sources(),
            mediatore_claims::policy::PolicySources::default()
        );
    }

    #[test]
    fn a_policy_sources_entry_is_the_whole_of_that_namespaces_sources() {
        let cfg = with(&format!(
            "{TENANTS}{}",
            policy_reading(
                "team-a, team-b, infra-policies",
                "  egress: enforce\n  sources:\n    infra:\n      namespaces: [infra-policies]\n"
            )
        ))
        .unwrap();
        let sources = cfg.policy_sources();
        assert_eq!(sources.sources_of("infra"), ["infra-policies"]);
        assert!(!sources.draws_from("infra", "infra"));
        assert_eq!(sources.sources_of("team-a"), ["team-a"]);
        // Where bundles are read is unchanged by the mapping.
        assert_eq!(
            cfg.policy.unwrap().namespaces,
            ["team-a", "team-b", "infra-policies"]
        );
    }

    #[test]
    fn policy_sources_naming_an_unwatched_namespace_refuses_to_start() {
        let err = refused(&policy_reading(
            "sandboxes",
            "  sources:\n    sandboxes: { namespaces: [infra-policies] }\n",
        ));
        assert!(
            err.contains("policy.sources.sandboxes.namespaces")
                && err.contains("infra-policies")
                && err.contains("policy.namespaces"),
            "{err}"
        );
        // The default watched namespace (filled in at load) counts as watched.
        let cfg = with(&format!(
            "policy:\n  trusted_keys: {}\n  sources:\n    pool-ns: {{ namespaces: [sandboxes] }}\n",
            trusted_keys()
        ))
        .unwrap();
        assert_eq!(cfg.policy_sources().sources_of("pool-ns"), ["sandboxes"]);
    }

    // ADR-0055 decisions 8 and 10.

    fn audience_definitions(body: &str) -> String {
        policy_reading("sandboxes", &format!("  audience_definitions:\n{body}"))
    }

    /// ADR-0099 decision 2: the base of the `sessionless` cases, one issuer with or without a
    /// session.
    fn sessionless_cfg(session: bool, rest: &str) -> anyhow::Result<Config> {
        let session = if session {
            "    session: { client_id: m }\n"
        } else {
            ""
        };
        Config::parse(&format!(
            "trust_domain: sandbox.test\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\nstore: {{ sealing: {{ key_file: /k }} }}\nissuers:\n  - url: https://idp.example\n    backend: sts\n    client_id: m\n    subject_claim: sub\n    allow_any_authenticated: true\n{session}{rest}"
        ))
    }

    /// A `via: secret` audience under `inject: proxy`, with the opt-in ADR-0098 requires.
    const SECRET_AUDIENCE: &str = "audiences:\n  - name: grafana\n    via: secret\n    secret_file: /s\n    allow_long_lived_on_vm: true\n";

    #[test]
    fn a_secret_audience_states_sessionless_when_an_issuer_has_no_session() {
        let err = sessionless_cfg(false, SECRET_AUDIENCE)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("grafana")
                && err.contains("sessionless")
                && err.contains("https://idp.example")
                && err.contains("ADR-0099"),
            "{err}"
        );
        for (value, expected) in [
            ("allow", mediatore_api::Sessionless::Allow),
            ("refuse", mediatore_api::Sessionless::Refuse),
        ] {
            let cfg = sessionless_cfg(
                false,
                &format!("{SECRET_AUDIENCE}    sessionless: {value}\n"),
            )
            .unwrap();
            assert_eq!(cfg.audiences[0].sessionless, Some(expected));
        }
        // Every issuer re-checks its subjects: the key may be left out.
        assert!(sessionless_cfg(true, SECRET_AUDIENCE).is_ok());
        // A typo is a start error, never a default.
        assert!(
            sessionless_cfg(false, &format!("{SECRET_AUDIENCE}    sessionless: allw\n")).is_err()
        );
    }

    #[test]
    fn sessionless_belongs_to_a_secret_audience_alone() {
        let err = sessionless_cfg(
            true,
            "audiences:\n  - name: repo\n    via: none\n    egress: [\"repo.example.test:443\"]\n    sessionless: allow\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("via: secret only"), "{err}");
    }

    #[test]
    fn bundle_defined_secret_audiences_state_sessionless_once_under_bundles() {
        let bundles = |extra: &str| {
            format!(
                "audiences: []\n{}",
                policy_reading(
                    "sandboxes",
                    &format!(
                        "  audience_definitions:\n    mode: bundles\n    platform_namespace: sandbox-platform\n{extra}"
                    ),
                )
            )
        };
        let err = sessionless_cfg(false, &bundles(""))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("policy.audience_definitions.sessionless") && err.contains("ADR-0099"),
            "{err}"
        );
        let cfg = sessionless_cfg(false, &bundles("    sessionless: allow\n")).unwrap();
        assert_eq!(cfg.bundle_sessionless(), mediatore_api::Sessionless::Allow);
        let cfg = sessionless_cfg(true, &bundles("")).unwrap();
        assert_eq!(
            cfg.bundle_sessionless(),
            mediatore_api::Sessionless::Refuse,
            "unstated reads as refuse, and no issuer is session-less to ask"
        );
    }

    #[test]
    fn the_stale_lease_refusal_defaults_to_five_minutes_and_is_off_at_zero() {
        let cfg = with("").unwrap();
        assert_eq!(cfg.watcher.refuse_claims_after_stale_lease_secs, 300);
        assert_eq!(
            cfg.watcher.stale_lease_refusal(),
            Some(std::time::Duration::from_secs(300))
        );
        let off = with("watcher: { refuse_claims_after_stale_lease_secs: 0 }\n").unwrap();
        assert_eq!(off.watcher.stale_lease_refusal(), None);
        let err = refused("watcher: { refuse_claims_after_stale_lease_secs: 29 }\n");
        assert!(
            err.contains("twice lease_duration_secs") && err.contains("(15)"),
            "{err}"
        );
        assert!(with("watcher: { refuse_claims_after_stale_lease_secs: 30 }\n").is_ok());
    }

    #[test]
    fn without_audience_definitions_the_file_serves_and_no_audience_bundle_is_read() {
        let cfg = with(&policy_reading("sandboxes", "")).unwrap();
        assert_eq!(cfg.audience_mode(), AudienceMode::Config);
        assert_eq!(cfg.audience_namespaces(), Vec::<String>::new());
        assert_eq!(with("").unwrap().audience_mode(), AudienceMode::Config);
    }

    #[test]
    fn shadow_reads_the_platform_namespace_and_every_sandbox_namespace() {
        let cfg = with(&format!(
            "{TENANTS}{}",
            policy_reading(
                "infra, team-a",
                "  audience_definitions: { mode: shadow, platform_namespace: sandbox-platform }\n"
            )
        ))
        .unwrap();
        assert_eq!(cfg.audience_mode(), AudienceMode::Shadow);
        assert_eq!(
            cfg.audience_namespaces(),
            ["sandbox-platform", "infra", "team-a", "team-b"]
        );
        // A policy namespace is read too: a team audience is granted by a policy of its own
        // namespace (ADR-0055 decision 3), and the watcher reconciles sandboxes anywhere.
        let cfg = with(&policy_reading(
            "sandboxes, team-x",
            "  audience_definitions: { mode: shadow, platform_namespace: sandbox-platform }\n",
        ))
        .unwrap();
        assert_eq!(
            cfg.audience_namespaces(),
            ["sandbox-platform", "sandboxes", "team-x"]
        );
        let d = cfg.policy.unwrap().audience_definitions.unwrap();
        assert_eq!(d.credential_refresh_secs, 60);
        assert!(
            !d.team_internal_endpoints,
            "a team audience naming a cluster-internal host is refused by default"
        );
        let cfg = with(&audience_definitions(
            "    mode: shadow\n    platform_namespace: p\n    team_internal_endpoints: true\n",
        ))
        .unwrap();
        assert!(
            cfg.policy
                .unwrap()
                .audience_definitions
                .unwrap()
                .team_internal_endpoints
        );

        // The platform namespace may also be a sandbox namespace; it is read once.
        let cfg = with(&audience_definitions(
            "    mode: shadow\n    platform_namespace: sandboxes\n",
        ))
        .unwrap();
        assert_eq!(cfg.audience_namespaces(), ["sandboxes"]);
    }

    #[test]
    fn audience_definitions_refuse_a_bad_platform_namespace_a_zero_refresh_or_a_typo() {
        let err = refused(&audience_definitions(
            "    mode: shadow\n    platform_namespace: Sandbox_Platform\n",
        ));
        assert!(err.contains("platform_namespace"), "{err}");
        let err = refused(&audience_definitions(
            "    mode: shadow\n    platform_namespace: p\n    credential_refresh_secs: 0\n",
        ));
        assert!(err.contains("credential_refresh_secs"), "{err}");
        assert!(
            with(&audience_definitions(
                "    mode: shadow\n    platform_namespce: p\n"
            ))
            .is_err()
        );
        assert!(
            with(&audience_definitions(
                "    mode: bundle\n    platform_namespace: p\n"
            ))
            .is_err()
        );
        assert!(
            with(&audience_definitions("    mode: shadow\n")).is_err(),
            "no default namespace"
        );
    }

    #[test]
    fn an_issuer_takes_a_key_exchange_setting_and_hybrid_only_needs_https() {
        use mediatore_proto::tls::KeyExchange;
        // Roadmap 19, register row K-2: absent, hybrid-first.
        let issuer = |url: &str, kx: &str| {
            Config::parse(&format!(
                "trust_domain: sandbox.test\naudiences: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\nissuers:\n  - {{ url: {url}, backend: sts, client_id: m, allow_any_authenticated: true{kx} }}\n"
            ))
        };
        let cfg = issuer("https://idp.home.example", "").unwrap();
        assert_eq!(cfg.issuers[0].key_exchange, KeyExchange::HybridFirst);
        let cfg = issuer("https://idp.home.example", ", key_exchange: hybrid-only").unwrap();
        assert_eq!(cfg.issuers[0].key_exchange, KeyExchange::HybridOnly);
        let err = issuer("https://idp.home.example", ", key_exchange: classical")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("key_exchange") || err.contains("classical"),
            "{err}"
        );
        // Over plain http (dev_mode allows an http issuer) there is no key exchange to require.
        let err = issuer("http://127.0.0.1:5556", ", key_exchange: hybrid-only")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("issuer http://127.0.0.1:5556.key_exchange is hybrid-only"),
            "{err}"
        );
    }

    #[test]
    fn an_audience_takes_a_key_exchange_setting_for_its_routes_but_not_when_the_gateway_places_it()
    {
        use mediatore_proto::tls::KeyExchange;
        let audiences = |a: &str| {
            Config::parse(&format!(
                "{}audiences:\n{a}",
                DEV.replace("audiences: []\n", "")
            ))
        };
        let cfg = audiences("  - { name: model, via: none, egress: [\"model.example:443\"], key_exchange: hybrid-only }\n  - { name: plain, via: none, egress: [\"plain.example:443\"] }\n").unwrap();
        assert_eq!(cfg.audiences[0].key_exchange, KeyExchange::HybridOnly);
        assert_eq!(cfg.audiences[1].key_exchange, KeyExchange::HybridFirst);
        assert_eq!(
            cfg.audience_key_exchanges(),
            [("model".to_owned(), KeyExchange::HybridOnly)]
                .into_iter()
                .collect()
        );
        assert!(
            audiences("  - { name: model, via: none, egress: [\"model.example:443\"], key_exchange: classical }\n")
                .unwrap_err()
                .to_string()
                .contains("classical")
        );
        // The gateway's Envoy originates a placed audience's upstream TLS, not the proxy: the
        // setting would promise what nothing enforces there, so it is refused (fail closed).
        let err = inject_err(
            INJECT_BASE,
            &format!("{INJECT_OK}    key_exchange: hybrid-only\n"),
        );
        assert!(
            err.contains("anthropic")
                && err.contains("key_exchange: hybrid-only")
                && err.contains("inject: gateway"),
            "{err}"
        );
        assert!(
            Config::parse(&inject_cfg(&format!(
                "{INJECT_OK}    key_exchange: hybrid-first\n"
            )))
            .is_ok()
        );
    }

    #[test]
    fn an_openbao_endpoint_takes_a_key_exchange_setting_and_hybrid_only_needs_https() {
        use mediatore_proto::tls::KeyExchange;
        // Absent: hybrid-first (roadmap 19, register row K-2).
        let t = |yaml: &str| Config::parse(&format!("{BASE}dev_mode: true\n{yaml}"));
        let cfg = t("store:\n  sealing:\n    transit: { url: https://openbao.home.example:8200, key: k, role: r }\n").unwrap();
        assert_eq!(
            cfg.store.sealing.unwrap().transit.unwrap().key_exchange,
            KeyExchange::HybridFirst
        );
        let cfg = t("store:\n  sealing:\n    transit: { url: https://openbao.home.example:8200, key: k, role: r, key_exchange: hybrid-only }\n").unwrap();
        assert_eq!(
            cfg.store.sealing.unwrap().transit.unwrap().key_exchange,
            KeyExchange::HybridOnly
        );
        let err = t("store:\n  sealing:\n    transit: { url: https://o, key: k, role: r, key_exchange: classical }\n").unwrap_err();
        assert!(err.to_string().contains("key_exchange"), "{err:#}");
        // Over plain http, even under dev_mode, there is no key exchange to require.
        let err = t("store:\n  sealing:\n    transit: { url: http://127.0.0.1:8200, key: k, role: r, key_exchange: hybrid-only }\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("store.sealing.transit.key_exchange is hybrid-only"),
            "{err}"
        );
        let body = "    mode: shadow\n    platform_namespace: p\n    openbao: { url: \"https://openbao.home.example:8200\", role: r, key_exchange: hybrid-only }\n";
        let o = with(&audience_definitions(body))
            .unwrap()
            .policy
            .unwrap()
            .audience_definitions
            .unwrap()
            .openbao
            .unwrap();
        assert_eq!(o.key_exchange, KeyExchange::HybridOnly);
        let body = "    mode: shadow\n    platform_namespace: p\n    openbao: { url: \"http://127.0.0.1:8200\", role: r, key_exchange: hybrid-only }\n";
        let err = with(&audience_definitions(body)).unwrap_err().to_string();
        assert!(
            err.contains("policy.audience_definitions.openbao.key_exchange is hybrid-only"),
            "{err}"
        );
    }

    #[test]
    fn the_audience_openbao_is_https_outside_dev_mode_and_refuses_a_typo() {
        let body = "    mode: shadow\n    platform_namespace: p\n    openbao: { url: \"http://openbao.home.example:8200\", role: mediatore }\n";
        // DEV is dev_mode: plain http is allowed there.
        let cfg = with(&audience_definitions(body)).unwrap();
        let o = cfg
            .policy
            .clone()
            .unwrap()
            .audience_definitions
            .unwrap()
            .openbao
            .unwrap();
        assert_eq!(
            (o.role.as_str(), o.auth_mount.as_str()),
            ("mediatore", "kubernetes")
        );
        let mut cfg = with(&audience_definitions(body)).unwrap();
        cfg.dev_mode = false;
        let err = cfg.check_audience_definitions().unwrap_err().to_string();
        assert!(err.contains("must be https outside dev_mode"), "{err}");
        assert!(
            with(&audience_definitions(
                "    mode: shadow\n    platform_namespace: p\n    openbao: { url: \"https://o\", role: r, key: k }\n"
            ))
            .is_err(),
            "a transit key has no place here"
        );
    }

    #[test]
    fn a_configuration_without_an_audiences_key_parses_as_one_with_none() {
        // ADR-0055 decision 8: the migration ends by removing `audiences[]` from the file.
        let cfg = Config::parse(&format!(
            "{}{}",
            DEV.replace("audiences: []\n", ""),
            audience_definitions("    mode: bundles\n    platform_namespace: p\n")
        ))
        .unwrap();
        assert!(cfg.audiences.is_empty());
        assert_eq!(cfg.audience_mode(), AudienceMode::Bundles);
    }

    #[test]
    fn bundles_refuses_an_audiences_list_and_starts_without_one() {
        let body = "    mode: bundles\n    platform_namespace: p\n";
        let err = Config::parse(&format!(
            "{}audiences:\n  - {{ name: a, via: none }}\n{}",
            DEV.replace("audiences: []\n", ""),
            audience_definitions(body)
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("audiences[]") && err.contains("shadow"),
            "{err}"
        );
        let cfg = with(&audience_definitions(body)).unwrap();
        assert_eq!(cfg.audience_mode(), AudienceMode::Bundles);
    }

    #[test]
    fn a_file_audience_has_the_shape_a_definition_of_it_would_have() {
        use mediatore_claims::audience::{differences, shape_of};
        use mediatore_policy::types::{
            AudienceCredential, AudienceDefinition, Backend as B, CredentialFormat,
            CredentialSource, HeaderPair as H, Placement, SecretRef,
        };
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: anthropic\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /s\n    secret_header: x-api-key\n    secret_extra_headers:\n      - { name: anthropic-version, value: \"2023-06-01\" }\n    egress: [\"api.anthropic.com:443\"]\n    rules:\n      - { method: POST, path: \"/v1/messages\" }\n",
        )
        .unwrap();
        let file = &cfg.audience_shapes()["anthropic"];
        let signed = AudienceDefinition {
            role: mediatore_policy::types::AudienceRole::Api,
            credential: AudienceCredential {
                backend: B::Secret,
                placement: Placement::Proxy,
                format: CredentialFormat::Bearer,
                source: Some(CredentialSource::SecretRef(SecretRef {
                    name: "anthropic".into(),
                    token_key: "key".into(),
                    username_key: None,
                })),
                header: Some("x-api-key".into()),
                extra_headers: vec![H {
                    name: "anthropic-version".into(),
                    value: "2023-06-01".into(),
                }],
                refresh: None,
            },
            endpoints: vec!["api.anthropic.com:443".into()],
            rules: vec![mediatore_policy::types::EndpointRule {
                method: "post".into(),
                path: "/v1/messages".into(),
            }],
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: mediatore_policy::types::KeyExchange::HybridFirst,
        };
        assert_eq!(differences(file, &shape_of(&signed)), Vec::<&str>::new());
        // ADR-0089 decision 7: the file's `key_exchange` against the bundle's `keyExchange`.
        let signed_only = AudienceDefinition {
            key_exchange: mediatore_policy::types::KeyExchange::HybridOnly,
            ..signed
        };
        assert_eq!(
            differences(file, &shape_of(&signed_only)),
            vec!["key_exchange"]
        );
        let cfg_only = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: anthropic\n    via: secret\n    allow_long_lived_on_vm: true\n    secret_file: /s\n    secret_header: x-api-key\n    secret_extra_headers:\n      - { name: anthropic-version, value: \"2023-06-01\" }\n    egress: [\"api.anthropic.com:443\"]\n    rules:\n      - { method: POST, path: \"/v1/messages\" }\n    key_exchange: hybrid-only\n",
        )
        .unwrap();
        assert_eq!(
            differences(
                &cfg_only.audience_shapes()["anthropic"],
                &shape_of(&signed_only)
            ),
            Vec::<&str>::new()
        );
    }

    /// notaio ADR-0022: a signed `role: registry` definition has the shape of the file's registry
    /// audience it stands for, and the shadow comparison counts the role, so a bundle that drops or
    /// adds it is reported as a difference before `bundles` serves it.
    #[test]
    fn the_shadow_comparison_counts_the_registry_role() {
        use mediatore_claims::audience::{differences, shape_of};
        use mediatore_policy::types::{
            AudienceCredential, AudienceDefinition, AudienceRole as R, Backend as B,
            CredentialFormat, EndpointRule, Placement,
        };
        let cfg = Config::parse(
            "trust_domain: sandbox.test\nissuers: []\nlisten: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\ndev_mode: true\naudiences:\n  - name: mirror\n    via: none\n    role: registry\n    egress: [\"registry.home.example:443\"]\n    rules:\n      - { method: GET, path: \"/v2/**\" }\n",
        )
        .unwrap();
        let file = &cfg.audience_shapes()["mirror"];
        let signed = |role| AudienceDefinition {
            role,
            credential: AudienceCredential {
                backend: B::None,
                placement: Placement::Proxy,
                format: CredentialFormat::Bearer,
                source: None,
                header: None,
                extra_headers: Vec::new(),
                refresh: None,
            },
            endpoints: vec!["registry.home.example:443".into()],
            rules: vec![EndpointRule {
                method: "GET".into(),
                path: "/v2/**".into(),
            }],
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: mediatore_policy::types::KeyExchange::HybridFirst,
        };
        assert_eq!(
            differences(file, &shape_of(&signed(R::Registry))),
            Vec::<&str>::new()
        );
        assert_eq!(differences(file, &shape_of(&signed(R::Api))), vec!["role"]);
    }

    #[test]
    fn policy_sources_present_and_empty_refuses_to_start() {
        let err = refused(&policy_reading("sandboxes", "  sources: {}\n"));
        assert!(err.contains("policy.sources is empty"), "{err}");
    }

    #[test]
    fn a_sources_entry_with_an_empty_list_refuses_to_start() {
        let err = refused(&policy_reading(
            "sandboxes",
            "  sources:\n    sandboxes: { namespaces: [] }\n",
        ));
        assert!(
            err.contains("policy.sources.sandboxes.namespaces is empty"),
            "{err}"
        );
        // No `namespaces` key at all is not an empty entry either: the parse refuses it.
        assert!(
            with(&policy_reading(
                "sandboxes",
                "  sources:\n    sandboxes: {}\n"
            ))
            .is_err(),
            "an entry without namespaces does not start"
        );
    }

    #[test]
    fn a_sources_entry_with_a_duplicate_namespace_refuses_to_start() {
        let err = refused(&policy_reading(
            "sandboxes, team-b",
            "  sources:\n    sandboxes: { namespaces: [team-b, team-b] }\n",
        ));
        assert!(
            err.contains("policy.sources.sandboxes.namespaces") && err.contains("listed twice"),
            "{err}"
        );
    }

    #[test]
    fn a_sources_entry_with_a_non_dns_label_refuses_to_start() {
        for bad in ["Team_A", "team.a", "-a"] {
            let err = refused(&policy_reading(
                "sandboxes",
                &format!("  sources:\n    \"{bad}\": {{ namespaces: [sandboxes] }}\n"),
            ));
            assert!(
                err.contains("policy.sources: key") && err.contains("RFC 1123"),
                "key {bad}: {err}"
            );
            let err = refused(&policy_reading(
                "sandboxes",
                &format!("  sources:\n    sandboxes: {{ namespaces: [\"{bad}\"] }}\n"),
            ));
            assert!(
                err.contains("policy.sources.sandboxes.namespaces") && err.contains("RFC 1123"),
                "listed {bad}: {err}"
            );
        }
    }

    #[test]
    fn a_sources_entry_with_a_duplicate_key_refuses_to_start() {
        let err = refused(&policy_reading(
            "sandboxes, team-b",
            "  sources:\n    sandboxes: { namespaces: [sandboxes] }\n    sandboxes: { namespaces: [team-b] }\n",
        ));
        assert!(
            err.contains("sandboxes") || err.to_lowercase().contains("duplicate"),
            "{err}"
        );
    }

    #[test]
    fn a_sources_entry_with_a_typo_in_an_entry_field_refuses_to_start() {
        for entry in [
            "{ namespace: [sandboxes] }",
            "{ namespaces: [sandboxes], names: [agent] }",
        ] {
            assert!(
                with(&policy_reading(
                    "sandboxes",
                    &format!("  sources:\n    sandboxes: {entry}\n")
                ))
                .is_err(),
                "{entry} does not start"
            );
        }
        // A bare list is not the entry's shape either.
        assert!(
            with(&policy_reading(
                "sandboxes",
                "  sources:\n    sandboxes: [sandboxes]\n"
            ))
            .is_err(),
            "a bare list does not start"
        );
    }

    #[test]
    fn startup_logs_where_each_namespace_draws_its_policies_from_and_warns_on_none() {
        // team-a draws from itself (watched); infra from infra-policies (mapped, watched);
        // team-b has no entry and is not watched: every policyRef there will be refused.
        let cfg = with(&format!(
            "{TENANTS}{}",
            policy_reading(
                "team-a, infra-policies",
                "  egress: enforce\n  sources:\n    infra: { namespaces: [infra-policies] }\n"
            )
        ))
        .unwrap();
        let logs = startup_log(&cfg);
        let line = |level: &str, ns: &str| -> Option<String> {
            logs.lines()
                .find(|l| {
                    l.contains(level)
                        && l.contains(&format!("namespace={ns} "))
                        && l.contains("sources=")
                })
                .map(str::to_owned)
        };
        let infra = line("INFO", "infra").expect("an info line for infra");
        assert!(infra.contains("sources=infra-policies"), "{infra}");
        let own = line("INFO", "team-a").expect("an info line for team-a");
        assert!(own.contains("sources=team-a"), "{own}");
        let unwatched = line("INFO", "team-b").expect("an info line for team-b");
        assert!(unwatched.contains("sources=team-b"), "{unwatched}");
        let warned = line("WARN", "team-b").expect("a warning for team-b");
        assert!(
            warned.contains("no policy source of this namespace is in policy.namespaces")
                && warned.contains("mode=enforce"),
            "{warned}"
        );
        assert!(line("WARN", "infra").is_none(), "{logs}");
        assert!(line("WARN", "team-a").is_none(), "{logs}");
        // A warning, never a refused start (open question 4): the config above parsed.
        // The single-namespace form with its default policy namespace warns about nothing,
        // and without a policy section nothing is said at all.
        let logs = startup_log(&with(&policy_reading("sandboxes", "")).unwrap());
        assert!(
            logs.contains("namespace=sandboxes sources=sandboxes"),
            "{logs}"
        );
        assert!(
            !logs.contains("no policy source of this namespace"),
            "{logs}"
        );
        let logs = startup_log(&with("").unwrap());
        assert!(!logs.contains("policy sources"), "{logs}");
        // Nothing shaped like a credential in what the start logs. The markers are compared to
        // a bool first, so a failure prints neither the marker nor the log.
        let credential_free = ["eyJ", "Bearer", "client_secret", "refresh_token"]
            .iter()
            .all(|marker| !logs.contains(marker));
        assert!(
            credential_free,
            "the startup log carries a credential marker"
        );
    }

    #[test]
    fn startup_logs_the_gate_form_per_issuer() {
        let logs = startup_log(&two_issuers(""));
        let line = |url: &str| -> String {
            logs.lines()
                .find(|l| l.contains(url))
                .unwrap_or_else(|| panic!("a line for {url} in {logs}"))
                .to_owned()
        };
        let l = line("https://dex.example.com");
        assert!(
            l.contains("required_groups (example-org:APP_EXAMPLE_ADMIN, APP_EXAMPLE_ADMIN)"),
            "{l}"
        );
        assert!(line("https://accounts.example.com").contains("none (explicit)"));
        assert!(line("https://old.example.com").contains("required_group (LEGACY)"));
    }

    #[test]
    fn startup_logs_each_issuers_authorized_parties_and_warns_when_azp_is_not_read() {
        let logs = startup_log(&two_issuers(""));
        assert!(
            logs.lines()
                .any(|l| l.contains("https://dex.example.com") && l.contains("client_id only")),
            "{logs}"
        );
        assert!(!logs.contains("allow_any_authorized_party"), "{logs}");
        let cfg = Config::parse(&issuer_cfg(
            "    required_group: G\n    allow_any_authorized_party: true\n",
        ))
        .unwrap();
        let logs = startup_log(&cfg);
        let warn = logs
            .lines()
            .find(|l| l.contains("WARN") && l.contains("allow_any_authorized_party"))
            .unwrap_or_else(|| panic!("a warning for the unchecked azp in {logs}"));
        assert!(warn.contains("not checked (explicit)"), "{warn}");
        let cfg = Config::parse(&issuer_cfg(
            "    required_group: G\n    authorized_parties: [agent]\n",
        ))
        .unwrap();
        assert!(startup_log(&cfg).contains("client_id or one of agent"));
    }

    #[test]
    fn an_issuer_with_a_party_list_and_allow_any_authorized_party_refuses_to_start() {
        let err = Config::parse(&issuer_cfg(
            "    required_group: G\n    authorized_parties: [agent]\n    allow_any_authorized_party: true\n",
        ))
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("authorized_parties") && err.contains("allow_any_authorized_party"),
            "{err}"
        );
    }

    #[test]
    fn startup_logs_single_open_namespace_without_a_map() {
        let logs = startup_log(&two_issuers("sandboxes: { namespace: agents }\n"));
        assert!(logs.contains("single open namespace agents"), "{logs}");
        let logs = startup_log(&two_issuers(""));
        assert!(logs.contains("single open namespace sandboxes"), "{logs}");
        assert!(!logs.contains("map of"), "{logs}");
    }

    #[test]
    fn startup_logs_the_namespace_names_and_no_token() {
        let logs = startup_log(&two_issuers(
            "sandboxes:\n  namespaces:\n    infra: { groups: [\"example-org:APP_EXAMPLE_ADMIN\", APP_EXAMPLE_ADMIN], issuers: [\"https://dex.example.com\"] }\n    team-a: { groups: [APP_EXAMPLE_TEAM_A_USER], issuers: [\"https://dex.example.com\"] }\n",
        ));
        assert!(logs.contains("map of 2 namespaces"), "{logs}");
        let infra = logs
            .lines()
            .find(|l| l.contains("namespace=infra"))
            .unwrap_or_else(|| panic!("an infra line in {logs}"));
        assert!(
            infra.contains("example-org:APP_EXAMPLE_ADMIN, APP_EXAMPLE_ADMIN"),
            "{infra}"
        );
        assert!(logs.contains("APP_EXAMPLE_TEAM_A_USER"), "{logs}");
        assert!(!logs.contains("single open namespace"), "{logs}");
        // Compared to a bool first, so a failure prints neither a marker nor the log.
        let credential_free = ["eyJ", "Bearer", "client_secret", "refresh_token"]
            .iter()
            .all(|marker| !logs.contains(marker));
        assert!(
            credential_free,
            "the startup log carries a credential marker"
        );
    }

    #[test]
    fn startup_names_each_unscoped_audience_when_the_namespace_map_is_set() {
        // ADR-0053 decision 7: names only, no rules and no host.
        let map = "sandboxes:\n  namespaces:\n    team-a: { groups: [ga], issuers: [\"https://dex.example.com\"] }\n";
        let two = "audiences:\n  - { name: open-one, via: none, egress: [\"open.example.test:443\"] }\n  - name: locked\n    via: none\n    egress: [\"locked.example.test:443\"]\n    namespaces:\n      team-a:\n        rules:\n          - { method: GET, path: \"/a/**\" }\n";
        let logs = startup_log(&two_issuers(&format!("{map}{two}")));
        let warn = logs
            .lines()
            .find(|l| l.contains("audience unscoped"))
            .unwrap_or_else(|| panic!("an unscoped line in {logs}"));
        assert!(
            warn.contains("open-one") && !warn.contains("locked"),
            "{warn}"
        );
        assert!(logs.contains("audience scoped to namespaces") && logs.contains("locked"));
        assert!(
            !logs.contains("/a/**") && !logs.contains("example.test"),
            "{logs}"
        );
        // Without the map there is one namespace and nothing to say.
        let logs = startup_log(&two_issuers(&format!(
            "sandboxes: {{ namespace: team-a }}\n{two}"
        )));
        assert!(!logs.contains("audience unscoped"), "{logs}");
    }

    // ----- what ships still parses (ADR-0046 decision 17) -----------------------------------------------------

    fn repo_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap()
    }

    /// Every `*.yaml` under `dir` (relative to the repo root) that declares `issuers:` at the top
    /// level, which is what a broker config does and a Kubernetes manifest does not.
    fn config_files(dir: &str, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(repo_root().join(dir)) else {
            return;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                config_files(
                    path.strip_prefix(repo_root()).unwrap().to_str().unwrap(),
                    out,
                );
            } else if path.extension().is_some_and(|x| x == "yaml" || x == "yml")
                && std::fs::read_to_string(&path)
                    .is_ok_and(|t| t.lines().any(|l| l.starts_with("issuers:")))
            {
                out.push(path);
            }
        }
    }

    /// A fenced yaml block of a doc that is, or is a fragment of, a broker config: its top-level
    /// keys are all keys of `Config` and it names at least one of the keys this ADR is about.
    /// The keys a fragment lacks are filled in with the smallest valid value.
    fn doc_configs(doc: &str) -> Vec<String> {
        const KEYS: [&str; 16] = [
            "trust_domain",
            "spire",
            "issuers",
            "audiences",
            "sts",
            "registries",
            "listen",
            "dev_mode",
            "watcher",
            "sandboxes",
            "store",
            "token",
            "policy",
            "gateways",
            "gateway_inject_port",
            "accept_shared_gateway_authorizer",
        ];
        let mut out = Vec::new();
        let mut rest = doc;
        while let Some(i) = rest.find("```yaml\n").or_else(|| rest.find("```yml\n")) {
            let body_start = rest[i..].find('\n').unwrap() + i + 1;
            let Some(len) = rest[body_start..].find("```") else {
                break;
            };
            let block = &rest[body_start..body_start + len];
            rest = &rest[body_start + len + 3..];
            let top: Vec<&str> = block
                .lines()
                .filter(|l| !l.starts_with([' ', '#', '-']) && l.contains(':'))
                .map(|l| l.split(':').next().unwrap())
                .collect();
            let is_config = top
                .iter()
                .any(|k| ["issuers", "sandboxes", "trust_domain"].contains(k))
                && top.iter().all(|k| KEYS.contains(k));
            if !is_config {
                continue;
            }
            let has = |k: &str| top.contains(&k);
            let mut text = block.to_owned();
            if !has("trust_domain") {
                text.push_str("trust_domain: sandbox.test\n");
            }
            if !has("issuers") {
                text.push_str("issuers: []\n");
            }
            if !has("audiences") {
                text.push_str("audiences: []\n");
            }
            if !has("listen") {
                text.push_str("listen: { user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }\n");
            }
            if !has("spire") && !has("dev_mode") {
                text.push_str("dev_mode: true\n");
            }
            if !has("sts") {
                text.push_str(
                    "sts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\n",
                );
            }
            if !has("store") {
                text.push_str("store: { sealing: { key_file: /k } }\n");
            }
            out.push(text);
        }
        out
    }

    #[test]
    fn every_issuer_in_the_shipped_examples_and_guides_parses() {
        // Whole files: every broker config under deploy/, dev/ and examples/.
        let mut files = Vec::new();
        for dir in ["deploy", "dev", "examples"] {
            config_files(dir, &mut files);
        }
        assert!(
            files.len() >= 4,
            "the shipped broker configs were found: {files:?}"
        );
        // notaio's keys are placeholders in a shipped file (the operator's own go there): the
        // conformance keys stand in for them, as in `example_config`.
        let (ed, ml) = hybrid_conformance_keys();
        for f in &files {
            let text = std::fs::read_to_string(f)
                .unwrap()
                .replace("<base64 Ed25519 public key>", &ed)
                .replace("<base64 ML-DSA-65 public key>", &ml);
            if let Err(e) = Config::parse(&text) {
                panic!("{} does not parse: {e}", f.display());
            }
        }
        // Fenced yaml blocks in the guides and the design docs that are a config or a fragment of one.
        let (mut blocks, mut skipped) = (0, 0);
        for doc in std::fs::read_dir(repo_root().join("docs/guides"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .chain([
                repo_root().join("docs/design/configuration.md"),
                repo_root().join("docs/design/issuers-and-audiences.md"),
            ])
            .filter(|p| p.extension().is_some_and(|x| x == "md"))
        {
            let text = std::fs::read_to_string(&doc).unwrap();
            for block in doc_configs(&text) {
                // A block that elides a value with `[...]` is a sketch, not a config.
                if block.contains("[...]") {
                    skipped += 1;
                    continue;
                }
                blocks += 1;
                // The docs spell the public key as a `<placeholder>`: a real one stands in.
                let block = block
                    .replace(
                        "<base64 of a 32-byte Ed25519 public key>",
                        &conformance_key(),
                    )
                    .replace("<base64 Ed25519 public key>", &conformance_key());
                if let Err(e) = Config::parse(&block) {
                    panic!("a block in {} does not parse: {e}\n{block}", doc.display());
                }
            }
        }
        assert!(blocks >= 5, "the doc blocks were found, got {blocks}");
        assert!(
            skipped <= 1,
            "only the elided sketch is skipped, got {skipped}"
        );
    }

    // ADR-0053: an audience scoped to namespaces, each with its own rules.

    const SCOPED_SANDBOXES: &str =
        "sandboxes: { namespaces: { team-a: { groups: [ga] }, team-b: { groups: [gb] } } }\n";
    const SCOPED_OK: &str = "  - name: repo\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces:\n      team-a:\n        rules:\n          - { method: GET, path: \"/a/**\" }\n      team-b:\n        rules:\n          - { method: GET, path: \"/b/**\" }\n";

    fn scoped_cfg(audiences: &str) -> String {
        format!("{INJECT_BASE}{SCOPED_SANDBOXES}audiences:\n{audiences}")
    }

    fn scoped_err(audiences: &str) -> String {
        Config::parse(&scoped_cfg(audiences))
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn an_audience_without_namespaces_behaves_as_before() {
        let cfg = Config::parse(&inject_cfg(INJECT_OK)).unwrap();
        let a = &cfg.audiences[0];
        assert!(a.namespaces.is_none());
        assert!(
            a.scoped_rules().is_none(),
            "unscoped: usable from every namespace"
        );
        assert_eq!(a.rules.len(), 1);
    }

    #[test]
    fn scoped_rules_hold_the_namespaces_own_rules_and_nothing_for_an_unlisted_one() {
        let cfg = Config::parse(&scoped_cfg(SCOPED_OK)).unwrap();
        let per = cfg.audiences[0].scoped_rules().expect("scoped");
        assert_eq!(per["team-a"][0].path, "/a/**");
        assert_eq!(per["team-b"][0].path, "/b/**");
        assert!(!per.contains_key("team-c"), "unlisted is not usable");
        assert!(!per.contains_key(""));
    }

    #[test]
    fn top_level_rules_with_namespaces_are_the_ceiling_and_grants_inside_it_start() {
        let ceiling = SCOPED_OK.replace(
            "    namespaces:",
            "    rules:\n      - { method: GET, path: \"/**\" }\n    namespaces:",
        );
        assert!(Config::parse(&scoped_cfg(&ceiling)).is_ok());
        // `*` covers any method; a path glob covers what it matches.
        let any = SCOPED_OK.replace(
            "    namespaces:",
            "    rules:\n      - { method: \"*\", path: \"/*/**\" }\n    namespaces:",
        );
        assert!(Config::parse(&scoped_cfg(&any)).is_ok());
    }

    #[test]
    fn a_grant_outside_the_ceiling_refuses_to_start() {
        // The grant's path is outside the ceiling.
        let narrow = SCOPED_OK.replace(
            "    namespaces:",
            "    rules:\n      - { method: GET, path: \"/a/**\" }\n    namespaces:",
        );
        let err = scoped_err(&narrow);
        assert!(
            err.contains("namespaces.team-b") && err.contains("ceiling") && err.contains("/b/**"),
            "{err}"
        );
        // The grant's method is outside the ceiling.
        let method = SCOPED_OK.replace(
            "    namespaces:",
            "    rules:\n      - { method: HEAD, path: \"/**\" }\n    namespaces:",
        );
        assert!(scoped_err(&method).contains("ceiling"));
        // A grant wider than the ceiling in the same namespace (`**` against `*`) is not provable.
        let wider = "  - name: repo\n    via: none\n    egress: [\"repo.example.test:443\"]\n    rules:\n      - { method: GET, path: \"/a/*\" }\n    namespaces:\n      team-a:\n        rules:\n          - { method: GET, path: \"/a/**\" }\n";
        assert!(scoped_err(wider).contains("ceiling"));
    }

    #[test]
    fn with_no_top_level_rules_there_is_no_ceiling() {
        // As an empty `rules` has always meant every path: a grant is then bounded only by itself.
        assert!(Config::parse(&scoped_cfg(SCOPED_OK)).is_ok());
    }

    #[test]
    fn an_empty_namespaces_map_refuses_to_start() {
        let empty = "  - name: repo\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces: {}\n";
        let err = scoped_err(empty);
        assert!(err.contains("\"repo\"") && err.contains("empty"), "{err}");
    }

    #[test]
    fn a_namespace_entry_with_no_rules_refuses_to_start() {
        let none = SCOPED_OK.replace(
            "        rules:\n          - { method: GET, path: \"/b/**\" }\n",
            "        rules: []\n",
        );
        assert!(none != SCOPED_OK);
        let err = scoped_err(&none);
        assert!(
            err.contains("namespaces.team-b.rules") && err.contains("every method"),
            "{err}"
        );
        let missing = SCOPED_OK.replace(
            "        rules:\n          - { method: GET, path: \"/b/**\" }\n",
            "        {}\n",
        );
        assert!(scoped_err(&missing).contains("namespaces.team-b.rules"));
    }

    #[test]
    fn a_misspelled_rules_key_in_a_namespace_refuses_to_start() {
        let typo = SCOPED_OK.replace(
            "        rules:\n          - { method: GET, path: \"/b/**\" }",
            "        rule:\n          - { method: GET, path: \"/b/**\" }",
        );
        let err = scoped_err(&typo);
        assert!(
            err.contains("unknown field") && err.contains("rule"),
            "{err}"
        );
    }

    #[test]
    fn a_rule_under_a_namespace_gets_the_same_checks_as_a_top_level_one() {
        let bad = SCOPED_OK.replace("/a/**", "a/**");
        let err = scoped_err(&bad);
        assert!(err.contains("absolute path"), "{err}");
    }

    #[test]
    fn a_namespace_key_that_is_not_a_label_refuses_to_start() {
        let bad = SCOPED_OK.replace("      team-a:", "      Team_A:");
        let err = scoped_err(&bad);
        assert!(err.contains("RFC 1123") && err.contains("Team_A"), "{err}");
    }

    #[test]
    fn a_namespace_key_outside_sandboxes_namespaces_refuses_to_start() {
        let outside = SCOPED_OK.replace("      team-a:", "      team-z:");
        let err = scoped_err(&outside);
        assert!(
            err.contains("team-z") && err.contains("claim in") && err.contains("ADR-0053"),
            "{err}"
        );
        // The single-namespace form: the key must be that namespace.
        let single = format!(
            "{INJECT_BASE}sandboxes: {{ namespace: team-a }}\naudiences:\n{}",
            SCOPED_OK.replace("      team-b:", "      team-c:")
        );
        let err = Config::parse(&single).unwrap_err().to_string();
        assert!(err.contains("team-c"), "{err}");
        let ok = format!(
            "{INJECT_BASE}sandboxes: {{ namespace: team-a }}\naudiences:\n  - name: repo\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces:\n      team-a:\n        rules:\n          - {{ method: GET, path: \"/a/**\" }}\n"
        );
        assert!(Config::parse(&ok).is_ok());
    }

    #[test]
    fn scoped_audiences_sharing_an_endpoint_in_overlapping_namespaces_refuse_to_start() {
        let second = "  - name: repo2\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces:\n      team-b:\n        rules:\n          - { method: GET, path: \"/b2/**\" }\n";
        let err = scoped_err(&format!("{SCOPED_OK}{second}"));
        assert!(
            err.contains("repo.example.test:443") && err.contains("ADR-0053"),
            "{err}"
        );
    }

    #[test]
    fn scoped_audiences_sharing_a_host_in_disjoint_namespaces_start() {
        let one = "  - name: repo-a\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces:\n      team-a:\n        rules:\n          - { method: GET, path: \"/a/**\" }\n";
        let two = "  - name: repo-b\n    via: none\n    egress: [\"repo.example.test:443\"]\n    namespaces:\n      team-b:\n        rules:\n          - { method: GET, path: \"/b/**\" }\n";
        assert!(Config::parse(&scoped_cfg(&format!("{one}{two}"))).is_ok());
        // One of them unscoped: it is usable in team-a too, so the endpoint has two audiences there.
        let open = "  - name: repo-open\n    via: none\n    egress: [\"repo.example.test:443\"]\n";
        assert!(Config::parse(&scoped_cfg(&format!("{one}{open}"))).is_err());
    }

    #[test]
    fn two_gateway_placed_audiences_never_share_a_host_even_in_disjoint_namespaces() {
        let placed = |name: &str, ns: &str| {
            format!(
                "  - name: {name}\n    via: delegated\n    inject: gateway\n    max_ttl: 300\n    egress: [\"api.example.test:443\"]\n    namespaces:\n      {ns}:\n        rules:\n          - {{ method: GET, path: \"/{ns}/**\" }}\n"
            )
        };
        let err = scoped_err(&format!(
            "{}{}",
            placed("p-a", "team-a"),
            placed("p-b", "team-b")
        ));
        assert!(err.contains("api.example.test:443"), "{err}");
    }

    #[test]
    fn a_scoped_gateway_placed_audience_needs_no_top_level_rules() {
        let placed = "  - name: reg\n    via: delegated\n    credential: basic\n    inject: gateway\n    max_ttl: 300\n    egress: [\"reg.example.test:443\"]\n    namespaces:\n      team-a:\n        rules:\n          - { method: GET, path: \"/v2/team-a/**\" }\n";
        let cfg = Config::parse(&scoped_cfg(placed)).unwrap();
        assert_eq!(cfg.gateway_placed().len(), 1);
        // The placed audience still needs rules: an entry without them is the start error of decision 3.
        let empty = placed.replace(
            "        rules:\n          - { method: GET, path: \"/v2/team-a/**\" }\n",
            "        rules: []\n",
        );
        assert!(scoped_err(&empty).contains("namespaces.team-a.rules"));
    }

    // ----- ADR-0069 decision 5 and ADR-0070 decision 7: policy.traps, the denied switches, tripwires ---------------

    use mediatore_proto::trip::{
        ClassAction, DeniedSwitches, TrapsBody, TrapsMode, TrapsPolicy, TripClass,
    };

    /// A `policy` section with `rest` under it, in a `dev_mode` configuration.
    fn with_traps(rest: &str) -> anyhow::Result<Config> {
        with(&policy_reading("sandboxes", rest))
    }

    #[test]
    fn policy_traps_is_off_by_default_and_takes_shadow_and_enforce() {
        // Without a policy section, and with one that does not say: off.
        assert_eq!(with("").unwrap().traps_mode(), TrapsMode::Off);
        assert_eq!(with_traps("").unwrap().traps_mode(), TrapsMode::Off);
        assert_eq!(
            with_traps("  traps: off\n").unwrap().traps_mode(),
            TrapsMode::Off
        );
        assert_eq!(
            with_traps("  traps: shadow\n").unwrap().traps_mode(),
            TrapsMode::Shadow
        );
        assert_eq!(
            with_traps("  traps: enforce\n").unwrap().traps_mode(),
            TrapsMode::Enforce
        );
        // Off hands the guest nothing and answers the trip route `501`.
        let off = with("").unwrap().tripwires().unwrap();
        assert_eq!(off.mode, TrapsMode::Off);
        assert_eq!(off.policy_for(uuid::Uuid::nil(), &[]), None);
    }

    // ----- ADR-0080: tripwires.catalogue, the deployment's trap catalogue and its slice key -----

    /// A directory with a catalogue of `ports` ports and a hex slice key, for `tripwires.catalogue`.
    fn catalogue_files(ports: usize) -> (std::path::PathBuf, String) {
        let dir = mediatore_testkit::tempfile::Builder::new()
            .prefix("mediatore-catalogue-")
            .tempdir()
            .unwrap()
            .keep();
        let catalogue = serde_json::json!({
            "ports": (0..ports).map(|i| 30_000 + i).collect::<Vec<_>>(),
            "host_stems": ["billing", "ledger"],
        });
        std::fs::write(dir.join("catalogue.json"), catalogue.to_string()).unwrap();
        std::fs::write(dir.join("key"), "0f".repeat(32)).unwrap();
        let section = format!(
            "tripwires:\n  catalogue:\n    source: file\n    file: {}\n    slice_key_file: {}\n",
            dir.join("catalogue.json").display(),
            dir.join("key").display()
        );
        (dir, section)
    }

    #[test]
    fn a_catalogue_from_a_file_is_read_at_start_and_each_claim_is_handed_a_slice() {
        // Absent: no catalogue, the guest draws as before.
        assert!(with("").unwrap().tripwires().unwrap().catalogue.is_none());
        let (dir, section) = catalogue_files(64);
        let cfg = with(&format!(
            "{}{section}",
            policy_reading("sandboxes", "  traps: shadow\n")
        ))
        .unwrap();
        let wired = cfg.tripwires().unwrap();
        let summary = wired.catalogue.as_ref().expect("read").summary();
        assert_eq!((summary.ports, summary.host_stems), (64, 2));
        let a = wired.policy_for(uuid::Uuid::from_u128(1), &[]).unwrap();
        let b = wired.policy_for(uuid::Uuid::from_u128(2), &[]).unwrap();
        let (a, b) = (a.catalogue.unwrap(), b.catalogue.unwrap());
        assert_eq!(a.ports.len(), 16, "a quarter of 64");
        assert_eq!(a.host_stems.len(), 2, "a short list is handed whole");
        assert_ne!(a.ports, b.ports, "two claims, two slices");
        assert_eq!(
            wired
                .policy_for(uuid::Uuid::from_u128(1), &[])
                .unwrap()
                .catalogue
                .unwrap(),
            a,
            "one claim, one slice"
        );
        // Under off nothing is handed, catalogue or not.
        let off = with(&section).unwrap().tripwires().unwrap();
        assert!(off.catalogue.is_some());
        assert_eq!(off.policy_for(uuid::Uuid::from_u128(1), &[]), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_catalogue_source_that_lacks_what_it_needs_refuses_the_start() {
        for (section, why) in [
            (
                "tripwires:\n  catalogue: { source: bundle, slice_key_file: /k }\n",
                "tripwires.catalogue.namespace: source: bundle needs",
            ),
            (
                "tripwires:\n  catalogue: { source: bundle, namespace: notaio-system, slice_key_file: /k }\n",
                "tripwires.catalogue.name: source: bundle needs",
            ),
            (
                "tripwires:\n  catalogue: { source: bundle, namespace: notaio-system, name: Deployment, slice_key_file: /k }\n",
                "tripwires.catalogue.name: source: bundle needs",
            ),
            (
                "tripwires:\n  catalogue: { source: bundle, namespace: notaio-system, name: deployment, slice_key_file: /k }\n",
                "tripwires.catalogue.source: bundle verifies under policy.trusted_keys",
            ),
            (
                "tripwires:\n  catalogue: { source: bundle, namespace: notaio-system, name: deployment, file: /c, slice_key_file: /k }\n",
                "tripwires.catalogue.file belongs to source: file",
            ),
            (
                "tripwires:\n  catalogue: { source: file, file: /c, namespace: notaio-system, slice_key_file: /k }\n",
                "belong to source: bundle",
            ),
            (
                "tripwires:\n  catalogue: { source: file, slice_key_file: /k }\n",
                "tripwires.catalogue.file: source: file needs",
            ),
            (
                "tripwires:\n  catalogue: { source: file, file: /c.json }\n",
                "tripwires.catalogue.slice_key_file: a catalogue needs the slice key",
            ),
            (
                "tripwires:\n  catalogue: { source: configmap }\n",
                "unknown variant",
            ),
            (
                "tripwires:\n  catalogue: { source: file, file: /c, slice_key_file: /k, path: x }\n",
                "unknown field",
            ),
        ] {
            let refused = refused(section);
            assert!(refused.contains(why), "{section}: {refused}");
        }
    }

    #[test]
    fn a_bundle_catalogue_is_configured_by_namespace_and_name_and_read_by_main_not_here() {
        let (bdir, _) = catalogue_files(4);
        let k = trusted_keys();
        let cfg = with(&format!(
            "policy:\n  trusted_keys: {k}\ntripwires:\n  catalogue:\n    source: bundle\n    namespace: notaio-system\n    name: deployment\n    slice_key_file: {}\n",
            bdir.join("key").display()
        ))
        .unwrap();
        // The file source's state is empty: the bundle is read once the store and the cluster
        // client exist (main.rs).
        assert!(cfg.tripwires().unwrap().catalogue.is_none());
        let (ns, name, _key, trust) = cfg.trap_catalogue_bundle().unwrap().expect("bundle");
        assert_eq!(
            (ns.as_str(), name.as_str()),
            ("notaio-system", "deployment")
        );
        assert_eq!(
            trust.keys.ids().collect::<Vec<_>>(),
            ["notaio-mldsa:v1", "notaio:v1"]
        );
        assert_eq!(
            trust.signatures,
            mediatore_policy::SignatureRequirement::Hybrid
        );
        // A file source has no bundle to read.
        let (dir, section) = catalogue_files(4);
        assert!(
            with(&section)
                .unwrap()
                .trap_catalogue_bundle()
                .unwrap()
                .is_none()
        );
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&bdir).unwrap();
    }

    #[test]
    fn an_invalid_catalogue_or_slice_key_refuses_the_start_naming_the_key_not_the_value() {
        let (dir, section) = catalogue_files(4);
        // A catalogue past its bounds.
        std::fs::write(dir.join("catalogue.json"), r#"{"ports":[0, 31337]}"#).unwrap();
        let err = with(&section)
            .unwrap()
            .tripwires()
            .err()
            .expect("refused")
            .to_string();
        assert!(
            err.contains("tripwires.catalogue.file") && err.contains("a port is zero"),
            "{err}"
        );
        assert!(!err.contains("31337"), "the refusal names no entry");
        // A slice key of the wrong shape: the refusal names the shape, never the material.
        std::fs::write(dir.join("catalogue.json"), r#"{"ports":[31337]}"#).unwrap();
        std::fs::write(dir.join("key"), "c0ffee-not-a-key").unwrap();
        let err = with(&section)
            .unwrap()
            .tripwires()
            .err()
            .expect("refused")
            .to_string();
        assert!(err.contains("tripwires.catalogue.slice_key_file"), "{err}");
        assert!(
            !err.contains("c0ffee"),
            "the refusal never prints the material"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn any_other_value_of_policy_traps_refuses_the_start() {
        for value in [
            "enforced", "on", "true", "report", "trip", "Enforce", "\"\"", "[shadow]",
        ] {
            assert!(
                with_traps(&format!("  traps: {value}\n")).is_err(),
                "{value} is not read as a mode"
            );
        }
    }

    #[test]
    fn the_denied_switches_are_report_by_default_and_an_unknown_class_refuses_the_start() {
        let cfg = with_traps("  traps: enforce\n").unwrap();
        assert_eq!(
            cfg.policy.as_ref().unwrap().traps_denied,
            DeniedSwitches::default()
        );
        for class in TripClass::DENIED {
            assert_eq!(
                cfg.tripwires().unwrap().denied.action(class),
                ClassAction::Report
            );
        }
        let cfg = with_traps(
            "  traps: enforce\n  traps_denied: { unknown_host: trip, loopback_port: report }\n",
        )
        .unwrap();
        let wired = cfg.tripwires().unwrap();
        assert_eq!(wired.denied.unknown_host, ClassAction::Trip);
        assert_eq!(wired.denied.loopback_port, ClassAction::Report);
        assert_eq!(wired.denied.private_range, ClassAction::Report);
        // What the guest is told is what the file says.
        assert_eq!(
            wired.policy_for(uuid::Uuid::nil(), &[]),
            Some(TrapsPolicy {
                mode: TrapsMode::Enforce,
                denied: wired.denied,
                catalogue: None,
                quarantine: false,
                attribution: true,
            })
        );
        for off in [
            "  traps_denied: { unknown_hosts: trip }\n",
            "  traps_denied: { foreign_route: trip }\n",
            "  traps_denied: { unknown_host: enforce }\n",
            "  traps_denied: { unknown_host: off }\n",
            "  traps_denied: trip\n",
        ] {
            assert!(with_traps(off).is_err(), "{off}");
        }
    }

    #[test]
    fn quarantine_above_the_hard_bound_or_under_off_refuses_the_broker() {
        // ADR-0079 decision 1: off by default, two held at most by default.
        let cfg = with("").unwrap();
        assert_eq!(cfg.tripwires.quarantine, QuarantineSection::default());
        assert_eq!(cfg.tripwires.quarantine.hold_secs, 0);
        assert_eq!(cfg.tripwires.quarantine.max_held, 2);
        assert!(!cfg.tripwires().unwrap().quarantine);
        let held = |q: &str| {
            with_traps(&format!(
                "  traps: enforce\ntripwires: {{ quarantine: {q} }}\n"
            ))
        };
        // On under enforce, at the bound and below it: the guest is told.
        for (q, secs, max) in [
            ("{ hold_secs: 3600 }", 3600, 2),
            ("{ hold_secs: 14400, max_held: 16 }", 14_400, 16),
            ("{ hold_secs: 1, max_held: 1 }", 1, 1),
        ] {
            let cfg = held(q).unwrap_or_else(|e| panic!("{q}: {e}"));
            assert_eq!(cfg.tripwires.quarantine.hold_secs, secs);
            assert_eq!(cfg.tripwires.quarantine.max_held, max);
            let wired = cfg.tripwires().unwrap();
            assert!(wired.quarantine);
            assert!(
                wired
                    .policy_for(uuid::Uuid::nil(), &[])
                    .is_some_and(|p| p.quarantine)
            );
            let w = cfg.tripwires.quarantine.watcher();
            assert_eq!(w.hold, std::time::Duration::from_secs(secs));
            assert_eq!(w.max_held, max);
        }
        // Above four hours, a max_held of 0 or above 16, an unknown key: the broker does not start.
        for (q, needle) in [
            ("{ hold_secs: 14401 }", "tripwires.quarantine.hold_secs"),
            (
                "{ hold_secs: 60, max_held: 0 }",
                "tripwires.quarantine.max_held",
            ),
            (
                "{ hold_secs: 60, max_held: 17 }",
                "tripwires.quarantine.max_held",
            ),
            ("{ hold_secs: 60, hold_for: 5 }", "hold_for"),
            ("{ hold_secs: -1 }", "hold_secs"),
        ] {
            let err = held(q).unwrap_err().to_string();
            assert!(err.contains(needle), "{q}: {err}");
        }
        // Any hold while the traps are off: it would do nothing, and silently.
        for off in [
            "tripwires: { quarantine: { hold_secs: 60 } }\n".to_owned(),
            policy_reading(
                "sandboxes",
                "  traps: off\ntripwires: { quarantine: { hold_secs: 60 } }\n",
            ),
        ] {
            let err = with(&off).unwrap_err().to_string();
            assert!(
                err.contains("tripwires.quarantine.hold_secs")
                    && err.contains("policy.traps is off"),
                "{err}"
            );
        }
        // ADR-0079 decision 9: a held VM keeps its node entry for the broker's logs grace, no
        // longer; the reconciler's constant is the API's.
        assert_eq!(
            mediatore_claims::watch::HELD_NODE_GRACE,
            mediatore_api::tripwires::LOGS_AFTER_A_TRIP
        );
        // Zero under off is the default written out: accepted.
        with("tripwires: { quarantine: { hold_secs: 0, max_held: 2 } }\n").unwrap();
        // Under shadow a trip ends nothing and nothing is held, but the setting is not refused:
        // turning enforce on is what arms it, and the start line says so.
        with_traps("  traps: shadow\ntripwires: { quarantine: { hold_secs: 60 } }\n").unwrap();
    }

    #[test]
    fn the_tripwires_section_is_report_everywhere_by_default() {
        for cfg in [with("").unwrap(), with("tripwires: {}\n").unwrap()] {
            assert_eq!(cfg.tripwires, TripwiresSection::default());
            let wired = cfg.tripwires().unwrap();
            for class in TripClass::PROTOCOL.into_iter().chain(TripClass::SEGMENT) {
                assert_eq!(cfg.tripwires.action(class), ClassAction::Report);
                assert_eq!(wired.classes.action(class), ClassAction::Report);
            }
            assert_eq!(wired.classes.tripping().count(), 0);
        }
        // The section needs no `policy` and no `policy.traps`: recording arms nothing.
        let cfg =
            with("tripwires: { foreign_route: trip, deny_outside_rendered: report }\n").unwrap();
        let wired = cfg.tripwires().unwrap();
        assert_eq!(wired.mode, TrapsMode::Off);
        assert_eq!(
            wired.classes.tripping().collect::<Vec<_>>(),
            [TripClass::ForeignRoute]
        );
    }

    #[test]
    fn declared_segment_hosts_are_named_and_a_host_out_of_bounds_refuses_the_start() {
        // ADR-0078 decision 5: the hosts' bridges and the gateways, named on a probe's line.
        let cfg = with(
            "tripwires: { segment_hosts: { host-a: [192.0.2.1, \"2001:db8::1\"], gw-1: [192.0.2.2] } }\n",
        )
        .unwrap();
        let wired = cfg.tripwires().unwrap();
        wired.machines.replace_machines(&[]);
        wired.machines.replace_claims(&[]);
        assert_eq!(
            wired.machines.attribute(Some("192.0.2.1")),
            mediatore_claims::machines::Attribution::Host("host-a".into())
        );
        assert_eq!(
            wired.machines.attribute(Some("192.0.2.2")),
            mediatore_claims::machines::Attribution::Host("gw-1".into())
        );
        // None by default, and the default names nothing.
        let wired = with("").unwrap().tripwires().unwrap();
        wired.machines.replace_machines(&[]);
        wired.machines.replace_claims(&[]);
        assert_eq!(
            wired.machines.attribute(Some("192.0.2.1")),
            mediatore_claims::machines::Attribution::Unattributed
        );
        for off in [
            "tripwires: { segment_hosts: { host-a: [not-an-address] } }\n",
            "tripwires: { segment_hosts: { host-a: [192.0.2.300] } }\n",
            "tripwires: { segment_hosts: { Host-A: [192.0.2.1] } }\n",
            "tripwires: { segment_hosts: { host-a: [] } }\n",
            "tripwires: { segment_hosts: { host-a: [192.0.2.1], host-b: [192.0.2.1] } }\n",
            "tripwires: { segment_hosts: [192.0.2.1] }\n",
        ] {
            assert!(with(off).is_err(), "{off}");
        }
        let err =
            refused("tripwires: { segment_hosts: { host-a: [192.0.2.1], host-b: [192.0.2.1] } }\n");
        assert!(err.contains("tripwires.segment_hosts"), "{err}");
    }

    #[test]
    fn an_unknown_class_or_value_in_tripwires_refuses_the_start() {
        for off in [
            "tripwires: { foreign_routes: trip }\n",
            "tripwires: { unknown_host: trip }\n",
            "tripwires: { protocol: trip }\n",
            "tripwires: { foreign_route: enforce }\n",
            "tripwires: { foreign_route: shadow }\n",
            "tripwires: { foreign_route: off }\n",
            "tripwires: { foreign_route: true }\n",
            "tripwires: trip\n",
            "tripwire: { foreign_route: trip }\n",
        ] {
            assert!(with(off).is_err(), "{off}");
        }
        let err = refused("tripwires: { foreign_routes: trip }\n");
        assert!(err.contains("foreign_routes"), "{err}");
    }

    #[test]
    fn trip_on_a_segment_class_or_an_authorizer_class_or_an_unscoped_class_refuses_the_start() {
        let mut held_to_report = 0;
        for class in TripClass::PROTOCOL.into_iter().chain(TripClass::SEGMENT) {
            let name = class.as_str();
            let trip = with(&format!("tripwires: {{ {name}: trip }}\n"));
            if class.may_trip() {
                assert_eq!(trip.unwrap().tripwires.action(class), ClassAction::Trip);
                continue;
            }
            held_to_report += 1;
            let err = trip.unwrap_err().to_string();
            assert!(
                err.contains(&format!("tripwires.{name}")) && err.contains("ADR-0070"),
                "{err}"
            );
            // At report it starts.
            assert!(with(&format!("tripwires: {{ {name}: report }}\n")).is_ok());
        }
        assert_eq!(
            held_to_report, 9,
            "the four segment classes, the authorizer's two, the deny the authorizer reports, and the two with no scope"
        );
        // ADR-0070 decision 6 (amended 2026-11-27): the claim a reported deny names is the
        // authorizer's word, so the class refuses trip the way the authorizer's own two do.
        let err = refused("tripwires: { deny_outside_rendered: trip }\n");
        assert!(
            err.contains("tripwires.deny_outside_rendered") && err.contains("records only"),
            "{err}"
        );
        let mut cfg = with("").unwrap();
        cfg.tripwires.deny_outside_rendered = ClassAction::Trip;
        assert!(cfg.tripwires().is_err());
    }

    #[test]
    fn a_forbidden_trip_that_got_past_the_parse_is_refused_where_the_state_is_filled() {
        // The second place a class held to report cannot get past (ADR-0070 decisions 5 and
        // 6): a configuration that was not checked still fills no state.
        let mut cfg = with("").unwrap();
        cfg.tripwires.claim_never_issued = ClassAction::Trip;
        let err = cfg.tripwires().err().expect("refused").to_string();
        assert!(err.contains("tripwires.claim_never_issued"), "{err}");
        let mut cfg = with("").unwrap();
        cfg.tripwires.pool_inbound = ClassAction::Trip;
        assert!(cfg.tripwires().is_err());
        assert!(cfg.check_tripwires().is_err());
    }

    #[test]
    fn a_retention_at_or_below_the_claim_svid_lifetime_leaves_no_record_unjudged_and_says_so() {
        let lifetime = mediatore_spire::MAX_CLAIM_SVID_TTL.as_secs();
        // The default retention is an hour: the class is judged, and nothing is said.
        let cfg = with("").unwrap();
        assert!(cfg.tripwires().unwrap().no_record_judged);
        assert!(!startup_log(&cfg).contains("no_record"));
        let above = with(&format!("store: {{ retention_secs: {} }}\n", lifetime + 1)).unwrap();
        assert!(above.tripwires().unwrap().no_record_judged);
        // At the lifetime, below it, and at the kind tiers' zero: the start is not refused,
        // the class is not judged, and one line says so.
        for retention in [lifetime, lifetime - 1, 0] {
            let cfg = with(&format!("store: {{ retention_secs: {retention} }}\n")).unwrap();
            assert!(!cfg.tripwires().unwrap().no_record_judged, "{retention}");
            let logs = startup_log(&cfg);
            let said: Vec<&str> = logs.lines().filter(|l| l.contains("no_record")).collect();
            assert_eq!(said.len(), 1, "{logs}");
            assert!(said[0].contains("WARN"), "{}", said[0]);
            assert!(
                said[0].contains(&format!("retention_secs={retention}"))
                    && said[0].contains(&format!("claim_svid_secs={lifetime}")),
                "{}",
                said[0]
            );
        }
    }

    #[test]
    fn the_kind_tiers_broker_configuration_parses_and_keeps_its_zero_retention() {
        // `dev/kind/broker/mediatore.yaml`: outside dev_mode with `retention_secs: 0`, which
        // the sandbox tier relies on. It starts, with tripwires off and `no_record` unjudged.
        let cfg = Config::parse(include_str!("../../../dev/kind/broker/mediatore.yaml")).unwrap();
        assert!(!cfg.dev_mode);
        assert_eq!(cfg.store.retention_secs, 0);
        let wired = cfg.tripwires().unwrap();
        assert_eq!(wired.mode, TrapsMode::Off);
        assert!(!wired.no_record_judged);
        assert_eq!(wired.classes.tripping().count(), 0);
        assert!(wired.body_skip.is_empty());
        // ADR-0097: the Dex issuer qualifies its subjects with the connector, as the dex tier
        // asserts (`dex:ldap/octocat`).
        let dex = cfg
            .issuers
            .iter()
            .find(|i| i.subject_claim == "preferred_username")
            .expect("the Dex issuer");
        assert_eq!(
            dex.subject_qualifier.as_deref(),
            Some("federated_claims.connector_id")
        );
    }

    #[test]
    fn traps_body_on_an_audience_reaches_its_routes() {
        let audiences = "audiences:\n  - { name: model, via: none, egress: [\"model.example:443\"], traps_body: skip }\n  - { name: git, via: none, egress: [\"git.example:443\"], traps_body: match }\n  - { name: plain, via: none, egress: [\"plain.example:443\"] }\n";
        let cfg = Config::parse(&format!(
            "{}{audiences}",
            DEV.replace("audiences: []\n", "")
        ))
        .unwrap();
        assert_eq!(
            cfg.audiences
                .iter()
                .map(|a| a.traps_body)
                .collect::<Vec<_>>(),
            [TrapsBody::Skip, TrapsBody::Match, TrapsBody::Match]
        );
        let wired = cfg.tripwires().unwrap();
        assert_eq!(wired.traps_body("model"), TrapsBody::Skip);
        assert_eq!(wired.traps_body("git"), TrapsBody::Match);
        assert_eq!(wired.traps_body("plain"), TrapsBody::Match);
        assert_eq!(wired.body_skip.len(), 1);
        // Anything else is refused, never read as the default.
        for value in ["skipped", "none", "true", "off"] {
            let off = audiences.replace("traps_body: skip", &format!("traps_body: {value}"));
            assert!(
                Config::parse(&format!("{}{off}", DEV.replace("audiences: []\n", ""))).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn every_traps_mode_starts_under_every_audience_definitions_mode() {
        // ADR-0069 decision 5 as amended: a bundle carries its own signed tripwire mark (notaio
        // ADR-0029), so `enforce` no longer needs the audiences in this file.
        let bundles = "  audience_definitions: { mode: bundles, platform_namespace: p }\n";
        for mode in ["enforce", "shadow", "off"] {
            assert!(with_traps(&format!("  traps: {mode}\n{bundles}")).is_ok());
        }
        for mode in ["config", "shadow"] {
            let definitions =
                format!("  audience_definitions: {{ mode: {mode}, platform_namespace: p }}\n");
            assert!(with_traps(&format!("  traps: enforce\n{definitions}")).is_ok());
        }
    }

    #[test]
    fn startup_says_the_traps_mode_and_every_class_that_is_not_at_its_default() {
        // Nothing configured: one line for the mode, none for a class.
        let logs = startup_log(&with("").unwrap());
        let mode: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("tripwires on the VM"))
            .collect();
        assert_eq!(mode.len(), 1, "{logs}");
        assert!(mode[0].contains("INFO") && mode[0].contains("traps=\"off\""));
        assert!(!logs.contains("ends the claim"), "{logs}");
        let cfg = with(&format!(
            "{}tripwires: {{ foreign_route: trip, audience_outside_rendered: trip }}\n",
            policy_reading(
                "sandboxes",
                "  traps: enforce\n  traps_denied: { unknown_host: trip }\n"
            )
        ))
        .unwrap();
        let logs = startup_log(&cfg);
        let mode = logs
            .lines()
            .find(|l| l.contains("tripwires on the VM"))
            .expect("the mode");
        assert!(
            mode.contains("WARN") && mode.contains("traps=\"enforce\""),
            "{mode}"
        );
        let tripping: Vec<&str> = logs
            .lines()
            .filter(|l| l.contains("ends the claim"))
            .collect();
        assert_eq!(tripping.len(), 3, "{logs}");
        for class in ["unknown_host", "foreign_route", "audience_outside_rendered"] {
            assert!(
                tripping
                    .iter()
                    .any(|l| l.contains("WARN") && l.contains(&format!("class=\"{class}\""))),
                "{class}: {logs}"
            );
        }
    }

    // ----- ADR-0071: `sub` qualified by upstream issuer ---------------------------------------------------------------

    const STS: &str = "sts: { issuer: https://mediatore.test, kid: k, signing_key_file: /k }\n";

    /// A dev configuration trusting `issuers` (each the keys after `url`, `backend` and
    /// `client_id`), with `extra` top-level sections.
    fn issuers_cfg(issuers: &[(&str, &str)], extra: &str) -> anyhow::Result<Config> {
        use std::fmt::Write as _;
        let mut text = format!("{}{extra}issuers:\n", DEV.replace("issuers: []\n", ""));
        for (url, keys) in issuers {
            writeln!(
                text,
                "  - {{ url: \"{url}\", backend: sts, client_id: m, allow_any_authenticated: true{keys} }}"
            )
            .unwrap();
        }
        Config::parse(&text)
    }

    const ISSUER_A: &str = "https://dex.example.com";
    const ISSUER_B: &str = "https://accounts.example.com";

    #[test]
    fn two_issuers_without_subject_prefixes_refuse_to_start_under_an_sts() {
        let err = issuers_cfg(&[(ISSUER_A, ""), (ISSUER_B, "")], STS)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&format!("issuers[{ISSUER_A}].subject_prefix")),
            "the start error names the key: {err}"
        );
        assert!(err.contains("ADR-0071"), "{err}");
    }

    #[test]
    fn two_issuers_with_one_subject_prefix_missing_refuse_to_start() {
        let err = issuers_cfg(
            &[(ISSUER_A, ", subject_prefix: \"dex:\""), (ISSUER_B, "")],
            STS,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(&format!("issuers[{ISSUER_B}].subject_prefix is not set")),
            "{err}"
        );
    }

    #[test]
    fn two_issuers_with_the_same_subject_prefix_refuse_to_start() {
        let same = ", subject_prefix: \"idp:\"";
        let err = issuers_cfg(&[(ISSUER_A, same), (ISSUER_B, same)], STS)
            .unwrap_err()
            .to_string();
        assert!(err.contains("overlap"), "{err}");
        assert!(err.contains(ISSUER_A) && err.contains(ISSUER_B), "{err}");
    }

    #[test]
    fn two_issuers_with_distinct_subject_prefixes_start() {
        let cfg = issuers_cfg(
            &[
                (ISSUER_A, ", subject_prefix: \"dex:\""),
                (ISSUER_B, ", subject_prefix: \"google:\""),
            ],
            STS,
        )
        .unwrap();
        let prefixes = cfg.subject_prefixes().unwrap();
        assert_eq!(prefixes.get(ISSUER_A), Some("dex:"));
        assert_eq!(prefixes.get(ISSUER_B), Some("google:"));
    }

    #[test]
    fn an_issuer_keyed_on_a_display_name_refuses_to_start_unless_it_says_how_it_stays_unique() {
        let err = issuers_cfg(&[(ISSUER_A, ", subject_claim: preferred_username")], "")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(ISSUER_A)
                && err.contains("subject_qualifier")
                && err.contains("single_account_system: true")
                && err.contains("ADR-0097"),
            "{err}"
        );
        let cfg = issuers_cfg(
            &[
                (
                    ISSUER_A,
                    ", subject_claim: preferred_username, subject_qualifier: federated_claims.connector_id",
                ),
                (
                    ISSUER_B,
                    ", subject_claim: preferred_username, single_account_system: true",
                ),
            ],
            "",
        )
        .unwrap();
        let logs = startup_log(&cfg);
        let line = |issuer: &str, text: &str| {
            logs.lines()
                .any(|l| l.contains(issuer) && l.contains(text) && l.contains("ADR-0097"))
        };
        assert!(
            line(ISSUER_A, "subject_qualifier=federated_claims.connector_id"),
            "{logs}"
        );
        assert!(
            line(ISSUER_B, "stated to serve one account system"),
            "{logs}"
        );
        assert!(
            issuers_cfg(&[(ISSUER_A, ", subject_claim: sub")], "").is_ok(),
            "an id the issuer keeps unique needs neither key"
        );
        let both = issuers_cfg(
            &[(
                ISSUER_A,
                ", subject_claim: preferred_username, subject_qualifier: federated_claims.connector_id, single_account_system: true",
            )],
            "",
        )
        .unwrap_err()
        .to_string();
        assert!(both.contains("both set"), "{both}");
    }

    #[test]
    fn one_issuer_needs_no_subject_prefix_and_may_have_one() {
        let cfg = issuers_cfg(&[(ISSUER_A, "")], STS).unwrap();
        assert!(cfg.issuers[0].subject_prefix.is_none());
        assert!(cfg.subject_prefixes().unwrap().is_empty());
        let cfg = issuers_cfg(&[(ISSUER_A, ", subject_prefix: \"dex:\"")], STS).unwrap();
        assert_eq!(cfg.subject_prefixes().unwrap().get(ISSUER_A), Some("dex:"));
    }

    #[test]
    fn a_malformed_subject_prefix_refuses_to_start_whatever_the_number_of_issuers() {
        for bad in ["dex", "Dex:", "dex/", "a:b:", "", ":"] {
            let keys = format!(", subject_prefix: \"{bad}\"");
            for extra in [STS, ""] {
                let err = issuers_cfg(&[(ISSUER_A, &keys)], extra)
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains(&format!("issuers[{ISSUER_A}].subject_prefix")),
                    "{bad:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn without_an_sts_no_sub_is_minted_and_two_issuers_need_no_subject_prefix() {
        // No `sts`: the broker signs no token, so there is no `sub` to keep apart. The day an
        // `sts` section is added, the same file is refused until the prefixes are there.
        let cfg = issuers_cfg(&[(ISSUER_A, ""), (ISSUER_B, "")], "").unwrap();
        assert!(cfg.sts.is_none());
        assert!(issuers_cfg(&[(ISSUER_A, ""), (ISSUER_B, "")], STS).is_err());
    }

    #[test]
    fn startup_logs_each_issuers_subject_prefix_or_that_sub_is_the_bare_id() {
        let cfg = issuers_cfg(
            &[
                (ISSUER_A, ", subject_prefix: \"dex:\""),
                (ISSUER_B, ", subject_prefix: \"google:\""),
            ],
            STS,
        )
        .unwrap();
        let logs = startup_log(&cfg);
        for (issuer, prefix) in [(ISSUER_A, "dex:"), (ISSUER_B, "google:")] {
            assert!(
                logs.lines().any(|l| l.contains(issuer)
                    && l.contains(&format!("subject_prefix={prefix}"))
                    && l.contains("sub and each of groups")
                    && l.contains("ADR-0071")
                    && l.contains("ADR-0073")),
                "{logs}"
            );
        }
        let logs = startup_log(&issuers_cfg(&[(ISSUER_A, "")], STS).unwrap());
        assert!(
            logs.lines().any(|l| l.contains(ISSUER_A)
                && l.contains("sub is the bare subject id")
                && l.contains("groups the upstream's names")),
            "{logs}"
        );
    }

    // ----- ADR-0072: what a hand-created sandbox may name ---------------------------------------------

    #[test]
    fn one_issuer_needs_no_declarative_issuers() {
        let cfg = issuers_cfg(&[(ISSUER_A, "")], "").unwrap();
        assert_eq!(cfg.declarative_issuers(), [ISSUER_A]);
        assert!(!cfg.front_door_rule_in_force(), "the one issuer, as before");
    }

    #[test]
    fn two_issuers_without_declarative_issuers_close_the_declarative_path_and_say_so() {
        let cfg = issuers_cfg(&[(ISSUER_A, ""), (ISSUER_B, "")], "").unwrap();
        assert!(cfg.declarative_issuers().is_empty(), "the default is none");
        assert!(cfg.front_door_rule_in_force());
        let logs = startup_log(&cfg);
        assert!(
            logs.lines().any(|l| l.contains("WARN")
                && l.contains("sandboxes.declarative_issuers is not set")
                && l.contains("trusts 2 issuers")),
            "{logs}"
        );
        // Declared: that issuer alone, and the rule is still in force for the other.
        let cfg = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &format!("sandboxes: {{ declarative_issuers: [\"{ISSUER_A}\"] }}\n"),
        )
        .unwrap();
        assert_eq!(cfg.declarative_issuers(), [ISSUER_A]);
        assert!(cfg.front_door_rule_in_force());
        // Both declared: nothing left for the mark to decide.
        let cfg = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &format!("sandboxes: {{ declarative_issuers: [\"{ISSUER_A}\", \"{ISSUER_B}\"] }}\n"),
        )
        .unwrap();
        assert!(!cfg.front_door_rule_in_force());
    }

    #[test]
    fn a_declarative_issuer_that_is_not_configured_refuses_to_start() {
        for bad in [
            "https://elsewhere.example.com",
            "https://dex.example.com/",
            "https://DEX.example.com",
        ] {
            let err = issuers_cfg(
                &[(ISSUER_A, "")],
                &format!("sandboxes: {{ declarative_issuers: [\"{bad}\"] }}\n"),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("sandboxes.declarative_issuers") && err.contains(bad),
                "{err}"
            );
        }
        // An empty list is a decision, not a typo.
        let cfg = issuers_cfg(
            &[(ISSUER_A, "")],
            "sandboxes: { declarative_issuers: [] }\n",
        )
        .unwrap();
        assert_eq!(cfg.declarative_issuers(), Vec::<String>::new());
        assert!(cfg.front_door_rule_in_force());
    }

    #[test]
    fn a_declarative_issuer_listed_twice_refuses_to_start() {
        let err = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &format!("sandboxes: {{ declarative_issuers: [\"{ISSUER_A}\", \"{ISSUER_A}\"] }}\n"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("sandboxes.declarative_issuers") && err.contains("listed twice"),
            "{err}"
        );
    }

    #[test]
    fn startup_logs_what_the_declarative_path_may_name() {
        let logs = startup_log(&issuers_cfg(&[(ISSUER_A, "")], "").unwrap());
        assert!(
            logs.lines().any(|l| l.contains("INFO")
                && l.contains(ISSUER_A)
                && l.contains("the only one configured")),
            "{logs}"
        );
        let logs = startup_log(
            &issuers_cfg(
                &[(ISSUER_A, "")],
                "sandboxes: { declarative_issuers: [] }\n",
            )
            .unwrap(),
        );
        assert!(
            logs.lines()
                .any(|l| l.contains("INFO") && l.contains("the declarative path is closed")),
            "{logs}"
        );
        let both = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &format!("sandboxes: {{ declarative_issuers: [\"{ISSUER_A}\", \"{ISSUER_B}\"] }}\n"),
        )
        .unwrap();
        let logs = startup_log(&both);
        assert!(
            logs.lines().any(|l| l.contains("INFO")
                && l.contains("may name these issuers and no other")
                && l.contains(ISSUER_A)
                && l.contains(ISSUER_B)),
            "{logs}"
        );
        // ADR-0113 replaces ADR-0072's warn: the start checks the list, so this is info.
        assert!(
            logs.lines().any(|l| l.contains("INFO")
                && l.contains("issuerPrefixes")
                && l.contains("does not start unless each has a prefix of its own")),
            "{logs}"
        );
        assert!(
            !logs
                .lines()
                .any(|l| l.contains("WARN") && l.contains("issuerPrefixes")),
            "{logs}"
        );
    }

    // ----- ADR-0074: a namespace's groups are read only from the issuers it names -------------------

    /// `sandboxes.namespaces` with one entry, `team-a`, whose fields after `groups` are `keys`.
    fn team_a(keys: &str) -> String {
        format!("sandboxes:\n  namespaces:\n    team-a: {{ groups: [G]{keys} }}\n")
    }

    #[test]
    fn one_issuer_needs_no_namespace_issuers_and_may_name_it() {
        for keys in [String::new(), format!(", issuers: [\"{ISSUER_A}\"]")] {
            let cfg = issuers_cfg(&[(ISSUER_A, "")], &team_a(&keys)).unwrap();
            let Namespaces::Map(m) = cfg.namespaces() else {
                panic!("a map was written");
            };
            assert_eq!(m["team-a"].issuers, [ISSUER_A], "{keys}");
            assert_eq!(m["team-a"].groups, ["G"]);
        }
    }

    #[test]
    fn two_issuers_with_a_namespace_entry_without_issuers_refuse_to_start() {
        let err = issuers_cfg(&[(ISSUER_A, ""), (ISSUER_B, "")], &team_a(""))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("sandboxes.namespaces.team-a.issuers is not set")
                && err.contains("with 2 issuers")
                && err.contains("ADR-0074"),
            "{err}"
        );
        // Listed, it starts, and the entry reads its groups from the issuer it names alone.
        let cfg = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &team_a(&format!(", issuers: [\"{ISSUER_B}\"]")),
        )
        .unwrap();
        let Namespaces::Map(m) = cfg.namespaces() else {
            panic!("a map was written");
        };
        assert_eq!(m["team-a"].issuers, [ISSUER_B]);
    }

    #[test]
    fn a_namespace_entry_with_an_empty_issuers_list_refuses_to_start() {
        for issuers in [&[(ISSUER_A, "")][..], &[(ISSUER_A, ""), (ISSUER_B, "")][..]] {
            let err = issuers_cfg(issuers, &team_a(", issuers: []"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("sandboxes.namespaces.team-a.issuers is empty"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_namespace_entry_naming_an_unknown_issuer_refuses_to_start() {
        for bad in ["https://elsewhere.example.com", "https://dex.example.com/"] {
            let err = issuers_cfg(
                &[(ISSUER_A, ""), (ISSUER_B, "")],
                &team_a(&format!(", issuers: [\"{bad}\"]")),
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("sandboxes.namespaces.team-a.issuers") && err.contains(bad),
                "{err}"
            );
        }
    }

    #[test]
    fn a_namespace_entry_naming_an_issuer_twice_refuses_to_start() {
        let err = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &team_a(&format!(", issuers: [\"{ISSUER_A}\", \"{ISSUER_A}\"]")),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("sandboxes.namespaces.team-a.issuers") && err.contains("listed twice"),
            "{err}"
        );
    }

    #[test]
    fn startup_logs_each_namespaces_groups_with_its_issuers() {
        let logs = startup_log(&issuers_cfg(&[(ISSUER_A, "")], &team_a("")).unwrap());
        assert!(
            logs.lines().any(|l| l.contains("namespace=team-a")
                && l.contains("groups=G")
                && l.contains(&format!("issuers={ISSUER_A} (the only issuer)"))),
            "{logs}"
        );
        let cfg = issuers_cfg(
            &[(ISSUER_A, ""), (ISSUER_B, "")],
            &team_a(&format!(", issuers: [\"{ISSUER_A}\", \"{ISSUER_B}\"]")),
        )
        .unwrap();
        let logs = startup_log(&cfg);
        assert!(
            logs.lines().any(|l| l.contains("namespace=team-a")
                && l.contains(&format!("issuers={ISSUER_A}, {ISSUER_B}"))
                && !l.contains("the only issuer")),
            "{logs}"
        );
    }
}
