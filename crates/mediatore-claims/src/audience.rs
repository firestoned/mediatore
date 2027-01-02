// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The audience catalog (ADR-0055 decisions 2 to 4): the definitions notaio signed as audience
//! bundles, after [`mediatore_policy::admit_audience`] verified them and moved their floor, checked
//! again here and held as one immutable snapshot that every reader resolves against.
//!
//! The kind of an audience is never read from the bundle: an audience in the platform namespace is
//! a platform audience, anywhere else a team audience, usable only from its own namespace. A
//! collision (a team audience with a platform audience's name, two audiences one namespace can see
//! on one endpoint) is refused when it is resolved, from the namespaces that see both and only
//! there, so the outcome does not depend on which bundle was read first and one team cannot take a
//! platform audience away from another.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use futures::StreamExt as _;
use jiff::Timestamp;
use k8s_openapi::api::core::v1::ConfigMap;
use kube::runtime::WatchStreamExt as _;
use kube::runtime::watcher::{self, Event};
use kube::{Api, Client, ResourceExt};
use mediatore_policy::types::{
    AudienceDefinition, AudienceRole, Backend, CredentialFormat, CredentialSource, Placement,
};
use mediatore_policy::{AudienceBundlePayload, Envelope, Refusal, Trust, admit_audience};
use mediatore_proto::{Endpoint, EndpointRule};
use mediatore_store::ClaimStore;

/// The `ConfigMap` key notaio writes an audience bundle under (notaio ADR-0020 decision 10).
pub const AUDIENCE_KEY: &str = "audience.dsse.json";
/// Between sweeps of expired definitions out of the catalog.
const SWEEP_EVERY: Duration = Duration::from_secs(60);

/// Header names an audience may never set: they frame the request or belong to the proxy. The
/// same list as notaio's `L026` (`sandboxpolicy-core`'s `RESERVED_HEADERS`).
pub const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
];

/// Platform or team, derived from the namespace the definition lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudienceKind {
    /// In the platform namespace: visible from every namespace.
    Platform,
    /// Anywhere else: visible from its own namespace only.
    Team,
}

impl AudienceKind {
    /// For logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Team => "team",
        }
    }
}

/// One admitted definition, with what the broker parsed out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audience {
    /// The namespace it lives in.
    pub namespace: String,
    /// Its name, the audience a claim asks for.
    pub name: String,
    /// The `SandboxAudience`'s incarnation.
    pub uid: String,
    /// The bundle version it was admitted at.
    pub version: u64,
    /// The bundle's `notAfter`: past it the definition is gone.
    pub not_after: Timestamp,
    /// Platform or team.
    pub kind: AudienceKind,
    /// The definition as signed.
    pub definition: AudienceDefinition,
    /// The definition's endpoints, parsed and lowercased.
    pub endpoints: Vec<Endpoint>,
    /// The definition's rules, the widest any grant may be. Empty means every method and path.
    pub rules: Vec<EndpointRule>,
    /// The SHA-256 of the CA bundle `caRef` names, as signed beside the content (notaio ADR-0027,
    /// ADR-0084 decision 2). `None` with a `caRef`: the CA is not attested and the audience has
    /// no route.
    pub ca_sha256: Option<String>,
    /// The signed tripwire mark (notaio ADR-0029, mediatore ADR-0069 decision 6 as amended):
    /// `true` for `traps: {body: skip}`, and the proxy then matches bait in the headers, path
    /// and query of this audience's requests, never the body. `false` when the bundle carries
    /// no mark.
    pub skips_body: bool,
}

/// Why a verified definition was not taken into the catalog (ADR-0055 decision 4). The code is
/// notaio's lint code where there is one, so a refusal here reads against `notaio lint`.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum Inadmissible {
    /// A team audience with a backend that acts with the platform's keys.
    #[error("a team audience's backend is secret or none")]
    TeamBackend,
    /// A team audience whose credential is in `OpenBao`: the broker would read a path a team chose.
    #[error("a team audience's credential is a Secret in its own namespace, never OpenBao")]
    TeamOpenBao,
    /// A `secret` backend with nowhere to read the credential from.
    #[error("the secret backend needs a credential source")]
    NoSource,
    /// A header that is not a lowercase token or is reserved.
    #[error("header {0:?} is not a lowercase token, or is reserved")]
    Header(String),
    /// An extra header whose value is empty, not printable ASCII, or edged with whitespace
    /// (notaio ADR-0020 as amended, L026). Names the header, never the value.
    #[error(
        "the value of extra header {0:?} is empty, not printable ASCII, or edged with whitespace"
    )]
    HeaderValue(String),
    /// An endpoint that is not an exact DNS `host:port`.
    #[error("endpoint {0:?} is not an exact DNS host:port")]
    Endpoint(String),
    /// A team audience's endpoint whose host is a cluster-internal name: a single label,
    /// `localhost`, or under `.localhost`, `.svc` or `.cluster.local`. Admitted only where the
    /// platform allows it (`policy.audience_definitions.team_internal_endpoints`).
    #[error("endpoint {0:?} is a cluster-internal name, which a team audience may not name")]
    InternalEndpoint(String),
    /// A rule the proxy cannot match.
    #[error("rule {{ method: {method:?}, path: {path:?} }}: {why}")]
    Rule {
        /// The rule's method.
        method: String,
        /// The rule's path glob.
        path: String,
        /// Why it was refused.
        why: String,
    },
    /// A zero `maxTtlSeconds`.
    #[error("maxTtlSeconds is zero")]
    NoTtl,
    /// Something this broker cannot serve yet; refused rather than served without it.
    #[error("{0} is not served by this broker yet")]
    NotBuilt(&'static str),
    /// A signed CA digest that is malformed or names no `caRef` (notaio's `L038`, ADR-0084
    /// decision 2).
    #[error("the CA digest (caSha256) {0}")]
    CaDigest(&'static str),
    /// A registry audience (`role: registry`, notaio ADR-0022) that names no endpoint, has no rules
    /// or has a rule other than `GET` or `HEAD` under `/v2/` (notaio's `L037`, mediatore ADR-0063
    /// decision 2): a registry is pulled from, never written to.
    #[error("a registry audience {0}")]
    Registry(String),
    /// A registry audience marked `traps: {body: skip}` (notaio's `L039`): a registry carries no
    /// conversation, so nothing excuses its bodies from the tripwire matcher.
    #[error("a registry audience is marked traps.body: skip")]
    TrapsOnRegistry,
}

impl Inadmissible {
    /// A stable name for logs.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::TeamBackend => "L022",
            Self::TeamOpenBao => "L023",
            Self::Header(_) | Self::HeaderValue(_) => "L026",
            Self::Endpoint(_) | Self::InternalEndpoint(_) | Self::Rule { .. } => "L017",
            Self::NoSource => "NoSource",
            Self::NoTtl => "NoTtl",
            Self::NotBuilt(_) => "NotBuilt",
            Self::Registry(_) => "L037",
            Self::CaDigest(_) => "L038",
            Self::TrapsOnRegistry => "L039",
        }
    }
}

fn header_ok(h: &str) -> bool {
    const TCHAR_SYMBOLS: &[u8] = b"!#$%&'*+-.^_`|~";
    !h.is_empty()
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || TCHAR_SYMBOLS.contains(&b))
        && !RESERVED_HEADERS.contains(&h)
}

/// notaio's L026 for a value: non-empty, printable ASCII with inner spaces and tabs only, nothing
/// that could end the header line (no CR, no LF, no other control character).
fn header_value_ok(v: &str) -> bool {
    let edge = |c: char| c == ' ' || c == '\t';
    !v.is_empty()
        && !v.starts_with(edge)
        && !v.ends_with(edge)
        && v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

fn endpoint(s: &str) -> Result<Endpoint, Inadmissible> {
    let refuse = || Inadmissible::Endpoint(s.to_owned());
    let mut e = s.parse::<Endpoint>().map_err(|_| refuse())?;
    if e.host.contains('*') || e.host.parse::<std::net::IpAddr>().is_ok() {
        return Err(refuse());
    }
    e.host = e.host.to_ascii_lowercase();
    Ok(e)
}

/// A host a cluster's resolver answers for and a public one does not: a single label (a
/// search domain completes it), `localhost`, or a name under `.localhost`, `.svc` or
/// `.cluster.local`. `host` is lowercase already; a trailing dot is ignored.
fn cluster_internal(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host);
    !h.contains('.')
        || h == "localhost"
        || [".localhost", ".svc", ".cluster.local"]
            .iter()
            .any(|suffix| h.ends_with(suffix))
}

fn rule(r: &mediatore_policy::types::EndpointRule) -> Result<EndpointRule, Inadmissible> {
    let refuse = |why: String| Inadmissible::Rule {
        method: r.method.clone(),
        path: r.path.clone(),
        why,
    };
    let method_ok = r.method == "*"
        || (!r.method.is_empty() && r.method.chars().all(|c| c.is_ascii_alphabetic()));
    if !method_ok || !r.path.starts_with('/') {
        return Err(refuse(
            "needs an HTTP method or `*` and an absolute path glob".into(),
        ));
    }
    // The enforcement points refuse such a request path before any rule (`path_is_canonical`),
    // so a rule spelled that way matches nothing and would only mislead a coverage check.
    if !mediatore_proto::path_is_canonical(&r.path) {
        return Err(refuse(
            "a dot segment, an empty segment or an encoded separator, which no admitted request has"
                .into(),
        ));
    }
    let out = EndpointRule {
        method: r.method.clone(),
        path: r.path.clone(),
    };
    out.validate().map_err(refuse)?;
    Ok(out)
}

/// Check a verified payload again, as ADR-0055 decision 4 has it: the consumer does not trust that
/// the producer was right. `payload` must come from [`mediatore_policy::admit_audience`], which
/// has already refused one read from another namespace than its own.
///
/// # Errors
/// The first rule the definition breaks.
pub fn audience_of(
    payload: &AudienceBundlePayload,
    platform_namespace: &str,
) -> Result<Audience, Inadmissible> {
    audience_of_with(payload, platform_namespace, false)
}

/// [`audience_of`], with `team_internal_endpoints` saying whether a team audience may name a
/// cluster-internal host ([`Inadmissible::InternalEndpoint`]): `false` unless the operator set
/// `policy.audience_definitions.team_internal_endpoints`. A platform audience is the operator's
/// and is never refused on that account.
///
/// # Errors
/// The first rule the definition breaks.
pub fn audience_of_with(
    payload: &AudienceBundlePayload,
    platform_namespace: &str,
    team_internal_endpoints: bool,
) -> Result<Audience, Inadmissible> {
    let content = &payload.content;
    let d = &content.definition;
    let kind = if content.audience.namespace == platform_namespace {
        AudienceKind::Platform
    } else {
        AudienceKind::Team
    };
    if kind == AudienceKind::Team {
        if !matches!(d.credential.backend, Backend::Secret | Backend::None) {
            return Err(Inadmissible::TeamBackend);
        }
        if matches!(d.credential.source, Some(CredentialSource::Openbao(_))) {
            return Err(Inadmissible::TeamOpenBao);
        }
    }
    if d.credential.backend == Backend::Secret && d.credential.source.is_none() {
        return Err(Inadmissible::NoSource);
    }
    let headers = d
        .credential
        .header
        .iter()
        .chain(d.credential.extra_headers.iter().map(|h| &h.name));
    for h in headers {
        if !header_ok(h) {
            return Err(Inadmissible::Header(h.clone()));
        }
    }
    if let Some(h) = d
        .credential
        .extra_headers
        .iter()
        .find(|h| !header_value_ok(&h.value))
    {
        return Err(Inadmissible::HeaderValue(h.name.clone()));
    }
    if d.max_ttl_seconds == 0 {
        return Err(Inadmissible::NoTtl);
    }
    // ADR-0084 decisions 2 and 5. A `caRef` without a digest is admitted and never routed.
    match (&d.ca_ref, payload.ca_sha256.as_deref()) {
        (None, Some(_)) => return Err(Inadmissible::CaDigest("names no CA reference (caRef)")),
        (Some(_), _) if d.credential.placement == Placement::Gateway => {
            return Err(Inadmissible::NotBuilt(
                "a CA reference (caRef) with gateway placement",
            ));
        }
        (_, Some(h)) if mediatore_policy::ca_sha256_problem(h).is_some() => {
            return Err(Inadmissible::CaDigest(
                "is not 64 lowercase hexadecimal characters",
            ));
        }
        _ => {}
    }
    // ADR-0089 decision 3: the gateway's Envoy originates a gateway-placed audience's upstream
    // TLS and keeps a classical fallback, so a signed `hybrid-only` there is never served (the
    // file refuses the pair at start, ADR-0087 decision 4).
    if d.key_exchange.is_hybrid_only() && d.credential.placement == Placement::Gateway {
        return Err(Inadmissible::NotBuilt(
            "key_exchange: hybrid-only with gateway placement",
        ));
    }
    if d.credential.backend == Backend::Secret && d.credential.format == CredentialFormat::Basic {
        return Err(Inadmissible::NotBuilt(
            "an operator-held credential in basic format",
        ));
    }
    let mut endpoints = d
        .endpoints
        .iter()
        .map(|e| endpoint(e))
        .collect::<Result<Vec<_>, _>>()?;
    if kind == AudienceKind::Team
        && !team_internal_endpoints
        && let Some(i) = endpoints.iter().position(|e| cluster_internal(&e.host))
    {
        return Err(Inadmissible::InternalEndpoint(d.endpoints[i].clone()));
    }
    endpoints.sort();
    endpoints.dedup();
    let rules = d.rules.iter().map(rule).collect::<Result<Vec<_>, _>>()?;
    if d.role == AudienceRole::Registry {
        registry_reads_only(&endpoints, &rules)?;
        if payload.traps.skips_body() {
            return Err(Inadmissible::TrapsOnRegistry);
        }
    }
    Ok(Audience {
        namespace: content.audience.namespace.clone(),
        name: content.audience.name.clone(),
        uid: content.audience.uid.clone(),
        version: payload.meta.version,
        not_after: payload.meta.not_after,
        kind,
        definition: d.clone(),
        endpoints,
        rules,
        ca_sha256: payload.ca_sha256.clone(),
        skips_body: payload.traps.skips_body(),
    })
}

/// notaio's `L037`, checked again on read (ADR-0055 decision 4): a registry audience names at least
/// one registry, and has rules, every one `GET` or `HEAD` under `/v2/`. Stricter than the file's
/// check (ADR-0063 decision 2), which allows an empty list: a bundle is never wider than notaio lets
/// it be.
fn registry_reads_only(endpoints: &[Endpoint], rules: &[EndpointRule]) -> Result<(), Inadmissible> {
    if endpoints.is_empty() {
        return Err(Inadmissible::Registry("names no endpoint".into()));
    }
    if rules.is_empty() {
        return Err(Inadmissible::Registry(
            "has no rules, which would admit every method and path".into(),
        ));
    }
    if let Some(r) = rules.iter().find(|r| {
        let method = r.method.to_ascii_uppercase();
        !((method == "GET" || method == "HEAD") && r.path.starts_with("/v2/"))
    }) {
        return Err(Inadmissible::Registry(format!(
            "admits only GET and HEAD under /v2/, got {} {}",
            r.method, r.path
        )));
    }
    Ok(())
}

impl Audience {
    /// Whether the definition is of `role: registry` (notaio ADR-0022): an image registry the
    /// claim's image is pulled from, its routes the puller's alone (mediatore ADR-0063 decision 5).
    #[must_use]
    pub fn is_registry(&self) -> bool {
        self.definition.role == AudienceRole::Registry
    }

    /// The registries a registry audience serves, by the name an image reference on them carries
    /// (the host, with the port only when it is not 443), as the file's `role: registry` audience
    /// serves its `egress` (ADR-0063 decision 2). Empty for an API audience.
    #[must_use]
    pub fn registries(&self) -> std::collections::BTreeSet<String> {
        if !self.is_registry() {
            return std::collections::BTreeSet::new();
        }
        self.endpoints
            .iter()
            .map(mediatore_proto::image::registry_name)
            .collect()
    }
}

/// Why a name does not resolve from a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// No live definition visible from the namespace. The caller says `unknown_audience` and
    /// nothing about other namespaces.
    Unknown,
    /// A team audience in the namespace has a platform audience's name.
    Shadowed {
        /// The team audience's namespace.
        team: String,
        /// The platform namespace.
        platform: String,
    },
    /// Another audience visible from the namespace is on one of its endpoints.
    SharedEndpoint {
        /// The endpoint both declare.
        endpoint: String,
        /// The other audience, `<namespace>/<name>`.
        other: String,
    },
}

/// `(namespace, name)`.
type Key = (String, String);

/// One snapshot of every admitted definition. Immutable: a change builds the next snapshot, and a
/// reader holds the one it took for the length of its request.
#[derive(Debug, Clone, Default)]
pub struct AudienceCatalog {
    platform_namespace: String,
    audiences: BTreeMap<Key, Arc<Audience>>,
}

impl AudienceCatalog {
    /// An empty catalog whose platform audiences live in `platform_namespace`.
    #[must_use]
    pub fn new(platform_namespace: impl Into<String>) -> Self {
        Self {
            platform_namespace: platform_namespace.into(),
            audiences: BTreeMap::new(),
        }
    }

    /// The platform namespace.
    #[must_use]
    pub fn platform_namespace(&self) -> &str {
        &self.platform_namespace
    }

    /// The next snapshot, with `a` added or in place of the one it replaces.
    #[must_use]
    pub fn with(&self, a: Audience) -> Self {
        let mut next = self.clone();
        next.audiences
            .insert((a.namespace.clone(), a.name.clone()), Arc::new(a));
        next
    }

    /// The next snapshot, without `namespace`/`name`, and whether it was held.
    #[must_use]
    pub fn without(&self, namespace: &str, name: &str) -> (Self, bool) {
        let mut next = self.clone();
        let held = next
            .audiences
            .remove(&(namespace.to_owned(), name.to_owned()))
            .is_some();
        (next, held)
    }

    /// The next snapshot with the audiences of `namespaces` alone.
    #[must_use]
    fn within(&self, namespaces: &[String]) -> Self {
        let mut next = self.clone();
        next.audiences.retain(|k, _| namespaces.contains(&k.0));
        next
    }

    /// The next snapshot without the definitions expired at `now`, and their keys.
    #[must_use]
    pub fn swept(&self, now: Timestamp) -> (Self, Vec<Key>) {
        let mut next = self.clone();
        let mut gone = Vec::new();
        next.audiences.retain(|k, a| {
            let live = a.not_after > now;
            if !live {
                gone.push(k.clone());
            }
            live
        });
        (next, gone)
    }

    /// How many definitions the snapshot holds, expired ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.audiences.len()
    }

    /// No definitions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.audiences.is_empty()
    }

    fn live(&self, namespace: &str, name: &str, now: Timestamp) -> Option<&Arc<Audience>> {
        self.audiences
            .get(&(namespace.to_owned(), name.to_owned()))
            .filter(|a| a.not_after > now)
    }

    /// Every live definition, in every namespace.
    pub fn all_live(&self, now: Timestamp) -> impl Iterator<Item = &Arc<Audience>> + '_ {
        self.audiences.values().filter(move |a| a.not_after > now)
    }

    /// The live definitions a claim in `namespace` can see: every platform audience and the team
    /// audiences of `namespace`.
    pub fn visible_from<'a>(
        &'a self,
        namespace: &'a str,
        now: Timestamp,
    ) -> impl Iterator<Item = &'a Arc<Audience>> + 'a {
        self.audiences.values().filter(move |a| {
            a.not_after > now
                && (a.namespace == self.platform_namespace || a.namespace == namespace)
        })
    }

    /// The live definitions that resolve from `namespace`: each [`Self::visible_from`] it whose name
    /// resolves to that very definition, so a collision serves neither side.
    pub fn served_from<'a>(
        &'a self,
        namespace: &'a str,
        now: Timestamp,
    ) -> impl Iterator<Item = &'a Arc<Audience>> + 'a {
        self.visible_from(namespace, now).filter(move |a| {
            self.resolve(namespace, &a.name, now)
                .is_ok_and(|r| Arc::ptr_eq(r, a))
        })
    }

    /// Per audience of `role: registry` a claim in `namespace` can name, the registries it serves
    /// (ADR-0063 decision 2, from notaio ADR-0022's marker): the catalog's answer to what the file's
    /// `role: registry` audiences answer under `config`.
    #[must_use]
    pub fn registry_audiences(
        &self,
        namespace: &str,
        now: Timestamp,
    ) -> BTreeMap<String, std::collections::BTreeSet<String>> {
        self.served_from(namespace, now)
            .filter(|a| a.is_registry())
            .map(|a| (a.name.clone(), a.registries()))
            .collect()
    }

    /// The registries a claim in `namespace` reaches through a gateway-placed registry audience
    /// (ADR-0043 decision 1), each with that audience: a sandbox whose image is on one must name it.
    #[must_use]
    pub fn placed_registries(&self, namespace: &str, now: Timestamp) -> BTreeMap<String, String> {
        self.served_from(namespace, now)
            .filter(|a| a.is_registry() && a.definition.credential.placement == Placement::Gateway)
            .flat_map(|a| a.registries().into_iter().map(|r| (r, a.name.clone())))
            .collect()
    }

    /// The definition of `name` for a claim whose record lives in `namespace` (ADR-0055 decisions 2
    /// and 3): the team audience of that namespace or the platform audience of that name, never
    /// both, never another namespace's team audience, and never one sharing an endpoint with
    /// another audience the namespace can see.
    ///
    /// # Errors
    /// [`Unresolved`]: unknown from here, or a collision seen from here.
    pub fn resolve(
        &self,
        namespace: &str,
        name: &str,
        now: Timestamp,
    ) -> Result<&Arc<Audience>, Unresolved> {
        let platform = self.live(&self.platform_namespace, name, now);
        let team = if namespace == self.platform_namespace {
            None
        } else {
            self.live(namespace, name, now)
        };
        let found = match (team, platform) {
            (Some(_), Some(_)) => {
                return Err(Unresolved::Shadowed {
                    team: namespace.to_owned(),
                    platform: self.platform_namespace.clone(),
                });
            }
            (Some(a), None) | (None, Some(a)) => a,
            (None, None) => return Err(Unresolved::Unknown),
        };
        for other in self.visible_from(namespace, now) {
            if Arc::ptr_eq(other, found) {
                continue;
            }
            if let Some(e) = found.endpoints.iter().find(|e| other.endpoints.contains(e)) {
                return Err(Unresolved::SharedEndpoint {
                    endpoint: e.to_string(),
                    other: format!("{}/{}", other.namespace, other.name),
                });
            }
        }
        Ok(found)
    }
}

/// The shape of a definition the file and a bundle can both say, for the shadow comparison
/// (ADR-0055 decision 8). Names and values a log may carry, never a credential or a reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shape {
    /// `api` or `registry` (ADR-0063 decision 2, notaio ADR-0022).
    pub role: &'static str,
    /// `sts`, `secret`, `delegated`, `entra-obo` or `none`.
    pub backend: &'static str,
    /// `gateway` or `proxy`.
    pub placement: &'static str,
    /// `bearer` or `basic`.
    pub format: &'static str,
    /// The header the credential is placed in, lowercase.
    pub header: String,
    /// The names of the further headers, sorted.
    pub extra_headers: Vec<String>,
    /// `host:port`, lowercase, sorted, deduplicated.
    pub endpoints: Vec<String>,
    /// `METHOD path`, sorted, deduplicated.
    pub rules: Vec<String>,
    /// The longest token lifetime, in seconds.
    pub max_ttl: i64,
    /// The CA the proxy pins the endpoints to (ADR-0084 decision 7): `None` for the Mozilla roots,
    /// otherwise the SHA-256 of the exact CA bytes (the file's `ca_file`, a bundle's signed
    /// `caSha256`), or [`CA_NOT_ATTESTED`] for a `caRef` signed without a digest.
    pub ca: Option<String>,
    /// `skip` when the proxy does not match tripwire bait in the request bodies (ADR-0069
    /// decision 6: the file's `traps_body`, a bundle's signed `traps.body`), otherwise `match`.
    pub traps_body: &'static str,
    /// `hybrid-only` when the proxy offers X25519MLKEM768 alone to the endpoints (the file's
    /// `key_exchange`, a bundle's signed `keyExchange`, ADR-0089 decision 7), otherwise
    /// `hybrid-first`.
    pub key_exchange: &'static str,
}

/// The shadow comparison's `ca` for a bundle `caRef` with no signed digest: never equal to a
/// file's, so the comparison says it differs.
pub const CA_NOT_ATTESTED: &str = "not attested";

impl Shape {
    /// A shape from its parts, normalized as [`shape_of`] normalizes a definition's.
    #[must_use]
    #[allow(clippy::too_many_arguments)] // one argument per compared field, each named at the call
    pub fn new(
        role: &'static str,
        backend: &'static str,
        placement: &'static str,
        format: &'static str,
        header: &str,
        extra_headers: impl IntoIterator<Item = String>,
        endpoints: impl IntoIterator<Item = String>,
        rules: impl IntoIterator<Item = (String, String)>,
        max_ttl: i64,
    ) -> Self {
        let sorted = |it: Vec<String>| {
            let mut v = it;
            v.sort();
            v.dedup();
            v
        };
        Self {
            role,
            backend,
            placement,
            format,
            header: header.to_ascii_lowercase(),
            extra_headers: sorted(
                extra_headers
                    .into_iter()
                    .map(|h| h.to_ascii_lowercase())
                    .collect(),
            ),
            endpoints: sorted(
                endpoints
                    .into_iter()
                    .map(|e| e.to_ascii_lowercase())
                    .collect(),
            ),
            rules: sorted(
                rules
                    .into_iter()
                    .map(|(m, p)| format!("{} {p}", m.to_ascii_uppercase()))
                    .collect(),
            ),
            max_ttl,
            ca: None,
            traps_body: "match",
            key_exchange: "hybrid-first",
        }
    }

    /// The same shape with request bodies left out of the tripwire matcher when `skip` (see
    /// [`Shape::traps_body`]).
    #[must_use]
    pub fn with_traps_body_skip(mut self, skip: bool) -> Self {
        self.traps_body = if skip { "skip" } else { "match" };
        self
    }

    /// The same shape with the proxy offering X25519MLKEM768 alone when `hybrid_only` (see
    /// [`Shape::key_exchange`]).
    #[must_use]
    pub fn with_hybrid_only(mut self, hybrid_only: bool) -> Self {
        self.key_exchange = if hybrid_only {
            "hybrid-only"
        } else {
            "hybrid-first"
        };
        self
    }

    /// The same shape pinned to `ca` (see [`Shape::ca`]).
    #[must_use]
    pub fn with_ca(mut self, ca: Option<String>) -> Self {
        self.ca = ca;
        self
    }
}

/// The name a backend has in the configuration and in logs.
#[must_use]
pub const fn backend_name(b: Backend) -> &'static str {
    match b {
        Backend::Sts => "sts",
        Backend::Secret => "secret",
        Backend::Delegated => "delegated",
        Backend::EntraObo => "entra-obo",
        Backend::None => "none",
    }
}

/// The shape of a signed definition.
#[must_use]
pub fn shape_of(d: &AudienceDefinition) -> Shape {
    Shape::new(
        match d.role {
            AudienceRole::Api => "api",
            AudienceRole::Registry => "registry",
        },
        backend_name(d.credential.backend),
        match d.credential.placement {
            Placement::Gateway => "gateway",
            Placement::Proxy => "proxy",
        },
        match d.credential.format {
            CredentialFormat::Bearer => "bearer",
            CredentialFormat::Basic => "basic",
        },
        d.credential.header.as_deref().unwrap_or("authorization"),
        d.credential.extra_headers.iter().map(|h| h.name.clone()),
        d.endpoints.iter().cloned(),
        d.rules.iter().map(|r| (r.method.clone(), r.path.clone())),
        i64::from(d.max_ttl_seconds),
    )
    .with_hybrid_only(d.key_exchange.is_hybrid_only())
}

/// The shape of an admitted audience: its definition's, with the CA its bundle pins.
#[must_use]
pub fn shape_of_audience(a: &Audience) -> Shape {
    let ca = a.definition.ca_ref.as_ref().map(|_| {
        a.ca_sha256
            .clone()
            .unwrap_or_else(|| CA_NOT_ATTESTED.to_owned())
    });
    shape_of(&a.definition)
        .with_ca(ca)
        .with_traps_body_skip(a.skips_body)
}

/// The fields in which `file` and `bundle` differ, in a fixed order.
#[must_use]
pub fn differences(file: &Shape, bundle: &Shape) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut check = |name, same: bool| {
        if !same {
            out.push(name);
        }
    };
    check("role", file.role == bundle.role);
    check("backend", file.backend == bundle.backend);
    check("placement", file.placement == bundle.placement);
    check("format", file.format == bundle.format);
    check("header", file.header == bundle.header);
    check("extra_headers", file.extra_headers == bundle.extra_headers);
    check("endpoints", file.endpoints == bundle.endpoints);
    check("rules", file.rules == bundle.rules);
    check("max_ttl", file.max_ttl == bundle.max_ttl);
    check("ca", file.ca == bundle.ca);
    check("traps_body", file.traps_body == bundle.traps_body);
    check("key_exchange", file.key_exchange == bundle.key_exchange);
    out
}

fn compared(file: &Shape, bundle: &Shape) -> String {
    let diff = differences(file, bundle);
    if diff.is_empty() {
        "matches the file".to_owned()
    } else {
        format!("differs from the file in: {}", diff.join(", "))
    }
}

/// The shadow comparison (ADR-0055 decision 8): for each audience of the file (by name) and each
/// live definition, one verdict. A file audience is compared with the platform definition of its
/// name; a team definition is compared with the file audience of its name if there is one, and
/// otherwise reported as one that would appear. Keys are the file's names for platform audiences
/// and `<namespace>/<name>` for team audiences.
#[must_use]
pub fn shadow_report(
    catalog: &AudienceCatalog,
    file: &BTreeMap<String, Shape>,
    now: Timestamp,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, shape) in file {
        let verdict = match catalog.live(catalog.platform_namespace(), name, now) {
            Some(a) => compared(shape, &shape_of_audience(a)),
            None => "in the file, no platform definition".to_owned(),
        };
        out.insert(name.clone(), verdict);
    }
    for a in catalog.audiences.values().filter(|a| a.not_after > now) {
        match a.kind {
            AudienceKind::Platform => {
                if !file.contains_key(&a.name) {
                    out.insert(
                        a.name.clone(),
                        "would appear: a platform audience not in the file".to_owned(),
                    );
                }
            }
            AudienceKind::Team => {
                let verdict = match file.get(&a.name) {
                    Some(shape) => format!(
                        "a team audience of {}: {}",
                        a.namespace,
                        compared(shape, &shape_of_audience(a))
                    ),
                    None => format!("would appear: a team audience of {}", a.namespace),
                };
                out.insert(format!("{}/{}", a.namespace, a.name), verdict);
            }
        }
    }
    out
}

/// The catalog every reader takes its snapshot from, and which namespaces have been listed.
#[derive(Debug)]
pub struct LiveCatalog {
    current: RwLock<Arc<AudienceCatalog>>,
    /// Bumped on every swap, for the credential refresh to read a new audience at once.
    changed: tokio::sync::watch::Sender<u64>,
    synced: RwLock<HashSet<String>>,
    namespaces: RwLock<Vec<String>>,
    /// The teams whose namespaces are read beside the platform's (ADR-0121).
    teams: Option<Arc<crate::teams::LiveTeams>>,
}

impl LiveCatalog {
    /// An empty catalog over `namespaces`, platform audiences in `platform_namespace`.
    #[must_use]
    pub fn new(platform_namespace: String, namespaces: Vec<String>) -> Self {
        Self {
            current: RwLock::new(Arc::new(AudienceCatalog::new(platform_namespace))),
            changed: tokio::sync::watch::Sender::new(0),
            synced: RwLock::new(HashSet::new()),
            namespaces: RwLock::new(namespaces),
            teams: None,
        }
    }

    /// The current snapshot: take it once per request and resolve against it.
    #[must_use]
    pub fn snapshot(&self) -> Arc<AudienceCatalog> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The namespaces read, in the order listed.
    #[must_use]
    pub fn namespaces(&self) -> Vec<String> {
        self.namespaces
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The namespaces to read now: the platform's and the teams', when they are read live.
    fn wanted(&self) -> Vec<String> {
        let Some(teams) = &self.teams else {
            return self.namespaces();
        };
        let mut now = vec![self.snapshot().platform_namespace().to_owned()];
        for ns in teams.snapshot().read_namespaces() {
            if !now.contains(&ns) {
                now.push(ns);
            }
        }
        now
    }

    /// Read `now` from here on. The audiences of a namespace that left are withdrawn, and it
    /// is unread again.
    fn set_namespaces(&self, now: &[String]) {
        *self
            .namespaces
            .write()
            .unwrap_or_else(PoisonError::into_inner) = now.to_vec();
        self.synced
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|n| now.contains(n));
        self.update(|c| (c.within(now), ()));
    }

    /// Whether `namespace`'s first list completed.
    #[must_use]
    pub fn synced(&self, namespace: &str) -> bool {
        self.synced
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(namespace)
    }

    /// Whether every namespace read has completed its first list: until then an audience with no
    /// definition may simply not have been read.
    #[must_use]
    pub fn all_synced(&self) -> bool {
        let listed = self.synced.read().unwrap_or_else(PoisonError::into_inner);
        self.namespaces().iter().all(|n| listed.contains(n))
    }

    /// Whether a claim in `namespace` can be answered: the platform namespace and `namespace`
    /// have completed their first list, so an audience missing from the snapshot is missing, not
    /// unread. A namespace audiences are not read in holds none and is not waited for, unless
    /// it is a team's, which is about to be read, or the teams are not listed yet.
    #[must_use]
    pub fn ready_for(&self, namespace: &str) -> bool {
        let platform = self.snapshot().platform_namespace().to_owned();
        [platform.as_str(), namespace]
            .iter()
            .all(|n| self.synced(n) || !self.to_be_read(n))
    }

    fn to_be_read(&self, namespace: &str) -> bool {
        self.namespaces().iter().any(|w| w == namespace)
            || self.teams.as_ref().is_some_and(|t| {
                let now = t.snapshot();
                !now.listed() || now.get(namespace).is_some()
            })
    }

    /// Swap in the next snapshot, built from the current one.
    fn update<T>(&self, f: impl FnOnce(&AudienceCatalog) -> (AudienceCatalog, T)) -> T {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        let (next, out) = f(&current);
        *current = Arc::new(next);
        drop(current);
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        out
    }

    /// Told of every swap.
    #[must_use]
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    fn mark_synced(&self, namespace: &str) {
        self.synced
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(namespace.to_owned());
    }
}

/// What became of one `ConfigMap` delivery.
#[derive(Debug, PartialEq, Eq)]
pub enum AudienceOutcome {
    /// Verified, the floor written, checked, in the next snapshot.
    Admitted {
        /// `<namespace>/<name>`.
        audience: String,
        /// Platform or team.
        kind: AudienceKind,
        /// The bundle's version.
        version: u64,
    },
    /// Not verified or decided against: the catalog and the floor are as they were.
    Refused {
        /// notaio's error name, or `mediatore-policy`'s.
        code: &'static str,
    },
    /// Verified, but the broker does not take the definition (decision 4): any definition held
    /// for the audience is withdrawn, since notaio has moved past it.
    Withdrawn {
        /// The rule broken.
        code: &'static str,
    },
    /// Not an audience bundle the broker reads.
    Ignored(&'static str),
}

/// The audience reflector (ADR-0055 decision 1): the trusted keys, the store the floor lives in,
/// the namespaces read and the live catalog it fills. Every replica runs it, outside the Lease.
pub struct AudienceReflector {
    store: Arc<dyn ClaimStore>,
    trust: Trust,
    live: Arc<LiveCatalog>,
    /// `(namespace, configmap)` to the audience it carries, for a delete or a relist.
    configmaps: Mutex<HashMap<(String, String), String>>,
    /// The file's audiences, under `shadow`; each verdict logged when it changes.
    shadow: Option<BTreeMap<String, Shape>>,
    reported: Mutex<BTreeMap<String, String>>,
    /// A team audience may name a cluster-internal host ([`audience_of_with`]); `false` unless
    /// the operator set `policy.audience_definitions.team_internal_endpoints`.
    team_internal_endpoints: bool,
}

impl AudienceReflector {
    /// A reflector over `namespaces` (the platform namespace and every sandbox namespace),
    /// trusting `trust`'s keys under its signature requirement (ADR-0085). Keys alone are
    /// trusted under `any`, and only where the caller writes `.into()`.
    #[must_use]
    pub fn new(
        store: Arc<dyn ClaimStore>,
        trust: Trust,
        platform_namespace: String,
        namespaces: Vec<String>,
    ) -> Self {
        Self {
            store,
            trust,
            live: Arc::new(LiveCatalog::new(platform_namespace, namespaces)),
            configmaps: Mutex::new(HashMap::new()),
            shadow: None,
            reported: Mutex::new(BTreeMap::new()),
            team_internal_endpoints: false,
        }
    }

    /// Let a team audience name a cluster-internal host (`.svc`, `.cluster.local`, a single
    /// label, `localhost`): `policy.audience_definitions.team_internal_endpoints`.
    #[must_use]
    pub const fn with_team_internal_endpoints(mut self, allowed: bool) -> Self {
        self.team_internal_endpoints = allowed;
        self
    }

    /// Read the teams' namespaces beside the platform's, as they come and go (ADR-0121), in
    /// place of the fixed list. Before [`Self::live`] is handed out.
    ///
    /// # Panics
    /// The catalog was already shared.
    #[must_use]
    pub fn with_teams(mut self, teams: Option<Arc<crate::teams::LiveTeams>>) -> Self {
        Arc::get_mut(&mut self.live)
            .expect("the catalog is not shared yet")
            .teams = teams;
        self
    }

    /// Compare every change with the file's audiences and log the verdicts (`shadow`).
    #[must_use]
    pub fn with_shadow(mut self, file: BTreeMap<String, Shape>) -> Self {
        self.shadow = Some(file);
        self
    }

    /// The live catalog the readers take snapshots from.
    #[must_use]
    pub fn live(&self) -> Arc<LiveCatalog> {
        self.live.clone()
    }

    fn platform(&self) -> String {
        self.live.snapshot().platform_namespace().to_owned()
    }

    /// A `ConfigMap` seen (added, changed, or listed at start), at the current time.
    pub async fn applied(&self, cm: &ConfigMap) -> AudienceOutcome {
        self.applied_at(cm, Timestamp::now()).await
    }

    /// [`applied`](Self::applied) with the clock injected: verify, move the floor, check, swap.
    /// Logs the outcome; never the envelope, a credential or a reference.
    pub async fn applied_at(&self, cm: &ConfigMap, now: Timestamp) -> AudienceOutcome {
        let configmap = cm.name_any();
        let namespace = cm.namespace().unwrap_or_default();
        if !self.live.namespaces().contains(&namespace) {
            return AudienceOutcome::Ignored("a namespace audiences are not read in");
        }
        let Some(text) = cm.data.as_ref().and_then(|d| d.get(AUDIENCE_KEY)) else {
            // notaio labels its policy bundles the same way: those are the policy reflector's.
            return AudienceOutcome::Ignored("no audience.dsse.json");
        };
        // Bounded before it is parsed (notaio ADR-0044).
        let Ok(envelope) = Envelope::from_json(text.as_bytes()) else {
            tracing::warn!(namespace = %namespace, configmap = %configmap, "audience bundle ignored: the envelope does not parse, or is over notaio's bounds");
            return AudienceOutcome::Ignored("the envelope does not parse");
        };
        let payload = match admit_audience(
            self.store.as_ref(),
            &envelope,
            &namespace,
            &configmap,
            &self.trust,
            now,
        )
        .await
        {
            Ok(p) => p,
            Err(refusal) => {
                let code = refusal.code();
                let reason = match &refusal {
                    Refusal::Bundle(e) => e.to_string(),
                    other => other.to_string(),
                };
                tracing::warn!(namespace = %namespace, configmap = %configmap, code, reason = %reason, "audience bundle refused; nothing changed");
                return AudienceOutcome::Refused { code };
            }
        };
        let name = payload.content.audience.name.clone();
        let key = (namespace.clone(), configmap.clone());
        let outcome =
            match audience_of_with(&payload, &self.platform(), self.team_internal_endpoints) {
                Ok(a) => {
                    let (kind, version) = (a.kind, a.version);
                    tracing::info!(
                        namespace = %namespace,
                        audience = %name,
                        kind = %kind.as_str(),
                        role = %if a.is_registry() { "registry" } else { "api" },
                        key_exchange = %a.definition.key_exchange.as_str(),
                        version,
                        not_after = %a.not_after,
                        "audience definition admitted"
                    );
                    self.live.update(|c| (c.with(a), ()));
                    self.configmaps
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, name.clone());
                    AudienceOutcome::Admitted {
                        audience: format!("{namespace}/{name}"),
                        kind,
                        version,
                    }
                }
                Err(why) => {
                    let code = why.code();
                    let held = self.live.update(|c| c.without(&namespace, &name));
                    tracing::warn!(
                        namespace = %namespace,
                        audience = %name,
                        code,
                        reason = %why,
                        withdrawn = held,
                        "audience definition not taken (ADR-0055 decision 4)"
                    );
                    self.configmaps
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&key);
                    AudienceOutcome::Withdrawn { code }
                }
            };
        self.report(now);
        outcome
    }

    /// The `ConfigMap` is gone: its audience leaves the catalog (the floor stays). `true` when
    /// something was withdrawn.
    pub fn deleted(&self, cm: &ConfigMap) -> bool {
        let namespace = cm.namespace().unwrap_or_default();
        let key = (namespace.clone(), cm.name_any());
        let Some(name) = self
            .configmaps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
        else {
            return false;
        };
        let held = self.live.update(|c| c.without(&namespace, &name));
        if held {
            tracing::info!(namespace = %namespace, audience = %name, "audience definition withdrawn");
            self.report(Timestamp::now());
        }
        held
    }

    /// The watch on `namespace` listed everything again: an audience whose `ConfigMap` was not
    /// among `seen` was deleted while the watch was away. Marks the namespace listed.
    pub fn resynced(&self, namespace: &str, seen: &HashSet<String>) -> usize {
        let gone: Vec<String> = {
            let mut map = self
                .configmaps
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let keys: Vec<_> = map
                .keys()
                .filter(|(ns, cm)| ns == namespace && !seen.contains(cm))
                .cloned()
                .collect();
            keys.iter().filter_map(|k| map.remove(k)).collect()
        };
        let mut withdrawn = 0;
        for name in &gone {
            if self.live.update(|c| c.without(namespace, name)) {
                withdrawn += 1;
                tracing::info!(namespace, audience = %name, "audience definition gone since the last list");
            }
        }
        self.live.mark_synced(namespace);
        self.report(Timestamp::now());
        withdrawn
    }

    /// Drop the definitions past their `notAfter` at `now`; how many.
    pub fn sweep(&self, now: Timestamp) -> usize {
        let gone = self.live.update(|c| c.swept(now));
        for (ns, name) in &gone {
            tracing::info!(namespace = %ns, audience = %name, "audience definition expired");
        }
        if !gone.is_empty() {
            self.report(now);
        }
        gone.len()
    }

    /// Under `shadow`, once every namespace is listed: log each verdict that changed.
    fn report(&self, now: Timestamp) {
        let Some(file) = &self.shadow else {
            return;
        };
        if !self.live.all_synced() {
            return;
        }
        let report = shadow_report(&self.live.snapshot(), file, now);
        let mut last = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        for (audience, verdict) in &report {
            if last.get(audience) == Some(verdict) {
                continue;
            }
            if verdict == "matches the file" {
                tracing::info!(audience = %audience, verdict = %verdict, "audience shadow (ADR-0055)");
            } else {
                tracing::warn!(audience = %audience, verdict = %verdict, "audience shadow (ADR-0055)");
            }
        }
        for audience in last.keys().filter(|a| !report.contains_key(*a)) {
            tracing::info!(audience = %audience, "audience shadow: no longer in the file or the catalog");
        }
        *last = report;
    }
}

/// One watch per namespace read and the expiry sweep, until a watch ends. Every replica.
///
/// # Errors
/// When a watch or the sweep ends, which they do not on their own.
pub async fn run(client: Client, reflector: Arc<AudienceReflector>) -> anyhow::Result<()> {
    let open = |ns: String| -> crate::nswatch::NamespaceWatch {
        let api = Api::<ConfigMap>::namespaced(client.clone(), &ns);
        let r = reflector.clone();
        Box::pin(async move {
            let mut seen = HashSet::new();
            let mut events = watcher::watcher(
                api,
                watcher::Config::default().labels(crate::policy::BUNDLE_SELECTOR),
            )
            .default_backoff()
            .boxed();
            while let Some(event) = events.next().await {
                match event {
                    Ok(Event::Init) => seen.clear(),
                    Ok(Event::InitApply(cm)) => {
                        seen.insert(cm.name_any());
                        r.applied(&cm).await;
                    }
                    Ok(Event::InitDone) => {
                        r.resynced(&ns, &seen);
                    }
                    Ok(Event::Apply(cm)) => {
                        r.applied(&cm).await;
                    }
                    Ok(Event::Delete(cm)) => {
                        r.deleted(&cm);
                    }
                    Err(e) if crate::watch::watch_error_is_routine(&e) => {
                        tracing::debug!(namespace = %ns, error = %e, "audience watch: routine");
                    }
                    Err(e) => tracing::warn!(namespace = %ns, error = %e, "audience watch"),
                }
            }
            anyhow::anyhow!("the audience watch on {ns} ended")
        })
    };
    let watches = crate::nswatch::follow(
        reflector.live.teams.as_ref(),
        || reflector.live.wanted(),
        |now| reflector.live.set_namespaces(now),
        open,
    );
    let sweep = async {
        let mut tick = tokio::time::interval(SWEEP_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            reflector.sweep(Timestamp::now());
        }
    };
    tracing::info!(namespaces = ?reflector.live.wanted(), "audience reflector running");
    tokio::select! {
        why = watches => Err(why),
        () = sweep => anyhow::bail!("the audience sweep ended"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;
    use mediatore_policy::types::{
        AudienceCredential, CredentialFormat, HeaderPair, OpenBaoSource, Placement, SecretRef,
    };
    use sandboxpolicy_bundle::{AudienceBundleContent, AudienceRef, BundleMeta};

    const PLATFORM: &str = "sandbox-platform";

    fn now() -> Timestamp {
        "2026-11-20T12:00:00Z".parse().unwrap()
    }

    fn secret_ref() -> CredentialSource {
        CredentialSource::SecretRef(SecretRef {
            name: "artifactory-token".into(),
            token_key: "token".into(),
            username_key: None,
        })
    }

    fn definition(endpoint: &str) -> AudienceDefinition {
        AudienceDefinition {
            role: mediatore_policy::types::AudienceRole::Api,
            credential: AudienceCredential {
                backend: Backend::Secret,
                placement: Placement::Gateway,
                format: CredentialFormat::Bearer,
                source: Some(secret_ref()),
                header: None,
                extra_headers: Vec::new(),
                refresh: None,
            },
            endpoints: vec![endpoint.into()],
            rules: Vec::new(),
            max_ttl_seconds: 900,
            ca_ref: None,
            key_exchange: mediatore_policy::types::KeyExchange::HybridFirst,
        }
    }

    fn payload(ns: &str, name: &str, d: AudienceDefinition) -> AudienceBundlePayload {
        AudienceBundlePayload::new(
            BundleMeta {
                version: 1,
                issued_at: now() - SignedDuration::from_mins(1),
                not_after: now() + SignedDuration::from_hours(1),
            },
            AudienceBundleContent {
                audience: AudienceRef {
                    namespace: ns.into(),
                    name: name.into(),
                    uid: format!("uid-{ns}-{name}"),
                },
                definition: d,
            },
        )
        .unwrap()
    }

    fn admitted(ns: &str, name: &str, endpoint: &str) -> Audience {
        audience_of(&payload(ns, name, definition(endpoint)), PLATFORM).unwrap()
    }

    #[test]
    fn the_kind_is_the_namespaces_never_the_bundles() {
        assert_eq!(
            admitted(PLATFORM, "anthropic", "api.anthropic.com:443").kind,
            AudienceKind::Platform
        );
        assert_eq!(
            admitted("team-a", "artifactory", "artifactory.example.com:443").kind,
            AudienceKind::Team
        );
    }

    #[test]
    fn a_team_audience_cannot_act_with_the_platforms_keys_or_read_its_openbao() {
        for backend in [Backend::Sts, Backend::Delegated, Backend::EntraObo] {
            let mut d = definition("a.example.com:443");
            d.credential.backend = backend;
            d.credential.source = None;
            let r = audience_of(&payload("team-a", "a", d.clone()), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L022", "{backend:?}");
            assert!(audience_of(&payload(PLATFORM, "a", d), PLATFORM).is_ok());
        }
        let mut d = definition("a.example.com:443");
        d.credential.source = Some(CredentialSource::Openbao(OpenBaoSource {
            mount: "secret".into(),
            path: "platform/registry".into(),
            key: "token".into(),
        }));
        let r = audience_of(&payload("team-a", "a", d.clone()), PLATFORM).unwrap_err();
        assert_eq!(r, Inadmissible::TeamOpenBao);
        assert!(audience_of(&payload(PLATFORM, "a", d), PLATFORM).is_ok());
    }

    #[test]
    fn a_team_audience_naming_a_cluster_internal_host_is_refused_unless_the_platform_allows_it() {
        for host in [
            "kubernetes.default.svc:443",
            "kubernetes.default.svc.:443",
            "mediatore-sandbox.mediatore-system.svc:8443",
            "openbao.vault.svc.cluster.local:8200",
            "Kubernetes.Default.SVC.Cluster.Local:443",
            "kubernetes:443",
            "localhost:8080",
            "a.localhost:8080",
        ] {
            let d = definition(host);
            let r = audience_of(&payload("team-a", "a", d.clone()), PLATFORM).unwrap_err();
            assert_eq!(r, Inadmissible::InternalEndpoint(host.to_owned()), "{host}");
            assert_eq!(r.code(), "L017", "{host}");
            // The platform's own audiences are the operator's, and the switch lets a team's in.
            assert!(
                audience_of(&payload(PLATFORM, "a", d.clone()), PLATFORM).is_ok(),
                "{host}"
            );
            assert!(
                audience_of_with(&payload("team-a", "a", d), PLATFORM, true).is_ok(),
                "{host}"
            );
        }
        // A name that merely contains the words is a public name.
        for host in ["svc.example.com:443", "cluster.local.example.com:443"] {
            assert!(
                audience_of(&payload("team-a", "a", definition(host)), PLATFORM).is_ok(),
                "{host}"
            );
        }
    }

    #[test]
    fn a_secret_backend_with_no_source_is_refused() {
        let mut d = definition("a.example.com:443");
        d.credential.source = None;
        let r = audience_of(&payload(PLATFORM, "a", d), PLATFORM).unwrap_err();
        assert_eq!(r, Inadmissible::NoSource);
    }

    #[test]
    fn a_reserved_or_malformed_header_is_refused() {
        for bad in [
            "host",
            "content-length",
            "proxy-authorization",
            "X-Api-Key",
            "",
        ] {
            let mut d = definition("a.example.com:443");
            d.credential.header = Some(bad.into());
            let r = audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L026", "{bad:?}");

            let mut d = definition("a.example.com:443");
            d.credential.extra_headers = vec![HeaderPair {
                name: bad.into(),
                value: "v".into(),
            }];
            let r = audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L026", "{bad:?}");
        }
        let mut d = definition("a.example.com:443");
        d.credential.header = Some("x-api-key".into());
        assert!(audience_of(&payload("team-a", "a", d), PLATFORM).is_ok());
    }

    /// notaio ADR-0020 as amended 2026-11-21 (L026): an extra header's value is non-empty,
    /// printable ASCII with inner spaces and tabs only, no leading or trailing whitespace, so a
    /// CR or an LF can never split the request. Checked here too: neither side is trusted alone.
    #[test]
    fn an_extra_header_value_with_a_control_character_or_edge_whitespace_is_refused() {
        let with = |v: &str| {
            let mut d = definition("a.example.com:443");
            d.credential.extra_headers = vec![HeaderPair {
                name: "anthropic-version".into(),
                value: v.into(),
            }];
            audience_of(&payload("team-a", "a", d), PLATFORM)
        };
        for bad in [
            "",
            "2023-06-01\r\nx-injected: 1",
            "a\nb",
            "a\u{0}b",
            "a\u{7f}b",
            " leading",
            "trailing ",
            "\ttab-led",
            "caf\u{e9}",
        ] {
            let r = with(bad).unwrap_err();
            assert_eq!(r.code(), "L026", "{bad:?}");
            assert!(
                !r.to_string().contains(bad) || bad.is_empty(),
                "the value is never echoed: {r}"
            );
        }
        for good in ["2023-06-01", "oauth-2025-04-20", "a b\tc", "x"] {
            assert!(with(good).is_ok(), "{good:?}");
        }
    }

    /// A rule path the enforcement points would refuse as a request (`path_is_canonical`) can
    /// never match, and would read as inside a wider rule to a coverage check: refused at
    /// admission rather than kept as a dead rule.
    #[test]
    fn a_rule_path_with_a_dot_segment_or_an_encoded_separator_is_refused() {
        for bad in [
            "/v2/../admin/**",
            "/v2/./x",
            "/a%2fb/**",
            "/a/%2e%2e/b",
            "/a//b",
        ] {
            let mut d = definition("a.example.com:443");
            d.rules = vec![mediatore_policy::types::EndpointRule {
                method: "GET".into(),
                path: bad.into(),
            }];
            let r = audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L017", "{bad:?}");
        }
        let mut d = definition("a.example.com:443");
        d.rules = vec![mediatore_policy::types::EndpointRule {
            method: "GET".into(),
            path: "/v2/**".into(),
        }];
        assert!(audience_of(&payload("team-a", "a", d), PLATFORM).is_ok());
    }

    #[test]
    fn an_endpoint_or_rule_the_gateway_cannot_match_is_refused() {
        for bad in ["*.example.com:443", "192.0.2.1:443", "no-port", ""] {
            let r = audience_of(&payload("team-a", "a", definition(bad)), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L017", "{bad:?}");
        }
        let mut d = definition("a.example.com:443");
        d.rules = vec![mediatore_policy::types::EndpointRule {
            method: "GET".into(),
            path: "relative".into(),
        }];
        let r = audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err();
        assert_eq!(r.code(), "L017");
        let mut d = definition("a.example.com:443");
        d.max_ttl_seconds = 0;
        assert_eq!(
            audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err(),
            Inadmissible::NoTtl
        );
    }

    #[test]
    fn what_the_broker_cannot_serve_yet_is_refused_rather_than_half_served() {
        // ADR-0084 decision 5: the gateway originates that TLS with its own trust; a CA on the
        // route would be read by nobody.
        let r = audience_of(&ca_payload(Placement::Gateway, Some(DIGEST)), PLATFORM).unwrap_err();
        assert_eq!(r.code(), "NotBuilt", "{r}");
        assert!(r.to_string().contains("gateway placement"), "{r}");
        let mut d = definition("a.example.com:443");
        d.credential.format = CredentialFormat::Basic;
        let r = audience_of(&payload("team-a", "a", d), PLATFORM).unwrap_err();
        assert_eq!(r.code(), "NotBuilt", "{r}");
    }

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A team audience with a `caRef`, signed with `digest` beside its content.
    fn ca_payload(placement: Placement, digest: Option<&str>) -> AudienceBundlePayload {
        let mut d = definition("a.example.com:443");
        d.credential.placement = placement;
        d.ca_ref = Some(mediatore_policy::types::ConfigMapKeyRef {
            name: "private-ca".into(),
            key: "ca.pem".into(),
        });
        payload("team-a", "a", d).with_ca_sha256(digest.map(str::to_owned))
    }

    #[test]
    fn a_ca_reference_through_the_proxy_is_admitted_with_its_signed_digest_or_without_one() {
        // ADR-0084 decision 2: with the digest it can be served once the bytes match; without
        // it (a bundle signed before notaio carried one) it is admitted and never routed.
        let pinned = audience_of(&ca_payload(Placement::Proxy, Some(DIGEST)), PLATFORM).unwrap();
        assert_eq!(pinned.ca_sha256.as_deref(), Some(DIGEST));
        let unpinned = audience_of(&ca_payload(Placement::Proxy, None), PLATFORM).unwrap();
        assert_eq!(unpinned.ca_sha256, None);
        assert!(unpinned.definition.ca_ref.is_some());
        let plain = admitted("team-a", "b", "b.example.com:443");
        assert_eq!(plain.ca_sha256, None);
    }

    #[test]
    fn a_ca_digest_that_is_malformed_or_names_no_ca_is_refused() {
        // The verifier's checks, made again (ADR-0055 decision 4).
        let upper = DIGEST.to_ascii_uppercase();
        let not_hex = format!("{}g", &DIGEST[1..]);
        for bad in ["0123", upper.as_str(), not_hex.as_str()] {
            let r = audience_of(&ca_payload(Placement::Proxy, Some(bad)), PLATFORM).unwrap_err();
            assert_eq!(r.code(), "L038", "{bad}: {r}");
        }
        let no_ref = payload("team-a", "a", definition("a.example.com:443"))
            .with_ca_sha256(Some(DIGEST.to_owned()));
        let r = audience_of(&no_ref, PLATFORM).unwrap_err();
        assert_eq!(r.code(), "L038", "{r}");
    }

    #[test]
    fn the_signed_tripwire_mark_is_read_and_absent_means_match() {
        // ADR-0069 decision 6 as amended, notaio ADR-0029: the mark is signed beside the content.
        let plain = admitted(PLATFORM, "model", "api.example.com:443");
        assert!(!plain.skips_body);
        let marked = audience_of(
            &payload(PLATFORM, "model", definition("api.example.com:443"))
                .with_traps(mediatore_policy::types::AudienceTraps::SKIP_BODY),
            PLATFORM,
        )
        .unwrap();
        assert!(marked.skips_body);
    }

    #[test]
    fn a_registry_marked_to_skip_bodies_is_refused() {
        // notaio's L039, checked again on read (ADR-0055 decision 4).
        let mut d = definition("registry.example.com:443");
        d.role = AudienceRole::Registry;
        d.credential.backend = Backend::None;
        d.credential.placement = Placement::Proxy;
        d.credential.source = None;
        d.rules = vec![mediatore_policy::types::EndpointRule {
            method: "GET".into(),
            path: "/v2/**".into(),
        }];
        let p = payload(PLATFORM, "mirror", d);
        assert!(audience_of(&p, PLATFORM).is_ok());
        let r = audience_of(
            &p.with_traps(mediatore_policy::types::AudienceTraps::SKIP_BODY),
            PLATFORM,
        )
        .unwrap_err();
        assert_eq!(r.code(), "L039", "{r}");
    }

    #[test]
    fn the_shadow_compares_the_files_tripwire_mark_with_the_signed_one() {
        let plain = admitted(PLATFORM, "model", "api.example.com:443");
        let marked = audience_of(
            &payload(PLATFORM, "model", definition("api.example.com:443"))
                .with_traps(mediatore_policy::types::AudienceTraps::SKIP_BODY),
            PLATFORM,
        )
        .unwrap();
        let file_match = shape_of(&plain.definition);
        let file_skip = shape_of(&plain.definition).with_traps_body_skip(true);
        assert_eq!(
            differences(&file_match, &shape_of_audience(&plain)),
            Vec::<&str>::new()
        );
        assert_eq!(
            differences(&file_skip, &shape_of_audience(&marked)),
            Vec::<&str>::new()
        );
        assert_eq!(
            differences(&file_skip, &shape_of_audience(&plain)),
            vec!["traps_body"]
        );
        assert_eq!(
            differences(&file_match, &shape_of_audience(&marked)),
            vec!["traps_body"]
        );
    }

    #[test]
    fn the_shadow_compares_the_files_ca_with_the_signed_digest() {
        // ADR-0084 decision 7: by the digest of the exact bytes, which the bundle carries signed,
        // so the comparison needs no read of the ConfigMap.
        let pinned = audience_of(&ca_payload(Placement::Proxy, Some(DIGEST)), PLATFORM).unwrap();
        let unpinned = audience_of(&ca_payload(Placement::Proxy, None), PLATFORM).unwrap();
        let file = shape_of(&pinned.definition).with_ca(Some(DIGEST.to_owned()));
        let public = shape_of(&pinned.definition);
        assert_eq!(
            differences(&file, &shape_of_audience(&pinned)),
            Vec::<&str>::new()
        );
        let other = file.clone().with_ca(Some("f".repeat(64)));
        assert_eq!(differences(&other, &shape_of_audience(&pinned)), vec!["ca"]);
        assert_eq!(
            differences(&public, &shape_of_audience(&pinned)),
            vec!["ca"]
        );
        assert_eq!(
            differences(&file, &shape_of_audience(&unpinned)),
            vec!["ca"]
        );
        assert_eq!(
            differences(&public, &shape_of_audience(&unpinned)),
            vec!["ca"]
        );
        let plain = admitted("team-a", "b", "b.example.com:443");
        assert_eq!(
            differences(&shape_of(&plain.definition), &shape_of_audience(&plain)),
            Vec::<&str>::new()
        );
    }

    /// A definition signed `keyExchange: hybrid-only` (notaio ADR-0034), placed at `placement`.
    fn hybrid_only(placement: Placement) -> AudienceDefinition {
        let mut d = definition("a.example.com:443");
        d.credential.placement = placement;
        d.key_exchange = mediatore_policy::types::KeyExchange::HybridOnly;
        d
    }

    #[test]
    fn a_hybrid_only_definition_is_admitted_through_the_proxy_and_refused_at_the_gateway() {
        use mediatore_policy::types::KeyExchange;
        // ADR-0089 decision 2: the signed setting is kept on the admitted definition.
        let a = audience_of(
            &payload("team-a", "a", hybrid_only(Placement::Proxy)),
            PLATFORM,
        )
        .unwrap();
        assert_eq!(a.definition.key_exchange, KeyExchange::HybridOnly);
        // Decision 3: the gateway's Envoy originates a gateway-placed audience's upstream TLS
        // with a classical fallback, so the pair is never served.
        let r = audience_of(
            &payload("team-a", "a", hybrid_only(Placement::Gateway)),
            PLATFORM,
        )
        .unwrap_err();
        assert_eq!(r.code(), "NotBuilt", "{r}");
        assert!(r.to_string().contains("hybrid-only"), "{r}");
        assert!(r.to_string().contains("gateway placement"), "{r}");
        // Unset, the gateway placement is admitted as before.
        let plain = audience_of(
            &payload("team-a", "a", definition("a.example.com:443")),
            PLATFORM,
        )
        .unwrap();
        assert_eq!(plain.definition.key_exchange, KeyExchange::HybridFirst);
    }

    #[test]
    fn the_shadow_comparison_names_a_key_exchange_the_file_and_the_bundle_disagree_on() {
        // ADR-0089 decision 7.
        let only = audience_of(
            &payload("team-a", "a", hybrid_only(Placement::Proxy)),
            PLATFORM,
        )
        .unwrap();
        let same = shape_of(&only.definition);
        assert_eq!(same.key_exchange, "hybrid-only");
        assert_eq!(
            differences(&same, &shape_of_audience(&only)),
            Vec::<&str>::new()
        );
        let file_first = shape_of(&only.definition).with_hybrid_only(false);
        assert_eq!(file_first.key_exchange, "hybrid-first");
        assert_eq!(
            differences(&file_first, &shape_of_audience(&only)),
            vec!["key_exchange"]
        );
    }

    /// A registry definition (notaio ADR-0022, `role: registry`) in the shape the file's registry
    /// audience has (ADR-0063 decision 2): anonymous through the proxy, reading `/v2/` only.
    fn registry_definition(endpoints: &[&str]) -> AudienceDefinition {
        let mut d = definition(endpoints[0]);
        d.role = AudienceRole::Registry;
        d.credential.backend = Backend::None;
        d.credential.placement = Placement::Proxy;
        d.credential.source = None;
        d.endpoints = endpoints.iter().map(|e| (*e).to_owned()).collect();
        d.rules = ["GET", "HEAD"]
            .into_iter()
            .map(|m| mediatore_policy::types::EndpointRule {
                method: m.into(),
                path: "/v2/**".into(),
            })
            .collect();
        d
    }

    #[test]
    fn a_registry_definition_is_a_registry_audience_serving_its_registries() {
        let d = registry_definition(&["Registry.Example.com:443", "mirror.example.com:5000"]);
        let a = audience_of(&payload("team-a", "mirror", d), PLATFORM).unwrap();
        assert!(a.is_registry());
        assert_eq!(
            a.registries().into_iter().collect::<Vec<_>>(),
            ["mirror.example.com:5000", "registry.example.com"]
        );
        let api = admitted("team-a", "artifactory", "artifactory.example.com:443");
        assert!(!api.is_registry());
        assert!(
            api.registries().is_empty(),
            "an API audience serves no registry"
        );
    }

    #[test]
    fn a_registry_definition_that_could_write_or_names_nothing_is_refused() {
        let refused = |d: AudienceDefinition| {
            audience_of(&payload("team-a", "mirror", d), PLATFORM)
                .unwrap_err()
                .code()
        };
        let mut d = registry_definition(&["registry.example.com:443"]);
        d.rules.clear();
        assert_eq!(refused(d), "L037", "no rules would admit every method");
        for (method, path) in [("PUT", "/v2/**"), ("*", "/v2/**"), ("GET", "/api/**")] {
            let mut d = registry_definition(&["registry.example.com:443"]);
            d.rules.push(mediatore_policy::types::EndpointRule {
                method: method.into(),
                path: path.into(),
            });
            assert_eq!(refused(d), "L037", "{method} {path}");
        }
        let mut d = registry_definition(&["registry.example.com:443"]);
        d.endpoints.clear();
        assert_eq!(refused(d), "L037", "a registry names at least one endpoint");
        let mut d = registry_definition(&["registry.example.com:443"]);
        d.rules[0].method = "get".into();
        assert!(
            audience_of(&payload("team-a", "mirror", d), PLATFORM).is_ok(),
            "the method is read as the file reads it, case aside"
        );
    }

    #[test]
    fn the_catalog_says_which_registries_a_namespace_may_pull_from() {
        let mut placed = registry_definition(&["private.example.com:443"]);
        // A team audience's backend is `secret` or `none` (L022): an anonymous route the gateway serves.
        placed.credential.placement = Placement::Gateway;
        let c = AudienceCatalog::new(PLATFORM)
            .with(
                audience_of(
                    &payload(
                        PLATFORM,
                        "mirror",
                        registry_definition(&["mirror.example.com:443"]),
                    ),
                    PLATFORM,
                )
                .unwrap(),
            )
            .with(
                audience_of(
                    &payload(
                        "team-a",
                        "team-registry",
                        registry_definition(&["team.example.com:5000"]),
                    ),
                    PLATFORM,
                )
                .unwrap(),
            )
            .with(audience_of(&payload("team-a", "private", placed), PLATFORM).unwrap())
            .with(admitted("team-a", "api", "api.example.com:443"));
        let names_in = |c: &AudienceCatalog, ns: &str| {
            c.registry_audiences(ns, now())
                .into_iter()
                .map(|(a, r)| format!("{a}={}", r.into_iter().collect::<Vec<_>>().join(",")))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names_in(&c, "team-a"),
            [
                "mirror=mirror.example.com",
                "private=private.example.com",
                "team-registry=team.example.com:5000"
            ]
        );
        assert_eq!(
            names_in(&c, "team-b"),
            ["mirror=mirror.example.com"],
            "another namespace's team registry is not seen"
        );
        assert_eq!(
            c.placed_registries("team-a", now()),
            BTreeMap::from([("private.example.com".to_owned(), "private".to_owned())])
        );
        assert!(c.placed_registries("team-b", now()).is_empty());
        // A team registry shadowing the platform one's name serves neither in that namespace.
        let c = c.with(
            audience_of(
                &payload(
                    "team-b",
                    "mirror",
                    registry_definition(&["b.example.com:443"]),
                ),
                PLATFORM,
            )
            .unwrap(),
        );
        assert_eq!(names_in(&c, "team-b"), Vec::<String>::new());
    }

    #[test]
    fn endpoints_are_lowercased_and_deduplicated() {
        let mut d = definition("Registry.Example.com:443");
        d.endpoints.push("registry.example.com:443".into());
        let a = audience_of(&payload("team-a", "r", d), PLATFORM).unwrap();
        assert_eq!(a.endpoints.len(), 1);
        assert_eq!(a.endpoints[0].to_string(), "registry.example.com:443");
    }

    #[test]
    fn a_team_audience_resolves_in_its_own_namespace_only() {
        let c = AudienceCatalog::new(PLATFORM).with(admitted(
            "team-a",
            "artifactory",
            "artifactory.example.com:443",
        ));
        assert_eq!(
            c.resolve("team-a", "artifactory", now()).unwrap().namespace,
            "team-a"
        );
        assert_eq!(
            c.resolve("team-b", "artifactory", now()).unwrap_err(),
            Unresolved::Unknown
        );
        assert_eq!(
            c.resolve(PLATFORM, "artifactory", now()).unwrap_err(),
            Unresolved::Unknown
        );
    }

    #[test]
    fn a_platform_audience_resolves_everywhere() {
        let c = AudienceCatalog::new(PLATFORM).with(admitted(
            PLATFORM,
            "anthropic",
            "api.anthropic.com:443",
        ));
        for ns in ["team-a", "team-b", PLATFORM] {
            assert_eq!(
                c.resolve(ns, "anthropic", now()).unwrap().kind,
                AudienceKind::Platform
            );
        }
    }

    #[test]
    fn two_teams_may_each_have_an_audience_of_one_name() {
        let c = AudienceCatalog::new(PLATFORM)
            .with(admitted("team-a", "registry", "a.example.com:443"))
            .with(admitted("team-b", "registry", "b.example.com:443"));
        assert_eq!(
            c.resolve("team-a", "registry", now()).unwrap().namespace,
            "team-a"
        );
        assert_eq!(
            c.resolve("team-b", "registry", now()).unwrap().namespace,
            "team-b"
        );
    }

    #[test]
    fn a_team_audience_with_a_platform_name_breaks_that_name_in_its_namespace_only() {
        let c = AudienceCatalog::new(PLATFORM)
            .with(admitted(PLATFORM, "anthropic", "api.anthropic.com:443"))
            .with(admitted(
                "team-a",
                "anthropic",
                "proxy.team-a.example.com:443",
            ));
        assert_eq!(
            c.resolve("team-a", "anthropic", now()).unwrap_err(),
            Unresolved::Shadowed {
                team: "team-a".into(),
                platform: PLATFORM.into()
            }
        );
        assert_eq!(
            c.resolve("team-b", "anthropic", now()).unwrap().namespace,
            PLATFORM
        );
    }

    #[test]
    fn two_audiences_one_namespace_sees_on_one_endpoint_are_both_refused_there() {
        let c = AudienceCatalog::new(PLATFORM)
            .with(admitted(PLATFORM, "registry", "registry.example.com:443"))
            .with(admitted("team-a", "mine", "registry.example.com:443"));
        for name in ["registry", "mine"] {
            assert!(
                matches!(
                    c.resolve("team-a", name, now()),
                    Err(Unresolved::SharedEndpoint { .. })
                ),
                "{name}"
            );
        }
        // Not visible from team-b, so the platform audience serves there.
        assert!(c.resolve("team-b", "registry", now()).is_ok());

        // Two platform audiences on one endpoint: refused from everywhere.
        let c = AudienceCatalog::new(PLATFORM)
            .with(admitted(PLATFORM, "one", "x.example.com:443"))
            .with(admitted(PLATFORM, "two", "x.example.com:443"));
        assert!(c.resolve("team-b", "one", now()).is_err());
        assert!(c.resolve("team-b", "two", now()).is_err());

        // Two teams on one endpoint never see each other.
        let c = AudienceCatalog::new(PLATFORM)
            .with(admitted("team-a", "r", "x.example.com:443"))
            .with(admitted("team-b", "r2", "x.example.com:443"));
        assert!(c.resolve("team-a", "r", now()).is_ok());
        assert!(c.resolve("team-b", "r2", now()).is_ok());
    }

    #[test]
    fn a_withdrawn_or_expired_definition_is_gone_from_the_next_snapshot() {
        let c = AudienceCatalog::new(PLATFORM).with(admitted(
            "team-a",
            "registry",
            "a.example.com:443",
        ));
        let (after, held) = c.without("team-a", "registry");
        assert!(held);
        assert_eq!(
            after.resolve("team-a", "registry", now()).unwrap_err(),
            Unresolved::Unknown
        );
        // The snapshot a reader already holds is unchanged.
        assert!(c.resolve("team-a", "registry", now()).is_ok());

        let later = now() + SignedDuration::from_hours(2);
        assert_eq!(
            c.resolve("team-a", "registry", later).unwrap_err(),
            Unresolved::Unknown
        );
        let (swept, gone) = c.swept(later);
        assert!(swept.is_empty());
        assert_eq!(gone, vec![("team-a".to_owned(), "registry".to_owned())]);
    }

    #[test]
    fn a_newer_definition_replaces_the_one_held() {
        let c = AudienceCatalog::new(PLATFORM).with(admitted(
            "team-a",
            "registry",
            "a.example.com:443",
        ));
        let mut next = admitted("team-a", "registry", "b.example.com:443");
        next.version = 2;
        let c = c.with(next);
        assert_eq!(c.len(), 1);
        let a = c.resolve("team-a", "registry", now()).unwrap();
        assert_eq!(
            (a.version, a.endpoints[0].to_string()),
            (2, "b.example.com:443".into())
        );
    }

    // The reflector (ADR-0055 decision 1) and the shadow comparison (decision 8).

    mod reflector {
        use std::collections::{BTreeMap, HashSet};
        use std::sync::Arc;

        use jiff::{SignedDuration, Timestamp};
        use mediatore_store::{ClaimStore, MemoryStore};
        use mediatore_testkit::policy::{
            audience_configmap, bundle_configmap, fresh_bundle, signed_audience,
        };

        use super::super::*;
        use super::{PLATFORM, definition};

        const TEAM: &str = "team-a";

        fn rig() -> (Arc<MemoryStore>, AudienceReflector) {
            let store = Arc::new(MemoryStore::default());
            let keys = signed_audience(
                Timestamp::now(),
                1,
                TEAM,
                "x",
                definition("x.example.com:443"),
            )
            .keys;
            let r = AudienceReflector::new(
                store.clone(),
                keys.into(),
                PLATFORM.into(),
                vec![PLATFORM.into(), TEAM.into()],
            );
            (store, r)
        }

        fn cm(
            ns: &str,
            name: &str,
            version: u64,
            d: AudienceDefinition,
        ) -> k8s_openapi::api::core::v1::ConfigMap {
            let a = signed_audience(Timestamp::now(), version, ns, name, d);
            audience_configmap(ns, name, &a.envelope)
        }

        #[tokio::test]
        async fn an_audience_bundle_in_another_audiences_configmap_is_refused_and_moves_nothing() {
            // notaio v0.8.0-rc.1: the object notaio writes for audience `a` is `a-audience`, and a valid bundle of any
            // other audience found there is refused, the floor of neither touched.
            let (store, r) = rig();
            for name in ["other-audience", "registry", "registry-audience-copy"] {
                let mut c = cm(TEAM, "registry", 1, definition("r.example.com:443"));
                c.metadata.name = Some(name.into());
                assert_eq!(
                    r.applied_at(&c, Timestamp::now()).await,
                    AudienceOutcome::Refused {
                        code: "WrongSubject"
                    },
                    "{name}"
                );
            }
            assert!(
                r.live()
                    .snapshot()
                    .resolve(TEAM, "registry", Timestamp::now())
                    .is_err(),
                "nothing reached the catalog"
            );
            assert!(
                store
                    .get_policy_floor(TEAM, "audience/registry")
                    .await
                    .unwrap()
                    .is_none(),
                "no floor moved"
            );
        }

        #[tokio::test]
        async fn a_bundle_in_a_watched_namespace_is_admitted_into_the_next_snapshot() {
            let (store, r) = rig();
            let before = r.live().snapshot();
            let out = r
                .applied_at(
                    &cm(TEAM, "registry", 1, definition("r.example.com:443")),
                    Timestamp::now(),
                )
                .await;
            assert_eq!(
                out,
                AudienceOutcome::Admitted {
                    audience: format!("{TEAM}/registry"),
                    kind: AudienceKind::Team,
                    version: 1
                }
            );
            let now = Timestamp::now();
            assert!(r.live().snapshot().resolve(TEAM, "registry", now).is_ok());
            // A snapshot already taken is unchanged.
            assert!(before.resolve(TEAM, "registry", now).is_err());
            assert!(
                store
                    .get_policy_floor(TEAM, "audience/registry")
                    .await
                    .unwrap()
                    .is_some()
            );
        }

        #[tokio::test]
        async fn what_is_not_an_audience_bundle_here_is_ignored() {
            let (_, r) = rig();
            let now = Timestamp::now();
            let elsewhere = cm("team-b", "registry", 1, definition("r.example.com:443"));
            assert!(matches!(
                r.applied_at(&elsewhere, now).await,
                AudienceOutcome::Ignored(_)
            ));
            // A policy bundle carries the same label; it is not ours.
            let policy = bundle_configmap(TEAM, "agent-bundle", &fresh_bundle(now, 1).envelope);
            assert!(matches!(
                r.applied_at(&policy, now).await,
                AudienceOutcome::Ignored(_)
            ));
            assert!(r.live().snapshot().is_empty());
        }

        #[tokio::test]
        async fn a_refused_bundle_changes_nothing() {
            let store = Arc::new(MemoryStore::default());
            let r = AudienceReflector::new(
                store.clone(),
                mediatore_policy::TrustedKeys::new().into(),
                PLATFORM.into(),
                vec![TEAM.into()],
            );
            let out = r
                .applied_at(
                    &cm(TEAM, "registry", 1, definition("r.example.com:443")),
                    Timestamp::now(),
                )
                .await;
            assert_eq!(
                out,
                AudienceOutcome::Refused {
                    code: "NoValidSignature"
                }
            );
            assert!(r.live().snapshot().is_empty());
            assert!(
                store
                    .get_policy_floor(TEAM, "audience/registry")
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        #[tokio::test]
        async fn a_newer_definition_the_broker_refuses_withdraws_the_one_held() {
            let (_, r) = rig();
            let now = Timestamp::now();
            r.applied_at(
                &cm(TEAM, "registry", 1, definition("r.example.com:443")),
                now,
            )
            .await;
            let mut d = definition("r.example.com:443");
            d.credential.backend = Backend::Sts;
            d.credential.source = None;
            let out = r.applied_at(&cm(TEAM, "registry", 2, d), now).await;
            assert_eq!(out, AudienceOutcome::Withdrawn { code: "L022" });
            assert!(r.live().snapshot().resolve(TEAM, "registry", now).is_err());
        }

        #[tokio::test]
        async fn a_deleted_or_unlisted_configmap_withdraws_its_audience() {
            let (_, r) = rig();
            let now = Timestamp::now();
            let registry = cm(TEAM, "registry", 1, definition("r.example.com:443"));
            r.applied_at(&registry, now).await;
            r.applied_at(&cm(TEAM, "other", 1, definition("o.example.com:443")), now)
                .await;
            assert!(r.deleted(&registry));
            assert!(r.live().snapshot().resolve(TEAM, "registry", now).is_err());

            assert!(!r.live().synced(TEAM));
            let seen = HashSet::new();
            assert_eq!(r.resynced(TEAM, &seen), 1);
            assert!(r.live().snapshot().is_empty());
            assert!(r.live().synced(TEAM));
            assert!(!r.live().all_synced());
            r.resynced(PLATFORM, &seen);
            assert!(r.live().all_synced());
        }

        #[tokio::test]
        async fn a_namespace_is_ready_once_it_and_the_platform_namespace_are_listed() {
            let (_, r) = rig();
            let live = r.live();
            assert!(!live.ready_for(TEAM));
            r.resynced(TEAM, &HashSet::new());
            assert!(
                !live.ready_for(TEAM),
                "the platform namespace is not listed yet"
            );
            r.resynced(PLATFORM, &HashSet::new());
            assert!(live.ready_for(TEAM));
            assert!(live.ready_for(PLATFORM));
            // A namespace audiences are not read in holds none, and is not waited for.
            assert!(live.ready_for("elsewhere"));
        }

        #[test]
        fn a_teams_namespace_is_waited_for_before_it_is_watched() {
            use crate::teams::tests::{live, object};
            let teams = live(&[object(TEAM, &serde_json::json!({ "groups": ["a"] }))]);
            let mut catalog = LiveCatalog::new(PLATFORM.to_owned(), vec![]);
            catalog.teams = Some(teams.clone());
            assert_eq!(catalog.wanted(), [PLATFORM, TEAM]);
            catalog.set_namespaces(&[PLATFORM.to_owned()]);
            catalog.mark_synced(PLATFORM);
            assert!(!catalog.ready_for(TEAM));
            catalog.set_namespaces(&catalog.wanted());
            catalog.mark_synced(TEAM);
            assert!(catalog.ready_for(TEAM));
            teams.delete(TEAM);
            catalog.set_namespaces(&catalog.wanted());
            assert!(catalog.ready_for(TEAM), "nothing left to wait for");
            assert!(!catalog.synced(TEAM));
        }

        #[tokio::test]
        async fn an_expired_definition_is_swept() {
            let (_, r) = rig();
            let now = Timestamp::now();
            r.applied_at(
                &cm(TEAM, "registry", 1, definition("r.example.com:443")),
                now,
            )
            .await;
            assert_eq!(r.sweep(now + SignedDuration::from_hours(2)), 1);
            assert!(r.live().snapshot().is_empty());
        }

        fn file(endpoint: &str) -> Shape {
            shape_of(&definition(endpoint))
        }

        #[tokio::test]
        async fn the_shadow_report_says_what_matches_what_differs_and_what_would_appear() {
            let (_, r) = rig();
            let now = Timestamp::now();
            r.applied_at(
                &cm(PLATFORM, "same", 1, definition("s.example.com:443")),
                now,
            )
            .await;
            r.applied_at(
                &cm(PLATFORM, "moved", 1, definition("new.example.com:443")),
                now,
            )
            .await;
            r.applied_at(
                &cm(PLATFORM, "new", 1, definition("n.example.com:443")),
                now,
            )
            .await;
            r.applied_at(
                &cm(TEAM, "registry", 1, definition("r.example.com:443")),
                now,
            )
            .await;
            let file = BTreeMap::from([
                ("same".to_owned(), file("s.example.com:443")),
                ("moved".to_owned(), file("old.example.com:443")),
                ("missing".to_owned(), file("m.example.com:443")),
            ]);
            let report = shadow_report(&r.live().snapshot(), &file, now);
            assert_eq!(report["same"], "matches the file");
            assert_eq!(report["moved"], "differs from the file in: endpoints");
            assert_eq!(report["missing"], "in the file, no platform definition");
            assert_eq!(
                report["new"],
                "would appear: a platform audience not in the file"
            );
            assert_eq!(
                report[&format!("{TEAM}/registry")],
                "would appear: a team audience of team-a"
            );
        }

        #[test]
        fn every_field_the_file_and_the_definition_share_is_compared() {
            let base = definition("a.example.com:443");
            let mut other = base.clone();
            other.credential.placement = mediatore_policy::types::Placement::Proxy;
            other.credential.header = Some("x-api-key".into());
            other.max_ttl_seconds = 60;
            other.rules = vec![mediatore_policy::types::EndpointRule {
                method: "GET".into(),
                path: "/v1/**".into(),
            }];
            assert_eq!(
                differences(&shape_of(&base), &shape_of(&other)),
                vec!["placement", "header", "rules", "max_ttl"]
            );
            assert_eq!(
                differences(&shape_of(&base), &shape_of(&base)),
                Vec::<&str>::new()
            );
        }
    }
}
