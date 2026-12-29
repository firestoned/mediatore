// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The guest's own check of a claim against its signed policy bundle (ADR-0119).
//!
//! The broker hands the guest the claim's routes, destinations and deadline on `GET /v1/me`. With
//! trust keys in the VM's configuration ([`load`]) the guest also asks for the bundle they were
//! computed from, verifies it with notaio's verifier and refuses the claim unless all three lie
//! inside it ([`Verifier::check`]), before anything is built. The keys never come from the broker:
//! no answer has a field for one. Without keys nothing is verified, and the guest says so at every
//! start.

use std::path::Path;

use jiff::{SignedDuration, Timestamp};
use mediatore_bundle::{
    BundlePayload, Envelope, MAX_BUNDLE_LIFETIME_SECONDS, SignatureRequirement, Trust, TrustedKey,
    direct_egress, options_at, rule_covers, verify_bundle, verify_under,
};
use mediatore_proto::tls::KeyExchange;
use mediatore_proto::trip::TrapsBody;
use mediatore_proto::{Credential, Endpoint, EndpointRule, Me, PolicyRefusal, Route};
use serde::Deserialize;

/// Where the operator's trust file is looked for when no other path is named.
pub const TRUST_FILE: &str = "/etc/mediatore/bundle-trust.json";

/// How far past the policy's lease a deadline may lie, for a guest whose clock is behind the
/// broker's: the tolerance notaio's verifier gives `issuedAt`.
const CLOCK_SKEW: SignedDuration = SignedDuration::from_secs(60);

/// How often a refused claim is asked for again before it is ended (decision 6): a bundle may have
/// been replaced, or have expired, between the broker's answer and the check.
pub const ATTEMPTS: u32 = 3;

/// The pause between those attempts.
pub const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);

/// The trust file, as the operator writes it. An unknown field is refused: a misspelled one would
/// otherwise read as its default.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    trusted_keys: Vec<TrustedKey>,
    #[serde(default)]
    signatures: SignatureRequirement,
    #[serde(default = "a_day")]
    max_lifetime_seconds: i64,
    #[serde(default)]
    policies: Option<Vec<String>>,
}

const fn a_day() -> i64 {
    MAX_BUNDLE_LIFETIME_SECONDS
}

/// The policies a pool accepts, one entry of the trust file's `policies`: `<namespace>/<name>`, or
/// `<namespace>/*` for every policy of a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Accepted {
    namespace: String,
    /// `None` for every policy of the namespace.
    name: Option<String>,
}

impl Accepted {
    fn parse(entry: &str) -> anyhow::Result<Self> {
        let label = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        };
        match entry.split_once('/') {
            Some((ns, "*")) if label(ns) => Ok(Self {
                namespace: ns.to_owned(),
                name: None,
            }),
            Some((ns, name)) if label(ns) && label(name) => Ok(Self {
                namespace: ns.to_owned(),
                name: Some(name.to_owned()),
            }),
            _ => anyhow::bail!("policies: {entry:?} is not <namespace>/<name> or <namespace>/*"),
        }
    }

    fn admits(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace && self.name.as_deref().is_none_or(|n| n == name)
    }
}

/// What the guest verifies a claim's bundle with: the operator's trust file, checked.
#[derive(Debug)]
pub struct Verifier {
    trust: Trust,
    max_lifetime: SignedDuration,
    /// `None`: any policy the trusted keys signed.
    policies: Option<Vec<Accepted>>,
}

/// Why a claim was refused: the kind the broker is told, and the detail for the journal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind}: {detail}")]
pub struct Refused {
    /// The kind, the only part that leaves the VM.
    pub kind: PolicyRefusal,
    /// Which check, on what.
    pub detail: String,
}

impl Refused {
    fn invalid(detail: impl Into<String>) -> Self {
        Self {
            kind: PolicyRefusal::Invalid,
            detail: detail.into(),
        }
    }

    fn outside(detail: impl Into<String>) -> Self {
        Self {
            kind: PolicyRefusal::Outside,
            detail: detail.into(),
        }
    }
}

/// The verifier of the trust file, or `None` when there is none (decision 4). `named` is the path
/// the operator set, which must exist; otherwise [`TRUST_FILE`] is used if it is there.
///
/// # Errors
/// A named file that is missing, or a file at either path that cannot be read, does not parse or
/// names a trust the guest cannot hold. The guest then does not start.
pub fn load(named: Option<&Path>) -> anyhow::Result<Option<Verifier>> {
    load_from(named, Path::new(TRUST_FILE))
}

fn load_from(named: Option<&Path>, default: &Path) -> anyhow::Result<Option<Verifier>> {
    let path = named.unwrap_or(default);
    // The entry itself, not what it points to: a dangling link at the default path is a file the
    // operator meant to be there, and reads as an error below.
    let absent =
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    if absent && named.is_none() {
        tracing::warn!(
            path = %path.display(),
            "no bundle trust file: signed policy bundles are NOT verified on this VM, and the broker's answer is taken as it is (ADR-0119)"
        );
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("bundle trust file {}: {e}", path.display()))?;
    let verifier = Verifier::parse(&raw)
        .map_err(|e| anyhow::anyhow!("bundle trust file {}: {e:#}", path.display()))?;
    if verifier.trust.signatures.is_any() {
        tracing::warn!(path = %path.display(), "signatures: any: a policy bundle with a classical signature alone is accepted (ADR-0119)");
    }
    tracing::info!(
        path = %path.display(),
        keys = ?verifier.trust.keys,
        signatures = ?verifier.trust.signatures,
        max_lifetime_seconds = verifier.max_lifetime.as_secs(),
        policies = verifier.policies.as_ref().map_or(0, Vec::len),
        "every claim's signed policy bundle is verified on this VM (ADR-0119)"
    );
    Ok(Some(verifier))
}

impl Verifier {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let file: TrustFile = serde_json::from_str(raw)?;
        anyhow::ensure!(!file.trusted_keys.is_empty(), "trusted_keys is empty");
        anyhow::ensure!(
            (1..=MAX_BUNDLE_LIFETIME_SECONDS).contains(&file.max_lifetime_seconds),
            "max_lifetime_seconds must be between 1 and {MAX_BUNDLE_LIFETIME_SECONDS}"
        );
        // An empty list would read as "none" to one person and "any" to another.
        anyhow::ensure!(
            file.policies.as_ref().is_none_or(|p| !p.is_empty()),
            "policies is empty: list at least one, or leave it out to accept any signed policy"
        );
        Ok(Self {
            trust: mediatore_bundle::trust(&file.trusted_keys, file.signatures)?,
            max_lifetime: SignedDuration::from_secs(file.max_lifetime_seconds),
            policies: file
                .policies
                .map(|p| p.iter().map(|e| Accepted::parse(e)).collect())
                .transpose()?,
        })
    }

    /// Verify the bundle `me` carries and that `me`'s routes, destinations and deadline lie inside
    /// it at `now` (decision 5). Returns the verified payload.
    ///
    /// # Errors
    /// [`Refused`] naming the first check that failed. Nothing of the claim may be built then.
    pub fn check(&self, me: &Me, now: Timestamp) -> Result<BundlePayload, Refused> {
        let text = me.policy_bundle.as_deref().ok_or_else(|| Refused {
            kind: PolicyRefusal::Missing,
            detail: "the broker handed no policy bundle for the claim".to_owned(),
        })?;
        let envelope = Envelope::from_json(text.as_bytes())
            .map_err(|e| Refused::invalid(format!("the envelope: {e}")))?;
        let options = options_at(&self.trust, now).with_max_lifetime(self.max_lifetime);
        let payload = verify_under(&envelope, &self.trust, &options, verify_bundle)
            .map_err(|e| Refused::invalid(format!("{}: {e}", e.code())))?;
        let policy = &payload.content.policy;
        if let Some(accepted) = &self.policies
            && !accepted
                .iter()
                .any(|a| a.admits(&policy.namespace, &policy.name))
        {
            return Err(Refused::invalid(format!(
                "policy {}/{} is not one this pool accepts",
                policy.namespace, policy.name
            )));
        }
        inside(me, &payload, now)?;
        Ok(payload)
    }
}

/// Whether what the broker handed lies inside `bundle`.
fn inside(me: &Me, bundle: &BundlePayload, now: Timestamp) -> Result<(), Refused> {
    let direct = direct_egress(bundle);
    for route in &me.routes {
        match &route.audience {
            Some(audience) => granted(route, audience, bundle)?,
            None => bare(route, &direct)?,
        }
    }
    for endpoint in &me.egress {
        let named = bundle
            .content
            .audiences
            .iter()
            .any(|g| lists(&g.endpoints, endpoint));
        if !named && !direct.served.contains(&lowercase(endpoint)) {
            return Err(Refused::outside(format!(
                "the policy names no destination {endpoint}"
            )));
        }
    }
    let lease = SignedDuration::from_secs(i64::from(bundle.content.lease.max_duration_seconds));
    if me.expires_at.duration_since(now) > lease + CLOCK_SKEW {
        return Err(Refused::outside(format!(
            "the deadline {} is further away than the policy's lease of {}s",
            me.expires_at,
            lease.as_secs()
        )));
    }
    Ok(())
}

/// A route of an audience: one grant of that name lists the endpoint and covers every rule.
fn granted(route: &Route, audience: &str, bundle: &BundlePayload) -> Result<(), Refused> {
    let covered = bundle.content.audiences.iter().any(|g| {
        // A grant with no rules is every method and path; a route with none under a grant that
        // has some is wider than it.
        let rules = g.rules.is_empty()
            || (!route.rules.is_empty()
                && route.rules.iter().all(|r| {
                    g.rules.iter().any(|c| {
                        let ceiling = EndpointRule {
                            method: c.method.clone(),
                            path: c.path.clone(),
                        };
                        rule_covers(&ceiling, r)
                    })
                }));
        g.name == audience && lists(&g.endpoints, &route.endpoint) && rules
    });
    if covered {
        return Ok(());
    }
    Err(Refused::outside(format!(
        "the policy does not grant audience {audience} the route to {} with the rules it was handed",
        route.endpoint
    )))
}

/// A route of no audience: a direct egress entry the policy signs, reached bare, by the public
/// roots, under the key exchange the entry states.
fn bare(route: &Route, direct: &mediatore_bundle::DirectEgress) -> Result<(), Refused> {
    let endpoint = lowercase(&route.endpoint);
    if !direct.served.contains(&endpoint) {
        return Err(Refused::outside(format!(
            "the policy has no direct egress to {}",
            route.endpoint
        )));
    }
    let plain = route.credential == Credential::None
        && route.credential_header.is_none()
        && route.inject_port.is_none()
        && route.ca_pem.is_none()
        && route.traps_body == TrapsBody::Match;
    if !plain {
        return Err(Refused::outside(format!(
            "the direct egress to {} came with a credential, a CA or a mark only an audience has",
            route.endpoint
        )));
    }
    if direct.hybrid_only.contains(&endpoint) && route.key_exchange != KeyExchange::HybridOnly {
        return Err(Refused::outside(format!(
            "the policy signs {} hybrid-only and the route is not",
            route.endpoint
        )));
    }
    Ok(())
}

/// Whether a grant's `endpoints` (spelled `host:port`) list `endpoint`, as the broker reads them.
fn lists(endpoints: &[String], endpoint: &Endpoint) -> bool {
    let spelled = endpoint.to_string();
    endpoints.iter().any(|e| e.eq_ignore_ascii_case(&spelled))
}

fn lowercase(endpoint: &Endpoint) -> Endpoint {
    Endpoint {
        host: endpoint.host.to_ascii_lowercase(),
        ..endpoint.clone()
    }
}

/// Ask for the claim with `fetch` until it passes `verifier`, at most [`ATTEMPTS`] times for one
/// claim, `pause` apart (decision 6).
///
/// # Errors
/// `fetch`'s own error. A claim that never passed is `Ok(Err(..))`, with its last refusal.
pub async fn vetted<F, Fut>(
    verifier: &Verifier,
    pause: std::time::Duration,
    mut fetch: F,
) -> anyhow::Result<Result<Me, (Me, Refused)>>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<Me>>,
{
    let mut attempt = 0;
    let mut claim = None;
    loop {
        let me = fetch().await?;
        // The claim may have ended and another been bound meanwhile: that one starts afresh.
        if claim.replace(me.claim_uid) != Some(me.claim_uid) {
            attempt = 0;
        }
        attempt += 1;
        match verifier.check(&me, Timestamp::now()) {
            Ok(bundle) => {
                tracing::info!(
                    claim_uid = %me.claim_uid,
                    policy = %format!("{}/{}", bundle.content.policy.namespace, bundle.content.policy.name),
                    version = bundle.meta.version,
                    not_after = %bundle.meta.not_after,
                    "the claim's signed policy bundle verified, and what the broker handed lies inside it (ADR-0119)"
                );
                return Ok(Ok(me));
            }
            Err(refused) => {
                tracing::warn!(claim_uid = %me.claim_uid, attempt, attempts = ATTEMPTS, kind = %refused.kind, detail = %refused.detail, "the claim is refused against its signed policy bundle (ADR-0119)");
                if attempt >= ATTEMPTS {
                    return Ok(Err((me, refused)));
                }
            }
        }
        tokio::time::sleep(pause).await;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use mediatore_testkit::policy::{HybridKeys, hybrid_bundle};
    use sandboxpolicy_bundle::{BundleContent, BundleMeta};
    use sandboxpolicy_types as types;

    use super::*;

    const LEASE: i64 = 3600;

    fn now() -> Timestamp {
        "2026-12-29T12:00:00Z".parse().unwrap()
    }

    /// One audience `git` with two rules on one endpoint, one `open` with none, and one direct
    /// egress entry signed hybrid-only.
    fn content() -> BundleContent {
        let mut c = mediatore_testkit::policy::fresh_bundle(now(), 1)
            .payload
            .content;
        let mut git = c.audiences[0].clone();
        git.name = "git".into();
        git.endpoints = vec!["Git.foo.io:443".into()];
        git.rules = vec![
            types::EndpointRule {
                method: "GET".into(),
                path: "/team/**".into(),
            },
            types::EndpointRule {
                method: "POST".into(),
                path: "/team/*/push".into(),
            },
        ];
        let mut open = git.clone();
        open.name = "open".into();
        open.endpoints = vec!["open.foo.io:443".into()];
        open.rules = vec![];
        c.audiences = vec![git, open];
        c.egress = vec![
            types::EgressRule {
                endpoint: "direct.foo.io:443".into(),
                rules: vec![],
                key_exchange: types::KeyExchange::HybridOnly,
            }
            .into(),
        ];
        c.lease.max_duration_seconds = u32::try_from(LEASE).unwrap();
        c
    }

    fn meta() -> BundleMeta {
        BundleMeta {
            version: 7,
            issued_at: now() - SignedDuration::from_mins(5),
            not_after: now() + SignedDuration::from_mins(10),
        }
    }

    fn trust_json(keys: &HybridKeys, more: &serde_json::Value) -> String {
        let mut v = serde_json::json!({ "trusted_keys": [
            { "id": keys.ed25519_id, "algorithm": "ed25519", "public_key": keys.ed25519 },
            { "id": keys.ml_dsa_65_id, "algorithm": "ml-dsa-65", "public_key": keys.ml_dsa_65 },
        ]});
        for (k, x) in more.as_object().unwrap() {
            v[k] = x.clone();
        }
        v.to_string()
    }

    fn verifier_with(more: &serde_json::Value) -> Verifier {
        let (_, keys) = hybrid_bundle(meta(), content());
        Verifier::parse(&trust_json(&keys, more)).unwrap()
    }

    fn verifier() -> Verifier {
        verifier_with(&serde_json::json!({}))
    }

    fn rule(method: &str, path: &str) -> EndpointRule {
        EndpointRule {
            method: method.into(),
            path: path.into(),
        }
    }

    fn route(audience: Option<&str>, endpoint: &str, rules: &[(&str, &str)]) -> Route {
        serde_json::from_value(serde_json::json!({
            "audience": audience,
            "endpoint": endpoint.parse::<Endpoint>().unwrap(),
            "rules": rules.iter().map(|(m, p)| rule(m, p)).collect::<Vec<_>>(),
            "credential": if audience.is_some() { "token" } else { "none" },
            "key_exchange": if audience.is_some() { "hybrid-first" } else { "hybrid-only" },
        }))
        .unwrap()
    }

    fn envelope(c: BundleContent) -> String {
        serde_json::to_string(&hybrid_bundle(meta(), c).0).unwrap()
    }

    /// What an honest broker answers under [`content`].
    fn me() -> Me {
        let egress = ["direct.foo.io:443", "git.foo.io:443", "open.foo.io:443"]
            .map(|e| e.parse::<Endpoint>().unwrap());
        serde_json::from_value(serde_json::json!({
            "claim_uid": "6e1b1f5e-2f0a-4c39-9b52-0f1f6a3d8c11",
            "subject": { "issuer": "https://id.example.com", "id": "alice" },
            "expires_at": now() + SignedDuration::from_secs(LEASE),
            "workload": { "image": "registry.internal:5000/sandbox:latest", "args": ["/usr/bin/agent"] },
            "egress": egress,
            "routes": [
                route(None, "direct.foo.io:443", &[]),
                route(Some("git"), "git.foo.io:443", &[("GET", "/team/a/**")]),
                route(Some("open"), "open.foo.io:443", &[]),
            ],
            "policy_bundle": envelope(content()),
        }))
        .unwrap()
    }

    fn refused(v: &Verifier, me: &Me) -> (PolicyRefusal, String) {
        let r = v.check(me, now()).expect_err("refused");
        (r.kind, r.detail)
    }

    #[test]
    fn an_answer_inside_the_signed_policy_is_accepted() {
        let payload = verifier().check(&me(), now()).unwrap();
        assert_eq!(payload.meta.version, 7);
        // Narrower than the policy is the broker's to choose: fewer routes, no destination.
        let mut narrow = me();
        narrow.routes.truncate(1);
        narrow.egress.clear();
        verifier().check(&narrow, now()).unwrap();
    }

    #[test]
    fn a_claim_without_a_bundle_is_refused_as_missing() {
        let mut m = me();
        m.policy_bundle = None;
        assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Missing);
    }

    #[test]
    fn a_bundle_that_lost_or_forged_either_half_is_refused() {
        let (envelope, _) = hybrid_bundle(meta(), content());
        assert_eq!(envelope.signatures.len(), 2);
        for half in 0..2 {
            let mut stripped = envelope.clone();
            stripped.signatures.remove(half);
            let mut forged = envelope.clone();
            let other = hybrid_bundle(
                BundleMeta {
                    version: 8,
                    ..meta()
                },
                content(),
            )
            .0;
            forged.signatures[half] = other.signatures[half].clone();
            for (case, env) in [("stripped", stripped), ("forged", forged)] {
                let mut m = me();
                m.policy_bundle = Some(serde_json::to_string(&env).unwrap());
                let (kind, detail) = refused(&verifier(), &m);
                assert_eq!(kind, PolicyRefusal::Invalid, "{case} {half}");
                assert!(
                    detail.contains("HybridIncomplete"),
                    "{case} {half}: {detail}"
                );
            }
        }
    }

    #[test]
    fn a_bundle_out_of_its_window_or_signed_to_live_too_long_is_refused() {
        let at = |minutes: i64| now() + SignedDuration::from_mins(minutes);
        let v = verifier();
        assert!(
            v.check(&me(), at(11))
                .unwrap_err()
                .detail
                .contains("Expired")
        );
        assert!(v.check(&me(), at(-7)).is_err(), "not issued yet");
        // The bundle lives 15 minutes.
        let short = verifier_with(&serde_json::json!({ "max_lifetime_seconds": 899 }));
        assert!(refused(&short, &me()).1.contains("LifetimeTooLong"));
        let exact = verifier_with(&serde_json::json!({ "max_lifetime_seconds": 900 }));
        exact.check(&me(), now()).unwrap();
    }

    #[test]
    fn an_oversized_or_unreadable_envelope_is_refused_before_a_signature_is_checked() {
        let mut m = me();
        m.policy_bundle = Some("{".into());
        assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Invalid);
        m.policy_bundle = Some(" ".repeat(mediatore_bundle::MAX_ENVELOPE_BYTES + 1));
        assert!(refused(&verifier(), &m).1.contains("1048576"));
        let mut many = hybrid_bundle(meta(), content()).0;
        while many.signatures.len() <= mediatore_bundle::MAX_SIGNATURES {
            many.signatures.push(many.signatures[0].clone());
        }
        m.policy_bundle = Some(serde_json::to_string(&many).unwrap());
        assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Invalid);
    }

    #[test]
    fn only_the_policies_the_pool_lists_are_accepted() {
        let policy = content().policy;
        let (ns, name) = (policy.namespace.as_str(), policy.name.as_str());
        for good in [format!("{ns}/{name}"), format!("{ns}/*")] {
            verifier_with(&serde_json::json!({ "policies": ["other/one", good] }))
                .check(&me(), now())
                .unwrap();
        }
        for other in [
            format!("{ns}/other"),
            format!("other/{name}"),
            "other/*".to_owned(),
        ] {
            let v = verifier_with(&serde_json::json!({ "policies": [other] }));
            assert_eq!(refused(&v, &me()).0, PolicyRefusal::Invalid, "{other}");
        }
    }

    #[test]
    fn a_route_wider_than_its_grant_is_refused() {
        let cases = [
            (
                "an audience the policy does not name",
                route(Some("mail"), "git.foo.io:443", &[("GET", "/team/a")]),
            ),
            (
                "another audience's endpoint",
                route(Some("git"), "open.foo.io:443", &[("GET", "/team/a")]),
            ),
            (
                "another port",
                route(Some("git"), "git.foo.io:8443", &[("GET", "/team/a")]),
            ),
            (
                "a wider path",
                route(Some("git"), "git.foo.io:443", &[("GET", "/**")]),
            ),
            (
                "another method",
                route(Some("git"), "git.foo.io:443", &[("DELETE", "/team/a")]),
            ),
            (
                "one good rule and one bad",
                route(
                    Some("git"),
                    "git.foo.io:443",
                    &[("GET", "/team/a"), ("GET", "/other")],
                ),
            ),
            (
                "no rules, which is every path",
                route(Some("git"), "git.foo.io:443", &[]),
            ),
            (
                "no audience, to an audience's endpoint",
                route(None, "git.foo.io:443", &[]),
            ),
            (
                "no audience, to a host the policy does not name",
                route(None, "evil.example.com:443", &[]),
            ),
        ];
        for (case, bad) in cases {
            let mut m = me();
            m.routes.push(bad);
            assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Outside, "{case}");
        }
    }

    #[test]
    fn a_direct_route_is_reached_bare_and_as_strictly_as_it_is_signed() {
        type Edit = fn(&mut Route);
        let edits: [(&str, Edit); 6] = [
            ("a token", |r| r.credential = Credential::Token),
            ("a header", |r| r.credential_header = Some("x-key".into())),
            ("the inject port", |r| r.inject_port = Some(3140)),
            ("a CA of the broker's", |r| r.ca_pem = Some("pem".into())),
            ("a body left unmatched", |r| r.traps_body = TrapsBody::Skip),
            ("a classical fallback", |r| {
                r.key_exchange = KeyExchange::HybridFirst;
            }),
        ];
        for (case, edit) in edits {
            let mut m = me();
            edit(&mut m.routes[0]);
            assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Outside, "{case}");
        }
    }

    #[test]
    fn a_destination_or_a_deadline_outside_the_policy_is_refused() {
        let mut m = me();
        m.egress.push("evil.example.com:443".parse().unwrap());
        assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Outside);
        let mut m = me();
        m.expires_at = now() + SignedDuration::from_secs(LEASE + 60);
        verifier().check(&m, now()).unwrap();
        m.expires_at += SignedDuration::from_secs(1);
        assert_eq!(refused(&verifier(), &m).0, PolicyRefusal::Outside);
    }

    #[test]
    fn a_trust_file_that_could_be_misread_stops_the_guest() {
        let (_, keys) = hybrid_bundle(meta(), content());
        for (case, more) in [
            (
                "an unknown field",
                serde_json::json!({ "signature": "any" }),
            ),
            ("no keys", serde_json::json!({ "trusted_keys": [] })),
            (
                "a zero lifetime",
                serde_json::json!({ "max_lifetime_seconds": 0 }),
            ),
            (
                "over a day",
                serde_json::json!({ "max_lifetime_seconds": 86_401 }),
            ),
            (
                "an empty policy list",
                serde_json::json!({ "policies": [] }),
            ),
            (
                "a bare policy name",
                serde_json::json!({ "policies": ["agent"] }),
            ),
            (
                "a wildcard namespace",
                serde_json::json!({ "policies": ["*/agent"] }),
            ),
            ("three parts", serde_json::json!({ "policies": ["a/b/c"] })),
            (
                "another requirement",
                serde_json::json!({ "signatures": "none" }),
            ),
        ] {
            assert!(
                Verifier::parse(&trust_json(&keys, &more)).is_err(),
                "{case}"
            );
        }
        // Hybrid is the default, so one algorithm alone is refused, and `any` is by name.
        let one = |more: &str| {
            format!(
                r#"{{"trusted_keys":[{{"id":"{}","public_key":"{}"}}]{more}}}"#,
                keys.ed25519_id, keys.ed25519
            )
        };
        assert!(Verifier::parse(&one("")).is_err());
        assert!(Verifier::parse(&one(r#","signatures":"any""#)).is_ok());
    }

    #[test]
    fn verification_is_off_only_when_no_file_is_named_and_none_is_there() {
        let dir = std::env::temp_dir().join(format!("bundle-trust-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("trust.json");
        assert!(load_from(None, &file).unwrap().is_none());
        assert!(
            load_from(Some(&file), &dir.join("other")).is_err(),
            "named and missing"
        );
        // A dangling link is not an absent file.
        std::os::unix::fs::symlink(dir.join("gone"), &file).unwrap();
        assert!(load_from(None, &file).is_err());
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "{}").unwrap();
        assert!(load_from(None, &file).is_err(), "there and unreadable");
        let (_, keys) = hybrid_bundle(meta(), content());
        std::fs::write(&file, trust_json(&keys, &serde_json::json!({}))).unwrap();
        assert!(load_from(None, &file).unwrap().is_some());
        assert!(
            load_from(Some(&file), &dir.join("other"))
                .unwrap()
                .is_some()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A fresh answer, valid at the real clock [`vetted`] reads.
    fn live(good: bool) -> Me {
        let at = Timestamp::now();
        let meta = BundleMeta {
            version: 7,
            issued_at: at - SignedDuration::from_mins(1),
            not_after: at + SignedDuration::from_mins(10),
        };
        let mut m = me();
        m.expires_at = at + SignedDuration::from_secs(60);
        m.policy_bundle =
            good.then(|| serde_json::to_string(&hybrid_bundle(meta, content()).0).unwrap());
        m
    }

    async fn ask(answers: Vec<Me>) -> (Result<Me, (Me, Refused)>, usize) {
        let left = RefCell::new(VecDeque::from(answers));
        let got = vetted(&verifier(), std::time::Duration::ZERO, || {
            let next = left.borrow_mut().pop_front();
            async move { next.ok_or_else(|| anyhow::anyhow!("asked once too often")) }
        })
        .await
        .unwrap();
        let unasked = left.borrow().len();
        (got, unasked)
    }

    #[tokio::test]
    async fn a_refused_claim_is_asked_for_again_and_given_up_after_the_third_time() {
        let (got, unasked) = ask(vec![live(false), live(true)]).await;
        assert!(got.is_ok(), "the second answer passed");
        assert_eq!(unasked, 0);
        let (got, unasked) = ask(vec![live(false), live(false), live(false), live(true)]).await;
        assert_eq!(got.unwrap_err().1.kind, PolicyRefusal::Missing);
        assert_eq!(unasked, 1, "not asked a fourth time");
        // Another claim bound meanwhile has its own three.
        let mut other = live(false);
        other.claim_uid = uuid::Uuid::new_v4();
        let (got, _) = ask(vec![
            live(false),
            live(false),
            other.clone(),
            other,
            live(true),
        ])
        .await;
        assert!(got.is_ok());
    }
}
