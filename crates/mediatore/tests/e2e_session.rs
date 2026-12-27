// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The Dex path end to end (ADR-0013) over real HTTP listeners, `dev_mode` for the peer
//! identity and the binder: the caller delegates its refresh token with the claim, the
//! envelope lands sealed in the record, every `POST /v1/token` refreshes the session first
//! (rotation, fresh groups), an outage is a `503` that revokes nothing, a refusal upstream
//! or at the group gate releases the claim, and a looping workload hits the per-claim
//! limit before any upstream call.

use std::future::IntoFuture;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::SignedDuration;
use mediatore_api::{AppState, Limiter, NamespaceGrant, Namespaces};
use mediatore_entra::{Backend, IssuerConfig, SessionConfig, Validator};
use mediatore_proto::{
    ClaimRequest, ClaimResponse, ErrorBody, NodeRegistration, Secret, TokenResponse, Workload,
};
use mediatore_spire::{MemoryEntries, Naming};
use mediatore_store::seal::{LocalKeySealer, Sealer, TransitConfig, TransitSealer};
use mediatore_store::{ClaimStore, MemoryStore};
use mediatore_sts::{Sts, SubjectPrefixes};
use mediatore_testkit::FakeIdp;
use mediatore_testkit::FakeTransit;

/// Throwaway P-256 key for the e2e STS. Test material only; never reuse.
const STS_TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnjPFPJtOewKuQZS0
WTXasKCqUusD6hs+6AaBUWw5lOyhRANCAAQy0awwI1IJ/BKoy/Zj4KtfYOiJOaX2
bVIP4yKaVz1Zp2QNVZJ0t2NIXK0K55dfgdM/B4JF09EKDd/q/nHoAfis
-----END PRIVATE KEY-----
";

const TRUST_DOMAIN: &str = "sandbox.test";
const AUDIENCE: &str = "grafana.test";
/// A `via: secret` audience of the same claims (ADR-0032), for the session check of ADR-0099.
const SECRET_AUDIENCE: &str = "grafana-secret.test";
const SECRET_VALUE: &str = "grafana-operator-key";
const REQUIRED_GROUP: &str = "firestoned:sandbox-users";
/// The group the namespace map lists for [`MAPPED_NAMESPACE`] in [`Harness::start_mapped`].
const TEAM_GROUP: &str = "firestoned:team-a";
const MAPPED_NAMESPACE: &str = "team-a";
const PEER_HEADER: &str = "x-mediatore-peer-spiffe-id";
const EK_HASH: &str = "72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8";

struct Harness {
    idp: FakeIdp,
    store: Arc<MemoryStore>,
    entries: Arc<MemoryEntries>,
    user_url: String,
    sandbox_url: String,
    http: reqwest::Client,
    /// The namespace a claim names: `None` under the single form, [`MAPPED_NAMESPACE`] under
    /// the map.
    namespace: Option<String>,
}

impl Harness {
    async fn start(rate_per_minute: u32) -> Self {
        Self::start_with(
            rate_per_minute,
            Arc::new(LocalKeySealer::new([3u8; 32])),
            None,
            false,
            mediatore_api::SESSION_VERDICT_WINDOW,
        )
        .await
    }

    /// The same broker with `window` for a passed session check in place of the minute
    /// (ADR-0099 decision 1), so a test sees what happens once it has run out.
    async fn start_windowed(rate_per_minute: u32, window: std::time::Duration) -> Self {
        Self::start_with(
            rate_per_minute,
            Arc::new(LocalKeySealer::new([3u8; 32])),
            None,
            false,
            window,
        )
        .await
    }

    /// The same broker with a namespace map (ADR-0046): [`MAPPED_NAMESPACE`] for the holders of
    /// [`TEAM_GROUP`] at the fake issuer, on top of the issuer's own gate.
    async fn start_mapped(rate_per_minute: u32) -> Self {
        Self::start_with(
            rate_per_minute,
            Arc::new(LocalKeySealer::new([3u8; 32])),
            None,
            true,
            mediatore_api::SESSION_VERDICT_WINDOW,
        )
        .await
    }

    /// The same broker with a `subject_prefix` on its one issuer (ADR-0071, ADR-0073).
    async fn start_prefixed(rate_per_minute: u32, prefix: &str) -> Self {
        Self::start_with(
            rate_per_minute,
            Arc::new(LocalKeySealer::new([3u8; 32])),
            Some(prefix),
            false,
            mediatore_api::SESSION_VERDICT_WINDOW,
        )
        .await
    }

    /// The broker over the transit sealer (ADR-0015), against a fake `OpenBao`.
    async fn start_on_transit(rate_per_minute: u32) -> (Self, FakeTransit) {
        let fake = FakeTransit::spawn("mediatore", "sa-jwt", "mediatore").await;
        let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let token_file = dir.join("token");
        std::fs::write(&token_file, "sa-jwt").unwrap();
        let sealer = TransitSealer::connect(&TransitConfig {
            url: fake.url.clone(),
            ca_file: None,
            mount: "transit".into(),
            key: "mediatore".into(),
            role: "mediatore".into(),
            token_file,
            auth_mount: "kubernetes".into(),
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
        })
        .await
        .expect("the probe round-trips");
        (
            Self::start_with(
                rate_per_minute,
                Arc::new(sealer),
                None,
                false,
                mediatore_api::SESSION_VERDICT_WINDOW,
            )
            .await,
            fake,
        )
    }

    #[allow(clippy::too_many_lines)] // every AppState and IssuerConfig field, listed in full
    async fn start_with(
        rate_per_minute: u32,
        sealer: Arc<dyn Sealer>,
        subject_prefix: Option<&str>,
        mapped: bool,
        verdict_window: std::time::Duration,
    ) -> Self {
        let idp = FakeIdp::start().await;
        let (namespaces, namespace) = if mapped {
            let grant = NamespaceGrant {
                groups: vec![TEAM_GROUP.into()],
                issuers: vec![idp.issuer.clone()],
            };
            (
                Namespaces::Map([(MAPPED_NAMESPACE.to_owned(), grant)].into()),
                Some(MAPPED_NAMESPACE.to_owned()),
            )
        } else {
            (Namespaces::Single("sandboxes".into()), None)
        };
        let sts = Sts::new(
            "https://mediatore.test",
            "e2e-1",
            STS_TEST_KEY.as_bytes(),
            SignedDuration::from_mins(15),
        )
        .expect("sts")
        .with_subject_prefixes(
            SubjectPrefixes::new([(idp.issuer.as_str(), subject_prefix)]).expect("one prefix"),
        );
        let store = MemoryStore::shared();
        let entries = Arc::new(MemoryEntries::default());
        let state = Arc::new(AppState {
            key_exchanges: std::collections::BTreeMap::new(),
            tripwires: mediatore_api::Tripwires::default(),
            telemetry: mediatore_api::Telemetry::disabled(),
            inject: std::collections::BTreeMap::new(),
            inject_port: None,
            audience_catalog: None,
            logs: None,
            log_limiter: Limiter::per_second(2),
            log_budget: mediatore_api::LogBudget::default(),
            log_wakes: mediatore_api::LogWakes::default(),
            load: mediatore_api::Load::default(),
            accept_shared_gateway_authorizer: false,
            scopes: std::collections::BTreeMap::new(),
            store: store.clone(),
            spire: entries.clone(),
            naming: Naming {
                trust_domain: TRUST_DOMAIN.into(),
            },
            validator: Validator::new(vec![IssuerConfig {
                key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
                url: idp.issuer.clone(),
                backend: Backend::Sts,
                client_id: "mediatore".into(),
                subject_claim: "preferred_username".into(),
                required_group: Some(REQUIRED_GROUP.into()),
                required_groups: None,
                allow_any_authenticated: false,
                session: Some(SessionConfig {
                    client_id: "mediatore".into(),
                    client_secret_file: None,
                }),
                ca_file: None,
                entra: None,
                groups_claim: None,
                subject_prefix: subject_prefix.map(ToOwned::to_owned),
                subject_qualifier: None,
                single_account_system: false,
                authorized_parties: None,
                allow_any_authorized_party: false,
            }]),
            sts: Some(sts),
            audiences: vec![AUDIENCE.into(), SECRET_AUDIENCE.into()],
            obo_audiences: vec![],
            egress: std::collections::BTreeMap::new(),
            rules: std::collections::BTreeMap::new(),
            cas: std::collections::BTreeMap::new(),
            no_credential: std::collections::BTreeSet::new(),
            secrets: secrets(),
            delegated: std::collections::BTreeMap::new(),
            registries: std::collections::BTreeMap::new(),
            registry_audiences: None,
            policy_egress: None,
            sandboxes: None,
            namespaces,
            max_ttl_seconds: mediatore_proto::DEFAULT_MAX_TTL_SECONDS,
            sealer: Some(sealer),
            limiter: Limiter::new(rate_per_minute).with_verdict_window(verdict_window),
            dev_mode: true,
            gateways: vec![],
        });
        let user = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sandbox = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_url = format!("http://{}", user.local_addr().unwrap());
        let sandbox_url = format!("http://{}", sandbox.local_addr().unwrap());
        tokio::spawn(axum::serve(user, mediatore_api::user_router(state.clone())).into_future());
        tokio::spawn(axum::serve(sandbox, mediatore_api::sandbox_router(state)).into_future());
        mediatore_proto::tls::ensure_provider();
        Self {
            idp,
            store,
            entries,
            user_url,
            sandbox_url,
            http: reqwest::Client::new(),
            namespace,
        }
    }

    async fn register_node(&self) {
        let resp = self
            .http
            .post(format!("{}/v1/nodes", self.sandbox_url))
            .header(
                PEER_HEADER,
                format!("spiffe://{TRUST_DOMAIN}/banlieue/node/{EK_HASH}"),
            )
            .json(&NodeRegistration {
                ek_hash: EK_HASH.into(),
                attestation: None,
                dmi_uuid: uuid::Uuid::new_v4(),
                hostname: "pool-a-7".into(),
                provider: None,
                username_hash_len: Some(mediatore_proto::USERNAME_HASH_LEN_DECLARED),
                proxy_user: false,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    async fn claim(&self, id_token: &str, refresh_token: Option<&str>) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/claims", self.user_url))
            .bearer_auth(id_token)
            .json(&ClaimRequest {
                namespace: self.namespace.clone(),
                pool_ref: Some("pool-a".into()),
                pool_selector: None,
                selection: None,
                ttl_seconds: 3600,
                audiences: vec![AUDIENCE.into(), SECRET_AUDIENCE.into()],
                workload: Workload {
                    image: "registry.internal:5000/sandbox:latest".into(),
                    args: vec![],
                    restart: mediatore_proto::RestartPolicy::Always,
                    logs: false,
                },
                refresh_token: refresh_token.map(|t| Secret(t.to_owned())),
                policy_ref: None,
                delegations: vec![],
            })
            .send()
            .await
            .unwrap()
    }

    /// Log in, delegate, and get the claim bound to the registered node.
    async fn bound_claim(&self, login: &str) -> (ClaimResponse, String) {
        self.register_node().await;
        let (id_token, refresh_token) = self.idp.session(login, "mediatore");
        let resp = self.claim(&id_token, Some(&refresh_token)).await;
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
        let claim: ClaimResponse = resp.json().await.unwrap();
        assert!(claim.ready, "dev binder binds at once");
        (claim, refresh_token)
    }

    async fn token(&self, claim: &ClaimResponse) -> reqwest::Response {
        self.token_for(claim, AUDIENCE).await
    }

    async fn token_for(&self, claim: &ClaimResponse, audience: &str) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/token", self.sandbox_url))
            .header(
                PEER_HEADER,
                format!(
                    "spiffe://{TRUST_DOMAIN}/banlieue/claim/{}",
                    claim.uid.unwrap()
                ),
            )
            .json(&mediatore_proto::TokenRequest {
                audience: audience.into(),
            })
            .send()
            .await
            .unwrap()
    }
}

/// The one `via: secret` audience: `refuse` for a session-less issuer, which this one is not.
fn secrets() -> std::collections::BTreeMap<String, mediatore_api::AudienceSecret> {
    [(
        SECRET_AUDIENCE.to_owned(),
        mediatore_api::AudienceSecret {
            value: Secret(SECRET_VALUE.into()),
            header: "authorization".into(),
            extra_headers: vec![],
            ttl: SignedDuration::from_mins(15),
            sessionless: mediatore_api::Sessionless::Refuse,
        },
    )]
    .into()
}

/// The payload of a JWT, unverified: what the e2e asserts on after the broker verified.
fn payload(token: &str) -> serde_json::Value {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

async fn error_code(resp: reqwest::Response) -> (u16, String) {
    let status = resp.status().as_u16();
    let body: ErrorBody = resp.json().await.unwrap();
    (status, body.error)
}

#[tokio::test]
async fn a_session_issuer_requires_the_delegation() {
    let h = Harness::start(10).await;
    let (id_token, _) = h.idp.session("octocat", "mediatore");
    let resp = h.claim(&id_token, None).await;
    assert_eq!(error_code(resp).await, (400, "session_required".into()));
    assert_eq!(h.store.list_claims().await.unwrap().len(), 0);
}

#[tokio::test]
async fn the_envelope_lands_in_the_record_and_every_issue_refreshes_first() {
    let h = Harness::start(10).await;
    let (claim, refresh_token) = h.bound_claim("octocat").await;
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    let before = rec.refresh.clone().expect("sealed envelope in the record");
    assert_ne!(before.ciphertext, refresh_token.as_bytes());

    let resp = h.token(&claim).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let tok: TokenResponse = resp.json().await.unwrap();
    assert_eq!(tok.subject.id, "octocat");
    assert_eq!(h.idp.refreshes(), 1, "one refresh per issue");
    assert!(
        !h.idp.is_live(&refresh_token),
        "the delegated token was rotated away"
    );
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert_ne!(
        rec.refresh.unwrap(),
        before,
        "the rotated token was re-sealed into the record"
    );

    // The groups in the minted token are the issuer's current ones, not the login's.
    h.idp
        .set_groups("octocat", &[REQUIRED_GROUP, "firestoned:dev"]);
    let tok: TokenResponse = h.token(&claim).await.json().await.unwrap();
    let groups = payload(&tok.access_token)["groups"].clone();
    assert_eq!(
        groups,
        serde_json::json!([REQUIRED_GROUP, "firestoned:dev"]),
        "fresh groups"
    );
    assert_eq!(h.idp.refreshes(), 2);
}

#[tokio::test]
async fn fresh_groups_are_minted_under_the_issuers_prefix() {
    // ADR-0073: the issuer's `subject_prefix` qualifies each fresh group as it does `sub`.
    let h = Harness::start_prefixed(10, "dex:").await;
    let (claim, _) = h.bound_claim("octocat").await;
    h.idp
        .set_groups("octocat", &[REQUIRED_GROUP, "firestoned:dev"]);
    let resp = h.token(&claim).await;
    assert_eq!(resp.status(), 200);
    let tok: TokenResponse = resp.json().await.unwrap();
    let claims = payload(&tok.access_token);
    assert_eq!(claims["sub"], "dex:octocat");
    assert_eq!(
        claims["groups"],
        serde_json::json!([format!("dex:{REQUIRED_GROUP}"), "dex:firestoned:dev"]),
        "fresh groups, each behind the prefix, in the issuer's order"
    );
    // The record and the response keep the upstream's spelling: the prefix is in the token
    // alone (ADR-0073 decision 4).
    assert_eq!(tok.subject.id, "octocat");
}

#[tokio::test]
async fn an_issuer_outage_is_503_and_revokes_nothing() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    h.idp.set_down(true);
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (503, "upstream_unavailable".into()));
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_none(), "an outage is not a revocation");
    assert_eq!(h.entries.names().len(), 1, "the entry stays");
    h.idp.set_down(false);
    assert_eq!(h.token(&claim).await.status(), 200);
}

#[tokio::test]
async fn a_session_revoked_upstream_releases_the_claim_at_once() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    assert_eq!(h.token(&claim).await.status(), 200);
    h.idp.revoke("octocat");
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (403, "session_revoked".into()));
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_some(), "record revoked");
    assert!(rec.refresh.is_none(), "envelope dropped");
    assert_eq!(h.entries.names().len(), 0, "entry retracted");
    // Even if the issuer relented, the claim is gone for good.
    let resp = h.token(&claim).await;
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn a_login_that_left_the_group_releases_the_claim_at_the_next_issue() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    h.idp.set_groups("octocat", &["firestoned:other"]);
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (403, "session_revoked".into()));
    assert!(
        h.store
            .get_claim(claim.uid.unwrap())
            .await
            .unwrap()
            .revoked_at
            .is_some()
    );
    assert_eq!(h.entries.names().len(), 0);
}

/// The namespace map is read again with the groups of every refresh: a login still in the
/// issuer's gated group but no longer in a group the claim's namespace lists loses the claim
/// at the next issue, as one that left the gated group does.
#[tokio::test]
async fn a_login_that_left_the_namespaces_group_releases_the_claim_at_the_next_issue() {
    let h = Harness::start_mapped(10).await;
    h.idp.set_groups("octocat", &[REQUIRED_GROUP, TEAM_GROUP]);
    let (claim, _) = h.bound_claim("octocat").await;
    assert_eq!(h.token(&claim).await.status(), 200, "the claim issues");
    h.idp.set_groups("octocat", &[REQUIRED_GROUP]);
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (403, "forbidden".into()));
    assert!(
        h.store
            .get_claim(claim.uid.unwrap())
            .await
            .unwrap()
            .revoked_at
            .is_some(),
        "the claim is released"
    );
    assert_eq!(h.entries.names().len(), 0, "entry retracted");
    // Back in the namespace's group: the claim stays released.
    h.idp.set_groups("octocat", &[REQUIRED_GROUP, TEAM_GROUP]);
    assert_eq!(h.token(&claim).await.status(), 403);
}

#[tokio::test]
async fn a_delegated_token_the_issuer_never_issued_fails_the_first_issue() {
    let h = Harness::start(10).await;
    h.register_node().await;
    let (id_token, _) = h.idp.session("octocat", "mediatore");
    let resp = h.claim(&id_token, Some("rt-made-up")).await;
    assert_eq!(
        resp.status(),
        201,
        "delegation is checked at use, not at creation"
    );
    let claim: ClaimResponse = resp.json().await.unwrap();
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (403, "session_revoked".into()));
    assert_eq!(h.entries.names().len(), 0);
}

#[tokio::test]
async fn the_limit_is_per_claim_and_ahead_of_the_upstream_call() {
    let h = Harness::start(2).await;
    let (claim, _) = h.bound_claim("octocat").await;
    assert_eq!(h.token(&claim).await.status(), 200);
    assert_eq!(h.token(&claim).await.status(), 200);
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (429, "rate_limited".into()));
    assert_eq!(
        h.idp.refreshes(),
        2,
        "the third request never reached the issuer"
    );
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_none());
}

#[tokio::test]
async fn concurrent_issues_for_one_claim_refresh_one_at_a_time() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    let (a, b, c) = tokio::join!(h.token(&claim), h.token(&claim), h.token(&claim));
    for resp in [a, b, c] {
        assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    }
    assert_eq!(
        h.idp.refreshes(),
        3,
        "each issue refreshed, none reused a spent token"
    );
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_none());
}

#[tokio::test]
async fn on_transit_the_envelope_is_openbao_ciphertext_and_every_issue_opens_and_reseals_it() {
    let (h, fake) = Harness::start_on_transit(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    let before = rec.refresh.clone().expect("sealed envelope in the record");
    assert_eq!(before.key_id, "transit:transit/mediatore");
    assert!(before.ciphertext.starts_with(b"vault:v1:"));
    assert_eq!(before.nonce.len(), 0);
    let (enc, dec) = (fake.encrypts(), fake.decrypts());
    assert_eq!(h.token(&claim).await.status(), 200);
    assert_eq!(
        (fake.encrypts(), fake.decrypts()),
        (enc + 1, dec + 1),
        "one decrypt to refresh, one encrypt to re-seal the rotated token"
    );
    let after = h
        .store
        .get_claim(claim.uid.unwrap())
        .await
        .unwrap()
        .refresh
        .unwrap();
    assert_ne!(after.ciphertext, before.ciphertext, "re-sealed");
    assert_eq!(h.idp.refreshes(), 1);
}

#[tokio::test]
async fn an_openbao_outage_is_503_and_revokes_nothing() {
    let (h, fake) = Harness::start_on_transit(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    fake.set_down(true);
    let resp = h.token(&claim).await;
    assert_eq!(error_code(resp).await, (503, "sealer_unavailable".into()));
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_none(), "an outage is not a revocation");
    assert!(rec.refresh.is_some(), "the envelope stays");
    assert_eq!(h.entries.names().len(), 1, "the entry stays");
    assert_eq!(h.idp.refreshes(), 0, "nothing reached the issuer");
    fake.set_down(false);
    assert_eq!(h.token(&claim).await.status(), 200);
}

#[tokio::test]
async fn on_transit_a_claim_cannot_be_created_while_openbao_is_away() {
    let (h, fake) = Harness::start_on_transit(10).await;
    h.register_node().await;
    let (id_token, refresh_token) = h.idp.session("octocat", "mediatore");
    fake.set_down(true);
    let resp = h.claim(&id_token, Some(&refresh_token)).await;
    assert_eq!(error_code(resp).await, (503, "sealer_unavailable".into()));
    assert_eq!(
        h.store.list_claims().await.unwrap().len(),
        0,
        "no record on a plaintext"
    );
}

#[tokio::test]
async fn on_transit_a_token_revoked_at_openbao_is_exchanged_again_without_a_failed_issue() {
    let (h, fake) = Harness::start_on_transit(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    let logins = fake.logins();
    fake.revoke_tokens();
    assert_eq!(h.token(&claim).await.status(), 200);
    assert_eq!(fake.logins(), logins + 1);
}

/// ADR-0099 decision 1: a `secret` issue waits for the session check; a pass stands for the next
/// `secret` issue within the window, while the STS refreshes at every issue as before.
#[tokio::test]
async fn a_secret_issue_waits_for_the_session_check_and_reuses_a_pass_within_the_window() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    let resp = h.token_for(&claim, SECRET_AUDIENCE).await;
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let tok: TokenResponse = resp.json().await.unwrap();
    assert_eq!(tok.access_token, SECRET_VALUE);
    assert_eq!(h.idp.refreshes(), 1, "the secret issue refreshed first");
    assert_eq!(h.token_for(&claim, SECRET_AUDIENCE).await.status(), 200);
    assert_eq!(h.idp.refreshes(), 1, "within the window: no call upstream");
    assert_eq!(h.token(&claim).await.status(), 200);
    assert_eq!(h.idp.refreshes(), 2, "the STS refreshes at every issue");
}

/// The cut itself: once the identity provider refuses the session, the next `secret` issue past
/// the window releases the claim and hands nothing out.
#[tokio::test]
async fn a_secret_audience_is_cut_once_the_session_is_refused_upstream() {
    let h = Harness::start_windowed(10, std::time::Duration::ZERO).await;
    let (claim, _) = h.bound_claim("octocat").await;
    assert_eq!(h.token_for(&claim, SECRET_AUDIENCE).await.status(), 200);
    h.idp.revoke("octocat");
    let resp = h.token_for(&claim, SECRET_AUDIENCE).await;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap();
    assert_eq!(status, 403, "{text}");
    assert!(
        text.contains("session_revoked") && !text.contains(SECRET_VALUE),
        "{text}"
    );
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_some(), "the claim is released");
    assert_eq!(h.entries.names().len(), 0, "entry retracted");
}

/// A failed check is never remembered: an outage answers `503` and the next issue asks again.
#[tokio::test]
async fn a_failed_session_check_is_never_remembered() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    h.idp.set_down(true);
    let resp = h.token_for(&claim, SECRET_AUDIENCE).await;
    assert_eq!(error_code(resp).await, (503, "upstream_unavailable".into()));
    h.idp.set_down(false);
    assert_eq!(h.token_for(&claim, SECRET_AUDIENCE).await.status(), 200);
    assert_eq!(
        h.idp.refreshes(),
        1,
        "the issue after the outage checked again"
    );
}

/// ADR-0099 decision 4 over real HTTP: a block on the subject cuts its running claim at the next
/// issue and refuses its next claim; lifted, the subject claims again.
#[tokio::test]
async fn a_blocked_subject_loses_its_claim_and_claims_nothing_until_the_block_is_lifted() {
    let h = Harness::start(10).await;
    let (claim, _) = h.bound_claim("octocat").await;
    assert_eq!(h.token_for(&claim, SECRET_AUDIENCE).await.status(), 200);
    let now = jiff::Timestamp::now();
    h.store
        .put_subject_block(mediatore_store::SubjectBlock {
            issuer: h.idp.issuer.clone(),
            subject: "octocat".into(),
            blocked_at: now,
            expires_at: now + SignedDuration::from_hours(1),
            reason: Some("incident 42".into()),
        })
        .await
        .unwrap();
    let resp = h.token_for(&claim, SECRET_AUDIENCE).await;
    assert_eq!(error_code(resp).await, (403, "subject_blocked".into()));
    let rec = h.store.get_claim(claim.uid.unwrap()).await.unwrap();
    assert!(rec.revoked_at.is_some(), "the claim is released");
    let (id_token, refresh_token) = h.idp.session("octocat", "mediatore");
    let resp = h.claim(&id_token, Some(&refresh_token)).await;
    assert_eq!(error_code(resp).await, (403, "subject_blocked".into()));
    h.store
        .lift_subject_block(&h.idp.issuer, "octocat")
        .await
        .unwrap();
    let (id_token, refresh_token) = h.idp.session("octocat", "mediatore");
    assert_eq!(h.claim(&id_token, Some(&refresh_token)).await.status(), 201);
}
