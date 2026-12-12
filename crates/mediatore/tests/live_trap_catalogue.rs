// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Live (ADR-0080 decisions 2 and 3): the broker's read of notaio's trap catalogue Secret through
//! the Role `deploy/trap-catalogue/rbac.yaml`, against a real API server.
//!
//! Run by `make kind-e2e-trap-catalogue`, which applies the broker's service account, its
//! cluster role and that Role into kind and mints a kubeconfig of the broker's own token. The
//! catalogue Secret is written here with the admin credential, as notaio would publish it: a
//! bundle signed by a test key under notaio's catalogue payload type (the wire contract of
//! notaio ADR-0033), so the tier needs no notaio release. With notaio's release the same reads
//! run against a Secret notaio itself publishes (its `make kind-e2e-traps` proves that half).
//!
//! What it proves that the hermetic tests cannot: the broker's token may `get` the one Secret
//! `deployment-traps` in `notaio-system` and nothing else there, the broker's own reader and
//! verifier (`secret_key_reader`, `DeploymentCatalogue::from_bundle`, the floor) take it
//! end to end, a policy bundle put in its place is refused, and a tenant's service account is
//! refused the Secret.
//!
//! Its fixtures, all required (the test fails without them, it never skips):
//! `MEDIATORE_LIVE_KUBECONFIG` (the broker's own token), `MEDIATORE_LIVE_ADMIN_KUBECONFIG`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use kube::api::{ListParams, ObjectMeta, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Api, Client, Config};
use mediatore_api::trapslice::{BundleSource, DeploymentCatalogue, Reloaded, SliceKey};
use mediatore_policy::{TRAP_CATALOGUE_KEY, TrustedKey, trusted_keys};
use mediatore_store::MemoryStore;
use sandboxpolicy_bundle::{
    BundleContent, BundleMeta, BundlePayload, Ed25519Signer, PolicyRef, ProfileRef, Subjects,
    TrapCatalogueBundlePayload, TrapCatalogueContent, TrapCatalogueRef, sign_bundle_with,
    sign_trap_catalogue_bundle_with,
};

const NOTAIO_NS: &str = "notaio-system";
const CATALOGUE: &str = "deployment";
const SECRET: &str = "deployment-traps";
/// Another Secret in notaio's namespace, which the Role must not reach.
const OTHER: &str = "notaio-other";
/// A tenant's identity: the default service account of the sandbox namespace.
const TENANT: &str = "system:serviceaccount:sandboxes:default";
const KEY_ID: &str = "notaio:v1";
const SEED: [u8; 32] = [7; 32];

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is required: the live test fails without its fixture, it never skips")
    })
}

async fn client_from(path: &str, impersonate: Option<(&str, Vec<String>)>) -> Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let kc = Kubeconfig::read_from(path).expect("read the kubeconfig");
    let mut cfg = Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .expect("kubeconfig to client config");
    if let Some((user, groups)) = impersonate {
        cfg.auth_info.impersonate = Some(user.into());
        cfg.auth_info.impersonate_groups = Some(groups);
    }
    Client::try_from(cfg).expect("client")
}

async fn broker() -> Client {
    client_from(&required("MEDIATORE_LIVE_KUBECONFIG"), None).await
}

async fn admin() -> Client {
    client_from(&required("MEDIATORE_LIVE_ADMIN_KUBECONFIG"), None).await
}

async fn tenant() -> Client {
    let groups = vec![
        "system:serviceaccounts".to_string(),
        "system:serviceaccounts:sandboxes".to_string(),
        "system:authenticated".to_string(),
    ];
    client_from(
        &required("MEDIATORE_LIVE_ADMIN_KUBECONFIG"),
        Some((TENANT, groups)),
    )
    .await
}

fn meta(version: u64) -> BundleMeta {
    let now = jiff::Timestamp::now();
    BundleMeta {
        version,
        issued_at: now,
        not_after: now + jiff::SignedDuration::from_mins(15),
    }
}

/// A catalogue bundle as notaio signs it (ADR-0033), by the test key.
fn catalogue_envelope(version: u64, ports: &[u16]) -> Vec<u8> {
    let traps = serde_json::from_value(serde_json::json!({
        "ports": ports,
        "host_stems": ["acme-artifacts"],
        "variables": [{"name": "ACME_DEPLOY_TOKEN", "generator": "jwt_secret_hex"}],
    }))
    .unwrap();
    let p = TrapCatalogueBundlePayload::new(
        meta(version),
        TrapCatalogueContent {
            catalogue: TrapCatalogueRef {
                namespace: NOTAIO_NS.into(),
                name: CATALOGUE.into(),
                uid: "uid-live".into(),
            },
            traps,
        },
    )
    .unwrap();
    let env =
        sign_trap_catalogue_bundle_with(&p, &[&Ed25519Signer::from_seed(KEY_ID, SEED)]).unwrap();
    serde_json::to_vec(&env).unwrap()
}

/// A policy bundle signed by the same key: valid, but never a catalogue.
fn policy_envelope() -> Vec<u8> {
    let content: BundleContent = BundleContent {
        policy: PolicyRef {
            namespace: NOTAIO_NS.into(),
            name: CATALOGUE.into(),
            uid: "uid-live".into(),
        },
        profile: ProfileRef {
            name: "hardened".into(),
            digest: "sha256:abc".into(),
        },
        knobs: BTreeMap::new(),
        audiences: vec![],
        egress: vec![],
        tools: vec![],
        lease: mediatore_policy::types::Lease {
            max_duration_seconds: 3600,
            max_concurrent: 1,
        },
        budgets: mediatore_policy::types::Budgets {
            max_tool_calls: 1,
            max_wall_clock_seconds: 1,
            max_egress_bytes: 1,
        },
        subjects: Subjects { groups: vec![] },
        includes: vec![],
        resources: None,
        sources: None,
    };
    let p = BundlePayload::new(meta(1), content).unwrap();
    serde_json::to_vec(&sign_bundle_with(&p, &[&Ed25519Signer::from_seed(KEY_ID, SEED)]).unwrap())
        .unwrap()
}

/// Write `name` in notaio's namespace with `bytes` under the catalogue's key, as admin.
async fn put_secret(admin: &Client, name: &str, bytes: Vec<u8>) {
    let api: Api<Secret> = Api::namespaced(admin.clone(), NOTAIO_NS);
    let _ = api.delete(name, &kube::api::DeleteParams::default()).await;
    let secret = Secret {
        metadata: ObjectMeta {
            name: Some(name.into()),
            namespace: Some(NOTAIO_NS.into()),
            ..Default::default()
        },
        type_: Some("Opaque".into()),
        data: Some(BTreeMap::from([(
            TRAP_CATALOGUE_KEY.to_string(),
            ByteString(bytes),
        )])),
        ..Default::default()
    };
    // A delete just issued may still be finishing: retry the create briefly.
    for _ in 0..20 {
        match api.create(&PostParams::default(), &secret).await {
            Ok(_) => return,
            Err(kube::Error::Api(e)) if e.code == 409 => {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(e) => panic!("create Secret {name}: {e}"),
        }
    }
    panic!("Secret {name} was never free to create");
}

fn source(client: &Client, name: &str) -> BundleSource {
    use base64::Engine as _;
    let public = Ed25519Signer::from_seed(KEY_ID, SEED).verifying_key_bytes();
    BundleSource {
        namespace: NOTAIO_NS.into(),
        name: CATALOGUE.into(),
        trust: trusted_keys(&[TrustedKey {
            id: KEY_ID.into(),
            algorithm: mediatore_policy::SignatureAlgorithm::Ed25519,
            public_key: base64::engine::general_purpose::STANDARD.encode(public),
            pair: None,
        }])
        .unwrap()
        .into(),
        store: Arc::new(MemoryStore::default()),
        fetch: mediatore_claims::credential::secret_key_reader(
            client.clone(),
            NOTAIO_NS,
            name,
            TRAP_CATALOGUE_KEY,
        ),
    }
}

fn denied<T: std::fmt::Debug>(r: Result<T, kube::Error>) -> bool {
    matches!(r, Err(kube::Error::Api(e)) if e.code == 403)
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-trap-catalogue"]
async fn the_broker_reads_and_verifies_the_catalogue_secret_through_its_one_name_role() {
    let admin = admin().await;
    let broker = broker().await;
    put_secret(&admin, SECRET, catalogue_envelope(1, &[47311])).await;
    put_secret(&admin, OTHER, b"not the catalogue".to_vec()).await;

    // The broker's own reader and verifier, end to end, with the broker's token.
    let key = SliceKey::from_bytes(&[9; 32]).unwrap();
    let cat =
        DeploymentCatalogue::from_bundle(source(&broker, SECRET), key, jiff::Timestamp::now())
            .await
            .expect("the broker reads and admits the catalogue");
    let s = cat.summary();
    assert_eq!(
        (s.version, s.ports, s.host_stems, s.variables),
        (Some(1), 1, 1, 1)
    );
    assert_eq!(
        cat.slice(uuid::Uuid::from_u128(1), &[]).unwrap().ports,
        vec![47311]
    );

    // A new version is read again through the same Role.
    put_secret(&admin, SECRET, catalogue_envelope(2, &[47311, 47312])).await;
    match cat.reload_bundle(jiff::Timestamp::now()).await {
        Reloaded::New(s) => assert_eq!((s.version, s.ports), (Some(2), 2)),
        other => panic!("a new version, not {other:?}"),
    }
    // A policy bundle in the Secret, validly signed by the same key, is refused; v2 is kept.
    put_secret(&admin, SECRET, policy_envelope()).await;
    match cat.reload_bundle(jiff::Timestamp::now()).await {
        Reloaded::Kept(why) => assert!(why.contains("PayloadType"), "{why}"),
        other => panic!("kept, not {other:?}"),
    }
    assert_eq!(cat.summary().version, Some(2));

    // The Role reaches that one name: not another Secret in notaio's namespace, not a list.
    let other = (mediatore_claims::credential::secret_key_reader(
        broker.clone(),
        NOTAIO_NS,
        OTHER,
        TRAP_CATALOGUE_KEY,
    ))()
    .await;
    let why = other.expect_err("another Secret is refused");
    assert!(why.contains("may not get"), "{why}");
    let secrets: Api<Secret> = Api::namespaced(broker.clone(), NOTAIO_NS);
    assert!(denied(secrets.list(&ListParams::default()).await));
    // And no write to it.
    let mut replaced = secrets_admin_get(&admin).await;
    replaced.metadata.managed_fields = None;
    assert!(denied(
        secrets
            .replace(SECRET, &PostParams::default(), &replaced)
            .await
    ));
}

async fn secrets_admin_get(admin: &Client) -> Secret {
    Api::<Secret>::namespaced(admin.clone(), NOTAIO_NS)
        .get(SECRET)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "needs a kind cluster: make kind-e2e-trap-catalogue"]
async fn a_tenant_service_account_is_refused_the_catalogue_secret() {
    let admin = admin().await;
    put_secret(&admin, SECRET, catalogue_envelope(1, &[47311])).await;
    let tenant = tenant().await;
    let secrets: Api<Secret> = Api::namespaced(tenant.clone(), NOTAIO_NS);
    assert!(
        denied(secrets.get(SECRET).await),
        "a tenant reads the catalogue"
    );
    assert!(denied(secrets.list(&ListParams::default()).await));
    // Through the broker's own reader too: the refusal is named, never the content.
    let why = (mediatore_claims::credential::secret_key_reader(
        tenant,
        NOTAIO_NS,
        SECRET,
        TRAP_CATALOGUE_KEY,
    ))()
    .await
    .expect_err("refused");
    assert!(
        why.contains("may not get") && !why.contains("ACME"),
        "{why}"
    );
}
