// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Live test of [`KubeEntryManager`] against a cluster that runs the SPIRE Controller
//! Manager with `deploy/base` applied (`ServiceAccount`, RBAC, admission policy).
//!
//! Every request runs as the broker's `ServiceAccount`, so what is exercised is what
//! production gets: the `ClusterRole` verbs and the `ValidatingAdmissionPolicy`. Either
//! the kubeconfig is an admin that impersonates it (the default), or it is the
//! `ServiceAccount` itself (`MEDIATORE_LIVE_IDENTITY=self`, for example a kubeconfig built
//! around `kubectl -n mediatore-system create token mediatore`). The test declares the two entry shapes, waits for
//! the controller manager to report `status.set` (a transient it catches with a watch
//! opened before the create), proves that admission refuses the shapes
//! ADR-0006 forbids and that RBAC refuses edits, then retracts everything it created.
//!
//! `make kind-e2e` runs it against SPIRE in a kind cluster; `docs/guides/testing.md` has
//! the tiers. Fixture (all required; a missing one fails, it never skips):
//!
//! ```sh
//! MEDIATORE_LIVE_KUBECONFIG=~/.kube/sandbox.yaml \
//! MEDIATORE_LIVE_TRUST_DOMAIN=sandbox.home.example \
//! MEDIATORE_LIVE_CLASS_NAME=spire-server-spire \
//! make live-admission-test
//! ```
//!
//! The parent agent (`spiffe://<td>/spire/agent/tpm/<ek>`) does not need to exist: the
//! server accepts an entry whose parent has not attested yet, which is exactly the order
//! in which a node entry is declared (ADR-0006 decision 3).

use std::panic::AssertUnwindSafe;

use futures::FutureExt as _;
use kube::api::{Api, DeleteParams, ListParams, ObjectMeta, Patch, PatchParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::{Client, Config};
use mediatore_spire::{
    ClusterStaticEntry, ClusterStaticEntrySpec, ENTRIES_POLICY_SENDER_MESSAGE, EntriesConfig,
    EntryKind, EntryManager, KubeEntryManager, Naming, NodeAttestation, NodeIdentity,
    SelfCheckError, claim_entry_name, node_entry_name,
};
use uuid::Uuid;

/// The RSA fixture's hash from `mediatore_proto::ek`; no real TPM has this key.
const EK: &str = "72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8";
/// The sandbox user of this release: `sb-` and 24 hex (ADR-0101).
const UNIX_USER: &str = "sb-0123456789abcdef01234567";
/// The 12-hex name an older guest creates, admitted for the release that takes both.
const LEGACY_UNIX_USER: &str = "sb-0123456789ab";
/// The egress proxy's own user, the claim entry's selector since ADR-0110: `sp-` and 24 hex.
const PROXY_UNIX_USER: &str = "sp-0123456789abcdef01234567";
const SERVICE_ACCOUNT: &str = "system:serviceaccount:mediatore-system:mediatore";
/// An account of the broker's name in another namespace, the one the broker ran in before
/// ADR-0056: what a policy matching on the `ServiceAccount`'s name alone would take for it.
const ANOTHER_ACCOUNT: &str = "system:serviceaccount:banlieue-system:mediatore";
/// Name used by the admission negatives; must be `mediatore-*` so only the field under
/// test is what the policy refuses.
const BAD_NAME: &str = "mediatore-live-negative";

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("{name} is required: the live test fails without its fixture, it never skips")
    })
}

async fn as_service_account() -> Client {
    let kc = Kubeconfig::read_from(required("MEDIATORE_LIVE_KUBECONFIG"))
        .expect("read MEDIATORE_LIVE_KUBECONFIG");
    let mut cfg = Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .expect("kubeconfig to client config");
    match std::env::var("MEDIATORE_LIVE_IDENTITY").as_deref() {
        Ok("self") => {}
        Ok("impersonate") | Err(_) => cfg.auth_info.impersonate = Some(SERVICE_ACCOUNT.into()),
        Ok(other) => panic!("MEDIATORE_LIVE_IDENTITY must be impersonate or self, not {other:?}"),
    }
    Client::try_from(cfg).expect("client")
}

/// A client that is [`ANOTHER_ACCOUNT`] with every RBAC verb (the group `system:masters`),
/// so authorization lets its requests through and admission alone judges them. It needs a
/// kubeconfig that may impersonate: `MEDIATORE_LIVE_ADMIN_KUBECONFIG`, or
/// `MEDIATORE_LIVE_KUBECONFIG` when that one is already an admin's (the default identity).
async fn as_another_account() -> Client {
    let path = match std::env::var("MEDIATORE_LIVE_ADMIN_KUBECONFIG") {
        Ok(path) => path,
        Err(_) => match std::env::var("MEDIATORE_LIVE_IDENTITY").as_deref() {
            Ok("self") => panic!(
                "MEDIATORE_LIVE_ADMIN_KUBECONFIG is required with MEDIATORE_LIVE_IDENTITY=self: the test of another sender impersonates, and fails without its fixture, it never skips"
            ),
            _ => required("MEDIATORE_LIVE_KUBECONFIG"),
        },
    };
    let kc = Kubeconfig::read_from(path).expect("read the admin kubeconfig");
    let mut cfg = Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .expect("kubeconfig to client config");
    cfg.auth_info.impersonate = Some(ANOTHER_ACCOUNT.into());
    cfg.auth_info.impersonate_groups = Some(vec!["system:masters".into()]);
    Client::try_from(cfg).expect("client")
}

fn fixture() -> (Naming, EntriesConfig) {
    let naming = Naming {
        trust_domain: required("MEDIATORE_LIVE_TRUST_DOMAIN"),
    };
    let cfg = EntriesConfig {
        class_name: required("MEDIATORE_LIVE_CLASS_NAME"),
        ..EntriesConfig::default()
    };
    (naming, cfg)
}

async fn delete_quietly(api: &Api<ClusterStaticEntry>, name: &str) {
    match api.delete(name, &DeleteParams::default()).await {
        Ok(_) => {}
        Err(kube::Error::Api(e)) if e.code == 404 => {}
        Err(e) => panic!("cleanup of {name} failed: {e}"),
    }
}

async fn cleanup(api: &Api<ClusterStaticEntry>, claim_uid: Uuid) {
    delete_quietly(api, &node_entry_name(EK)).await;
    delete_quietly(api, &claim_entry_name(claim_uid)).await;
    delete_quietly(api, BAD_NAME).await;
}

/// The admission policy must refuse this spec (403 for `reason: Forbidden`, 422 for
/// `reason: Invalid`) with a message containing `why`.
async fn expect_admission_denied(
    api: &Api<ClusterStaticEntry>,
    name: &str,
    spec: ClusterStaticEntrySpec,
    why: &str,
) {
    let obj = ClusterStaticEntry {
        metadata: ObjectMeta {
            name: Some(name.into()),
            ..ObjectMeta::default()
        },
        spec,
        status: None,
    };
    match api.create(&PostParams::default(), &obj).await {
        Err(kube::Error::Api(e)) if e.code == 403 || e.code == 422 => {
            assert!(
                e.message.contains(why),
                "denied for the wrong reason, wanted {why:?} in {:?}",
                e.message
            );
        }
        Err(e) => panic!("wanted admission 403 or 422 ({why}), got {e}"),
        Ok(_) => panic!("admission admitted a forbidden entry ({why}); it is now deleted"),
    }
}

/// Reads one entry the way the broker can: its Role lists entries but holds no `get`
/// (`deploy/base/rbac.yaml`), so the read is a list narrowed to the name.
async fn read_opt(
    api: &Api<ClusterStaticEntry>,
    name: &str,
) -> Result<Option<ClusterStaticEntry>, String> {
    let lp = ListParams::default().fields(&format!("metadata.name={name}"));
    let mut items = api.list(&lp).await.map_err(|e| e.to_string())?.items;
    Ok(items.pop())
}

async fn read(api: &Api<ClusterStaticEntry>, name: &str) -> Result<ClusterStaticEntry, String> {
    read_opt(api, name)
        .await?
        .ok_or_else(|| format!("entry {name} not listed"))
}

#[tokio::test]
#[ignore = "needs a cluster with the SPIRE Controller Manager and deploy/base applied"]
async fn declares_waits_refuses_and_retracts() {
    let (naming, cfg) = fixture();
    let client = as_service_account().await;
    let api: Api<ClusterStaticEntry> = Api::all(client.clone());
    let claim_uid = Uuid::new_v4();

    cleanup(&api, claim_uid).await;
    // Cleanup runs whether the scenario returns an error or panics in an assertion.
    let outcome = AssertUnwindSafe(run(&api, client, naming, cfg, claim_uid))
        .catch_unwind()
        .await;
    cleanup(&api, claim_uid).await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{e}"),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

// One sequential scenario on purpose: each step depends on cluster state the previous one made.
#[allow(clippy::too_many_lines)]
async fn run(
    api: &Api<ClusterStaticEntry>,
    client: Client,
    naming: Naming,
    cfg: EntriesConfig,
    claim_uid: Uuid,
) -> Result<(), String> {
    let class = cfg.class_name.clone();
    let mgr = KubeEntryManager::new(client, naming.clone(), cfg);

    // The broker's own proof, as it makes it at every start and resync (ADR-0056 decision
    // 5): the policy binds this ServiceAccount and names it as the broker. Nothing is
    // persisted by it.
    mgr.self_check()
        .await
        .map_err(|e| format!("the self-check as the broker's ServiceAccount: {e}"))?;
    let listed = mgr.list_entries().await.map_err(|e| e.to_string())?;
    assert!(
        listed.iter().all(|e| !e.name.contains("selfcheck")),
        "the self-check persisted an entry: {listed:?}"
    );

    // Node entry: declared, rendered and set by the controller manager.
    let tpm = NodeAttestation::Tpm { ek_hash: EK.into() };
    let identity = NodeIdentity::of(&naming, &tpm).map_err(|e| format!("identity: {e}"))?;
    let node = match mgr.ensure_node_entry(&tpm).await {
        Ok(name) => name,
        Err(e) => {
            // Show what the controller manager actually wrote, so a timeout is diagnosable.
            let seen = read_opt(api, &node_entry_name(EK)).await?;
            return Err(format!(
                "ensure_node_entry: {e}; resource as seen: {seen:?}"
            ));
        }
    };
    assert_eq!(node, node_entry_name(EK));
    // The broker reads entries by listing; a direct get is not in its Role.
    match api.get(&node).await {
        Err(kube::Error::Api(e)) if e.code == 403 => {}
        Err(e) => return Err(format!("get: wanted RBAC 403, got {e}")),
        Ok(_) => return Err("RBAC allowed get on clusterstaticentries".into()),
    }
    let got = read(api, &node).await?;
    let st = got.status.clone().unwrap_or_default();
    // Steady state: rendered, not masked; `set` was the transient the manager waited on.
    assert!(st.rendered && !st.masked, "node status {st:?}");
    assert_eq!(got.spec.spiffe_id, naming.node_id(EK));
    assert_eq!(got.spec.parent_id, naming.agent_id(EK));
    assert_eq!(got.spec.class_name.as_deref(), Some(class.as_str()));

    // Declaring it again is a no-op, not a 409 surfaced to the caller.
    let again = mgr
        .ensure_node_entry(&tpm)
        .await
        .map_err(|e| format!("second ensure_node_entry: {e}"))?;
    assert_eq!(again, node);

    // Claim entry.
    let claim = mgr
        .create_claim_entry(
            &identity,
            claim_uid,
            UNIX_USER,
            std::time::Duration::from_hours(1),
        )
        .await
        .map_err(|e| format!("create_claim_entry: {e}"))?;
    assert_eq!(claim, claim_entry_name(claim_uid));
    let got = read(api, &claim).await?;
    let st = got.status.clone().unwrap_or_default();
    assert!(st.rendered && !st.masked, "claim status {st:?}");
    assert_eq!(got.spec.spiffe_id, naming.claim_id(claim_uid));
    assert_eq!(got.spec.selectors, vec![format!("unix:user:{UNIX_USER}")]);
    assert_eq!(
        got.spec.x509_svid_ttl.as_deref(),
        Some("900s"),
        "the default bound (ADR-0027 decision 7), the claim having an hour"
    );

    // Both are listed under the managed-by label with their kinds.
    let listed = mgr.list_entries().await.map_err(|e| e.to_string())?;
    let node_ref = listed
        .iter()
        .find(|e| e.name == node)
        .ok_or("node entry not listed")?;
    assert_eq!(node_ref.kind, EntryKind::Node);
    assert_eq!(node_ref.claim_uid, None);
    let claim_ref = listed
        .iter()
        .find(|e| e.name == claim)
        .ok_or("claim entry not listed")?;
    assert_eq!(claim_ref.kind, EntryKind::Claim);
    assert_eq!(claim_ref.claim_uid, Some(claim_uid));

    // Admission refuses every shape ADR-0006 forbids, through this ServiceAccount.
    let td = &naming.trust_domain;
    let base = ClusterStaticEntrySpec {
        spiffe_id: naming.node_id(EK),
        parent_id: naming.agent_id(EK),
        selectors: vec!["unix:uid:0".into()],
        class_name: Some(class.clone()),
        x509_svid_ttl: None,
        hint: None,
    };
    expect_admission_denied(api, "not-mediatore", base.clone(), "named mediatore-*").await;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            spiffe_id: format!("spiffe://{td}/mediatore"),
            ..base.clone()
        },
        "spiffeID must be",
    )
    .await;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            parent_id: format!("spiffe://{td}/spire/agent/k8s_psat/x/y"),
            ..base.clone()
        },
        "parentID must be a tpm agent ID",
    )
    .await;
    let other_ek = "a".repeat(64);
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            parent_id: naming.agent_id(&other_ek),
            ..base.clone()
        },
        "must equal its parent agent's EK hash",
    )
    .await;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            selectors: vec!["k8s:ns:kube-system".into()],
            ..base.clone()
        },
        "unix workload selectors",
    )
    .await;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            spiffe_id: naming.claim_id(claim_uid),
            selectors: vec!["unix:uid:0".into()],
            ..base.clone()
        },
        "exactly one unix:user:",
    )
    .await;
    // ADR-0101: 24 hex (or 12 for one release), nothing between or beyond.
    for user in ["sb-0123456789abcdef", "sb-0123456789abcdef012345678"] {
        expect_admission_denied(
            api,
            BAD_NAME,
            ClusterStaticEntrySpec {
                spiffe_id: naming.claim_id(claim_uid),
                selectors: vec![format!("unix:user:{user}")],
                ..base.clone()
            },
            "exactly one unix:user:",
        )
        .await;
    }
    // ADR-0110: the proxy's user at 24 hex alone; no 12-hex proxy user exists.
    for user in ["sp-0123456789ab", "sx-0123456789abcdef01234567"] {
        expect_admission_denied(
            api,
            BAD_NAME,
            ClusterStaticEntrySpec {
                spiffe_id: naming.claim_id(claim_uid),
                selectors: vec![format!("unix:user:{user}")],
                ..base.clone()
            },
            "exactly one unix:user:",
        )
        .await;
    }
    let proxy_uid = Uuid::new_v4();
    let proxy = ClusterStaticEntry {
        metadata: ObjectMeta {
            name: Some(claim_entry_name(proxy_uid)),
            ..ObjectMeta::default()
        },
        spec: ClusterStaticEntrySpec {
            spiffe_id: naming.claim_id(proxy_uid),
            selectors: vec![format!("unix:user:{PROXY_UNIX_USER}")],
            x509_svid_ttl: Some("900s".into()),
            ..base.clone()
        },
        status: None,
    };
    let dry_run_proxy = PostParams {
        dry_run: true,
        ..PostParams::default()
    };
    api.create(&dry_run_proxy, &proxy)
        .await
        .map_err(|e| format!("the proxy user's claim selector was refused: {e}"))?;
    let legacy_uid = Uuid::new_v4();
    let legacy = ClusterStaticEntry {
        metadata: ObjectMeta {
            name: Some(claim_entry_name(legacy_uid)),
            ..ObjectMeta::default()
        },
        spec: ClusterStaticEntrySpec {
            spiffe_id: naming.claim_id(legacy_uid),
            selectors: vec![format!("unix:user:{LEGACY_UNIX_USER}")],
            // A claim entry carries its SVID bound, as the broker's do (ADR-0095).
            x509_svid_ttl: Some("900s".into()),
            ..base.clone()
        },
        status: None,
    };
    let dry_run = PostParams {
        dry_run: true,
        ..PostParams::default()
    };
    api.create(&dry_run, &legacy)
        .await
        .map_err(|e| format!("the legacy claim selector was refused: {e}"))?;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            class_name: None,
            ..base.clone()
        },
        "className is required",
    )
    .await;
    expect_admission_denied(
        api,
        BAD_NAME,
        ClusterStaticEntrySpec {
            x509_svid_ttl: Some("24h".into()),
            ..base.clone()
        },
        "at most 4h",
    )
    .await;
    // Fields the client type does not even have: admin, downstream, storeSVID.
    for (field, why) in [
        ("admin", "never admin"),
        ("downstream", "never downstream"),
        ("storeSVID", "never use an SVIDStore"),
    ] {
        let mut raw = serde_json::to_value(&base).map_err(|e| e.to_string())?;
        raw[field] = serde_json::Value::Bool(true);
        let obj = serde_json::json!({
            "apiVersion": "spire.spiffe.io/v1alpha1",
            "kind": "ClusterStaticEntry",
            "metadata": { "name": BAD_NAME },
            "spec": raw,
        });
        let dyn_api: Api<kube::api::DynamicObject> = Api::all_with(
            api.clone().into_client(),
            &kube::api::ApiResource::erase::<ClusterStaticEntry>(&()),
        );
        let obj: kube::api::DynamicObject =
            serde_json::from_value(obj).map_err(|e| e.to_string())?;
        match dyn_api.create(&PostParams::default(), &obj).await {
            Err(kube::Error::Api(e)) if e.code == 403 || e.code == 422 => {
                assert!(e.message.contains(why), "{field}: {:?}", e.message);
            }
            Err(e) => return Err(format!("{field}: wanted admission 403 or 422, got {e}")),
            Ok(_) => return Err(format!("{field}: admission admitted a forbidden entry")),
        }
    }

    // RBAC refuses edits: entries are replaced, never updated or patched.
    let mut edited = read(api, &node).await?;
    edited.spec.hint = Some("edited".into());
    match api.replace(&node, &PostParams::default(), &edited).await {
        Err(kube::Error::Api(e)) if e.code == 403 => {}
        Err(e) => return Err(format!("replace: wanted RBAC 403, got {e}")),
        Ok(_) => return Err("RBAC allowed update on clusterstaticentries".into()),
    }
    let patch = serde_json::json!({ "spec": { "hint": "edited" } });
    match api
        .patch(&node, &PatchParams::default(), &Patch::Merge(&patch))
        .await
    {
        Err(kube::Error::Api(e)) if e.code == 403 => {}
        Err(e) => return Err(format!("patch: wanted RBAC 403, got {e}")),
        Ok(_) => return Err("RBAC allowed patch on clusterstaticentries".into()),
    }

    // Retraction, and retracting twice is fine.
    mgr.delete_entry(&claim)
        .await
        .map_err(|e| format!("delete claim: {e}"))?;
    mgr.delete_entry(&node)
        .await
        .map_err(|e| format!("delete node: {e}"))?;
    mgr.delete_entry(&node)
        .await
        .map_err(|e| format!("second delete node: {e}"))?;
    let listed = mgr.list_entries().await.map_err(|e| e.to_string())?;
    assert!(
        listed.iter().all(|e| e.name != node && e.name != claim),
        "retracted entries still listed: {listed:?}"
    );
    Ok(())
}

/// ADR-0056 decision 4: an entry that is the broker's by what it is, sent by anyone but the
/// `ServiceAccount` the policy's parameter names, is refused by the policy's sender
/// validation, here for an account of the broker's own name in another namespace that RBAC
/// would let do anything. The same account running the broker's self-check is told it is
/// not the broker, which is what stops a broker under a wrong name at start. Dry runs only.
#[tokio::test]
#[ignore = "needs a cluster with deploy/base applied and a kubeconfig that may impersonate"]
async fn another_account_is_refused_the_brokers_entries_and_fails_the_self_check() {
    let (naming, cfg) = fixture();
    let client = as_another_account().await;
    let api: Api<ClusterStaticEntry> = Api::all(client.clone());
    let ek = "b".repeat(64);
    let permitted_from_the_broker = ClusterStaticEntry {
        metadata: ObjectMeta {
            name: Some(node_entry_name(&ek)),
            ..ObjectMeta::default()
        },
        spec: ClusterStaticEntrySpec {
            spiffe_id: naming.node_id(&ek),
            parent_id: naming.agent_id(&ek),
            selectors: vec!["unix:uid:0".into()],
            class_name: Some(cfg.class_name.clone()),
            x509_svid_ttl: None,
            hint: None,
        },
        status: None,
    };
    let dry_run = PostParams {
        dry_run: true,
        ..PostParams::default()
    };
    match api.create(&dry_run, &permitted_from_the_broker).await {
        Err(kube::Error::Api(e)) if e.code == 403 => assert!(
            e.message.contains(ENTRIES_POLICY_SENDER_MESSAGE),
            "refused, but not by the sender validation: {:?}",
            e.message
        ),
        Err(e) => panic!("wanted the policy's 403 for another sender, got {e}"),
        Ok(_) => panic!("admission admitted one of the broker's entries from {ANOTHER_ACCOUNT}"),
    }
    let mgr = KubeEntryManager::new(client, naming, cfg);
    let answer = mgr.self_check().await;
    assert!(
        matches!(answer, Err(SelfCheckError::NotTheBroker(_))),
        "the self-check as {ANOTHER_ACCOUNT}: {answer:?}"
    );
}
