// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The teams, as objects the broker reads live (ADR-0121): one cluster-scoped
//! `SandboxNamespace` per team, named for the namespace it opens.
//!
//! [`LiveTeams`] holds one immutable snapshot of all of them, swapped whole on every change.
//! Everything that asks "who may claim here, under which policies, from which pools, how
//! many" reads it: the front door, the reconciler, the policy sources, the audience reader,
//! the watcher and the machine cache. It fails closed: before the first list nothing is
//! answered ([`Teams::listed`]), an object that is not valid opens nothing, and one team's
//! mistake changes nothing for another.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use futures::StreamExt as _;
use jiff::Timestamp;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{Condition, Time};
use kube::api::{ApiResource, DynamicObject, Patch, PatchParams};
use kube::runtime::WatchStreamExt as _;
use kube::runtime::watcher::{self, Event};
use kube::{Api, Client, CustomResource, ResourceExt as _};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::audience::LiveCatalog;
use crate::limits::NamespaceCaps;
use crate::policy::{BundleCache, PolicySources};

/// The CRD's file under `deploy/base/crds`.
pub const CRD_FILE_NAME: &str = "mediatore.io_sandboxnamespaces.yaml";

/// The one condition the broker writes.
const READY: &str = "Ready";

/// How often the leader compares each object's condition with what it should be: a
/// namespace's first list of bundles raises no event here.
const REPORT_EVERY: Duration = Duration::from_secs(5);

/// One team (ADR-0121): the namespace this object is named for may be claimed in, by whom,
/// under which policies, from which pools and how many at once.
#[derive(CustomResource, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "mediatore.io",
    version = "v1alpha1",
    kind = "SandboxNamespace",
    plural = "sandboxnamespaces",
    shortname = "sbns",
    status = "SandboxNamespaceStatus",
    derive = "PartialEq",
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#,
    printcolumn = r#"{"name":"Reason","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].reason"}"#,
    printcolumn = r#"{"name":"Groups","type":"string","jsonPath":".spec.groups"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct SandboxNamespaceSpec {
    /// Groups of which a person must hold at least one to claim here, matched exactly.
    #[schemars(length(min = 1, max = 64), inner(length(min = 1, max = 256)))]
    pub groups: Vec<String>,
    /// The issuers whose tokens `groups` are read from, each the `url` of an issuer the broker
    /// is configured with, byte for byte. Required when it trusts two or more; with one,
    /// absent means that one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 16), inner(length(min = 1, max = 2048)))]
    pub issuers: Option<Vec<String>>,
    /// Shared policy namespaces this team may also name policies of, beside its own namespace,
    /// which it always draws from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 16), inner(length(min = 1, max = 63)))]
    pub policy_sources: Vec<String>,
    /// The `VirtualMachinePool`s of this namespace whose machines become nodes. A pool that is
    /// not listed serves no claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64), extend("x-kubernetes-list-type" = "map", "x-kubernetes-list-map-keys" = ["name"]))]
    pub pools: Vec<SandboxPool>,
    /// The live sandboxes one person may hold; absent, the broker's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = i32::MAX))]
    pub max_live_per_subject: Option<u32>,
    /// The live sandboxes one `ServiceAccount` may hold; absent, `maxLivePerSubject`, then the
    /// broker's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = i32::MAX))]
    pub max_live_per_service_account: Option<u32>,
}

/// One pool of a team.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
// Changing it in place would change what the pool's running members are trusted by.
#[schemars(extend("x-kubernetes-validations" = [{
    "rule": "self.attestation == oldSelf.attestation",
    "message": "a pool's attestation cannot be changed; use a new pool",
}]))]
pub struct SandboxPool {
    /// The `VirtualMachinePool`'s name, in this namespace.
    #[schemars(length(min = 1, max = 253))]
    pub name: String,
    /// How its machines prove their identity to SPIRE.
    pub attestation: PoolAttestation,
    /// How long a claim may wait for a machine of this pool, in seconds; absent, the broker's
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = i32::MAX))]
    pub pending_timeout_seconds: Option<u32>,
}

/// How a pool's machines attest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PoolAttestation {
    /// The machine's TPM, by its endorsement certificate.
    Tpm,
    /// A certificate of its host's CA (ADR-0049).
    X509pop,
}

/// What the broker says about a team.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SandboxNamespaceStatus {
    /// `Ready`: whether people can claim here, and if not, why.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<Condition>,
}

/// A valid team, as every reader asks for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Team {
    /// Any of these groups, exact.
    pub groups: Vec<String>,
    /// Read from these issuers' tokens alone.
    pub issuers: Vec<String>,
    /// The namespaces its policies are read in: its own first.
    pub policy_namespaces: Vec<String>,
    /// Its caps.
    pub caps: NamespaceCaps,
    /// Its pools, by name.
    pub pools: BTreeMap<String, Pool>,
}

/// One listed pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pool {
    /// How its machines attest.
    pub attestation: PoolAttestation,
    /// Its pending timeout, when it sets one.
    pub pending: Option<Duration>,
}

/// Why an object opens nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The condition's reason.
    pub reason: &'static str,
    /// What to change, naming the field.
    pub message: String,
}

fn invalid(message: impl Into<String>) -> Refused {
    Refused {
        reason: "Invalid",
        message: message.into(),
    }
}

/// One object as last seen.
#[derive(Clone, Debug)]
struct Entry {
    generation: Option<i64>,
    verdict: Result<Team, Refused>,
    /// The `Ready` condition it carries.
    condition: Option<Condition>,
}

/// Every team at one moment. A request takes one and answers from it throughout.
#[derive(Clone, Debug, Default)]
pub struct Teams {
    listed: bool,
    entries: BTreeMap<String, Entry>,
}

impl Teams {
    /// Whether the first list completed. Until then "no such team" means "not read yet".
    #[must_use]
    pub const fn listed(&self) -> bool {
        self.listed
    }

    /// The team of `namespace`, when an object opens it and is valid.
    #[must_use]
    pub fn get(&self, namespace: &str) -> Option<&Team> {
        self.entries.get(namespace)?.verdict.as_ref().ok()
    }

    /// The valid teams.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Team)> {
        self.entries
            .iter()
            .filter_map(|(ns, e)| Some((ns.as_str(), e.verdict.as_ref().ok()?)))
    }

    /// The pool `namespace`/`pool`, when its team lists it.
    #[must_use]
    pub fn pool(&self, namespace: &str, pool: &str) -> Option<Pool> {
        self.get(namespace)?.pools.get(pool).copied()
    }

    /// Every namespace a team's policies or audiences are read in, each once.
    #[must_use]
    pub fn read_namespaces(&self) -> Vec<String> {
        self.iter()
            .flat_map(|(_, t)| t.policy_namespaces.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// The current snapshot, and what an object is judged against.
#[derive(Debug)]
pub struct LiveTeams {
    current: RwLock<Arc<Teams>>,
    /// Bumped when a team is opened, changed or closed, and when the first list completes.
    changed: tokio::sync::watch::Sender<u64>,
    issuers: Vec<String>,
    reserved: BTreeSet<String>,
}

/// Two handles are equal when they are the same live set.
impl PartialEq for LiveTeams {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for LiveTeams {}

impl LiveTeams {
    /// No team yet. `issuers` are the configured issuers' URLs; `reserved` the namespaces no
    /// object may open or read policies in: the broker's home and its store.
    #[must_use]
    pub fn new(issuers: Vec<String>, reserved: impl IntoIterator<Item = String>) -> Self {
        Self {
            current: RwLock::default(),
            changed: tokio::sync::watch::Sender::new(0),
            issuers,
            reserved: reserved.into_iter().collect(),
        }
    }

    /// The teams now.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Teams> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Told of every change of a team, never of a status write.
    #[must_use]
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Returns once the first list completed.
    pub async fn wait_listed(&self) {
        let mut changes = self.changes();
        while !self.snapshot().listed {
            if changes.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// A complete list: replaces every team and marks them read.
    pub fn replace(&self, objects: &[DynamicObject]) {
        let next = Teams {
            listed: true,
            entries: objects
                .iter()
                .filter(|o| o.metadata.deletion_timestamp.is_none())
                .map(|o| (o.name_any(), self.entry(o)))
                .collect(),
        };
        self.swap(|_| next);
    }

    /// One object created or changed. One being deleted is gone already.
    pub fn apply(&self, object: &DynamicObject) {
        if object.metadata.deletion_timestamp.is_some() {
            return self.delete(&object.name_any());
        }
        let entry = self.entry(object);
        self.swap(|now| {
            let mut next = now.clone();
            next.entries.insert(object.name_any(), entry);
            next
        });
    }

    /// The object named `name` is gone.
    pub fn delete(&self, name: &str) {
        self.swap(|now| {
            let mut next = now.clone();
            next.entries.remove(name);
            next
        });
    }

    fn swap(&self, f: impl FnOnce(&Teams) -> Teams) {
        let (before, after) = {
            let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
            let before = current.clone();
            let after = Arc::new(f(&before));
            *current = after.clone();
            (before, after)
        };
        if log_changes(&before, &after) || before.listed != after.listed {
            self.changed.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    fn entry(&self, object: &DynamicObject) -> Entry {
        let condition = object
            .data
            .get("status")
            .and_then(|s| serde_json::from_value::<SandboxNamespaceStatus>(s.clone()).ok())
            .and_then(|s| s.conditions.into_iter().find(|c| c.type_ == READY));
        Entry {
            generation: object.metadata.generation,
            verdict: self.judge(object),
            condition,
        }
    }

    /// The object as a team, or why it is none. The schema refuses most of this at admission;
    /// it is checked again here because the schema may not be the one this broker was built
    /// with.
    fn judge(&self, object: &DynamicObject) -> Result<Team, Refused> {
        let namespace = object.name_any();
        self.namespace_ok("metadata.name", &namespace)?;
        let spec: SandboxNamespaceSpec = object
            .data
            .get("spec")
            .cloned()
            .ok_or_else(|| invalid("spec is missing"))
            .and_then(|s| serde_json::from_value(s).map_err(|e| invalid(format!("spec: {e}"))))?;
        if spec.groups.is_empty() {
            return Err(invalid(
                "spec.groups is empty: list the groups whose members may claim here",
            ));
        }
        if let Some(g) = spec
            .groups
            .iter()
            .find(|g| g.trim().is_empty() || g.trim() != *g)
        {
            return Err(invalid(format!(
                "spec.groups: {g:?} is empty or has leading or trailing whitespace"
            )));
        }
        let issuers = self.issuers_of(spec.issuers)?;
        let mut policy_namespaces = vec![namespace];
        for source in spec.policy_sources {
            self.namespace_ok("spec.policySources", &source)?;
            if !policy_namespaces.contains(&source) {
                policy_namespaces.push(source);
            }
        }
        let mut pools = BTreeMap::new();
        for p in spec.pools {
            if p.name.is_empty() || p.name.contains('/') {
                return Err(invalid(format!(
                    "spec.pools: {:?} is not a pool name",
                    p.name
                )));
            }
            if p.pending_timeout_seconds == Some(0) {
                return Err(invalid(format!(
                    "spec.pools: {}.pendingTimeoutSeconds must be positive",
                    p.name
                )));
            }
            let pool = Pool {
                attestation: p.attestation,
                pending: p
                    .pending_timeout_seconds
                    .map(|s| Duration::from_secs(u64::from(s))),
            };
            if pools.insert(p.name.clone(), pool).is_some() {
                return Err(invalid(format!("spec.pools: {} is listed twice", p.name)));
            }
        }
        if spec.max_live_per_subject == Some(0) || spec.max_live_per_service_account == Some(0) {
            return Err(invalid(
                "spec.maxLivePerSubject and spec.maxLivePerServiceAccount must be positive",
            ));
        }
        Ok(Team {
            groups: spec.groups,
            issuers,
            policy_namespaces,
            caps: NamespaceCaps {
                per_subject: spec.max_live_per_subject,
                per_service_account: spec.max_live_per_service_account,
            },
            pools,
        })
    }

    fn namespace_ok(&self, field: &str, namespace: &str) -> Result<(), Refused> {
        if !mediatore_proto::is_dns_label(namespace) {
            return Err(invalid(format!(
                "{field}: {namespace:?} is not a namespace name"
            )));
        }
        if self.reserved.contains(namespace) {
            return Err(invalid(format!(
                "{field}: {namespace} is the broker's own namespace or its store's; a team needs one of its own"
            )));
        }
        Ok(())
    }

    /// ADR-0074: with two or more issuers a team says whose groups it reads.
    fn issuers_of(&self, listed: Option<Vec<String>>) -> Result<Vec<String>, Refused> {
        let Some(listed) = listed else {
            return if self.issuers.len() > 1 {
                Err(invalid(format!(
                    "spec.issuers is required: the broker trusts {} issuers, and a group of the same name at another one would admit its members",
                    self.issuers.len()
                )))
            } else {
                Ok(self.issuers.clone())
            };
        };
        if listed.is_empty() {
            return Err(invalid("spec.issuers is empty"));
        }
        match listed.iter().find(|i| !self.issuers.contains(i)) {
            Some(unknown) => Err(Refused {
                reason: "IssuerNotTrusted",
                message: format!(
                    "spec.issuers: {unknown:?} is not the url of an issuer this broker is configured with"
                ),
            }),
            None => Ok(listed),
        }
    }
}

/// One line per team opened, changed, refused or closed; whether there was any.
fn log_changes(before: &Teams, after: &Teams) -> bool {
    let mut any = false;
    for (ns, e) in &after.entries {
        if before
            .entries
            .get(ns)
            .is_some_and(|b| b.verdict == e.verdict)
        {
            continue;
        }
        any = true;
        match &e.verdict {
            Ok(t) => {
                let pools: Vec<&str> = t.pools.keys().map(String::as_str).collect();
                tracing::info!(namespace = %ns, groups = %t.groups.join(", "), issuers = %t.issuers.join(", "), policies_from = %t.policy_namespaces.join(", "), pools = %pools.join(", "), "team in force: its SandboxNamespace was read (ADR-0121)");
            }
            Err(r) => {
                tracing::warn!(namespace = %ns, reason = r.reason, message = %r.message, "team not in force: its SandboxNamespace opens nothing (ADR-0121)");
            }
        }
    }
    for ns in before
        .entries
        .keys()
        .filter(|ns| !after.entries.contains_key(*ns))
    {
        any = true;
        tracing::warn!(namespace = %ns, "team gone: its SandboxNamespace was deleted, nobody may claim there (ADR-0121)");
    }
    any
}

fn api(client: Client) -> Api<DynamicObject> {
    Api::all_with(client, &ApiResource::erase::<SandboxNamespace>(&()))
}

/// The watch, on every replica, until it ends (it does not end on its own). Objects are read
/// untyped and judged one by one: one that does not parse must not fail the list of the rest.
///
/// # Errors
/// The watch ended.
pub async fn run(client: Client, teams: Arc<LiveTeams>) -> anyhow::Result<()> {
    let mut events = watcher::watcher(api(client), watcher::Config::default())
        .default_backoff()
        .boxed();
    let mut relist = Vec::new();
    while let Some(event) = events.next().await {
        match event {
            Ok(Event::Init) => relist.clear(),
            Ok(Event::InitApply(o)) => relist.push(o),
            Ok(Event::InitDone) => teams.replace(&std::mem::take(&mut relist)),
            Ok(Event::Apply(o)) => teams.apply(&o),
            Ok(Event::Delete(o)) => teams.delete(&o.name_any()),
            Err(e) if crate::watch::watch_error_is_routine(&e) => {
                tracing::debug!(error = %e, "team watch: routine");
            }
            Err(e) => {
                tracing::warn!(error = %e, "team watch failed; the teams last read stay in force (ADR-0121)");
            }
        }
    }
    anyhow::bail!("the watch on SandboxNamespaces ended")
}

/// What a team's readiness depends on besides its object.
#[derive(Clone, Default)]
pub struct Readers {
    /// The policy bundles, with a `policy` section.
    pub bundles: Option<Arc<BundleCache>>,
    /// The audience catalog, when it serves.
    pub audiences: Option<Arc<LiveCatalog>>,
}

/// `status`, reason and message of a team's `Ready` condition (ADR-0121 decision 7).
fn readiness(
    namespace: &str,
    verdict: &Result<Team, Refused>,
    sources: &PolicySources,
    readers: &Readers,
) -> (&'static str, &'static str, String) {
    if let Err(r) = verdict {
        return ("False", r.reason, r.message.clone());
    }
    let mut unread = readers
        .bundles
        .as_ref()
        .map(|b| b.unread_sources(sources, namespace))
        .unwrap_or_default();
    if readers
        .audiences
        .as_ref()
        .is_some_and(|a| !a.ready_for(namespace))
        && !unread.iter().any(|n| n == namespace)
    {
        unread.push(namespace.to_owned());
    }
    if unread.is_empty() {
        return (
            "True",
            "Ready",
            "people in the listed groups may claim here".to_owned(),
        );
    }
    (
        "False",
        "BundlesUnread",
        format!(
            "the signed bundles in {} have not been read: check that the namespace exists and holds the Role mediatore-policy-bundles and its binding",
            unread.join(", ")
        ),
    )
}

/// The condition to write, or `None` when the object already carries it.
fn due(entry: &Entry, want: (&str, &str, String), now: Timestamp) -> Option<Condition> {
    let (status, reason, message) = want;
    let held = entry.condition.as_ref();
    if held.is_some_and(|c| {
        c.status == status
            && c.reason == reason
            && c.message == message
            && c.observed_generation == entry.generation
    }) {
        return None;
    }
    Some(Condition {
        type_: READY.to_owned(),
        status: status.to_owned(),
        reason: reason.to_owned(),
        message,
        observed_generation: entry.generation,
        last_transition_time: held
            .filter(|c| c.status == status)
            .map_or(Time(now), |c| c.last_transition_time.clone()),
    })
}

/// Writes each object's `Ready` condition, on the replica holding the Lease. Never returns: a
/// failed write is logged and tried again.
pub async fn report(client: Client, teams: Arc<LiveTeams>, readers: Readers) {
    let api = api(client);
    let sources = PolicySources::live(teams.clone());
    let mut changes = teams.changes();
    let mut tick = tokio::time::interval(REPORT_EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            Ok(()) = changes.changed() => {}
        }
        let now = teams.snapshot();
        for (ns, entry) in now.entries.iter().filter(|_| now.listed) {
            let want = readiness(ns, &entry.verdict, &sources, &readers);
            let Some(condition) = due(entry, want, Timestamp::now()) else {
                continue;
            };
            let patch = json!({ "status": { "conditions": [condition] } });
            match api
                .patch_status(ns, &PatchParams::default(), &Patch::Merge(&patch))
                .await
            {
                Ok(_) => {}
                Err(kube::Error::Api(e)) if e.code == 404 => {}
                Err(e) => tracing::warn!(namespace = %ns, error = %e, "team status not written"),
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::Value;

    pub(crate) const ISSUER: &str = "https://dex.example.com";

    pub(crate) fn object(name: &str, spec: &Value) -> DynamicObject {
        serde_json::from_value(json!({
            "apiVersion": "mediatore.io/v1alpha1", "kind": "SandboxNamespace",
            "metadata": { "name": name, "generation": 1 },
            "spec": spec,
        }))
        .unwrap()
    }

    pub(crate) fn live(objects: &[DynamicObject]) -> Arc<LiveTeams> {
        let teams = LiveTeams::new(
            vec![ISSUER.to_owned()],
            ["mediatore-system".to_owned(), "mediatore-store".to_owned()],
        );
        teams.replace(objects);
        Arc::new(teams)
    }

    fn refused(teams: &LiveTeams, name: &str) -> Refused {
        teams.snapshot().entries[name]
            .verdict
            .clone()
            .expect_err("refused")
    }

    #[test]
    fn a_team_is_its_object_with_its_own_namespace_first_among_its_policy_sources() {
        let teams = live(&[object(
            "team-a",
            &json!({
                "groups": ["org:team-a"], "policySources": ["shared", "team-a", "shared"],
                "pools": [{ "name": "fast", "attestation": "x509pop", "pendingTimeoutSeconds": 60 }],
                "maxLivePerSubject": 3
            }),
        )]);
        let now = teams.snapshot();
        let t = now.get("team-a").unwrap();
        assert_eq!(t.groups, ["org:team-a"]);
        assert_eq!(t.issuers, [ISSUER], "the only issuer");
        assert_eq!(t.policy_namespaces, ["team-a", "shared"]);
        assert_eq!(t.caps.per_subject, Some(3));
        let pool = now.pool("team-a", "fast").unwrap();
        assert_eq!(pool.attestation, PoolAttestation::X509pop);
        assert_eq!(pool.pending, Some(Duration::from_secs(60)));
        assert!(now.pool("team-a", "other").is_none());
        assert!(now.pool("team-b", "fast").is_none());
    }

    #[test]
    fn nothing_is_known_before_the_first_list() {
        let teams = LiveTeams::new(vec![ISSUER.to_owned()], []);
        assert!(!teams.snapshot().listed());
        teams.replace(&[]);
        assert!(teams.snapshot().listed());
    }

    #[test]
    fn an_object_that_is_not_valid_opens_nothing_and_harms_no_other_team() {
        let good = object("team-b", &json!({ "groups": ["b"] }));
        for (spec, field) in [
            (json!({ "groups": [] }), "spec.groups"),
            (json!({ "groups": [" a"] }), "spec.groups"),
            (json!({ "groups": "a" }), "spec"),
            (json!({}), "groups"),
            (json!({ "groups": ["a"], "issuers": [] }), "spec.issuers"),
            (
                json!({ "groups": ["a"], "policySources": ["Bad_Name"] }),
                "spec.policySources",
            ),
            (
                json!({ "groups": ["a"], "policySources": ["mediatore-store"] }),
                "spec.policySources",
            ),
            (
                json!({ "groups": ["a"], "maxLivePerSubject": 0 }),
                "maxLivePerSubject",
            ),
            (
                json!({ "groups": ["a"], "pools": [{ "name": "p", "attestation": "none" }] }),
                "spec",
            ),
            (
                json!({ "groups": ["a"], "pools": [
                { "name": "p", "attestation": "tpm" }, { "name": "p", "attestation": "x509pop" }
            ] }),
                "listed twice",
            ),
        ] {
            let teams = live(&[object("team-a", &spec), good.clone()]);
            assert!(teams.snapshot().get("team-a").is_none(), "{spec}");
            let r = refused(&teams, "team-a");
            assert_eq!(r.reason, "Invalid", "{spec}");
            assert!(r.message.contains(field), "{spec}: {}", r.message);
            assert!(teams.snapshot().get("team-b").is_some());
        }
    }

    #[test]
    fn the_brokers_home_and_store_are_never_a_team() {
        for ns in ["mediatore-system", "mediatore-store", "not.a.namespace"] {
            let teams = live(&[object(ns, &json!({ "groups": ["a"] }))]);
            assert!(teams.snapshot().get(ns).is_none());
            assert!(refused(&teams, ns).message.contains("metadata.name"));
        }
    }

    #[test]
    fn with_two_issuers_a_team_says_whose_groups_it_reads() {
        let teams = LiveTeams::new(
            vec![ISSUER.to_owned(), "https://b.example.com".to_owned()],
            [],
        );
        teams.replace(&[
            object("silent", &json!({ "groups": ["a"] })),
            object("named", &json!({ "groups": ["a"], "issuers": [ISSUER] })),
            object(
                "near",
                &json!({ "groups": ["a"], "issuers": ["https://dex.example.com/"] }),
            ),
        ]);
        assert!(refused(&teams, "silent").message.contains("spec.issuers"));
        assert_eq!(teams.snapshot().get("named").unwrap().issuers, [ISSUER]);
        assert_eq!(refused(&teams, "near").reason, "IssuerNotTrusted");
    }

    #[test]
    fn a_change_is_told_and_a_status_write_is_not() {
        let teams = live(&[]);
        let mut changes = teams.changes();
        changes.mark_unchanged();
        let mut o = object("team-a", &json!({ "groups": ["a"] }));
        teams.apply(&o);
        assert!(changes.has_changed().unwrap());
        changes.mark_unchanged();
        let held = teams.snapshot();
        o.data["status"] = json!({ "conditions": [{
            "type": "Ready", "status": "True", "reason": "Ready", "message": "",
            "lastTransitionTime": "2026-12-30T00:00:00Z"
        }] });
        teams.apply(&o);
        assert!(!changes.has_changed().unwrap());
        assert!(teams.snapshot().entries["team-a"].condition.is_some());
        teams.delete("team-a");
        assert!(changes.has_changed().unwrap());
        assert!(teams.snapshot().get("team-a").is_none());
        assert!(held.get("team-a").is_some(), "a snapshot taken stays whole");
    }

    #[test]
    fn an_object_being_deleted_is_closed_at_once() {
        let mut o = object("team-a", &json!({ "groups": ["a"] }));
        let teams = live(&[o.clone()]);
        o.metadata.deletion_timestamp = Some(Time(Timestamp::now()));
        teams.apply(&o);
        assert!(teams.snapshot().get("team-a").is_none());
        teams.replace(&[o]);
        assert!(teams.snapshot().get("team-a").is_none());
    }

    #[test]
    fn ready_says_what_is_missing_and_is_written_once() {
        let teams = live(&[
            object("team-a", &json!({ "groups": ["a"] })),
            object("team-b", &json!({ "groups": [] })),
        ]);
        let sources = PolicySources::live(teams.clone());
        let bundles = Arc::new(BundleCache::default());
        let readers = Readers {
            bundles: Some(bundles.clone()),
            audiences: None,
        };
        let now = teams.snapshot();
        let ready = |ns: &str| readiness(ns, &now.entries[ns].verdict, &sources, &readers);
        assert_eq!(ready("team-b").1, "Invalid");
        let (status, reason, message) = ready("team-a");
        assert_eq!((status, reason), ("False", "BundlesUnread"));
        assert!(message.contains("team-a") && message.contains("mediatore-policy-bundles"));
        bundles.mark_synced("team-a");
        assert_eq!(ready("team-a").0, "True");

        let mut entry = now.entries["team-a"].clone();
        let first = due(&entry, ready("team-a"), Timestamp::now()).unwrap();
        assert_eq!(first.observed_generation, Some(1));
        entry.condition = Some(first);
        assert!(due(&entry, ready("team-a"), Timestamp::now()).is_none());
        entry.generation = Some(2);
        assert!(due(&entry, ready("team-a"), Timestamp::now()).is_some());
    }
}
