// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! How many live sandboxes each subject holds (ADR-0100 decision 9), from one watch of the
//! `AgentSandbox`es, per replica, so that `POST /v1/claims` answers a subject past its cap
//! with `429 too_many_sandboxes` on every replica, without a request to the API server.
//!
//! The count is the API's early answer; the sandbox reconciler's own count stays the control,
//! for both front doors. Like the reconciler's, it is read, not reserved, and it trails the
//! writes it has not seen yet: a soft cap. It counts a sandbox from its creation, before the
//! reconciler gives it a claim, so a burst of requests is held to the cap at the request.
//! Until the first list completes it answers nothing, and the reconciler alone decides.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use futures::StreamExt as _;
use kube::runtime::WatchStreamExt as _;
use kube::runtime::watcher::{self, Event};
use kube::{Api, Client};

use crate::sandbox::{AgentSandbox, SandboxPhase};

/// A sandbox's place: namespace and name.
type Place = (String, String);

/// An issuer-qualified subject: issuer, then id.
type SubjectKey = (String, String);

/// Whether `sb` holds, or is about to hold, a claim on a VM: not being deleted, and `Pending`
/// (with or without its claim yet) or `Bound`. A sandbox refused, failed or releasing does not
/// count.
#[must_use]
pub fn counts(sb: &AgentSandbox) -> bool {
    sb.metadata.deletion_timestamp.is_none()
        && matches!(
            sb.status
                .as_ref()
                .map_or(SandboxPhase::Pending, |s| s.phase),
            SandboxPhase::Pending | SandboxPhase::Bound
        )
}

/// The maps, from one list and the watch after it.
#[derive(Default)]
struct Maps {
    /// A counted sandbox to its subject, so an update or a delete finds the count.
    of_place: HashMap<Place, SubjectKey>,
    /// The counted sandboxes of each subject.
    by_subject: HashMap<SubjectKey, usize>,
}

impl Maps {
    fn remove(&mut self, place: &Place) {
        if let Some(subject) = self.of_place.remove(place)
            && let Some(n) = self.by_subject.get_mut(&subject)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.by_subject.remove(&subject);
            }
        }
    }

    fn put(&mut self, sb: &AgentSandbox) {
        let Some(place) = place_of(sb) else { return };
        self.remove(&place);
        if counts(sb) {
            let subject = (sb.spec.subject.issuer.clone(), sb.spec.subject.id.clone());
            *self.by_subject.entry(subject.clone()).or_default() += 1;
            self.of_place.insert(place, subject);
        }
    }
}

#[derive(Default)]
struct State {
    /// Whether a first list has completed.
    ready: bool,
    /// What serves.
    live: Maps,
    /// What a list in progress is building; it replaces `live` when the list completes.
    building: Option<Maps>,
}

/// The index, shared by the user API and the task that runs its watch ([`run`]).
#[derive(Default)]
pub struct SubjectIndex {
    state: RwLock<State>,
}

impl SubjectIndex {
    /// An index that has read nothing yet: [`Self::live_of`] answers `None` until a first
    /// list completes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many sandboxes of `issuer` and `subject` count, in every namespace; `None` while
    /// the index has not completed a first list.
    #[must_use]
    pub fn live_of(&self, issuer: &str, subject: &str) -> Option<usize> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.ready.then(|| {
            state
                .live
                .by_subject
                .get(&(issuer.to_owned(), subject.to_owned()))
                .copied()
                .unwrap_or(0)
        })
    }

    /// A list begins: what it brings is built beside what serves.
    pub fn init(&self) {
        self.write().building = Some(Maps::default());
    }

    /// One object of the list in progress.
    pub fn init_apply(&self, sb: &AgentSandbox) {
        if let Some(building) = self.write().building.as_mut() {
            building.put(sb);
        }
    }

    /// The list completed: what it built serves.
    pub fn init_done(&self) {
        let mut state = self.write();
        if let Some(built) = state.building.take() {
            state.live = built;
        }
        state.ready = true;
    }

    /// An object was added or changed.
    pub fn apply(&self, sb: &AgentSandbox) {
        self.write().live.put(sb);
    }

    /// An object was deleted.
    pub fn delete(&self, sb: &AgentSandbox) {
        if let Some(place) = place_of(sb) {
            self.write().live.remove(&place);
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

fn place_of(sb: &AgentSandbox) -> Option<Place> {
    Some((sb.metadata.namespace.clone()?, sb.metadata.name.clone()?))
}

/// Keep `index` filled from a watch of every `AgentSandbox`, in every namespace. Runs on every
/// replica, for as long as the broker does.
///
/// # Errors
/// Only when the watch stream ends, which it does not while the client lives.
pub async fn run(client: Client, index: Arc<SubjectIndex>) -> anyhow::Result<()> {
    let api = Api::<AgentSandbox>::all(client);
    let mut events = watcher::watcher(api, watcher::Config::default())
        .default_backoff()
        .boxed();
    tracing::info!("subject index running (ADR-0100)");
    while let Some(event) = events.next().await {
        match event {
            Ok(Event::Init) => index.init(),
            Ok(Event::InitApply(sb)) => index.init_apply(&sb),
            Ok(Event::InitDone) => index.init_done(),
            Ok(Event::Apply(sb)) => index.apply(&sb),
            Ok(Event::Delete(sb)) => index.delete(&sb),
            Err(e) if crate::watch::watch_error_is_routine(&e) => {
                tracing::debug!(error = %e, "subject index watch: routine");
            }
            Err(e) => tracing::warn!(error = %e, "subject index watch"),
        }
    }
    anyhow::bail!("the subject index watch ended")
}

#[cfg(test)]
mod tests {
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

    use super::*;
    use crate::sandbox::{AgentSandboxSpec, AgentSandboxStatus, SandboxSubject, SandboxWorkload};

    fn sb(ns: &str, name: &str, subject: &str, phase: Option<SandboxPhase>) -> AgentSandbox {
        let mut sb = AgentSandbox::new(
            name,
            AgentSandboxSpec {
                subject: SandboxSubject {
                    issuer: "https://issuer.example.com".into(),
                    id: subject.into(),
                    display: None,
                },
                pool_ref: None,
                pool_selector: None,
                selection: None,
                ttl_seconds: 600,
                audiences: vec![],
                workload: SandboxWorkload {
                    image: "registry.internal:5000/sandbox:1".into(),
                    args: vec![],
                    restart: None,
                    logs: false,
                },
                policy_ref: None,
            },
        );
        sb.metadata.namespace = Some(ns.into());
        sb.status = phase.map(|phase| AgentSandboxStatus {
            phase,
            ..AgentSandboxStatus::default()
        });
        sb
    }

    const ISSUER: &str = "https://issuer.example.com";

    #[test]
    fn an_index_answers_nothing_until_its_first_list_completes() {
        let i = SubjectIndex::new();
        assert_eq!(i.live_of(ISSUER, "octocat"), None);
        i.init();
        i.init_apply(&sb("a", "sb-1", "octocat", None));
        assert_eq!(
            i.live_of(ISSUER, "octocat"),
            None,
            "a list in progress serves nothing"
        );
        i.init_done();
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(1));
        assert_eq!(i.live_of(ISSUER, "hexley"), Some(0));
        assert_eq!(i.live_of("https://other.example.com", "octocat"), Some(0));
    }

    #[test]
    fn pending_and_bound_count_in_every_namespace_and_an_ended_sandbox_gives_its_place_back() {
        let i = SubjectIndex::new();
        i.init();
        i.init_done();
        i.apply(&sb("a", "sb-1", "octocat", None));
        i.apply(&sb("a", "sb-2", "octocat", Some(SandboxPhase::Pending)));
        i.apply(&sb("b", "sb-1", "octocat", Some(SandboxPhase::Bound)));
        i.apply(&sb("b", "sb-2", "octocat", Some(SandboxPhase::Failed)));
        i.apply(&sb("b", "sb-3", "hexley", Some(SandboxPhase::Bound)));
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(3));
        // An update to a counted sandbox is not counted twice.
        i.apply(&sb("b", "sb-1", "octocat", Some(SandboxPhase::Bound)));
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(3));
        i.apply(&sb("b", "sb-1", "octocat", Some(SandboxPhase::Releasing)));
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(2));
        let mut deleting = sb("a", "sb-2", "octocat", Some(SandboxPhase::Bound));
        deleting.metadata.deletion_timestamp = Some(Time(k8s_openapi::jiff::Timestamp::now()));
        i.apply(&deleting);
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(1));
        i.delete(&sb("a", "sb-1", "octocat", None));
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(0));
        assert_eq!(i.live_of(ISSUER, "hexley"), Some(1));
    }

    #[test]
    fn a_new_list_replaces_what_the_last_one_built() {
        let i = SubjectIndex::new();
        i.init();
        i.init_apply(&sb("a", "sb-1", "octocat", None));
        i.init_apply(&sb("a", "sb-2", "octocat", None));
        i.init_done();
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(2));
        i.init();
        i.init_apply(&sb("a", "sb-2", "octocat", None));
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(2), "the old list serves");
        i.init_done();
        assert_eq!(i.live_of(ISSUER, "octocat"), Some(1));
    }
}
