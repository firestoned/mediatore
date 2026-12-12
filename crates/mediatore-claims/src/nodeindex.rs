// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Which sandboxes carry each node label (ADR-0100 decision 1), from one watch of the metadata
//! of the `AgentSandbox`es that carry [`NODE_LABEL`], per replica.
//!
//! It only narrows a lookup: [`crate::kubestore::KubeStore`] reads each sandbox it names by
//! name, from the API server, and checks the label and the record on what it read, so a name
//! that no longer holds is never an answer. What the index can get wrong is the other way: a
//! label that landed a moment ago may not be in it yet, and the node is told it has no claim
//! until the watch brings it, which a guest's next ask (or its held `GET /v1/me`, ADR-0092,
//! which watches on its own) finds. Until the first list completes the index answers nothing
//! and the store lists, as it did before there was an index.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, PoisonError, RwLock};

use futures::StreamExt as _;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::PartialObjectMeta;
use kube::runtime::WatchStreamExt as _;
use kube::runtime::watcher::{self, Event};
use kube::{Api, Client};

use crate::kubestore::NODE_LABEL;
use crate::sandbox::AgentSandbox;

/// A sandbox's place: namespace and name.
type Place = (String, String);

/// The maps, from one list and the watch after it.
#[derive(Default)]
struct Maps {
    /// Node label value to the sandboxes that carry it.
    by_node: HashMap<String, BTreeSet<Place>>,
    /// A sandbox to the node label value it carries, so an update or a delete finds the entry.
    of_place: HashMap<Place, String>,
}

impl Maps {
    fn remove(&mut self, place: &Place) {
        if let Some(label) = self.of_place.remove(place)
            && let Some(set) = self.by_node.get_mut(&label)
        {
            set.remove(place);
            if set.is_empty() {
                self.by_node.remove(&label);
            }
        }
    }

    fn put(&mut self, meta: &ObjectMeta) {
        let Some(place) = place_of(meta) else { return };
        self.remove(&place);
        if let Some(label) = meta.labels.as_ref().and_then(|l| l.get(NODE_LABEL)) {
            self.by_node
                .entry(label.clone())
                .or_default()
                .insert(place.clone());
            self.of_place.insert(place, label.clone());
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

/// The index, shared by the store and the task that runs its watch ([`run`]).
#[derive(Default)]
pub struct NodeIndex {
    state: RwLock<State>,
}

impl NodeIndex {
    /// An index that has read nothing yet: [`Self::candidates`] answers `None` until a first
    /// list completes.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The sandboxes that carry node label value `label`, `None` while the index has not
    /// completed a first list.
    #[must_use]
    pub fn candidates(&self, label: &str) -> Option<Vec<(String, String)>> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.ready.then(|| {
            state
                .live
                .by_node
                .get(label)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default()
        })
    }

    /// Whether a first list has completed.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .ready
    }

    /// A list begins: what it brings is built beside what serves.
    pub fn init(&self) {
        self.write().building = Some(Maps::default());
    }

    /// One object of the list in progress.
    pub fn init_apply(&self, meta: &ObjectMeta) {
        if let Some(building) = self.write().building.as_mut() {
            building.put(meta);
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
    pub fn apply(&self, meta: &ObjectMeta) {
        self.write().live.put(meta);
    }

    /// An object was deleted, or stopped carrying the label.
    pub fn delete(&self, meta: &ObjectMeta) {
        if let Some(place) = place_of(meta) {
            self.write().live.remove(&place);
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

fn place_of(meta: &ObjectMeta) -> Option<Place> {
    Some((meta.namespace.clone()?, meta.name.clone()?))
}

/// Keep `index` filled from a watch of the metadata of every `AgentSandbox` that carries
/// [`NODE_LABEL`], in every namespace. Runs on every replica, for as long as the broker does.
///
/// # Errors
/// Only when the watch stream ends, which it does not while the client lives.
pub async fn run(client: Client, index: Arc<NodeIndex>) -> anyhow::Result<()> {
    // Metadata only: an `Api` of `PartialObjectMeta` asks for `PartialObjectMetadata`.
    let api = Api::<PartialObjectMeta<AgentSandbox>>::all(client);
    let mut events = watcher::watcher(api, watcher::Config::default().labels(NODE_LABEL))
        .default_backoff()
        .boxed();
    tracing::info!("node index running (ADR-0100)");
    while let Some(event) = events.next().await {
        match event {
            Ok(Event::Init) => index.init(),
            Ok(Event::InitApply(m)) => index.init_apply(&m.metadata),
            Ok(Event::InitDone) => index.init_done(),
            Ok(Event::Apply(m)) => index.apply(&m.metadata),
            Ok(Event::Delete(m)) => index.delete(&m.metadata),
            Err(e) if crate::watch::watch_error_is_routine(&e) => {
                tracing::debug!(error = %e, "node index watch: routine");
            }
            Err(e) => tracing::warn!(error = %e, "node index watch"),
        }
    }
    anyhow::bail!("the node index watch ended")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn meta(ns: &str, name: &str, label: Option<&str>) -> ObjectMeta {
        ObjectMeta {
            namespace: Some(ns.into()),
            name: Some(name.into()),
            labels: label.map(|l| BTreeMap::from([(NODE_LABEL.to_owned(), l.to_owned())])),
            ..ObjectMeta::default()
        }
    }

    fn place(ns: &str, name: &str) -> (String, String) {
        (ns.into(), name.into())
    }

    #[test]
    fn an_index_answers_nothing_until_its_first_list_completes() {
        let i = NodeIndex::new();
        assert_eq!(i.candidates("n1"), None);
        i.init();
        i.init_apply(&meta("a", "sb-1", Some("n1")));
        assert_eq!(
            i.candidates("n1"),
            None,
            "a list in progress serves nothing"
        );
        i.init_done();
        assert!(i.is_ready());
        assert_eq!(i.candidates("n1"), Some(vec![place("a", "sb-1")]));
        assert_eq!(
            i.candidates("n2"),
            Some(vec![]),
            "ready, and the node has none"
        );
    }

    #[test]
    fn a_relabel_moves_the_sandbox_and_a_delete_or_a_dropped_label_removes_it() {
        let i = NodeIndex::new();
        i.init();
        i.init_done();
        i.apply(&meta("a", "sb-1", Some("n1")));
        i.apply(&meta("b", "sb-2", Some("n1")));
        assert_eq!(
            i.candidates("n1"),
            Some(vec![place("a", "sb-1"), place("b", "sb-2")])
        );
        i.apply(&meta("a", "sb-1", Some("n2")));
        assert_eq!(i.candidates("n1"), Some(vec![place("b", "sb-2")]));
        assert_eq!(i.candidates("n2"), Some(vec![place("a", "sb-1")]));
        i.apply(&meta("a", "sb-1", None));
        assert_eq!(i.candidates("n2"), Some(vec![]));
        i.delete(&meta("b", "sb-2", Some("n1")));
        assert_eq!(i.candidates("n1"), Some(vec![]));
    }

    #[test]
    fn a_relist_replaces_what_served_once_it_completes() {
        let i = NodeIndex::new();
        i.init();
        i.init_apply(&meta("a", "sb-1", Some("n1")));
        i.init_done();
        // The watch was re-listed (a 410, a reconnect): sb-1 is gone, sb-3 is new.
        i.init();
        i.init_apply(&meta("a", "sb-3", Some("n1")));
        assert_eq!(
            i.candidates("n1"),
            Some(vec![place("a", "sb-1")]),
            "the old answer serves during the list"
        );
        i.init_done();
        assert_eq!(i.candidates("n1"), Some(vec![place("a", "sb-3")]));
    }
}
