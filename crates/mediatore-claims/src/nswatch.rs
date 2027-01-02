// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! One watch per namespace, over a set of namespaces that may change while it runs: the
//! policy and audience bundles follow the teams (ADR-0121 decision 3).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use crate::teams::LiveTeams;

/// One namespace's watch: it returns only when the watch ended, with why.
pub type NamespaceWatch = Pin<Box<dyn Future<Output = anyhow::Error> + Send>>;

/// Keep one watch open per namespace of `wanted`, which is asked again at every change of
/// `teams` (`None`: once). A namespace that left has its watch dropped first, and only then is
/// `set` told, so nothing it was still reading can be put back after it was forgotten; `set`
/// is told before a new watch opens, so what that watch reads is of a known namespace.
/// Returns when a watch ends.
pub async fn follow(
    teams: Option<&Arc<LiveTeams>>,
    wanted: impl Fn() -> Vec<String>,
    set: impl Fn(&[String]),
    open: impl Fn(String) -> NamespaceWatch,
) -> anyhow::Error {
    let mut changes = teams.map(|t| t.changes());
    let mut watches: BTreeMap<String, NamespaceWatch> = BTreeMap::new();
    loop {
        let now = wanted();
        watches.retain(|ns, _| now.contains(ns));
        set(&now);
        for ns in now {
            watches.entry(ns).or_insert_with_key(|ns| open(ns.clone()));
        }
        let ended = std::future::poll_fn(|cx| {
            for watch in watches.values_mut() {
                if let Poll::Ready(why) = watch.as_mut().poll(cx) {
                    return Poll::Ready(why);
                }
            }
            Poll::Pending
        });
        let told = async {
            let heard = match changes.as_mut() {
                Some(c) => c.changed().await.is_ok(),
                None => false,
            };
            if !heard {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            why = ended => return why,
            () = told => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use serde_json::json;

    use super::*;
    use crate::teams::tests::{live, object};

    struct Open(String, Arc<Mutex<Vec<String>>>);
    impl Drop for Open {
        fn drop(&mut self) {
            self.1.lock().unwrap().push(format!("drop {}", self.0));
        }
    }

    #[tokio::test]
    async fn a_team_that_arrives_is_watched_and_one_that_leaves_is_dropped_then_forgotten() {
        let teams = live(&[object("team-a", &json!({ "groups": ["a"] }))]);
        let log = Arc::new(Mutex::new(Vec::new()));
        let (t, l) = (teams.clone(), log.clone());
        let task = tokio::spawn(async move {
            follow(
                Some(&t),
                || t.snapshot().read_namespaces(),
                |now| l.lock().unwrap().push(format!("set {}", now.join(","))),
                |ns| {
                    l.lock().unwrap().push(format!("open {ns}"));
                    let held = Open(ns, l.clone());
                    Box::pin(async move {
                        let _held = held;
                        std::future::pending().await
                    })
                },
            )
            .await
        });
        let settle = || tokio::time::sleep(std::time::Duration::from_millis(20));
        settle().await;
        teams.apply(&object("team-b", &json!({ "groups": ["b"] })));
        settle().await;
        teams.delete("team-a");
        settle().await;
        assert_eq!(
            *log.lock().unwrap(),
            [
                "set team-a",
                "open team-a",
                "set team-a,team-b",
                "open team-b",
                "drop team-a",
                "set team-b"
            ]
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_watch_that_ends_ends_the_whole() {
        let why = follow(
            None,
            || vec!["a".to_owned(), "b".to_owned()],
            |_| {},
            |ns| {
                Box::pin(async move {
                    if ns == "b" {
                        return anyhow::anyhow!("{ns} ended");
                    }
                    std::future::pending().await
                })
            },
        )
        .await;
        assert_eq!(why.to_string(), "b ended");
    }
}
