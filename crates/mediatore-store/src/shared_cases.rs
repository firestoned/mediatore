// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The storage contract's cases that every store is held to by the same code (ADR-0057
//! decision 6): the version a record is read at, the compare-and-set of an update, the
//! release that carries no precondition and cannot lose, and [`modify_claim`]. Run over
//! `MemoryStore` here and, through the `test-support` feature, by `mediatore-claims` over the
//! Kubernetes store on its fake API server. A store that accepts what another refuses fails a
//! case here.
//!
//! A case builds its own records; [`Fixture::prepare`] is where a store that keeps a record
//! on something else (an `AgentSandbox`) makes that thing exist first.

#![allow(
    clippy::missing_panics_doc,
    reason = "every case panics when the contract is broken: these are test bodies, not an API"
)]

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use mediatore_proto::trip::{
    GatewayCut, TripEffect, TripEntry, TripKind, TripSource, TripSummary, TripTarget, Tripped,
};
use mediatore_proto::{Subject, Workload};
use uuid::Uuid;

use crate::seal::{FORMAT_SLOT, Sealed};
use crate::{
    ClaimRecord, ClaimStore, DelegatedSession, MODIFY_ATTEMPTS, MemoryStore, Modified,
    SessionRecord, StoreError, SubjectBlock, active_block, modify_claim,
};

/// A store under test, and what a record needs before it can be put there.
pub trait Fixture: Send + Sync {
    /// The store.
    fn store(&self) -> &dyn ClaimStore;
    /// Make whatever `rec` lives on exist, and return the record to hand to
    /// [`ClaimStore::put_claim`]. A store that keeps records by themselves returns it as it is.
    fn prepare(&self, rec: ClaimRecord) -> ClaimRecord;
}

impl Fixture for MemoryStore {
    fn store(&self) -> &dyn ClaimStore {
        self
    }

    fn prepare(&self, rec: ClaimRecord) -> ClaimRecord {
        rec
    }
}

/// One `#[tokio::test]` per shared case, each over a fresh fixture from `$make`.
#[macro_export]
macro_rules! shared_suite {
    (@each $make:expr; $($name:ident),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $name() {
                let fixture = $make;
                $crate::shared_cases::$name(&fixture).await;
            }
        )*
    };
    ($make:expr) => {
        $crate::shared_suite!(@each $make;
            a_record_read_twice_carries_a_version_and_a_write_moves_it,
            an_update_from_a_stale_version_is_a_conflict_and_writes_nothing,
            two_updates_from_one_read_land_once,
            an_update_without_a_version_is_a_conflict,
            a_release_between_a_read_and_its_update_is_never_overwritten,
            a_release_lands_whatever_version_anyone_holds,
            a_second_release_keeps_the_first_timestamp_and_still_drops_what_is_left,
            an_update_never_puts_back_an_envelope_the_release_dropped,
            modify_claim_decides_again_on_the_fresh_record_and_stops_at_a_released_one,
            modify_claim_gives_up_after_its_attempts_with_a_conflict,
            what_the_guest_rendered_and_the_follow_verdict_survive_a_write,
            a_claim_is_found_by_the_x509pop_agent_id_of_its_node,
        );
    };
}

/// One `#[tokio::test]` per case of `tripped` and the trip summary (ADR-0069 decision 9),
/// each over a fresh fixture from `$make`. Apart from [`shared_suite!`] so that a store can
/// take the storage contract of ADR-0057 before it takes this one.
#[macro_export]
macro_rules! shared_trip_suite {
    ($make:expr) => {
        $crate::shared_suite!(@each $make;
            tripped_round_trips_on_the_record,
            a_fold_on_a_released_claim_is_kept,
            the_last_claim_of_a_node_is_found_after_its_release,
            a_fold_for_an_unknown_claim_is_not_found,
            a_confirmed_cut_lands_once_on_a_tripped_record_even_a_released_one,
        );
    };
}

/// One `#[tokio::test]` per case of the subject blocks (ADR-0099 decision 4), each over a
/// fresh fixture from `$make`.
#[macro_export]
macro_rules! shared_block_suite {
    ($make:expr) => {
        $crate::shared_suite!(@each $make;
            a_subject_block_is_keyed_on_the_issuer_and_the_subject_id,
            a_second_block_of_a_subject_replaces_the_first,
            a_lifted_block_is_gone_and_lifting_none_is_not_found,
            an_expired_block_is_listed_and_blocks_nothing,
            a_block_with_no_time_left_or_an_unreadable_reason_is_refused,
        );
    };
}

/// A whole second: a Kubernetes `Time` keeps no more.
fn at(secs: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + secs).unwrap()
}

fn subject() -> Subject {
    Subject {
        issuer: "https://issuer.example.com".into(),
        id: "octocat".into(),
        display: None,
    }
}

/// A record for claim `uid`, on a sandbox of its own, nothing bound.
fn record(uid: Uuid) -> ClaimRecord {
    ClaimRecord {
        rendered: None,
        follow: None,
        uid,
        name: format!("sandbox-{}", &uid.to_string()[..8]),
        namespace: "team-a".into(),
        subject: subject(),
        entry_id: None,
        node_id: None,
        audiences: vec!["e2e".into()],
        workload: Workload {
            image: "registry.internal:5000/sandbox/x:1".into(),
            args: vec!["/bin/x".into()],
            restart: mediatore_proto::RestartPolicy::OnFailure,
            logs: false,
        },
        ttl_seconds: 3600,
        refresh: None,
        created_at: at(0),
        expires_at: None,
        revoked_at: None,
        sandbox_uid: Some(Uuid::new_v4()),
        policy_uid: None,
        bundle_version: None,
        report: None,
        exit: None,
        tripped: None,
        delegations: BTreeMap::new(),
        deleting_since: None,
        version: None,
    }
}

/// An envelope as a store sees one: bytes it keeps and never opens. `tag` tells two apart.
fn envelope(tag: u8) -> Sealed {
    Sealed {
        key_id: "k1".into(),
        nonce: vec![tag],
        ciphertext: vec![tag, tag],
        format: FORMAT_SLOT,
    }
}

/// A record for claim `uid` carrying the issuer's session and one delegation.
fn record_with_envelopes(uid: Uuid) -> ClaimRecord {
    let mut rec = record(uid);
    rec.refresh = Some(envelope(1));
    rec.delegations.insert(
        "github".into(),
        DelegatedSession {
            envelope: envelope(2),
            expires_at: None,
        },
    );
    rec
}

/// Put a fresh record and return the UID of its claim and of its sandbox.
async fn stored(f: &dyn Fixture, rec: ClaimRecord) -> (Uuid, Uuid) {
    let rec = f.prepare(rec);
    let (uid, sandbox_uid) = (rec.uid, rec.sandbox_uid.expect("a sandbox uid"));
    f.store().put_claim(rec).await.unwrap();
    (uid, sandbox_uid)
}

/// ADR-0061 decision 2: what the guest was handed and the follow rule's verdict are kept on
/// the record by every store, field for field.
pub async fn what_the_guest_rendered_and_the_follow_verdict_survive_a_write(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let mut rec = s.get_claim(uid).await.unwrap();
    assert!(
        rec.rendered.is_none() && rec.follow.is_none(),
        "neither is set on a new record"
    );
    let rendered = mediatore_proto::Rendered {
        bundle_version: 3,
        bundle_digest: "sha256:0123".into(),
        routes: vec![mediatore_proto::RenderedRoute {
            audience: Some("e2e".into()),
            endpoint: "git.example.com:443".parse().unwrap(),
            rules: vec![mediatore_proto::EndpointRule {
                method: "GET".into(),
                path: "/repos/**".into(),
            }],
            // ADR-0089 decision 6: the key exchange survives the write too.
            key_exchange: mediatore_proto::tls::KeyExchange::HybridOnly,
        }],
        egress: vec!["git.example.com:443".parse().unwrap()],
    };
    let follow = mediatore_proto::FollowRefusal {
        reason: mediatore_proto::FollowReason::LeaseExceeded,
        rendered_version: Some(3),
        current_version: 4,
        enforced: false,
        at: at(60),
    };
    rec.rendered = Some(rendered.clone());
    rec.follow = Some(follow.clone());
    s.update_claim(rec).await.unwrap();
    let read = s.get_claim(uid).await.unwrap();
    assert!(
        read.rendered == Some(rendered),
        "the rendered routes and egress are kept"
    );
    assert!(read.follow == Some(follow), "the follow verdict is kept");
    // Decision 5: a claim back inside has its verdict cleared, and a cleared verdict stays
    // cleared. On the Kubernetes store an absent field in a merge patch keeps the old one.
    let mut back_inside = read;
    back_inside.follow = None;
    s.update_claim(back_inside).await.unwrap();
    let read = s.get_claim(uid).await.unwrap();
    assert!(
        read.follow.is_none(),
        "a cleared follow verdict stays cleared"
    );
    assert!(
        read.rendered.is_some(),
        "clearing the verdict keeps what the guest rendered"
    );
}

/// Decision 1: every read sets the version, two reads with no write between them agree, and
/// every write of the record moves it, a release included.
pub async fn a_record_read_twice_carries_a_version_and_a_write_moves_it(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let first = s.get_claim(uid).await.unwrap();
    let second = s.get_claim(uid).await.unwrap();
    assert!(first.version.is_some(), "a record read carries a version");
    assert!(
        first.version == second.version,
        "two reads with no write between them carry the same version"
    );
    let by_name = s
        .get_claim_by_name(&first.namespace, &first.name)
        .await
        .unwrap();
    assert!(
        by_name.version == first.version,
        "the read by name carries it"
    );
    let listed = s.list_claims().await.unwrap();
    let in_list = listed
        .iter()
        .any(|c| c.uid == uid && c.version == first.version);
    assert!(in_list, "the listing carries it");

    let node = "spiffe://sandbox.test/spire/agent/tpm/ek1";
    let mut bound = second;
    bound.node_id = Some(node.into());
    bound.expires_at = Some(Timestamp::now() + SignedDuration::from_hours(1));
    s.update_claim(bound).await.unwrap();
    let third = s.get_claim(uid).await.unwrap();
    assert!(
        third.version.is_some() && third.version != first.version,
        "an update moves the version"
    );
    let by_node = s.get_claim_by_node(node).await.unwrap();
    assert!(
        by_node.version == third.version,
        "the read by node carries it"
    );

    s.revoke_claim(uid, at(5)).await.unwrap();
    let fourth = s.get_claim(uid).await.unwrap();
    assert!(
        fourth.version.is_some() && fourth.version != third.version,
        "a release moves the version"
    );
}

/// ADR-0049 decision 8: a claim bound to an x509pop node carries that node's agent ID, and the
/// lookup by node finds it by exactly that ID: not by another guest of the same host, not by
/// another host's guest of the same name, not by a longer or shorter ID. The names are at the
/// length limit, so a store that keys the lookup on something bounded (a label) is held to it.
pub async fn a_claim_is_found_by_the_x509pop_agent_id_of_its_node(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "h".repeat(64);
    let subject = "v".repeat(64);
    let agent = format!("spiffe://sandbox.test/spire/agent/x509pop/{issuer}/{subject}");
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let mut bound = s.get_claim(uid).await.unwrap();
    bound.node_id = Some(agent.clone());
    bound.expires_at = Some(Timestamp::now() + SignedDuration::from_hours(1));
    s.update_claim(bound).await.unwrap();
    let found = s.get_claim_by_node(&agent).await.unwrap();
    assert!(found.uid == uid, "found by its node's x509pop agent ID");
    assert!(
        found.node_id.as_deref() == Some(agent.as_str()),
        "and the ID is stored whole"
    );
    for other in [
        format!("spiffe://sandbox.test/spire/agent/x509pop/{issuer}/other"),
        format!("spiffe://sandbox.test/spire/agent/x509pop/other/{subject}"),
        format!("spiffe://sandbox.test/spire/agent/x509pop/{issuer}"),
        format!("{agent}/extra"),
        format!("spiffe://other.test/spire/agent/x509pop/{issuer}/{subject}"),
    ] {
        let missed = matches!(
            s.get_claim_by_node(&other).await,
            Err(StoreError::NotFound(_))
        );
        assert!(missed, "another agent's ID finds nothing");
    }
}

/// Decision 2: a copy read before another write landed is refused, and nothing of it lands.
pub async fn an_update_from_a_stale_version_is_a_conflict_and_writes_nothing(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let stale = s.get_claim(uid).await.unwrap();
    let mut winner = s.get_claim(uid).await.unwrap();
    winner.node_id = Some("node-a".into());
    s.update_claim(winner).await.unwrap();

    let mut late = stale;
    late.entry_id = Some("late-entry".into());
    let refused = matches!(s.update_claim(late).await, Err(StoreError::Conflict(_)));
    assert!(refused, "an update from a stale version is a conflict");
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.node_id.as_deref(), Some("node-a"), "the winner stays");
    assert!(got.entry_id.is_none(), "no field of the late copy landed");
}

/// Decision 2: of two writers that decided from the same read, one lands and the other is
/// told, instead of silently undoing the first.
pub async fn two_updates_from_one_read_land_once(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let read = s.get_claim(uid).await.unwrap();
    let mut first = read.clone();
    first.entry_id = Some("entry-first".into());
    let mut second = read;
    second.node_id = Some("node-second".into());
    s.update_claim(first).await.unwrap();
    let refused = matches!(s.update_claim(second).await, Err(StoreError::Conflict(_)));
    assert!(refused, "the second write from the same read is a conflict");
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.entry_id.as_deref(), Some("entry-first"));
    assert!(got.node_id.is_none(), "the loser wrote nothing");
}

/// Decision 2: a record that was not read from the store has no version, and an update of
/// one is a caller's bug that writes nothing.
pub async fn an_update_without_a_version_is_a_conflict(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let mut built = s.get_claim(uid).await.unwrap();
    built.version = None;
    built.entry_id = Some("entry".into());
    let refused = matches!(s.update_claim(built).await, Err(StoreError::Conflict(_)));
    assert!(refused, "an update without a version is a conflict");
    assert!(
        s.get_claim(uid).await.unwrap().entry_id.is_none(),
        "and writes nothing"
    );
}

/// Decisions 2 and 3: a release that lands between a writer's read and its update is never
/// written over. The record stays released at the same instant, with no envelope.
pub async fn a_release_between_a_read_and_its_update_is_never_overwritten(f: &dyn Fixture) {
    let s = f.store();
    let (uid, sandbox_uid) = stored(f, record_with_envelopes(Uuid::new_v4())).await;
    let mut held = s.get_claim(uid).await.unwrap();
    let carried = held.refresh.is_some() && held.delegations.len() == 1;
    assert!(carried, "the copy read before the release carries both");

    s.revoke_claim(uid, at(5)).await.unwrap();

    held.entry_id = Some("entry".into());
    held.node_id = Some("node".into());
    let refused = matches!(s.update_claim(held).await, Err(StoreError::Conflict(_)));
    assert!(refused, "the update decided before the release is refused");
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.revoked_at, Some(at(5)), "still released, same instant");
    assert!(got.refresh.is_none(), "no refresh material came back");
    assert!(got.delegations.is_empty(), "no delegation came back");
    assert!(
        got.entry_id.is_none() && got.node_id.is_none(),
        "no field of the stale copy landed"
    );
    assert!(s.take_session(sandbox_uid).await.unwrap().is_none());
    assert!(
        s.take_delegations(sandbox_uid).await.unwrap().is_empty(),
        "no delegation is left to take"
    );
}

/// Decision 3: a release names no version. It lands on a record nobody read, and on one that
/// moved any number of times since anyone read it.
pub async fn a_release_lands_whatever_version_anyone_holds(f: &dyn Fixture) {
    let s = f.store();
    // Never read at all.
    let (unread, _) = stored(f, record(Uuid::new_v4())).await;
    s.revoke_claim(unread, at(1)).await.unwrap();
    assert_eq!(
        s.get_claim(unread).await.unwrap().revoked_at,
        Some(at(1)),
        "a release needs no read"
    );

    // Moved twice since the holder's read.
    let (uid, _) = stored(f, record_with_envelopes(Uuid::new_v4())).await;
    let held = s.get_claim(uid).await.unwrap();
    for entry in ["entry-1", "entry-2"] {
        let mut next = s.get_claim(uid).await.unwrap();
        next.entry_id = Some(entry.into());
        s.update_claim(next).await.unwrap();
    }
    s.revoke_claim(uid, at(7)).await.unwrap();
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.revoked_at, Some(at(7)), "the release landed");
    assert!(got.refresh.is_none() && got.delegations.is_empty());
    assert_eq!(
        got.entry_id.as_deref(),
        Some("entry-2"),
        "a release names only what it sets: the entry a retraction needs stays"
    );
    // And the copy held from before all of it writes nothing.
    let refused = matches!(s.update_claim(held).await, Err(StoreError::Conflict(_)));
    assert!(refused, "a copy from before the release is refused");
}

/// Decisions 3 and 4: a release of a record read as released keeps the first timestamp, and
/// still removes what a failed first attempt (or a late writer) left for the sandbox.
pub async fn a_second_release_keeps_the_first_timestamp_and_still_drops_what_is_left(
    f: &dyn Fixture,
) {
    let s = f.store();
    let (uid, sandbox_uid) = stored(f, record_with_envelopes(Uuid::new_v4())).await;
    s.revoke_claim(uid, at(5)).await.unwrap();

    // What is left: a session of the sandbox, in storage beside a released record.
    s.put_session(SessionRecord {
        sandbox_uid,
        subject: subject(),
        issuer: "https://issuer.example.com".into(),
        refresh: envelope(3),
        created_at: at(6),
        audience: None,
        expires_at: None,
    })
    .await
    .unwrap();
    s.put_session(SessionRecord {
        sandbox_uid,
        subject: subject(),
        issuer: String::new(),
        refresh: envelope(4),
        created_at: at(6),
        audience: Some("github".into()),
        expires_at: None,
    })
    .await
    .unwrap();

    s.revoke_claim(uid, at(9)).await.unwrap();
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.revoked_at, Some(at(5)), "the first timestamp stays");
    assert!(got.refresh.is_none() && got.delegations.is_empty());
    assert!(
        s.take_session(sandbox_uid).await.unwrap().is_none(),
        "the second release removed the session that was left"
    );
    assert!(
        s.take_delegations(sandbox_uid).await.unwrap().is_empty(),
        "and the delegation"
    );
}

/// Decision 4: an update that changes only an envelope (a rotated refresh token) and was
/// decided before a release stores nothing: the envelope the release dropped stays dropped.
pub async fn an_update_never_puts_back_an_envelope_the_release_dropped(f: &dyn Fixture) {
    let s = f.store();
    let (uid, sandbox_uid) = stored(f, record_with_envelopes(Uuid::new_v4())).await;
    let mut held = s.get_claim(uid).await.unwrap();
    s.revoke_claim(uid, at(5)).await.unwrap();

    held.refresh = Some(envelope(9));
    let refused = matches!(s.update_claim(held).await, Err(StoreError::Conflict(_)));
    assert!(refused, "the rotated envelope is refused after the release");
    let got = s.get_claim(uid).await.unwrap();
    assert!(got.refresh.is_none(), "no envelope on the record");
    assert!(got.delegations.is_empty(), "no delegation on the record");
    assert!(
        s.take_session(sandbox_uid).await.unwrap().is_none(),
        "and none in storage for the sandbox"
    );
    assert!(
        s.take_delegations(sandbox_uid).await.unwrap().is_empty(),
        "nor a delegation"
    );
}

/// Decision 5: `modify_claim` hands the closure the fresh record on every attempt, writes
/// what the closure decided from it, and never hands it a released record.
pub async fn modify_claim_decides_again_on_the_fresh_record_and_stops_at_a_released_one(
    f: &dyn Fixture,
) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    // A decision made from a copy that has since moved: the first attempt writes it and loses.
    let stale = s.get_claim(uid).await.unwrap();
    let mut other = s.get_claim(uid).await.unwrap();
    other.node_id = Some("node-other".into());
    s.update_claim(other).await.unwrap();

    let mut calls = 0;
    let mut saw_the_other_write = false;
    let outcome = modify_claim(s, uid, |fresh| {
        calls += 1;
        let mut next = if calls == 1 { stale.clone() } else { fresh };
        if calls > 1 {
            saw_the_other_write = next.node_id.as_deref() == Some("node-other");
        }
        next.entry_id = Some("entry".into());
        Some(next)
    })
    .await
    .unwrap();
    assert_eq!(outcome, Modified::Written);
    assert_eq!(calls, 2, "one conflict, one second decision");
    assert!(
        saw_the_other_write,
        "the second decision saw the fresh record"
    );
    let got = s.get_claim(uid).await.unwrap();
    assert_eq!(got.entry_id.as_deref(), Some("entry"));
    assert_eq!(
        got.node_id.as_deref(),
        Some("node-other"),
        "nothing of the other writer was undone"
    );

    // Nothing to write for the record as it is: no write, the version stays.
    let before = s.get_claim(uid).await.unwrap().version;
    let outcome = modify_claim(s, uid, |_| None).await.unwrap();
    assert_eq!(outcome, Modified::Unchanged);
    assert!(
        s.get_claim(uid).await.unwrap().version == before,
        "an unchanged record is not written"
    );

    // Released: the closure is not asked, nothing is written.
    s.revoke_claim(uid, at(5)).await.unwrap();
    let mut asked = false;
    let outcome = modify_claim(s, uid, |fresh| {
        asked = true;
        Some(fresh)
    })
    .await
    .unwrap();
    assert_eq!(outcome, Modified::Released);
    assert!(!asked, "a released record is not handed to the closure");
    assert_eq!(s.get_claim(uid).await.unwrap().revoked_at, Some(at(5)));

    // Gone: not found.
    let missing = modify_claim(s, Uuid::new_v4(), Some).await;
    assert!(matches!(missing, Err(StoreError::NotFound(_))));
}

/// Decision 5: a caller that loses every attempt is told with a `Conflict` after
/// [`MODIFY_ATTEMPTS`] decisions, and nothing of its record is written.
pub async fn modify_claim_gives_up_after_its_attempts_with_a_conflict(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    // A writer whose every decision is from a copy that has moved: it loses each time.
    let mut stale = s.get_claim(uid).await.unwrap();
    stale.entry_id = Some("never".into());
    let mut other = s.get_claim(uid).await.unwrap();
    other.node_id = Some("node-other".into());
    s.update_claim(other).await.unwrap();

    let mut calls = 0;
    let outcome = modify_claim(s, uid, |_fresh| {
        calls += 1;
        Some(stale.clone())
    })
    .await;
    let gave_up = matches!(outcome, Err(StoreError::Conflict(_)));
    assert!(gave_up, "attempts that all lost are a conflict");
    assert_eq!(
        calls, MODIFY_ATTEMPTS,
        "it decides that many times, no more"
    );
    let got = s.get_claim(uid).await.unwrap();
    assert!(got.entry_id.is_none(), "nothing of the loser was written");
    assert_eq!(got.node_id.as_deref(), Some("node-other"));
}

/// What a record keeps of a trip: a credential trap used towards a routed host.
fn tripped_at(secs: i64) -> Tripped {
    Tripped {
        id: Uuid::new_v4(),
        at: at(secs),
        recorded_at: at(secs + 1),
        kind: TripKind::Credential,
        trap: Some("aws".into()),
        class: None,
        target: Some(TripTarget::Host("git.example".into())),
        source: TripSource::Workload,
        contained: false,
        process: None,
        gateway_cut: None,
    }
}

/// One entry of a summary: a decoy port, used `count` times at `secs`.
fn trip_entry(effect: TripEffect, port: u16, secs: i64, count: u64) -> TripEntry {
    TripEntry {
        effect,
        kind: TripKind::Port,
        trap: Some("redis".into()),
        class: None,
        target: Some(TripTarget::Port(port)),
        source: TripSource::Drawn,
        source_address: None,
        containment_ms: None,
        count,
        first_at: at(secs),
        last_at: at(secs),
        process: None,
    }
}

/// ADR-0069 decision 9: `tripped` is a field of the record, kept field for field by an update
/// and by the release that follows it, and absent on a record no trap ended.
pub async fn tripped_round_trips_on_the_record(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    let mut rec = s.get_claim(uid).await.unwrap();
    assert!(rec.tripped.is_none(), "a new record is not tripped");
    let tripped = tripped_at(10);
    rec.tripped = Some(tripped.clone());
    s.update_claim(rec).await.unwrap();
    let read = s.get_claim(uid).await.unwrap();
    assert!(
        read.tripped.as_ref() == Some(&tripped),
        "the trip is kept on the record"
    );
    s.revoke_claim(uid, at(12)).await.unwrap();
    let released = s.get_claim(uid).await.unwrap();
    assert!(
        released.revoked_at.is_some() && released.tripped == Some(tripped),
        "the release keeps the trip"
    );
}

/// ADR-0102 decision 2: a gateway's confirmation that a tripped claim's tunnels are cut is
/// the one field a record takes after its release, and only once; a record no trap ended
/// takes none, and an unknown claim is not found.
pub async fn a_confirmed_cut_lands_once_on_a_tripped_record_even_a_released_one(f: &dyn Fixture) {
    let s = f.store();
    let cut = |gateway: &str, secs: i64| GatewayCut {
        gateway: gateway.into(),
        at: at(secs),
    };
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    assert!(
        !s.confirm_gateway_cut(uid, cut("gateway-01", 5))
            .await
            .unwrap(),
        "a record no trap ended takes no confirmation"
    );
    assert!(s.get_claim(uid).await.unwrap().tripped.is_none());
    let mut rec = s.get_claim(uid).await.unwrap();
    rec.tripped = Some(tripped_at(10));
    s.update_claim(rec).await.unwrap();
    s.revoke_claim(uid, at(12)).await.unwrap();
    assert!(
        s.confirm_gateway_cut(uid, cut("gateway-01", 13))
            .await
            .unwrap(),
        "a released, tripped record takes the first"
    );
    assert!(
        !s.confirm_gateway_cut(uid, cut("gateway-02", 14))
            .await
            .unwrap(),
        "and no second"
    );
    let read = s.get_claim(uid).await.unwrap();
    let tripped = read.tripped.expect("still tripped");
    assert!(
        tripped.gateway_cut == Some(cut("gateway-01", 13)),
        "{tripped:?}"
    );
    assert!(
        read.revoked_at == Some(at(12)) && tripped.kind == TripKind::Credential,
        "nothing else of the record moves"
    );
    assert!(matches!(
        s.confirm_gateway_cut(Uuid::new_v4(), cut("gateway-01", 15))
            .await,
        Err(StoreError::NotFound(_))
    ));
}

/// ADR-0069 decision 9: the summary is apart from the record. A fold lands on a live claim
/// and sets nothing on its record, lands on a released one all the same (a second trip report
/// is recorded on the status only), and two folds add up.
pub async fn a_fold_on_a_released_claim_is_kept(f: &dyn Fixture) {
    let s = f.store();
    let (uid, _) = stored(f, record(Uuid::new_v4())).await;
    assert!(
        s.trips(uid).await.unwrap().is_none(),
        "a claim nothing was folded for has no summary"
    );
    s.fold_trips(
        uid,
        &[trip_entry(TripEffect::WouldTrip, 6379, 10, 2)],
        at(11),
    )
    .await
    .unwrap();
    let after = s.get_claim(uid).await.unwrap();
    assert!(
        after.tripped.is_none() && after.revoked_at.is_none(),
        "a fold sets nothing on the record"
    );

    s.revoke_claim(uid, at(20)).await.unwrap();
    s.fold_trips(
        uid,
        &[
            trip_entry(TripEffect::WouldTrip, 6379, 30, 3),
            trip_entry(TripEffect::Tripped, 22, 31, 1),
        ],
        at(32),
    )
    .await
    .unwrap();
    let mut expected = TripSummary::default();
    expected.fold(&[trip_entry(TripEffect::WouldTrip, 6379, 10, 2)], at(11));
    expected.fold(
        &[
            trip_entry(TripEffect::WouldTrip, 6379, 30, 3),
            trip_entry(TripEffect::Tripped, 22, 31, 1),
        ],
        at(32),
    );
    let held = s.trips(uid).await.unwrap().expect("a summary");
    assert!(held == expected, "both folds are in the summary, merged");
    assert!(held.entries.len() == 2 && held.entries[1].count == 5);
    assert!(
        s.get_claim(uid).await.unwrap().revoked_at == Some(at(20)),
        "a fold changes nothing of a released record"
    );
    // An empty delta is a no-op, not an error and not a write.
    s.fold_trips(uid, &[], at(40)).await.unwrap();
    assert!(
        s.trips(uid).await.unwrap() == Some(expected),
        "an empty delta changes nothing"
    );
}

/// ADR-0069 decision 9: a trip report can arrive after its claim ended, so the newest claim a
/// node was ever bound to is found whether it is live or not, where the lookup of a live
/// claim finds nothing.
pub async fn the_last_claim_of_a_node_is_found_after_its_release(f: &dyn Fixture) {
    let s = f.store();
    let node = "spiffe://sandbox.test/spire/agent/tpm/ek-last";
    let absent = matches!(
        s.last_claim_by_node(node).await,
        Err(StoreError::NotFound(_))
    );
    assert!(absent, "a node that never had a claim has no last claim");

    let far = Timestamp::now() + SignedDuration::from_hours(1);
    let bind = |secs: i64| {
        let mut rec = record(Uuid::new_v4());
        rec.created_at = at(secs);
        rec.node_id = Some(node.into());
        rec.expires_at = Some(far);
        rec
    };
    let (old, _) = stored(f, bind(0)).await;
    assert!(
        s.last_claim_by_node(node).await.unwrap().uid == old,
        "a live claim is its node's last"
    );
    s.revoke_claim(old, at(5)).await.unwrap();
    let live = s.get_claim_by_node(node).await;
    assert!(
        matches!(live, Err(StoreError::NotFound(_))),
        "the released claim is not the node's live one"
    );
    let last = s.last_claim_by_node(node).await.unwrap();
    assert!(
        last.uid == old && last.revoked_at.is_some() && last.version.is_some(),
        "and it is still the node's last, read with its version"
    );

    // A newer claim on the same node wins, live or released; another node's never does.
    let (new, _) = stored(f, bind(60)).await;
    let mut other = bind(120);
    other.node_id = Some("spiffe://sandbox.test/spire/agent/tpm/ek-other".into());
    stored(f, other).await;
    assert!(
        s.last_claim_by_node(node).await.unwrap().uid == new,
        "the newer claim is the node's last"
    );
    s.revoke_claim(new, at(65)).await.unwrap();
    assert!(
        s.last_claim_by_node(node).await.unwrap().uid == new,
        "and stays it once released"
    );
}

/// A fold names a claim the store holds: for any other it is `NotFound`, and nothing is kept
/// under a uid a caller made up.
pub async fn a_fold_for_an_unknown_claim_is_not_found(f: &dyn Fixture) {
    let s = f.store();
    let unknown = Uuid::new_v4();
    let refused = matches!(
        s.fold_trips(
            unknown,
            &[trip_entry(TripEffect::WouldTrip, 6379, 10, 1)],
            at(11)
        )
        .await,
        Err(StoreError::NotFound(_))
    );
    assert!(refused, "a fold for a claim with no record is not found");
    assert!(s.trips(unknown).await.unwrap().is_none());
}

/// A block of `issuer`/`id` from `at(from)` to `at(until)`.
fn block(issuer: &str, id: &str, from: i64, until: i64) -> SubjectBlock {
    SubjectBlock {
        issuer: issuer.into(),
        subject: id.into(),
        blocked_at: at(from),
        expires_at: at(until),
        reason: Some("incident 42".into()),
    }
}

fn subject_at(issuer: &str, id: &str) -> Subject {
    Subject {
        issuer: issuer.into(),
        id: id.into(),
        display: None,
    }
}

/// ADR-0099 decision 4: a block names one subject at one issuer. The same id at another issuer,
/// and another id at the same issuer, are not blocked.
pub async fn a_subject_block_is_keyed_on_the_issuer_and_the_subject_id(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "https://issuer.example.com";
    s.put_subject_block(block(issuer, "octocat", 0, 600))
        .await
        .unwrap();
    assert_eq!(
        s.get_subject_block(issuer, "octocat").await.unwrap(),
        Some(block(issuer, "octocat", 0, 600))
    );
    assert!(
        s.get_subject_block("https://other.example.com", "octocat")
            .await
            .unwrap()
            .is_none(),
        "the same id at another issuer is another subject"
    );
    assert!(
        s.get_subject_block(issuer, "hexley")
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(s.list_subject_blocks().await.unwrap().len(), 1);
    let blocked = active_block(s, &subject_at(issuer, "octocat"), at(10))
        .await
        .unwrap();
    assert!(blocked.is_some(), "an active block is found by the subject");
    let other = active_block(
        s,
        &subject_at("https://other.example.com", "octocat"),
        at(10),
    )
    .await
    .unwrap();
    assert!(other.is_none());
}

/// A second block of a subject replaces the first: the operator's latest statement holds, a
/// shorter one included.
pub async fn a_second_block_of_a_subject_replaces_the_first(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "https://issuer.example.com";
    s.put_subject_block(block(issuer, "octocat", 0, 600))
        .await
        .unwrap();
    s.put_subject_block(block(issuer, "octocat", 10, 60))
        .await
        .unwrap();
    assert_eq!(
        s.get_subject_block(issuer, "octocat").await.unwrap(),
        Some(block(issuer, "octocat", 10, 60))
    );
    assert_eq!(s.list_subject_blocks().await.unwrap().len(), 1);
}

/// A lifted block is gone; lifting a subject with no block is `NotFound`, so a typo in the
/// command is said, not taken as done.
pub async fn a_lifted_block_is_gone_and_lifting_none_is_not_found(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "https://issuer.example.com";
    s.put_subject_block(block(issuer, "octocat", 0, 600))
        .await
        .unwrap();
    s.put_subject_block(block(issuer, "hexley", 0, 600))
        .await
        .unwrap();
    s.lift_subject_block(issuer, "octocat").await.unwrap();
    assert!(
        s.get_subject_block(issuer, "octocat")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.get_subject_block(issuer, "hexley")
            .await
            .unwrap()
            .is_some()
    );
    let missing = s.lift_subject_block(issuer, "octocat").await;
    assert!(
        matches!(missing, Err(StoreError::NotFound(_))),
        "{missing:?}"
    );
}

/// A block past its expiry is still listed (until lifted) and blocks nothing.
pub async fn an_expired_block_is_listed_and_blocks_nothing(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "https://issuer.example.com";
    s.put_subject_block(block(issuer, "octocat", 0, 60))
        .await
        .unwrap();
    let subject = subject_at(issuer, "octocat");
    assert!(active_block(s, &subject, at(59)).await.unwrap().is_some());
    assert!(
        active_block(s, &subject, at(60)).await.unwrap().is_none(),
        "expired at its expiresAt"
    );
    assert_eq!(s.list_subject_blocks().await.unwrap().len(), 1);
}

/// Every store refuses the same blocks: one that ends before it starts, an empty issuer or id,
/// and a reason too long or carrying a control character (it is printed on a terminal).
pub async fn a_block_with_no_time_left_or_an_unreadable_reason_is_refused(f: &dyn Fixture) {
    let s = f.store();
    let issuer = "https://issuer.example.com";
    let mut refused = vec![
        block(issuer, "octocat", 60, 60),
        block(issuer, "octocat", 60, 0),
        block("", "octocat", 0, 60),
        block(issuer, "", 0, 60),
    ];
    let mut long = block(issuer, "octocat", 0, 60);
    long.reason = Some("x".repeat(257));
    refused.push(long);
    let mut control = block(issuer, "octocat", 0, 60);
    control.reason = Some("line\u{1b}[2J".into());
    refused.push(control);
    for b in refused {
        let answer = s.put_subject_block(b.clone()).await;
        assert!(answer.is_err(), "{b:?} was stored");
    }
    assert_eq!(
        s.list_subject_blocks().await.unwrap(),
        Vec::<SubjectBlock>::new()
    );
}
