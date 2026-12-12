// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! What one caller can make the broker do (ADR-0100): a bucket per node on the node routes, a
//! bucket per gateway authorizer on the gateway routes (ADR-0103), a bucket per subject on
//! `POST /v1/claims`, a cap on the followers of one claim's output and of the replica, and the
//! line a refused token request leaves. In process memory, per replica, as the per-claim
//! [`Limiter`] is: a caller spread over replicas gets each replica's share.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::digest;
use jiff::Timestamp;
use mediatore_store::ClaimRecord;
use uuid::Uuid;

use crate::Limiter;
use mediatore_claims::limits::SubjectCaps;

/// Calls a second one node may make on the node routes, sustained (ADR-0100 decision 3). A
/// guest makes about one: its `GET /v1/me` (held, or every five seconds), two output batches a
/// second at most, a report per stage. `POST /v1/me/exit` spends nothing.
pub const NODE_CALLS_PER_SECOND: u32 = 20;
/// The node bucket's burst (ADR-0100 decision 3): at attach a guest asks `GET /v1/me`, then a
/// token per audience and the registry credential back to back.
pub const NODE_BURST: u32 = 40;
/// Calls a second one gateway's authorizer may make on the gateway routes, sustained, per
/// replica (ADR-0100 decision 3, ADR-0103 decision 3). Each gateway presents its own ID,
/// `spiffe://<td>/gateway/authorizer/<name>`, and holds a bucket of its own sized for one
/// gateway: a gateway that serves 1,200 sandboxes, its allowlists fresh for 30 s, asks about
/// 40 a second, the credentials and its decision batches a few tens more; this leaves room
/// for more than twice that.
pub const GATEWAY_CALLS_PER_SECOND: u32 = 200;
/// One gateway's burst: one ask for every claim of the 1,200 it serves, what a gateway whose
/// cache is empty (a restart) asks within its first seconds.
pub const GATEWAY_BURST: u32 = 1200;
/// Calls a second under the shared authorizer ID, `spiffe://<td>/gateway/authorizer`, per
/// replica (ADR-0100 decision 3). It is accepted only while `accept_shared_gateway_authorizer`
/// is on (ADR-0103 decision 1), and every gateway still on it presents it, so it keeps the
/// fleet's budget: at 3,000 sandboxes an allowlist fresh for 30 s is about 100 asks a second,
/// the credentials and the decision batches a few tens more; this leaves room for three
/// times that.
pub const SHARED_GATEWAY_CALLS_PER_SECOND: u32 = 500;
/// The shared ID's burst: one ask for every claim of a 3,000-sandbox fleet.
pub const SHARED_GATEWAY_BURST: u32 = 3000;
/// `POST /v1/claims` a minute per subject, the burst the same (ADR-0100 decision 5).
pub const CREATES_PER_MINUTE: u32 = 30;
/// Followers of one claim's output held at once on a replica (ADR-0100 decision 4).
pub const MAX_FOLLOWERS_PER_CLAIM: usize = 10;
/// Followers held at once on a replica, all claims together (ADR-0100 decision 4).
pub const MAX_FOLLOWERS: usize = 1024;
/// Refusal lines a minute per claim (ADR-0100 decision 6): a workload asking in a loop with a
/// claim that ended leaves this many lines a minute, not one per request.
const REFUSAL_LINES_PER_MINUTE: u32 = 6;

/// The per-replica load bounds of ADR-0100, carried on the `AppState`.
pub struct Load {
    /// Per node, keyed by the node key ([`key_of`]).
    pub(crate) node: Limiter,
    /// Per gateway authorizer ID on the gateway routes, keyed by the peer's SPIFFE ID
    /// ([`key_of`]).
    pub(crate) gateway: Limiter,
    /// The shared authorizer ID's, on the same routes, while it is accepted.
    pub(crate) shared_gateway: Limiter,
    /// Per subject, keyed by issuer and subject id ([`key_of`]).
    pub(crate) creates: Limiter,
    /// The followers of `GET /v1/claims/{name}/logs?follow=true`.
    pub(crate) follows: Follows,
    /// The live sandboxes one subject may hold. `POST /v1/claims` answers it at the request in
    /// every mode; the sandbox reconciler applies it again, to both front doors.
    pub(crate) subject_caps: SubjectCaps,
    /// How many refusal lines a claim leaves a minute.
    refusal_lines: Limiter,
}

impl Default for Load {
    fn default() -> Self {
        Self {
            node: Limiter::with_burst(NODE_CALLS_PER_SECOND, NODE_BURST),
            gateway: Limiter::with_burst(GATEWAY_CALLS_PER_SECOND, GATEWAY_BURST),
            shared_gateway: Limiter::with_burst(
                SHARED_GATEWAY_CALLS_PER_SECOND,
                SHARED_GATEWAY_BURST,
            ),
            creates: Limiter::new(CREATES_PER_MINUTE),
            follows: Follows::new(MAX_FOLLOWERS_PER_CLAIM, MAX_FOLLOWERS),
            refusal_lines: Limiter::new(REFUSAL_LINES_PER_MINUTE),
            subject_caps: SubjectCaps::default(),
        }
    }
}

impl Load {
    /// [`CREATES_PER_MINUTE`], for a caller outside the crate.
    pub const CREATES_PER_MINUTE: u32 = CREATES_PER_MINUTE;

    /// The shipped bounds, with the per-subject caps of the configuration (ADR-0100).
    #[must_use]
    pub fn with_subject_caps(subject_caps: SubjectCaps) -> Self {
        Self {
            subject_caps,
            ..Self::default()
        }
    }

    /// Bounds with every gateway bucket given, the per-gateway and the shared ones, for a test.
    #[must_use]
    pub fn with_gateway_rate(per_second: u32, burst: u32) -> Self {
        Self {
            gateway: Limiter::with_burst(per_second, burst),
            shared_gateway: Limiter::with_burst(per_second, burst),
            ..Self::default()
        }
    }

    /// Bounds with the follower caps given, for a test.
    #[must_use]
    pub fn with_follow_caps(per_claim: usize, total: usize) -> Self {
        Self {
            follows: Follows::new(per_claim, total),
            ..Self::default()
        }
    }

    /// The `info` line of a token or credential request refused for its claim (ADR-0100
    /// decision 6): the claim UID, the route and the reason, never a token. At most
    /// [`REFUSAL_LINES_PER_MINUTE`] a minute per claim.
    pub(crate) fn refused(&self, claim_uid: Uuid, route: &'static str, reason: Refusal) {
        if self.refusal_lines.allow(claim_uid) {
            tracing::info!(
                %claim_uid,
                route,
                reason = reason.as_str(),
                "token request refused"
            );
        }
    }
}

/// Why a token or credential request was refused for its claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The record was released.
    Revoked,
    /// The claim's deadline has passed.
    Expired,
    /// The claim's sandbox is being deleted and its release waits for the Lease holder
    /// (ADR-0099).
    Deleting,
    /// A trap ended the claim (ADR-0069 decision 9).
    Tripped,
    /// The claim's bucket is empty (ADR-0013 decision 5).
    RateLimited,
}

impl Refusal {
    /// The value of the line's `reason` field.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Deleting => "deleting",
            Self::Tripped => "tripped",
            Self::RateLimited => "rate_limited",
        }
    }

    /// Why `rec` issues nothing at `now`, `None` exactly when [`ClaimRecord::issues`] holds.
    pub(crate) fn of(rec: &ClaimRecord, now: Timestamp) -> Option<Self> {
        if rec.tripped.is_some() {
            Some(Self::Tripped)
        } else if rec.revoked_at.is_some() {
            Some(Self::Revoked)
        } else if rec.deleting_since.is_some() {
            Some(Self::Deleting)
        } else if !rec.is_live(now) {
            Some(Self::Expired)
        } else {
            None
        }
    }
}

/// A limiter key for a string-named caller (a node key, an issuer and a subject): the first
/// sixteen bytes of the SHA-256 of the parts, each followed by a zero byte so that no two
/// lists of parts share a key by concatenation.
#[must_use]
pub(crate) fn key_of(parts: &[&str]) -> Uuid {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for p in parts {
        ctx.update(p.as_bytes());
        ctx.update(&[0]);
    }
    let sum = ctx.finish();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&sum.as_ref()[..16]);
    Uuid::from_bytes(bytes)
}

/// The followers held now: per claim, and in all.
#[derive(Default)]
struct Counts {
    per_claim: HashMap<Uuid, usize>,
    total: usize,
}

/// The follower caps of ADR-0100 decision 4.
pub(crate) struct Follows {
    per_claim: usize,
    total: usize,
    held: Arc<Mutex<Counts>>,
}

impl Follows {
    fn new(per_claim: usize, total: usize) -> Self {
        Self {
            per_claim,
            total,
            held: Arc::default(),
        }
    }

    /// A follower's place for `claim_uid`, or `None` when the claim or the replica holds the
    /// most. Given back when the [`FollowSlot`] is dropped.
    pub(crate) fn admit(&self, claim_uid: Uuid) -> Option<FollowSlot> {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.total >= self.total {
            return None;
        }
        let n = held.per_claim.entry(claim_uid).or_default();
        if *n >= self.per_claim {
            return None;
        }
        *n += 1;
        held.total += 1;
        Some(FollowSlot {
            held: self.held.clone(),
            claim_uid,
        })
    }
}

/// One follower's place ([`Follows::admit`]).
pub(crate) struct FollowSlot {
    held: Arc<Mutex<Counts>>,
    claim_uid: Uuid,
}

impl Drop for FollowSlot {
    fn drop(&mut self) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        held.total = held.total.saturating_sub(1);
        if let Some(n) = held.per_claim.get_mut(&self.claim_uid) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.per_claim.remove(&self.claim_uid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_takes_its_cap_of_followers_and_a_slot_given_back_admits_the_next() {
        let f = Follows::new(2, 10);
        let a = Uuid::new_v4();
        let one = f.admit(a).expect("the first");
        let _two = f.admit(a).expect("the second");
        assert!(f.admit(a).is_none(), "the third of one claim is refused");
        assert!(f.admit(Uuid::new_v4()).is_some(), "another claim is not");
        drop(one);
        assert!(f.admit(a).is_some(), "a place given back is taken again");
    }

    #[test]
    fn the_replica_cap_holds_across_claims_and_empties_when_every_slot_is_gone() {
        let f = Follows::new(5, 3);
        let slots: Vec<_> = (0..3)
            .map(|_| f.admit(Uuid::new_v4()).expect("under the cap"))
            .collect();
        assert!(f.admit(Uuid::new_v4()).is_none());
        drop(slots);
        let held = f.held.lock().unwrap();
        assert_eq!((held.total, held.per_claim.len()), (0, 0));
    }

    #[test]
    fn keys_differ_by_part_boundary_and_are_stable() {
        assert_eq!(key_of(&["a", "b"]), key_of(&["a", "b"]));
        assert_ne!(key_of(&["ab", ""]), key_of(&["a", "b"]));
        assert_ne!(key_of(&["ek1"]), key_of(&["ek2"]));
    }

    #[test]
    fn the_refusal_reason_is_read_off_the_record_tripped_first() {
        let now = Timestamp::now();
        let mut rec = crate::tests::claim(&["a"], None);
        assert_eq!(Refusal::of(&rec, now), None);
        rec.deleting_since = Some(now);
        assert_eq!(Refusal::of(&rec, now), Some(Refusal::Deleting));
        assert!(!rec.issues(now));
        rec.deleting_since = None;
        rec.expires_at = Some(now - jiff::SignedDuration::from_secs(1));
        assert_eq!(Refusal::of(&rec, now), Some(Refusal::Expired));
        rec.revoked_at = Some(now);
        assert_eq!(Refusal::of(&rec, now), Some(Refusal::Revoked));
        rec.tripped = Some(mediatore_proto::trip::Tripped {
            id: Uuid::new_v4(),
            at: now,
            recorded_at: now,
            kind: mediatore_proto::trip::TripKind::Port,
            trap: Some("redis".into()),
            class: None,
            target: Some(mediatore_proto::trip::TripTarget::Port(6379)),
            source: mediatore_proto::trip::TripSource::Drawn,
            contained: false,
            process: None,
            gateway_cut: None,
        });
        assert_eq!(Refusal::of(&rec, now), Some(Refusal::Tripped));
    }
}
