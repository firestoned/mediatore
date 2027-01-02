// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! What one subject may hold, and how long a claim may wait for a VM (ADR-0100): the cap on a
//! subject's live sandboxes and the pending timeout, as the sandbox reconciler applies them to
//! both front doors (`POST /v1/claims` and an `AgentSandbox` created through the Kubernetes API).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use banlieue_api::banlieue::virtualmachineclaim::VirtualMachineClaim;
use jiff::Timestamp;
use kube::ResourceExt as _;

use crate::sandbox::{AgentSandbox, SandboxPhase};
use crate::teams::LiveTeams;

/// Default of `sandboxes.max_live_per_subject` (ADR-0100): live sandboxes one issuer-qualified
/// subject may hold at once, `Pending` and `Bound` together. Planned for 3,000 VMs at peak:
/// a person rarely runs more than a handful of agents at once, and ten keeps one subject well
/// under 1% of the fleet.
pub const DEFAULT_MAX_LIVE_PER_SUBJECT: u32 = 10;

/// Default of `sandboxes.pending_timeout_secs` (ADR-0100): how long a claim may stay `Pending`,
/// from its creation, before the reconciler releases it. Room for one slow clone (a VM cloned
/// on a hypervisor, about three minutes to boot) and a retried image pull.
pub const DEFAULT_PENDING_TIMEOUT_SECS: u32 = 600;

/// The prefix of a Kubernetes `ServiceAccount`'s username, as a token's subject spells it.
pub const SERVICE_ACCOUNT_PREFIX: &str = "system:serviceaccount:";

/// The reason code of a sandbox failed for its subject's cap. Leads `status.reason`.
pub const TOO_MANY_SANDBOXES: &str = "too_many_sandboxes";

/// The reason code of a sandbox whose claim waited past its pending timeout. Leads
/// `status.reason`.
pub const PENDING_TIMEOUT: &str = "PendingTimeout";

/// One namespace's caps, from its `sandboxes.namespaces` entry; `None` takes the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamespaceCaps {
    /// `max_live_per_subject`: for a person (any subject that is not a `ServiceAccount`).
    pub per_subject: Option<u32>,
    /// `max_live_per_service_account`: for a `ServiceAccount` subject, typically one CI
    /// identity creating sandboxes for a whole team.
    pub per_service_account: Option<u32>,
}

/// The per-subject cap as the reconciler applies it (ADR-0100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectCaps {
    /// `sandboxes.max_live_per_subject`.
    pub default: u32,
    /// Per namespace, from `sandboxes.namespaces`.
    pub namespaces: BTreeMap<String, NamespaceCaps>,
    /// Under `sandboxes.source: objects` the teams, read in place of `namespaces` (ADR-0121).
    pub teams: Option<Arc<LiveTeams>>,
}

impl Default for SubjectCaps {
    fn default() -> Self {
        Self {
            default: DEFAULT_MAX_LIVE_PER_SUBJECT,
            namespaces: BTreeMap::new(),
            teams: None,
        }
    }
}

impl SubjectCaps {
    /// The cap for a sandbox of `subject` created in `namespace`: the namespace's value for
    /// the kind of subject when it sets one, else the default. A `ServiceAccount` subject with
    /// no value of its own on the namespace takes the namespace's per-subject value, then the
    /// default.
    #[must_use]
    pub fn cap_for(&self, namespace: &str, subject: &str) -> u32 {
        let ns = match &self.teams {
            Some(teams) => teams.snapshot().get(namespace).map(|t| t.caps),
            None => self.namespaces.get(namespace).copied(),
        }
        .unwrap_or_default();
        let per_subject = ns.per_subject.unwrap_or(self.default);
        if is_service_account(subject) {
            ns.per_service_account.unwrap_or(per_subject)
        } else {
            per_subject
        }
    }
}

/// Whether `subject` is a Kubernetes `ServiceAccount`.
#[must_use]
pub fn is_service_account(subject: &str) -> bool {
    subject.starts_with(SERVICE_ACCOUNT_PREFIX)
}

/// Whether `sb` holds a VM from a pool now: its claim was created (`status.claimRef`), it is
/// `Pending` or `Bound`, and it is not being deleted. What the cap counts.
#[must_use]
pub fn is_live(sb: &AgentSandbox) -> bool {
    sb.metadata.deletion_timestamp.is_none()
        && sb.status.as_ref().is_some_and(|s| {
            s.claim_ref.is_some() && matches!(s.phase, SandboxPhase::Pending | SandboxPhase::Bound)
        })
}

/// How many sandboxes of `of`'s issuer and subject, other than `of` itself, are live among
/// `all`, in every namespace.
pub fn live_of_subject<'a>(
    of: &AgentSandbox,
    all: impl IntoIterator<Item = &'a AgentSandbox>,
) -> usize {
    let subject = &of.spec.subject;
    let own = of.uid();
    all.into_iter()
        .filter(|sb| sb.uid() != own || own.is_none())
        .filter(|sb| sb.spec.subject.issuer == subject.issuer && sb.spec.subject.id == subject.id)
        .filter(|sb| is_live(sb))
        .count()
}

/// The `status.reason` of a sandbox refused for its subject's cap.
#[must_use]
pub fn too_many_reason(live: usize, cap: u32) -> String {
    format!(
        "{TOO_MANY_SANDBOXES}: the subject holds {live} live sandboxes, and this namespace allows {cap} (sandboxes.max_live_per_subject, ADR-0100); end one and create the sandbox again"
    )
}

/// How long a claim may stay `Pending`, by pool (ADR-0100).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTimeouts {
    /// `sandboxes.pending_timeout_secs`.
    pub default: Duration,
    /// `sandboxes.pools.<namespace>/<pool>.pending_timeout_secs`, keyed by `<namespace>/<pool>`.
    pub pools: BTreeMap<String, Duration>,
    /// Under `sandboxes.source: objects` the teams, read in place of `pools` (ADR-0121).
    pub teams: Option<Arc<LiveTeams>>,
}

impl Default for PendingTimeouts {
    fn default() -> Self {
        Self {
            default: Duration::from_secs(u64::from(DEFAULT_PENDING_TIMEOUT_SECS)),
            pools: BTreeMap::new(),
            teams: None,
        }
    }
}

impl PendingTimeouts {
    /// The timeout of a claim in `namespace` on `pool` (`None` for a claim that selects its
    /// pool by label and is not bound yet): the pool's own value, else the default.
    #[must_use]
    pub fn for_pool(&self, namespace: &str, pool: Option<&str>) -> Duration {
        pool.and_then(|p| match &self.teams {
            Some(teams) => teams.snapshot().pool(namespace, p)?.pending,
            None => self.pools.get(&format!("{namespace}/{p}")).copied(),
        })
        .unwrap_or(self.default)
    }

    /// The timeout of one claim: its pool's ([`Self::for_pool`]), or the claim's own TTL when
    /// that is shorter. banlieue counts `ttlSeconds` from the bind, so all of it remains while
    /// the claim waits; a claim never waits for a VM longer than it asked to hold one.
    #[must_use]
    pub fn for_claim(&self, namespace: &str, pool: Option<&str>, ttl_seconds: u64) -> Duration {
        self.for_pool(namespace, pool)
            .min(Duration::from_secs(ttl_seconds))
    }
}

/// When `claim`'s pending timeout ends: its creation plus `timeout`. `None` for a claim with
/// no creation time (one the API server has not stored).
#[must_use]
pub fn pending_deadline(claim: &VirtualMachineClaim, timeout: Duration) -> Option<Timestamp> {
    let created = claim.metadata.creation_timestamp.as_ref()?.0;
    let timeout = jiff::SignedDuration::try_from(timeout).ok()?;
    created.checked_add(timeout).ok()
}

/// banlieue's last word on `claim`: the reason and message of its most recently changed
/// condition, `reason: message`, or the reason alone. `None` when it has said nothing.
#[must_use]
pub fn last_claim_reason(claim: &VirtualMachineClaim) -> Option<String> {
    let last = claim
        .status
        .as_ref()?
        .conditions
        .iter()
        .filter(|c| !c.reason.is_empty())
        .max_by_key(|c| c.last_transition_time.0)?;
    Some(if last.message.is_empty() {
        last.reason.clone()
    } else {
        format!("{}: {}", last.reason, last.message)
    })
}

/// The `status.reason` of a sandbox whose claim waited past its pending timeout: the code, the
/// timeout, and banlieue's last reason beside it so that the owner sees why.
#[must_use]
pub fn pending_timeout_reason(timeout: Duration, last: Option<&str>) -> String {
    let why = last.unwrap_or("none given");
    format!(
        "{PENDING_TIMEOUT}: no VM was bound within {}s of the claim's creation; the claim is released (ADR-0100); banlieue's last reason: {why}",
        timeout.as_secs()
    )
}

/// The pool a sandbox's claim is on, when it names one: `spec.poolRef`, else the pool banlieue
/// chose (`status.poolRef` of the claim, set at bind).
#[must_use]
pub fn pool_of(sb: &AgentSandbox, claim: &VirtualMachineClaim) -> Option<String> {
    sb.spec
        .pool_ref
        .as_ref()
        .map(|p| p.name.clone())
        .or_else(|| {
            claim
                .status
                .as_ref()?
                .pool_ref
                .as_ref()
                .map(|p| p.name.clone())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_namespace_sets_a_person_and_a_service_account_apart_and_the_default_fills_the_rest() {
        let caps = SubjectCaps {
            teams: None,
            default: 10,
            namespaces: BTreeMap::from([
                (
                    "ci".to_owned(),
                    NamespaceCaps {
                        per_subject: Some(3),
                        per_service_account: Some(200),
                    },
                ),
                (
                    "team-a".to_owned(),
                    NamespaceCaps {
                        per_subject: Some(5),
                        per_service_account: None,
                    },
                ),
            ]),
        };
        let sa = "system:serviceaccount:ci:builder";
        assert_eq!(caps.cap_for("ci", sa), 200);
        assert_eq!(caps.cap_for("ci", "octocat"), 3);
        assert_eq!(
            caps.cap_for("team-a", sa),
            5,
            "no SA value: the namespace's"
        );
        assert_eq!(caps.cap_for("team-a", "octocat"), 5);
        assert_eq!(caps.cap_for("elsewhere", sa), 10);
        assert_eq!(caps.cap_for("elsewhere", "octocat"), 10);
        assert!(!is_service_account("serviceaccount:octocat"));
        assert_eq!(SubjectCaps::default().default, DEFAULT_MAX_LIVE_PER_SUBJECT);
    }

    #[test]
    fn a_pool_takes_its_own_timeout_and_every_other_claim_the_default() {
        let t = PendingTimeouts {
            default: Duration::from_secs(600),
            pools: BTreeMap::from([("team-a/fast".to_owned(), Duration::from_secs(60))]),
            teams: None,
        };
        assert_eq!(t.for_pool("team-a", Some("fast")), Duration::from_secs(60));
        assert_eq!(t.for_pool("team-b", Some("fast")), Duration::from_secs(600));
        assert_eq!(t.for_pool("team-a", None), Duration::from_secs(600));
        assert_eq!(
            PendingTimeouts::default().default,
            Duration::from_secs(u64::from(DEFAULT_PENDING_TIMEOUT_SECS))
        );
    }

    #[test]
    fn a_claim_waits_no_longer_than_its_own_ttl() {
        let t = PendingTimeouts {
            default: Duration::from_secs(600),
            pools: BTreeMap::from([("team-a/fast".to_owned(), Duration::from_secs(60))]),
            teams: None,
        };
        assert_eq!(
            t.for_claim("team-a", None, 30),
            Duration::from_secs(30),
            "the TTL is shorter than the default"
        );
        assert_eq!(t.for_claim("team-a", None, 3600), Duration::from_secs(600));
        assert_eq!(
            t.for_claim("team-a", Some("fast"), 45),
            Duration::from_secs(45)
        );
        assert_eq!(
            t.for_claim("team-a", Some("fast"), 3600),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn the_pending_reason_keeps_banlieues_last_word_beside_the_code() {
        let r = pending_timeout_reason(
            Duration::from_secs(600),
            Some("NoMemberAvailable: pool empty"),
        );
        assert!(r.starts_with("PendingTimeout:"), "{r}");
        assert!(
            r.contains("600s") && r.ends_with("NoMemberAvailable: pool empty"),
            "{r}"
        );
        assert!(pending_timeout_reason(Duration::from_secs(60), None).ends_with("none given"));
        assert!(too_many_reason(10, 10).starts_with("too_many_sandboxes:"));
    }
}
