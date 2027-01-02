<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0100: Bounds on what one caller can make the broker do

**Status:** Accepted 2026-12-11 · **Date:** 2026-12-11 · **Amended:** 2026-12-30 by [ADR-0121](0121-a-team-is-onboarded-by-one-object-the-broker-reads-live.md) (a namespace's caps and a pool's timeout may be on the team's object) · **Amends:** [ADR-0012](0012-persistent-store.md) (`/healthz`), [ADR-0045](0045-a-sandbox-workloads-output-streamed-to-its-owner.md) (decision 9, the followers), [ADR-0092](0092-a-guest-waits-for-its-claim-on-one-held-request.md) (the node lookup), [ADR-0086](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md) (a gauge and two keys added to the closed schema; see its amendment) · **Answers:** [ADR-0093](0093-a-sandbox-may-wait-for-a-vm-made-on-its-claim.md) open questions 1 and 2

## Context

Several of the broker's routes cost the Kubernetes API server more than the caller pays for them,
and nothing bounds how often one caller may ask:

- **A node's lookup lists every sandbox.** `KubeStore::get_claim_by_node` is a cluster-wide
  `AgentSandbox` list by the node label, a consistent read, on every `GET /v1/me`,
  `POST /v1/me/report`, `/v1/me/logs`, `/v1/me/trip` and classify. A registered node asking in a
  loop is one list per request, bound or not. In a kind run one node drove about 1,400 lists a
  second; at three thousand sandboxes each list is served from storage.
- **`/healthz` lists too**, unauthenticated, once per request.
- **A follower of a claim's output** (`GET /v1/claims/{name}/logs?follow=true`) reads the store at
  least every two seconds until the claim ends, and nothing caps how many one owner holds.
- **`POST /v1/claims` counts nothing per subject**: one ordinary user can create sandboxes as fast
  as the API admits them, and a sandbox that never binds never ends (its TTL counts from the bind).
  [ADR-0093](0093-a-sandbox-may-wait-for-a-vm-made-on-its-claim.md) makes this sharper: once a pool
  makes a VM per claim, the warm set is no longer a rate limit, and its open questions ask whether
  anything times out on `Pending` (question 1) and where a ceiling per subject lives (question 2).
- **The sandbox listener's 4,096 slots** are held through a ten-second handshake by anyone who
  reaches the port, and a verified connection may stay open, idle, for the life of its SVID.
- **The audit trail misses refusals and posture.** A token refused for a revoked, expired or
  tripped claim, or for its rate limit, leaves no line at any level the shipped `RUST_LOG` keeps;
  `claim released` does not say why or who asked; the switches that weaken a control are said
  once at start, several at `info`, and `traps_body: skip` not at all.

## Decision

1. **A node's sandboxes are found through an index, and read by name.** Each replica runs one
   metadata watch of the `AgentSandbox`es that carry `mediatore.io/node` and keeps, per label
   value, the namespace and name of each (`crates/mediatore-claims/src/nodeindex.rs`). The node
   lookups read each sandbox the index names with a GET by name and keep it only when the object
   read still carries the label; the record on it decides, as before. The index only narrows: a
   stale name is never an answer. It can lag the other way, so a label that landed a moment ago
   may not be in it yet: the node is then told it has no claim, which its next ask, or its held
   `GET /v1/me` (ADR-0092, which watches on its own and reads by the list on each event), finds.
   Until the first list completes, the lookup lists by label as before. A node with no claim then
   costs the API server nothing per request.
2. **`/healthz` pings the store at most once per five seconds per replica.** The outcome, success
   or failure, answers the pings within five seconds of it, and pings that arrive while one is in
   flight wait for it. The meaning of `/healthz` does not change: the broker reached its store.
3. **A token bucket per node on the node routes, and one per gateway identity on the gateway
   routes.**
   - *Nodes*: twenty calls a second sustained, a burst of forty, keyed by the node key and spent
     before the register is read; `429 rate_limited` beyond it. The burst covers a guest's attach,
     which asks `GET /v1/me`, then a token per audience and the registry credential back to
     back. Only a sandbox node identity (`spiffe://<td>/banlieue/node/<key>`) spends from it: a
     claim identity has the per-claim bucket of ADR-0013 on the token routes, and the gateway
     its own below. `POST /v1/me/exit` spends nothing, as on the per-claim bucket: it is sent
     once and must land.
   - *The gateway authorizer*: five hundred calls a second sustained, a burst of three thousand,
     keyed by the peer's SPIFFE ID on the three gateway routes, spent once the identity is
     accepted and before anything is read; `429 rate_limited` beyond it, which the authorizer
     reads as the broker being unreachable for that ask (its cache stands in, within its
     bound). An authorizer asks on behalf of every claim behind it, so twenty a second would
     throttle the fleet's egress. Sized for 3,000 VMs: each claim's allowlist is fresh for 30
     seconds (about 100 asks a second when every sandbox is busy), a credential is asked again
     only as it nears its expiry, and the decision batches are a few a second per gateway; 500
     is three times that steady load. The burst is one ask per claim of the whole fleet, what an
     authorizer whose cache is empty (a restart) asks in its first seconds.
   - *Amended by ADR-0103*: each gateway's authorizer now holds an ID of its own,
     `spiffe://<td>/gateway/authorizer/<name>`, and has a bucket of its own sized for one
     gateway: two hundred calls a second, a burst of 1,200 (a gateway serving 1,200 sandboxes
     asks about 40 a second in steady load, and once per claim after a restart). The shared
     `spiffe://<td>/gateway/authorizer`, accepted only while `accept_shared_gateway_authorizer`
     is on, is every gateway still on it, so it keeps the fleet's bucket above, five hundred a
     second with a burst of 3,000, apart from every per-gateway one.
4. **Followers are capped**: ten per claim and 1,024 per replica, held from before the first read
   to the end of the stream; `429 too_many_followers` beyond either. A read that does not follow
   is not counted.
5. **A bucket per subject on `POST /v1/claims`**: thirty a minute, the burst the same, keyed by
   issuer and subject and spent before anything is read or written; `429 rate_limited` beyond it.
   With the cap of decision 9 at ten, thirty a minute only bounds how fast a subject finds it; a
   CI identity that needs more sets its namespace's own cap (decision 9), not a larger bucket.
6. **Refusals and releases say why.** A token or gateway credential refused for its claim (revoked,
   expired, tripped, rate limited) is one `info` line, `token request refused`, with `claim_uid`,
   `route` and `reason`, at most six a minute per claim so that a loop leaves a bounded trail;
   never a token. `claim released` carries `reason` (`deleted`, `workload_exited`, `tripped`,
   `session_refused`, `claim_ended`, `claim_failed`, `claim_gone`, `sandbox_deleted`,
   `delegation_missing`, `pending_timeout`) and `actor` (`subject`, `guest`, `broker`,
   `reconciler`, `watcher`).
7. **A weakening switch is a `warn` line, at start and every hour.** `dev_mode`, an issuer's
   `allow_any_authenticated`, `policy.signatures: any`,
   `policy.egress`, `policy.audiences` or `policy.follow` other than `enforce`, `policy.traps`
   other than `enforce`, and an audience's `traps_body: skip`: one line each,
   `posture: a control is weakened by configuration`, with `switch`, `value` and `effect`, so a
   log query can alert on any of them. The posture as a whole is said once at start and exported
   as a gauge (decision 11).
8. **The sandbox listener bounds a source and a peer.** At most 256 handshakes at once from one
   source address (relayed connections share a gateway's address, so this bounds a host, not a
   VM), at most 256 connections at once per verified SPIFFE ID, and a verified connection on which
   nothing was read or written for 300 seconds is closed: above the longest silence a served
   request keeps (a held `GET /v1/me` is 25 seconds) and above a client pool's idle timeout.
   The shared authorizer ID, while `accept_shared_gateway_authorizer` is on, is presented by
   every gateway still on it, and the authorizer opens a connection per ask: it may hold 2,048
   connections at once, half the listener, so the fleet's gateways can never take the places
   the nodes need. A gateway's own ID (ADR-0103) is one host and is held to the common 256.

9. **A soft cap on a subject's live sandboxes.** `sandboxes.max_live_per_subject`, default 10:
   the sandboxes of one issuer-qualified subject that hold a claim (`Pending` or `Bound`, from the
   claim's creation until its release), counted in every namespace. Every claim holds a VM from
   the pool, so a `Pending` one counts too. Ten because the plan is 3,000 VMs at peak, one VM
   per identity: a person rarely needs more than a handful of agents at once, and ten keeps one
   subject well under 1% of the fleet. An entry of `sandboxes.namespaces` may set its own
   `max_live_per_subject`, and `max_live_per_service_account` for a subject that is a Kubernetes
   `ServiceAccount` (`system:serviceaccount:...`): a CI identity that creates sandboxes
   declaratively is one subject for a whole team, so its value goes on its namespace rather
   than raising the default. The value that applies is the one of the namespace the sandbox is
   created in.
   - *Where*: twice. `POST /v1/claims` answers a subject at its cap `429 too_many_sandboxes`,
     in every mode, once the namespace is resolved and before anything is parked or created.
     Each replica counts from its own cache of the sandboxes, one watch of the `AgentSandbox`es
     outside the Lease (`crates/mediatore-claims/src/subjectindex.rs`), so the answer costs the
     API server nothing per request, and every replica answers alike; under `dev_mode`, where
     there is no cluster, it counts the store's live records. The API's count includes a
     sandbox from its creation, before the reconciler gives it a claim, so a burst of requests
     is held to the cap at the request. Until the cache has listed once the request goes on.
     The sandbox reconciler, before the claim is created, stays the control for both front
     doors (`POST /v1/claims` and an `AgentSandbox` created through the Kubernetes API): a
     sandbox past the cap is `Failed` with `too_many_sandboxes` and gets no claim. It counts
     from the controller's own cache, only the sandboxes that already hold a claim, so two
     sandboxes reconciled together never refuse each other.
   - *A soft cap*: the count is read, not reserved, at the API as at the reconciler. Two
     requests on two replicas, or inside the moment a watch takes to deliver a create, both
     read the count below the cap. The reconciler runs on the Lease holder alone, but a
     sandbox counts there only once its claim is recorded on its status, and the cache
     trails the reconciler's own writes, so sandboxes of one subject reconciled together can
     overshoot the cap by about one each (and by one per replica during a Lease handover). A
     counter written by compare-and-set
     ([ADR-0057](0057-a-claims-record-written-by-compare-and-set-and-bound-to-its-sandbox.md))
     would make it exact; at thirty creates a minute per subject (decision 5) the overshoot is
     bounded, and the soft cap is what this ADR decides.

10. **A claim waits for its VM for a bounded time.** `sandboxes.pending_timeout_secs`, default
    600, counted from the claim's creation; `sandboxes.pools.<namespace>/<pool>.pending_timeout_secs`
    overrides it per pool. A fast pool (a microVM that boots in about a second) may set 60; a
    slow one (a VM cloned on a hypervisor, about three minutes, plus retried image pulls,
    [ADR-0076](0076-a-failed-image-pull-is-retried-shown-to-the-owner-and-ends-the-claim-with-a-reason.md))
    needs several minutes, and 600 leaves room for one slow clone and a retry. A claim that
    selects its pool by label takes the default until banlieue names the pool. The timeout is
    bounded twice. Every configured value must be positive and below
    `sandboxes.max_ttl_seconds`, the longest deadline a claim may have; the broker refuses to
    start otherwise. And per claim, the timeout that applies is the smaller of the configured
    one and the claim's own `ttlSeconds`, all of which remains while it waits (banlieue counts
    it from the bind): a claim of 300 seconds waits 300 seconds at most, never ten minutes for
    a VM it would then hold for less. On expiry the reconciler releases the record
    (`claim released`, `reason: pending_timeout`), deletes the claim so that banlieue frees what
    it was making, and sets the sandbox `Failed` with the reason `PendingTimeout`, followed by
    banlieue's last reason (the claim's most recently changed condition) so that the owner sees
    why. The sandbox is never given a second claim. This answers ADR-0093's open question 1:
    nothing on the claim path timed out on `Pending`, and now it does, at a value each pool sets
    to its boot time.

11. **The posture is a gauge, and a line at start.** One gauge, `mediatore.posture`, value 1, with
    two labels from closed enums: `mediatore.posture.control` (`policy_egress`,
    `policy_audiences`, `policy_follow`, `policy_signatures`, `traps`, `traps_body`,
    `key_exchange`, `gateway_compartment`, `group_gate`, `peer_identity`) and
    `mediatore.posture.mode` (`off`, `shadow`, `enforce`, `hybrid`). One point per control,
    bounded by the product of the two enums (forty series), so ADR-0086 decision 11 holds; no
    configuration hash, policy name or namespace name is a label. The mode of each: the
    `policy.*` controls and the traps are `off` without a `policy` section, else their setting;
    `policy_signatures` is `hybrid` (both signatures) or `enforce` (`any`, one); `key_exchange` is
    `enforce` when every issuer and audience of the file is `hybrid-only`, else `hybrid`
    (offered first, with a classical fallback); `traps_body`, `gateway_compartment`, `group_gate`
    and `peer_identity` are `enforce`, or `off` when a switch of decision 7 turns them off. The
    same pairs are one `info` line at start, `posture at start`. It answers what audit asks ("is
    anything still in shadow on tier 1?") from the metrics. ADR-0086 is amended to add the gauge
    and its two keys.

12. **Every budget names its listener and its scope.**

    | Budget | Value | Listener | Scope |
    | --- | --- | --- | --- |
    | Node calls | 20 a second, burst 40 | sandbox | per node key (sandbox node identities only), per replica |
    | Gateway calls | 200 a second, burst 1,200 | sandbox | per gateway authorizer ID (ADR-0103), per replica |
    | Gateway calls, shared ID | 500 a second, burst 3,000 | sandbox | the shared authorizer ID while `accept_shared_gateway_authorizer` is on, per replica |
    | Token and credential issues | `token.rate_per_minute` (ADR-0013) | sandbox | per claim, per replica |
    | Held `GET /v1/me` | 1,024 (ADR-0092) | sandbox | one per node, per replica |
    | Connections | 4,096 | sandbox | per replica |
    | Handshakes | 256 | sandbox | per source address, per replica |
    | Connections per peer | 256; 2,048 for the shared authorizer ID | sandbox | per verified SPIFFE ID, per replica |
    | Idle connection | 300 s | sandbox | per connection |
    | Followers | 10 per sandbox, 1,024 in all | user | per replica |
    | Sandbox creates | 30 a minute | user | per issuer and subject, per replica |
    | Live sandboxes | 10, per namespace override | user (`429`) and the reconciler (`Failed`) | per issuer and subject, cluster-wide (decision 9) |
    | Pending | 600 s, per pool override, never above the claim's `ttlSeconds` | the reconciler | per claim |

    The 1,024 followers and the 256 connections per peer are different budgets: the followers
    are on the user listener and count streams, the 256 is on the sandbox listener and counts
    one peer's connections, and the sandbox listener's 1,024 held requests are ADR-0092's own.
    The user listener has no connection cap or idle timer of its own. A follow stream on it
    sends an empty keepalive line every 15 seconds (ADR-0045 decision 9), which the CLI skips,
    so a workload silent for minutes keeps its follower connected through a front end that
    closes a connection idle for 30 seconds or more; a compile-time check holds that interval
    under both bounds.

    The two gateway rows follow ADR-0103, which gave each gateway's authorizer an identity of
    its own: a bucket per gateway sized for one, and the fleet's bucket kept for the shared ID
    alone, while its transition switch is on.

Every bound but decision 9's count is per replica and in process memory, as the per-claim limiter
is: a caller spread over replicas gets each replica's share.

## Consequences

- A warm pool's `GET /v1/me` costs the API server nothing until a claim is bound; a bound node's
  costs one GET by name and the Secret reads of its record. Each replica holds one more watch, of
  object metadata only, over the labelled sandboxes.
- A node bound a moment ago may be told `404 no_claim` once more than before, for as long as the
  watch takes to deliver the label. A guest that holds its `GET /v1/me` is not affected.
- `/healthz` may report a store outage up to five seconds late, and a recovery as late.
- New `429`s: a node past its burst of forty and twenty calls a second, the gateway identity past
  its own bucket, an eleventh follower, a subject's thirty-first sandbox request in a minute. The
  guest, the CLI and the proxy already retry a `429`; the gateway authorizer serves its cache.
- A subject's eleventh live sandbox is answered `429 too_many_sandboxes` at `POST /v1/claims`,
  and nothing is created; one created through the Kubernetes API is `Failed` with
  `too_many_sandboxes`. Each replica holds one more watch, of the `AgentSandbox`es, for the
  count. An existing deployment whose CI identity holds more than ten sandboxes at once
  sets `max_live_per_service_account` on that namespace before it upgrades.
- A claim `Pending` for ten minutes, or for its whole `ttlSeconds` when that is shorter, is
  released, and its sandbox `Failed` with `PendingTimeout`.
  A pool whose VMs take longer to boot sets its own `pending_timeout_secs`.
- The weakening lines are repeated hourly while the configuration stays weakened; a deployment
  that runs `policy.*` in `shadow` on purpose sees them every hour, which is the point.
- One more gauge exported when telemetry is on, forty series at most.

## Post-quantum posture

No new TLS configuration, key, certificate, token or signature. The node index is the broker's
existing connection to the Kubernetes API, a far end that is not ours, already a row of roadmap
19's register. The limiter keys are SHA-256 of the caller's name (`aws-lc-rs`), not a security
boundary. The posture gauge reports the key exchange in force and changes none; it leaves on the
telemetry export of ADR-0086, whose TLS is the hybrid already. No row is added.

## Architecture and threat model

CALM: the descriptions of the user API, the sandbox API, the claim store and the sandbox
reconciler; no node or flow is added (the gauge rides the telemetry flow of ADR-0086). Threat
model: denial of service on the user listener (creates, followers, a subject's live sandboxes),
the sandbox listener (handshakes, node and gateway routes, idle connections) and the Kubernetes
API behind them; exhaustion of a pool by one subject or by claims that never bind; repudiation of
a refused token and of a weakened posture. The threat-model pass is owed with this ADR's
acceptance.

## What is built

All twelve decisions, 2026-12-11: `crates/mediatore-api/src/load.rs` (the buckets, the follower
caps, the refusal line),
`crates/mediatore-claims/src/nodeindex.rs` (decision 1), `crates/mediatore-claims/src/limits.rs`
and the sandbox reconciler (decisions 9 and 10), `crates/mediatore-tls/src/server.rs` (decision
8), `crates/mediatore-telemetry` (decision 11), and the `sandboxes` keys and the posture in
`crates/mediatore/src/config.rs`.

Amended 2026-12-12 (owner's decision): the per-subject cap is answered `429` at `POST /v1/claims`
in every mode, from `crates/mediatore-claims/src/subjectindex.rs` and
`SandboxFrontDoor::live_of`, the reconciler's check kept as the backstop; and the pending
timeout of a claim is never longer than its own `ttlSeconds`
(`PendingTimeouts::for_claim` in `crates/mediatore-claims/src/limits.rs`).
