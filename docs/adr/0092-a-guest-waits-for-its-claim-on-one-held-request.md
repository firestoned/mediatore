<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0092: A guest waits for its claim on one held request, not by polling

**Status:** Accepted · **Date:** 2026-12-10 · **Amends:** [ADR-0014](0014-one-binary-roles-as-subcommands.md) (the guest's wait for a claim), [ADR-0019](0019-guestready-after-attestation-and-registration.md)

## Context

A pool member that is attested and registered waits for a claim by calling `GET /v1/me` every
five seconds (`ME_POLL_SECS`, `crates/mediatore-guest/src/guest.rs`) and sleeping between the
calls. A `404 no_claim` is the answer almost every time. Two costs follow:

- **Latency.** A claim is bound at a random moment in the five seconds, so the guest learns of it
  2.5 seconds late on average and 5 at worst. A measured claim (a pool of `infra-pool-02`,
  2026-12-10) saw the entry set on the SPIRE server at 23:45:58.2 and the guest's `/v1/me` at
  23:46:02.5.
- **Work.** Each call is a TLS connection with an mTLS handshake, a registry read of the node and
  a Kubernetes LIST of `AgentSandbox` by node label (`KubeStore::get_claim_by_node`). A warm pool
  of seventy members is fourteen LISTs a second, for nothing, all day.

What the guest wants is to connect once, say "tell me when a claim is bound to me" and wait.

The broker has two replicas, and the reconcilers that bind a claim to a node run only on the one
that holds the Lease (`mediatore_claims::lease`). A guest is served by either replica, so a wake
that lives in one replica's memory does not reach a guest held on the other. The one signal every
replica can see is the Kubernetes API itself: `write_record` labels the `AgentSandbox` with
`mediatore.io/node=<hash>` and then writes `status.record` (ADR-0057 decision 2), and
`get_claim_by_node` already reads by that label.

## Decision

1. **`GET /v1/me` may be held.** A request that carries `Prefer: wait=<seconds>` (RFC 7240) and
   finds no live claim for its node is not answered at once: the broker holds it for at most
   `min(<seconds>, 25)` and answers `200` with the same body as today the moment a claim is
   bound, or the same `404 no_claim` as today when the hold ends. Every answer to a request whose
   hold was honoured carries `Preference-Applied: wait=<seconds held at most>`. A request without
   the header, with `wait=0`, or with a value that is not a whole number of seconds is answered at
   once, exactly as before: an old guest sees no change.

2. **The hold begins after the caller is known.** The peer's SPIFFE ID is verified and the node is
   registered (`node_of_peer`) before anything is held, so an unauthenticated peer holds nothing.
   The route's authentication, rate and trip classification (`classify`) are unchanged: it is
   still the route `GET /v1/me`, and a held request that is dropped by its peer is cancelled with
   it.

3. **The wake is a watch of the Kubernetes API, not polling and not shared memory.** The store
   gains `wait_for_claim_by_node(node_id, hold)`. `KubeStore` answers `get_claim_by_node` first;
   when there is none it opens one watch of `AgentSandbox` with the selector
   `mediatore.io/node=<hash>`, the very selector the lookup lists with, and reads the claim again
   (through `get_claim_by_node`, so the test for a live claim is the same one) on each event until
   one is returned or the hold ends. The label lands one patch before `status.record`, so the
   first event may find no record yet; the second, a few milliseconds behind, does. The watch
   starts from resourceVersion `0`, which replays a matching object that exists already, so a bind
   between the first read and the watch is not missed. It works from whichever replica holds the
   request, adds no state shared between replicas, and writes nothing. The default implementation
   (the in-memory store of `dev_mode`) reads again every 250 ms.

4. **The hold is bounded, and fails toward today's behaviour.** The longest hold is 25 seconds
   (below the guest's 30 second read bound and well below a load balancer's idle timeout). At most
   1,024 requests are held in a replica at once, and one node holds one at a time; a request over
   either limit is answered at once as a `404 no_claim` **without** `Preference-Applied`, which is
   what tells the guest to sleep its interval. A store error while waiting ends the hold with the
   error the immediate call would have given.

5. **The guest asks, and sleeps only when it was not honoured.** The guest sends `Prefer:
   wait=25` on its `GET /v1/me` while it waits for a claim, as a stream-class call (an idle bound
   between reads, no total bound), and asks again at once after a `404` that carries
   `Preference-Applied`. A `404` without it (an older broker, a broker at its limit) is slept
   `ME_POLL_SECS` as before. A guest and a broker of either version work together; the broker is
   rolled first or last without a window of failure.

6. **Nothing else about the call changes.** The body, the status codes, the route fields
   (ADR-0088), the policy check (`follow::gate`), the traps slice and the pull credential are
   those of `GET /v1/me` today.

## Consequences

- A claim is seen by its guest within the time of one watch event after the record is written,
  tens of milliseconds, in place of 2.5 seconds on average. On the measured claim that is about
  four seconds of the fifty-six between the SPIRE entry and the guest's report.
- An idle pool member costs one held connection and, once in 25 seconds, one watch to the API
  server, in place of five LISTs; a pool of seventy is about three watches a second in place of
  fourteen LISTs.
- A replica holds up to 1,024 connections open for the 25 seconds: a socket and a task each, with
  no state of any size. The cap bounds it; a pool larger than that falls back to polling for the
  members past the cap, with no failure.
- The watch is an API-server request made on behalf of a node. The broker's service account
  already holds `get`, `list` and `watch` on `agentsandboxes` in every namespace
  (`deploy/base/rbac.yaml`, for the reconciler), so no permission is added, and the watch is
  read-only.
- A guest behind a proxy that ends idle connections under 25 seconds sees a `404` or an error
  early and asks again; the hold is a latency optimisation and never a correctness requirement.

## Post-quantum posture

No new TLS configuration, key, certificate, token or signature: the held call rides the node's
existing SVID mutual TLS on the sandbox listener, which negotiates X25519MLKEM768 (ADR-0087). The
watch is the broker's existing connection to the Kubernetes API, a far end that is not ours, whose
classical fallback is already a row of roadmap 19's register. No row is added.

## Architecture and threat model

CALM: the description of `GET /v1/me` on the broker's sandbox listener and of the guest's wait.
Threat model: a held request is a resource a node can spend, bounded by authentication before the
hold, the 1,024 cap, one hold per node and the 25 second limit (STRIDE, denial of service, the
sandbox listener); nothing it carries is new data across a boundary.
