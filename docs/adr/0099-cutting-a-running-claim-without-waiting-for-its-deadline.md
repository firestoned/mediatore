<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0099: Cutting a running claim without waiting for its deadline

**Status:** Accepted · **Date:** 2026-12-11 · **Amends:** [ADR-0013](0013-dex-session-delegation.md) decision 4 (when a session is refreshed), [ADR-0032](0032-operator-held-credentials-as-an-audience-backend.md) and [ADR-0035](0035-a-requesters-own-session-delegated-at-claim-time.md) (the backends that skipped it), [ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md) (a new kind in the store), [ADR-0086](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md) decision 13 (two Lease gauges)

## Context

A claim ends at its deadline, or earlier when something releases it: its owner deletes the
`AgentSandbox`, its workload exits, a trap trips, or the identity provider refuses a refresh of
the session behind it. Several of the earlier cuts had gaps, and some of them are closed by
hardening changes that need no decision (listed below). What was left needed one.

1. **A session was refreshed for some backends only.** `POST /v1/token` refreshed a session
   issuer's session (and re-ran the issuer's group gate on the fresh token) before an STS or
   Entra issue, but returned an operator-held credential (`via: secret`, ADR-0032) and the
   caller's own delegated one (`via: delegated`, ADR-0035) before that refresh. A person
   disabled at the identity provider, or taken out of the gated group, therefore kept
   receiving those two kinds of credential until the claim's deadline, up to
   `sandboxes.max_ttl_seconds` (a day by default), while an STS audience of the same claim was
   cut at its next issue. An issuer with no `session` block re-checks nothing after the claim
   is made.
2. **There was no operator command.** `mediatore revoke` had been a stub since the first
   release. Nothing ended every claim of one subject at once, and nothing stopped that subject
   from claiming again with a refresh token that is still valid.
3. **Nothing said the broker is leaderless.** The watcher and the reconcilers run only on the
   Lease holder (`crates/mediatore-claims/src/lease.rs`). While nobody holds it, deletes are
   accepted and nothing is released; the one signal was a `lease not acquired; waiting` line.

### Already in place (hardening, no decision)

- A release revokes the record first and retracts the entry after it, so an entries API that
  refuses the delete never leaves a released claim issuing
  ([ADR-0006](0006-registration-entries-as-clusterstaticentry.md), amended 2026-12-11).
- A claim whose `AgentSandbox` carries a `deletionTimestamp` gets nothing from `POST
  /v1/token` or the gateway routes, before its release lands and whether or not a replica
  holds the Lease (`ClaimRecord::issues`, `crates/mediatore-store/src/lib.rs`).
- A ban releases the claim already bound to the node: the Lease holder checks the banned
  nodes every five seconds (`Watcher::release_banned`, `crates/mediatore-claims/src/watch.rs`).
- Under the namespace map (ADR-0046), every issue checks that the claim's namespace is still
  listed for its issuer, and every session refresh re-reads the map with the refreshed
  groups: a subject no longer in a listed group loses the claim, as one who left the issuer's
  gated group does.
- `/healthz` answers `503 not_ready` once the broker's SVID updates have ended and the SVID is
  within five minutes of its `notAfter`, or has expired
  (`TlsConfigs::readiness`, `crates/mediatore-tls/src/server.rs`).

## Decision

1. **Every backend waits for the session check.** For an issuer with a `session` (or `entra`)
   block, `POST /v1/token` and the gateway's credential route refresh the session, re-run the
   issuer's group gate and the namespace map, before any backend, `secret` and `delegated`
   included. A **successful** check is remembered for the claim for 60 seconds on the replica
   that made it: within that window a `secret` or `delegated` issue reuses it and calls nothing
   upstream. A failure is **never** remembered: a refusal upstream releases the claim, as it
   always did, and an outage answers `503 upstream_unavailable` for this issue and is tried
   again at the next one. The STS and On-Behalf-Of paths refresh at every issue, as before,
   and their success also starts the window. The 60 seconds are fixed, not configuration, so
   the bound below holds wherever the broker runs.

   **The revocation bound.** Once the identity provider refuses the session, no new credential
   of any backend is issued for the claim after at most 60 seconds, and the claim is released
   at its next issue. A credential already handed out lives to the end of the time it is held:
   the proxy's (or the gateway's) hold time, the audience's `max_ttl` capped by the bundle
   grant's `ttlSeconds` under `enforce`. The real delay of an upstream revocation is therefore
   **the proxy's hold time plus up to 60 seconds**.

2. **Session-less issuers: allowed for `delegated`, an explicit choice for `secret`.** A
   delegated credential is revoked by its own upstream, so a session-less issuer stays allowed
   for `via: delegated`. An operator secret would otherwise be only as strong as the weakest
   issuer's gate, so every `via: secret` audience states `sessionless: allow | refuse`:
   - in the file, on the audience (`audiences[].sessionless`);
   - for the `secret` audiences notaio's bundles define, once for all of them,
     `policy.audience_definitions.sessionless` (a bundle carries no such field).
   The key is required wherever it matters: when any configured issuer has neither a `session`
   nor an `entra` block, a file `secret` audience without it, or `mode: bundles` without the
   section's key, refuses the start and names what is missing. With no session-less issuer the
   key may be left out. Under `refuse`, a claim made at a session-less issuer gets `403
   sessionless_refused` for that audience and nothing is released (its other audiences are
   not affected).

3. **A stale Lease is a metric and an alert, never readiness.** The other replicas wait for the
   Lease by design: failing readiness on every replica when the holder stops renewing would
   turn a watcher problem into an outage of the whole API, while token issue already checks a
   claim's liveness and expiry itself. Instead:
   - every replica records what it last read of the Lease, each third of its duration: whether
     it holds it, and the Lease's last `renewTime` (unchanged while a read fails, so its age
     keeps growing);
   - two gauges, under ADR-0086's closed schema and its series ceiling test, no labels:
     `mediatore.lease.held` (1 on the holder, 0 elsewhere) and `mediatore.lease.renewal.age`
     (seconds since that `renewTime`). Exported only with a `telemetry` section, as every
     signal is (ADR-0086 decision 2). The alert, documented in
     `docs/guides/observability.md`: no replica reports `held = 1`, or any replica reports an
     age above twice `watcher.lease_duration_secs`, for two minutes;
   - **new claims are refused once the Lease has been stale for
     `watcher.refuse_claims_after_stale_lease_secs`, 300 by default.** `POST /v1/claims` then
     answers `503 lease_stale` and creates nothing: nothing would bind the claim while no
     replica holds the Lease, and the caller learns that at once rather than from a sandbox
     that stays `Pending`. `0` turns the refusal off; a non-zero value below twice the lease
     duration refuses the start (a refusal that a renewal's normal jitter could trip). Running
     claims, their tokens and the gateway routes are not affected. A replica that has not yet
     read the Lease counts its age from its own start, so a broker just started is not stale.
     A declarative `AgentSandbox` is not refused: it waits for a holder, as before.

4. **`revoke subject` blocks the subject's next claims.** Ending a subject's claims is not
   enough on its own: the subject claims again with a refresh token that is still valid. So
   the revoke command writes a **persistent block with an expiry**, keyed on the broker's
   issuer-qualified subject, the `(issuer, subject id)` pair a claim records (the `Subject`
   the broker computes from the validated token; when the subject id's shape changes, a block
   names the new shape the same way). The block:
   - is a `SubjectBlock` resource in the store's namespace (a new kind of the store, ADR-0034;
     the broker's home until ADR-0096 gave the store its own),
     named `sb-` and 40 hex digits of SHA-256 over the issuer and the id, its spec carrying the
     issuer, the id, `blockedAt`, `expiresAt` and an optional reason. A block whose
     `expiresAt` has passed reads as no block; it stays listed until it is lifted;
   - is checked **at claim creation** (`POST /v1/claims` answers `403 subject_blocked`, and the
     reconciler fails a declarative sandbox of a blocked subject before any claim exists) and
     **on every issue** (`POST /v1/token` and the gateway's credential route answer `403
     subject_blocked` and release the claim). A store that cannot be read answers `503`: a
     block that cannot be read is never taken as no block. One read by name per check on
     every replica, no cache;
   - is written, listed and lifted through the store abstraction (`ClaimStore`), by
     `MemoryStore` under `dev_mode` and tests and `KubeStore` on a cluster, held to the same
     shared cases.

   The commands act through the Kubernetes API with the operator's own kubeconfig, so no new
   broker route, credential or trust boundary is added, and Kubernetes RBAC is the role gate:
   - `mediatore revoke subject <issuer> <id> [--for 7d] [--reason TEXT]` writes the block
     (7 days by default, 90 at most, replacing any earlier block of the subject), then deletes
     every `AgentSandbox` whose `spec.subject` matches in every namespace the kubeconfig can
     list, and reports each;
   - `mediatore revoke blocks` lists the blocks, expired ones marked;
   - `mediatore revoke lift <issuer> <id>` removes the block;
   - `mediatore revoke claim <namespace>/<name>` deletes that `AgentSandbox`;
   - `mediatore revoke node <ek-hash>` sets `spec.banned` on the `SandboxNode`.

   `deploy/responder` ships the grants, bound to nobody and apart from `deploy/base`, whose
   grants are the broker's: the ClusterRole `mediatore-responder`
   (`agentsandboxes`: get, list, delete) and the Role `mediatore-responder` in the broker's
   namespace (`subjectblocks`: get, list, create, update, delete; `sandboxnodes`: get, list,
   update, patch). The broker's own Role reads `subjectblocks` and never writes one. The
   guide `docs/guides/incident-response.md` lists every cut with its time to effect and what
   it does not reach.

   The flag form of the old stub stays for one release as hidden aliases, each printing a
   deprecation line on stderr before it acts: `mediatore revoke --claim <name>` is `revoke
   claim` (a bare name is looked up across the namespaces the kubeconfig can list and refused
   when more than one namespace has it), `--ban-node` beside it also bans the node the claim is
   bound to, as `revoke node` would, and `mediatore revoke --subject <id> --issuer <issuer>
   [--for 7d] [--reason TEXT]` is `revoke subject` (the old stub had no `--subject`; the issuer
   is required because a block is keyed on the pair). The subcommands ship in v0.6.0, the
   aliases are removed in v0.6.1 (`OLD_FORM_REMOVED_IN`, `crates/mediatore/src/revoke.rs`;
   written as v0.5.11 and v0.5.12 until the release was named v0.6.0).
   An old flag beside a subcommand is refused.

   *Implemented in v0.6.4* (v0.6.1 to v0.6.3 shipped with the aliases still in): the hidden
   flags, `OLD_FORM_REMOVED_IN` and the bare-name lookup are removed, and the subcommand is
   required. Each old flag is now a usage error from the parser, before any kubeconfig is
   read. Tests: `the_old_revoke_flags_are_refused` (`crates/mediatore/src/main.rs`) and
   `each_old_flag_is_a_usage_error` (`crates/mediatore/tests/revoke_cli.rs`).

### Deferred

Two items of the proposal are not decided here and stay as they are: a reflector over
`SandboxNode`s on every replica so that a ban refuses issues without the Lease holder (the
holder releases a banned node's claim within five seconds, and while no replica holds the
Lease the refusal of new claims of decision 3 and the alert cover the gap), and a gauge of the
broker's SVID expiry beside the readiness check already in place.

## Post-quantum posture

No new key, signature, TLS configuration or encrypted format. The revoke commands talk to the
Kubernetes API through the client the CLI already builds, which offers X25519MLKEM768 first
(`mediatore_proto::tls`), as every far end not ours does. The block's name is a SHA-256 digest
of public values, a name and not a secret.

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A person whose access was withdrawn keeps an operator credential or their own delegated one for a running claim | E | Decision 1: every backend waits for the session check; only a success is remembered, for 60 s; the bound is the hold time plus 60 s |
| A session-less issuer reaches an operator-held credential that only a session's re-check should keep | E | Decision 2: `sessionless` is an explicit choice per `secret` audience, required at start when a session-less issuer exists |
| A responder cannot end every claim of one subject during an incident | D (of the response) | Decision 4: `revoke subject` deletes the subject's sandboxes |
| The subject claims again with a refresh token that is still valid | E | Decision 4: the block, checked at creation and on every issue |
| A block that cannot be read is taken as none | E | Decision 4: a store error answers `503`, never a credential |
| Nobody notices that no replica releases anything | R | Decision 3: the Lease gauges and the alert |
| Claims pile up as `Pending` while nothing binds them | D | Decision 3: `503 lease_stale` on new claims past the threshold |
| A revoke command that acts with more privilege than the operator has | E | Decision 4: a client of the operator's own kubeconfig; RBAC decides, the broker grants nothing and cannot write a block |

## Consequences

- Decision 1 makes a `secret` or `delegated` issue depend on the identity provider, at most
  once a minute per claim and replica. An outage of the provider then stops those audiences
  too, where before they kept working.
- Decision 2 is a configuration change wherever a session-less issuer is configured beside a
  `secret` audience: the broker does not start until each such audience says `allow` or
  `refuse`. `allow` keeps the earlier behaviour.
- Decision 3 adds a configuration key with a default that refuses new claims after five
  minutes without a renewed Lease; `0` restores the earlier behaviour.
- Decision 4 adds a CRD (`subjectblocks.mediatore.io`), a read-only rule on it for the broker,
  the responder grants, five CLI commands and a guide. Each issue costs one more read of the
  API server.

## Architecture and threat model

CALM: the store asset carries the `SubjectBlock` kind; the user API's and the watcher's reads
of it and the Lease gauges are on their relationships; the CLI's writes go through the
Kubernetes API as an operator. Threat model: the residue of decision 1 (the hold time plus 60
seconds), the session-less issuers under `allow`, the stale-Lease refusal and the subject block
are rows of the next full pass.
