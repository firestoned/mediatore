<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0045: A sandbox workload's output, redacted in the VM and streamed to its owner

**Status:** Accepted and implemented 2026-11-17, released in v0.4.0; decision 6's storage is amended by [ADR-0052](0052-a-sandbox-workloads-stored-output-sealed-per-batch-with-the-transit-key.md) (Accepted 2026-11-19: the segments are sealed per batch with the transit key) and so is R-39's reasoning; the rest stands (proposed the same day; amended at implementation: the capture is a per-sandbox opt-in, `workload.logs`, beside the broker's `logs.enabled`, and decisions 2, 9, 11 and 12 say what was built where it differs from the proposal; amended 2026-11-20 at decisions 1, 2, 3, 4, 6, 8 and 9 so that output reaches its owner as it is written: a leading-edge batcher, a record for a line that has not ended, a follower woken by the ingest; amended 2026-12-04 at decision 9: a broker that shuts down ends every follow stream at once with its end line, `client`; amended 2026-12-11 at decision 4: a bound on every claim's output together, `logs.max_total_bytes`; amended 2026-12-23 at decision 9: a record says whether the guest or the workload wrote it, `source`, and the CLI escapes the format characters that reorder or hide text; amended 2026-12-26 at decision 5 by [ADR-0116](0116-a-sandbox-the-caller-may-not-see-is-answered-as-one-that-does-not-exist.md): another subject is `404`, as no such sandbox) · **Date:** 2026-11-17

Roadmap 06 (the guest) and roadmap 08 (the `AgentSandbox` CRD). Adds routes to both APIs
beside `POST /v1/me/exit` ([ADR-0033](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md))
and `GET /v1/claims/{name}`, and a new kind of object to the broker's store
([ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md)). Changes no identity, no token
shape and no SPIFFE ID. It adds one boolean to the `AgentSandbox` spec (`workload.logs`, the
requester's opt-in; decision 12). It does move workload-produced data across TB-6 in the
direction VM to broker, and it makes the broker a holder of data the workload chose to print,
which the threat model absorbs (TB-1, TB-6 and TB-9 rows, R-38 and R-39).

## Context

`mediatore sandbox create` starts a workload and the only result a requester can read back is
the exit code (`status.record.exit`, reported by the guest with `POST /v1/me/exit`,
[the one-shot workload](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md) decision 2; `crates/mediatore-guest/src/report.rs`, handler `exit` in
`crates/mediatore-api/src/lib.rs`). Nothing captures what the jailed workload prints. The
guest spawns `nsjail` with the inherited stdio (`crates/mediatore-guest/src/supervise.rs`,
`tokio::process::Command::new("nsjail")` with no `Stdio` set), so stdout and stderr land on the
VM console and nowhere else; the operator's testing guide says as much (the workload's stdout is
only visible on the VM console). A one-shot agent (`restart: never`) whose answer is its
output is therefore unusable by anyone but an operator with console access to the hypervisor.

The shape of the answer is constrained from outside. A banlieue decision gives a sandbox no
inbound access, so there is no exec, attach or logs-over-the-network into the VM, and mediatore
does not ask for one. The channel that exists is the one the guest already uses: node SVID
mTLS to the broker's sandbox API (`POST /v1/me/report`, `POST /v1/me/exit`, `GET /v1/me`),
outbound from the VM through the control relay ([the control relay](0027-control-plane-relay-on-the-egress-gateway.md); [the image pull on a routeless segment](0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md), [the SPIRE bundle fetch](0037-the-pool-fetches-its-spire-bundle-at-boot-through-the-relay.md)).

The data is hazardous in a way the exit code is not. A workload is handed credentials in
several forms (the phantom token it presents to the egress proxy, [the egress proxy](0025-phantom-token-egress-proxy.md) and
[the gateway-placed credential](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md);
environment values the requester asked for; tokens the egress proxy fetched for it with
`POST /v1/token`, since [the egress proxy](0025-phantom-token-egress-proxy.md) decision 5 the jail has no route to the broker), and a
workload, or a library it calls in debug mode, can print them. The broker also keeps its
records in the Kubernetes API ([the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md)), where an object is capped near 1 MiB by etcd and
every write is replicated, so unbounded output cannot simply be appended to the claim.

## Decision

The in-VM `mediatore-guest` (root, the parent of the jail) tees the workload's stdout and
stderr, redacts them, and ships them to the broker over the node SVID. The broker stores a
bounded copy and serves it to the claim's owner. Four layers are required; each is a numbered
decision with its control, its home and its proof.

**Two switches, both off by default.** The requester opts a sandbox in with
`workload.logs: true` (`--logs` on `mediatore sandbox create`, `logs: true` under `workload`
on `POST /v1/claims` and on `spec.workload` of an `AgentSandbox`); the operator turns the
store on with `logs.enabled: true` in `mediatore.yaml` (decision 11). A sandbox that does not
opt in runs exactly as before: the guest spawns the jail with inherited stdio, nothing is
captured, redacted or shipped, and the owner's `logs` read is an empty stream. A sandbox that
opts in on a broker whose store is off is refused before any claim exists (`501
not_implemented` at `POST /v1/claims`; `Failed` with the reason at reconcile for a declarative
one), never run with its output silently dropped. The opt-in is per sandbox because the
output is the requester's data and its capture a cost they choose, and because an agent
whose task involves confidential material should be able to say that nothing it prints
leaves the VM.

1. **Capture and ship (guest, `crates/mediatore-guest/src/logs.rs`, `supervise.rs`).** When
   `GET /v1/me` says `workload.logs`, `supervise::run` spawns `nsjail` with `Stdio::piped()`
   on stdout and stderr and adds `--quiet`: nsjail writes its own diagnostics to its stderr,
   which under capture is the workload's pipe, so its informational lines are silenced and
   only its warnings and fatal messages (a refused mount, a confinement failure) reach the
   owner as stderr records, which is wanted. Without the opt-in nsjail runs exactly as before. Two reader tasks drain the pipes line by line
   (a line over 64 KiB is split) and each line is passed through the redactor (decision 2),
   written through to the VM console as today (the operator's view is unchanged), and queued
   as a record `{seq, stream, ts, text}`. `seq` is a per-claim `u64` assigned in the order
   the guest's readers produced the records. A batcher posts the queue to the broker every 2
   seconds or at 32 KiB, whichever comes first, with `POST /v1/me/logs` (decision 9).
   Proof: a unit test of the supervisor with a fake child that writes to both streams and a
   fake broker client that records the batches.
   *Amended 2026-11-20: output reached its owner late and in bursts (a line held until its
   newline, a post every 2 seconds, one batch a second at the broker, a follower's read every
   2 seconds: up to 4 seconds for a whole line and without bound for one that did not end), so
   the guest's two waits change. The batcher posts on the leading edge: a record queued when
   at least `ShipperConfig::min_gap` (500 ms) has passed since the last post began is posted
   at once, and otherwise when that gap has elapsed, or at 32 KiB as before. Sparse output
   leaves immediately, sustained output is posted at most every 500 ms, and nothing queued
   waits longer than the gap for its post to begin. The readers no longer hold a line until
   it ends. A bare carriage return ends a record as a newline does (a progress line rewritten
   with `\r` is a run of records; `\r\n` is still one terminator). And when a reader holds
   the start of a line and nothing more has arrived for `PARTIAL_IDLE` (150 ms), it queues
   what the redactor lets go of it (decision 2) as a record marked `partial` (decision 9);
   the record that ends the line is not marked. A piece cut at the raw cap or split at the
   64 KiB record limit is marked the same way, which it was not before: a reader could not
   tell such a piece from a whole line. The size limits and the escaping of control
   characters apply to a partial record exactly as to a line. Not done here: a workload that
   block-buffers its own stdout because it is a pipe is still late by its own choice
   (`PYTHONUNBUFFERED=1`, `stdbuf -oL`, a line-buffered logger are the remedies, in the
   guide), and the pty stays rejected. Proof: the unit tests of `logs.rs` (a lone record
   posted without waiting, a burst posted once per gap, a carriage return, an idle partial
   and its completion, the marks at the cap and at the record limit).*

2. **Redaction at the guest, before output leaves the VM (`crates/mediatore-guest`, a
   `redact` module).** Redaction is best effort, not a guarantee, and is documented as such in
   the CLI help, the guide and the threat model. What is redacted, replaced by the literal
   `[REDACTED]`:
   - the exact value of every secret the guest placed in the jail: the phantom token, and
     every environment value the guest marks secret-bearing when it builds the jail
     environment (a new `JailSpec::env`; today `JailSpec` in `crates/mediatore-guest/src/jail.rs`
     has no such field and the environment is built from `phantom` and `proxy_port`), each
     matched literally and also in its standard base64 and percent-encoded forms;
   - by shape, whatever the set does not know: a JWT (three base64url segments, the first
     starting `eyJ`), an `Authorization: Bearer|Basic <value>` header value, and a PEM block
     from `-----BEGIN ... PRIVATE KEY-----` to its `END` line.

   Matching is per whole line (`redact.rs`): the reader redacts the line and splits an
   overlong one after, so a secret inside a line is caught however the pipe was read; a PEM
   block is dropped from its `BEGIN` line on, until its `END` line or the end of the output,
   since a partial key must not leak. The tokens the egress proxy obtains from the broker
   (`POST /v1/token`) are not in the literal set: since [the egress proxy](0025-phantom-token-egress-proxy.md) they live in the proxy's
   process and never in the guest's, and handing them to the guest for matching would be a
   second holder of every downstream token. They are caught by shape (a JWT, an
   `Authorization` value), which covers what the configured backends issue; an opaque
   non-JWT token printed bare by the workload is not, and that is one of the stated limits
   below.
   Values under 8 bytes are not added to the literal set (a short environment value would
   redact ordinary words and teach users to distrust the tool); the shape rules still apply.
   What it cannot catch: a secret the workload transforms (split across lines or writes,
   hex or reversed, encrypted, hashed to something still useful), a credential the guest never
   saw (one the workload derived or fetched itself from a destination the policy allows), and
   personal or proprietary data that is not a credential at all. The consequence for the threat
   model is a stated one: **redaction reduces the exposure, it does not bound it**, so the
   security argument must not rest on it. What bounds the exposure is decision 5 (the output is
   readable only by the principal the credentials were issued for) and decision 4 (a cap and a
   TTL). A secret that escapes redaction reaches the claim's owner, who is already entitled to
   the claim's credentials, and the broker's Secrets, which are already the broker's trust
   domain ([the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) decision 2). The threat model records that as an accepted risk (R-38) with a
   *Revisit when* of "output is readable by anyone but the owner". Proof: the unit tests of
   `redact.rs` (each rule, the PEM case, the short-value exemption, a secret containing
   another) and of `logs.rs` (a known phantom fed through the reader is absent from the queued
   records; every credential-bearing key `JailSpec::env()` emits has its value in
   `JailSpec::secret_values()`, so a new credential cannot be placed unredacted).
   *Amended 2026-11-20: a record for a line that has not ended (decision 1) is a new place
   where the output is cut, so it is a redaction boundary and is treated as the cut at the
   raw cap already is. The reader gives what it holds to `Redactor::redact_head`, which lets
   go only of what no later byte can turn into a secret and keeps the rest in memory,
   unredacted, in front of what is read next: at least `Redactor::hold_back()` bytes (one
   less than the longest literal form, never under 256), and from its start any value still
   running at the end (an `Authorization` value, a run that may yet be a JWT). A secret
   written in two halves with a pause between them is therefore still seen whole and
   removed. The price is stated plainly: the last few hundred bytes of an unterminated line
   still lag, until more bytes arrive or the line ends, and a line shorter than the
   hold-back is not shown at all before it ends. That is the control, not a defect to tune
   away. Proof: a unit test in `logs.rs` that writes a known secret in two halves across an
   idle pause and finds it in no record.*

3. **Ordering and interleaving.** stdout and stderr are two pipes, so their true interleaving
   is not recoverable; the guarantee is per stream, in order, plus the arrival order at the
   guest's readers (`seq`), which is what `logs` prints. Each record carries its stream, and the
   CLI prints stderr lines unmodified to stderr and stdout lines to stdout, so `2>&1` merges
   them the way a terminal would. A pty was considered and rejected (Rejected below).
   Text is lossy UTF-8 (invalid bytes become U+FFFD) so the wire stays JSON. A gap (decision
   8) is a line of its own between the records, `{lost_stdout, lost_stderr}` (`LogGap`,
   `crates/mediatore-proto`), stored and served where it happened.
   *Amended 2026-11-20: a record is no longer always a whole line. A record marked
   `partial` continues in the next record of the same stream, and the two streams' records
   may alternate between the pieces of one line, since `seq` is still the arrival order at
   the readers. The CLI joins the pieces of a line and never lets the other stream's record
   land inside it (decision 9).*

4. **A size cap per claim and a TTL, at the broker (`crates/mediatore-claims`,
   `crates/mediatore-api`, `mediatore.yaml` under `logs:`).** The store keeps the newest
   `logs.max_bytes` per claim (default 1 MiB, hard ceiling 4 MiB; a config above the ceiling is
   refused at startup) and drops the oldest records beyond it, a ring. A reader is told the
   output was truncated (the first record it gets has a `truncated_before` count and the
   response carries the dropped byte count). A batch over 256 KiB is refused `413`, and a node
   is limited to one batch per second per claim (`429` with `Retry-After: 1`; the guest honours
   it), so a workload cannot turn the broker into a write amplifier. The TTL is
   `logs.retention_secs` (default: the ended claim's retention window of [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md),
   `store.retention_secs`); the leader's resync sweeps expired output (`Watcher::resync`,
   `crates/mediatore-claims/src/watch.rs`, calling `sweep_logs`). Output of a live claim cannot
   outlive the claim's deadline plus that window. The ring is behind a trait, `LogStore`
   (`crates/mediatore-store/src/lib.rs`, required by `ClaimStore` so the one store object
   serves both), with the limits passed on every append (`LogLimits`) so the store holds no
   setting. Proof: the store conformance suite (`crates/mediatore-store/src/conformance.rs`)
   that overfills the ring and sees the oldest dropped and the count right, and the sweep
   cases; e2e for `413` and `429`.
   *Amended 2026-11-20: the limit moves with the guest's cadence (decision 1) to two
   batches per second per claim, with a burst of two (`log_limiter`,
   `Limiter::per_second(2)`). The `429` still carries `Retry-After: 1`, a whole second being
   the least the header can say and more than the half second a token takes to return, and
   the guest still waits it out and sends the same batch again. A guest at the new cadence
   in front of a broker at the old limit is told `429` before most batches under sustained
   output, waits the second and is then taken, so it settles at about one batch a second, as
   before; nothing is lost that was not lost before. The sizes are unchanged, so the most a claim can make the broker write is
   doubled in count and not in bytes per batch.*
   *Amended 2026-12-11: a bound on every claim's output together, `logs.max_total_bytes`
   (default 256 MiB, at least `logs.max_bytes`, else refused at start). The per-claim cap
   bounds one ring, but not how many rings there are: 3000 claims at the ceiling would be
   12 GiB of Secrets in etcd. Before it takes a batch the broker checks the stored total
   (`LogStore::logs_total_bytes`, the sum of the segments' size annotations, read from their
   metadata alone; `LogBudget` in `crates/mediatore-api`) plus what that replica took since it
   last read it, reading again at most every ten seconds while it admits and once more,
   within a second, before a refusal stands. Past the bound the answer is `429
   log_storage_full` with `Retry-After: 30`; the guest waits and sends the same batch again,
   as for the rate, and counts what it cannot queue meanwhile, which reaches the owner as a
   gap once room comes back (the sweep or a release frees it). Every replica reads the same
   total from the store; between two reads each may take up to ten seconds of batches past
   the bound, a small excess bounded by the rate. The deploying guide adds a `ResourceQuota`
   on Secret count in the broker's namespace as the cluster's own backstop. Proof: the
   conformance case `the_output_total_counts_every_claims_ring`, the Secret store's
   `the_output_total_is_the_sum_of_the_segments_annotations`, the API's
   `a_batch_past_the_bound_on_every_claims_output_is_told_to_wait_and_not_stored` and
   `the_output_bound_reads_the_store_again_before_a_refusal_stands`, and the config's
   `the_output_of_every_claim_together_is_bounded_and_holds_at_least_one_claims`.*

5. **RBAC: only the claim's owner reads it (`crates/mediatore-api`).** The route
   `GET /v1/claims/{name}/logs` (decision 9) goes through the same check as
   `GET /v1/claims/{name}`: the caller's validated token must carry the issuer and subject
   recorded on the claim (`rec.subject`, or `spec.subject` of the `AgentSandbox`), else
   `404 not_found`, the body of a sandbox that does not exist (*amended 2026-12-26 by [ADR-0116](0116-a-sandbox-the-caller-may-not-see-is-answered-as-one-that-does-not-exist.md); it was `403 forbidden`*). There is no role, group or scope that
   widens it. Specifically:
   - **Declarative requesters** (a sandbox written with `kubectl`, whose `spec.subject` the
     admission policy sets to the Kubernetes identity that wrote it) can read the output only
     by presenting a mediatore token whose subject equals `spec.subject`. A Kubernetes
     identity has no such token, so in practice they cannot read it through the broker, and
     this ADR does not give them a `kubectl` path: the output is stored in Secrets only the
     broker's ServiceAccount may read (decision 6). This is the fail-closed reading, and the
     open question below asks whether it is wanted.
   - **Brokers and admins** have no API override: the broker's own identity does not
     appear on the user route, and no admin audience or group is introduced. An operator with
     cluster-admin on the broker's namespace can read the Secrets directly; that is break-glass,
     visible in the Kubernetes audit log, and recorded as an accepted risk, not a mediatore
     feature.
   - **The node** can write its claim's output (decision 9) and read none of it.
   - Where output storage is not enabled (decision 11), the route is
     `501 not_implemented` for everyone.

   Proof: e2e in `crates/mediatore/tests/e2e_dev.rs` with the negative cases the repo's testing
   rules ask for: another subject (`403`), no token (`401`), a node SVID on the user route, a
   user token and a claim SVID on the node route, and a released claim (the owner still reads
   inside the retention window; a non-owner still does not).

6. **Where the output is stored: Secrets, owned by the `AgentSandbox`, in 64 KiB segments.**
   The broker writes the output to a ring of Secrets in its own namespace, named by the
   sandbox's UID and a segment number, labelled with the claim's UID and a kind label, each an
   owner reference to the `AgentSandbox` so they are garbage-collected with it (as the session
   Secret is, [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) decision 2). A segment is at most 64 KiB, the ring has `max_bytes / 64
   KiB` of them at most, and the broker appends to the open segment, rolls to a new one at the
   limit and deletes the oldest beyond the cap. A write conflict (two replicas, [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md)'s
   leader and followers both accept the node's calls) is retried on `resourceVersion`. Writes
   are batched by the guest (decision 1), so a claim causes at most one object write about
   every 2 seconds, bounded again by the rate limit of decision 4. Reasons, against the
   alternatives:
   - Secrets, not ConfigMaps: the output may hold what redaction missed, so it takes the
     protection the session Secrets already have (encryption at rest where the cluster has it,
     RBAC separate from ConfigMaps' wide read grants), and the broker's Role already covers
     Secrets in its namespace.
   - Not the `AgentSandbox` status: the whole object is capped near 1 MiB, every status patch
     rewrites it, and status is readable by whoever may `get` sandboxes in the namespace
     (banlieue RBAC), a far wider audience than the owner.
   - Not broker memory: the broker runs two replicas (`deploy/base/deployment.yaml`) and the
     owner's read may land on the replica that did not take the write; a restart loses it.
   - Not a database, an object store or a PVC: each is a new dependency, exactly what
     [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) removed.
   The cost is real and accepted: etcd holds up to 4 MiB per live claim at the ceiling and
   about 1 MiB at the default, at one write per two seconds while the workload prints. The
   defaults are sized for a one-shot agent's output, not for a build log; a workload that
   needs more should use the egress to ship its own logs. *Revisit when* output volume, not
   correctness, is the complaint: the store sits behind a small trait, so an object store can
   replace the Secrets without changing a route. As built (`KubeStore`,
   `crates/mediatore-claims/src/kubestore.rs`): Secrets `mediatore-logs-<claim uid>-<segment>`
   labelled `mediatore.io/logs=segment`, `mediatore.io/claim-uid` and
   `mediatore.io/sandbox-uid`, the entries as NDJSON in `data`, the ring's counters as
   annotations; trimming is by whole segment, so what the owner is told was dropped is
   counted in 64 KiB steps, never less than what went.
   *Amended 2026-11-20: a chatty claim now costs up to two object writes a second where it
   cost one about every 2 seconds, bounded by the rate limit of decision 4 as amended. Each
   accepted batch is still sealed and stored before it is acknowledged ([the sealed output](0052-a-sandbox-workloads-stored-output-sealed-per-batch-with-the-transit-key.md),
   unchanged), so the cost is that many transit calls and that many Secret updates per
   printing claim, and one sealed blob per batch in the open segment. A claim that prints
   little writes little: the leading edge of decision 1 changes when a batch leaves, not
   how many there are for sparse output.*

7. **Released claims, and no tail in `status.record`.** Releasing a claim (the owner's
   `DELETE`, the deadline, a workload exit under [the one-shot workload](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md)) does not delete the output: the
   `AgentSandbox` is held for the retention window ([the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) decision 1), the Secrets live as
   long as it does, and the owner can read the output of a finished claim until then, which is
   the whole point for a one-shot workload. When the `AgentSandbox` is garbage-collected so are
   the Secrets; the leader's sweep also removes any orphan by its kind label. A late batch
   after release (the guest flushing as the claim ends) is accepted from the bound node until
   the claim is released and answered `204` and dropped after, like a late exit
   ([the one-shot workload](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md) decision 2). No bounded tail goes into `status.record` or `WorkloadExit`: status
   is readable by far more principals than the owner (see decision 6), the redaction caveat
   makes copying output into the widest-readable object the wrong place to be wrong, and the
   store above already serves the post-mortem. The exit code stays the only workload result on
   the record. If the store is unavailable for a read, the owner gets `503`, never a stale or
   partial success.

8. **Backpressure and loss: the workload never waits for mediatore, and loss is counted, not
   hidden.** The guest's reader tasks always drain the pipes, so a slow or unreachable broker
   cannot block a workload on a full pipe. Records are queued in the guest up to 1 MiB; beyond
   that the oldest queued records are dropped and a per-stream `dropped` byte count is kept and
   sent with the next batch, so the reader sees an explicit gap (`[N bytes lost before this
   point]`), not silence. A failed post is retried with capped exponential backoff (1 s to 30
   s) and the same `seq` range, which the broker accepts idempotently (a batch whose records are
   all at or below the claim's highest stored `seq` is a `204` no-op). On workload exit the
   guest flushes, bounded to 5 seconds, **before** it posts `POST /v1/me/exit` (the exit
   releases the claim), and tears down whether or not the flush completed, as it does for the
   exit today. `501 not_implemented` from the node route (feature off) makes the guest stop
   shipping and keep the console copy, one `info` line. Delivery is therefore at-least-once
   with idempotent writes and bounded, counted loss; it is not a durable log, and the guide
   says so.
   *Amended 2026-11-20: the workload still never waits. The idle timer of decision 1 is
   the reader's own and holds nothing back from the pipe, the bytes the redactor keeps
   between records are bounded as they were at the raw cap, and a `429` or a failed post
   delays the batches behind it exactly as before.*

9. **The wire, and the CLI.** *Amended 2026-11-19: output is the workload's, so its control
   characters are data and never instructions to a terminal or a journal. After redaction and
   before both the console copy and the queue, the guest writes every control character but
   the tab out as text (`\x1b`, `\u{9b}`), and the limits apply to the text as escaped; the
   console copy starts with `workload: `, written by the guest, so a line cannot open with a
   journal priority or pass for the guest's own. The CLI escapes again when it prints, and
   `mediatore sandbox logs --raw` turns that second pass off for output sent to a file.*
   *Amended 2026-11-20: `LogRecord` gains `partial: bool`, `false` and absent from the wire
   for a whole line or the end of one, `true` when the line continues in a later record of
   the same stream. It is carried unchanged through the batch, the sealed blob and the
   NDJSON the owner reads; a record stored before this amendment has no such field and
   reads as a whole line, and an older reader ignores it and prints each piece as a line.
   A follower is woken by the ingest: the broker keeps, per claim that is being followed, a
   wake (`LogWakes`, `crates/mediatore-api`), `POST /v1/me/logs` signals it once the store
   has accepted the batch, and the follow loop waits for the wake or for the 2 second poll,
   whichever comes first, then reads the store from its cursor exactly as before. There is
   still one path for cursors, gaps and unsealing, and a follower never receives a record
   that is not stored. A wake that arrives while a read is in flight is kept and costs one
   more read, however many batches it stands for. The poll remains: it is what serves a
   follower connected to the replica that did not take the write, and what notices the
   claim ending. The table holds an entry only while a follower of that claim is connected
   and drops it with the last one, so it is bounded by the open follow reads and a node's
   batches for a claim nobody follows touch nothing. The keepalive is unchanged. The CLI
   writes a partial record without a newline and without a second timestamp on its
   continuation, so the pieces join into the line the workload wrote; a record of the
   other stream, a gap note or the end of the stream ends an open line first. `--raw` joins
   the same way, and the escaping is unchanged.*
   *Amended 2026-12-04: "until the broker is drained" below was not built: a follow stream
   ended only with its claim or its reader, so on SIGTERM the broker's graceful shutdown
   waited on every open `logs -f` and a restart took the pod's whole grace period (30 s of
   API gap under `Recreate`, measured on a homelab broker). Now the signal sets a flag on
   `LogWakes` (`LogWakes::close`), every follower on that replica wakes, sends the end line
   `{"end": true, "reason": "client"}` and closes its stream, and a follower opened after
   the signal ends the same way at once. `client` is the reason a reader already takes as
   "the stream ended and the claim did not": the CLI connects again and resumes after the
   last record it printed (`since`), at whichever replica answers. No new reason is added,
   so an older CLI reads the line as it always did. The broker then gives what is still open
   five seconds and exits (`DRAIN_TIMEOUT`, `crates/mediatore/src/main.rs`); the base
   Deployment's `terminationGracePeriodSeconds` is 15.*
   *Amended 2026-12-23: the guest writes lines of its own on the claim's stream (the image
   pull's attempts, [where the setup time went](0094-the-guest-says-where-a-claims-setup-time-went-on-the-claims-output.md),
   the line naming the tripwire that ended the run), and they carried nothing a workload's
   line could not: a workload could print `mediatore: this sandbox was ended by a tripwire`
   itself. `LogRecord` gains `source: LogSource` (`workload` or `guest`, `LogSource` in
   `crates/mediatore-proto`), set by the guest outside the jail, `workload` and absent from
   the wire for the workload's output; a record stored before this amendment reads as the
   workload's, and an older reader ignores the field. The guest marks its own lines
   (`GuestLines::say`, `Capture::notice`, `crates/mediatore-guest/src/logs.rs`); the broker
   stores and serves the field unchanged, so the stored bytes stay what the guest sent. The
   CLI prints a guest record behind `mediatore: ` (added when its text does not start so),
   and puts `workload: `, the prefix the guest's console copy already uses, in front of a
   workload line that starts with `mediatore:` in any ASCII case, or of a `partial` first
   piece short enough to become one, so a line cannot pass for the guest's by its text or by
   being shipped a byte at a time. `--raw` prints the stored text alone and marks nothing. A
   guest older than this amendment sends no field, so its own lines show behind `workload: `
   until the guest image is rolled. Both escaping passes (the guest's and the CLI's) share
   one predicate, `mediatore_proto::output::is_escaped`: every control but the tab, the line
   and paragraph separators (U+2028, U+2029), and the format characters (`Cf`) but the
   zero-width joiner and non-joiner, so a bidirectional override, isolate or mark, a
   zero-width space or a tag character is written out as `\u{...}` and cannot reorder or
   hide what is shown.*
   - **Node API (node SVID, `crates/mediatore-proto`, `crates/mediatore-api`):**
     `POST /v1/me/logs` with `LogBatch { records: Vec<LogRecord>, dropped_stdout: u64,
     dropped_stderr: u64 }` and `LogRecord { seq: u64, stream: LogStream (stdout|stderr),
     ts: Timestamp, text: String }` (jiff's `Timestamp`, as built in `crates/mediatore-proto`).
     The node must be the one the claim is bound to (`claim_of_node_peer`, as `exit` does);
     another identity is refused. `204` on accept
     (including a late batch, dropped), `413`, `429`, `400` for a malformed batch (a `seq` not
     strictly increasing, a record over 64 KiB) and `501 not_implemented` when the feature is
     off. The broker re-validates sizes and does not trust the guest's redaction to be present;
     it does not redact again (it cannot know the secrets), and says so in a doc comment.
     A batch for a claim that did not opt in is `400 logs_not_requested`.
   - **User API (user token, same audience and gate as the other user routes):**
     `GET /v1/claims/{name}/logs?follow={bool}&since={seq}&tail={n}` (and `namespace`, as the
     other claim routes, [the group gate](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md)), answered as `application/x-ndjson`: the first line a
     `LogHeader { truncated_before: u64, claim_phase }`, then one `LogRecord` or `LogGap` per
     line in sequence, and a last line `{"end": true, "reason": "claim_ended" | "ttl" |
     "client"}` when the stream finishes (`LogLine`, `crates/mediatore-proto`, is the union
     the CLI parses). Without `follow` it returns what is stored and ends (`client` on a live
     claim, `claim_ended` on one that ended); with `follow` it streams until the claim ends,
     the reader goes, or the broker is drained, and sends an empty line every 15 seconds so
     proxies do not cut it. As built the follower re-reads the store every two seconds (the
     guest's batch cadence) rather than watching the segment Secrets, which the proposal had
     said: a watch per follower against the API server was more machinery than the first
     release needs, and the store trait does not fix the mechanism. `tail=n` limits to the
     last `n` records. A `follow` on a claim that has ended returns the stored output and
     ends; a record swept mid-follow ends the stream with `ttl`.
   - **CLI (`crates/mediatore-client`):** `mediatore sandbox logs [-f|--follow] [--tail <n>]
     [--since <seq>] [--timestamps] <claim>`. It prints stdout records to stdout and stderr
     records to stderr, so a shell can split them; a truncation or a gap is one line on stderr,
     and its exit status is `0` when the stream ends cleanly (the workload's exit code stays on
     `sandbox get`). With `-f` Ctrl-C ends the read, not the claim.

     *Amended 2026-12-04:* `-f` outlives a connection. A stream cut before its end line (a
     broker restarted: `unexpected EOF during chunk size line`, found in the hour-long soak),
     one that ends `client` (a drain), a broker unreachable, a `5xx` or a `429` is followed by
     another request after a backoff (500 ms doubling to 30 s), with `since` the `seq` of the
     last record printed and no `tail`, so nothing is printed twice or skipped; each cut is one
     line on stderr. It stops at `claim_ended` or `ttl`, on any other refusal (`403`, `404`,
     `501`), or after ten minutes with no stream (`logs::follow`,
     `crates/mediatore-client/src/logs.rs`). The route is unchanged: `since` was its cursor
     already. A gap the broker stored between the last record printed and the next one is not
     shown after a resume (`since` serves from the first record after it). A `401` (the
     session's id token expired mid-follow) is not retried and not refreshed: the CLI holds no
     refresh token to use, since it went to the broker with the claim and was spent there, one
     per claim. The follower stops and says `run mediatore login, then resume with: mediatore
     sandbox logs -f --since <last seq> <claim>` (`SessionExpired`, `expired_hint`).
   - The CLI help says redaction is best effort and the output is kept for a bounded time.

10. **Audit: an entry for every read, never the content (`crates/mediatore-api`).** Each
    request to the user route logs, at `info`, `claim_uid`, `subject` (the caller's, as
    validated), `name`, `follow`, `since`, `tail`, and on completion `bytes_sent` and
    `records_sent` and `duration_ms`; a refusal logs at `warn` with the reason (`forbidden`,
    `no_claim`, `not_implemented`). The line is made before the first byte is sent, so a read
    that is cut off still leaves an entry, and a follow logs once at the start and once at the
    end. Content, and anything derived from it, is never logged: no text, no excerpt, no
    hash, no first line. The writes (node batches) log `claim_uid`, `records`, `bytes` at
    `debug`, and a rate-limit or a truncation at `info`. Proof: a test that captures the
    tracing output of an e2e read and asserts the entry carries the claim UID and subject and
    that none of the printed text appears in it.

11. **Configuration and fail closed.** `logs.enabled` (default `false`), `logs.max_bytes`
    (default 1 MiB, floor one 64 KiB segment, ceiling 4 MiB), `logs.retention_secs` (default
    `store.retention_secs`) in `mediatore.yaml` (`LogsSection`, `crates/mediatore/src/config.rs`),
    with the refusals of decision 4 at startup. Disabled, both routes answer `501
    not_implemented`, a `POST /v1/claims` with `workload.logs: true` is refused `501` before
    anything is created, a declarative sandbox with it is `Failed` at reconcile with the reason
    (`Watcher::refuse`, `crates/mediatore-claims/src/sandbox.rs`), and the guest keeps the
    console copy; the broker's Role is unchanged by merely deploying this release and the CRD
    gains one optional boolean (decision 12). A sandbox that did not opt in has nothing
    captured whatever the broker's setting. In `dev_mode` the
    `MemoryStore` gets an in-memory ring with the same cap, TTL and ownership rules (the fake
    must be no more permissive than the real thing, `.claude/rules/testing.md` rule 2); the dev
    binder's behaviour is otherwise unchanged. A node route used when the broker does not know
    the feature is a `404`, which the guest treats like `501`.

12. **The CRD and banlieue.** One optional field, `spec.workload.logs` (boolean, default
    false), the requester's opt-in, immutable with the rest of the spec and rendered into
    `deploy/base/crds/mediatore.io_agentsandboxes.yaml` by `make crds`; no status field
    changes and no banlieue-side change is needed. The output lives in Secrets keyed by the
    claim's UID, outside the resource; `status.record.exit` is unchanged; `banlieue-api`
    types, the `VirtualMachineClaim` and the pool are untouched. The only deploy change is in
    mediatore's own manifests: the broker's Role already creates, updates, lists, watches and
    deletes Secrets in its namespace ([the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md)), so the new label and segment names need no new
    verb; the guide states which broker release the node routes need (an older broker answers
    `404`, which the guest treats as off).

## Consequences

- A requester can run `mediatore sandbox create --logs ... && mediatore sandbox logs -f <claim>`,
  and read a finished one-shot workload's output for the retention window. Nothing about inbound
  access to the sandbox changes (a banlieue decision): the VM only initiates, over the channel
  it already has.
- New code: `Workload.logs`, `LogBatch`, `LogRecord`, `LogGap`, `LogEntry`, `LogHeader`,
  `LogEndLine`, `LogLine`, `LogStream` and the limits (`crates/mediatore-proto`); the capture,
  the `redact` module and the shipper (`crates/mediatore-guest/src/logs.rs`, `redact.rs`,
  `supervise.rs`); the `LogStore` trait and the memory ring (`crates/mediatore-store`), the
  Secret ring (`crates/mediatore-claims/src/kubestore.rs`) and the sweep (`watch.rs`);
  `POST /v1/me/logs`, `GET /v1/claims/{name}/logs` and the `logs:` config
  (`crates/mediatore-api`, `crates/mediatore/src/config.rs`); `--logs` and `sandbox logs`
  (`crates/mediatore-client`).
- The broker now holds workload-produced data that may contain secrets the redactor missed,
  for up to the retention window, and etcd carries up to 4 MiB per claim. The threat model
  carries: TB-6 rows (a node writing output, bounded by the node's own claim, the opt-in,
  size and rate), TB-1 rows (the owner reading, the subject check, the refusal when the store
  is off), TB-9 rows (the Secret ring, its labels and garbage collection), R-38 (redaction is
  best effort) and R-39 (a cluster administrator can read the segments). No unremediated
  finding is recorded here; this ADR states design limits, not a vulnerability.
- The guest's redaction set is only as good as its list of what the jail was given. Every new
  way of placing a credential (a new audience backend, a new delegated secret) must add its
  value to the set; a test that fails when a credential-bearing environment key is not marked
  secret-bearing is part of the implementation.
- Not source compatible for the guest's `supervise::run` (it takes the capture and owns the
  pipes when there is one), and wire compatible for everything else: an old guest never
  calls the new routes and ignores `workload.logs`, an old broker answers them `404` and
  drops the unknown field, an old CLI has no `logs` command.
- Not done here: a log of the guest's or the egress proxy's own diagnostics (operators have the
  console and the pool's logging); search, structured fields or per-line timestamps from the
  workload; a durable or long-term log; any admin or cross-subject read.
- Rejected:
  - **Exec, attach or a logs endpoint on the VM**, a pull from the broker into the sandbox:
    contradicts a banlieue decision (no inbound) and adds an inbound credential to the pool.
  - **A pty for the workload** (exact interleaving): the workload sees a terminal (colour,
    buffering and prompts change), the stream tag is lost, and the jail's confinement of the
    controlling terminal is a new surface.
  - **Redaction at the broker only**: the broker never holds the phantom or the delegated
    secrets in a form it can match, and the VM-to-broker hop would carry the unredacted data.
  - **The guest writing the output to the `AgentSandbox` status**: the node has no Kubernetes
    identity and should not get one ([the one-shot workload](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md) rejected the same), and see decision 6.
  - **A tail in `status.record`**: decision 7.
  - **Broker memory, a PVC, a database or an object store** as the store: decision 6.
  - **A role that lets operators or admins read through the API**: it would be a standing
    cross-subject read of data redaction cannot clean; the break-glass is the cluster's.
  - **Drop-newest on a full queue**: the end of the output (the answer, the error) matters
    more than the start.

## Open questions

- Should a declarative requester (a sandbox applied with `kubectl`) be able to read output at
  all? Decision 5 says not through mediatore until their token subject matches; an option is
  an annotation on the sandbox naming an OIDC subject allowed to read, set at admission. The
  opt-in field does not answer this: a declarative sandbox may set `workload.logs: true` and
  its output is then stored and readable by nobody through the API until it is swept, which
  is the fail-closed reading. Roadmap 13's design is where it belongs.
- The defaults (1 MiB, 4 MiB ceiling, retention equal to the claim's) are set, not measured;
  a live run with a chatty agent (the research agent of `docs/guides/research-agent-walkthrough.md`
  with `--logs`) should confirm them, and the two-second re-read of a follower should be
  watched against the API server's request rate with several followers. *Amended
  2026-11-20: a follower now also reads once per accepted batch, so at most twice a second
  per follower of a printing claim on the replica that took the write; that rate is what to
  watch.*

## Follow-on work

- [x] CALM: the log flow (guest to broker over the node route, the Secret ring in TB-9,
      the user read route) in `docs/architecture/calm/architecture.json`.
- [x] Tests first (`.claude/rules/testing.md`): redactor units; capture, queue and shipper
      units; the store conformance (ring, cap, replay, gap, cursor, sweep); e2e in `e2e_dev.rs`
      with the negative cases; an audit line test asserting no content is logged; the
      secret-bearing environment key test.
- [x] Decisions 1 to 12 implemented; `make check`.
- [x] Docs: README status table, `docs/guides` (requesting a sandbox, running workloads, the
      store, testing), the `logs:` block in the example configurations.
- [x] Threat-model full pass (2026-11-17), stamp bumped to this ADR.
- [x] Amendment of 2026-11-20 (the leading-edge batcher, partial records, the follower's
      wake, two batches a second): tests first, the guide, CALM descriptions, and a
      threat-model pass with no new ADR.
- [x] Amendment of 2026-12-11 (the bound on every claim's output together): tests first,
      the configuration reference and the deploying guide.
- [ ] Threat-model pass for the amendment of 2026-12-11 (the TB-9 row on the Secret ring).
- [ ] A live run with `--logs` on the core cluster (a release carrying the node routes), and
      the defaults measured against it.
