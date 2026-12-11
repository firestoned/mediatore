<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0094: The guest says where a claim's setup time went, on the claim's own output

**Status:** Accepted · **Date:** 2026-12-10 · **Amends:** [ADR-0076](0076-a-failed-image-pull-is-retried-shown-to-the-owner-and-ends-the-claim-with-a-reason.md) decision 2, [ADR-0045](0045-a-sandbox-workloads-output-streamed-to-its-owner.md)

## Context

From the moment a claim is bound to the moment its workload prints a first line, the guest does a
sequence of things: it creates the sandbox user, mounts the claim's tmpfs, resolves and loads the
claim's ruleset, starts the egress proxy (which waits for the claim's SVID), pulls the image
through that proxy and a gateway, and reports. A measured claim on 2026-12-10 took fifty-six
seconds between the SPIRE entry and the guest's report, and the broker's logs could say only that
the first tunnel opened at 12.9 s and the report arrived at 54.1 s. Where the 41 seconds between
went (the registry's first byte, one slow layer, the unpack) cannot be read from the broker, the
gateway decisions (flushed every two seconds, with no byte counts) or the guest's journal, which
is on a VM the owner cannot read and which is gone with it.

The one channel an owner can read is their own claim's output (`mediatore sandbox logs`), which
already carries lines the guest writes itself: ADR-0076 decision 2 puts the pull's failures there,
as `mediatore: ...` stderr records under the first sequence numbers, before the workload's own. The
guest's `tracing` lines for the stages (`claim setup stage done`) and the pull (`layer applied`)
exist but sit in the journal.

## Decision

1. **A claim that opted into output is told where its setup time went.** When `workload.logs` is
   on, the guest says, as guest lines in the claim's output stream and before the workload's first
   line, one line for each stage of the setup (`user`, `tmpfs`, `ruleset_resolve`, `ruleset_load`,
   `proxy_ready`, `pull_direct` or `pull_via_proxy`, `report`) and a breakdown of the pull.
   `proxy_ready` includes the wait for the claim's SVID to reach the proxy. A claim without the
   opt-in is told nothing: the `tracing` lines in the VM's journal remain what they are.

2. **The pull is broken down by what the guest's own registry client measures.** Nothing is asked
   of the proxy or the gateway. The breakdown is:
   - the manifest resolve (its time and the number of layers);
   - for each request the client made, its kind (`manifest`, `token` or `blob`; the client sends no
     separate ping, so a `401` on the first manifest request is the challenge, shown as a
     `manifest` request with status class `4xx` followed by a `token` request), when it was sent
     (milliseconds from the start of the pull), the status class (`2xx`, `4xx`, `5xx`), the time to
     the first byte (the request sent to the response headers, which includes the proxy, the
     gateway and the upstream), the time to read the body, and its bytes;
   - for each layer its compressed bytes, fetch time and unpack time (the numbers the `layer
     applied` line already has);
   - the pull's whole time and its number of requests.

   At most 64 request lines are said for a pull, then one line counting the rest. Requests of a
   pull that fetches layers side by side (ADR-0092's pipelined pull) are listed in the order they
   were sent.

3. **The content is a closed grammar.** A line is made of the stage and request kind names above,
   status classes, integers (milliseconds, bytes, counts, a layer's index), and the registry's host
   and port once, in the pull's first line (it is the owner's own `workload.image`, and it is
   already named in the pull's failure lines). It never holds a URL, a path, a query, a header, a
   digest, a token, a credential or any word a registry, a gateway or the workload said. The
   functions that write it take numbers and enumerations, not text, so what a hostile registry
   serves cannot reach a line. Every line passes through the same neutralisation and size cut as
   the other guest lines (`GuestLines::say`).

4. **The lines say who wrote them.** They begin `mediatore: `, as the guest's other lines do, so an
   owner reading `mediatore sandbox logs` tells them from the workload's own output, and they
   take the first sequence numbers, so the workload's records continue after them.

5. **Nothing new on the wire.** The lines go on the existing `POST /v1/me/logs`, sealed, kept and
   read as every other record of the stream (ADR-0045, ADR-0052). There is no new route, port,
   listener, token, credential, record field or setting. The owner already has the `--logs`
   opt-in, which is the only switch.

## Consequences

- An owner who asks for output sees, before the workload's first line, a table of where the
  setup went: the proxy's SVID wait on its own line, and in the pull whether the time was one
  slow first byte, a long body, an unpack, or a request that was retried. The next optimisation
  is decided from a claim's own record, not guessed.
- A run's output gains about ten lines and, for a pull of many requests, up to seventy-three
  and one line for each layer (the stage lines, the pull's header, at most 64 requests and a
  count). They are queued with the workload's stream under the same bounds as any other record
  (`MAX_LOG_RECORD_BYTES`, the queue's own limits); a claim whose output exceeds the broker's
  retention loses these first, as it loses the oldest of any output.
- The first line carries the registry's host, which the owner wrote; a record kept for the
  retention window therefore says which registry a claim pulled from. The failure lines say it
  already.
- The times are the guest's own clock and the guest's own view: a `first byte` time includes
  everything between the VM and the registry and cannot say which hop was slow. The gateway side
  of that (one tunnel's time, its bytes) stays a separate decision.
- A guest older than this one says nothing, as before; a broker needs no change.

## Post-quantum posture

No new TLS configuration, key, certificate, token or signature, and no new connection: the lines
ride the node SVID's mutual TLS to the broker (X25519MLKEM768, ADR-0087) already used for the
claim's output, and the pull's connections are the ones ADR-0063 makes. No row is added to
roadmap 19's register.

## Architecture and threat model

CALM: the description of the guest. Threat model: the guest-authored lines in the owner's output
stream (STRIDE, tampering and information disclosure, on the sandbox listener's output route): a
closed grammar of numbers and names, the owner's own host, bounded in number, only for a claim
that asked for output; nothing a registry, a gateway or a workload said can shape them.
