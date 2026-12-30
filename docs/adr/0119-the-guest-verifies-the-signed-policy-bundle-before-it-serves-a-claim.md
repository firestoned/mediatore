<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0119: The guest verifies the signed policy bundle before it serves a claim

**Status:** Accepted, implemented 2026-12-29 (`crates/mediatore-bundle`,
`crates/mediatore-guest/src/bundle.rs`, `guest.rs`, `crates/mediatore-api/src/lib.rs`), proven live
the same day (below) · **Date:** 2026-12-29 ·
**Amends:** [ADR-0026](0026-notaio-bundles-verified-in-shadow.md) (decision 1: the verifier's trust and
bounds move to a crate the guest links too),
[ADR-0076](0076-a-failed-image-pull-is-retried-shown-to-the-owner-and-ends-the-claim-with-a-reason.md)
(one more exit reason) and
[ADR-0088](0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md)
(one more token in the header) · **Depends on:**
[ADR-0053](0053-an-audience-scoped-to-namespaces-each-with-its-own-rules.md) (`policy.audiences: enforce`),
[ADR-0085](0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md)
(the hybrid signature)

## Context

notaio signs a policy bundle; the broker verifies it and answers `GET /v1/me` with what it derived
from it: the proxy's routes with their rules, the jail's destinations, the deadline. The guest builds
its nftables table, its egress proxy and its jail from that answer and takes it on trust. The answer
arrives over SPIFFE mTLS from `spiffe://<td>/mediatore`, so nobody but the broker can write it, and
nothing in it can be checked against what Security approved.

That makes the broker the only judge of its own answer. A broker that is wrong, or taken over, can
hand a sandbox any destination, any rule and any deadline, and the guest renders it. The signature
that would show it is in the broker's memory and goes no further.

## Decision

1. **The guest checks the broker's answer against the signed bundle, when it holds trust keys.** Before
   it creates a user, mounts, pulls or starts anything, it verifies the claim's policy bundle with
   notaio's own verifier (`sandboxpolicy-bundle`) and refuses the claim unless everything in decision 5
   lies inside it. The guest still renders the broker's answer, which may be narrower than the bundle
   (the broker's own configuration bounds it); the bundle is the ceiling the guest enforces.

2. **The envelope reaches the guest on `GET /v1/me`, as notaio wrote it.** `Me.policy_bundle` is the
   text of the `ConfigMap`'s `bundle.dsse.json`, byte for byte, from the broker's cache of admitted
   bundles. It is the bundle the answer's routes were computed from: the broker reads the version before
   and after computing them and computes again when it moved. It is sent only to a guest that lists
   `policy_bundle` in `Mediatore-Route-Fields`, which a guest does exactly when it verifies, so nobody
   else is sent up to a megabyte it would drop.

3. **The trust keys come from the VM's own configuration, never from the broker.** They are a file,
   `/etc/mediatore/bundle-trust.json` (`MEDIATORE_BUNDLE_TRUST` names another), which the deployment's
   cloud-config layer or a derived image writes. A broker that could choose the keys could choose the
   policy, so there is no field for a key in any answer, and the guest reads none.

   ```json
   {
     "trusted_keys": [
       { "id": "notaio:v1", "algorithm": "ed25519", "public_key": "<base64>", "pair": "2026-12" },
       { "id": "notaio-mldsa:v1", "algorithm": "ml-dsa-65", "public_key": "<base64>", "pair": "2026-12" }
     ],
     "signatures": "hybrid",
     "max_lifetime_seconds": 900,
     "policies": ["sandboxes/research-agent"]
   }
   ```

   `trusted_keys` and `signatures` read as the broker's `policy` section does, `hybrid` by default, and
   `any` is taken only when written and is logged as a warning. An unknown field, a bad key, an empty
   key list, `max_lifetime_seconds` outside 1 to 86400 or a malformed policy name stops the guest.

4. **Whether the guest verifies is one fact, and it is logged at every start.** With the file present
   the guest enforces: there is no shadow mode and no setting that turns a refusal into a warning. With
   no file at the default path it does not verify, and says so in a `warn` line naming the path. A path
   named in `MEDIATORE_BUNDLE_TRUST` that does not exist, or a file at either path that cannot be read
   or parsed, stops the guest before it registers, so the pool never hands the member out. The default
   is therefore off, by absence, because a guest cannot invent the keys.

5. **What is refused.** With keys configured, the claim is refused when:
   - the answer carries no bundle: a claim with no policy, a broker older than this ADR, or an expired
     bundle (`missing`);
   - the envelope is over 1 MiB or does not parse, carries more than 4 signatures or a payload over
     512 KiB, checked in that order before any signature is decoded; lacks a valid half of the hybrid
     from a trusted key, or both halves from one pair when pairs are named; or fails any other check of
     notaio's verifier: schema, digest, `issuedAt` more than 60 seconds ahead, `notAfter` passed, a
     lifetime over `max_lifetime_seconds` (`invalid`);
   - the bundle is for a policy the file's `policies` does not list, when it lists any (`invalid`);
   - a route of an audience names one the bundle does not grant, an endpoint the grant does not list, or
     a rule no rule of the grant covers (no rules at all, under a grant with rules, is every path, and is
     refused); a route with no audience is not a direct egress entry of the bundle, carries a credential,
     or drops the entry's `hybrid-only`; the jail's `egress` names an endpoint neither gives; or the
     deadline is further away than the lease's `maxDurationSeconds`, with 60 seconds of tolerance
     (`outside`).

   The comparison uses the functions the broker computes with (`rule_covers`, `direct_egress`), moved to
   the shared crate, so the two cannot drift.

6. **A refusal is asked again twice, then ends the claim.** A bundle can be replaced or expire between
   the broker's answer and the guest's check, so the guest asks `GET /v1/me` up to three times, two
   seconds apart. Then it sends `POST /v1/me/exit` with the reason `policy_refused` and one of the three
   words above, a closed set, so the owner sees why and the claim does not sit until its deadline. The
   detail (which route, which check) goes to the guest's journal only. No user, tmpfs, table, proxy, pull
   or jail exists at that point.

7. **The verifier is a crate of its own.** `mediatore-bundle` holds the configured keys, the pairs, the
   bounds and the comparison functions, and depends on `sandboxpolicy-bundle`, `mediatore-proto` and
   small serialization crates alone: no store, no Kubernetes, no async runtime. What is new to the guest is
   notaio's verifier, pure Rust; the TLS types `mediatore-proto` brings, the guest already links.
   `mediatore-policy` keeps the version floor and re-exports the rest. The guest and the broker are one binary already, so
   the image gains no new code; the crate keeps the root process's dependency visible.

## What the guest still takes on trust

This is the first phase. Each item below is the broker's word after it, as before it:

- **Which policy.** The guest is told which bundle is the claim's. A broker that lies can hand it
  another policy's bundle, if that one is validly signed and unexpired. `policies` in the trust file
  bounds that to the policies the pool is for; without it, any policy notaio signs passes.
- **The audience's definition:** the CA a route pins, how its credential is placed, its `keyExchange`,
  its `traps.body` mark and its `registry` role are signed in the **audience** bundle, which the guest is
  not handed yet. This ADR checks the audience's name, endpoints and rules, which the policy bundle signs.
- **The claim itself:** the subject, the image, the command, the registry credential, the gateways and
  the traps are in no policy bundle.
- **Time after the first answer.** The guest asks for its claim once. A policy tightened later reaches it
  through the broker, which refuses the next token or connection
  ([the follow rule](0061-a-running-claim-follows-a-new-bundle-only-while-it-is-still-inside-it.md)); the
  guest does not verify a second bundle, and a running claim is not ended when its bundle expires.
- **Rollback, within one lifetime.** A pool VM serves one claim and keeps nothing, so it has no version
  floor. A broker can replay an older bundle until its `notAfter`. `max_lifetime_seconds` bounds how old
  that can be; set it to the lifetime notaio signs.
- **The clock.** Expiry is judged by the VM's clock. Who can set it back (root on the hypervisor host,
  or whoever answers its time synchronisation) can make an expired bundle pass.
- **Whoever writes the VM's configuration.** The cloud-config layer or the image is where the keys
  live. Its writer (the pool's operator, the cluster that stores the layer's Secret, the hypervisor
  host) can replace them or leave them out. In the image they are covered by the image's signature and
  measurement; in the layer they are as trustworthy as the SPIRE configuration beside them.

## Compatibility and rollout

| Guest | Broker | Result |
| --- | --- | --- |
| older | this | Sends no `policy_bundle` token, is sent no envelope, runs as before |
| this, no trust file | any | Does not verify, warns at start, runs as before |
| this, with a trust file | older | Every claim refused (`missing`). An older broker does not know the exit reason and answers `4xx`, so the claim ends at its deadline |
| this, with a trust file | this, `policy.audiences: shadow` | A claim whose audiences the bundle does not grant is refused (`outside`), since the broker does not narrow to the grant |
| this, with a trust file | this, `policy.audiences: enforce` | Verified |

So the order is: the broker first; `policy.audiences: enforce`, with every sandbox naming a policy; then
the guest image; then the trust file on one pool, then the rest. Removing the file (a pool layer change)
is the way back. A key rotation adds the new pair to the trust file of every pool before notaio signs
with it, and removes the old one after.

A `mediatore` CLI of v0.6.5 or older does not know the reason `policy_refused`: `sandbox get` on a claim
that ended with it fails with `unknown variant`. Upgrade the CLI with the broker.

## Proven live

2026-12-29, on x509pop pools on Cloud Hypervisor, the broker and the guest image both of main at 1505374,
`policy.audiences: enforce`, `signatures: hybrid`, `max_lifetime_seconds: 900`:

- **Served.** On a pool whose trust file holds notaio's two keys and accepts the policies' namespace, a
  claim ran as before: its audience `200` with and without the bearer, `403` outside its rules, `404` for
  another host and for the pull-only registry.
- **Refused.** The same request on a pool whose trust file accepts only a policy that does not exist ended
  about six seconds after it was created, `policy_refused` with `invalid`, and its workload never ran.
- **An older guest** (no `policy_bundle` token) was served by the new broker as before.

`missing` and `outside` were not provoked live: the unit tests and `e2e_gateway.rs` cover them.

## Post-quantum posture

The guest requires notaio's hybrid, Ed25519 and ML-DSA-65, by default, as the broker does; `any` is
written by name. No TLS configuration, key or certificate is added. ML-DSA-65 comes from the pure Rust
implementation notaio's crate links, which has had no independent audit and is therefore used only
inside the hybrid.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| A broker, wrong or taken over, hands a sandbox a destination, a rule or a deadline the signed policy does not give | T/E | `Verifier::check` (`crates/mediatore-guest/src/bundle.rs`), before anything is built (decision 5) |
| A forged, stripped, expired or over-long bundle | S/T | notaio's verifier under the guest's own keys, hybrid by default |
| The broker supplies the keys as well | S | No answer has a field for a key; the file is read before the guest registers |
| An oversized answer or envelope exhausts the guest | D | The answer is read up to 16 MiB; the envelope is bounded before it is parsed, its signatures counted before any is decoded |
| Verification is off and nobody notices | R | A `warn` at every start without keys, an `info` naming the key ids with them |
| An operator's typo turns verification off | T | A named file that is missing, and a file that does not parse, stop the guest (decision 4) |
| A refused claim loops until its deadline | D | The exit with `policy_refused` (decision 6) |

## Consequences

- With keys on the pool, a broker cannot add a route, a rule or a destination to a claim beyond a
  policy notaio signed. Before, nothing on the VM would have noticed.
- A pool with a trust file serves no claim without a policy.
- A notaio outage longer than half a bundle's lifetime stops new claims at the guest, as it already does
  at an enforcing broker.
- **Next phase, in order:** relay the audience bundles of the claim's routes and check the CA digest,
  placement, key exchange, body mark and role; have the guest ask again while a claim runs and verify
  what it is then given; bind the policy to the claim by something the broker does not choose.

## Alternatives rejected

- **Keys fetched from the broker, or from a URL at boot.** The first is worth nothing; the second moves
  the trust to whoever answers the URL.
- **The guest derives the routes from the bundle alone.** The bundle does not carry the audience's
  credential placement or CA, and the broker's configuration may be narrower on purpose.
- **A shadow mode in the guest.** A refusal that only logs, on a VM that is destroyed after its claim, is
  a line nobody reads. The broker's shadow comparison already answers the rollout question.
- **A floor on the VM.** A single-use VM would write it and never read it.
