<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0093: A sandbox may wait for a VM made on its claim, from a pool the operator defined

**Status:** Proposed · **Date:** 2026-12-09 · **Amends:** [ADR-0044](0044-a-sandbox-selects-its-pool-by-label.md) (what a pool is to a sandbox), [ADR-0008](0008-agentsandbox-crd-owned-by-mediatore.md) decision 7 (the spec's fields, unchanged by this ADR on purpose)

Blocked on a banlieue decision (see Dependencies). Nothing here is implemented, and no code
should be written until banlieue's ADR is Accepted and `banlieue-api` carries its types.

## Context

Every sandbox is a `VirtualMachineClaim` against a `VirtualMachinePool`, and a pool is a set of
warm, single-use members installed ahead of demand
([banlieue ADR-0046](https://github.com/firestoned/banlieue/blob/main/docs/adr/0046-virtualmachinepool.md)).
The pool exists because a TPM-sealed VM used to cost a full unattended install, "minutes, not
seconds", and "the slowness is the security property". A claim with no Ready member waits in
`Pending` (banlieue ADR-0047 decision 11); nothing in a claim causes a VM to be made.

That premise has changed for the images we run. A Kairos Hadron image with SPIRE attests and is
ready in under two seconds (banlieue ADR-0088 and ADR-0113 are the first-boot sealing and
pre-laid image work behind it). A warm set is then capacity bought to hide a cost that is gone,
and it has its own costs: idle VMs, a ceiling on burst (`maxReplicas`, `maxSurge`), and a sizing
rule (`warmReplicas >= peak claims/min x install minutes`) that has to be kept right.

mediatore today cannot ask for a VM that does not exist yet, and by design it never creates a
`VirtualMachine`: [banlieue ADR-0097](https://github.com/firestoned/banlieue/blob/main/docs/adr/0097-api-ends-at-virtualmachineclaim.md)
makes `VirtualMachineClaim` the top of banlieue's API and mediatore its allowlisted broker, and
decision 5 there sends a feature "meaningful for a VM nobody has claimed" to banlieue.

## Decision

1. **The requester's input does not change.** A sandbox still names a pool by `poolRef` or
   `poolSelector`, and `POST /v1/claims` still carries the same body. There is no image, class,
   template or `VirtualMachine` field on the spec, the API or the CLI. The pool is where an
   operator fixes the image, class, zone and addressing; letting a requester pick any of them
   would be a new trust boundary (what runs on the VM) that no ADR has reviewed, and it would
   bypass the review a pool and its labels already get.

2. **banlieue makes the VM; mediatore waits for it.** A pool the operator marks as made on
   claim (the field and its semantics are banlieue's to decide, see Dependencies) creates a
   member when a claim matches it and no Ready member exists, and `warmReplicas` may be 0.
   mediatore consumes this as it consumed `poolSelector` in ADR-0044: it copies the choice
   onto the claim, adds no selection logic and shows the answer.

3. **mediatore never creates a `VirtualMachine` or a pool, and its RBAC does not grow.** The
   broker's role keeps `create` on `virtualmachineclaims` and nothing on `virtualmachines` or
   `virtualmachinepools`. This keeps ADR-0097 and the claim-subject admission policy
   (banlieue ADR-0047 decision 10) as they are.

4. **A sandbox waiting on a VM being made is `Pending` with the reason banlieue gives, shown
   unchanged.** `status.phase` stays `Pending` and the claim's reason is carried to the
   sandbox's status and the CLI, so "being provisioned" is distinguishable from
   `NoPoolMatches` and `NoMemberAvailable`. A pool that cannot make a VM (a limit reached, a
   failed boot) leaves the claim `Pending` or `Failed` as banlieue reports; mediatore never
   reads that as permission to do anything else.

5. **Fail closed against an older banlieue.** If the cluster's banlieue does not know the new
   field or reason, the pool behaves as it does today and the claim waits for a warm member.
   mediatore does not infer capability from a version; it reads the pool and the claim.

6. **One claim, one VM, never reused** stays true and is now structural: a VM made on a claim
   is made for that claim's subject, and banlieue's invariant (a claimed member is never
   returned to the warm set) is unchanged.

## Post-quantum posture

No new TLS configuration, key, token, signature or external system: the claim, the node entry
and the SVID paths are the ones in roadmap 19. The rule's trigger questions answer no for
mediatore; banlieue's decision answers its own.

## Consequences

- Burst capacity is bounded by the pool's `maxReplicas` and the hosts, not by a warm set the
  operator sized in advance. Idle cost of a pool goes to zero.
- The first byte of a sandbox's life is later: the claim is `Bound` only after the VM boots and
  attests. The watcher's and guest's waits must be checked against a claim that goes
  `Pending` to `Bound` in seconds, not milliseconds (open question 1).
- The warm pool is no longer a natural rate limit on claims. A subject who can claim can now
  make a VM per claim up to `maxReplicas`. This is a threat-model row (resource exhaustion,
  TB for the claim path) when the ADR is implemented, and a reason to decide per-subject limits
  (open question 2).
- Operators keep a pool with `warmReplicas > 0` for images that cannot boot fast (anything
  sealed by a full install); nothing forces the new mode.

## Alternatives considered

- **The claim or sandbox names an image or VM class.** Rejected (decision 1): a requester-chosen
  image is a trust boundary of its own and would need the signed policy bundle to gate it, a
  larger design than this one.
- **mediatore creates the `VirtualMachine` itself.** Rejected (decision 3): reverses ADR-0097,
  widens the broker's RBAC to the object the claim policy protects, and duplicates banlieue's
  placement and quota logic.
- **A pool with `warmReplicas: 0` and nothing else.** Does not work today: no claim triggers
  creation, so the claim waits forever. This is the gap the banlieue decision fills.

## Dependencies

- **banlieue ADR (to write first, in that repo):** a pool mode where a matching claim creates a
  member; how `warmReplicas: 0` interacts with it; the claim's new reason; limits and
  `maxReplicas` behaviour at the ceiling. It is judged by ADR-0097 decision 5, so it belongs
  there.
- `banlieue-api` pin in `Cargo.toml` moves to the release that carries it (ADR-0044's pattern:
  the pin moves, then mediatore decides what to carry).

## Open questions

Questions 1 and 2 are answered by [ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md):
a claim `Pending` past its pool's timeout is released (decision 10), and a subject's live
sandboxes are capped in mediatore's admission (decision 9).

1. Does anything on the claim path time out on `Pending` or on the guest's attach (the watcher,
   the x509pop node entry, the guest's registration) in a way a sub-two-second boot or a slower
   cold boot would break? To be read from the code and tested before this ADR is Accepted.
2. Where does a per-subject or per-namespace ceiling on concurrent claims live: banlieue's pool,
   mediatore's admission, or the signed policy bundle?
3. Does the claim's TTL start at creation or at `Bound`? A VM made on the claim makes the
   difference visible (ADR-0008, the watcher).
4. The TPM attestation path is untouched by mediatore, but a made-on-claim VM is first
   attested on a cold node: `make kind-e2e-tpm` is required if any listed file changes
   (`rules/testing.md`).

## Next steps (ADD order)

1. banlieue ADR Accepted.
2. This ADR amended to name its fields and reasons, Status `Accepted`.
3. CALM update (`make calm-validate`, `make calm-diagrams`).
4. Failing tests (e2e: a sandbox on a made-on-claim pool goes `Pending` with the reason, then
   `Bound`; an older banlieue leaves it waiting; the broker's role cannot create a VM).
5. Implementation, docs, threat-model full pass with a §10 revision-log row.
