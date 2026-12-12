<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0008: AgentSandbox is a mediatore CRD, reconciled by mediatore

**Status:** Implemented · **Date:** 2026-10-12 · **Accepted:** 2026-10-14 · **Implemented:** 2026-10-14 (roadmap 08; the implementation notes below) · **Amended:** 2026-11-01 (a new optional, immutable `spec.policyRef`, [ADR-0026](0026-notaio-bundles-verified-in-shadow.md) decision 6); 2026-11-09 (decision 8, `spec.workload.restart`, [ADR-0033](0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md)); 2026-11-09 (decision 12, the store: the claim record is `status.record` on the `AgentSandbox`, sessions are Secrets and nodes are `SandboxNode` resources, no tables, [ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md)); 2026-11-10 (a delegation per audience on the request and the `DelegationsPending` condition, [ADR-0035](0035-a-requesters-own-session-delegated-at-claim-time.md)); 2026-11-16 (decision 7, `spec.poolRef` optional beside `spec.poolSelector`, exactly one, and `status.poolRef` the pool bound from, [ADR-0044](0044-a-sandbox-selects-its-pool-by-label.md)); 2026-11-17 (the Namespace paragraph, the claim's namespace chosen from the caller's groups, [ADR-0046](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md)); 2026-11-18 (decision 7, an optional, immutable `spec.selection`, the strategy banlieue picks the member by, [ADR-0047](0047-a-sandbox-chooses-its-member-by-strategy.md)); 2026-11-18 (decision 1, served as `mediatore.io/v1beta1`, [ADR-0048](0048-agentsandbox-served-as-v1beta1.md)); 2026-11-18 (decision 1, `v1alpha1` served beside `v1beta1`, deprecated, [ADR-0049](0049-agentsandbox-served-as-v1alpha1-and-v1beta1.md)); 2026-11-26 (decision 9, a broker-wide ceiling on `ttlSeconds`, `sandboxes.max_ttl_seconds`, one day by default); 2026-11-27 (decision 5 corrected: what admission pins of `spec.subject.issuer`, the broker's mark on what it creates and `sandboxes.declarative_issuers`, [ADR-0072](0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)); 2026-12-04 (the implementation notes: a claim that ran to its deadline ends `Failed` with `deadline_reached`, never `delegation_required`; and `ClaimResponse.reason`, the status's reason on the user API)

Supersedes banlieue
[ADR-0055](https://github.com/firestoned/banlieue/blob/main/docs/adr/0055-agentsandbox.md)
(`AgentSandbox`: the agent layer owns a claim, not a member), which designed this object in
banlieue's repository under `agent.banlieue.io` and was never built. Its decisions carry over
here, restated against mediatore; the differences are called out. Amends
[ADR-0002](0002-separate-project-from-banlieue.md) (mediatore now serves one CRD of its own)
and narrows roadmap 05 (the persistent store). Related:
[ADR-0004](0004-spiffe-identity-scheme.md) (SPIFFE IDs keyed by the claim UID),
[ADR-0006](0006-registration-entries-as-clusterstaticentry.md) (entries as
`ClusterStaticEntry`), [ADR-0009](0009-kubernetes-orchestrates-vms-run-agents.md) and
[ADR-0010](0010-no-inbound-to-sandboxes.md) (the platform decisions, moved here with this
one).

## Context

banlieue's API now ends at `VirtualMachineClaim`. A pool keeps warm, single-use VMs; a claim
hands one to one subject and destroys it on release. Both are infrastructure, useful to CI and
build isolation as much as to agents, and banlieue
[ADR-0097](https://github.com/firestoned/banlieue/blob/main/docs/adr/0097-api-ends-at-virtualmachineclaim.md)
(2026-10-12) decided that nothing agent-shaped is added above them in that repository.

An agent sandbox still needs a request object above the claim. Two designs of that object
existed, and neither was built:

| | A banlieue decision | mediatore today |
| --- | --- | --- |
| Shape | `AgentSandbox` CR, `agent.banlieue.io/v1alpha1` | `POST /v1/claims` body (`ClaimRequest`) and a `ClaimRecord` row |
| Carries | pool, issuer/audience policy, runtime image, TTL | `pool_ref`, `audiences`, `workload`, `ttl_seconds`, subject |
| Lives in | the Kubernetes API | the claim store (in memory; sqlx planned, roadmap 05) |
| Creates | one `VirtualMachineClaim`, owned | one `VirtualMachineClaim` (planned, roadmap 03) |
| Requestable by | anything with RBAC on the CR | only a caller of mediatore's user API |

They are the same object. [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) left its largest question open on purpose (its decision 9:
is the broker the agent controller, or a separate service?). mediatore is the broker, and the
only reader of the one field [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) added that a claim does not already carry: which
issuers and audiences a sandbox's tokens may come from. Keeping the CRD in banlieue would
leave an agent-specific API in an infrastructure project whose only consumer lives here.

A request held only in mediatore's store has a different limitation: a sandbox can be asked
for only through mediatore's HTTPS API, by a caller holding a human login. GitOps, a CI
pipeline or an app-only service has no declarative way to ask for one.

## Decision

**1. `AgentSandbox` is a namespaced CRD in mediatore's API group, `mediatore.io/v1alpha1`,
served by mediatore.** *(`mediatore.io/v1beta1` since 2026-11-18,
[the v1beta1 API](0048-agentsandbox-served-as-v1beta1.md): the stored version, the schema
unchanged; `v1alpha1` served beside it as the same object, deprecated, since
[the CRD versions](0049-agentsandbox-served-as-v1alpha1-and-v1beta1.md).)* The group matches the `mediatore.io/` label prefix already in use
([the registration entries](0006-registration-entries-as-clusterstaticentry.md)). The type lives in `mediatore-claims`, beside the watcher that reconciles it, and
is generated to `deploy/base/crds/` under the same code-first rule banlieue uses: the Rust
type is the source of truth and the YAML is never edited by hand.

**2. mediatore is both the broker and the AgentSandbox controller.** This answers a banlieue decision decision 9. The reconciler runs in the existing binary, on the same leader-elected
loop that roadmap 03 adds for the claim watcher. There is no second controller and no second
deployment. The user API stays stateless.

**3. Composition, not duplication: an `AgentSandbox` creates and owns exactly one
`VirtualMachineClaim`.** Carried over unchanged from [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 2. mediatore never
patches a pool member, never writes banlieue's claim label and never reads a member's
`resourceVersion` for a bind. banlieue's bind-once invariant (a banlieue decision decision 1)
stays in exactly one controller, banlieue's, and mediatore cannot violate it structurally.
The claim is created in the `AgentSandbox`'s namespace with an `ownerReference` back to it.

**4. Two front doors, one object.** `POST /v1/claims` stops writing a store row as the
record of a request and instead creates an `AgentSandbox` with `spec.subject` taken from the
validated token. A declarative caller creates the same object directly. Every downstream
step (claim, bind, entry, token) starts from the `AgentSandbox`, so the two paths cannot
diverge.

**5. `spec.subject` is pinned to the caller at admission.** This is the decision the
declarative path depends on. A `ValidatingAdmissionPolicy`
(`deploy/base/admission/agentsandbox-subject.yaml`) requires `spec.subject.id` and
`spec.subject.issuer` to match the requesting user, with the same `usernamePrefix` mapping
banlieue's claim-subject policy uses (a banlieue decision decision 10). The exceptions are
mediatore's own ServiceAccount, which acts for the subjects it has validated tokens for, and
an explicit, empty-by-default list of broker principals. Without this policy, anyone with
`create` on `agentsandboxes` could attribute a sandbox, and the tokens it mints, to anyone.
mediatore's ServiceAccount is then the only principal that creates the
`VirtualMachineClaim`, and banlieue's policy already has to allow it as a broker.

*Corrected by [the declarative issuers](0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)
(2026-11-27):* the policy never matched `spec.subject.issuer` to the requesting user; the API
server cannot tell which issuer minted a caller's token, and the sentence above described an
intent. What holds now: admission pins the id to the username, and pins the issuer to the
username's prefix when the operator has listed the issuers in `issuerPrefixes` (an unlisted
issuer is then refused, with no fallback to `usernamePrefix`, and a list that cannot tell its
issuers apart admits nothing); the broker refuses, for a sandbox it did not create through
`POST /v1/claims` (the annotation `mediatore.io/front-door: api`, which the policy admits from
the broker's username alone and makes immutable), an issuer outside
`sandboxes.declarative_issuers`, which is none by default once the broker trusts two or more
issuers; and with one issuer and nothing listed, the issuer is the only one there is.

**6. `AgentSandbox` never carries a credential.** Carried over from [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 3.
Policy by value, credentials by reference. A custom resource is readable by anyone with
namespace read and lands in the API server audit log, so a token field would be a token
disclosure. Refresh material stays in the store, encrypted (roadmap 05), and never appears
on the object.

**7. The spec is the request mediatore already accepts:**

| Field | Meaning | Source today |
| --- | --- | --- |
| `subject` | issuer, id, display; pinned by decision 5 | `Subject` |
| `poolRef` | the `VirtualMachinePool` to claim from; copied to the claim | `ClaimRequest.pool_ref` |
| `ttlSeconds` | passed through to the claim, which enforces it (decision 9) | `ClaimRequest.ttl_seconds` |
| `audiences` | downstream audiences the sandbox may request tokens for; must be a subset of mediatore's configured audiences, rejected otherwise | `ClaimRequest.audiences` |
| `workload` | OCI rootfs and args for the jail | `ClaimRequest.workload` |

Issuer policy ([the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 4) is not a per-object field in this version: the issuers
mediatore accepts are its configuration, and the subject's issuer must be one of them. A
per-sandbox issuer allowlist is added only when a deployment needs one.

**8. The agent runtime comes from the VM image; the workload comes from `spec.workload`.**
This refines [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 5, which only covered the first half. `mediatore-guest`, the
jail and their dependencies are baked into the pool's `VMImage`, so a warm member has nothing
to install at bind. What the jail runs is an OCI rootfs that `mediatore-guest` unpacks after
the subject is known ([the sandbox filesystem](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)). That is a pull on the bind path, and it is the workload's,
not the platform's.

**9. One TTL, enforced by the claim.** Carried over from [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 6.
`spec.ttlSeconds` is copied to the claim, and expiry is banlieue's job: only the claim can
destroy the VM. mediatore observes the claim leaving `Bound` and cuts off issuance then, as
it already does.

*Amended 2026-11-26:* the TTL has a ceiling the broker sets. Until now the only refusal was
`ttlSeconds: 0`: a sandbox under a policy was bounded by the bundle's lease
([the namespace-scoped audience](0053-an-audience-scoped-to-namespaces-each-with-its-own-rules.md) decision 10), but
`policyRef` is optional, and a sandbox without one could ask for any `u32` of seconds, decades.
`sandboxes.max_ttl_seconds` in `mediatore.yaml` is now the longest lifetime a sandbox may ask
for, through either front door and with or without a policy. Its default is `86400`, one day,
the same figure as the default of the gateways' tunnel cap (`TUNNEL_MAX_SECS`,
`image/gateway/env.example`), which is documented as the longest lifetime a claim may have and
which nothing made a claim respect; a deployment that raises one raises the other. Zero, a
value that is not a number of seconds and a misspelt key stop the start, and the start log
names the value. Above the ceiling `POST /v1/claims` answers `400 ttl_exceeds_maximum` before a
session is built or anything is parked, and the reconciler marks a declarative sandbox `Failed`
with `ttlSeconds is above the broker's maximum of <n> seconds (sandboxes.max_ttl_seconds)`
before any claim exists. A policy's lease still applies on top, so the effective bound is the
smaller of the two (`ttl_exceeds_policy` when both are exceeded). The ceiling is asked at
creation and only then, like every refusal of the implementation notes: a sandbox already
bound under a higher value is not released when the key is lowered, it runs to the TTL it was
admitted with. The CRD schema is unchanged (`minimum: 1` and no maximum): the ceiling is a
property of a deployment, not of the type. Enforcement stays where this decision put it: the
claim destroys the VM at the deadline, and the broker only refuses to ask for one further away
than the ceiling.

**10. A finalizer holds the `AgentSandbox` until its claim and its entry are gone.**
Extends [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 7 with mediatore's own state. On deletion mediatore deletes the
claim's `ClusterStaticEntry` ([the registration entries](0006-registration-entries-as-clusterstaticentry.md)), revokes the store row, deletes the claim, and
removes the finalizer only when the claim no longer exists. A caller watching the object it
created never sees success while the VM, or an identity that can still mint tokens for it,
remains. The [the registration entries](0006-registration-entries-as-clusterstaticentry.md) orphan sweep stays as the backstop.

**11. Status mirrors the claim and mediatore's own state; it is never derived
independently.** Carried over from [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) decision 8. Phase, addresses, expiry and the
bound VM come from the claim's status. mediatore adds one fact it alone knows: whether the
claim's registration entry is set ([the registration entries](0006-registration-entries-as-clusterstaticentry.md) decision 5). An `AgentSandbox` is `Ready` only
when the claim is `Bound` **and** the entry is set. `GET /v1/claims/{name}` answers from this
status.

**12. The store keeps what cannot be on a CR.** The non-secret request fields move to the
`AgentSandbox`. The store keeps refresh ciphertext, revocation timestamps, node records and
audit rows. Roadmap 05 narrows accordingly; its restart-recovery test still holds, and
revocations still survive a restart.

## Consequences

- A sandbox can be requested declaratively by anything with RBAC on `agentsandboxes`, and
  decision 5 keeps that from becoming a way to impersonate a subject.
- mediatore grows from broker to broker plus controller: one CRD, one reconciler, one
  admission policy, RBAC on `agentsandboxes` and on `virtualmachineclaims` (`create`,
  `delete`, `get`, `list`, `watch`). [the separate project](0002-separate-project-from-banlieue.md)'s dependency direction is unchanged:
  mediatore depends on `banlieue-api`, banlieue never imports mediatore.
- banlieue's surface shrinks. `agent.banlieue.io` is never created, [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) is marked
  superseded there, and banlieue's threat model keeps treating the broker as an external
  claim consumer, which is what mediatore is.
- Two objects exist per sandbox, as [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) accepted. The cost buys a bind-once invariant
  that only banlieue can violate.
- The readiness caveat from [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) still applies: a sandbox is only as ready as the pool's
  readiness signal. Pools that serve sandboxes must use `GuestReady` (a banlieue decision),
  and mediatore's AgentSandbox user guide says so. [the guest ready signal](0019-guestready-after-attestation-and-registration.md)
  has the guest announce it after the node is registered, so the signal means what the
  sandbox needs it to mean.
- Built in roadmap 08 (2026-10-14), after roadmap 03; the threat-model pass
  (`docs/security/threat-model.md`) ran with it. The implementation notes below record the
  choices the decisions left open.
- Rejected: keeping the request only in the store (no declarative path); a separate
  controller project (a second binary and a second release to coordinate claim creation,
  with no isolation gain because both would hold the same RBAC); leaving the CRD in banlieue
  (its only consumer would be another repository).

## Implementation notes (2026-10-14)

What roadmap 08 fixed within the decisions above, so a reader of the code finds it here:

- **One claim per sandbox, ever.** The claim is named after the `AgentSandbox` and created
  in its namespace, so creation is idempotent without a status round trip. Once
  `status.claimRef` is set, a claim that later disappears (banlieue deleted it after the
  TTL, or the watcher failed it) turns the sandbox `Failed`; it is never recreated. A new
  VM is a new request.
  *Amended 2026-12-04:* a claim that ran to its deadline says so. From the pass that finds the
  record's `expiresAt` passed, the status is `ready: false` with `reason: deadline_reached: the
  claim reached its deadline at <time> ...`, and it keeps that reason when the claim is gone and
  the phase turns `Failed` (a sandbox whose claim went before any pass said so reads the
  deadline from its own `status.expiresAt`). `Failed` stays the end of every sandbox, a deadline
  included: the phase is the claim's, banlieue has no other, and the reason says why. Before,
  the end read `claim gone`, or, for a sandbox with a delegated audience, `delegation_required`
  with its claim deleted by the reconciler: the credential's envelope expires at or just before
  the deadline (creation plus TTL, ADR-0043 decision 4) and the session sweep deleted it from a
  still-live record. The reconciler's `delegation_required` refusal now applies to a record not
  yet bound only: delegations reach a record once, when it is created, so after the bind an
  absent one has expired there (`delegation_missing`, `crates/mediatore-claims/src/sandbox.rs`).
- **The store record follows the claim's UID.** The reconciler creates the claim, then
  writes the `ClaimRecord` keyed by the claim's `metadata.uid` (decision 12; [the claim watcher](0011-claim-watcher.md)
  decision 1). The claim watcher requeues a `Bound` claim it has no record for, so a
  record written late, after a restart between the two steps, is still picked up.
- **Fail closed at reconcile, before any claim exists.** A sandbox naming an audience
  outside `audiences` in `mediatore.yaml`, or an issuer outside `issuers`, is marked
  `Failed` with the reason in `status.reason` and creates nothing. The user API refuses
  the same request with `400 unknown_audience` before creating the resource.
- **`spec` is immutable.** The admission policy freezes the whole spec on update, not only
  `subject`: every other field is read once, when the claim is created, so an edit would
  appear to work and change nothing.
- **Status** carries `phase` (mirrored from the claim: `Pending`, `Bound`, `Releasing`,
  `Failed`), `claimRef`, `claimUid`, `virtualMachineRef`, `addresses`, `boundAt`,
  `expiresAt`, `entrySet`, `ready` (decision 11), `reason` and `observedGeneration`. The
  user API's `ClaimResponse` gains `ready`. (Since then: `record`, the claim record the
  store writes, [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) decision 1, 2026-11-09; and `conditions`, `PolicyConformant` from
  [the policy bundles](0026-notaio-bundles-verified-in-shadow.md) decision 7 and `DelegationsPending` from [the delegated session](0035-a-requesters-own-session-delegated-at-claim-time.md);
  `crates/mediatore-claims/src/sandbox.rs`.)
  *Amended 2026-12-04 (API surface):* `ClaimResponse` gains an optional `reason`, the
  sandbox's `status.reason` as the reconciler wrote it, on `GET /v1/claims/{name}` and on the
  create's answer (`response_of`, `crates/mediatore-api/src/lib.rs`). Additive: absent while
  nothing ended or refused the sandbox, in `dev_mode`, and from an older broker, and an older
  client ignores it. A reader matches on the code before the first colon
  (`deadline_reached`, `tripped`, `delegation_required`, `record_not_own`, `policy_not_resolved`,
  and the refusals' words before then), never on the words after it. Until now only `kubectl`
  showed why a sandbox ended; `mediatore sandbox get` and `create` print it as a `reason=` line
  (`reason_lines`, `crates/mediatore-client/src/cli.rs`). The OpenAPI document
  ([the OpenAPI document](0083-the-user-api-described-by-an-openapi-document-generated-from-the-code.md))
  is regenerated. The text carries nothing the owner could not read on the status already: no
  token, no bait, a trip's kind and not its trap or target.
- **Namespace.** `POST /v1/claims` creates the resource in `sandboxes.namespace` from
  `mediatore.yaml`; the pool it names must live there, since `poolRef` is a same-namespace
  reference on the claim. *Amended by [the group gate](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md) (2026-11-17):* with `sandboxes.namespaces` set,
  the resource is created in the namespace the caller names and is in the groups of, there is no
  default namespace, and `sandboxes.namespace` stays only for the single-namespace form (the two
  are exclusive).
- **RBAC** on `agentsandboxes` is get, list, watch, patch (the finalizer), create and
  delete (the user API, decisions 4 and 5), plus `agentsandboxes/status` and
  `agentsandboxes/finalizers` (the claim's `ownerReference` sets `blockOwnerDeletion`,
  which the API server's owner-references admission plugin checks against the latter).
- **Finalizer** `mediatore.io/sandbox`. Deletion releases the record (the record revoked first, then the entry retracted, as amended in [ADR-0006](0006-registration-entries-as-clusterstaticentry.md) on 2026-12-11), deletes
  the claim and removes the finalizer only on a later pass that finds no claim.

