<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0120: The broker may create only where the operator lets people claim

**Status:** Accepted 2026-12-30, not built yet · **Date:** 2026-12-30 · **Amends:**
[ADR-0046](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md) decision 10 (the
`ClusterRole` stays)

## Context

Who may claim is the operator's statement in `mediatore.yaml`: `sandboxes.namespaces` maps a namespace to
the groups that may claim there, and the user API resolves every create against it before anything is
written. The requester's Kubernetes rights are never asked for, and the broker's own are not a grant to
anyone.

The broker's `ServiceAccount` can still do more than the map says. Its `ClusterRole`
(`deploy/base/rbac.yaml`) holds `create` on `agentsandboxes` and `virtualmachineclaims` in every
namespace, so the map is enforced by the broker's code alone. A defect in that code, or a stolen
`ServiceAccount` token, can place a sandbox or take a VM in a namespace nobody may claim in, and the
subject admission policy exempts the broker.

ADR-0046 decision 10 kept the `ClusterRole` because the watcher and the reconciler read every
namespace. That holds for `get`, `list` and `watch`. It does not hold for `create`: a sandbox is created
only by the user API, in a namespace of the map, and a `VirtualMachineClaim` only beside its sandbox.

## Decision

1. **`create` leaves the `ClusterRole`.** The rules for `agentsandboxes` and `virtualmachineclaims` lose
   that verb and keep the others: reading, patching and cleaning up stay cluster-wide, so a namespace
   taken out of the map can still be drained.
2. **A `Role` per claimable namespace grants it.** `deploy/claim-namespace`, applied once per namespace
   of the map like `deploy/policy-bundles`: `create` on the two kinds, bound to the broker's
   `ServiceAccount`. A namespace without it gets no sandbox and no VM from this broker, on either path.
3. **The map remains the only statement of who.** The `Role` says where the broker may act and names no
   person or group. Both must hold: an entry with no `Role` cannot be claimed in, and a `Role` with no
   entry admits nobody.
4. **The broker says at start what is missing.** One `SelfSubjectAccessReview` per namespace of the map
   and kind; a missing grant is a `warn` naming the namespace and the manifest. It does not stop the
   start: one tenant's missing `Role` must not take the others down.
5. **The dry-run self-checks move.** They create an `AgentSandbox` with `dryRun=All` in the broker's own
   namespace, where it would no longer hold `create`. They run in the first namespace of the map (or the
   single namespace) that holds the grant. With none, the broker does not start, since it could neither
   prove its admission policies nor create anything.

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A defect in the namespace gate places a sandbox outside the map | E | The API server refuses it: no `Role` there |
| A stolen broker token takes a VM in another tenant's namespace | E | Bounded to namespaces with the `Role`; inside them it is as before (R-4) |
| The `Role` is read as a right to claim | E | Decision 3: it is bound to the `ServiceAccount` alone |
| The upgrade removes `create` before the Roles exist | D | The rollout applies the Roles first; decision 4 names what is missing |

No key, token, signature or TLS path changes, so the post-quantum posture is unchanged.

## Consequences

- A new tenant namespace needs one more manifest than today.
- The pinned `ClusterRole` test changes with this ADR, and a test pins the new `Role`.
- Not covered: `patch` and `delete` stay cluster-wide, and the entries the broker declares are bounded by
  their admission policy as before.

## Alternatives considered

- **Check the requester's Kubernetes rights (`SubjectAccessReview`).** A second source of authority
  beside the map, and it needs the token's users and groups to be the cluster's.
- **Impersonate the requester.** The same, and the broker would hold `impersonate`, a wider grant than
  the one removed here.
- **An admission policy listing the namespaces.** It repeats the map in a third place; RBAC already
  expresses it.
