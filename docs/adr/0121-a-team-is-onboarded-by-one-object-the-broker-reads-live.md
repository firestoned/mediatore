<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0121: A team is onboarded by one object the broker reads live

**Status:** Accepted 2026-12-30 (the maintainer: the Kubernetes API is the configuration); implemented 2026-12-30, on no deployed cluster yet · **Date:** 2026-12-30 · **Amends:**
[ADR-0046](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md) decision 3 (where the
namespace map is written),
[ADR-0054](0054-which-policies-a-namespace-may-name.md) decision 2 (where the sources are written),
[ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md) (where a namespace's caps and a pool's
timeout are written) · **Overlaps:** [ADR-0059](0059-which-pools-members-become-nodes.md) (Proposed; open
question 1)

## Context

Adding a team edits up to five keys of `mediatore.yaml` and restarts the broker for everyone:
`sandboxes.namespaces`, `policy.namespaces`, `policy.sources`, `watcher.x509pop_pools` and
`sandboxes.pools`. All five say something about one namespace, and all are read once, at start.

Policies and audiences already reach the broker as objects, without a restart. The team itself is what
remains in a file. The Kubernetes API is this system's configuration interface, and a team belongs there too.

## Decision

1. **One kind, `SandboxNamespace` (`mediatore.io/v1alpha1`), one object per team, cluster-scoped.** Its name
   is the name of the namespace it opens, so there is at most one per namespace, and a `Role` in the team's
   namespace cannot reach it.

   ```yaml
   apiVersion: mediatore.io/v1alpha1
   kind: SandboxNamespace
   metadata: { name: team-a }
   spec:
     groups: ["example-org:team-a"]          # any of, exact; at least one
     issuers: [https://dex.example.com]      # required once the broker trusts two or more
     policySources: []                       # shared policy namespaces, beside team-a itself
     pools:
       - { name: team-a-pool, attestation: x509pop, pendingTimeoutSeconds: 600 }
     maxLivePerSubject: 10
     maxLivePerServiceAccount: 50
   ```

2. **A team's policies are its own namespace's.** The broker reads the signed bundles there and the team may
   name no other. `policySources` adds shared policy namespaces, whole: every policy in one is then the team's
   to name, bounded by the policy's signed groups under `policy.eligibility: enforce`. Unlike
   `policy.sources`, the list adds to the team's own namespace and never replaces it. A name held by two of
   them is ambiguous and refused, as today (`P012`). The object only says where signed bundles are read; it
   cannot widen one.

3. **It is live.** The broker watches the kind and holds one immutable snapshot of all of them, swapped
   whole. A request reads one snapshot from start to finish. Every reader of the five keys reads it: the front
   door, the reconciler, the policy sources, the audience reader, the watcher and the machine cache. The
   bundle watches start and stop with the namespaces the snapshot names.

4. **It fails closed, one team at a time.**
   - Before the first list completes, a claim is `503`, never "no such namespace" and never open.
   - An object that is not valid opens nothing for its own namespace and changes nothing for the others.
   - A namespace with no object cannot be claimed in. The broker's home and its store are refused by name.
   - A pool no object lists gets no node entries and serves no claim.

5. **Taking access away is live too.** Removing a group, a policy source or the object refuses new claims at once. A
   running claim is judged again at its next token request and at the gateway's next ask, as it is today after
   a restart. Ending one immediately is still a revoke. A pool's `attestation` cannot be edited in place,
   since that would change what its running members are trusted by: use a new pool.

6. **Only the platform's reconciler writes it.** An admission policy admits a create, update or delete from
   the usernames in `configWriters` alone, cluster administrators included in the refusal: the rule and the
   list that protect `mediatore-config` ([ADR-0095](0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md)
   decision 5). The broker may read the kind and write its status, nothing else.

7. **The object says whether the team can work.** The broker writes a `Ready` condition with a reason:
   `Invalid`, `IssuerNotTrusted`, `BundlesUnread` (the first list has not completed: a missing `Role`, most
   often). A team that is not ready is visible with `kubectl get sandboxnamespaces`, not from its first failed
   claim.

8. **The broker creates nothing for the team.** Granting itself Roles would need the right to grant.
   `deploy/team` is a kustomize base with a team's object and what it needs beside it: the namespace and the
   broker's Role to read the signed bundles there (with
   [ADR-0120](0120-the-broker-may-create-only-where-the-operator-lets-people-claim.md)'s, once built). The
   pool is the site's own, and has a place in the base. One directory in git is one team.

9. **The five keys go.** `sandboxes.source: objects` reads the kind, and then none of the five may be written:
   both is a start error. `file` is today's behaviour, deprecated: it stays for `dev_mode`, which has no
   cluster, and for one release so that a deployment can move and move back. After that, the keys outside
   `dev_mode` are a start error naming this kind. Choosing `objects` is the last restart onboarding needs.

## What stays in the file

Issuers, trusted keys and `signatures`, the signing and sealing keys, the store, the trust domain, and every
`off | shadow | enforce` switch. They say what the broker trusts and how strict it is, for all teams. As an
object, one write would weaken every team at once. The gateways and `tripwires.segment_hosts` change with a
host, not with a team, and are left for a decision of their own.

## Security analysis

| Threat | STRIDE | Control |
| --- | --- | --- |
| A tenant opens a namespace or adds its own group | E | Cluster-scoped, and admission admits the platform's writers alone (decisions 1 and 6) |
| The admission policy is absent and somebody holding write access uses it | E | RBAC still applies; the same limit as for `mediatore-config` today |
| A team names another team's policy | E | It draws from its own namespace and the sources listed, checked at creation and when served (decisions 2 and 5) |
| The object grants more than was approved | E | It names namespaces; the reach comes from the signed bundles in them |
| A malformed object stops other teams | D | Judged one by one (decision 4) |
| A pool made in a team's namespace is trusted because it exists | S | Only listed pools become nodes (decision 4) |
| A removal is missed while the API server is away | E | Nothing can be created then either; the watch lists again when it returns |

No key, signature or TLS path is added, so the post-quantum posture is unchanged.

## Consequences

- Onboarding is one directory in git and no restart. It still needs a pool, with its addresses, a group at
  the identity provider, and policies whose ceilings Security signs.
- A mistake takes effect at once instead of at the next restart. The status and the log name each change.
- The threat model's namespace map, policy sources and pool list (A-26, A-29, A-38) move to the object.

## What was proven, and what was not

Unit and end-to-end tests, and live in kind (`make kind-e2e-teams`, 2026-12-30): one broker pod, not
restarted, while two teams were onboarded, changed and removed; the same person refused before the object,
admitted after it, and refused again once the group and then the object were gone; a policy signed in the
team's namespace read as it came; one team's mistake leaving the other `Ready`; a write by the broker or by
an unlisted cluster administrator refused.

Not proven live: the refusal of a running claim after its team is removed (a test covers it), a pool's
attestation read from the object, and any of it on a deployed cluster.

## Alternatives considered

- **notaio signs the object.** Stronger: a write that gets past admission would still open nothing. It needs a
  new kind and a release there first. It protects the map better than today; this decision protects it as well
  as today. What a team can reach stays signed either way (open question 1).
- **Reload `mediatore.yaml` live.** No restart, but every onboarding still edits one file for all teams, a
  mistake in it reaches all of them, and it has nowhere to report a status.
- **A label or annotation on the namespace.** Whoever may edit the namespace could open it.
- **Shared policies listed by name.** It would spare a new team its own ceilings. Not taken: each team has
  policies of its own, written for it.
- **One object listing every team.** One bad edit reaches every team, and onboarding is a merge conflict.

## Open questions

1. **Should the object be signed, as ADR-0059 proposes for pools?** *Recommendation:* not first. Onboarding is
   the need, and this depends on no other repository. If accepted, `spec.pools` does what ADR-0059's list does,
   unsigned, and ADR-0059 is rewritten to ask only whether to sign this object.
   (Answered 2026-12-30: read directly.)
2. **May a team have more than one namespace?** *Recommendation:* yes, one object each. Nothing here ties a
   group to a single namespace.
