<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0095: Admission holds what the broker reads back from a sandbox and its entries, and the broker proves it

**Status:** Accepted · **Date:** 2026-12-11 · **Amended:** 2026-12-12 (decision 6) · **Amends:** [ADR-0072](0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md) decision 5, [ADR-0056](0056-the-broker-in-a-namespace-of-its-own.md) decision 4

## Context

The broker takes some of what it reads from the API server as its own earlier decisions:

- an `AgentSandbox`'s status carries the claim record (ADR-0034), and the status admission policy
  (`deploy/base/admission/agentsandbox-status.yaml`) is what keeps that status the broker's when a
  namespace Role hands out `agentsandboxes/*`. The broker proved at start that the subject policy
  reserves its front-door mark (ADR-0072 decision 5), and only when the front-door rule decides
  something; nothing proved the status policy. With its binding absent, the broker started and
  served, and a status written by somebody else was read as a record.
- the finalizer `mediatore.io/sandbox` holds a sandbox until its claim and its SPIRE entry are
  released, and through an operator hold (ADR-0079). The labels `mediatore.io/claim-uid` and
  `mediatore.io/node` are how the store finds a sandbox from a claim and from a node
  (`crates/mediatore-claims/src/kubestore.rs`). The subject policy froze the spec and the
  front-door mark, and left the metadata free on UPDATE to anyone with `patch`, the documented
  tenant role. Without the finalizer a sandbox and its claim go at once, a hold included; without
  the label the store does not find the sandbox, and its release never completes.
- the entries policy (`clusterstaticentry-mediatore.yaml`) claims an entry by its name, its
  managed-by label or a path under `/banlieue/`. An entry for `/mediatore`, the identity every
  guest pins as the broker's, was claimed by none of these. A claim entry without `x509SVIDTTL`
  took the SPIRE server's default; `jwtSVIDTTL` was free. An UPDATE that left the spec alone was
  admitted from anyone, including one that changed the label the broker lists its entries by.
- the ConfigMap `mediatore-agentsandbox-subject-policy` names the broker for four policies
  (ADR-0056 decision 4), and `mediatore-config` holds the broker's configuration. Both are
  guarded only by RBAC in `mediatore-system`.

## Decision

1. **The broker proves the status policy is in force, at start and at each resync.** It asks for
   a server-side dry-run create, in its home namespace, of an `AgentSandbox` carrying the
   annotation `mediatore.io/selfcheck`. The status policy matches that create (a second resource
   rule, `agentsandboxes` `CREATE`) and its second validation refuses a sandbox carrying the
   annotation from anyone, the broker included; a create without it passes that policy untouched,
   and a status write is judged as before. A status write cannot be dry-run without a sandbox to
   write it to, which is why the probe is a create. Only that refusal, naming that policy, is
   proof: admitted, refused by anything else, refused by the policy unable to read its parameter,
   or unanswered, the broker does not start; at a resync it logs the failure as an error
   (`crates/mediatore-claims/src/sandbox.rs`, `KubeSandboxes::status_self_check`; `watch.rs`,
   `resync`).

2. **Both policies on `AgentSandbox` are proven whatever the issuers.** ADR-0072 decision 5 sent
   the front-door probe only where the rule of its decision 4 was in force. The subject policy now
   also holds the broker's metadata (decision 3), which matters with one issuer as with several,
   so the front-door probe and the status probe run at every start outside `dev_mode`, and at
   each resync.

3. **The subject policy holds the broker's finalizer and two labels.** On UPDATE, only the
   broker's username (the parameter's `broker` key) may add or remove the finalizer
   `mediatore.io/sandbox`, or add, change or remove the labels `mediatore.io/claim-uid` and
   `mediatore.io/node`; on CREATE, nobody else may carry those labels. The `brokers` list does not
   lift either rule. Other labels, annotations and finalizers stay the owner's. An administrator
   who must clear the finalizer by hand (a broker that will not come back) removes the binding for
   the time it takes, as for the status policy; the API server's audit log records it.

4. **The entries policy claims `/mediatore`, bounds both TTLs, and keeps the broker's labels.** An
   entry whose `spiffeID` path is `/mediatore` or under it is claimed from anyone and refused (the
   broker's own identity comes from its `ClusterSPIFFEID`, never from an entry, and the spiffeID
   rule admits only the two shapes). A claim entry must carry `x509SVIDTTL` (the broker always
   sets it); a node entry still takes the server's default. `jwtSVIDTTL`, which the broker never
   sets, is at most `4h`. An UPDATE from anyone but the broker is admitted without the sender
   validation only when it leaves both the spec and the labels as they were. The sender
   validation's message is unchanged, so a broker of this release still reads an older policy's
   refusal correctly.

5. **The broker's two ConfigMaps are written by the GitOps reconciler alone.** The platform team
   edits `mediatore-agentsandbox-subject-policy` and `mediatore-config` in git, and only Flux
   applies them. A policy, `deploy/base/admission/configmap-guard.yaml`, admits a create, update
   or delete of either, in the broker's namespace, only from a username listed in the key
   `configWriters` of `mediatore-agentsandbox-subject-policy`; absent or blank, that is Flux's
   reconciler, `system:serviceaccount:flux-system:kustomize-controller`. Every other writer is
   refused: the broker (it only reads them), a namespace admin and a cluster administrator,
   since admission applies to `system:masters` too. The list is read from the stored object, so
   the writers in force decide a change to it. The binding admits when the ConfigMap does not
   exist yet (`parameterNotFoundAction: Allow`): a first install has nothing to guard, and the
   four policies that read it refuse everything until it exists. A hand edit (Flux gone) is made
   by removing the binding for the time it takes, which the audit log records.

   The entries self-check (ADR-0056 decision 5) still notices a `broker` value that names
   another account. A changed `usernamePrefix` or `issuerPrefixes` is not read back by the
   broker, which has nothing of its own to compare it to; the guard is what holds them.

6. **The parameter may pin the class of the broker's entries** (amendment, 2026-12-12). The
   parameter `mediatore-agentsandbox-subject-policy` takes an optional key `className`. Blank or
   absent, as the base ships it, nothing is pinned and the entries policy behaves as before.
   Set, every entry the policy claims must carry exactly that `spec.className`, whoever sends
   it, the broker included, so the broker's entries go to the one controller manager the
   platform team names. An UPDATE that leaves the spec as it was declares nothing and is not
   held to it, so an entry stored before the key was set can still lose a finalizer. There is
   no default: a default the platform does not use would refuse every entry. A value that is
   not the broker's `spire.entries.class_name` refuses every bind, with a message naming both
   classes; the entries self-check does not catch it (its probe is refused either way), the
   broker's binds do, and the key is set in the same commit as `class_name`. The key lives in
   the guarded ConfigMap (decision 5), so only the reconciler changes it. The gateway's
   entries are the platform team's own and are not pinned by it.

## Consequences

- A cluster where either policy on `AgentSandbox` is missing, unbound or cannot read its
  parameter no longer has a broker that serves. Upgrading the broker before the policies is
  refused at start, with the file to apply named in the error; apply
  `deploy/base/admission/agentsandbox-status.yaml` and `agentsandbox-subject.yaml` from this
  release first. A deployment that relied on the subject policy not being proven (one issuer,
  no subject policy applied) must now apply it.
- Every `AgentSandbox` create is now evaluated by the status policy too (one CEL test on an
  annotation). With the parameter ConfigMap absent both policies already refused every create.
- A tenant, and an administrator who does not remove the binding first, can no longer remove the
  finalizer or relabel a sandbox; deleting the sandbox remains the way to release it.
- An entry for `/mediatore` cannot be created through the API server by anyone; one that exists
  from before cannot be updated. A platform team that declared claim-shaped entries by hand
  without a TTL is refused.
- The RBAC of the broker is unchanged: the probes are creates it may already make, as dry runs.
- A cluster where Flux does not apply the broker's manifests (a hand `kubectl apply`, Argo CD,
  another reconciler) lists its applier's username in `configWriters` before applying the guard,
  or the next apply of either ConfigMap is refused. Every ConfigMap create, update and delete in
  the broker's namespace is now judged by one CEL condition; only the two names are refused.
- With `className` set, an entry of another class is refused at admission, the broker's
  included: an operator who sets the key sets `spire.entries.class_name` to the same value in
  the same commit. Unset, nothing changes.
- The CRD's `ttlSeconds` gains `maximum: 4294967295` (the type's range), so a value the watcher
  could not decode is refused by the API server. This is a correctness fix under ADR-0008, not a
  decision of this record.

## Post-quantum posture

Nothing here adds a key, a TLS configuration, a signature or a token. The probes are dry-run
creates over the broker's existing API client.

## STRIDE

| Threat | Before | After |
|---|---|---|
| Tampering: a status written by a tenant read as the broker's record | held by the status policy, unproven | the broker does not start without it, and says so at each resync |
| Tampering / DoS: a tenant removing the finalizer during a hold, or the claim-uid label | admitted | refused by the subject policy |
| Spoofing: an entry for `/mediatore` declared by a platform team | admitted by this policy (RBAC alone) | refused |
| Elevation: an SVID living the server default because the entry named no TTL | admitted | refused for a claim entry |
| Repudiation / hiding: relabelling a broker entry out of the broker's listing | admitted | refused from anyone but the broker |
| Elevation: an entry of the broker's shape sent to another controller manager's class | admitted | refused once `className` is set (decision 6) |
| Tampering: editing the parameter ConfigMap (another broker, a wider prefix) or the broker's configuration | RBAC alone | refused from anyone but the listed reconciler (decision 5); a changed `broker` also stops the entries self-check |
