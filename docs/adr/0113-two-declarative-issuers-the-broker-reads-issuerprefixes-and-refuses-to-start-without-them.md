<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0113: Two declarative issuers: the broker reads issuerPrefixes and refuses to start without them

**Status:** Accepted and implemented (`crates/mediatore-claims/src/sandbox.rs`, `crates/mediatore/src/main.rs`,
`deploy/base/rbac.yaml`, unit-tested) · **Date:** 2026-12-20

Answers [the declarative issuer gate](0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)'s
open question 3 (should the broker read the ConfigMap and refuse to start), which that ADR left to the maintainer, and
replaces the second `warn` of its decision 6. Amends [the store's namespace](0096-the-stores-secrets-in-a-namespace-of-their-own.md)
decision 5: the home namespace gains one read-only grant on the core group, on one named ConfigMap, and still none on
a Secret. Changes no identity, token shape, SPIFFE ID or storage contract.

## Context

An `AgentSandbox` created through the Kubernetes API (the declarative path) is held to who created it by the subject
admission policy (`deploy/base/admission/agentsandbox-subject.yaml`): its validation 1 compares `spec.subject.id`,
with the prefix the API server adds, to the requester's username. Which prefix depends on the issuer the sandbox
names. While `issuerPrefixes` in the ConfigMap `mediatore-agentsandbox-subject-policy` is empty, every sandbox is
checked against the one `usernamePrefix`, whatever issuer it names; once it lists anything, a sandbox naming an issuer
not listed is refused, and each listed issuer is checked against its own prefix.

The broker narrows the issuers a declarative sandbox may name with `sandboxes.declarative_issuers` (ADR-0072
decision 4). With one, `usernamePrefix` is enough. With two or more, an empty `issuerPrefixes` checks every sandbox
against the same prefix, so a user of one issuer can create a sandbox naming the other issuer and a subject id that,
under the shared prefix, spells their own username: the sandbox then runs, and mints, as a subject of an issuer the
creator never logged in through. The broker cannot see this: it is exempt from validation 1 (`isMediatore`), so no dry
run it makes can show what the policy does for anyone else, and until now it did not read the ConfigMap. ADR-0072
decision 6 settled for a start-up `warn`, and its open question 3 named the cost of doing more: a `get` on one named
ConfigMap, and a value that can change after start.

That `warn` is the weakest kind of control: the configuration that makes the declarative path unsafe starts and
serves. The repository's rule is to fail closed.

## Decision

1. **With two or more declarative issuers, the broker reads `issuerPrefixes` before it serves.** When
   `Config::declarative_issuers` resolves to two or more issuers, the start-up reads the ConfigMap
   `mediatore-agentsandbox-subject-policy` in the broker's home namespace (the namespace the admission policies'
   bindings take their parameter from) and parses `issuerPrefixes` exactly as the policy does: every line that is not
   blank counts, each line is split on spaces with empty words dropped. With one declarative issuer or none, nothing is
   read and nothing changes.

2. **It refuses to start unless the list tells the declared issuers apart.** The start fails, naming the issuer or
   the line, when:
   - the ConfigMap or the key is missing, or the API server refuses or does not answer the read;
   - a line is not exactly `<issuer> <prefix>`, an issuer is listed twice, or a prefix equals another or is the start
     of another (the policy's `issuerPrefixesAreSound`; a list that breaks it admits no sandbox, which is safe but is
     also a misconfiguration worth stopping on);
   - an issuer of `sandboxes.declarative_issuers` has no line (the policy would refuse its sandboxes; the operator
     declared it, so the list and the declaration disagree).

   An issuer listed in the ConfigMap but not declared is allowed: the broker's reconciler already refuses a sandbox
   naming it (ADR-0072 decision 4), and the same ConfigMap may serve a cluster wider than one broker's issuers.
   Control: `check_issuer_prefixes` (`crates/mediatore-claims/src/sandbox.rs`), called by `prove_issuer_prefixes`
   (`crates/mediatore/src/main.rs`) after the sandbox admission self-checks. `dev_mode` has no API server and no
   declarative path, and skips it.

3. **The grant is one `get`, on one named ConfigMap, in the home namespace.** A new Role, `mediatore-admission-params`
   in `mediatore-system`, holds `get` on `configmaps` with `resourceNames: [mediatore-agentsandbox-subject-policy]`,
   bound to the broker's ServiceAccount. No `list`, no `watch`, no other ConfigMap, nothing on Secrets. ADR-0096
   decision 5's pin becomes: no Role in the home namespace holds a verb on a Secret, and the only core-group rule there
   is this one. The grant is in the base whatever the issuers, since RBAC cannot follow the broker's configuration;
   the content is not secret (issuer URLs and username prefixes the API server's own configuration already holds).

4. **Checked at start; a later edit is held by the ConfigMap guard.** The read happens once, at start. The value can
   change afterwards, which was open question 3's second objection. Since [admission guards](0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md)
   decision 5, only `configWriters` (Flux by default) may change this ConfigMap, the same principals who deploy the
   broker, and the broker re-reads it on its next start. A re-check on every resync is not added: it would make an edit
   by a legitimate writer stop a running broker, which the start-up refusal already reports on the next rollout.

5. **The start says so.** One `info` line when the check passes, with the declared issuers and the count of lines, and
   the ADR-0072 decision 6 `warn` for two or more listed issuers is removed: the condition it warned about now stops the
   start instead.

## Security analysis (STRIDE)

| Threat | Before | After |
| --- | --- | --- |
| **S**poofing: a user of issuer A creates a sandbox naming issuer B and a subject id that, under the shared prefix, spells their username | Admitted while `issuerPrefixes` is empty; the broker warns at start and serves | The broker does not start with two or more declarative issuers unless each has its own prefix, so the policy checks the sandbox against B's prefix and refuses it |
| **T**ampering: the ConfigMap is edited after start to empty `issuerPrefixes` | Not observed | Only `configWriters` may edit it (ADR-0095 decision 5); the next start refuses the edited value |
| **I**nformation disclosure: the new grant | No core-group verb in the home namespace | `get` on one ConfigMap holding issuer URLs and prefixes; no Secret, no list, no other object |
| **D**enial of service: a broken or missing ConfigMap stops the broker | Starts | Refuses to start with two or more declarative issuers, by design (fail closed); with one or none, unchanged |
| **E**levation: the Role widened later | Pinned | The new Role's rules are pinned by the same unit test as the others (`the_secrets_role_is_namespaced_and_its_rules_are_pinned`) |

Repudiation is unchanged: the start-up line names the issuers checked and the refusal names the issuer or line.

## Post-quantum posture

No key exchange, symmetric algorithm, signature or key is added or changed. The read goes over the broker's existing
Kubernetes client.

## Consequences

- An install with two or more declarative issuers and an empty or incomplete `issuerPrefixes` stops starting on
  upgrade, with an error that names what to add. That install was unsafe on the declarative path; the guides already
  told it to set one pair per issuer (`docs/guides/requesting-a-sandbox.md`).
- The home namespace's RBAC grows by one read-only rule on one object; the RBAC pin and the threat model record it.
- `kubectl apply` of the base before the broker's rollout is enough: the Role is in `deploy/base/rbac.yaml`.

## Alternatives rejected

- **Keep the `warn`.** The configuration it warns about serves; a log line is not a control.
- **A dry run made as someone else.** It needs `impersonate`, a far wider grant than one `get`.
- **Repeat the prefixes in the broker's own configuration.** The broker would check its copy, not the list the API
  server's policy reads, and the two could disagree silently.
- **Re-check at every resync and stop serving on a change.** An edit by a legitimate writer would take a running
  broker down; the start-up check plus the guard covers the same ground without that outage.
