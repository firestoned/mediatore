<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0114: Operators reach the PKI as named people with a second factor, an audit record and a register of the non-human IDs

**Status:** Proposed · **Date:** 2026-12-21

Builds on [a trust anchor that outlives the server's CA](0031-a-trust-anchor-that-outlives-the-servers-ca.md)
(the root lives in OpenBao and the operator rotates it), [OpenBao signs every x509pop node certificate](0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md)
decision 5 (revoking a host is an OpenBao operation the operator performs) and
[the post-quantum register](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md).
Changes no identity, token shape, SPIFFE ID or storage contract of the broker. It adds nodes and
relationships to the PKI model (`docs/architecture/calm/pki.calm.json`) and states what a deployment must
provide around OpenBao and SPIRE.

## Context

Every ADR so far models the machines: a provider's ten-minute ServiceAccount token, a one-use OpenBao token,
a 24-hour SPIRE CA, a 15-minute SVID. The people who run the platform are one actor,
`pki-platform-operator`, drawn with three relationships ("creates mounts and roots", "disables a provider's
entity", "runs `spire-server agent evict`") and no account of how that person authenticates, what is recorded
of what they do, or what happens to their access when they move on.

That is the weakest part of the model, because the operator holds the most. Whoever can write a policy or
enable a mount in OpenBao can sign for the trust domain; whoever can regenerate the root token can do the
same without an account at all. An enterprise logical access standard, the kind a bank or any regulated
operator applies to its infrastructure, asks the same five things of every such person and every non-human
ID that stands in for one:

1. a privileged human ID is a named person's own, separate from their everyday ID, with a second factor;
2. its use is recorded (who, when, why, what), and the record outlives the machine that produced it;
3. a credential that can sign for everything (a root token, recovery keys) has no single holder and a
   recorded custody;
4. every non-human ID has an accountable owner, a known place of use, a bounded authenticator lifetime and a
   review cadence;
5. access ends when the person's role does, and is reviewed on a schedule.

The model answers none of them, and neither do the threat model's operator rows beyond "the operator's audit
device" (R-7's revisit). This ADR makes the platform's position explicit and drawable, so a deployment can
be checked against its own standard. It does not name any enterprise's standard, group names, hosts or tools:
those belong to the deployment that applies it.

What mediatore controls here is narrow. OpenBao's auth methods, audit devices and policies, the identity
provider's second factor and the custody ceremony are the deployment's. mediatore's part is to state the
baseline, draw it, never hold an operator credential, and keep the model honest about which parts are not
its own.

## Decision

### 1. The operator is a set of named people, each with a privileged ID of their own

No shared operator login, and no operator path that is a password alone. A person reaches OpenBao and the
SPIRE server through an authentication the deployment's identity provider backs with a second factor
(OpenBao's OIDC or JWT method, or a directory method with login MFA enforced in OpenBao). The ID used is a
privileged ID separate from the person's everyday one. mediatore holds no operator credential and its
tooling (`mediatore revoke provider`, the dev scripts) runs under the caller's own login.

The CALM model gains the node `pki-operator-auth` (the operator's login and second factor) and the
relationships that put it between the operator and OpenBao.

### 2. A credential that signs for everything has no single holder

The root token is revoked once an operator login works, and is regenerated only by a threshold of recovery
key holders, each custody recorded and dual-held where it is on paper. Recovery keys are split among named
custodians, never kept in a tool's state directory on a workstation. Where the seal is auto-unseal, the
recovery keys are what remains of the Shamir shares and are held the same way.

The model gains the data asset `pki-key-recovery` (recovery key shares and the regenerated root token), held
by custodians, never by one person.

### 3. The record of what an operator did outlives the node that wrote it

OpenBao's audit devices write to a sink that is not a node's own journal: a log service the deployment
retains and protects against the operators it records. Every login, every signing, every policy and mount
change is recorded under the person's identity. An alert fires on a `sign-intermediate` (spire mount) or an
`x509pop/sign/node` call outside an expected window or from a caller that is not the SPIRE server or a
provider. The threat model's R-7 revisit ("the operator's audit device, on") becomes a required control, not
an optional one.

The model gains the node `pki-audit-sink` and the relationship from OpenBao to it.

### 4. Every non-human ID is in a register, with an owner and a lifetime

The non-human IDs of the PKI are the provider ServiceAccounts, the broker's, SPIRE server's and notaio's
OpenBao roles and logins, the KV audience credentials, and any AppRole a deployment uses in place of
Kubernetes auth. For each the deployment keeps: an owner (a person or team, never a tool), where it is used,
the date of the last change of its authenticator, an expiry or maximum lifetime, and a review date. The
authenticator has a bound: a secret-id or token that cannot expire is not allowed; one that must be long
lived (a static audience credential in KV) has a rotation period and an owner who rotates it.

The CALM assets carry this as metadata: `owner`, `max-lifetime` and `review`. They are the register's
schema; the register's rows are the deployment's.

### 5. Operator sessions are short, and access ends with the role

An operator's OpenBao token has a TTL and a maximum TTL of a working day at most. Revoking a person removes
their identity at the provider and their group mapping at OpenBao, which ends their access without a
mediatore change. Membership of the operator groups and the OpenBao roles and policies they map to are
reviewed on a cadence the deployment sets (six months for privileged access is a sound default), and the
review is kept.

### 6. Posture on a person's session at the broker (recorded, not decided here)

A person's bearer and the refresh material a delegated claim seals are bounded by the identity provider's
own lifetimes (ADR-0013, ADR-0035). The deployment must set an absolute lifetime and an idle limit on refresh
tokens there. Whether the broker should also refuse a bearer that does not show a second factor
(an `amr` or `acr` claim) is a separate decision with code, tests and a configuration key; it gets its own ADR.

## Post-quantum posture

No new cryptographic algorithm, key, certificate or signed artefact of ours. The operator's login and the
audit leg are the deployment's. The operator-to-OpenBao leg is the existing OpenBao leg (register row K-4: a
client we do not control, hybrid first). The audit sink's transport, once chosen, is a new far end that is not
ours: if it can only be classical it is a row in roadmap 19's register, added in the commit that names the
sink (open question 3).

## Alternatives considered

- **Leave it to each deployment's runbook.** Rejected: the model would keep drawing the machines and omit the
  people who can undo them, and a reviewer could not tell what baseline the design assumes.
- **Put operator authentication inside mediatore.** Rejected: it would make the broker a second identity
  provider for the one actor it must not be able to impersonate (ADR-0031 keeps the root out of its reach),
  and OpenBao already has the auth methods.
- **Name a standard and its clause numbers here.** Rejected: the standard is the deployment's, may be
  internal to it, and changes; the five properties above are stable.

## Consequences

**Positive**
- The PKI model shows who can act on it and how, and what is recorded.
- A deployment can map the five properties to its own standard without reading code.
- The register's schema is in the model, so a gap in an owner or a lifetime is visible.

**Negative**
- Nothing in this repository enforces any of it: a deployment can ignore it. The check is review against this
  ADR and the threat model, not a test. The model marks these nodes `deployment-owned` to say so.
- One more actor-facing node set to keep in step with the deployment's real login method.

## Open questions

1. Whether `mediatore revoke provider` should write an audit line the sink can correlate with OpenBao's
   (the caller's identity from their kubeconfig), instead of only printing the evict commands.
2. Whether the model should carry OpenBao's seal type (Shamir, KMIP or other) as a property of the node.
3. The audit sink's transport and its register row, once a deployment names one.

## Model and threat model

- `docs/architecture/calm/pki.calm.json`: nodes `pki-operator-auth`, `pki-audit-sink`, `pki-key-recovery`,
  `pki-token-operator`; relationships `pki-rel-operator-auth`, `pki-rel-operatorauth-openbao`,
  `pki-rel-operatorauth-spire`, `pki-rel-openbao-audit`, `pki-rel-operator-recovery`; flow
  `pki-flow-operator-access`; `owner`, `max-lifetime` and `review` on each non-human asset.
- Threat model: the full pass (`rules/threat-modeling.md`) is owed when a deployment implements this, and
  covers the operator rows, R-7 and TB-4. It is not done by this ADR, which is Proposed, and the model's new
  nodes say `deployment-owned` rather than claim a control that does not exist in `crates/` or `deploy/`.
