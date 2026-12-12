<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0004: SPIFFE identity scheme and sandbox username derivation

**Status:** Implemented · **Date:** 2026-09-26 · **Implemented:** 2026-09-26 (roadmap 00:
`mediatore_spire::Naming`, `mediatore_proto::Subject::sandbox_username`) · **Amended:**
2026-11-03 by [ADR-0028](0028-egress-gateway-envoy-with-spiffe-identity.md) decision 4
(a fifth identity, the egress gateway's `spiffe://<td>/gateway`); 2026-11-09 by
[ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md) (the node register is a
`SandboxNode` resource, not a table); 2026-11-19 by
[ADR-0053](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) (a sixth
identity, `spiffe://<td>/gateway/authorizer`, so `/gateway` is no longer a leaf); 2026-12-04 by
[ADR-0086](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md)
(the operator's collector identity, pinned by the broker); 2026-12-12 by
[ADR-0101](0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md) (the username
carries 24 hex characters, 96 bits)

## Context

Every component in the sandbox trust chain needs a stable, verifiable name, and three of
them (the broker, the in-guest agent, the SPIRE selector) must independently derive the
same Linux username for a subject. Both are one-way doors: the trust domain is baked into
every SVID, and the username scheme is baked into registration entries, `useradd` calls
and nftables rules on running VMs. The runbook's open decisions #1 and #2 required an ADR
before building; the dev-mode loop now implements both, so the decision is recorded here.

Constraints:

- Linux usernames are at most 32 characters, `[a-z_][a-z0-9_-]*`.
- Entra's `sub` is pairwise (per-app) and opaque; its `oid` is the stable subject key.
  Dex with GitHub (`useLoginAsID: true`) puts the stable key in `preferred_username`.
- A username must not collide across issuers even when two issuers know the same login.

## Decision

**Trust domain.** One per environment, org-scoped and stable, never a hostname
(e.g. `sandbox.home.example` in the homelab). It is configuration (`trust_domain`),
not code.

**SPIFFE ID paths**, implemented in `mediatore-spire::Naming`:

| ID | Held by | Created by |
| --- | --- | --- |
| `spiffe://<td>/spire/agent/tpm/<ek-hash>` | the SPIRE agent on the VM | TPM node attestation |
| `spiffe://<td>/banlieue/node/<ek-hash>` | the in-guest agent (root) | broker, on seeing a new tpm agent |
| `spiffe://<td>/banlieue/claim/<claim-uid>` | the jailed workload | broker, on claim Bound |
| `spiffe://<td>/mediatore` | broker pods | ClusterSPIFFEID (k8s PSAT) |

The agent ID is the parent of both workload entries on a node. The `<ek-hash>` is the
SHA-256 of the endorsement public key, computed identically by the SPIRE TPM attestor
plugin and by `mediatore-guest`.

*Amended 2026-11-03 by [the egress gateway](0028-egress-gateway-envoy-with-spiffe-identity.md)
decision 4:* the table gains `spiffe://<td>/gateway`, held by the egress gateway VMs
(exactly that id, nothing under it; `Naming::gateway_id` in
`crates/mediatore-spire/src/lib.rs`), declared by the operator as `ClusterStaticEntry`
objects under each gateway VM's own TPM agent, never by the broker.

*Amended 2026-11-19 by
[the authorizer identity](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) decision 1:* the
table gains `spiffe://<td>/gateway/authorizer`, held by `mediatore gateway` as its client
identity to the broker (`Naming::gateway_authorizer_id`, `is_gateway_authorizer`), declared the
same way; the two gateway IDs are each matched exactly and neither predicate accepts the other,
so "nothing under it" now reads "nothing under it but the authorizer's".

*Amended 2026-12-04 by
[the telemetry export](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md)
decision 5:* the trust domain may hold one more identity, the OpenTelemetry collector's, which the
operator declares with a `ClusterSPIFFEID` of its own (suggested `spiffe://<td>/telemetry/collector`)
and names in the broker's `telemetry.collector_spiffe_id`. mediatore never issues it. The broker pins
it as the only server it exports to, and refuses at start an ID of another trust domain or one of
the identities above (`/mediatore`, `/gateway`, anything under `/gateway/`, `/banlieue/` or
`/spire/`), so no holder of an identity the broker already trusts can read the stream
(`check_collector_id` in `crates/mediatore-telemetry/src/lib.rs`).

**Username derivation**, implemented in `mediatore-proto::Subject::sandbox_username`:
`sb-` followed by the first 12 lowercase hex characters (24 since
[ADR-0101](0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md)) of
`sha256(issuer || "|" || subject.id)`, where `subject.id` is `oid` on Entra and
`preferred_username` (the GitHub login) on Dex. The human-readable name (UPN or login)
goes in GECOS, never in the username. 15 characters total, always a valid username,
issuer-scoped so `octocat` at two issuers yields two users.

## Consequences

- The broker, the guest agent and the SPIRE `unix:user` selector agree by construction:
  all three call the same function in `mediatore-proto`.
- 48 bits of hash suffix makes accidental collision negligible at sandbox scale; a
  malicious collision requires controlling the issuer string, which the VAP issuer
  allowlist prevents.
- Changing the trust domain or the derivation later invalidates every registration entry
  and every provisioned user; both would be a new major version and a drained pool.
- Node SPIFFE IDs carry no provider name; the broker's `nodes` table records the
  provider for audit instead (runbook, Provider variants). (Amended 2026-11-09 by
  [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md): the register is a `SandboxNode` resource, and the provider is its
  `spec.provider`; `crates/mediatore-claims/src/kubestore.rs`.)
