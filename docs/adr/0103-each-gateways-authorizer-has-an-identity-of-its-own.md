<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0103: Each gateway's authorizer has an identity of its own

**Status:** Accepted · **Date:** 2026-12-11, accepted 2026-12-12 · **Amends:** [ADR-0053](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) (one authorizer ID for every gateway)

Accepted by the maintainer on 2026-12-12; the questions at the end are answered there, and
the decision below is the one those answers give, as built.

## Context

[ADR-0053](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) gave the gateway's
authorizer its own SPIFFE ID, `spiffe://<td>/gateway/authorizer`, distinct from the
listeners' `spiffe://<td>/gateway`. Every gateway VM's authorizer carries that same ID: one
`ClusterStaticEntry` per gateway, all with the same `spiffeID` and a different `parentID`
(`deploy/gateway/clusterstaticentries.yaml`). The broker admits a peer on the gateway routes
by comparing it with that one ID (`require_gateway_authorizer`,
`crates/mediatore-api/src/lib.rs`), and the credential route
(`POST /v1/gateway/claims/{uid}/credential`) checks the claim and the audience, not which
gateway asks.

So the authorizer of any one gateway can read every live claim's allowlist and obtain every
gateway-placed credential, whichever gateway the claim's tunnels use. Decision batches
(`POST /v1/gateway/decisions`) take the gateway's name from the body and share one rate
bucket per peer ID, so one gateway's batches are indistinguishable from another's and can
use up the bucket for all of them. Withdrawing one gateway (R-49 in the threat model) is not
an operation of its own, because its identity is everyone's.

## Decision

1. **One authorizer ID per gateway:** `spiffe://<td>/gateway/authorizer/<name>`, where
   `<name>` is the gateway's name, an RFC 1123 label (`gateway_name_ok`,
   `crates/mediatore-proto`). Each gateway's `ClusterStaticEntry` names its own, and the
   entry's object name is `<name>-authorizer`: the admission policy
   (`deploy/base/admission/clusterstaticentry-gateway.yaml`) requires the two to agree, and
   since a cluster-scoped object's name is unique, no two entries can hold one gateway's
   name. The broker admits a peer on the gateway routes when its ID is exactly
   `spiffe://<td>/gateway/authorizer/` and one label (`Naming::gateway_authorizer_name`,
   `crates/mediatore-spire/src/lib.rs`: a prefix and a checked label, never a bare prefix
   match). The shared ID, `spiffe://<td>/gateway/authorizer`, is admitted at the handshake
   and on the routes only while `accept_shared_gateway_authorizer` is on, with a `warn` line
   naming the route on every ask, as `accept_plain_gateway_identity` did for ADR-0053; the
   admission policy no longer admits a new entry of that shape.
2. **The gateway's name comes from the certificate, never the body.** A decision batch
   whose `gateway` differs from the peer's `<name>` is refused whole (`400
   invalid_decisions`); the audit lines, the probes' lines and a confirmed cut
   ([ADR-0102](0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md))
   carry the certificate's name. Under the shared ID (the switch on) the body's name is
   used, as before. The authorizer takes its name from its own SVID: given a `--name` that
   differs, it does not start; given none, it reports under the SVID's label; holding only
   the shared ID, it falls back to ADR-0062's derivation with a `warn`. It asks the agent
   for an SVID under `/gateway/authorizer/` with one label first and the shared one
   second, and refuses two of the first kind as ambiguous (`connect_ranked`,
   `crates/mediatore-tls/src/material.rs`). Each batch carries the name of the SVID it is
   sent with, so an entry moved while the authorizer runs is followed at the next rotation.
3. **One report bucket per gateway**, keyed by the peer's ID (a SHA-256 of it), so one
   gateway cannot use up another's: `GATEWAY_BATCHES_PER_SECOND` (20) applies to each
   identity. The table is bounded by the identities that can complete a handshake.
4. **Detection now, binding later.** The credential route records which gateway asked
   (`gateway=<name>` on the line it already writes, and on the allowlist route's `debug`
   line). Binding a credential request to the gateway the claim's tunnel arrived on is left
   to a later ADR (question 2 below).

## Consequences

- Code execution as one gateway's authorizer still reads any claim's allowlist and asks for
  any gateway-placed credential (decision 4 defers the binding), but is named in every line
  it causes, and that gateway is withdrawn alone by deleting its entry.
- An existing install moves in four steps, in this order, each reversible until the last
  (`docs/guides/deploying.md`, "Moving the authorizers to an identity per gateway"):
  turn `accept_shared_gateway_authorizer` on in the broker's configuration and roll the
  broker; boot the gateways on an image whose authorizer takes either ID; replace each
  entry's `spiffeID` with its own (`kubectl apply` of the edited file, the object names
  unchanged); once no `warn` line names the shared ID for an hour (the SVID TTL), turn the
  switch off. A broker upgraded without the switch refuses the old gateways' asks, every
  tunnel is refused, and the fix is the switch, not a rollback.
- `deploy/gateway/clusterstaticentries.yaml`, `Naming` in `crates/mediatore-spire`, the
  gateway routes' check, the decision batch's check and its limiter, the authorizer's SVID
  selection and its report name, and the entry admission policy change; a threat-model pass
  (TB-13, TB-17, R-49) when it lands.

## Post-quantum posture

No new key exchange or algorithm: the authorizer's SVIDs are SPIRE's as before (register
row S-4), on the same mutual TLS. The limiter's key is a SHA-256 of the peer's ID, a digest
and no secret.

## Questions for the maintainer, answered (2026-12-12)

1. *`/gateway/authorizer/<name>`, or the name derived from the SPIRE agent (`parentID`)?*
   **`/gateway/authorizer/<name>`, with the name pinned to the entry's object name.** The
   broker never sees an entry's parent, only the SVID, and whoever may write entries can
   already mint any ID, so deriving the name from the agent binds nothing more at the
   broker and turns a readable name into a hash. What the derived name was meant to stop,
   one entry claiming another gateway's name, the admission policy stops instead: the ID's
   label must be the object's own name less `-authorizer`, and object names are unique.
2. *Bind credentials to the gateway carrying the claim's tunnel, here?* **No, left to a
   later ADR.** The binding the question describes rests on the authorizer reporting which
   claims it carries, which is the word of the very identity it is meant to constrain: a
   compromised authorizer would report the claim and be answered. A binding that holds needs
   the claim's own word (the forwarder naming its gateway to the broker), a write on every
   failover, and is a larger change to the forwarder's failover (ADR-0028 decision 7).
   Detection (decision 4) and withdrawal (decision 1) are what this ADR gives.
3. *How long does the transition switch stay, and is it on by default?* **Off by default
   from the first release that carries per-gateway IDs, and removed two minor releases
   later.** The shared ID is the state this ADR exists to end, so an install has to choose
   it on purpose; the switch is the migration path, and the deploying guide orders the
   steps. The broker says at start, at `warn`, that the switch is on, and every ask under
   the shared ID is a `warn` line, so the end of the migration is visible.
