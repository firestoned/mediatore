<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0089: The key exchange notaio signs is read from audience and policy bundles

**Status:** Accepted, implemented 2026-12-06 (roadmap 19, K-2) · **Date:** 2026-12-06 · **Amends:** [ADR-0087](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md) decision 4, [ADR-0061](0061-a-running-claim-follows-a-new-bundle-only-while-it-is-still-inside-it.md) decision 3

## Context

[The post-quantum register](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md)
decision 4 gave each audience of the broker's file a setting `key_exchange: hybrid-first | hybrid-only`
and carried it to the guest's egress proxy as `Route.key_exchange`. Two places where an upstream is
named by a signed notaio bundle could not carry it, because notaio's schema had no such field, and
were fixed at `hybrid-first` in the code:

- an audience from a signed audience bundle (`policy.audience_definitions.mode: bundles`,
  [the audience bundles](0055-audiences-from-signed-sandboxaudience-bundles.md)), in
  `AudienceView::key_exchange` (`crates/mediatore-api/src/audiences.rs`);
- a policy bundle's direct egress entry ([policy egress at the gateway](0030-policy-egress-enforced-at-the-gateway.md)),
  in `handed` (`crates/mediatore-api/src/lib.rs`).

notaio v0.15.0 ([its ADR-0034](https://github.com/firestoned/notaio/blob/v0.15.0/docs/adr/0034-a-signed-key-exchange-setting-for-the-upstreams-a-bundle-names.md))
signs the setting: `keyExchange: hybrid-only` on a `SandboxAudience` (published under
`audience-bundle/v3`) and on a `SandboxPolicy` egress entry (published under bundle schema v5).
Absent means `hybrid-first`, and a bundle that does not use it keeps the bytes, schema and version it
has today.

Moving the pin is not enough on its own, and is dangerous on its own: notaio's v0.15.0 verifier
accepts `audience-bundle/v3` and bundle v5, while the broker's code above would read the verified
definition and drop the field, dialling a signed `hybrid-only` upstream with a classical fallback.
That is the fail-open notaio's ADR-0034 put the setting inside the content to prevent. The pin and
the reading land together.

## Decision

1. **notaio v0.15.0, read in full.** `sandboxpolicy-bundle` and `sandboxpolicy-types` move to the
   v0.15.0 tag, with kind's release-manifest pins (`NOTAIO_VERSION` and both SHA-256s from the
   release's `checksums.sha256`). The broker reads `audience-bundle/v3` and bundle v5 through the
   same verifier, trust and floor as before; nothing about admission changes but the field.

2. **An audience bundle's `keyExchange` is the audience's key exchange.** `CatalogView`
   (`crates/mediatore-api/src/audiences.rs`) records the audiences whose signed definition is
   `hybrid-only`, and `AudienceView::key_exchange` answers from it under `bundles` as it answers from
   the file under `config` and `shadow`. Every route the audience gets carries it, a registry
   audience's pull-only routes included, so the guest's puller follows it through the proxy as it
   does for a file audience.

3. **`hybrid-only` with gateway placement is inadmissible.** The gateway's Envoy, not the egress
   proxy, originates that audience's upstream TLS and keeps a classical fallback, which is why the
   file refuses the pair at start (ADR-0087 decision 4). A bundle cannot be refused at start, so
   `audience_of` (`crates/mediatore-claims/src/audience.rs`) refuses it on read as
   `Inadmissible::NotBuilt`, as it refuses a `caRef` with gateway placement: the definition is not
   taken and one held before is withdrawn ([the audience bundles](0055-audiences-from-signed-sandboxaudience-bundles.md)
   decision 4), with a warning naming the audience. The audience is unavailable rather than reached
   classically.

4. **A policy egress entry's `keyExchange` is its direct route's.** `direct_egress`
   (`crates/mediatore-claims/src/policy.rs`) reports, beside the endpoints it serves, those an entry
   signs `hybrid-only`. When two entries name one endpoint, `hybrid-only` wins: the stricter reading
   of what the author wrote. `handed` gives that endpoint's direct route `key_exchange: hybrid-only`.
   An entry naming an endpoint one of the claim's audiences already reaches adds no route
   (ADR-0030), so that endpoint keeps the audience's key exchange: the audience's definition says
   how its upstream is reached (notaio's ADR-0034 decision 2).
   The gateways' list of direct egress is unchanged: the gateway tunnels the proxy's TLS end to end,
   so the session the setting governs is the proxy's (ADR-0088 decision 4).

5. **ADR-0088 holds unchanged.** A `hybrid-only` route from either source is withheld, with its
   endpoint, from a guest whose `GET /v1/me` does not list `key_exchange` in
   `Mediatore-Route-Fields`, by the same `withhold_undeclared`.

6. **The follow rule reads the key exchange.** A running claim renders its routes once, so a policy
   whose newer version tightens an upstream to `hybrid-only` would leave the running guest on
   `hybrid-first` until the claim ends. `RenderedRoute` (`crates/mediatore-proto/src/lib.rs`) records
   the route's `key_exchange` (written only when `hybrid-only`; a record without it reads
   `hybrid-first`, which is what a guest was handed from any bundle before this ADR), and
   [the follow rule](0061-a-running-claim-follows-a-new-bundle-only-while-it-is-still-inside-it.md)'s
   rendered leg (`within`, `crates/mediatore-claims/src/follow.rs`) counts a rendered `hybrid-first`
   route against a current `hybrid-only` one as `rendered_wider`. A rendered `hybrid-only` route
   against a current `hybrid-first` one is inside: the guest is stricter than required.

7. **The shadow comparison names it.** Under `policy.audience_definitions.mode: shadow` the
   comparison of the file's definition with the bundle's (ADR-0055 decision 8) gains
   `key_exchange`, so a bundle that disagrees with the file is logged before the switch to
   `bundles`.

## Scope

An audience bundle that changes alone does not re-check running claims: ADR-0061 follows the
policy bundle, and a newer audience definition reaches a claim at its next claim, as every other
change to an audience definition does today: threat-model R-112. A policy bundle's direct egress
and a policy whose version moves with its audiences are followed (decision 6).

## Post-quantum posture

This ADR adds no algorithm, key, certificate or TLS configuration, and no cryptographic dependency:
notaio's crates verify signatures through the providers they already use (ADR-0085). It closes the
last two paths of register row K-2 where an upstream named by a signed bundle could not be required
post-quantum: after it, a `hybrid-only` the author signed is reached with X25519MLKEM768 alone or
not at all. The classical fallback that remains is a `hybrid-first` upstream's, as K-2 lists, and
the inject Envoy's, which decision 3 keeps out of reach of `hybrid-only`.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| A signed `hybrid-only` dropped by the broker, the upstream reached on a classical group, recorded and decrypted later | I | Read from the verified definition (`CatalogView`, decision 2) and egress entry (`direct_egress`, decision 4); the pin never moves without it (decision 1) |
| `hybrid-only` stripped from a bundle in transit, or the bundle relabelled to an older schema | T | notaio's: the field is inside the content digest and both signatures, and the schema must match the content (its ADR-0034 decisions 5, 6); the broker verifies before it reads |
| An audience signed `hybrid-only` with gateway placement served with the inject Envoy's classical fallback | I | Inadmissible, withdrawn, logged (`audience_of`, decision 3) |
| A running claim keeps dialling `hybrid-first` after its policy tightens an upstream | I | The follow rule refuses it under `policy.follow: enforce` and logs it under `shadow` (decision 6) |
| An older guest drops the field | I | ADR-0088: the route is withheld (decision 5) |
| The setting changed outside the signed bundle | E | Only the verified bundle carries it; nothing a ConfigMap or the broker's file says for a bundle audience changes it |

## Consequences

- Rollout order is notaio's ADR-0034 decision 10: every broker reading a policy or audience runs this
  release before an author writes `hybrid-only` there. An older broker refuses `audience-bundle/v3`
  and bundle v5 at verification, so the audience or policy is unavailable at that broker, never
  classical. The pool runs a guest that declares `key_exchange` (ADR-0088, v0.5.8 and later), or the
  route is withheld.
- A claim rendered before this release by a file audience set `hybrid-only` (ADR-0087), bound to a
  policy under `policy.follow: enforce`, whose bundle version then moves, reads its rendered route as
  `hybrid-first` and is refused `policy_changed`: fail closed, and the next claim renders it again.
- The struct literals of `AudienceDefinition` and `EgressRule` in tests gain `key_exchange`.
- Register row K-2 no longer lists the bundle audience and the direct egress entry as unsettable.

## Alternatives rejected

- **Bump the pin now, read the field later.** Rejected: between the two the broker accepts signed
  `hybrid-only` and dials classically (Context).
- **Serve a `hybrid-only` gateway-placed audience through the proxy instead.** Rejected: placement
  is where the credential lives ([ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)); moving it silently changes who holds the credential.
- **Downgrade a `hybrid-only` gateway-placed audience to `hybrid-first` with a warning.** Rejected:
  the silent downgrade the setting exists to prevent, with a log line.
- **Leave the follow rule blind to the field.** Rejected: a tightened policy would take effect only
  as running claims expire, while the guest kept a classical fallback the current bundle forbids.
