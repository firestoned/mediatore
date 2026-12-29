<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0088: A guest declares the route fields it enforces, and a hybrid-only route is withheld from one that does not

**Status:** Accepted, implemented 2026-12-06 (roadmap 19, K-2) · **Date:** 2026-12-06 · **Amended:** 2026-12-29 by [ADR-0119](0119-the-guest-verifies-the-signed-policy-bundle-before-it-serves-a-claim.md) (one more token, `policy_bundle`, sent only by a guest that verifies bundles) · **Amends:** [ADR-0087](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md) decision 4

## Context

[The post-quantum register](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md)
decision 4 gave each audience of the broker's file a setting `key_exchange: hybrid-first | hybrid-only`
and carried it to the guest's egress proxy as `Route.key_exchange` on `GET /v1/me`
(`crates/mediatore-proto/src/lib.rs`, left off the wire when `hybrid-first`). Under `hybrid-only` the
proxy offers X25519MLKEM768 alone to the audience's upstreams and refuses one without ML-KEM
([roadmap 19](https://github.com/firestoned/mediatore/blob/main/.github/community/19-post-quantum-cryptography.md),
register row K-2).

`Route` does not deny unknown fields, on purpose: a broker adds a field and an older guest keeps
working. The price is that a guest image built before ADR-0087 reads a `hybrid-only` route, drops the
field it does not know, and dials the upstream hybrid-first. If that upstream has no ML-KEM the
session is classical, and nobody is told: the operator asked for fail closed and got a silent
downgrade. ADR-0087's consequences wrote this down ("the setting holds only once the pool runs a
guest that reads it"); a pool image lags the broker by design (a gateway or pool image is rolled on
its own schedule), so the window is real.

The broker cannot tell an old guest from a new one by anything the guest sends today: the node SVID
says which VM, not which build, and the attested image is pinned by the pool, not reported.

## Decision

1. **A guest declares the route fields it enforces.** Every `GET /v1/me` a guest sends carries the
   request header `Mediatore-Route-Fields`, a comma-separated list of the `Route` fields whose
   meaning this build enforces and that an older build would ignore. Today the list is one token,
   `key_exchange`. Tokens are trimmed of whitespace and compared exactly; a token the broker does
   not know is ignored, and several header lines are read as one list, so a later field is added
   by appending a token, never by a new header. The list is a constant beside `Route`
   (`ROUTE_FIELDS_HEADER` and `ROUTE_FIELDS_ENFORCED` in `crates/mediatore-proto/src/lib.rs`),
   and the guest's one client of the sandbox API, `SandboxClient` (`crates/mediatore-guest/src/client.rs`),
   adds it to every `GET /v1/me`. That client is the only caller of the route: the guest asks it in
   `wait_for_subject` (`crates/mediatore-guest/src/guest.rs`), writes the routes for the egress proxy
   (`routes.json`), and hands `egress` to the jail's ruleset; neither the proxy nor the jail asks the
   broker for routes itself.

2. **The broker withholds a `hybrid-only` route from a guest that does not declare `key_exchange`.**
   After `GET /v1/me` computes the claim's routes, a request whose `Mediatore-Route-Fields` does not
   list `key_exchange` (absent, empty, or other tokens only) is answered without any route whose
   `key_exchange` is `hybrid-only`, and without those routes' endpoints in `egress` (an endpoint
   another, kept route also reaches stays). `hybrid-first` routes are unchanged for every guest.
   The guest then has no route to that audience: the proxy refuses the workload's request there as
   it refuses any host it has no route for, and the jail is not given the endpoint. That is fail
   closed per audience: the claim runs, its other audiences work, and the one the operator required
   to be post-quantum is unreachable until the pool runs a guest that enforces the field.
   - The broker logs a warning naming the claim UID, the audience and register row K-2, never a
     token: `a hybrid-only route is withheld from a guest that does not declare key_exchange
     (Mediatore-Route-Fields; roadmap 19, register row K-2)`. One line per claim a minute at most,
     through the per-claim token bucket the broker already uses for `POST /v1/token`
     ([the Dex path](0013-dex-session-delegation.md) decision 5, `Limiter`), in an instance of its
     own. A guest asks `GET /v1/me` until its first `200` and not after, so in practice it is one
     line per claim.
   - What the guest was handed is what [the follow rule](0061-a-running-claim-follows-a-new-bundle-only-while-it-is-still-inside-it.md)
     records (`record_rendered`): the narrower set. Its later comparison computes the full set and
     finds the recorded one inside it, so a withheld route never reads as a widening.
   - The trap slice ([the trap catalogue](0080-the-deployments-trap-catalogue-read-by-the-broker-alone-each-claim-handed-a-slice.md)
     decision 4) is computed from the full set, not the handed one: an entry equal to the withheld
     audience's host or port is still left out, so a decoy is never the real upstream, and a claim
     gets the same slice whichever guest asks.

3. **Scope: version skew, not a malicious guest.** The header guards against a broker newer than the
   guest image it serves. It is not an authentication of the guest's build: a guest that sends
   `key_exchange` and then ignores the field could equally ignore any other route field, and it
   controls its own TLS to the upstream whatever the broker sends. That case is the existing control
   of the guest's integrity: the image is ours, built here and attested (TPM or `x509pop`) before
   the node gets an identity, and root on the VM is already outside what the broker can police
   (threat model, TB-6 and TB-7).

4. **Who else reads routes, and why none of them changes.**
   - **The gateway.** `GET /v1/gateway/claims/{uid}` hands it the claim's egress and its
     gateway-placed routes (`InjectRoute`), never a `Route`, and it carries no key exchange. On the
     data plane the gateway tunnels the proxy's TLS to the upstream end to end, so the session
     whose group `key_exchange` governs is the proxy's, which decision 2 covers. The one upstream
     session the gateway makes itself, the inject Envoy's for an `inject: gateway` audience, cannot
     be `hybrid-only`: the broker refuses that at start (ADR-0087 decision 4).
   - **The trap slice** (`crates/mediatore-api/src/trapslice.rs`) reads routes to avoid them and
     makes no connection; it gets the full set (decision 2).
   - **The follow rule's comparison** (`crates/mediatore-api/src/follow.rs`) reads routes to bound a
     claim, not to dial; it is covered by decision 2.
   - **The jail** gets `egress`, narrowed with the routes (decision 2), and the forwarder gets
     `gateways`, which carry no route field.
   - **The CLI and the user API** hand no routes: a claim's status and record carry the rendered
     endpoints and rules (`RenderedRoute`), with no key exchange, and nothing there opens a TLS
     session to an upstream.
   - **The guest's direct pull** (`MEDIATORE_REGISTRY_KEY_EXCHANGE`) is the guest's own setting,
     read by the build that enforces it, never a route field.

## Post-quantum posture

This ADR adds no algorithm, key, certificate or TLS configuration. It closes a path by which
`hybrid-only`, the post-quantum requirement of ADR-0087 decision 4, could be silently dropped: after
it, an audience set `hybrid-only` is reached with X25519MLKEM768 alone or not reached at all, whatever
guest image the pool runs. The classical fallback that remains is the one register row K-2 already
lists for `hybrid-first` endpoints, unchanged. The sandbox leg that carries the header is
X25519MLKEM768 alone (`mediatore_tls::sandbox_provider`), as before.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| A guest image older than ADR-0087 is handed a `hybrid-only` route, ignores the field and reaches the upstream on a classical group, recorded and decrypted later | I | The route is withheld unless the request lists `key_exchange` in `Mediatore-Route-Fields` (`withhold_undeclared`, `crates/mediatore-api/src/lib.rs`); the guest sends it (`SandboxClient`, `crates/mediatore-guest/src/client.rs`). Tests: `me_withholds_a_hybrid_only_route_from_a_guest_that_does_not_declare_key_exchange` (unit), `every_get_v1_me_declares_the_route_fields_this_guest_enforces` (guest), `a_guest_that_does_not_declare_key_exchange_gets_no_route_to_a_hybrid_only_audience` (e2e, `crates/mediatore/tests/e2e_egress.rs`). |
| The withholding goes unnoticed, so an operator reads the audience's failures as the upstream's | R | A `warn` line per claim and audience, naming the claim UID, the audience and K-2, at most one a minute per claim (`Limiter`), never a token. |
| A guest that sends the header and ignores the field anyway | T/I | Out of this control's scope (decision 3): the guest image is ours and attested before it has an identity, and a guest that ignores one route field could ignore every one. TB-6 and TB-7 of the threat model. |
| A peer fills the broker's log by asking `GET /v1/me` without the header in a loop | D | Only a node bound to a claim gets a `200`; the warning is one line a minute per claim through the bounded, pruned per-claim table of `Limiter`. |
| A withheld route turns into a refusal of the whole claim, or the slice moves a decoy onto the withheld upstream | D | Only the `hybrid-only` routes are dropped; every other route, the gateways and the traps are handed as before; the slice is computed from the full set (decision 2). |
| The header used to widen what a guest is handed | E | The header can only add back what decision 2 removes, never a route, endpoint or field the claim's audiences do not give it; the routes are computed by `handed` before it is read. |

## Consequences

- An operator who sets `hybrid-only` on an audience while the pool runs an older guest image sees
  that audience refused inside the sandbox and a warning at the broker naming it, instead of a
  classical session. Rolling the pool to a current image restores it; no broker change is needed.
- A current guest against an older broker sends a header that broker does not read: nothing changes
  for it, and the routes it gets carry no `hybrid-only` an older broker could not set.
- The pattern is the one a later route field with the same risk follows: a token in
  `ROUTE_FIELDS_ENFORCED`, and the broker withholding what depends on it from a guest that does not
  list it. A field whose loss is harmless needs no token.
- `GET /v1/me` is not in the user API's OpenAPI document ([the user API description](0083-the-user-api-described-by-an-openapi-document-generated-from-the-code.md)
  covers the user API alone), so that document does not change.

## Alternatives rejected

- **`deny_unknown_fields` on `Route`.** Rejected: it breaks every older guest on every new field,
  including the harmless ones, and an older guest is already deployed without it.
- **A guest version in the request, compared by the broker.** Rejected: it ties the broker to a
  release table and says nothing about which fields a build enforces; a list of fields is exact and
  needs no table.
- **Refusing the whole `GET /v1/me` (`409`) for an undeclared guest.** Rejected: it ends every
  audience of the claim for one that required more than the guest can give; withholding one route is
  the narrowest fail-closed answer.
- **Downgrading the route to `hybrid-first` for an old guest.** Rejected: that is the silent
  downgrade this ADR removes.
