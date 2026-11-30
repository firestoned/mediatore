<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0082: A registry audience with no credential answers a Bearer challenge anonymously, at the proxy

**Status:** Accepted and implemented 2026-11-29 (the proxy's tests against a fake registry and token host,
`crates/mediatore-guest/src/egress.rs`); proven live on-prem 2026-11-30 (`docs/guides/testing.md`, *ADR-0082: an
anonymous pull from a public mirror*) · **Date:** 2026-11-29

Amends [ADR-0063](0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)
decisions 3 and 5 (what the pull listener does for a registry route that carries no credential)
and [ADR-0043](0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)
decision 3 (a placed registry still answers no challenge; that stays true for a gateway-placed
route, and is changed only for a route with no credential). Builds on
[notaio ADR-0022](https://github.com/firestoned/notaio/blob/main/docs/adr/0022-a-registry-audience-marked-by-role.md) (`role: registry`),
[ADR-0025](0025-phantom-token-egress-proxy.md) decision 3 (the proxy owns `Authorization`),
[ADR-0030](0030-policy-egress-enforced-at-the-gateway.md) (a policy's direct egress) and
[ADR-0076](0076-a-failed-image-pull-is-retried-shown-to-the-owner-and-ends-the-claim-with-a-reason.md)
(a refused pull ends the claim with a reason).

## Context

The operator's requirement, 2026-11-29: every team's sandboxes pull images from the platform's
public mirrors of container registries without any credential, for now. A mirror is an audience
with `role: registry` and no credential (`via: none` in the broker's configuration, `backend:
none` in a `SandboxAudience`), granted by each team's policy.

Live, the same day, on a pool whose gateways were all on 0.5.1: a claim whose image was on such a
mirror was admitted (the broker granted the audience, the authorizer said `allow`, the gateway
returned `200` to the claim's `CONNECT`), and the guest ended it `pull_failed`, `error="refused"`,
three attempts. The gateway log showed the tunnel to the mirror and no tunnel to any other host.

What a person can do by hand, measured the same day with no credential of any kind against that
mirror (the names are placeholders: `mirror.home.example` serves the registry API,
`auth.home.example` is the token host it names):

1. `GET https://mirror.home.example/v2/` answers `401` with `WWW-Authenticate: Bearer
   realm="https://auth.home.example/.../v2/token",service="..."`. The token host is another
   host than the registry.
2. `GET <realm>?service=...&scope=repository:<name>:pull`, with no credential, answers `200` with
   a `token` that stays valid for hours.
3. With `Authorization: Bearer <token>` the manifest index answers `200`, the platform's manifest
   answers `200`, and a layer blob answers `200` (or `206` for a range) from the registry host
   itself: no redirect to a third host.

Without that token nothing answers. The same requests with no `Authorization` header at all
(the ping, the manifest on the registry host, the manifest through the repository path of the
token host's server, and a layer blob) are each `401`. The registry does not serve a header-less
pull; the Bearer token is its own way of admitting an anonymous client, obtained with no
credential, and it identifies nobody.

So an anonymous pull exists, and it takes exactly one extra request, to a host the policy can
name. The guest cannot make it, for two reasons that are both deliberate:

- With gateways, every pull goes through the claim's proxy as a "placed" pull
  (`with_placed_registry`, `crates/mediatore-guest/src/image.rs`): the client holds no
  credential, answers no challenge and follows no redirect, and a `401` is read as "the
  credential the gateway placed" being refused (kind `refused`). That is right for a registry
  that takes a user's credential, where a token fetched in the guest would be a credential on
  the VM. It is wrong for a route that carries none, where there is nothing to protect.
- The proxy owns `Authorization` on every route ([the egress proxy](0025-phantom-token-egress-proxy.md) decision 3): a request that carries an
  `Authorization` the proxy did not place is `401 unknown_credential` and nothing is forwarded.
  So a guest-side token flow could not reach the registry even if the guest ran it.

The result today: for a registry that challenges anonymous pulls, no policy, ceiling or audience
configuration yields a pull. Only a credential placed at the gateway does. The operator's
requirement cannot be met by configuration, and the one failure the operator sees (`refused`)
does not say which host was refused.

## Decision

1. **The scope is a route with no credential.** The behaviour below applies to a route of an
   audience with `role: registry` and no credential (`pull_only`, `credential: none`). It does
   not apply to a gateway-placed route (a `401` there is still the gateway's refusal), a token
   route, or any route the workload can reach. The workload still cannot reach a pull-only route.

2. **No header first; the token is the fallback, and it is the proxy's.** The first request on
   such a route is forwarded as it is, with no `Authorization` header, exactly as a
   `credential: none` route behaves today. A registry that serves it (a `2xx`, or any answer
   but `401`) never causes a token to be fetched, and no realm is contacted. Only when the
   registry answers `401` with a `WWW-Authenticate: Bearer` challenge does the proxy fetch a
   token from the challenge's realm, retry that request once with `Authorization: Bearer
   <token>`, and return the final answer on the pull listener. The puller sees neither the
   challenge nor the token, and the guest's placed client does not change. This keeps the
   behaviour of a registry that needs nothing exactly as it is, and treats the token step as
   what one registry's anonymous mode needs, not as the rule (the registry measured above
   refuses every header-less request; another may not).

   **The proxy remembers what a route needed, per claim.** A route starts unknown. A header-less
   request that is not a `401` marks it open: it keeps sending none. A `401` with a Bearer
   challenge marks it challenged: later requests on it carry the cached token for their scope
   (so a pull of many blobs is not a `401` and a token request each), and when the token
   expires, or the registry answers `401` to it, the proxy fetches again as above. A request
   after the route was marked open that is answered `401` is retried once through the token flow
   too, so a registry that starts asking later is still served.

3. **The realm host must be one of the claim's own routes with no credential.** The realm must
   be `https`, and its host and port must be the endpoint of a route of the same claim that
   carries no credential: the registry's own route, or a route rendered from the policy's direct
   egress. Any other realm is not contacted: the original `401` stands and the proxy logs one
   line naming the realm host and saying it is not in the claim's routes. The realm request is an
   ordinary egress request: the proxy opens it as a `CONNECT` through a gateway under the claim's
   SVID, and the authorizer decides it against the claim's allowlist like any other tunnel, so
   it appears in the gateway decisions with the realm host as its authority. A deployment allows
   a mirror's token host by listing it in the policy's direct egress, which its ceiling bounds.

4. **The realm request is bounded.** `GET` only, no body, no credential header, no redirect
   followed, the bounds of [the image pull through the proxy](0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md) decision 9 (a 10 s connect, a 60 s idle read), a response
   capped at 16 KiB. The query carries only the `service` and `scope` the challenge named. A
   challenge that is not `Bearer`, or has no realm, is not answered. One retry per request: a
   second `401` after the token is final and is the pull's refusal.

5. **The token is the proxy's alone.** It is held in the proxy's memory, keyed by route, service
   and scope, sent only to the host of the route it was issued for, kept for the lesser of the
   registry's `expires_in` and 300 s (60 s when it names none), never written to disk, to a log,
   to the guest or to the workload. It is a `Secret` (its `Debug` prints nothing) and goes with the
   claim's proxy. The proxy is per claim, so nothing is shared between claims.

6. **Nothing else changes on the wire.** The broker, the `Route` type, the bundle and the policy
   schema already carry what this needs (`pull_only`, `credential: none`, and the direct-egress
   routes without an audience). This is a guest and proxy change, released with the next
   mediatore version, with a guest image rebuilt on it. A policy that lets a claim pull from such
   a mirror names the mirror's audience and lists the token host as direct egress; neither names
   a credential.

## Consequences

- A team's pull from a public mirror needs no credential and no delegation: the claim names the
  mirror's audience and passes nothing for it. That is the operator's requirement, met in the
  component that already owns the header and the allowlist.
- A registry that serves a header-less pull is untouched: no token request, no realm host in the
  policy, no change in what the gateway sees. Only a registry that challenges costs the extra
  request, once per scope.
- A mirror whose token host is not in the claim's routes fails the pull as it does today, but the
  proxy's log now names the host, so the fix (a line in the policy's direct egress and ceiling)
  is not a guess.
- The proxy gains a token cache and one realm request per route and scope per claim, inside the
  same pull bounds. Pulls from a gateway-placed registry are unchanged.
- The threat model gains one outbound request: the claim's proxy to a token host, inside the
  claim's own egress, decided by the same authorizer. Spoofing of the realm by a hostile registry
  is bounded by decision 3 (only the claim's own no-credential routes), server-side request forgery by decisions 3
  and 4 (`https`, `GET`, a fixed host set, no redirect), token theft by decision 5 (memory, per
  claim, never given to the guest), and exhaustion by the caps. The token is anonymous and scoped
  to a pull of one repository: the claim is not entitled to anything the token adds.

## Alternatives rejected

- **The guest runs the flow.** The proxy owns `Authorization` and would refuse the token, and
  the token would live in a root process outside the jail, against [the person registry credential](0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)'s reasoning. It would
  need the proxy's refusal relaxed for the puller, which weakens the one rule that keeps a
  credential off the workload's requests.
- **A platform-held service credential (`backend: secret`) placed at the gateway.** It works
  today without a code change, and it is the interim if a pull is needed before this ships. It
  is a credential to create, scope and rotate, which the requirement says not to need.
- **The token host as a registry audience.** A registry audience's rules are `GET` or `HEAD` on
  a path under `/v2/` only (notaio L037), and a token endpoint's path is not under it.
- **A mirror inside the platform that serves anonymous pulls without a challenge.** Out of scope:
  it is an infrastructure change, and the public mirrors stay the source.
- **Always take a token for a route with no credential.** It would add a realm request and a
  header to registries that need neither, and would make the token step the rule on the strength
  of one registry's behaviour. The header-less request goes first.
- **Baking images into the VM image.** A claim names any image; this would limit it to a list.

## What must be proven

- **Hermetic, in the proxy's tests, against a fake registry:** a registry that serves header-less
  (no token request, no realm contact, the route marked open); a registry that challenges (the
  header-less request first, then one realm request, then the retry, then the cached token on
  later requests); a registry that starts challenging after the route was open;
  a challenge answered once and the request retried; a realm on a host that is not a route of the claim (not contacted, one log
  line); a realm over plain HTTP; a second `401` after the token; a `Basic` challenge; a challenge
  with no realm; an oversize or non-JSON realm answer; a redirect from the realm (not followed);
  the token absent from every log line and from what the puller receives; a gateway-placed route
  still answering no challenge.
- **End to end (`crates/mediatore/tests/e2e_dev.rs`, the test kit's fake registry):** a claim
  whose image is on a credential-less registry audience pulls through the pull listener and runs.
- **Live, on-prem:** a claim on a pool with gateways pulls an image from a public mirror with no
  `--delegate`, and the gateway decisions show the tunnel to the token host. The result goes
  under "Live proofs on the homelab" in `docs/guides/testing.md`.
- **The threat-model pass and the CALM update** (`.claude/rules/threat-modeling.md`) before this
  counts as implemented.
