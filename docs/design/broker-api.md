<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Broker API

The broker's HTTP surface, in `crates/mediatore-api/src/lib.rs`. It is two routers served on two listeners, and
which one a caller reaches decides how it proves who it is.

| Router | Listener (reference deployment) | The caller is proven by | Callers |
| --- | --- | --- | --- |
| `user_router` | `listen.user`, port 8080, plain HTTP behind the ingress | an upstream **bearer token** | people and their tools, and programmatic requesters |
| `sandbox_router` | `listen.sandbox`, port 8443, SPIFFE mutual TLS | the **peer's SPIFFE ID**, taken from the verified client certificate | pool VMs, claimed VMs, and the gateways |

The user listener carries no TLS of its own: the ingress ends TLS and forwards plain HTTP, so a claim body is
plaintext for one hop on the cluster network. That is an accepted risk (threat model R-32). The sandbox listener
never sits behind a TLS-ending proxy: it is exposed as a TLS passthrough so the client certificate survives.

## Routes

The user routes are also described as an OpenAPI document, generated from the code: see
[the user API](../api/index.md).

**User API** (`user_router`)

| Route | Does |
| --- | --- |
| `GET /healthz` | liveness |
| `GET /.well-known/jwks.json` | the STS's public keys, when the STS backend is configured |
| `POST /v1/claims` | request a sandbox (below) |
| `GET /v1/claims/{name}` | the sandbox's status, mirrored from its `AgentSandbox`; only its subject may read it, in a namespace the caller's groups admit (`?namespace=`). Every sandbox the caller may not see answers the same `404 not_found`, detail `no such sandbox`, byte for byte: a namespace their groups do not admit, a name with no sandbox, and another subject's sandbox ([ADR-0116](../adr/0116-a-sandbox-the-caller-may-not-see-is-answered-as-one-that-does-not-exist.md); it was `403` before), so the answer does not say whether a name is taken. The broker logs another subject's attempt as one `warn` line |
| `DELETE /v1/claims/{name}` | delete the `AgentSandbox` (`?namespace=`, the `404` as for `GET`); the reconciler's finalizer does the rest |
| `GET /v1/claims/{name}/logs` | the workload's output, for a sandbox created with `workload.logs: true` (more details [here](../adr/0045-a-sandbox-workloads-output-streamed-to-its-owner.md)): NDJSON, a header, the records and gaps in sequence (a record marked `partial` is a piece of a line that continues in the next record of its stream), an end line; a follower is sent a batch when it is stored, and reads at least every two seconds; `?follow=`, `?since=`, `?tail=`, `?namespace=` as for `GET`; the same subject and namespace checks; `501` unless the broker's `logs.enabled` |

**Sandbox API** (`sandbox_router`)

| Route | Called by | Does |
| --- | --- | --- |
| `GET /healthz` | anyone on the listener | liveness |
| `POST /v1/nodes` | a pool VM | register the node: how it attested and its DMI UUID, and `username_hash_len: 24`, the width of the sandbox usernames the guest creates ([ADR-0101](../adr/0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md); absent from an older guest, whose claims then select the 12-hex name; any other value is `400 invalid_username_hash_len`), and `proxy_user: true`, that the guest runs the egress proxy as a user of its own ([ADR-0110](../adr/0110-the-egress-proxy-runs-as-a-user-of-its-own-and-the-claim-entry-selects-it.md); the node's claim entries then select that `sp-` user; absent from an older guest, whose entries select the sandbox user; `true` without `username_hash_len: 24` is `400 invalid_proxy_user`). A TPM node sends the top-level `ek_hash`; an x509pop node sends `attestation: {kind: x509pop, issuer_cn, subject_cn}`. The broker derives the node key from it and answers `403` unless the peer is `banlieue/node/<that key>`; an unknown kind or field, or an `x509pop` attestation beside a non-empty `ek_hash`, is `400 invalid_attestation`, and neither given is `400 invalid_ek_hash`. The first record under a node key stands: the same key under another DMI UUID is `409 duplicate_ek`, and under another agent ID (a key first registered under the other attestor) `409 node_identity_conflict`, with nothing changed and the line `node registration refused: the key is registered under another agent ID` in the broker's log (`NodeRecord::registration_conflict`, `crates/mediatore-store/src/lib.rs`, the one rule of both stores). An operator clears it by deleting the `SandboxNode` named by the key, once no live claim is bound to it |
| `GET /v1/me` | the guest, as the node | the claim bound to that node: workload, routes, gateways, registry credential, and `sandbox_user`, the sandbox user at the width the node registered with, which the guest creates after checking it is the subject's (ADR-0101), and `proxy_user`, the `sp-` user the claim entry selects on a node that declared it, which the guest runs the egress proxy as after the same check (ADR-0110; absent, the entry selects the sandbox user and the proxy runs as it). The guest writes the routes to files for the egress proxy, which then needs no route of its own to read them. The guest lists the route fields it enforces in `Mediatore-Route-Fields` (today `key_exchange`); a `hybrid-only` route is withheld from a request that does not list it ([ADR-0088](../adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md)). A guest with trust keys also lists `policy_bundle` there, and is sent the claim's signed policy bundle as notaio published it, to verify itself ([ADR-0119](../adr/0119-the-guest-verifies-the-signed-policy-bundle-before-it-serves-a-claim.md)) |
| `POST /v1/me/report` | the guest | what the VM found: the image digest, the ruleset's hash, the host table |
| `POST /v1/me/exit` | the guest | the workload ended under its restart policy; the broker releases the claim. For a claim a tripwire ended it writes nothing and deletes nothing (`204`), and outside `dev_mode` the `AgentSandbox` is deleted only after the record is read again and found untripped (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)) |
| `POST /v1/me/logs` | the guest, as the node | a batch of the workload's redacted output for a claim that opted in (more details [here](../adr/0045-a-sandbox-workloads-output-streamed-to-its-owner.md)): `204`, or `400` (malformed, or the claim did not opt in), `413`, `429` with `Retry-After: 1`, `501` unless `logs.enabled`; a node with no live claim is `204` and the batch dropped, except that a claim a tripwire ended is still taken from the node it was bound to for 60 s after the trip was recorded (`LOGS_AFTER_A_TRIP`) |
| `POST /v1/me/trip` | the guest, as the node | the use of a tripwire on the VM (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)): `501` under `policy.traps: off`; `403` for a peer that is not a registered node; `400 invalid_trip` for a body off in any part, nothing recorded; `429 too_many_trips` with `Retry-After: 1` past two reports a second per claim; `204`. Each new event is one `trip reported` audit line and an entry of the sandbox's `status.tripwires`; under `enforce` the first that ends the claim writes `tripped` on the record and releases the claim, keeping the `AgentSandbox`. A node with no claim may send `segment` events alone (more details [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)); a `segment` event is an audit line only and is never put on a claim |
| `POST /v1/token` | the egress proxy, as the claim | a token for one audience (below) |
| `GET /v1/gateway/claims/{uid}` | a gateway only | what a claim may reach (the allowlist for tunnels) |
| `POST /v1/gateway/claims/{uid}/credential` | a gateway only | the credential for a gateway-placed audience (more details [here](../adr/0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)) |
| `POST /v1/gateway/decisions` | a gateway only | the gateway's tunnel and inject decisions, one `info` line each naming the gateway and the host: `204`, or `400 invalid_decisions` for a batch of the wrong shape, logged not at all (Proposed); also `probes`, at most 64, one `gateway probe` line each, stored nowhere; `429 too_many_batches` with `Retry-After: 1` past 20 batches a second for one gateway identity, nothing of the batch logged or judged (`GATEWAY_BATCHES_PER_SECOND`); the denies of at most 4 batches judged at once (`MAX_JUDGING_BATCHES`), a batch beyond that answered as always and its denies not judged |

The gateway routes answer only a gateway authorizer's identity, `spiffe://<td>/gateway/authorizer/<name>`, one per
gateway (more details [here](../adr/0103-each-gateways-authorizer-has-an-identity-of-its-own.md)); any other peer, the
gateway's listeners, a node or a claim included, is refused, and the shared `spiffe://<td>/gateway/authorizer` of earlier
releases only while `accept_shared_gateway_authorizer` is on. The gateway's name is the identity's: a batch of decisions
whose `gateway` differs is `400 invalid_decisions`, and the batch rate is one bucket per gateway identity. A batch may
also carry `cut`, at most 64 claim UIDs whose established tunnels the gateway's host table now drops (more details
[here](../adr/0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md)); the first such confirmation for a
tripped claim is recorded on it (`tripped.gateway_cut`), the one thing the route stores.

`GET /v1/claims/{name}` also carries `tripped` (the event that ended the claim) and `tripwires` (the latest folded
events, at most 16) when a tripwire recorded anything (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)); `ready` is false once tripped.

### Refusals classified, answers unchanged (more details [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md))

Every route of the sandbox router is listed once, with the one role that calls it honestly (`sandbox_routes`, pinned by a
test that fails when a role gains a call). After a refusal is decided, and without changing a byte of it, the broker
classifies refusals no honest build earns: `identity_shape` at the handshake, `foreign_route` (an admitted identity on a
route of another role), `unknown_route` (the router's fallback, which answers the same empty `404`), `no_record`,
`audience_outside_rendered` on `POST /v1/token`, `claim_never_issued` and `credential_outside_inject` on the gateway
routes, `deny_outside_rendered` from a decisions batch. Each is a folded `warn` line a minute per class and peer; a
claim-scoped class set to `trip` in the `tripwires` section (`foreign_route`, `unknown_route`,
`audience_outside_rendered`; `deny_outside_rendered` records only, being on the authorizer's word) ends its claim after
the answer is sent. See
[Tripwires](../guides/tripwires.md#past-the-jail-the-twelve-classes). Both routers' request span names the
method and the matched route template, never the URI (`request{method route}`).

## Who is the peer

On the sandbox listener `mediatore-tls` verifies the client certificate and attaches a `PeerSpiffeId` request
extension; the handlers read the identity from that and from nothing the client sent. Only a server started with
`dev_mode`, on a plain loopback listener, reads it from the `x-mediatore-peer-spiffe-id` header instead. A route that
needs a claim identity checks the SPIFFE ID's shape (`/banlieue/claim/<uid>`), and a route that needs a node checks
`/banlieue/node/<node key>`. See [Identity and mTLS](identity-and-mtls.md).

## `POST /v1/claims`: what a request goes through

`create_claim` checks in this order, each failure a stable error code and nothing created:

1. **The bearer.** Validated against the configured issuers: signature through the JWKS, expiry, audience, and the
   issuer's authorisation gate (one of `required_groups`, any of; `required_group`, its alias; or an explicit
   `allow_any_authenticated`). See [Issuers and audiences](issuers-and-audiences.md).
2. **The namespace** (`resolve_create`). With a namespace map, the body must name one (`400
   namespace_required`) that the token's groups admit (`403`); with a single namespace every caller past the gate
   claims there. Nothing is parked for a refusal.
3. **`invalid_pool`.** Exactly one of `pool_ref` and `pool_selector` (more details [here](../adr/0044-a-sandbox-selects-its-pool-by-label.md)); neither is never read as "any pool".
   `selection.strategy`, when present, is one of banlieue's `LongestReady`, `MostAvailable` and `Spread` or the body does
   not parse (`422`); absent stays absent on the sandbox and the claim.
4. **`unknown_audience`.** Every audience the body names must be one the broker is configured to serve. Then, still
   before the image is parsed or a session is built, the lifetime: under `policy.audiences: enforce` a `ttl_seconds`
   above the policy's lease is `ttl_exceeds_policy`, and with or without a policy one above `sandboxes.max_ttl_seconds`
   (one day unless configured) is **`ttl_exceeds_maximum`** (`refuse_above_maximum`). The smaller of the two bounds the claim.
5. **`invalid_workload_image`**, then **`registry_not_granted`.** The image must parse, and in an environment with
   gateways its registry must be served by one of the claim's own audiences of `role: registry` (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)); the
   sentence names no other registry.
6. **The session** (`session_for`). An issuer configured with a `session` requires the refresh token in the body
   (`session_required`); any other issuer refuses one (`session_unexpected`); an Entra issuer exchanges the caller's
   token On-Behalf-Of here (`session_refused` when Entra says no, `audience_needs_entra` for an audience Entra alone
   serves).
7. **The delegations** (`delegations_for`). A `delegated` audience needs exactly one delegation with a token
   (`delegation_required`); an audience that is not `delegated` takes none (`delegation_refused`); a `credential:
   basic` secret must be `user:secret` with no control character; a credential the caller says dies before the
   claim's TTL is refused (`delegation_expires_first`); a pending one (the envelope sealed on the caller's machine)
   is not served yet (`501`).
8. **Sealing must be configured** when there is anything to seal; otherwise `501 sealing`, never a plaintext store.
9. **`invalid_ttl`** for a TTL of zero.

Then, outside `dev_mode`, `create_sandbox` creates the `AgentSandbox` with the token's subject (the broker's
`ServiceAccount` is exempt from the subject admission policy for exactly this, so the token validation above is the
control), seals the session and each delegation with the new sandbox's UID, and parks the envelopes. A sealing or
store failure withdraws the resource and fails the request, so nothing half-made is left. The answer is `201` with
the sandbox's name and status. In `dev_mode` the API writes the record itself and a dev binder binds it, with no
cluster resource.

A parked delegation's envelope is given an expiry: the least of the credential's own and the claim's creation plus
its TTL (`parked_expiry`), so a secret is stored no longer than its claim. See [The store and the
sealing](store-and-sealing.md).

## `POST /v1/token`: issuing a credential

`token` finds the claim from the peer's identity (it must be live, and name the audience), applies a per-claim rate
limit (`Limiter`, `rate_limited`), then `issue_token` picks the backend for the audience in this order:

| Order | Backend | Source of the credential |
| --- | --- | --- |
| 1 | `delegated` | the person's own credential, opened from the claim's sealed envelope (more details [here](../adr/0035-a-requesters-own-session-delegated-at-claim-time.md)) |
| 2 | `secret` | an operator-held credential read at start from a mounted file (more details [here](../adr/0032-operator-held-credentials-as-an-audience-backend.md)) |
| 3 | `entra-obo` | the claim's Entra session, refreshed for the audience's resource (more details [here](../adr/0016-entra-on-behalf-of.md)) |
| 4 | `sts` | a token the broker mints itself, with an RFC 8693 `act` claim naming the claim (more details [here](../adr/0003-token-backends.md)) |

For an issuer with a session the refresh runs under a per-claim lock, over the record as it is once the lock is held,
because the previous refresh may have rotated the envelope or released the claim.

An audience that is gateway-placed (`inject: gateway`) is **never** issued here: `POST /v1/token` for it is `403`,
so the pool VM cannot obtain it. The gateway asks the credential route instead, which runs the same per-backend
code and the same gate, then adds the policy admission `/v1/token` does not have (under `policy.egress: enforce` the
claim must name a policy whose verified bundle lists the audience).

## The shared state

`AppState` carries what the handlers need and nothing mutable that is not behind a lock: the validator, the store
(`dyn ClaimStore`), the sealer, the audience maps (`audiences`, `delegated`, `secrets`, `obo_audiences`), the
registries and `reachable_registries`, the `gateways` and inject port, the sandbox front door, the limiter, the
`policy_egress` mode, `tripwires` (the mode of `policy.traps`, the `denied` switches, what each class does, and the bounded
tables behind them: the ids seen, the fold of classified refusals, the trip route's limiter, the decisions route's
limiter and its judging permits), and `dev_mode`. It is built once in `crates/mediatore/src/main.rs` from the
[configuration](configuration.md).

## Rules this part keeps

- A body is checked before anything is created; a failure leaves no resource and no envelope.
- A secret-carrying type prints `[redacted]`; no log line carries a token, a password or a refresh token.
- The gateway routes answer the gateway identity only, and a pool VM cannot read a placed credential.
- A path not implemented is `501`, never a permissive default.

## Read next

Why it is built this way: the [decision records](../adr/0001-record-architecture-decisions.md). Threat model TB-1 (user to API), TB-6 (VM to sandbox API), TB-17
(the gateway places a credential). Guide: [Requesting a sandbox](../guides/requesting-a-sandbox.md).
