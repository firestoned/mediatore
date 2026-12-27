<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Issuers and audiences

Two questions, answered by two kinds of configuration. An **issuer** answers *who is this person?* An **audience**
answers *what may a sandbox reach on their behalf, and with what credential?* The code is `crates/mediatore-entra`
(issuers: validation, sessions, Entra), `crates/mediatore-sts` (mediatore's own token service),
`crates/mediatore-openbao` (the client both depend on for keys) and `crates/mediatore/src/config.rs` (the
configuration and its cross-field rules). The guides [Issuers](../guides/issuers.md) and
[The Entra path](../guides/the-entra-path.md) cover setting them up.

## Issuers: who is this person

`IssuerConfig` (`mediatore-entra/src/lib.rs`) describes one trusted issuer:

| Field | Meaning |
| --- | --- |
| `url` | the `iss` value, byte for byte |
| `backend` | `sts` (mediatore signs its own tokens; the issuer is only for login) or `entra-obo` (Entra On-Behalf-Of) |
| `client_id` | mediatore's client at this issuer, and the required `aud` |
| `subject_claim` | the claim carrying the person's id: `oid` for Entra, `preferred_username` for Dex |
| `subject_qualifier` | a claim, by its dotted path, put in front of the `subject_claim` value with a `/`: `federated_claims.connector_id` at Dex makes the id `github/octocat`. A token without it, or with one that is empty or holds a `/`, is refused. `mediatore login` asks a Dex for the `federated:id` scope that carries it (more details [here](../adr/0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md)) |
| `single_account_system` | `true` states that the issuer serves one upstream account system, so a name in `subject_claim` is unique as it is. An issuer keyed on a name (`preferred_username`, `name`, `nickname`, `given_name`) sets exactly one of this and `subject_qualifier`, or it does not start |
| `authorized_parties` | the clients, besides `client_id`, that a login token may have been issued to. The check runs by default: a token's `azp`, when present, must be `client_id` or listed, and a token with more than one audience must carry one; absent or `[]`, only tokens issued to `client_id` are logins. A Dex cross-client token (`trustedPeers`) and an Entra access token obtained by another client (the Azure CLI, an agent) name that client in `azp`: list it (more details [here](../adr/0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md), decision 20) |
| `allow_any_authorized_party` | `true` states that this issuer's `azp` is not read: any client's token whose `aud` names `client_id` is a login. A warning at start says so; refused beside `authorized_parties`. `false` counts as absent |
| `required_groups`, `required_group`, `allow_any_authenticated` | the login gate, exactly one of the three: a list of groups of which the token must carry at least one (exact, case-sensitive; `required_group: X` is `[X]`), or `allow_any_authenticated: true` for no group gate, written down. An issuer with none, or more than one, does not start (more details [here](../adr/0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md)) |
| `groups_claim` | the claim that carries groups when it is not `groups` or `roles` |
| `session` | present when a claim from this issuer must delegate a refresh token (more details [here](../adr/0013-dex-session-delegation.md)); `client_secret_file` for a token endpoint that wants one |
| `entra` | present for `entra-obo`: the broker's own credential for the exchange (a key file, an OpenBao transit key, or a federated service-account token) |
| `ca_file` | the CA that signs this issuer's certificate, for an issuer on a private PKI; discovery, the JWKS and token requests then trust exactly it |
| `subject_prefix` | what the STS puts in front of this issuer's subject id in `sub`, such as `dex:` (1 to 31 of `a-z`, `0-9`, `.`, `_`, `-`, the first a letter or digit, then one `:`). Optional with one issuer: `sub` is then the bare id. With two or more issuers under an `sts`, every issuer needs one and no two may be equal, or the broker does not start (more details [here](../adr/0071-sub-qualified-by-issuer-when-the-broker-trusts-several.md)) |

**One person, one `sub`.** A subject id is unique only inside the issuer that gave it: `octocat` at one issuer and
`octocat` at another are two people. Inside the broker a person is always the pair of issuer and id (the claim's
owner check compares both). In a token the STS mints, a resource server usually reads `sub` alone, so with several
issuers `sub` is `<subject_prefix><id>` (`dex:octocat`, `google:octocat@example.com`) and `upstream_iss` still carries
the issuer's URL. The prefix of a `sub` is everything up to and including the first `:`. `SubjectPrefixes`
(`mediatore-sts/src/lib.rs`) checks the set at start and again when the STS is built, and the STS refuses to mint for
an issuer without a prefix once any issuer has one. The same prefix qualifies each element of the token's `groups` (more details [here](../adr/0073-groups-qualified-by-issuer-when-the-broker-trusts-several.md)), from the same lookup, so a token never carries a qualified `sub` beside bare groups; the broker's own gates
and the namespace map compare the groups as the issuer spells them.

**Validating a bearer** (`POST /v1/claims`): the issuer is known, the audience is mediatore's client, the signature
verifies through the issuer's JWKS (cached for five minutes), the token is not expired, the subject claim is present,
and the **group gate** passes (a token carrying one of `required_groups`, or `allow_any_authenticated: true`). Where a person may then create a sandbox is the namespace map, `sandboxes.namespaces`, checked on the same groups and read only from a token of an issuer the entry lists ([Configuration](configuration.md)). Failures are `IdpError` variants (`UnknownIssuer`, `Invalid`, `Forbidden`, and for a session `SessionRevoked`,
`Upstream` and `Credential`).

**A session.** For an issuer with a `session`, the caller delegates its refresh token with the claim. The broker seals
it and, **before every token issue**, refreshes it upstream and validates the ID token that comes back the same way,
including the group gate, so a person removed from the group loses the claim's tokens at the next issue. An upstream
that refuses the refresh (`invalid_grant`, or Entra's `interaction_required` and `consent_required`) is a
**revocation**, not an outage: the claim is released. An upstream that is down is a `503` and revokes nothing. Since
ADR-0099 the check comes before every backend, `secret` and `delegated` included; for those two a check that passed
stands for 60 seconds per claim (`Limiter::session_checked_recently`), a failure for nothing, so an upstream revocation
reaches them within the proxy's hold time plus 60 seconds. A `secret` audience states `sessionless: allow | refuse`
for the claims of an issuer with no session, which nothing re-checks.

**Entra.** For `entra-obo` the broker exchanges the caller's access token On-Behalf-Of at claim creation and keeps the
Entra session, then refreshes it for the audience's resource before each issue. It authenticates to Entra with a signed
client assertion (`assertion.rs`), whose key is a file, an OpenBao transit key (signing without holding the key), or a
federated service-account token.

## Audiences: what a sandbox may reach

`AudienceConfig` (`config.rs`) is one downstream service a claim may ask for. `via` says where its credential comes
from, and `inject` says where it is placed:

| `via` | The credential is |
| --- | --- |
| `sts` | a token mediatore mints, an RFC 8693 token with the person as `sub` (qualified by the issuer's `subject_prefix` when one is set) and the claim identity in `act` |
| `entra-obo` | an Entra token for the audience's resource, from the claim's Entra session |
| `secret` | an operator-held credential read from a mounted file at start (more details [here](../adr/0032-operator-held-credentials-as-an-audience-backend.md)); not a person's |
| `delegated` | the **person's own** credential, delegated with the claim and sealed per audience |
| `none` | nothing: the workload reaches the host through the proxy with no credential; the route, rules and CA still apply |

The remaining fields describe the route the egress proxy and the gateway enforce:

| Field | Meaning |
| --- | --- |
| `egress` | the host and port the audience is reached at (an `Endpoint`); exactly one per audience that is gateway-placed |
| `rules` | `{ method, path }` entries: what the workload may ask of the audience. Empty admits every method and path; once any rule exists, a request outside them is refused |
| `max_ttl` | the longest a token or placed credential lives (default 900 seconds; at most 300 for a gateway-placed one) |
| `ca_file` | a PEM the proxy trusts for this audience's host instead of the public roots |
| `header`, `extra_headers` | the request header a delegated credential goes in (default `authorization`), and headers sent beside it |
| `secret_file`, `secret_header`, `secret_extra_headers` | the same, for `via: secret` |
| `refresh` | how the broker renews a delegated bearer from its refresh token; absent, the claim cannot outlast the bearer |
| `credential` | `bearer` (default) or `basic` (a user name and secret, joined `user:secret`, placed as `Authorization: Basic`) |
| `inject` | `proxy` (default) or `gateway` |
| `allow_long_lived_on_vm` | `true` lets a `via: secret` or `via: delegated` audience be placed by the proxy, where the credential itself (not a short token) reaches the pool VM. Required there, refused anywhere else; absent is `false` (more details [here](../adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md)) |
| `traps_body` | `match` (default) or `skip`: whether the egress proxy looks for tripwire bait in the request bodies of this audience's routes (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)). `skip` is for an audience whose bodies carry the agent's own conversation, a model API: an agent that read a bait file and quoted it to its model is discovering, not using. Under `skip` the headers, the path and the query are still matched. It reaches the proxy as `traps_body` on each route of `GET /v1/me` and changes nothing under `policy.traps: off`. For audiences defined in this file. Under `audience_definitions.mode: bundles` the mark is the `SandboxAudience`'s own `traps.body`, signed by notaio (v0.12.0 and later), and the shadow comparison compares the two as `traps_body` |
| `namespaces` | optional: a map from a namespace to its `rules` (a grant). Absent, the audience is usable from every namespace; present, only from the namespaces listed, and the top-level `rules` is the ceiling every grant must sit inside ([Multi-tenant authorization](../guides/multi-tenant-authorization.md#6-which-audiences-a-namespace-may-use)) |

**Path rules are segment-wise globs.** A segment is exactly `*` (one segment), exactly `**` (zero or more), or a literal
compared for equality. `*.git` is therefore a literal segment, not a pattern: the rule that admits
`/org/repo.git/info/refs` is `/*/*/info/refs`. The query string is not part of the path the rules see.

### Where the credential is placed

| `inject` | Who puts the credential on the request | The pool VM holds it |
| --- | --- | --- |
| `proxy` | the egress proxy on the claimed VM swaps its phantom token for a token it fetched from the broker (`POST /v1/token`) | the proxy process does, outside the jail: an STS token for at most `max_ttl`; for `via: secret` and `via: delegated` the credential itself, good after the claim ends, so the audience says `allow_long_lived_on_vm: true` |
| `gateway` | the gateway's authorizer fetches it from the broker for each claim and the inject Envoy writes it into the request | **never** |

See [The egress proxy](egress-proxy.md) and [The gateway](gateway.md). A `delegated` audience that is `credential:
basic` is **always** gateway-placed, because a password must never reach a pool VM; the configuration refuses a `basic`
audience that is not `via: delegated`, `inject: gateway`, header `authorization` and without a `refresh`.

The configuration refuses, at start, an audience that cannot be served safely: `inject: gateway` without `gateways`
and `gateway_inject_port`, without `egress` and `rules`, with an IP-literal host (the upstream's certificate is
verified by name), with a `max_ttl` above 300, or with no credential to place. A misspelt `inject` or a field the
audience does not know is an error, never a silent default (`deny_unknown_fields`).

### A registry is an audience too

The host of a gateway-placed audience counts as a registry the pool reaches (`Config::placed_registries`,
`reachable_registries`). A claim whose image is on it must name that audience and delegate a credential for it, and its
pull is placed at the gateway (more details [here](../adr/0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)); see [The guest](guest.md).

## The STS and OpenBao

`mediatore-sts` is mediatore as a token service, used when the upstream cannot delegate (Dex with GitHub, in a
homelab) and optionally for internal services that validate JWTs against a JWKS (`/.well-known/jwks.json`). Its signing
key is a PEM file (`sts.signing_key_file`); a signer over an OpenBao transit key is planned, not built.

`mediatore-openbao` is the one client for OpenBao. The broker logs in at the Kubernetes auth method (at the mount
`auth_mount` names, one per cluster on this platform) with its projected service-account token, keeps the OpenBao
token with its lease, exchanges it again before the lease ends or at once on a `403`, and makes one transit call at a
time (`encrypt`, `decrypt`, `sign`). The transit sealer and the Entra assertion signer are its two callers; neither
holds a key, only that leased capability to use one.

## Rules this part keeps

- The group gate is checked at claim creation **and** at every refresh, and an issuer must state one (`allow_any_authenticated: true` is a statement).
- An upstream refusal releases the claim; an upstream outage does not.
- A credential a person delegated is never placed on a pool VM when its audience is gateway-placed, and a `basic` one
  always is.
- Misconfiguration is refused at start, not served.

## Read next

Why it is built this way: the [decision records](../adr/0001-record-architecture-decisions.md). Threat model TB-5 (to the issuer) and TB-10 (OpenBao). Guide: [Issuers](../guides/issuers.md).
