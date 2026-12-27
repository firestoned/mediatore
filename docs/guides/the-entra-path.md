<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The Entra path

> **Experimental, not supported.** The Entra On-Behalf-Of path is not implemented to a
> supported standard and has not been tested against a real tenant: its code runs only against
> the test kit's fake issuer playing Entra (`crates/mediatore/tests/e2e_entra.rs`). Do not deploy
> it; threat model §8 R-2 is the authoritative note.

At work the issuer is Entra ID and the downstream APIs want Entra tokens. mediatore gets
them On-Behalf-Of the user (more details [here](../adr/0016-entra-on-behalf-of.md)): the access
token a caller presents to `POST /v1/claims` is exchanged once for a refresh token issued
to mediatore for that user, that session is sealed into the sandbox's session Secret like
a Dex session (more details [here](../adr/0013-dex-session-delegation.md)), and every `POST /v1/token`
refreshes it for the audience's resource before anything is handed out. This page is the
operator's side: the app registration, the broker's credential, the configuration, and
the proof against a tenant.

## What Entra needs to know about mediatore

One app registration for the broker. On it:

- **Expose an API** with a delegated scope (`sandbox.access`, say) and set
  `accessTokenAcceptedVersion` to `2`, so the tokens callers present carry `aud` equal to
  the application (client) id. That id is `issuers[].client_id`: the required `aud` of a
  login and the client mediatore authenticates as.
- **API permissions**: a delegated permission on every downstream API the audiences name
  (`api://trading-data/.default` for an audience `api://trading-data`), with admin
  consent, so the exchange needs no user interaction.
- **Known client applications** or pre-authorised clients: the Azure CLI, an
  orchestrating agent, whatever obtains the user's token for mediatore (the paths A, B
  and C of [running workloads](running-workloads.md)). Each of them other than
  mediatore's own client is also listed in `issuers[].authorized_parties` by its
  application id: the broker refuses a token whose `azp` is neither `client_id` nor listed.
- **Groups or app roles in the token**, if `required_group` is set: the gate reads
  `groups` and `roles` from the login and from every token Entra mints for mediatore.
- **A credential**, one of the three below.

The caller's token must be an access token for mediatore, never an ID token: Entra
refuses to exchange one. `az account get-access-token --scope <client id>/.default` is
the simplest way for a person to get one.

## The broker's credential

mediatore authenticates at the token endpoint with a client assertion: a JWT it signs
with `PS256`, naming the registered certificate by `x5t#S256`, addressed to the token
endpoint and good for five minutes. Where the signature comes from is the choice under
`issuers[].entra`, exactly one of:

```yaml
issuers:
  - url: https://login.microsoftonline.com/<tenant>/v2.0
    backend: entra-obo
    client_id: <broker app id>
    subject_claim: oid
    required_group: <group object id>
    entra:
      certificate_file: /etc/mediatore-entra/cert.pem   # the certificate on the app
      key_file: /etc/mediatore-entra/key.pem            # its RSA key, from a Secret
```

**A key file** (above): an RSA-2048 or larger private key in PKCS#8 or PKCS#1 PEM, the
homelab shape. `openssl req -x509 -newkey rsa:3072 -nodes -keyout key.pem -out cert.pem
-subj /CN=mediatore -days 365` makes both; upload `cert.pem` under the app's
*Certificates & secrets*.

**OpenBao transit**: the key lives in the transit engine and never enters the broker,
the work shape, with the same Kubernetes login as the [transit sealer](the-store.md):

```yaml
    entra:
      certificate_file: /etc/mediatore-entra/cert.pem
      transit:
        url: https://openbao.home.example:8200
        ca_file: /etc/mediatore-openbao/ca.pem
        key: mediatore-entra        # bao write -f transit/keys/mediatore-entra type=rsa-3072
        role: mediatore
```

The broker's policy needs `update` on `transit/sign/mediatore-entra`. The certificate
has to be the key's: `bao write transit/keys/mediatore-entra/csr csr=@template.pem`
signs a request without releasing the key, and any CA (or the request signed by the
same key as a self-signed certificate, where the CA allows it) turns it into the file to
register and to name in `certificate_file`.

**A federated credential**: no key anywhere. On AKS, or any cluster whose OIDC issuer
Entra can reach, add a federated credential on the app naming the cluster's issuer, the
subject `system:serviceaccount:mediatore-system:mediatore` and the audience
`api://AzureADTokenExchange`, project a token with that audience into the pod, and point
at it:

```yaml
    entra:
      token_file: /var/run/secrets/entra/token
```

Whatever the shape, the broker exercises it at startup: a probe assertion is signed and
verified against the certificate (or the token file is read), so a key that is not the
registered certificate's, a wrong transit role or key, or an unreadable file stops the
process, not the first claim. `key_file` and `transit` need `certificate_file`;
`token_file` refuses one. `transit.url` must be `https` outside `dev_mode`.

## Audiences

```yaml
audiences:
  - { name: api://trading-data, via: entra-obo, egress: ["api.trading.example:443"] }
  - { name: grafana.home.example, via: sts, max_ttl: 900, egress: ["grafana.home.example:443"] }
  - { name: api.example.com, via: none, egress: ["api.example.com:443"], rules: [{ method: GET, path: "/repos/**" }] }
  - name: anthropic
    via: secret
    allow_long_lived_on_vm: true    # the key itself reaches the pool VM (ADR-0098)
    secret_file: /etc/mediatore-audience-secrets/anthropic
    secret_header: x-api-key
    max_ttl: 900
    egress: ["api.anthropic.com:443"]
    rules:
      - { method: POST, path: "/v1/messages" }
      - { method: POST, path: "/v1/messages/count_tokens" }
```

`via: none` is an audience reached without a credential (more details [here](../adr/0025-phantom-token-egress-proxy.md)): the proxy drops the phantom and forwards bare, `POST /v1/token` refuses it,
and `egress`, `rules` and `ca_file` apply as for any other. Its `max_ttl` still enters the
shadow comparison with a policy bundle (`P002`), so keep it at or below the bundle
audience's `ttlSeconds`.

`via: secret` is an operator-held credential (more details [here](../adr/0032-operator-held-credentials-as-an-audience-backend.md)):
the broker reads `secret_file` once at start (a Secret mounted read-only, as the STS key
is; missing or empty refuses the start) and hands it to the proxy from `POST /v1/token`
with the header it goes in. `secret_header` defaults to `authorization`, a bearer; a name
such as `x-api-key` sends the bare value, and the proxy then recognises the phantom in that
header too, so a tool reading `ANTHROPIC_API_KEY` works unchanged. `secret_extra_headers`
(`{ name, value }`) travel beside it, for an API that wants a beta or version header with
the credential. `max_ttl` is how long a proxy keeps its copy before asking again, so a
rotated Secret (edit it, restart the broker) is everywhere within that bound. The upstream
sees one key for every subject; who acted is in the broker's log, so use a key the upstream
lets you scope and cap, and keep the `rules` to the calls the agent needs. Placed by the
proxy (`inject: proxy`, the default), the key itself is on the pool VM for as long as a claim
holds it, and stays good until you rotate it, so the audience says `allow_long_lived_on_vm: true`
or the broker does not start; `inject: gateway` keeps it off the VM (more details
[here](../adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md)).
The same holds for `via: delegated` below.

For an issuer with a `session` (or `entra`) block, every issue of a `secret` or `delegated`
credential waits for the session to be refreshed and gated again, as an STS issue does; a check
that passed stands for the claim's next `secret` or `delegated` issue for 60 seconds, a failed
one for nothing. A person disabled at the identity provider therefore stops receiving the
credential within the proxy's hold time (`max_ttl`) plus 60 seconds (more details
[here](../adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md)). An issuer with
neither block re-checks nothing after the claim is made, so when you configure one, each `secret`
audience must say whether its claims may have the credential:

```yaml
  - name: anthropic
    via: secret
    secret_file: /etc/mediatore-audience-secrets/anthropic
    sessionless: refuse   # or allow; required while any issuer has no session
```

`refuse` answers such a claim `403 sessionless_refused` for this audience (its other audiences
are served); `allow` serves it as before. Missing, the broker does not start and names the
audience. Under `policy.audience_definitions.mode: bundles` the bundle-defined `secret`
audiences take `policy.audience_definitions.sessionless` instead, the same two values. A
`delegated` audience needs neither: its own upstream revokes the credential.

`via: delegated` is the requester's own credential for the audience (more details [here](../adr/0035-a-requesters-own-session-delegated-at-claim-time.md)): nothing is
held between claims; the caller sends it with the claim (`mediatore sandbox create
--delegate anthropic=claude-code`, which reads Claude Code's own session; `env:<NAME>` for a
`claude setup-token`; `file:<path>`), the broker seals it with the sandbox's UID into a
Secret of its own beside the issuer's session, and `POST /v1/token` opens it for the proxy
with `header` (default `authorization`, a bearer) and `extra_headers` beside it. A claim
naming such an audience without its delegation is refused (`400 delegation_required`), a
delegation for any other audience too (`400 delegation_refused`), and a credential the
caller says dies before the claim's deadline (`400 delegation_expires_first`): without a
`refresh` block the claim cannot outlast the bearer. `refresh: { token_endpoint, client_id,
scope? }` names where the broker renews it from the delegated refresh token (`https` outside
`dev_mode`; nothing is defaulted, Anthropic's endpoint being undocumented) and is not served
yet. Release, revocation and the credential's expiry delete the envelope. The upstream
sees the requester's own session, so attribution is the upstream's too; the session is for
the requester's own Claude Code in the jail (`examples/claude-code`), which Anthropic's terms
bind it to.

```yaml
audiences:
  - name: anthropic
    via: delegated
    allow_long_lived_on_vm: true    # the session itself reaches the pool VM (ADR-0098)
    max_ttl: 900
    egress: ["api.anthropic.com:443"]
    rules:
      - { method: POST, path: "/v1/messages" }
      - { method: POST, path: "/v1/messages/count_tokens" }
```

`egress` is where the workload reaches the audience's API from the jail (more details [here](../adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md)): the
guest admits those `host:port` pairs for the sandbox uid (directly, or through the
gateways when `gateways` is set) and nothing else; the jail itself reaches only the
egress proxy, which carries the request (more details [here](../adr/0025-phantom-token-egress-proxy.md)).
Without it the audience's tokens can be spent nowhere.

An `entra-obo` audience is the downstream app's id URI (or client id); the token
mediatore hands the workload is Entra's for `<name>/.default`, with the lifetime Entra
gave it (the tenant's token lifetime policy, an hour by default), reported in
`expires_at`. An `sts` audience on a claim from an Entra login works as on the session path:
the session is refreshed for mediatore's own resource, the token Entra returns is
validated like a login, its groups are minted into the STS token. An `entra-obo`
audience needs an Entra issuer in the configuration, and a claim from any other issuer
asking for one is refused with `400 audience_needs_entra`.

## What a claim does

| Moment | Call to Entra | On refusal |
| --- | --- | --- |
| `POST /v1/claims` | On-Behalf-Of exchange of the bearer, `offline_access` plus the first `entra-obo` audience's `/.default` (mediatore's own when the claim names none); the refresh token is sealed and parked under the sandbox UID | `403 session_refused` with Entra's code (`invalid_grant`, `interaction_required`, `consent_required`); no sandbox. Anything else `503 upstream_unavailable` |
| `POST /v1/token` for an `entra-obo` audience | `refresh_token` grant, `offline_access <audience>/.default`; the access token goes to the workload unread, the refresh token is re-sealed | `403 session_revoked`, the claim released at once. An outage `503`, nothing revoked |
| `POST /v1/token` for an `sts` audience | `refresh_token` grant, `offline_access <client_id>/.default`; the token is validated (signature, `aud`, group gate, subject), then the STS mints with its groups | the same, and a login that left the group releases the claim here |

A sandbox created declaratively has no bearer to exchange and therefore no session;
`POST /v1/token` refuses it as it refuses a Dex record without an envelope. The
per-claim rate limit (`token.rate_per_minute`) sits ahead of every call, so a looping
workload cannot turn the broker into a refresh hammer against the tenant.

## Proving it against a tenant

Entra does not run in kind. `crates/mediatore/tests/live_entra.rs` is the live proof,
ignored by default and failing loudly when its fixture is missing:

```sh
MEDIATORE_LIVE_ENTRA_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0 \
MEDIATORE_LIVE_ENTRA_CLIENT_ID=<broker app id> \
MEDIATORE_LIVE_ENTRA_CERTIFICATE_FILE=cert.pem \
MEDIATORE_LIVE_ENTRA_KEY_FILE=key.pem \
MEDIATORE_LIVE_ENTRA_USER_TOKEN=$(az account get-access-token --scope <broker app id>/.default --query accessToken -o tsv) \
MEDIATORE_LIVE_ENTRA_AUDIENCE=api://trading-data \
cargo test -p mediatore --test live_entra -- --ignored --nocapture
```

It validates the user's token, runs the exchange, refreshes for mediatore's own resource
and checks the subject is the same user, refreshes for the audience, and confirms a bogus
refresh token is a refusal rather than an outage. `MEDIATORE_LIVE_ENTRA_TOKEN_FILE` in
place of the certificate and key runs it with a federated credential. Nothing secret is
printed. Until this run is green against a tenant, the threat model lists the Entra path
as proven against the fake issuer only (accepted risk R-2).

The fake issuer the suite runs against (`crates/mediatore-testkit`) speaks the same
protocol and is as strict as Entra where it matters: it refuses an exchange without a
client assertion or with one it has seen before, an assertion that is not an access
token for the client, a scope naming two resources, and it returns a refresh token only
with `offline_access`.
