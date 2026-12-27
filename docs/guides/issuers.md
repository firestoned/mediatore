<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Issuers

mediatore trusts whatever OIDC issuers its configuration names, and banlieue's claim
subject policy does the same on its side. Which backend mints a token is a property of
the audience (`sts` or `entra-obo`; `none`, `secret` or `delegated`; more details [here](../adr/0003-token-backends.md), [here](../adr/0025-phantom-token-egress-proxy.md), [here](../adr/0032-operator-held-credentials-as-an-audience-backend.md) and [here](../adr/0035-a-requesters-own-session-delegated-at-claim-time.md)); which
issuer a person logs in at is a property of the issuer block (more details [here](../adr/0017-issuer-profiles.md)). Every issuer but Entra works the same way:
`mediatore login` runs the authorization-code flow with PKCE as mediatore's public
client, hands the refresh token over with the claim, and the broker refreshes it before
every token it mints (more details [here](../adr/0013-dex-session-delegation.md)). Entra adds the
On-Behalf-Of exchange ([the Entra path](the-entra-path.md)).

The same four providers banlieue's developer guide covers, and what each needs:

| Provider | OIDC? | Dex needed? | `subject_claim` | Groups | Refresh token | Token endpoint secret |
| --- | --- | --- | --- | --- | --- | --- |
| GitHub | no, OAuth2 only | yes | `preferred_username` (the GitHub login) | `groups` (Dex's `org:team`) | `offline_access` | no |
| Google | yes | no | `email` | none; gate on who may log in at Google | `--auth-param access_type=offline --auth-param prompt=consent` | yes, the installed-app client's |
| Auth0 | yes | no | `email` | a namespaced claim, `groups_claim` | `offline_access` | no |
| Entra ID | yes | no | `oid` | `groups` or `roles` | the On-Behalf-Of exchange, nothing to delegate | the client assertion |

## GitHub, through Dex

GitHub mints no ID tokens, so Dex authenticates against it and mints one in GitHub's
name. Register a GitHub OAuth App whose callback is Dex's, put the GitHub connector in
Dex's config, and give Dex a public client for mediatore:

```yaml
staticClients:
  - id: mediatore
    name: mediatore
    public: true
    redirectURIs:
      - http://localhost:8000    # the CLI's loopback listener, kubelogin's ports
      - http://localhost:18000
```

Dex matches redirect URIs exactly, so the CLI tries 8000 and then 18000 and no other
port (`--redirect-port`, `--redirect-host` and `--redirect-path` change what it sends;
`--redirect-port 0` takes an OS-chosen port at an issuer that accepts any). On the
broker:

```yaml
issuers:
  - url: https://dex.home.example
    backend: sts
    client_id: mediatore
    subject_claim: preferred_username
    subject_qualifier: federated_claims.connector_id   # the id is github/<login>
    required_group: firestoned:sandbox-users    # a GitHub org:team, as Dex names it
    session: { client_id: mediatore }
    ca_file: /etc/mediatore-dex/ca.pem          # if Dex is on a private PKI
```

```sh
mediatore login --issuer https://dex.home.example
```

`preferred_username` is the GitHub login, unique among GitHub accounts and not beyond them: a
second connector behind the same Dex (LDAP, Google) can issue the same name to someone else.
An issuer keyed on a name therefore says how its subjects stay unique, or the broker does not
start
([ADR-0097](../adr/0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md)):

- `subject_qualifier: federated_claims.connector_id` (above, and the recommended form): the
  subject id is Dex's connector id, a `/`, then the name, `github/octocat`. It is what the
  broker compares for ownership, what the STS puts in `sub` (behind any `subject_prefix`,
  `dex:github/octocat`) and what policy subjects name. A login without the connector id is
  refused. `mediatore login` asks Dex for the `federated:id` scope that carries it on its own:
  it sees `federated_claims` in Dex's discovery document.
- `single_account_system: true`: the operator's statement that this Dex has one connector and
  always will. The id stays the bare name. Adding a connector later is then an identity
  migration (every id changes), not a one-line change.
- `subject_claim: sub`: Dex's own opaque id, unique by construction and unreadable in logs,
  `sub` and policy subjects. Needs neither key.

**Which client a login was issued to.** The broker takes a token of the issuer whose `aud`
holds its `client_id` and that was issued to that client: Dex writes no `azp` on a token with
one audience and names the requesting client in `azp` when there are several, so a token Dex
issued to another client, even one that names `mediatore` among its audiences, is refused.
List the agents' clients when the cross-client path of
[running workloads](running-workloads.md) is in use (`authorized_parties: [agent]`). At Entra
the token's `azp` is whatever obtained it: `mediatore login` as mediatore's own client passes
as it is, a token from the Azure CLI or an orchestrating agent needs that client's application
id listed. `allow_any_authorized_party: true` turns the check off for an issuer, and the broker
logs a warning at start saying so; it cannot be set beside the list.

The kind tier `make kind-e2e-dex` runs exactly this against a real Dex (with an LDAP
directory behind it instead of GitHub) and is where a change to the session path is
proven live.

## Google

Google is an OIDC issuer (`https://accounts.google.com`) and needs no Dex. Create an
OAuth client of type **Desktop app** in the Google Cloud console; it gets a client id and
a client secret. The secret is not confidential, Google says so itself, but the token
endpoint refuses a request without it, PKCE or not. Three Google particulars shape the
configuration:

- there is no `offline_access` scope; a refresh token comes only when the authorization
  request carries `access_type=offline`, and only on the first consent unless
  `prompt=consent` is sent too;
- there is no `preferred_username` and no groups claim; the subject is `email`;
- the refresh grant wants the client secret as well.

```yaml
issuers:
  - url: https://accounts.google.com
    backend: sts
    client_id: 1234567890-abc.apps.googleusercontent.com
    subject_claim: email
    allow_any_authenticated: true   # no groups in a Google token; who may log in is decided at Google
    session:
      client_id: 1234567890-abc.apps.googleusercontent.com
      client_secret_file: /etc/mediatore-google/client-secret   # a Secret volume
```

```sh
mediatore login --issuer https://accounts.google.com \
  --client-id 1234567890-abc.apps.googleusercontent.com \
  --client-secret-file ~/.config/mediatore/google-client-secret \
  --scope openid --scope email --scope profile \
  --auth-param access_type=offline --auth-param prompt=consent
```

Write `allow_any_authenticated: true` and no group key: there is nothing in the token to
gate on. Who may log in is decided at Google (a Workspace domain, which the token shows
as `hd`); a deployment that needs a group gate puts Dex in front of Google and uses its
Google connector's group support instead. The key is required, not optional: an issuer
that writes none of `required_group`, `required_groups` and `allow_any_authenticated`
refuses to start, so a lost or misspelled gate can never read as "no gate" (more details [here](../adr/0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md)). An existing Google configuration that has no gate key needs this one line
added before v0.3.0 or later will start it.

## Auth0

Auth0 is an OIDC issuer (`https://<tenant>.<region>.auth0.com/`, the trailing slash is
part of the issuer value) and needs no Dex. Create a **Native** application, enable the
authorization-code grant with PKCE and the refresh-token grant, allow `http://localhost:8000`
and `http://localhost:18000` as callbacks, and on the API the login targets tick *Allow
Offline Access*. Auth0 issues no `preferred_username`, so the subject is `email`, and it
puts groups in an ID token only through an Action that adds a namespaced claim:

```js
exports.onExecutePostLogin = async (event, api) => {
  api.idToken.setCustomClaim("https://example.com/groups", event.user.app_metadata?.groups ?? []);
};
```

```yaml
issuers:
  - url: https://tenant.us.auth0.com/
    backend: sts
    client_id: aBcDeFg
    subject_claim: email
    required_group: sandbox-users
    groups_claim: https://example.com/groups
    session: { client_id: aBcDeFg }
```

```sh
mediatore login --issuer https://tenant.us.auth0.com/ --client-id aBcDeFg \
  --auth-param audience=https://mediatore.example
```

`audience` makes Auth0 issue a JWT access token for that API alongside the ID token;
mediatore uses the ID token and ignores the access token, so the parameter is only
needed when the tenant requires it.

## Entra ID

Entra is covered on its own page: [the Entra path](the-entra-path.md). The login is the
same PKCE flow (or `az account get-access-token` for a token the CLI did not obtain),
but the session is not delegated: mediatore exchanges the caller's token On-Behalf-Of.

## More than one issuer

A subject id is unique only inside the issuer that gave it. `octocat@example.com` at
Google and `octocat@example.com` at Auth0 are two accounts, and nothing makes them the
same person. The broker keeps them apart itself (a claim belongs to an issuer and an id,
and both are compared), but a resource server that receives a token minted by the
broker's STS usually authorizes on `sub` alone. So with two or more issuers under an
`sts`, every issuer carries a `subject_prefix`, and `sub` is the prefix followed by the id:

```yaml
issuers:
  - url: https://accounts.google.com
    backend: sts
    client_id: 1234.apps.googleusercontent.com
    subject_claim: email
    allow_any_authenticated: true   # Google carries no groups; the Workspace domain is the gate
    subject_prefix: "google:"       # sub: google:octocat@example.com
    session: { client_id: 1234.apps.googleusercontent.com, client_secret_file: /etc/mediatore-google/secret }
  - url: https://tenant.us.auth0.com/
    backend: sts
    client_id: abc
    subject_claim: email
    required_group: sandbox-users
    groups_claim: https://example.com/groups
    subject_prefix: "auth0:"        # sub: auth0:octocat@example.com
    session: { client_id: abc }
```

The rules, each a start error that names `issuers[<url>].subject_prefix` (more details [here](../adr/0071-sub-qualified-by-issuer-when-the-broker-trusts-several.md)):

- A prefix is 1 to 31 characters of `a-z`, `0-9`, `.`, `_` and `-`, the first a letter or
  a digit, followed by one `:`. Lower case only, so a resource server that folds case
  cannot merge two.
- With two or more issuers and an `sts` section, every issuer has one. There is no
  default and nothing is derived from the URL: a missing prefix stops the broker.
- No two issuers have the same prefix.
- With one issuer the key is optional. Without it `sub` is the bare id, exactly as
  before; nothing changes for a deployment that has one issuer and adds nothing.

What to know before adding a second issuer to a running deployment:

- **The first issuer's `sub` changes** on the restart that adds the prefixes, from
  `octocat` to `dex:octocat`. A resource server that maps `sub` to an account (a Grafana
  user, a git host's login) needs the new value before that restart. Setting a prefix
  while there is still one issuer makes this a change you schedule, and a new deployment
  that may ever trust a second issuer should set one from the first day.
- **Replacing the one issuer with another is the same case.** With one issuer and no
  prefix, the old issuer's `octocat` and the new issuer's `octocat` are the same `sub` to
  a resource server that remembers it. Give the new issuer a prefix when you switch.
- The prefix is in tokens only. The sandbox's `spec.subject`, `mediatore sandbox list`,
  the user in the guest and the broker's log lines keep the raw id and the issuer URL,
  and `upstream_iss` in the token still names the issuer.
- A resource server that wants the two halves reads `sub` up to the first `:` as the
  prefix and the rest as the id, or reads `upstream_iss`.

The same prefix qualifies the token's `groups` (more details [here](../adr/0073-groups-qualified-by-issuer-when-the-broker-trusts-several.md)): a group
name is unique only inside the issuer that gave it, so with `subject_prefix: "dex:"` the
upstream's `platform-admins` is minted `dex:platform-admins`, beside `sub: dex:octocat`.
Every element is qualified, in the upstream's order and spelling; a group that holds a `:`
itself keeps it after the prefix. A resource server that maps groups to roles needs the
qualified names on the same restart that changes `sub`. The broker's own decisions (each
issuer's `required_groups`, the namespace map) keep the upstream's spelling: the prefix is in
the token and nowhere else. An issuer with no `session` that is not Entra mints no groups, as
before.

The broker logs one line per issuer at start saying which form `sub` and `groups` take.

Two more settings follow from a second issuer:

- **The namespace map names its issuers.** With `sandboxes.namespaces` set, each entry lists
  the issuers its groups are read from, or the broker does not start
  ([more details here](../adr/0074-a-namespaces-groups-read-only-from-the-issuers-it-names.md);
  [multi-tenant authorization](multi-tenant-authorization.md#5-groups-per-namespace-v030)).
- **A sandbox created with `kubectl` names only a declared issuer.** The API server cannot
  tell which issuer authenticated its caller, so with two or more issuers an `AgentSandbox`
  created through the Kubernetes API (not `POST /v1/claims`) is refused by the broker unless
  its issuer is in `sandboxes.declarative_issuers`, which is empty until you write it
  (more details [here](../adr/0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)).
  List the issuers your API server's users come from, and give each of them its own prefix in
  the admission policy's `issuerPrefixes`
  ([requesting a sandbox](requesting-a-sandbox.md#who-may-name-which-subject)). The start
  `warn`s while the key is not written.

## An issuer without a session

An issuer with no `session` block (and no `entra` block) is re-checked by nothing after a claim
is made: its subject keeps the claim to its deadline whatever the identity provider says. While
one is configured, every `via: secret` audience must state `sessionless: allow` or `refuse`, and
under `policy.audience_definitions.mode: bundles` so must `policy.audience_definitions`; the
broker does not start without it ([the Entra path](the-entra-path.md#audiences) has the
example). Prefer a `session` block wherever the identity provider gives a refresh token.

## What stays the same everywhere

- The subject written on the sandbox is the issuer URL plus the `subject_claim` value.
  banlieue's policy prefixes usernames per issuer (`github:`, `google:`) when it compares
  a declarative requester with `spec.subject`; the sandbox and the claim's record always
  hold the raw id. A token the broker's STS mints carries the raw id as `sub` with one
  issuer, and `<subject_prefix><id>` once the issuer has a `subject_prefix`, with each of its
  `groups` qualified the same way ([more than one issuer](#more-than-one-issuer)).
- Every issuer writes exactly one gate: `required_group` (one group), `required_groups`
  (a list, any one of them admits) or `allow_any_authenticated: true` (no gate, with a
  comment saying why). Both group keys on one issuer, an empty list, a duplicate or a
  padded entry, and none of the three keys are refused at start. The match is exact and
  case-sensitive against `groups` and `roles`, or against `groups_claim` when set; there is
  no prefix stripping, so where both spellings of a group exist (`<org>:<team>` from
  Dex's GitHub connector, the bare name from LDAP or Entra) list both in `required_groups`.
  It runs on the login and on every fresh token a refresh returns. The planned keys are in
  [multi-tenant authorization](multi-tenant-authorization.md); they are not in a released
  broker until that guide says so.
- A refresh refused with `invalid_grant` (and at Entra `interaction_required` or
  `consent_required`) releases the claim; an issuer outage is `503` and releases nothing.
- `ca_file` pins an issuer on a private PKI to exactly that CA, for the broker and the
  CLI (`--ca-file`) alike.
- `key_exchange: hybrid-only` makes the broker reach the issuer with X25519MLKEM768 alone: an
  issuer without ML-KEM then fails every discovery, JWKS and token request, so no token of it
  is validated. The default, `hybrid-first`, offers the hybrid first and logs a classical
  fallback (`tls.group`; [the configuration](../design/configuration.md#the-tls-key-exchange-of-an-outbound-endpoint)).

The fake issuer the suite runs against plays each provider as a profile
(`crates/mediatore-testkit`, `FakeIdp::start_as`), as strict as the provider where it
matters, and `crates/mediatore/tests/e2e_issuers.rs` runs the real login code, the
claim, the refresh and the gate against the Google and Auth0 profiles.
