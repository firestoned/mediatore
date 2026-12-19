<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 21: A GitHub audience on per-claim App installation tokens, attributed by a hash join

**Status: not started** (opened 2026-12-18). Decided 2026-12-18: option B. A
GitHub audience gets a GitHub App installation token minted per claim, scoped to the
repository IDs and permissions the policy names, placed by the gateway, revoked at release.
GitHub's audit log shows the App; the person is recovered by joining GitHub's `hashed_token`
to the broker's issuance record. No personal access token, no per-person secret, no Basic
login stored anywhere. Azure and Entra are not in the path; Dex is unchanged.

The decision is [ADR-0107](../../docs/adr/0107-a-github-audience-on-per-claim-app-installation-tokens-attributed-by-a-hash-join.md)
(proposed).

Depends on ADR-0040 (the gateway places an audience's credential), ADR-0055 (audiences from
signed bundles), ADR-0015 and ADR-0016 (OpenBao transit and its `sign`), ADR-0097 (a subject
keyed on a stable id), ADR-0099 and ADR-0102 (cutting a running claim, ending its tunnels),
ADR-0100 (bounds on what one caller can make the broker do), roadmap 19 (a new signature row).
Replaces, for GitHub, ADR-0041's delegated personal access token.

## Why B, and what was rejected

GitHub accepts only tokens it issued. It has no endpoint that exchanges an outside JWT (our
STS token, a Dex or Entra token) for a GitHub token, no way to register an outside issuer or
JWKS for API or git access, and no API that creates a personal access token, classic or
fine-grained. Entra on-behalf-of does not apply: GitHub's EMU application in Entra is a
sign-in client, not a resource API that validates Entra bearer tokens. The one exchange
GitHub offers is a JWT signed with a GitHub App's own key (which GitHub generates) for an
installation token, scoped per request.

**The ADR states this comparison in its Alternatives section, as decided on 2026-12-18:**

| | Fine-grained PAT in Bao | GitHub App user token (A) | Installation token + hash join (B) |
|---|---|---|---|
| GHE audit actor | The person | The person | App bot, joined to the person through our log |
| Onboarding | Person creates a token in the UI with the right repos and permissions, then submits it | Person clicks through the device flow once (EMU SSO) | None |
| What's stored | A bearer token, usable as is, up to 1 year | A refresh token that GitHub replaces on every use, useless without the app's credentials (client secret or key) | Nothing per person |
| Token the gateway places | The same PAT on every claim | A fresh 8 h token | A fresh per-claim token, 1 h, revoked at release |
| Scope ceiling | Whatever the person picked | App permissions ∩ the person's access | Policy's repo IDs and permission map, per claim |
| Rotation and expiry | Manual; a claim fails when it lapses | Automatic | Automatic |
| Bao compromise exposes | Every enrolled person's GHE access, directly usable | Refresh tokens that need the app's credentials too | The app key (non-exportable in transit) |
| Revocation | The person or an org admin, per token | Suspend or uninstall the app (everyone), or the person revokes their grant | Release; app suspension |
| gh-aw spec | Out of scope | Out of scope | Fits |

Also rejected, and named in the ADR: a standalone STS in front of GitHub (octo-sts or an
OpenBao secrets plugin such as `vault-plugin-secrets-github`): one more hop and one more
component holding the same App key, with policy in a second place; the plugin looked
unmaintained when checked (no release in over a year) and GHE.com support was unconfirmed.
Azure Key Vault as the signer: a new external system on the issuance path, where OpenBao
transit is already one.

A (user tokens) stays possible later, for the few actions GitHub itself must attribute to a
human (a review approval that branch protection counts). It is not in this roadmap.

## Where it is today

- **GitHub reaches a sandbox through ADR-0041**: the person's own token from the OS
  credential store, delegated with the claim, sealed per claim (ADR-0035, ADR-0096), placed
  at the gateway as Basic (ADR-0040, ADR-0043). A deployment that has removed personal
  tokens and Basic logins has no GitHub path, so this is what B replaces.
- **Transit `sign` exists**, RSA with PSS and SHA-256, for the Entra client assertion
  (`crates/mediatore-openbao`, `issuers[].entra.transit`). GitHub requires RS256, which is
  PKCS#1 v1.5: transit's `signature_algorithm=pkcs1v15`, not yet requested by our client.
- **The gateway inject path exists** (ADR-0040): the authorizer fetches a claim's credential
  from the broker and Envoy places it; the jail holds only the phantom (ADR-0025).
- **Cutting a claim exists** (ADR-0099, ADR-0102), so there is a hook for revocation.
- **No issuance record exists.** The broker logs claim UIDs, subjects and audiences per
  issue, but nothing durable that a later audit query can join against.

## The design, as the ADR should decide it

### 1. The App and its key

- One GitHub App owned by the organisation on `<ghe-host>`: no webhook, no user
  authorization, a permission ceiling (`metadata: read`, `contents: read` or `write`,
  `pull_requests: write` where pushes and PRs are wanted), installed on the organisations
  with **selected repositories only**.
- The private key is generated once in GitHub, imported into OpenBao transit as a
  non-exportable RSA-2048 key (BYOK import through `transit/wrapping_key`), and the
  downloaded PEM destroyed. Confirm import on the deployed OpenBao version.
- OpenBao policy: the broker's role may `sign` with that key and nothing else. Bao's audit
  log records every signature.

### 2. Minting per claim

1. The broker builds the App JWT: `iss` the App's client id (or app id), `iat` now minus 60
   seconds, `exp` at most 10 minutes ahead. Transit signs it, `pkcs1v15`, `sha2-256`.
2. The installation id per organisation comes from configuration (or is looked up once with
   `GET /orgs/<org>/installation` and pinned), never from the request.
3. `POST https://api.<ghe-host>/app/installations/<id>/access_tokens` with exactly the
   claim's `repository_ids` and a `permissions` map no wider than the policy's. Never an
   installation-wide or default-permission token.
4. The answer (`token`, `expires_at`, the granted `permissions` and repositories) is checked
   against what was asked: a broader grant, a missing expiry, or less than the claim's
   minimum remaining life refuses the credential. Nothing is assumed from the token's shape.
5. **Record, then return.** The issuance record is written, and the claim checked still
   open, before the token is handed to the gateway. A claim closed in between revokes the
   token and refuses.

### 3. Placement

Unchanged machinery, ADR-0040. Git over HTTPS: `Authorization: Basic` of
`x-access-token:<token>` (the wire encoding git requires; it carries the per-claim token,
not a password). The REST and GraphQL APIs: `Authorization: Bearer <token>`. The gateway's
path rules still apply on top of the token's own scope.

**SSH-style URLs go over HTTPS.** The guest sets, for the jail's process, a git URL rewrite
for the audience's host: `url."https://<ghe-host>/".insteadOf` both `git@<ghe-host>:` and
`ssh://git@<ghe-host>/`. It is passed as environment (`GIT_CONFIG_COUNT`,
`GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_VALUE_<n>`), so no file in the jail is written and a
workload's own `~/.gitconfig` still loads. Submodules and tools that hard-code an SSH remote
then take the HTTPS path, with the per-claim token, the policy narrowing and the hash join.
This is a convenience, not a control: a workload that ignores it and dials port 22 is refused
at the gateway, because no route admits `<ghe-host>:22` until section 8 exists (fail closed).

### 4. Lifecycle

- Cached per claim and per repository set, in memory only, never longer than `expires_at`
  minus a margin, the audience's `max_ttl` or the claim's deadline.
- **Release and cut close, then revoke:** the claim is marked closed to further issuance,
  then each recorded token is revoked with `DELETE https://api.<ghe-host>/installation/token`
  (authenticated by the token itself). Revocation is retried; a token that cannot be revoked
  still dies at its hour, and the failure is logged and counted.
- Renewal: a new token before the cached one has 30 seconds left; never a fallback to
  anything else when minting fails (fail closed, `502`/`503` to the gateway).

### 5. Policy

In the notaio-signed audience bundle (ADR-0055), per namespace (ADR-0053), never in each
repository:

- the organisation by **owner id** and the repositories by **repository id**; names are
  display only and grant nothing (a rename or transfer must not carry authority);
- an explicit permission map per role, **reader** and **writer** as distinct roles;
- which groups (ADR-0066, ADR-0073) may claim which role on which repositories.

### 6. The hash join (attribution)

- At issuance the broker writes one record: time, claim UID, subject id (ADR-0097), issuer,
  audience, installation id, repository ids, the granted permissions, `expires_at`, and
  **`hashed_token`: base64 of SHA-256 over the token**, the format GitHub's audit log uses
  (`echo -n TOKEN | openssl dgst -sha256 -binary | base64`). Never the token.
- The ADR decides where the record lives and for how long, at least as long as the GitHub
  audit log is kept: candidates are the claim's record and status (ADR-0064's egress
  summary), the OTLP telemetry export (ADR-0086, a closed schema, so a new field is a schema
  change), or both. A log line alone is not enough: logs rotate before audits happen.
- Revocation is recorded with the same `hashed_token`, so an audit sees issue, use, revoke.
- GitHub side: enterprise audit log streaming (or the export) is required, because the audit
  log search does not return git events. Queries join `hashed_token` in GitHub's events to
  the issuance record to name the person for every App action, exactly, because no token is
  ever shared between claims.
- The hash is not a secret: SHA-256 of a high-entropy token cannot be reversed. The ADR says
  so, so "never log tokens" stays true. CodeQL's cleartext-logging query may still follow the
  data flow through the hash; the code must satisfy it, not suppress it.
- Optional, later: commits authored as the person, so `git log` agrees with the audit join.

### 7. Ready for the gh-aw token broker specification

The [gh-aw token broker specification](https://github.github.com/gh-aw/specs/token-broker-specification/)
(v2.0.0, experimental draft, 2026-11-19, "may change without deprecation") defines a broker
that exchanges a GitHub Actions OIDC token for `{token, expires_at}`, with a `github-app`
capability minting installation tokens from server-side policy. The issuer above is built so
that a gh-aw front door is a second entry point, not a rewrite:

```
                        ┌─► mediatore audience: claim SVID → broker → gateway places it
github-app issuer ──────┤
(transit-signed JWT,    └─► gh-aw endpoint: Actions OIDC → {token, expires_at}  (later, own ADR)
 repo ids + permission
 map, record per context,
 close-then-revoke, hash)
```

What this roadmap adopts now because the specification requires it:

| Specification | Here |
|---|---|
| Scope only from enrolled policy; the caller chooses nothing (4, SV-21) | Repositories and permissions from the signed bundle, never from the request |
| Repository ids, never names; explicit permission map, never installation-wide (SV-15, SV-22) | Section 5 |
| Reader and writer roles distinct; tool roles read-only (SV-23) | Section 5 |
| Record each credential against its context before returning it; closed context revokes and denies (SV-28) | Section 2 step 5 |
| Invalidation closes the context, then revokes everything recorded, idempotently (SV-31, SV-32) | Section 4, release and cut |
| Lifetime capped by the deployment and the downstream; more than 30 s left when returned (SV-24, SV-27) | Sections 2 and 4 |
| Only the selected issuer adapter, never a fallback (SV-26) | Section 4 |
| Rate limits per tenant, context and capability (SV-25) | ADR-0100's bounds extended to the issuer |
| Failure bodies empty or fixed; no credential, claim set or upstream body in logs (SV-34, SV-35) | Already our rule; the issuer's errors follow it |
| Negative tests with a controlled JWKS and clock; zero upstream calls on a pre-issuance refusal (7) | Phase 3 |

What waits for its own ADR: the endpoint itself (a new API surface trusting a new issuer,
the enterprise's Actions OIDC issuer `https://token.actions.<enterprise>.ghe.com`); where it
is reachable from (GitHub-hosted runners need it exposed; the specification refuses
persistent self-hosted runners, SV-36); policy on workflow refs and SHAs (SV-16 to SV-18);
the `copilot-*` capabilities, answered `501`. The specification says nothing about GHE.com
or attribution; the hash join covers attribution there too.

### 8. Later, optional: git over SSH through an SSH terminator on the gateway

Only if a need appears that the rewrite cannot meet (a tool that cannot be redirected, or
pushes that must be attributed natively). Its own ADR; nothing here is decided.

Envoy can carry SSH only as opaque bytes (CONNECT or `tcp_proxy`); it has no SSH filter, and
SSH authenticates inside the encrypted session, so nothing can be placed from outside it.
Placement therefore means **terminating** SSH on the gateway:

```
VM: git → ssh ──(inside the claim's mutual TLS CONNECT to <ghe-host>:22)──► gateway
gateway: Envoy authorizes the claim (SVID, ext_authz) and routes it to a local SSH terminator
terminator: SSH server to the VM, no client authentication of its own (the claim is
            already authenticated by the mutual TLS)
            reads the exec request: git-upload-pack / git-receive-pack / git-upload-archive
            '<org>/<repo>.git', checks it against policy (repository, read or write), refuses
            anything else
            SSH client to GitHub with a per-person certificate, relays the channel
```

What it would give: the VM holds nothing (the keypair and certificate live on the gateway,
as `inject: gateway` does for HTTPS); policy narrowing back (the terminator sees the
repository and whether the operation reads or writes, which a tunnel cannot); attribution
native in GitHub (the certificate names the person), plus a gateway line per claim,
repository and operation.

Decisions its ADR must make:

- **The upstream credential.** Installation tokens do not work over SSH: GitHub's SSH accepts
  keys and certificates only. The candidate is an **organisation or enterprise SSH
  certificate authority** in GHE, its CA key in OpenBao's SSH secrets engine, a certificate
  per connection with `login@<host>=<person's EMU login>`, `valid_after` set (GitHub uses it
  to catch a renamed account) and `valid_before` minutes ahead. GitHub cannot revoke one
  certificate; the short validity bounds it, and removing the CA ends all of them.
- **The login bound to the person inside OpenBao, not in the broker.** The broker (or the
  gateway's authorizer) logs in to OpenBao per claim with the claim's STS JWT through JWT
  auth, and the SSH role takes the `login@` value from that authenticated identity (an
  identity template). Otherwise a compromised broker role signs a certificate for any user.
- **The certificate's access is the person's whole GitHub access.** The terminator's policy
  check is what narrows it; a terminator bypass is therefore a policy bypass, and the threat
  model says so.
- **Host key trust.** The VM's `ssh_known_hosts` trusts the gateway's host key for
  `<ghe-host>` through a pinned `@cert-authority` line in the image, so the workload sees no
  warning and nothing else can pose as GitHub.
- **Only git.** Exec of the three git commands; no shell, `pty`, port forwarding, agent
  forwarding, X11 or subsystems.
- **The implementation.** A new server on the gateway parsing input from the hostile
  workload: its own STRIDE section and fuzzing. Options: our own terminator in Rust on
  `russh` (Apache-2.0; its cryptographic backend must pass `cargo deny`, `ring` banned,
  `aws-lc-rs` the one provider, ADR-0087), or an adopted one (`sshpiper`, MIT, Go;
  `warpgate`, Rust), each license checked against the allowlist. Teleport (AGPL) and
  Boundary (BSL) are out on license.
- **Post-quantum.** Both SSH legs offer a hybrid ML-KEM key exchange first (the leg to the VM
  is ours at both ends, so the hybrid alone if the client supports it; the leg to GitHub is
  the far-end-not-ours case). The CA's signature is classical: a roadmap 19 row.
- **GHE.com specifics to confirm.** The `login@` extension's domain on GHE.com, and the SSH
  host name and port.

## Phases

### Phase 0: confirm

- [ ] With the `<ghe-host>` owner: create the App (permissions, selected repositories, no
      webhook), turn on enterprise audit log streaming or confirm the export.
- [ ] Prove the join by hand: mint an installation token with a script, push one commit and
      make one API call with it, revoke it, and find all three in the audit log by its
      `hashed_token`. GitHub's documentation says App events carry token data but is not
      explicit for installation tokens; this step decides whether B's attribution holds.
      Record the result in `docs/guides/testing.md`.
- [ ] Confirm transit BYOK import and `pkcs1v15` signing on the deployed OpenBao.
- [ ] Confirm GHE.com's API host for the App endpoints (`api.<ghe-host>`).

### Phase 1: ADR and CALM

- [ ] ADR: "A GitHub audience on per-claim App installation tokens, attributed by a hash
      join", deciding sections 1 to 6, the comparison table above in Alternatives, a STRIDE
      section, the post-quantum paragraph (RS256 imposed by GitHub: a new roadmap 19 row,
      *Revisit when* GitHub accepts a post-quantum App signature), and the gh-aw readiness of
      section 7 as a consequence. Supersedes ADR-0041 for GitHub audiences.
- [ ] CALM: GitHub (`<ghe-host>`) as an external system for the broker, the transit `sign`
      flow, the issuance record, the audit stream. `make calm-validate`, `make calm-diagrams`.

### Phase 2: the signer (TDD)

- [ ] Transit `sign` with `pkcs1v15`/`sha2-256` beside PSS; the fake OpenBao in the testkit
      signs both and refuses an unknown algorithm.
- [ ] The App JWT builder: `iss`, `iat` minus 60 s, `exp` at most 10 minutes, a startup
      probe that signs and verifies against the key's public half (as the Entra signer does).

### Phase 3: the issuer (TDD)

- [ ] `Backend::GithubApp` and the audience fields (installation per owner id, repository
      ids, permission maps per role, the transit key), refused next to `secret_file` and on
      an issuer; carried by the bundle path and compared in shadow like any audience.
- [ ] The installation-token client: TLS through `mediatore_proto::tls`, finite timeouts, no
      redirects, the answer checked against the request (section 2 step 4).
- [ ] Record-then-return, close-then-revoke, the in-memory cache, renewal at 30 s, rate
      limits per claim and per audience.
- [ ] A fake GitHub in the testkit as strict as the real one: App JWT checked (`iss`, `exp`
      at most 10 minutes, RS256 against the registered key), `repository_ids` and
      `permissions` bounded by the installation, a token revoked by `DELETE` refused after,
      one-hour expiry.
- [ ] Negative tests that assert zero calls to the fake: a claim without the role, a
      repository outside the policy, a closed claim, a bundle that does not verify.
- [ ] e2e: the token placed at the gateway for git (Basic `x-access-token`) and for the API
      (Bearer); the jail never sees it; release revokes it; a cut revokes it.
- [ ] The SSH URL rewrite (section 3): the guest passes the `insteadOf` pairs for each GitHub
      audience's host in the jail's environment; e2e: a clone of `git@<ghe-host>:<org>/<repo>.git`
      and a repository with an SSH submodule both go over HTTPS with the per-claim token; a
      direct dial to `<ghe-host>:22` is refused at the gateway.

### Phase 4: the issuance record and the join

- [ ] The record written where the ADR chose, with `hashed_token`, kept at least as long as
      the audit log; revocation recorded with the same hash.
- [ ] A test that the record never holds the token and that the hash matches GitHub's format
      for a known token.
- [ ] A documented join query against the streamed audit log (`docs/guides`), with an example
      built on placeholders.

### Phase 5: live

- [ ] kind tier against the fake GitHub.
- [ ] Live on `<ghe-host>`: a claim clones and pushes through a gateway with no personal
      token anywhere; the push and an API call appear in the audit log under the App, and the
      join names the person from the issuance record; release revokes the token (a later use
      gets `401`). Evidence recorded in `docs/guides/testing.md`.
- [ ] The ADR-0041 GitHub audience retired on that deployment.

### Phase 6: docs and threat model

- [ ] `docs/guides`: creating the App, importing its key, the audience bundle fields, the
      audit join. README status table.
- [ ] Threat-model full pass: new assets (the App key in transit, the issuance record), GitHub
      as an external system and trust boundary, STRIDE rows (a stolen installation token is
      bounded by repository ids, permissions, the hour and revocation; a forged issuance
      record would misattribute, so who can write it matters), the accepted risk on shared
      personal tokens closed for GitHub. Header bumped, §10 row added.
- [ ] Roadmap 19: the RS256 row.

### Phase 7 (optional, only on a real need): git over SSH through the gateway

- [ ] Write down the need the rewrite cannot meet; without one, this phase stays closed.
- [ ] Confirm on `<ghe-host>`: an organisation or enterprise SSH CA, the `login@` extension's
      domain, a certificate with minutes of validity accepted for clone and push, the push
      attributed to the person in the audit log.
- [ ] ADR deciding section 8, with STRIDE and the post-quantum paragraph; CALM updated.
- [ ] The terminator chosen (built on `russh` or adopted), `cargo deny` or license review
      green, fuzzed on the exec request and the SSH handshake.
- [ ] OpenBao: the SSH secrets engine as the CA, JWT auth on the broker's JWKS, the role's
      `login@` from the authenticated identity; a test that a JWT for one person cannot get a
      certificate for another.
- [ ] e2e against a fake GitHub SSH server: read allowed, write refused for a reader role, a
      repository outside the policy refused, a shell or port forward refused, the VM never
      holding a key.
- [ ] Live, threat-model pass, roadmap 19 row for the CA's signature.

## Acceptance

On `<ghe-host>`: no personal access token, refresh token or Basic login for GitHub exists in
Kubernetes, OpenBao KV, a VM or a jail; each claim's GitHub access is a token minted for that
claim, limited to the policy's repository ids and permissions, revoked at release; the App
key exists only in transit; every App action in GitHub's audit log joins to exactly one
issuance record naming the person and the claim; a failed mint refuses and never falls back;
the ADR carries the comparison table; an SSH remote in a workload goes over HTTPS through
the rewrite, and port 22 is refused at the gateway; the threat model and roadmap 19 say all
of it. Phase 7 is not part of this acceptance.

## Not in this roadmap

- **GitHub App user tokens (A)**, for actions GitHub must attribute to a human.
- **Stored fine-grained personal access tokens**, rejected (table above).
- **The gh-aw endpoint itself**, until the specification leaves experimental draft and has
  its own ADR (section 7).
- **Signed commits as the person** (Sigstore keyless or similar).
- **Git over SSH with the person's own keys, or keys uploaded on their behalf**: user keys
  are long-lived and would have to sit on the VM; uploading a key needs a token acting as the
  user; deploy keys need `administration: write` on the App and are attributed to the key,
  not the person. Section 8 is the only SSH shape considered.
