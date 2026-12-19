<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0107: A GitHub audience on per-claim App installation tokens, attributed by a hash join

**Status:** Proposed · **Date:** 2026-12-18 · **Amends:** [ADR-0003](0003-token-backends.md) (a sixth backend), [ADR-0041](0041-a-requesters-own-username-and-password-or-token-from-the-os-credential-store.md) (no longer the path for a GitHub audience) · **Depends on:** [ADR-0015](0015-transit-sealer.md), [ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md), [ADR-0055](0055-audiences-from-signed-sandboxaudience-bundles.md), [ADR-0097](0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md), [ADR-0099](0099-cutting-a-running-claim-without-waiting-for-its-deadline.md), [ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md)

Roadmap 21 (this decision's plan), roadmap 04 (the backends), roadmap 10 (the gateway) and
roadmap 19 (post-quantum).

## Context

A sandbox reaches a GitHub host today through
[the requester's own credential](0041-a-requesters-own-username-and-password-or-token-from-the-os-credential-store.md):
a personal access token read from the person's OS credential store, delegated with the claim,
sealed per claim ([ADR-0035](0035-a-requesters-own-session-delegated-at-claim-time.md),
[ADR-0096](0096-the-stores-secrets-in-a-namespace-of-their-own.md)) and placed at the gateway as
Basic ([ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md),
[ADR-0043](0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)).
The workload never holds it, but the credential itself is a person's long-lived bearer token,
chosen and rotated by hand. A deployment that has removed personal access tokens and Basic
logins has no GitHub path at all.

What GitHub allows, checked on 2026-12-18 against GitHub Enterprise Cloud, data residency
(`<ghe-host>`) included:

- GitHub accepts only tokens it issued. There is no endpoint that exchanges an outside JWT (the
  broker's STS token, a Dex or Entra token) for a GitHub token, no way to register an outside
  issuer or JWKS for API or git access, and no API that creates a personal access token, classic
  or fine-grained.
- Entra On-Behalf-Of ([ADR-0016](0016-entra-on-behalf-of.md)) does not apply: GitHub's Enterprise
  Managed Users application in Entra is a sign-in client, not a resource API that validates Entra
  bearer tokens.
- The one exchange GitHub offers is a JWT signed with a GitHub App's own private key, which GitHub
  generates, for an **installation access token**: one hour, scoped per request to listed
  repositories and a permission map no wider than the App's.
- GitHub's enterprise audit log records, for token-authenticated events, a `hashed_token`: base64
  of SHA-256 over the token. Git events are in the stream and the export, not in the audit log
  search. GitHub's documentation says App events carry token data; it is not explicit for
  installation tokens, so the join below is proven by hand before this ADR is accepted (*What must
  be proven*).

The [gh-aw token broker specification](https://github.github.com/gh-aw/specs/token-broker-specification/)
(v2.0.0, an experimental draft dated 2026-11-19) defines a broker that exchanges a GitHub Actions
OIDC token for `{token, expires_at}`, with a `github-app` capability that mints installation tokens
from server-side policy. Its requirements on that capability are the ones a careful issuer meets
anyway; this ADR adopts them so that a second entry point is cheap later.

## Options

Three ways to give a claim GitHub access without a credential in the jail:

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

Also considered and rejected:

- **A standalone STS in front of GitHub** (octo-sts, or an OpenBao secrets plugin such as
  `vault-plugin-secrets-github`). One more hop and one more component holding the same App key,
  with repository policy in a second place. The plugin had no release in over a year when checked,
  and its support for a data-residency API host was not confirmed.
- **A cloud key service as the signer** (Azure Key Vault). A new external system on the issuance
  path, where OpenBao transit is already one ([ADR-0015](0015-transit-sealer.md)).
- **Git over SSH with the person's keys, or keys uploaded for them.** A user's key is long-lived
  and would have to sit on the VM, since SSH authenticates inside its encrypted session and the
  gateway cannot place a credential into it. Uploading a key needs a token acting as the user.
  Deploy keys need `administration: write` on the App and are attributed to the key.

## Decision

B. A GitHub audience gets an installation token minted for each claim, scoped to the repository ids
and permission map its definition names, placed by the gateway, revoked when the claim ends. The
person behind each App action is recovered by joining GitHub's `hashed_token` to the broker's
issuance record.

1. **A backend, `via: github-app`, and one audience per role.** The audience definition names the
   GitHub API base (`https://api.<ghe-host>`), the App's client id, the transit key that signs for
   it, the installation for each organisation **by owner id**, the repositories **by repository
   id**, and the permission map. Names are display only and grant nothing, so a rename or a
   transfer carries no authority. A reader and a writer are two audiences (`github-read`,
   `github-write`), so the existing grants decide who gets which: a policy admits the audience
   ([ADR-0053](0053-an-audience-scoped-to-namespaces-each-with-its-own-rules.md)) and the groups
   gate it ([ADR-0066](0066-eligibility-by-group-from-the-signed-bundle.md)). The backend is refused
   on an issuer, beside `secret_file`, and with `inject: proxy`: a GitHub token is placed at the
   gateway only. In a bundle the fields ride the audience bundle once notaio models them (a notaio
   ADR); until then a bundle audience naming `github-app` is refused and the broker's file is the
   only source.

2. **The App key lives in OpenBao transit and never leaves it.** GitHub generates the key once; the
   operator imports it into transit as a non-exportable RSA key (bring-your-own-key import through
   the wrapping key) and destroys the download. The broker asks transit to sign with
   `signature_algorithm=pkcs1v15` and `hash_algorithm=sha2-256` (RS256, which GitHub requires)
   beside the PSS signing it does for Entra. Its OpenBao role may `sign` with that key and nothing
   else. At start the broker signs a probe and verifies it against the key's public half, as the
   Entra signer does, so a wrong key or role stops the process and not the first claim.

3. **A token per claim, checked before it is used.**
   1. The App JWT: `iss` the App's client id, `iat` now minus 60 seconds, `exp` at most ten
      minutes ahead, signed by transit.
   2. `POST <api>/app/installations/<id>/access_tokens`, the installation taken from the
      definition by the repositories' owner id, with exactly the definition's `repository_ids` and
      `permissions`. Never an installation-wide or default-permission request.
   3. The answer is compared with the request: a permission or repository it was not asked for, a
      missing `expires_at`, or less than the claim's minimum remaining life (30 seconds) refuses the
      credential. Nothing is inferred from the token's shape.
   4. TLS through `mediatore_proto::tls` (the hybrid offered first), finite timeouts, no redirect
      followed.

4. **Record, then return.** Before the token is handed to the gateway, the broker writes the
   issuance record and checks, in the same step, that the claim is still open; a claim closed in
   between revokes the token and refuses. The record holds: time, claim UID, subject id
   ([ADR-0097](0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md)),
   issuer, audience, installation id, repository ids, the granted permissions, `expires_at`, and
   **`hashed_token`**, base64 of SHA-256 over the token, GitHub's own format. Never the token. A
   revocation is recorded with the same `hashed_token`. The record is a structured log event and,
   when telemetry is on, an OTLP log record in the closed schema
   ([ADR-0086](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md)
   gains two event names, `github.token.issued` and `github.token.revoked`). How long it is kept,
   and whether telemetry must be on, is the maintainer's question below.

5. **The gateway places it, unchanged.** [ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)'s
   machinery: for git over HTTPS, `Authorization: Basic` of `x-access-token:<token>` (the encoding
   git requires; it carries the claim's token, not a password); for the REST and GraphQL APIs,
   `Authorization: Bearer <token>`. The route's path rules apply on top of the token's scope.

6. **SSH remotes go over HTTPS.** For each route whose credential is `github-app`, the guest passes
   the jail a git URL rewrite in its environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`,
   `GIT_CONFIG_VALUE_<n>`): `url."https://<ghe-host>/".insteadOf` for `git@<ghe-host>:` and for
   `ssh://git@<ghe-host>/`. No file in the jail is written and the workload's own git configuration
   still loads. This is a convenience: a workload that dials `<ghe-host>:22` is refused at the
   gateway, since no route admits that port.

7. **A claim's tokens end with it.** Tokens are cached per claim and audience in memory only, never
   past `expires_at` less a margin, the audience's `max_ttl` or the claim's deadline, and renewed
   with 30 seconds left. Release and a cut ([ADR-0099](0099-cutting-a-running-claim-without-waiting-for-its-deadline.md),
   [ADR-0102](0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md)) first close the
   claim to issuance, then revoke each recorded token with `DELETE <api>/installation/token`
   (authenticated by the token itself), retried; a token that cannot be revoked still expires within
   the hour, and the failure is logged and counted. Rate bounds per claim and per audience join
   [ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md)'s.

8. **Fail closed.** An audience the claim is not granted is `403`; GitHub refusing, or answering
   with more than was asked, is `502`; GitHub or transit unreachable is `503`. No other credential is
   ever substituted, and the failure bodies carry no GitHub response text.

9. **Tests.** Unit: the App JWT's claims and lifetime; transit `pkcs1v15` against the testkit's fake
   OpenBao, which refuses an algorithm it was not asked for; the answer check of decision 3.3; the
   `hashed_token` of a known token equals GitHub's documented computation; no record holds the token.
   A fake GitHub in the testkit as strict as the real one: the App JWT verified (RS256 against the
   registered key, `exp` at most ten minutes), `repository_ids` and `permissions` bounded by the
   installation, a revoked token refused, one-hour expiry. Negative tests assert **zero calls** to
   the fake for a claim without the audience, a repository outside the definition, a closed claim
   and a bundle that does not verify. e2e: the token placed for git and for the API, the jail never
   holding it, release and cut revoking it, an SSH-style clone going over HTTPS, port 22 refused.

## What must be proven before this is accepted

By hand on `<ghe-host>`: mint an installation token with a script, push one commit and make one API
call with it, revoke it, and find all three events in the audit log stream by its `hashed_token`.
If installation-token events do not carry it, B's attribution does not hold and this ADR is
rewritten, not accepted. Also confirmed then: transit bring-your-own-key import and `pkcs1v15` on
the deployed OpenBao, and the App endpoints on `api.<ghe-host>`.

## Consequences

- GitHub's audit log names the App for every action. Who it was is our record's to say, joined by
  `hashed_token`; the join is exact because no token is ever shared between claims. It needs the
  enterprise audit log stream or export on the GitHub side, since the search omits git events.
- A GitHub owner creates the App (no webhook, no user authorization, a permission ceiling,
  installed on selected repositories only). That ceiling bounds everything the broker can mint,
  whatever a definition says.
- Nobody onboards and nothing per person is stored. A deployment retires its GitHub audience on
  [ADR-0041](0041-a-requesters-own-username-and-password-or-token-from-the-os-credential-store.md);
  that ADR stays for hosts that are not GitHub.
- A review approval that branch protection counts cannot come from the App. If one is needed, user
  tokens (option A) are a later ADR for that action alone.
- The `hashed_token` is not secret: SHA-256 over a high-entropy token cannot be reversed. "Never log
  tokens" holds. CodeQL's cleartext-logging query may still follow the data flow through the hash;
  the code satisfies it rather than suppressing it.
- Readiness for the gh-aw specification, as built here: scope only from enrolled definitions, never
  from the caller (its SV-21); repository ids and explicit permission maps, never installation-wide
  (SV-15, SV-22); reader and writer distinct (SV-23); record before return and a closed context
  revoking and denying (SV-28); close-then-revoke, idempotent (SV-31, SV-32); a capped lifetime with
  more than 30 seconds left (SV-24, SV-27); no fallback (SV-26); rate bounds (SV-25); empty or fixed
  failure bodies and nothing secret logged (SV-34, SV-35); refusals with zero upstream calls tested
  (its section 7).

## Not decided here

- **The gh-aw endpoint itself**: a new API surface trusting the enterprise's Actions OIDC issuer,
  reachable from runners, with policy on workflow refs and SHAs (its SV-16 to SV-18, SV-36). Its own
  ADR once the specification leaves draft.
- **Git over SSH through an SSH terminator on the gateway**, with OpenBao-signed SSH certificates
  naming the person and policy read from the exec request. Its own ADR, only on a need the rewrite of
  decision 6 cannot meet.
- **GitHub App user tokens** for actions GitHub must attribute to a person.

## Post-quantum posture

- **Signature, classical and imposed.** GitHub verifies App JWTs as RS256 only. A new register row
  in roadmap 19 (the App JWT, `crates/mediatore-openbao` and the issuer; *Revisit when* GitHub
  accepts a post-quantum App signature) and threat-model R-8 name it, in the implementing commit.
  The App key is long-lived: it is replaced by generating a second key on the App, importing it,
  switching the definition, and deleting the first in GitHub, which is also the path to a
  post-quantum key once GitHub takes one. Nothing in the code fixes the algorithm beyond what the
  transit key and GitHub require.
- **Key exchange.** The broker's TLS to GitHub and to OpenBao offers X25519MLKEM768 first
  (`mediatore_proto::tls`); GitHub chooses. The negotiated group is logged as `tls.group`, and a
  classical session to GitHub is a register row like the other far ends that are not ours.
- **Symmetric and digests.** SHA-256 for `hashed_token` and the signature hash. Nothing below 256
  bits.

## STRIDE

| Threat | Control |
|---|---|
| Spoofing: a claim obtaining another claim's token | Tokens are minted and cached per claim and handed only to the gateway authorizer serving that claim's SVID ([ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md), [ADR-0103](0103-each-gateways-authorizer-has-an-identity-of-its-own.md)) |
| Tampering: a definition widened to more repositories or permissions | Repository ids and permissions come from the broker's file or a notaio-signed bundle; the App's own permission ceiling and selected repositories, set in GitHub, bound any definition |
| Repudiation: a person denying an App action | The issuance record names the claim and subject for each `hashed_token`; one token per claim makes the join exact. A forged or lost record breaks it, so the record leaves the cluster (decision 4) |
| Information disclosure: a token taken from a gateway's memory | One hour at most, the definition's repositories and permissions only, revoked at release; the hash in the record cannot be reversed |
| Information disclosure: the App key | Non-exportable in transit; the broker's role may only `sign`; transit's audit records every signature; GitHub revokes a key the moment it is deleted from the App |
| Denial of service: GitHub's rate limit on token creation | One mint per claim and audience, cached, renewed only near expiry; per-claim and per-audience bounds ([ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md)) |
| Elevation: a compromised broker minting for any repository | Bounded by the installations' selected repositories and the App's ceiling, which the broker cannot change; every signature is in transit's audit, every mint in the record |
| Elevation: a direct SSH connection bypassing the token's scope | No route admits `<ghe-host>:22` (decision 6); the gateway refuses it |

## Architecture and threat model

Proposed, so not yet modeled. When implemented: CALM gains GitHub (`<ghe-host>`) as an external
system of the broker, the transit `sign` flow for the App key and the issuance record on the
telemetry flow. The threat model gains assets (the App key in transit, the issuance record), GitHub
as a trust boundary with the rows above, register row and R-8 for RS256, and the accepted risk on a
shared personal token closed for GitHub audiences.

## Questions for the maintainer

1. **Where the issuance record must survive, and for how long.** Proposed: telemetry export required
   for a `github-app` audience (refused at start with telemetry off, `dev_mode` excepted), retention
   the operator's and documented as at least the GitHub audit log's. Alternative: the log line alone,
   with log shipping as a deployment requirement the broker cannot check.
2. **The writer's ceiling.** `contents: write` alone, or `pull_requests: write` too, so an agent can
   open a pull request.
3. **The ADR-0041 GitHub path.** Refused for a host a `github-app` audience serves (one way to reach
   a host), or left to the operator to retire.
