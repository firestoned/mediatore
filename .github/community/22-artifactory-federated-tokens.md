<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 22: An Artifactory audience on per-claim tokens from JFrog's OIDC exchange

**Status: not started** (opened 2026-12-18; the first deployment, confirmed 2026-12-18: licensed
for the OIDC exchange, Artifactory self-hosted, its users keyed on their LDAP login). The Artifactory counterpart of roadmap 21, but
not the same shape. GitHub accepts only tokens it issued, so roadmap 21 mints App tokens and
recovers the person by a hash join. **JFrog federates**: it accepts a JWT from a registered
OpenID Connect issuer and exchanges it for a JFrog access token, and an identity mapping can
make that token **act as the person's own Artifactory user**. So Artifactory is a second
profile of roadmap 20's federation backend, with native attribution and no hash join.

Depends on roadmap 20 phases 1 and 2 (the federation ADR, the discovery document, the STS
signing in OpenBao transit). Replaces, for Artifactory, ADR-0043's person's registry
credential and any `via: secret` Artifactory key (ADR-0032).

## What JFrog offers (read 2026-12-18)

From docs.jfrog.com: *OpenID Connect Integration*, the REST references for creating an
integration, an identity mapping and the token exchange, *Access Tokens*, *Revoke Token by
ID*, and the use-case article on dynamic identity mapping.

- **Licence: Enterprise X and Enterprise+ only.** The first thing to confirm.
- **The integration** (`POST /access/api/v1/oidc`, admin): provider type `generic` for an
  issuer that is not GitHub or Azure; `issuer_url`; `audience` (checked when set). **Keys come
  only from the discovery document**: JFrog fetches
  `<issuer_url>/.well-known/openid-configuration`, then its `jwks_uri`, over HTTPS from the
  JFrog instance. No upload of keys. The JWKS is cached and refetched at once on an unknown
  `kid`, so rotation needs no action in JFrog (publish the new key beside the old first).
  Signing algorithms accepted: not stated.
- **Verification**: signature, `exp`, `iss`, and `aud` when the integration has one. `nbf`,
  `iat`, `jti` are not stated as checked; replay is not stated.
- **The exchange** (`POST /access/api/v1/oidc/token`, JSON, **no JFrog credential**):
  `grant_type` `urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token_type`
  `urn:ietf:params:oauth:token-type:id_token`, `subject_token`, `provider_name`, optionally
  `project_key` and `identity_mapping_name` (evaluate one mapping only). The caller cannot ask
  for a scope or audience. The answer: `access_token`, `token_type`, `expires_in`,
  `issued_token_type`, `username`. No refresh token. No mapping matched is `403`.
- **Identity mappings** (`POST /access/api/v1/oidc/<provider>/identity_mappings`): a `claims`
  filter (every claim must match; wildcards, arrays, nested claims from 7.161.5) and a
  `token_spec`: `scope` (`applied-permissions/user`, `applied-permissions/groups:<g>`, project
  roles), `username` or **`username_pattern` templated from a claim** (`{{claim}}`, with a
  regex rewrite after `|`), `groups_pattern(s)`, `audience`, `expires_in` (default 3600, max
  86400). Priority decides between mappings, project-scoped ones first.
- **Attribution**: with `scope: applied-permissions/user` and `username_pattern`, the token
  acts as that user and the username shows in JFrog's logs and as *Deployed By*.
- **Two traps, from JFrog's own docs**:
  - a username that does not exist becomes a **transient user** that inherits every group set
    to *Automatically Join New Users*, without any check that the user exists;
  - a mapping without a `claims` filter lets anyone who can present a token from the issuer
    get the mapping's access.
- **Revocation**: `DELETE /access/api/v1/tokens/<id>`, but a token whose expiry is below
  `revocable-expiry-threshold` (default 6 hours) **cannot be revoked**; it lives to its
  expiry. A one-hour exchanged token is therefore not revocable by default.
- **Using the token**: `Authorization: Bearer` for the REST API; Basic with the returned
  `username` and the token as password for package clients (Docker, npm, pip, Maven, Helm,
  Go), the standard access-token rule ("the same user name provided when creating the token").
- **Rate**: keep exchanges below 40 per second.

## How it compares with roadmap 21

| | GitHub (roadmap 21) | Artifactory (this roadmap) |
|---|---|---|
| Upstream accepts our JWT | No | Yes, a generic OIDC integration on the broker's issuer |
| Key that mints | GitHub App key in transit, RS256 | The STS key in transit (roadmap 20) |
| Audit actor | App bot; the person by hash join | **The person**, through `username_pattern` |
| Per-claim scope | Repository ids and permission map in the request | The person's own permissions, or a group scope from the mapping; the gateway's path rules on top |
| Revocation at release | `DELETE /installation/token` | Not by default (below the 6 h threshold): a short `expires_in` bounds it |
| Per-person secret | None | None |
| Needs from the upstream owner | An App, installed on selected repositories | An integration and identity mappings; Enterprise X or Enterprise+ |

## Decisions the ADR must make

Recommendation: these become the Artifactory profile section of roadmap 20's federation ADR,
not an ADR of their own, since the backend, the issuer and the signer are shared.

1. **The profile.** `artifactory`: RFC 8693 token exchange as JSON, `provider_name` and
   `identity_mapping_name` from the audience definition, the answer's `username` kept with
   the token for Basic placement.
2. **Which username, and from where.** *Known 2026-12-18: Artifactory's users are LDAP
   logins, and the token Dex issues already carries the LDAP login: its `preferred_username`
   is the directory's `sAMAccountName` under another name (confirmed 2026-12-18). So the STS copies the
   verified `preferred_username` into the assertion and the mapping uses it unchanged,
   `username_pattern: {{preferred_username}}`; no rewrite, no Entra change. Left to check:
   case (Artifactory's comparison of logins against the claim's spelling).*

   *A login that maps to no existing Artifactory user is a transient user: with auto-join
   empty (decision 3) it holds no permission, so a wrong mapping fails closed rather than
   granting.*

   The general rule: `username_pattern` reads a claim of our assertion. Our
   `sub` is issuer-qualified (ADR-0071) and is not an Artifactory username, so the assertion
   needs a claim the Artifactory user is keyed on (the Entra UPN or the directory login that
   Artifactory's users come from). It must come from the **verified upstream token**, under an
   issuer setting that names it, never from `Subject::display` (informational only). The ADR
   decides the claim's name in our assertion and how a rename upstream is handled (ADR-0097's
   concern: a login can be reused; Artifactory keys users on the login anyway).
3. **Closing the transient-user trap.** Either *Automatically Join New Users* is empty on the
   instance (an operator check, documented, probed at start if an API allows), or the mapping
   uses a group scope with no username (strict scope, no per-person attribution in JFrog). The
   recommendation to argue: per-person user scope, with auto-join emptied, because attribution
   is the point.
4. **The mapping's claims filter.** Always set: our `iss` is the integration's, plus `aud` (the
   integration's audience), plus the audience name in our assertion, so a token minted for
   another audience cannot be exchanged here; optionally a group (`groups` claim) per mapping
   for reader and writer mappings.
5. **Lifetime and revocation.** `expires_in` short (15 minutes proposed), renewed with 30
   seconds left, the cache dropped at release. Release cannot revoke a token below the
   threshold; the threat model says so. The alternative, lowering
   `revocable-expiry-threshold` so exchanged tokens are stored and revocable, is the
   operator's choice and is named, not required.
6. **Placement.** `inject: gateway`. Bearer on the REST API; Basic `<username>:<token>` for
   package clients; for Docker, the registry's token challenge answered at the gateway with
   that Basic pair (ADR-0043's machinery, ADR-0082 for the challenge).
7. **Reachability of the issuer.** *Known 2026-12-18: self-hosted, so the issuer stays
   internal; nothing is published for JFrog. The instance must reach the broker's discovery
   document and JWKS over HTTPS, and its JVM must trust the broker's certificate chain (the
   deployment's internal CA in Artifactory's truststore).* JFrog fetches the discovery document itself, so the issuer
   URL must be HTTPS and reachable from the JFrog instance. A self-hosted Artifactory on the
   internal network can reach an internal issuer (nothing public); JFrog's SaaS needs a public
   issuer host, which roadmap 20's static copy already provides. Unlike Anthropic, no
   `explicit_url` mode: the discovery document must sit at the issuer URL itself.
8. **Algorithms.** Not stated by JFrog; the first live exchange confirms which of ES256 and
   PS256 it accepts. Never EdDSA until proven (Anthropic refuses it, so roadmap 20 already
   avoids it).
9. **Fail closed.** `403` from JFrog (no mapping matched) refuses the credential; no fallback
   to a stored key or the person's delegated credential.

## Phases

### Phase 0: confirm

- [x] Licence: covered (confirmed 2026-12-18).
- [x] Self-hosted (confirmed 2026-12-18): the issuer stays internal (decision 7).
- [x] Users keyed on their LDAP login (confirmed 2026-12-18).
- [ ] The Artifactory version (nested claims need 7.161.5; project-scoped mappings 7.94;
      `op:replaceAll` 7.130.0).
- [x] `preferred_username` in Dex's token is the LDAP login (`sAMAccountName`), confirmed
      2026-12-18 (decision 2).
- [ ] Case: a login whose claim spelling differs in case from the Artifactory user still
      resolves to that user (hand exchange).
- [ ] **LDAP groups on an exchanged token.** Artifactory attaches LDAP group membership to a user
      at LDAP login. Test with the hand exchange: a user who has never logged in to Artifactory
      (does the token see their LDAP groups, or act as a transient user?), and a user whose LDAP
      groups changed since their last login (current or stale permissions?). If permissions
      come only from LDAP groups refreshed at login, the mapping needs `groups_pattern` from our
      `groups` claim instead, or an LDAP group sync on the instance.
- [ ] The broker's discovery document and JWKS reachable from the Artifactory host over HTTPS,
      its chain in Artifactory's truststore.
- [ ] The instance's *Automatically Join New Users* groups (decision 3).
- [ ] `revocable-expiry-threshold` on the instance (decision 5).
- [ ] A hand exchange: a JWT signed with a test key behind a test discovery document, an
      integration and a mapping with `username_pattern`, the token used for a REST call and a
      `docker pull`, the username in JFrog's access log. Record which algorithm passed.
      Evidence recorded in `docs/guides/testing.md`.

### Phase 1: ADR

- [ ] The Artifactory profile section in roadmap 20's federation ADR (decisions 1 to 9), with
      its STRIDE rows; or an ADR of its own if roadmap 20's ADR is already accepted by then.

### Phase 2: build (TDD), after roadmap 20 phase 2

- [ ] The username claim in the STS assertion, from a named, verified upstream claim, refused
      at start when the issuer does not name one.
- [ ] The `artifactory` exchange profile; the answer's `username` and `expires_in` checked
      (a missing username, or one that is not the claim we sent, refuses).
- [ ] A fake JFrog in the testkit as strict as the real one: discovery-document key fetch,
      `iss` and `aud`, the mapping's claims filter, `username_pattern`, `403` on no match, the
      token refused after its expiry.
- [ ] Placement: Bearer for REST, Basic for package clients, the Docker token challenge.
- [ ] Negative tests with zero calls to the fake: a claim without the audience, a subject
      whose issuer names no username claim, a bundle that does not verify.

### Phase 3: live

- [ ] kind tier against the fake.
- [ ] Live on `<artifactory-host>`: a claim pulls an image and a package and publishes one
      artifact through a gateway with no stored credential; JFrog shows the person as the
      actor and *Deployed By*; the token stops working at its expiry.
- [ ] The person's delegated registry credential (ADR-0043) and any `via: secret` key for
      Artifactory retired on that deployment.

### Phase 4: docs and threat model

- [ ] `docs/guides`: the integration, the mappings with claims filters, auto-join emptied, the
      username claim.
- [ ] Threat-model pass: JFrog as an external system and trust boundary; STRIDE rows (an
      exchanged token stolen from a gateway lives to its expiry, not revocable at release
      below the threshold; a mapping without a claims filter; the transient-user trap); the
      issuer documents as an asset shared with roadmap 20. Roadmap 19: the STS signature row
      (S-1) now covers JFrog too.

## Acceptance

On `<artifactory-host>`: no Artifactory password, API key, access token or Basic login exists
in Kubernetes, OpenBao KV, a VM or a jail; each claim's Artifactory access is a token exchanged
for that claim, acting as the person, at most 15 minutes old; JFrog's logs name the person; a
failed exchange refuses and never falls back; the mappings all carry a claims filter and the
instance has no auto-join group, or the ADR's alternative is in place.

## Not in this roadmap

- **A JFrog admin token used to mint per-user tokens** (`POST /access/api/v1/tokens` with a
  `username`): it works without the Enterprise X licence, but it is a standing admin
  credential in Bao that can mint for anyone, which federation removes. The fallback if the
  licence is not there, with its own ADR.
- **JFrog's GitHub Actions or Azure provider types**, unless the gh-aw endpoint of roadmap 21
  section 7 needs them.
