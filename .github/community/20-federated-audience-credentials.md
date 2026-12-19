<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 20: An audience's credential is a federated exchange, not a stored Secret

**Status: not started** (opened 2026-12-18; first upstream and issuer exposure decided
2026-12-18: Anthropic first, the JWKS may be public). Option A of the 2026-12-16 discussion: the broker
exchanges its own STS token at the upstream's token endpoint for a short-lived, attributed
token, so an audience that federates needs no credential in a Kubernetes Secret. Option B
(JWT-SVIDs from SPIRE presented by the workload) is out of scope, for the reasons at the end.

Depends on roadmap 04 (the backends), ADR-0032 (the `secret` backend this replaces where an
upstream can federate), ADR-0055 (audiences from signed bundles), ADR-0015 and ADR-0016
(OpenBao transit, and transit `sign` already used for the Entra assertion), roadmap 19 (row
S-1, the STS's classical signature).

## The goal, in one line

Every audience whose upstream accepts a federated JWT gets a per-claim token minted at claim
time from the person's subject and the claim's identity, and the operator's long-lived key
for that audience is deleted from the cluster. The workload's view does not change: it holds
the phantom, and the proxy or the gateway places the real token (ADR-0025, ADR-0040).

## Where it is today

- **The workload already has an identity.** Each claim gets `spiffe://<td>/banlieue/claim/<uid>`
  as an X.509-SVID, at most 15 minutes, deleted on release (ADR-0027 decision 7), held by the
  loopback proxy outside the jail (ADR-0025, ADR-0027 decision 8).
- **The STS already mints the JWT an exchange needs.** `crates/mediatore-sts`: `sub` the
  person (issuer-prefixed, ADR-0071), `act` the claim's SPIFFE ID (RFC 8693), `claim_uid`,
  exactly one `aud`, a TTL capped per audience (`max_ttl_for`). Algorithm agile from the key
  (`SIGNING_KEY_TYPES`: ES256, ES384, EdDSA, PS256), roadmap 19 row S-1.
- **The JWKS is served, the discovery document is not.** `/.well-known/jwks.json` exists
  (`crates/mediatore-api/src/lib.rs`, the `jwks` route), with previous keys for rotation
  (`Sts::with_previous_keys`). No `/.well-known/openid-configuration`: AWS, GCP and most
  federating upstreams look up the issuer's discovery document first.
- **The STS signing key is a file.** `sts.signing_key_file`, mounted from a Secret. Federation
  that keeps this as-is only moves the Secret from "the Anthropic key" to "the key that mints
  Anthropic tokens".
- **Transit signing exists.** `crates/mediatore-openbao` already does transit `sign` (RSA PSS,
  SHA-256) for the Entra client assertion (`issuers[].entra.transit`, ADR-0016), with the
  broker's Kubernetes login. The STS does not use it.
- **What a federating upstream would replace.** `via: secret` audiences (ADR-0032), with the
  credential read live from a Secret in the audience's namespace or from OpenBao KV for a
  platform audience (ADR-0055). ADR-0032 names "the federation exchange" as decision 7, not
  decided, and roadmap 04 keeps it open as "the attributed end state".

## What Anthropic's workload identity federation requires (read 2026-12-18)

From the Claude Platform docs ([WIF](https://platform.claude.com/docs/en/manage-claude/workload-identity-federation),
[WIF reference](https://platform.claude.com/docs/en/manage-claude/wif-reference),
[WIF with SPIFFE](https://platform.claude.com/docs/en/manage-claude/wif-providers/spiffe)). Not read
yet: the Admin API pages for issuers, rules and service accounts.

- **The exchange.** `POST https://api.anthropic.com/v1/oauth/token`, a JSON body, the RFC 7523
  `jwt-bearer` grant: `grant_type` (`urn:ietf:params:oauth:grant-type:jwt-bearer`),
  `assertion` (our JWT), `federation_rule_id` (`fdrl_...`), `organization_id` (UUID), and
  `workspace_id` (`wrkspc_...`, required when the rule spans more than one workspace),
  `service_account_id` optional. No implicit rule search: the request names the rule.
- **The answer.** `access_token` (`sk-ant-oat01-...`), `token_type` `Bearer`, `expires_in`,
  `scope`. No refresh token. The token goes in `Authorization: Bearer`, not `x-api-key`.
- **The token's lifetime** is the lesser of the rule's `token_lifetime_seconds` (60 to 86400,
  default 3600) and **twice the assertion's remaining lifetime**, never under 60 seconds.
- **The assertion.** Asymmetric only: ES256/384/512, RS256/384/512, PS256/384/512. **EdDSA
  is not accepted.** A `kid` matching the JWKS is required. `sub`, `iat` (not in the future)
  and `exp` required; `iss` equal to the registered issuer byte for byte; `aud` checked only
  when the rule has an `audience` matcher. `exp - iat` at most the issuer's maximum (1 hour
  by default). A `jti` is accepted once per issuer (`check_jti`, on by default). At most
  16 KiB. 30 seconds of clock leeway.
- **The issuer**, registered in the Console or the Admin API, `jwks.type` one of:
  `discovery` (fetches `/.well-known/openid-configuration`, then `jwks_uri`), `explicit_url`
  (fetches a JWKS URL directly, never contacts `issuer_url`) or `inline` (the keys uploaded,
  no outbound request, no automatic refresh). Fetched URLs must be `https` on 443, a public
  DNS name resolving to public addresses; under `explicit_url` and `inline` the `issuer_url`
  is only compared as a string and may be internal. A fetched JWKS is cached: publish a new
  key at least 15 minutes before signing with it, keep the old one until its tokens expire.
- **The rule** matches on `subject_prefix` (exact, or prefix with a trailing `*`),
  `audience`, exact top-level `claims`, or a CEL `condition` over `claims` (at least one of
  the first, third or fourth). It targets one service account in one workspace with an
  `oauth_scope` ceiling: `workspace:inference` (Messages, Models) or `workspace:developer`
  (every non-admin API in the workspace), never `org:admin` for us.
- **Attribution.** The token follows its workspace's rate limits and usage attribution like
  an API key. Whether the assertion's `sub` reaches Anthropic's usage or audit logs is not
  stated; the Console's authentication history shows the issuer, rule, claims inspected and
  any deny reason per attempt. Per-person attribution therefore stays in our logs
  (claim UID, subject), not Anthropic's billing.
- **Errors.** `400 invalid_request_error` for a malformed request (no history entry); every
  assertion denial is the same `401 authentication_error`, `Authentication failed`, the
  reason only in the Console history; `403` for an endpoint outside the scope.
- **SPIFFE.** Anthropic documents JWT-SVIDs directly (option B), with a public SPIRE OIDC
  Discovery Provider. Its own warning, a `subject_prefix` of `spiffe://<td>/*` matching every
  workload, is the claim-UID problem this roadmap's "Not in this roadmap" names.

What our STS already meets: `kid`, `iat`, `exp`, `nbf`, a fresh `jti` per mint, one `aud`,
`groups` qualified by issuer, `act`, `claim_uid` (`Claims` in `crates/mediatore-sts/src/lib.rs`).
What it must not do for this audience: sign with an Ed25519 key.

## Decisions the ADR must make

These are the questions, not the answers. The ADR (ADR, then CALM, then TDD) settles them
before any code.

1. **The backend's name and shape.** A fifth `enum Backend` variant (`Federation`), an
   audience field naming the upstream's token endpoint and the exchange profile. Candidate
   profiles, each a small adapter, never a free-form template:
   - `anthropic`: RFC 7523 `jwt-bearer` as a JSON body with Anthropic's four ids
     (`federation_rule_id`, `organization_id`, `workspace_id`, optional
     `service_account_id`) as audience fields. The first and, for now, only profile;
   - `artifactory`: RFC 8693 token exchange as JSON at JFrog's `/access/api/v1/oidc/token`,
     the second profile (roadmap 22, decided 2026-12-18);
   - generic RFC 8693 token exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`), later;
   - generic `jwt-bearer` (RFC 7523, form-encoded), later;
   - AWS STS `AssumeRoleWithWebIdentity` (the answer is a credential triple, which needs
     SigV4 at the placement point; see decision 6), later;
   - GCP workload identity federation (STS exchange, then optionally service account
     impersonation).
2. **Which token goes upstream.** A dedicated mint per exchange (its own `aud`: the
   upstream's expected audience, not the mediatore audience name; its own short TTL, a
   few minutes, used once) rather than the token the workload's phantom would otherwise
   swap for. Anthropic gives at most twice the assertion's remaining life, so the
   assertion's TTL sets the upstream token's: a 5-minute assertion yields at most 10
   minutes, then a fresh exchange with a fresh `jti`. The assertion's TTL must stay under
   the issuer's maximum (1 hour by default). What `sub` the upstream's rule keys on: the person (attribution, per-person
   rules) or a fixed per-audience subject (one rule for everyone, same reach as today's
   shared key). Recommendation to argue: the person, with the claim in `act`. At Anthropic
   the rule can then gate on a group with a CEL `condition` over `claims.groups`, and match
   our `aud` with its `audience` matcher (always set, per Anthropic's own warning). Usage is
   billed to the workspace either way; per-person attribution is our log line, not theirs.
3. **Where the signing key lives.** OpenBao transit, the key never in the broker's memory or
   in a Secret. Transit `sign` gives RSA PSS today (PS256, which Anthropic accepts); ECDSA
   P-256/P-384 keys are a transit option to confirm. Not Ed25519: Anthropic refuses EdDSA. The JWKS is then derived from transit's public key, and rotation is
   transit's `rotate` plus the existing previous-keys publication.
4. **How upstreams reach the issuer.** The issuer URL and its discovery document plus JWKS
   must be known to the upstream. Anthropic offers three ways, so the options are:
   - `discovery`: the broker (or a static copy) serves the discovery document and the JWKS
     publicly on 443;
   - `explicit_url`: only a JWKS at a public URL (object store, static site), refreshed on
     rotation; the `issuer_url` may stay internal;
   - `inline`: the JWKS uploaded through the Admin API, nothing public at all, rotation an
     Admin API call (automatable, but an Admin key to hold).
   Recommendation to argue: `explicit_url` from a static copy; the broker stays off the
   public internet, and rotation is a publish 15 minutes ahead of signing. Which issuer URL, and who may write that location,
   is the trust root of every federated audience and is a threat-model asset. Public
   exposure is decided (2026-12-18); the mechanism is not.
5. **Caching and revocation.** The upstream token is cached per claim and audience, no
   longer than its own expiry, the audience's `max_ttl` and the claim's deadline, and dropped
   on release (ADR-0099, ADR-0102 for cutting a running claim). What the upstream's own
   revocation offers, per upstream.
6. **Where it is placed.** Unchanged: `inject: proxy` or `inject: gateway`. For Anthropic
   the header moves from `x-api-key` (today's `via: secret`) to `Authorization: Bearer`;
   `anthropic-beta` and the other extra headers stay. The exception is
   an answer that is not a bearer header (AWS keys need request signing): either out of
   scope for the first ADR, or a placement profile of its own. Recommendation: out of scope,
   bearer-token upstreams first.
7. **Post-quantum posture.** The upstreams speak JOSE: the exchange JWT is classical. Each
   federated upstream extends roadmap 19 row S-1 (or gets its own row) and threat-model R-8,
   in the same commit. The TLS to the token endpoint is the "far end not ours" case:
   `mediatore_proto::tls`, hybrid offered first.
8. **Fail closed.** An exchange that errors, times out or answers without a token refuses
   the credential (`502`/`503` to the proxy, never a fallback to a stored key). An audience
   is `via: federation` or `via: secret`, never both.

## Phases

### Phase 0: confirm the upstreams

- [x] Anthropic's exchange read from its docs (2026-12-18): the section above.
- [ ] Read the Admin API pages for issuers, rules and service accounts, for the inline
      option's rotation call and for what a rule change needs.
- [x] First upstream: **Anthropic** (decided 2026-12-18). Its exchange is the one profile
      phase 3 builds; the others in decision 1 wait for a second upstream.
- [x] Issuer exposure: **the discovery document and JWKS may be public** (decided
      2026-12-18). Decision 4 still chooses how (the broker serving them, or a static copy);
      either way only those two documents are public, never another broker route.
- [ ] List today's `via: secret` audiences and mark each: federates (which profile), can use
      OpenBao dynamic secrets (out of scope here), or stays a Secret.

### Phase 1: ADR and CALM

- [ ] ADR: "An audience's credential is a federated exchange of the broker's token, signed
      in OpenBao", deciding 1 to 8 above, with a STRIDE section and a post-quantum paragraph.
      It closes ADR-0032 decision 7 and amends ADR-0003 (a fifth backend).
- [ ] CALM: the token endpoint per federated upstream as an external system; the issuer
      documents' location as a node; the flow broker to upstream token endpoint; the STS
      signing moved to OpenBao. `make calm-validate`, `make calm-diagrams`.

### Phase 2: the issuer (TDD)

- [ ] `/.well-known/openid-configuration` from the STS's issuer and JWKS URL (or the static
      export of both, per decision 4), with a test that it and the JWKS agree.
- [ ] The STS signs through transit: a signer trait with the file key and the transit key
      behind it, the JWKS derived from transit's public key, a startup probe that signs and
      verifies (as the Entra signer does). Tests against the testkit's fake OpenBao.
- [ ] Rotation: transit `rotate`, the previous key kept in the JWKS for one maximum token
      lifetime, a test that a token signed before the rotation still verifies.

### Phase 3: the backend (TDD), Anthropic's profile first

- [ ] `Backend::Federation`, the audience fields, refused on an issuer and next to
      `secret_file`; the configuration and the bundle path (ADR-0055) both carry it, and the
      shadow comparison treats it as any audience.
- [ ] The exchange client: the `anthropic` profile first, TLS through
      `mediatore_proto::tls`, bounded timeouts, no redirects followed, the answer's token
      never logged (log the audience, claim UID, subject, the upstream's token lifetime).
- [ ] The cache keyed by claim and audience, bounded by the three expiries, dropped on
      release and on a cut.
- [ ] The testkit gains a fake federating token endpoint as strict as the real one: checks
      the signature against the published JWKS, `kid` required, `iss` byte for byte, `iat`
      and `exp` with 30 seconds of leeway, `exp - iat` under the issuer's maximum, EdDSA and
      HMAC refused, a `jti` once, the rule's matchers, the lifetime rule (lesser of the
      rule's and twice the assertion's remaining life, at least 60 seconds), and every
      denial the same opaque `401`. A fake more permissive than the upstream is a bug.
- [ ] e2e (`crates/mediatore/tests/e2e_egress.rs` or a new `e2e_federation.rs`): the phantom
      swapped for the exchanged token at the proxy and at the gateway; a released claim's
      cached token not served; the exchange down returns an error and no stored key is used;
      wrong audience, wrong subject, expired token refused at the fake.

### Phase 4: live

- [ ] kind tier: the fake endpoint in the cluster, the issuer documents served the way decision
      4 chose, a claim using the audience through a gateway.
- [ ] Live against Anthropic with an organisation federation rule for the deployment's issuer: a
      claim's workload gets an answer, the upstream's audit shows the person's `sub`, the
      old `via: secret` key for that audience deleted from the cluster and revoked at the
      upstream. Evidence recorded in `docs/guides/testing.md`.

### Phase 5: docs and threat model

- [ ] README status table, `docs/guides` (configuring a federated audience, publishing the
      issuer documents, rotating the transit key), the audience bundle schema in notaio if it
      needs a field.
- [ ] Threat-model full pass: new assets (the transit signing key, the issuer documents'
      location), the token endpoint as a new external system and trust boundary, STRIDE rows,
      R-8 and the ADR-0032 accepted risk ("a shared long-lived key has no per-subject
      revocation") narrowed for federated audiences. Header bumped, §10 row added.
- [ ] Roadmap 19: S-1 extended or a new row per federated upstream.

## Acceptance

For the first upstream: no Secret or OpenBao KV entry holds a credential for that audience;
each claim's request reaches the upstream with a token minted for that claim, naming the
person, that stops working at the claim's end or within the upstream token's lifetime; the
STS signing key exists only in OpenBao transit; a failed exchange refuses the request and
never falls back; the threat model and roadmap 19 say all of it.

## Not in this roadmap

- **Option B, JWT-SVIDs from SPIRE presented by the workload.** A bearer token inside the
  jail reopens R-3; upstream rules cannot match a random claim UID, so they would match the
  `/banlieue/claim/*` prefix and give every claim the same reach; it needs a SPIRE JWT key
  (mediatore issues no JWT-SVIDs, ADR-0031) and a public discovery endpoint for the trust
  domain.
- **OpenBao dynamic secrets** for upstreams that cannot federate (registries with basic auth,
  databases, AWS keys): a later roadmap, same backend family. GitHub, which cannot
  federate either, is roadmap 21 (per-claim App installation tokens, attributed by a hash
  join).
- **Request signing at the placement point** (AWS SigV4), unless decision 6 takes it in.
- **The person's own sessions** (ADR-0013, ADR-0035, ADR-0096): refresh tokens sealed per
  claim are a delegation, not a stored operator credential, and federation does not replace
  them.
