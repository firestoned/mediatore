<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 04: Token backends live

**Status: in progress.** Both delegation paths issue real tokens (runbook Parts 4/4b);
deletes threat-model accepted risk **R-2**. The Dex half is built
([ADR-0013](../../docs/adr/0013-dex-session-delegation.md), 2026-10-14), the transit
sealer ([ADR-0015](../../docs/adr/0015-transit-sealer.md), 2026-10-15) and the Entra half
([ADR-0016](../../docs/adr/0016-entra-on-behalf-of.md), 2026-10-16) too; what is left is
the live run against a tenant, by hand.

- [x] Dex path first (everything before OBO is testable without Entra): the refresh token
      is delegated with `POST /v1/claims`, sealed with the `AgentSandbox` UID into a
      `sessions` row and moved into the record by the reconciler; every `POST /v1/token`
      refreshes it first (rotation re-sealed, the fresh groups minted) so upstream
      revocation propagates, then mints STS (ADR-0013; `crates/mediatore/tests/e2e_session.rs`)
- [x] `mediatore login` (PKCE with a loopback redirect, as mediatore's own public
      client; `offline_access` for the refresh token), `sandbox create` (delegates and
      forgets the refresh token), `sandbox get`, `sandbox delete`, `session`
      (`crates/mediatore-client`, tested against the fake issuer's authorization-code
      flow; subcommands of the one binary since ADR-0014)
- [x] Refusal handling: `invalid_grant`, a fresh ID token outside the group, or one naming
      another subject releases the claim at once (entry retracted, record revoked,
      envelope dropped) and answers `403 session_revoked`; an issuer outage is
      `503 upstream_unavailable` and revokes nothing (runbook 5.6 rule 5)
- [x] Per-claim rate limiting on `/v1/token`: a token bucket per claim UID,
      `token.rate_per_minute` (default 10), `429 rate_limited` before any upstream call
- [x] Dex in kind (`make kind-e2e-dex`, 2026-10-15): a real Dex over TLS the broker
      verifies with `issuers[].ca_file`, a glauth directory behind its LDAP connector, the
      real CLI driven from a pod by the testkit's `dex-driver` (`mediatore login --ca-file`
      with PKCE and the loopback redirect, then `mediatore sandbox create`); every issue
      refreshes at Dex first; the runbook 8.7 negative case "Dex org removal" is a group
      change in the directory, and a deleted refresh token at Dex is the other refusal
- [x] Entra OBO (ADR-0016, 2026-10-16): the caller's access token exchanged On-Behalf-Of
      at claim creation (`offline_access` plus the first `entra-obo` audience's resource,
      mediatore's own when the claim names none), the refresh token sealed and parked like
      a Dex session; every issue a `refresh_token` grant for the audience's resource, the
      token for mediatore itself validated like a login for an `sts` audience, Entra's
      token handed over unread for an `entra-obo` audience, no re-issue and no cache (the
      "15-minute cap" is Entra's own lifetime, reported as is); the client assertion
      PS256 with `x5t#S256`, signed by a key file, by OpenBao transit (`sign`, PSS) or
      presented as a federated ServiceAccount token, exercised at startup; the fake
      issuer playing Entra and the fake OpenBao signing (`crates/mediatore/tests/e2e_entra.rs`)
- [x] OpenBao transit `Sealer` (ADR-0015, 2026-10-15): the work shape, where the broker
      never holds the wrapping key; a derived transit key with the binding UID as context,
      Kubernetes auth with a projected token (audience `openbao`), a startup probe, an
      outage as `503 sealer_unavailable`; every kind tier runs the broker on the OpenBao
      `make kind-openbao` brings up; the local key file stays the homelab shape
- [x] Issuer profiles (ADR-0017, 2026-10-21): the session path is any OIDC issuer, not
      Dex's alone; `mediatore login --scope/--auth-param/--client-secret-file`, the
      secret on refreshes, `groups_claim`; Google and Auth0 as fake profiles with the
      real login code run against them (`crates/mediatore/tests/e2e_issuers.rs`); the
      issuers guide covers GitHub-through-Dex, Google, Auth0 and Entra
- [ ] A third backend, `via: secret`: an operator-held credential for an audience, read from
      a mounted Secret at start, handed to the proxy by `POST /v1/token` with the header it
      goes in (`authorization` as a bearer, or a named header such as `x-api-key`), the
      phantom recognised in that header too and the owned headers stripped on every route;
      never in the jail. The first use is Claude from inside the sandbox: the SDK or Claude
      Code pointed at the proxy with `ANTHROPIC_BASE_URL` and the phantom as
      `ANTHROPIC_AUTH_TOKEN`. [ADR-0032](../../docs/adr/0032-operator-held-credentials-as-an-audience-backend.md)
      accepted and implemented 2026-11-08 (`e2e_egress.rs`: the phantom in `x-api-key` and
      in `Authorization` both swapped for the operator's key, the beta header beside it, a
      foreign key refused on every route, one fetch for two requests, the credential absent
      from the subject). Live 2026-11-09 on the homelab (v0.2.0-rc.8, the key in a mounted
      Secret, audience `anthropic` in `x-api-key`): Claude answered from inside the jail, by
      curl and by the example image through the SDK, `credential=true` at the proxy, the
      tunnel through a gateway, the key never in the jail, a GET outside the rules 403, a
      baked key 401 ([testing](../../docs/guides/testing.md), section 5 of the live proofs).
      Open: the federation exchange (the STS token for a short-lived Anthropic one) as the
      attributed end state
- [x] Audiences from signed `SandboxAudience` bundles (ADR-0055, notaio ADR-0020), implemented
      2026-11-20: `policy.audience_definitions` (`config`, `shadow`, `bundles`); notaio's audience
      bundles verified and floored under the same keys, held as one catalog every request reads;
      team audiences locked to their namespace and granted only by its policies; credentials read
      live from a Secret in the audience's namespace or from OpenBao KV for a platform audience,
      with no restart for any change. Live in kind (`make kind-e2e-gateway-audience`, notaio
      v0.7.0-rc.1). Open: a `caRef`, an operator-held credential in `basic` format, the
      provenance on the issuance line (R-57), and a live deployment's migration through `shadow`
- [ ] The live run against a tenant (`crates/mediatore/tests/live_entra.rs`, ignored,
      by hand): the exchange, the refresh for mediatore's own resource, the refresh for
      a downstream audience, a revoked Entra session answering `invalid_grant`; the
      negative cases of runbook 8.7 that need the real backend. Until it is green the
      threat model keeps R-2 as "proven against the fake only"

## ADR-0097 to ADR-0099: qualified subjects, the long-lived opt-in, cutting a running claim (2026-12-12)

[ADR-0097](../../docs/adr/0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md),
[ADR-0098](../../docs/adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md) and
[ADR-0099](../../docs/adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md), accepted and built 2026-12-11.

- [x] `subject_qualifier` or `single_account_system: true` on an issuer keyed on a display name, or no
      start; `federated:id` asked of a Dex (unit, e2e, `make kind-e2e-dex`)
- [x] `allow_long_lived_on_vm` on a proxy-placed `via: secret` or `via: delegated` file audience;
      `max_ttl` at most 3600 s
- [x] Every backend waits for the session check; `sessionless` per `secret` audience; `SubjectBlock`;
      `mediatore revoke subject`, `claim`, `node`, `blocks` and `lift`; `deploy/responder`; the
      stale-Lease refusal and two Lease gauges (kind sandbox, watcher and dex tiers)
- [x] Threat model pass (2026-12-12): R-115 closed, R-35 revised, R-119 and R-123 to R-125 new
- [ ] The notaio half of ADR-0098: `allow_long_lived_on_vm` in notaio's audience schema
      (`sandboxpolicy-types`) and its lint an error without it; then the broker refuses such a bundle
      audience as inadmissible (threat model R-129)
- [ ] v0.5.12: the old `mediatore revoke --claim`, `--ban-node` and `--subject` aliases removed
      (`OLD_FORM_REMOVED_IN`, `crates/mediatore/src/revoke.rs`)
- [ ] A second connector in the kind tier's Dex, two people with one name logged in through it
      (ADR-0097 consequences)
