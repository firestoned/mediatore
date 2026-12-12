<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0097: A subject is keyed on an id one upstream account system keeps unique

**Status:** Accepted · **Date:** 2026-12-11 · **Relates to:** [ADR-0017](0017-issuer-profiles.md), [ADR-0071](0071-sub-qualified-by-issuer-when-the-broker-trusts-several.md), [ADR-0072](0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)

## Context

The broker names a person by two values: the issuer's URL and `id`, the value of the issuer's
`subject_claim` in the login token (`crates/mediatore-entra/src/lib.rs`, `validate_as`). Every
ownership check compares those two (`crates/mediatore-api/src/lib.rs`), the STS derives `sub`
from `id` (with the issuer's `subject_prefix`, ADR-0071), the sandbox user and the policy
subjects are spelled from it.

Every Dex example sets `subject_claim: preferred_username`
(`deploy/overlays/homelab-example/mediatore.yaml`, `docs/guides/multi-tenant-authorization.md`).
Dex is one issuer in front of several account systems (connectors: GitHub, LDAP, Google), and a
display name is unique within one of them, not across them: a GitHub login and an LDAP uid may
be spelled the same by two different people. Dex keeps them apart in its own `sub`, which
encodes the connector and the upstream user id, and in `federated_claims.connector_id` when the
`federated:id` scope is asked for; the broker reads neither. Through one issuer with two
connectors, two people with one `preferred_username` are one subject: each can read and release
the other's claims in a namespace both reach, and both are minted the same `sub` at every STS
audience.

With one connector per issuer the display name is the account system's own unique key, and
nothing of this applies. That is the deployment the examples describe, and the one in use.

Changing what a subject is keyed on changes the sandbox user name, the policy subjects written
against the old value, `sub` at every audience, and the owner of every claim alive at the
switch: it is an identity migration, not a fix.

## Options

1. **Key Dex issuers on `sub`.** The examples and the Dex profile default to `subject_claim: sub`.
   Unique across connectors by construction. `sub` is an opaque base64 value
   (`CgZvY3RvY2F0EgZnaXRodWI`), so the sandbox user, the audit lines, the STS `sub` and every
   policy subject become unreadable unless a display value is carried beside it (ADR-0017
   already keeps `display`).
2. **A qualifier.** A new issuer key, `subject_qualifier: federated_claims.connector_id`, makes
   `id` `<connector>/<value>` (`github/octocat`). Readable, unique across connectors, and
   explicit in the configuration. Needs the CLI to ask for the `federated:id` scope, and a login
   token without the qualifier claim is refused, never read as unqualified.
3. **One issuer, one connector, enforced by configuration.** Keep `preferred_username`; refuse at
   start a Dex issuer keyed on a display claim unless the operator states that it serves one
   connector (for example `single_account_system: true`). Changes nothing for the deployments
   that are right today, and makes the multi-connector case a decision someone wrote down.
4. **Detect at login.** When a token carries `federated_claims.connector_id`, remember the first
   connector seen per `id` and refuse another. Needs state the broker does not keep, and is
   silent until the second person arrives: not preferred.

## Decision

Option 2, with option 3's refusal at start for the case that says neither. Option 1 stays
available (`subject_claim: sub` needs neither key) but is not what the examples use: its ids
are unreadable.

1. **`subject_qualifier`.** A new issuer key naming a claim by its dotted path, for Dex
   `federated_claims.connector_id`. With it the subject id is `<qualifier>/<subject_claim
   value>` (`github/octocat`): readable, and unique across the issuer's connectors. A login
   token without the qualifier claim, or with one that is empty, not a string or holds a `/`,
   is refused at the front door (`401`), never read as unqualified
   (`crates/mediatore-entra/src/lib.rs`, `IssuerConfig::subject_id`). A connector id has no
   `/`, so `<connector>/<name>` reads one way.
2. **`single_account_system: true`.** The operator's statement that the issuer serves one
   upstream account system (one Dex connector), so the display name is unique as it is. The
   id stays the bare name; nothing about the subject changes.
3. **Refused at start.** An issuer whose `subject_claim` is a display name (`preferred_username`,
   `name`, `nickname`, `given_name`, `DISPLAY_NAME_CLAIMS`) and sets neither key does not
   start, and neither does one that sets both (`IssuerConfig::check_subject_key`, called from
   `crates/mediatore/src/config.rs`). This replaces the start-up warning of the interim. The
   start log says which key is in force for each issuer.
4. **The CLI asks for `federated:id` where it exists.** Dex lists `federated_claims` in its
   discovery document's `claims_supported`; `mediatore login` then adds the `federated:id`
   scope to an OpenID login (`crates/mediatore-client/src/lib.rs`, `login_scopes`). Only Dex
   knows the scope, and Dex grants it to any client, so it is asked for at every Dex and at no
   other issuer, where an unknown scope fails the login. Dex keeps a refresh token's scopes, so
   every token the broker refreshes for the session carries the qualifier too.
5. **The examples use the qualifier.** The Dex examples, the homelab overlay, the issuers guide
   and the kind tier's Dex issuer set `subject_qualifier: federated_claims.connector_id`; the
   dev configuration against the fake identity provider states `single_account_system: true`.

Chosen for being the most secure of the readable forms: a second connector added to a Dex
later cannot merge two people, because the connector is part of the id from the first day,
and an issuer that says nothing about it does not start.

## Consequences

- **An existing deployment changes its configuration before it upgrades.** An issuer keyed on
  `preferred_username` (or another display claim) adds one of the two keys, or the broker
  does not start:
  - `single_account_system: true` when the issuer serves one connector: nothing else
    changes, not the ids, not `sub`, not the sandbox users, not the policy subjects;
  - `subject_qualifier: federated_claims.connector_id` otherwise: an identity migration. Every
    id gains the connector in front (`octocat` becomes `github/octocat`), so `sub` at every
    audience, the sandbox user name and the policy subjects written against the old value
    change, and the claims alive at the switch belong to the old id (release them before the
    restart, or let them end). The people log in again, so their session carries
    `federated:id`; a session from before the switch has no qualifier, and its next claim or
    refresh is refused until they do.
- A hand-created `AgentSandbox` (ADR-0072) names the subject id as the API server spells the
  user name. Under a qualifier the API server's claim mapping has to produce the same
  `<connector>/<name>` (structured authentication configuration, a CEL expression over
  `federated_claims.connector_id` and the name), or the admission check refuses it.
- Tests that keep it fixed: two tokens with the same `preferred_username` and different
  `federated_claims.connector_id` validate to different subjects, and a token without the
  qualifier, with an empty one or one holding `/`, is refused (unit,
  `crates/mediatore-entra/src/lib.rs`); the start check's refusals and the start log (unit,
  `crates/mediatore/src/config.rs`); over real listeners, the other connector's person gets
  `403` reading or releasing the claim, the STS mints `github/octocat` as `sub`, and a login
  without the qualifier is `401` (`crates/mediatore/tests/e2e_dev.rs`); the CLI asks a Dex for
  `federated:id` and no other issuer (`crates/mediatore-client/src/lib.rs`); against a real
  Dex, the kind tier `make kind-e2e-dex` asserts `sub` is `dex:ldap/octocat`.
- Not covered yet: a second connector in the kind tier's Dex, logging in two people with one
  name through it.
- The threat model gains a row for the multi-connector case (its owner's pass).
