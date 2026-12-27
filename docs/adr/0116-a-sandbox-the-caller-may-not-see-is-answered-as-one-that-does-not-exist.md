<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0116: A sandbox the caller may not see is answered as one that does not exist

**Status:** Accepted · **Date:** 2026-12-26

Amends [who may claim](0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md) decision 5
(another subject's sandbox was `403 claim belongs to another subject`) and
[the workload output](0045-a-sandbox-workloads-output-streamed-to-its-owner.md) decision 5 (the same `403` on the
output route). Changes no identity, token shape, SPIFFE ID, storage contract or route; changes the status and body of
one refusal on three user routes.

## Context

The user API has three routes that name an existing sandbox: `GET /v1/claims/{name}`, `DELETE /v1/claims/{name}` and
`GET /v1/claims/{name}/logs`. All three go through `owned_sandbox` (or `owned_claim` under `dev_mode`) in
`crates/mediatore-api/src/lib.rs`. Before this decision they answered four cases three ways:

| Case | Status | Detail |
| --- | --- | --- |
| a name that is not an RFC 1123 label | `404` | `no such sandbox` |
| a namespace the caller's groups do not admit | `404` | `no such sandbox` |
| no sandbox of that name in an admitted namespace | `404` | `no sandbox named <name>` (under `dev_mode`, the store's error) |
| another subject's sandbox in an admitted namespace | `403` | `claim belongs to another subject` |

ADR-0046 decision 5 made the last row a `403` on purpose: the broker's names are random, so the name was not treated
as a secret and the subject check was the control. That reasoning holds for a guess. It does not hold for a name that
leaks: a name in a ticket, a log line, a shell history or a screen share tells anyone in the same namespace's groups,
by the `403`, that the sandbox exists and is still there, and, by asking again later, when it is gone. It also does not
hold for a sandbox created through the Kubernetes API, whose name its creator chooses and which may be guessable. The
rest of the decision already hides existence from a caller outside the namespace (the two `404` rows answered before
any read); a caller inside it was the one left with an oracle.

The second and third rows also differed in the detail, so even the `404`s told "not admitted" from "admitted, not
there".

## Decision

1. **Another subject's sandbox is `404 not_found`, detail `no such sandbox`, on all three routes.** The same status and
   the same body, byte for byte, as a sandbox that does not exist. Nothing in the response separates "not yours" from
   "not there".

2. **The four cases of the table give one answer.** A name with no sandbox now carries the detail `no such sandbox`
   too, not the name and not the store's error, so the two `404`s of the old table merge with the new one. Under
   `dev_mode` a store error other than "not found" is the store's `503`/`500` (as every other route answers it), not a
   `404` that hides an outage.

3. **The broker's log still tells them apart.** Another subject's request is one `warn` line, `sandbox refused: it
   belongs to another subject; answered as no such sandbox`, naming the sandbox, the namespace and the caller's subject
   and issuer (never a token). The output route keeps its `workload output read refused` line with the reason
   `not_found`. An operator can see an attempt on someone else's sandbox; the caller cannot.

4. **The read still happens before the subject check.** The broker reads the sandbox in both the "not there" and the
   "not yours" case, so the two take the same path up to the comparison; no extra read or delay is added to either.

5. **Where `403` stays, and why.** Every other `403` of the broker refuses something whose existence the caller already
   knows or never learns from the answer:

   | Route | `403` when | Kept because |
   | --- | --- | --- |
   | `POST /v1/claims` | the group gate, the namespace (ADR-0046 decision 6, one body for unlisted and unqualified), the policy, `subject_blocked` | a create names no existing object; the namespace refusal is already one body whatever the namespace's state |
   | `POST /v1/token` | `unknown claim`, `claim revoked or expired`, `no_credential`, `placed_at_gateway`, `sessionless_refused`, `session_revoked`, `policy_changed` | the caller is the claim: the uid is in its own SVID, so the claim's existence is not news to it |
   | `GET /v1/me`, `POST /v1/me/report`, `/exit`, `/logs`, `/trip` | a peer that is not a registered node, or not this claim's node | the refusal is decided on the peer's identity before any claim is read; the node asks about itself |
   | `POST /v1/nodes` | the peer is not `banlieue/node/<key>` for the key sent | the peer's own identity against the body it sent; no record is consulted to answer |
   | `GET /v1/gateway/claims/{uid}`, `POST .../credential`, `POST /v1/gateway/decisions` | a peer that is not a gateway authorizer | decided before the uid is parsed or read ([the authorizer's identity](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) decision 3, tested by `the_plain_gateway_identity_is_refused_on_both_gateway_routes_before_the_claim_is_looked_up`); an authorizer already gets `404` for an unknown or ended claim |
   | `POST .../credential` | `not_placed_at_gateway`, the bundle refuses | asked by an authorizer about a claim it was told is live |

   A route that answers `403` for "exists, not yours" on a resource the caller names by a key it did not get from its
   own identity is not allowed after this ADR; a new route that names such a resource gives the `404` of decision 1.

## Consequences

- A client that told "another subject" from "no such sandbox" by the status no longer can. The CLI never did (it prints
  the broker's status and body); `mediatore-client`'s documentation is updated. Low Tide, which reads records and
  Secret labels rather than these refusals, is not affected.
- The `403` disappears from three operations of `docs/api/openapi.json`; their `404` description lists the four cases.
  An integration that branched on that `403` sees a `404` instead: it should already treat `404` as "nothing for you
  here".
- An owner who mistypes a name in a namespace someone else's sandbox uses gets `404`, as before for a free name; nothing
  changes for them.
- The diagnostic for "why can I not see this sandbox" moves to the broker's log, which only an operator reads. That is
  the intent.

## Proof

- `crates/mediatore/tests/e2e_dev.rs`: `another_subjects_sandbox_is_answered_as_no_such_sandbox` (over real HTTP,
  `dev_mode`: `GET`, `DELETE` and `GET .../logs` for another subject's sandbox give the status and body of a name that
  does not exist, and the owner still reads the sandbox after the refused delete); the two output-route assertions
  (live and released claim) and `a_qualified_issuer_keeps_one_name_at_two_connectors_apart` (the same name at another
  connector is another subject) now expect `404`.
- `crates/mediatore/tests/e2e_sandbox.rs`: `another_subjects_sandbox_and_an_unknown_name_are_the_same_404` (over the
  Kubernetes front door).
- `crates/mediatore-api/src/lib.rs`: `another_subject_in_the_same_namespace_is_no_such_sandbox` (tenant namespaces;
  `GET` and `DELETE` bodies equal the missing name's), `an_admin_namespace_member_cannot_get_or_delete_a_tenants_claim`
  (a caller qualified for the namespace and not the subject) and
  `a_read_of_workload_output_logs_the_claim_and_the_subject_and_never_the_text` (the `404`, the `not_found` refusal line,
  the other-subject `warn` line, no token in the log).
- `crates/mediatore-api/src/openapi.rs`: `reading_deleting_and_the_output_of_a_named_sandbox_document_no_403`.

## Alternatives considered

- **Keep `403` (ADR-0046 decision 5 as written).** Rejected: it is an existence oracle for anyone in the namespace's
  groups who holds a name, and the rest of the decision already pays for hiding existence elsewhere.
- **`404` with a distinct detail (`not yours`).** Rejected: the detail is the oracle.
- **`404` only on `GET`, `403` kept on `DELETE`.** Rejected: `DELETE` answers the same question; a caller would ask it
  instead.
