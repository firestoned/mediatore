<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Threat Modeling

> `docs/security/threat-model.md` is a living document and the **last step of the ADD
> cycle**. After implementing any ADR, walk **every** section — components, assets,
> actors, trust boundaries (including the Mermaid diagram), STRIDE tables, hardening,
> accepted risks — not just the table that obviously changed.

## Requirements for a pass

1. Every new or changed threat maps to a **control that exists** in `crates/` or
   `deploy/`, cited by file — or it is an entry in §8 Accepted risks with an explicit
   *Revisit when*, or a finding to fix before the ADR counts as implemented. Never
   write a control that does not exist yet as though it does.
2. Classify with STRIDE, per trust boundary, in the existing table format.
3. Update the Mermaid trust-boundary diagram when components or boundaries change.
4. **Update the header and add a revision-log row.** The header is short metadata
   only: `Status`, `Created`, `Last updated` (date), `Last updated by` (name),
   `Last full pass` (the ADR range, `against ADR-0001 to ADR-NNNN`), `Scope`,
   `History`. Never write what a pass changed into the header. That goes in a new
   row of §10 Revision log (date, pass, ADRs covered, outcome). An unchanged
   `Last updated` means the pass did not happen. "No change" is a valid conclusion,
   but it is still a pass: bump the header and add the row saying so.
5. Never record a specific unremediated vulnerability here — this file is public.
   Findings go through GitHub private vulnerability reporting (see `SECURITY.md`).
6. No real infrastructure identifiers (`rules/no-real-infrastructure.md`).

## Trigger questions

Any **yes** means that section changes: new binary/crate/endpoint? New token type,
credential, or key? New identity (SPIFFE ID, ServiceAccount, app registration)? New
call to an external system? Data crossing a boundary it didn't before? A weakened or
invalidated accepted risk?

## Scope

Full pass for any implemented ADR. Not required for TDD-only changes — but a "trivial"
fix that changes who can reach what was not trivial: write the ADR, then do the pass.
