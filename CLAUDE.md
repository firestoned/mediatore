<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Working on mediatore

- Read `docs/adr` first. A change to a trust boundary, token shape, SPIFFE ID scheme or storage
  contract starts with an ADR (ADR → CALM → TDD), not with code.
- Quality gate before any commit: `cargo fmt --all && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all && cargo deny check`.
- No em-dashes in prose or comments.
- Never log tokens, refresh material or private keys. Log claim UIDs, SPIFFE IDs, audiences, subjects.
- Fail closed: an unimplemented path returns an error (`501 not_implemented`), never a permissive default.
- `dev_mode` exists for local runs only; anything that reads the peer identity from a header must be gated on it.
- Licenses: permissive or foundation-governed only; `cargo deny` enforces the allowlist.
- Post-quantum: every TLS config offers X25519MLKEM768 (the only group where both ends are ours), symmetric is
  256-bit, no algorithm is fixed in code; a classical-only path is a row in roadmap 19's register, never silent.

Full rules, adapted from banlieue, live in `.claude/rules/`:

- `rules/architecture-driven-development.md` — the ADD cycle and when it applies.
- `rules/testing.md`: TDD, the quality gate (`make check`), test placement, and the TPM attestation path proven on-prem (`make kind-e2e-tpm`) before any change to it merges.
- `rules/threat-modeling.md`: full pass over `docs/security/threat-model.md` after every implemented ADR; the deliverable is the bumped header (`Last updated`, ADR range) plus a §10 revision-log row, never prose in the header.
- `rules/github-workflows.md` — Makefile-driven workflows, firestoned/github-actions composites, SHA pinning, `workflow_call`.
- `rules/no-real-infrastructure.md` — public repo; placeholders only, sweep the diff before finishing.
- `rules/release-prep.md`: when prepping a release, re-review every VEX statement (`.vex/`) and `deny.toml`
  allowance (advisory ignores, licenses, git sources, skips) and `.cargo/audit.toml`; remove the stale ones.
  `Cargo.toml`'s version is `MAJOR.MINOR.0`, bumped only when a release changes the minor or major; a patch
  or rc is stamped from its tag by the release run, never committed (`make version-line-check`).
- `rules/post-quantum-cryptography.md`: what post-quantum requires of new work (key exchange, symmetric,
  signatures, one provider, a test), and how an exception is recorded in roadmap 19.
- `rules/small-dependencies.md`: a dependency we use less than 500 lines of is copied in and removed
  (ADR-0090), never for cryptography, `unsafe`, macros, interface crates, upstream data or a crate
  that stays in the graph anyway.
- Roadmaps: status board in `ROADMAPS.md`, detail docs in `.github/community/NN-name.md`
  (lowercase-hyphen, contiguous from 00; renumbering fixes every `roadmap NN` reference in
  the same commit). Update the board row in the same commit that changes an item's state.
