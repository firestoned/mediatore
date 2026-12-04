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
