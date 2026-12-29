<!--
Copyright (c) 2026 Erick Bourgeois, mediatore
SPDX-License-Identifier: Apache-2.0
-->
# Contributing to mediatore

Thanks for looking. mediatore brokers credentials for sandboxed workloads, so a change is
judged first by what it does to who can reach what. This page says how to propose one.

## Security findings come first, and privately

Never open a public issue or pull request for a vulnerability. Use GitHub
[private vulnerability reporting](https://github.com/firestoned/mediatore/security/advisories/new),
as [SECURITY.md](SECURITY.md) explains.

## Proposing a change

1. **Open an issue** for anything larger than a fix, so the approach can be agreed before
   the code.
2. **A change to a trust boundary starts with an ADR.** That covers a token's shape, the
   SPIFFE ID scheme, a storage contract, the API surface, the deployment topology or a new
   external system. Write the record in [`docs/adr/`](docs/adr/) (`NNNN-title.md`, the next
   number, `**Status:** … · **Date:** …` under the title, then Context, Decision,
   Consequences) and agree it before the code. The order is: ADR, architecture model
   (`docs/architecture/calm/`, `make calm-validate`), tests, implementation, docs, then
   a pass over [the threat model](docs/security/threat-model.md).
3. **Fork, branch and open a pull request** against `main`.

## What every pull request needs

- **Tests first.** A new behaviour starts with a failing test, and a bug fix with a test
  that reproduces it. Unit tests go at the bottom of the source file
  (`#[cfg(test)] mod tests`). A new endpoint also gets end-to-end coverage in
  `crates/mediatore/tests/e2e_dev.rs`, negative cases included.
- **Fail closed.** An unimplemented path returns an error (`501 not_implemented`), never a
  permissive default, and a test proves the refusal.
- **The quality gate passes:** `make check` (fmt, clippy pedantic with `-D warnings`, the
  tests, `cargo deny`). CI runs the same targets, and the required checks must be green.
- **Signed commits with a sign-off:** `git commit -s -S`. The `main` ruleset refuses
  unsigned commits. The sign-off certifies the
  [Developer Certificate of Origin](https://developercertificate.org/).
- **A short subject** (`<type>(<scope>): <summary>`), with the detail in the body.
- **Licence headers:** SPDX `Apache-2.0` on every new source file. New dependencies must be
  permissively licensed; `cargo deny` enforces the allowlist. A dependency of which less than
  500 lines are used is copied in instead (ADR-0090).
- **No secrets and no real infrastructure.** No tokens, keys or credentials in code, tests or
  logs. Logs name claim UIDs, SPIFFE IDs and audiences, never token material. Use placeholder
  hosts and the documentation IP ranges (`example.com`, `192.0.2.x`).
- **Post-quantum by default:** TLS offers X25519MLKEM768 and symmetric cryptography is
  256-bit. A classical-only path is recorded in
  [roadmap 19](.github/community/19-post-quantum-cryptography.md), never added silently.
- **Docs and status move with the code:** the README status table, the guides, and the
  roadmap board ([ROADMAPS.md](ROADMAPS.md)) in the same pull request.

## Licence

Contributions are accepted under the [Apache License 2.0](LICENSE), the project's licence.
