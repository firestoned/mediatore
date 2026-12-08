<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0090: A dependency we use less than 500 lines of is copied in

**Status:** Accepted, implemented 2026-12-07: the rule (`.claude/rules/small-dependencies.md`) and the two copies decision 7 calls for; the third, `tempfile`, 2026-12-08 · **Date:** 2026-12-07

## Context

Every crate in `Cargo.lock` is code a deployment trusts (threat model A-17, R-41): a new release of
it can arrive through Dependabot, its maintainer account can be taken over, and `cargo deny` can
only tell us about the advisories somebody filed. Some of the crates this workspace names directly
are used for a handful of lines: `hex` for `encode` and `decode`, `tower-test` for one mock pair.
For those, the whole crate, its own dependencies and its release stream are carried for less code
than a single file of ours.

Nothing in the repository said when a small use should be a copy instead. This decision does,
with one number and the cases where the number does not apply.

## Decision

1. **The rule.** A dependency of which the workspace uses less than 500 lines is not taken as a
   dependency: the lines are copied into the crate that uses them, and the dependency is removed.
   It applies to `[dependencies]` and `[dev-dependencies]` alike (a test dependency runs in CI
   with the repository's token) and to a dependency being added as much as to one already there.

2. **What is counted.** The upstream lines our calls reach inside that crate: the bodies of the
   functions, types, impls and constants we name, and what they call within the crate,
   transitively. Blank lines, comments, doc comments and the crate's tests are not counted; code
   behind a feature or `cfg` we do not build is not counted. Code in the crate's own dependencies
   is not counted against it, but a copy may not add those dependencies back (decision 3). The
   count is written down where the decision is recorded: the commit body that adds the
   dependency or makes the copy.

3. **What is never copied**, whatever the count:
   - **Cryptography**, including hashes, MACs, key derivation, random number generation and
     certificate or key parsing. [The post-quantum register](0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md)
     and `rules/post-quantum-cryptography.md` rule 4 stand: one provider, never a primitive
     implemented here.
   - **Code that needs `unsafe`.** The workspace forbids it (`unsafe_code = "forbid"`); a copy
     is never the reason to lift that.
   - **Procedural macros.** A derive or attribute macro needs its own crate and `syn`; copying it
     saves nothing.
   - **Interface crates.** Where the type or trait must be the same one another dependency uses
     (`http`, `http-body`, `bytes`, `futures`' traits, `serde`, `opentelemetry-http`'s
     `HttpClient`, `jiff` across notaio's API), a copy is a different type and does not
     compile against that dependency.
   - **Data maintained upstream.** A copy of `webpki-roots` or of a syscall table freezes data
     whose value is that it is kept current.
   - **A crate that stays in the graph anyway.** If the crate remains in `Cargo.lock` through a
     dependency we keep, dropping our direct use removes no code anyone can ship to us; the copy
     would only add lines we own. It is reconsidered when the dependency that keeps it leaves.

4. **How a copy is made.** The copied lines go in a module of the crate that uses them, or of
   `mediatore-proto` when more than one crate does, one module per upstream crate. A copy only
   tests use goes in `mediatore-testkit`, which no shipped binary depends on
   (`rules/testing.md`). The module starts with a marker that release prep searches for:

   ```rust
   // Copyright (c) 2026 Erick Bourgeois, mediatore (the changes to the copy)
   // SPDX-License-Identifier: Apache-2.0 AND <upstream license>
   //
   // Copied from <crate> <version> (<license>), <upstream path(s)>, under ADR-0090.
   // Copyright <upstream copyright line>.
   // <the permission notice the license requires, in full>
   ```

   The upstream license must be one `deny.toml` already allows, and the copy keeps the notice
   that license requires: for MIT, the copyright line and the whole permission notice. A
   dual-licensed crate is taken under MIT. The copy may be trimmed to what we call and changed to fit the
   workspace lints; it keeps upstream's tests for what it kept (moved into our
   `#[cfg(test)] mod tests`), and adds a test first where upstream had none, as
   `rules/testing.md` requires.

5. **Copied code is still watched.** `cargo deny` no longer sees a copied crate. Release prep
   (`rules/release-prep.md`) searches for the marker and checks each upstream crate and version
   against the RustSec advisory database; an advisory against the copied lines is fixed in the
   copy, as a dependency bump would have been.

6. **When usage grows.** A change that takes the copied module past 500 counted lines, or needs
   something decision 3 excludes, takes the dependency back instead, in the same change.

7. **The first audit (2026-12-07).** Every direct dependency of every crate was checked against
   its source (the published crate in the cargo registry) for what we call:

   | Dependency | What we use | Counted upstream | Outcome |
   | --- | --- | --- | --- |
   | `hex` | `encode`, `decode` (6 crates) | about 150 (`lib.rs` encode and `FromHex` paths, `error.rs`) | **Copied** 2026-12-07: `crates/mediatore-proto/src/hex.rs`, 52 lines of code. `hex` stays in `Cargo.lock` only through `nono`'s `sigstore-*` crates, so it leaves if `nono` does |
   | `tower-test` (dev) | `mock::pair`, `Handle`, `SendResponse` (testkit) | under 400 (`mock/mod.rs`, `future.rs`, `error.rs`), no `unsafe` | **Copied** 2026-12-07: `crates/mediatore-testkit/src/mock_service.rs`, 87 lines of code (without `allow` and `send_error`, upstream's shared state went); `tower-test` and `tokio-test` leave `Cargo.lock` |
   | `tempfile` (dev) | `tempdir`, `TempDir`, `Builder`, `NamedTempFile` | about 300, counted 2026-12-08 (`Builder`, `util::create_helper`, `error.rs`, `TempDir`, `dir/imp/unix.rs`, `create_named`); no `unsafe` on the path, which is `std` but for `fastrand` naming | **Copied** 2026-12-08: `crates/mediatore-testkit/src/tempfile.rs`, 195 lines of code; the random names from `aws-lc-rs` in place of `fastrand`, so nothing is added. `tempfile` leaves `Cargo.lock`; `fastrand`, `rustix` and `once_cell` stay through `spiffe`, `backon`, `xattr` and `rustls` |
   | `tokio-stream` | `wrappers::UnixListenerStream` | 73 | Stays: `tonic` keeps it in the graph (decision 3) |
   | `crc32fast` | `hash` | about 100 (`baseline.rs`) | Stays: `flate2` keeps it |
   | `percent-encoding` | `AsciiSet`, `utf8_percent_encode`, `percent_decode` | about 300 | Stays: `url`, `reqwest`, `axum`, `kube` keep it |
   | `libc` | 23 constants (`SYS_*`, `O_*`, `AF_*`) | constants only | Stays: `tokio` keeps it; syscall numbers are per-architecture data |
   | `opentelemetry-http` | `HttpClient`, `HttpError` | small | Interface: the exporter's own trait |
   | `uuid` | `Uuid`, `new_v4`, parsing, formatting, serde | over 500 with formatting and serde; `unsafe` in `fmt.rs`; v4 is a random source | Stays |
   | `envoy-types` | ext_authz v3 check service and messages | the auth service module alone is 753 generated lines, before the core types it names | Stays (also [ADR-0007](0007-broker-identity-and-spiffe-mtls.md)'s refusal of vendored protos) |
   | `arc-swap`, `socket2`, `seccompiler`, `security-framework`, `anyhow` | | | `unsafe` in the path we call |
   | `async-trait`, `thiserror` | | | Procedural macros |
   | `sha2`, `aws-lc-rs`, `jsonwebtoken`, `rustls`, `tokio-rustls`, `rcgen`, `p256`, `x509-cert`, `spiffe`, `webpki-roots` | | | Cryptography, or data maintained upstream |
   | `nono` | `CapabilitySet`, `Sandbox::apply_landlock` | over 1,000 (`apply_with_abi_inner` alone is 380), with `unsafe` | Stays under this rule; see Consequences |
   | everything else (`tokio`, `axum`, `kube`, `tonic`, `clap`, `regex`, `aho-corasick`, `tar`, `flate2`, `serde-saphyr`, `utoipa`, `tracing`, `opentelemetry*`, ...) | | well over 500 | Stays |

   `banlieue-api` and `sandboxpolicy-*` are this project's own crates and carry shared types; they
   are interface crates under decision 3.

## Consequences

- Three copies made (`hex`, `tower-test`, `tempfile`), test first. None changes a trust
  boundary. `mediatore-spire` and `mediatore-openbao` take `mediatore-testkit` as a
  dev-dependency for them, a cycle through `mediatore-claims` that cargo allows for
  dev-dependencies.
- **Outside the rule, found by the audit:** `nono` brings 32 crates into the guest on Linux that
  nothing else does (`cargo tree --prune nono`, x86_64 musl), eight of them `sigstore-*`, for a
  Landlock ruleset we build in about 30 lines (`capability_set`,
  `crates/mediatore-guest/src/confine.rs`); `landlock` and `enumflags2` are three of the 32. The `landlock` crate it wraps exposes a safe
  API of its own. Replacing `nono` with `landlock` directly is not a copy, it is a different
  dependency for [the Landlock layer](0024-landlock-inside-the-jail.md), so it needs its own
  decision amending ADR-0024 and the live Landlock test, not this one: proposed as
  [ADR-0091](0091-the-jails-landlock-layer-on-the-landlock-crate-without-nono.md).
- Copied code is ours to keep current. The marker and the release-prep check (decision 5) are
  the only things that connect it to its upstream; a copy whose marker is lost is unwatched code.
- The 500-line bar is a judgement made into a number. It is not a target: a copy well under it
  is still reviewed as code of ours.

## Post-quantum posture

No cryptography moves. Decision 3 excludes it from copying, so the one-provider rule and the
register in roadmap 19 are unchanged.

## Architecture and threat model

No component, boundary, token, identity or external system changes; the CALM model is unchanged.
The threat model's pass (§7, R-113, §10) records the copied-code control and its limit.
