<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 23: Fuzz the parsers that read untrusted input

**Status: not started** (opened 2026-12-28, from OpenSSF Scorecard's Fuzzing check, which
finds no fuzzer integration). The unit and end-to-end suites test the inputs we thought
of. A fuzzer tests the ones we did not: a request line, a header or a reply that no test
names, against code that decides who may reach what. Scorecard counts a fuzzer once it is in
the repository and runs in CI. The aim, though, is the crashes and panics it finds before
someone else does, not the score.

## Where untrusted bytes are parsed

Ordered by who controls the input and what a wrong answer costs:

| # | Input | Controlled by | Code |
| --- | --- | --- | --- |
| T-1 | The gateway's authority split and route match for an egress request | the workload | `split_host_port` in `crates/mediatore-gateway/src/lib.rs`; `admits` (method and path rules) in `crates/mediatore-proto/src/lib.rs` |
| T-2 | The guest egress proxy's request target (`/<host>/<path>`) and its rule check | the workload | `crates/mediatore-guest/src/egress.rs` |
| T-3 | The route-fields header (ADR-0088) | a guest | `route_fields_declare` in `crates/mediatore-proto/src/lib.rs` |
| T-4 | A policy or audience bundle's envelope, before and after its signature is checked | the bundle source | the bundle admission in `crates/mediatore-claims` (notaio's crates parse the envelope) |
| T-5 | The signer's reply to a node certificate request | the signer | `parse_reply` in `crates/mediatore-guest/src/nodecert.rs` |
| T-6 | Socket diagnostics datagrams used for attribution | the kernel, shaped by the workload's sockets | `parse_diag` in `crates/mediatore-guest/src/attrib.rs` |
| T-7 | Delegated credentials read on the requester's machine | the requester's local files | `parse_claude_code`, `parse_stored`, `parse_delegate` in `crates/mediatore-client/src/delegate.rs` |
| T-8 | Hex decoding (code copied in under ADR-0090, so no upstream fuzzes it for us) | callers | `crates/mediatore-proto/src/hex.rs` |

Each target asserts more than "no panic" where it can. T-1 to T-3 check that what admits
also round-trips (a host that matches is the host that gets dialled). T-4 checks that an
envelope that fails verification is never admitted. T-8 checks that encode then decode is
the identity.

## Phases

0. **ADR.** It records three choices. First, `cargo-fuzz` (libFuzzer) as the engine, in a
   `fuzz/` crate outside the workspace, so no shipped binary or `cargo deny` graph changes.
   Second, the nightly toolchain it needs, pinned by date and used only there. Third,
   ClusterFuzzLite as the CI runner (`.clusterfuzzlite/`, which Scorecard detects), its
   base image pinned by digest (`scripts/base-pin-check.py`). It also covers the
   post-quantum posture (no new cryptography; T-4 fuzzes parsing, never a primitive), and
   says where findings go: a crash is a private vulnerability report first (`SECURITY.md`),
   never a public issue. CALM gets no new node, because the fuzzers are CI-only.
1. **Targets T-1 to T-3**, the workload-controlled ones, with seed corpora taken from the
   existing tests. `make fuzz` runs each target for a bounded time, so the same command
   works locally and in CI (`rules/github-workflows.md`).
2. **CI.** A workflow (also `workflow_call`) runs ClusterFuzzLite on every pull request for
   a few minutes per target (code-change mode) and a longer batch run weekly. The corpus is
   kept as a CI artifact. Actions are SHA-pinned, with top-level `permissions: contents:
   read`.
3. **Targets T-4 to T-8.**
4. **Threat model.** A full pass (`rules/threat-modeling.md`) naming fuzzing as a control
   on the boundaries whose parsers it covers. Each crash fixed with a regression test in
   the crate's own suite, not only in the corpus.

## Not in scope

- Fuzzing notaio's or banlieue's own parsers: those repositories own them.
- Property testing in the main suites (proptest): useful, but separate. It would be a
  dev-dependency subject to `rules/small-dependencies.md`, so it needs its own decision.
