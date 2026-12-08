# Small Dependencies Are Copied In

> If the workspace uses less than 500 lines of a dependency, those lines are copied into
> our code and the dependency goes. Every crate in `Cargo.lock` is a release stream and a
> maintainer account a deployment trusts; a handful of lines is cheaper to own.
> The decision, its exclusions and the first audit are ADR-0090.

## The rule

- Applies to `[dependencies]` and `[dev-dependencies]`, to a dependency being added and to
  one already there.
- **Counted:** the upstream lines our calls reach inside that crate, transitively: bodies of
  the functions, types, impls and constants we name. Not counted: blank lines, comments, doc
  comments, the crate's tests, code behind a feature or `cfg` we do not build.
- The count goes in the commit body that adds the dependency or makes the copy.

## Never copied, whatever the count

1. Cryptography: hashes, MACs, KDFs, randomness, key or certificate parsing
   (`rules/post-quantum-cryptography.md` rule 4).
2. Code that needs `unsafe` (the workspace forbids it).
3. Procedural macros.
4. Interface crates, whose type or trait must be the one another dependency uses (`http`,
   `bytes`, `serde`, `futures` traits, `opentelemetry-http`).
5. Data maintained upstream (`webpki-roots`, syscall tables).
6. A crate that stays in `Cargo.lock` through a dependency we keep: the copy removes nothing.
   Reconsider it when that dependency leaves.

## Making a copy

- One module per upstream crate, in the crate that uses it, or in `mediatore-proto` when
  more than one does. A copy only tests use goes in `mediatore-testkit`.
- The module starts with the marker release prep searches for:

  ```rust
  // Copyright (c) 2026 Erick Bourgeois, mediatore (the changes to the copy)
  // SPDX-License-Identifier: Apache-2.0 AND <upstream license>
  //
  // Copied from <crate> <version> (<license>), <upstream path(s)>, under ADR-0090.
  // Copyright <upstream copyright line>.
  // <the permission notice the license requires, in full>
  ```

- The license is one `deny.toml` allows; keep the notice it requires (MIT: the copyright
  line and the whole permission notice). Take a dual-licensed crate under MIT.
  `crates/mediatore-proto/src/hex.rs` is the example.
- Trim to what we call, fit the workspace lints, keep upstream's tests for what was kept and
  write one first where upstream had none (`rules/testing.md`).
- A change that takes the module past 500 counted lines, or needs something excluded above,
  takes the dependency back in the same change.

## Check before finishing

```sh
rg -n 'under ADR-0090' crates          # every copy carries the marker
cargo deny check                        # the dependency is gone, nothing else moved
```

At release prep, each marker's crate and version is checked against the RustSec database
(`rules/release-prep.md`).
