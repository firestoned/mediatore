<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0085: notaio's hybrid bundle signatures: an algorithm per trusted key, and a signature requirement

**Status:** Accepted, implemented 2026-12-04 (roadmap 19, S-7); `hybrid` the default since 2026-12-05, with notaio v0.13.0 · **Date:** 2026-12-04 · **Amends:** [ADR-0026](0026-notaio-bundles-verified-in-shadow.md) decision 2

## Context

[The policy bundles](0026-notaio-bundles-verified-in-shadow.md) decision 2 made the keys the
broker trusts its own configuration: `policy.trusted_keys`, each an id and a 32-byte Ed25519
public key. The same keys verify the audience bundles
([the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md)). Ed25519 is the
signature a cryptographically relevant quantum computer forges (roadmap 19, row S-7), and a bundle
the broker admits is, once enforced, the policy a sandbox runs under.

notaio v0.12.0 (its ADR-0030) signs each envelope twice: Ed25519 under `notaio:v<N>` and
ML-DSA-65 (FIPS 204) under a second key id, both over the same DSSE pre-authentication encoding.
Its verifier (`sandboxpolicy-bundle`, pinned here at v0.12.0 since 2026-12-03) takes a key's
algorithm from the consumer's configuration, never from the signature or its length, and a
`SignatureRequirement`: `Any`, one valid signature from a trusted key, what every consumer did
before; or `Hybrid`, a valid Ed25519 **and** a valid ML-DSA-65 signature, each from a trusted
key, with a missing, forged or untrusted half refused as `HybridIncomplete`. notaio ships twelve
conformance vectors for it (`conformance/hybrid-vectors.json`).

The broker pinned v0.12.0 but could not use any of it: `trusted_keys` decoded every key as 32
bytes of Ed25519, so a 1952-byte ML-DSA-65 key refused the start, and `admit` always verified
under `VerifyOptions::at(now)`, which is `Any`. Under `Any`, a bundle stripped to its Ed25519
half still verifies: the ML-DSA-65 half protects nothing until a consumer requires it.

## Decision

1. **Each trusted key names its algorithm.** `policy.trusted_keys[]` gains `algorithm`:
   `ed25519` or `ml-dsa-65`, exactly as notaio spells them. Left out, it is `ed25519`, so every
   configuration written before this ADR reads as it did. The key is checked against its
   configured algorithm (32 bytes and a valid point for Ed25519, the 1952-byte FIPS 204 encoding
   for ML-DSA-65); a key of the wrong length for its algorithm, or an algorithm notaio does not
   name, refuses the start. The broker never infers an algorithm from a length.

2. **`policy.signatures` says which signatures a bundle must carry:** `any` (the broker's
   behaviour before this ADR, and the default until 2026-12-05) or `hybrid` (the default since
   then, see the post-quantum posture). It is passed to notaio's verifier as
   `VerifyOptions.signatures` on every admission, policy and audience bundles alike, through
   `mediatore_policy::Trust` (the keys and the requirement, built once at start by
   `mediatore_policy::trust`). `hybrid` with no trusted key of one of the two algorithms
   refuses the start: it would refuse every bundle, and a broker that reads no policy because of
   a typo in its own configuration should say so before it runs.

3. **A refusal is notaio's.** A bundle without a signature the requirement asks for is refused
   by notaio's verifier and logged under notaio's error name (`HybridIncomplete`, or
   `NoValidSignature` when no trusted key verifies at all), as every other bundle refusal is
   ([the policy bundles](0026-notaio-bundles-verified-in-shadow.md)); it leaves the cache and the
   floor where they were. No verification logic is added here.

4. **The rollout runs in a fixed order, and never backwards past a hybrid broker.**
   1. notaio signs hybrid (notaio ADR-0030; done on a deployment before this step).
   2. The broker trusts the ML-DSA-65 key under `signatures: any`. Nothing is refused that was
      admitted before; the startup line lists both keys with their algorithms.
   3. Once every bundle in the watched namespaces carries both signatures, `signatures: hybrid`.
   The rule that follows: **while any broker requires `hybrid`, notaio must not go back to
   Ed25519 alone.** Every bundle it signs would be refused, and policies would stop resolving
   as their bundles expire. Going back means the brokers return to `any` first, then notaio. A
   key rotation is the same as ADR-0026's, one algorithm at a time: list the new version of a
   key beside the old under the same algorithm, let notaio re-sign, then drop the old.

5. **The reflectors take a `Trust`, never bare keys.** `BundleReflector::new` and
   `AudienceReflector::new` take the keys and the requirement together, and the broker's start
   path builds it from the configuration (`crates/mediatore/src/main.rs`). `From<TrustedKeys>
   for Trust` is `any`, for tests and the dev tiers, and must be written as `.into()` where the
   reflector is built: a downgrade to `any` in code is visible at its call site, not implied by
   a signature that takes either.

*Amended 2026-12-11 (hardening, no change to the defaults).* A trusted key may name the
`pair` it belongs to. When any key names one, every key must, each pair holds at most one key
of each algorithm, and under `hybrid` each pair holds one of each; anything else stops the
start. Under `hybrid` with pairs named, a bundle the keys verify is admitted only if it also
verifies under one pair's keys alone, so a retired key still listed during a rotation cannot
complete the current pair's hybrid: `Unpaired` otherwise
(`hybrid_halves_from_two_pairs_are_refused_when_pairs_are_named`,
`crates/mediatore-policy/src/lib.rs`). Without a `pair` anywhere, the verdicts are as before.
The check runs notaio's verifier once more per pair over the same envelope; nothing here
verifies a signature itself.

## Post-quantum posture

This closes the broker's half of roadmap 19 row S-7 once a deployment sets `signatures:
hybrid`: a forged bundle then needs both an Ed25519 and an ML-DSA-65 forgery. Under `any` (step 2
above) a quantum forger of Ed25519 alone is still admitted.

*Amended 2026-12-05:* the default moved to `hybrid` with the pin to notaio v0.13.0, the release
that made `Hybrid` the default of its own verifier and requires its controller to sign hybrid.
The default is written in the broker (`hybrid_signatures` in `crates/mediatore/src/config.rs`),
not inherited from notaio's `SignatureRequirement::default`, so a notaio release never moves it.
A `policy` section with notaio's Ed25519 key alone and no `signatures` now refuses the start
(`an_ed25519_key_alone_refuses_the_start_unless_signatures_is_any`); `signatures: any` is the
written downgrade, for a deployment still at step 2. The upgrade note is in the deploying and
policy bundle guides. The kind tiers trust both of notaio's keys and run under the default.

The ML-DSA-65 verifier is notaio's, linked through `sandboxpolicy-bundle`: RustCrypto's
`ml-dsa` 0.1.2, pure Rust, which entered `Cargo.lock` with the v0.12.0 pin. That is a second
cryptographic implementation beside `aws-lc-rs`, which the post-quantum rule (rule 4) says
needs an ADR; this is it. It is accepted for the reason
[the policy bundles](0026-notaio-bundles-verified-in-shadow.md) accepted `ed25519-dalek`:
the verifier is notaio's and is never re-implemented here, and the bundle crate stays pure
Rust because mediatore-guest will link it as root (notaio ADR-0014). `ml-dsa` has had no
independent audit; it is used only inside the hybrid, where the Ed25519 half must also verify,
so a flaw in it alone forges nothing. `cargo deny` passes with it.

## Consequences

- An operator turns the hybrid on in two edits to `mediatore.yaml`, each a restart: the key,
  then `signatures: hybrid`. Neither needs anything from the cluster.
- `trusted_keys` lists keys of two algorithms; A-19 in the threat model covers both. Whoever can
  replace the list still chooses which notaio the broker believes, as before.
- `signatures: hybrid` makes notaio's ML-DSA-65 transit key as necessary as its Ed25519 one: if
  OpenBao loses it, every bundle stops verifying when it expires (900 s on a typical deployment)
  until the brokers return to `any`. That is the cost of refusing a stripped bundle.
- Tested: notaio's twelve hybrid vectors through the broker's own admission
  (`the_broker_reaches_notaios_verdict_on_every_hybrid_vector`), the downgrade by stripping
  (`a_stripped_ml_dsa_half_is_refused_under_hybrid_and_admitted_under_any`), the algorithm
  read from the configuration and never the length
  (`each_key_is_read_as_its_configured_algorithm`,
  `a_hybrid_requirement_the_keys_cannot_meet_refuses_the_start`), and the start refused under
  `hybrid` without a key of each algorithm
  (`hybrid_without_a_key_of_each_algorithm_refuses_the_start`). Each of the first two fails
  when the requirement is dropped from `admit`, and the start check's test fails when that
  check is removed.
- No kind tier runs hybrid yet: `dev/kind/notaio-install.sh` sets up one Ed25519 transit key.
  Adding the ML-DSA-65 key there is a follow-up in roadmap 19.
