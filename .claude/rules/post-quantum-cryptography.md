<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Post-Quantum Cryptography

> Every piece of work in this repo is post-quantum, or it is a recorded exception with a
> way out. "Post-quantum" means: nothing recorded today can be decrypted later by a
> quantum computer, and nothing we sign can be forged by one once a post-quantum
> signature is available for that path. New work never adds a classical-only path
> silently.

The state of the repo against this rule, and the register of every classical exception,
is roadmap 19 (`.github/community/19-post-quantum-cryptography.md`). Audited 2026-12-03:
key exchange and symmetric cryptography meet the rule, signatures do not yet.

## What is required

1. **Key establishment is ML-KEM.** Every TLS configuration built here uses the
   `aws-lc-rs` provider with X25519MLKEM768 (the hybrid counts as post-quantum).
   - Both ends ours: the hybrid is the **only** group, through
     `mediatore_tls::sandbox_provider`. Never a second provider, never a classical
     fallback "for compatibility".
   - Far end not ours (identity provider, Kubernetes API, OpenBao, a registry, an
     upstream): the hybrid is offered **first** (`mediatore_proto::tls`, rustls
     `prefer-post-quantum`). The classical fallback that remains is an exception in
     roadmap 19, not a default to copy.
   - Configuration we render for someone else's binary (Envoy, SPIRE, PostgreSQL, curl)
     follows the same two cases.
   - No RSA key transport, no static Diffie-Hellman, no TLS below 1.3 except the one
     recorded opt-in (`MEDIATORE_EGRESS_MIN_TLS`).
2. **Symmetric cryptography is 256-bit.** AES-256-GCM for encryption, SHA-256 or larger
   for digests, HMAC-SHA-256 or larger, HKDF over the same. Never AES-128, SHA-1 or MD5,
   not even for a checksum that "is not security".
3. **Signatures are ML-DSA where the path can carry it, and agile where it cannot yet.**
   - A new signing or verifying path takes its algorithm from the key or from
     configuration, never from a constant in the code, and accepts ML-DSA wherever the
     library does (the SVID verifiers already do: `crates/mediatore-tls/tests/handshake.rs`).
   - A new classical-only signature is allowed only when a standard or the far end
     imposes it (JOSE, SPIRE, a TPM, Entra, Sigstore). It then gets a row in roadmap 19
     with a *Revisit when*, and threat-model R-8 names it, in the same commit.
   - A long-lived key (a root, a bundle signing key, a trust anchor) is the first to
     move: say in the ADR how it is replaced by a post-quantum one.
4. **One implementation.** `aws-lc-rs` is the only cryptographic provider (its ML-KEM and
   ML-DSA are the FIPS 203 and FIPS 204 implementations we rely on). `ring` and OpenSSL
   stay banned in `deny.toml`. A second cryptographic crate, post-quantum or not, needs
   an ADR. Never implement a primitive here.
5. **A test pins it.** A new TLS configuration has a test asserting the negotiated or
   first-offered group; where both ends are ours, a test that a classical-only peer is
   refused. A new signing path has a test with an ML-DSA key if the library can make one.

## Trigger questions

Any **yes** means this rule applies to the change, and the ADR (if one is needed) has a
paragraph on its post-quantum posture:

- A new TLS client, listener or rendered TLS configuration?
- A new key, certificate, token, signature or signed artefact?
- A new encrypted-at-rest format or key derivation?
- A new dependency that links or implements cryptography?
- A new external system mediatore talks to?

## Exceptions

An exception is never implicit. It is a row in roadmap 19's register with: what is
classical, where (file), why it cannot be post-quantum today, and *Revisit when*. Adding
one, removing one, or changing the algorithm of a listed one updates the register and
the threat model (`rules/threat-modeling.md`) in the same commit.

Test fixtures in `mediatore-testkit` may hold classical keys when they model a classical
peer (an identity provider's RS256 key, a P-256 CA). A fake that is *more* permissive
than the real thing is still a bug (`rules/testing.md`).

## Check before finishing

```sh
cargo tree -i ring                      # must print nothing
rg -n 'X25519MLKEM768' crates/mediatore-tls/src/provider.rs   # the sandbox leg's only group
rg -n -i 'sha1|md5|aes_128|aes-128|TLSv1_[012]|tls12|PKCS_ECDSA|PKCS_RSA|ES256|RS256|Ed25519' \
  $(git diff --name-only --cached)      # every hit is in the register, or is removed
```
