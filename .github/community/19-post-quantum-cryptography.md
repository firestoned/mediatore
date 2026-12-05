<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 19: Post-quantum cryptography everywhere

**Status: in progress** (S-7, notaio's bundles, built 2026-12-04, `hybrid` the default since 2026-12-05: [ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md); opened 2026-12-03 with an audit of the tree at `c341693`). The rule is that every piece of
work in this repo is post-quantum or a recorded exception with a way out (`.claude/rules/post-quantum-cryptography.md`).
The audit's answer: **key exchange and symmetric cryptography meet the rule today; signatures do not.** This roadmap
is the path from there to no exception left, and its register is where every remaining classical path is written down.

Depends on roadmap 01 (the mutual TLS it hardens), roadmap 02 (SPIRE on the cluster) and roadmap 10 (the gateway's
Envoy). Its ADR is not yet written and has no number.

## Where it is today (audit of 2026-12-03)

### Already post-quantum

| What | How | Proof |
| --- | --- | --- |
| The sandbox leg (guest and jail to the broker, the forwarder to a gateway) | TLS 1.3, X25519MLKEM768 the only group, AES-256-GCM-SHA384 the only suite | `crates/mediatore-tls/src/provider.rs`; `crates/mediatore-tls/tests/handshake.rs` refuses a classical-only peer; the kind tier asserts the group from the broker's log (`dev/kind/mtls-e2e.sh`) |
| Every other TLS client built here | rustls `prefer-post-quantum`: the hybrid is the first key share offered | the unit tests in `crates/mediatore-proto/src/tls.rs` |
| The gateway's Envoy listeners | TLS 1.3 only, the hybrid first in `ecdh_curves` | `image/gateway/envoy/*.yaml.in`, `make gateway-render-check`, the gateway kind tier |
| Sealed envelopes and stored output | AES-256-GCM under a 32-byte key, or OpenBao transit `aes256-gcm96` derived | `crates/mediatore-store/src/seal.rs`, `dev/kind/openbao-setup.sh` |
| Keyed hashes and digests | HMAC-SHA-256, SHA-256; no SHA-1, MD5 or AES-128 anywhere in `crates/` | `crates/mediatore-api/src/trapslice.rs`; the search in the rule's last section |
| One provider | `aws-lc-rs` only; `ring` and OpenSSL banned | `deny.toml`; `cargo tree -i ring` prints nothing |
| SVID verification | The verifiers accept an ML-DSA-65 CA and SVIDs unchanged | `ml_dsa_svids_pass_the_same_verifiers` in `crates/mediatore-tls/tests/handshake.rs` |
| notaio's bundles, where `policy.signatures: hybrid` (since 2026-12-04) | Ed25519 **and** ML-DSA-65 (FIPS 204) both required, each key's algorithm from the configuration, policy and audience bundles alike | [ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md); notaio's hybrid vectors through `admit`, `the_broker_reaches_notaios_verdict_on_every_hybrid_vector` in `crates/mediatore-policy/src/lib.rs` |

At these sizes the symmetric rows need no further work: a quantum search halves the effective strength of a 256-bit
key or digest and leaves a margin nobody disputes.

### The register of classical exceptions

Every row is a path where a classical algorithm is still in use or still accepted. **K** rows are key exchange (what a
recorded session's confidentiality rests on, so the harvest-now-decrypt-later exposure); **S** rows are signatures (what
can be forged only once a quantum computer exists, so no exposure for traffic recorded today).

| # | What is classical | Where | Why today | Revisit when |
| --- | --- | --- | --- | --- |
| K-1 | The gateway's listeners accept X25519 and P-256 after the hybrid, although the clients we ship offer the hybrid alone | `image/gateway/envoy/gateway.yaml.in`, `image/gateway/envoy/inject.yaml.in`, `dev/kind/gateway/envoy.yaml` (`ecdh_curves`) | Written before each listener's set of clients was pinned down | Phase 1: now |
| K-2 | Clients to systems we do not operate fall back to a classical group when the server has no ML-KEM: identity providers, the Kubernetes API (kube-rs's own config), OpenBao, registries, a policy's upstreams | `crates/mediatore-proto/src/tls.rs` and its callers | The far end chooses; refusing would cut off a provider that has not moved | Phase 1 makes the choice visible and refusable per endpoint; the fallback goes when each far end is observed on ML-KEM |
| K-3 | TLS 1.2, which has no ML-KEM group: the egress proxy's opt-in, the inject Envoy's upstream floor, the bundle fetch's curl floor | `MEDIATORE_EGRESS_MIN_TLS` (`crates/mediatore-guest/src/egress.rs`, the `tls12` feature in `Cargo.toml`); `image/gateway/envoy/inject.yaml.in` (`TLSv1_2`); `image/spire-bundle-fetch` (`--tlsv1.2`) | An upstream a bundle lists may have no 1.3; the two others are floors never revisited | Phase 1 for the two floors; the opt-in stays an operator's recorded choice until no listed upstream needs it |
| K-4 | Sessions between binaries that are not ours: SPIRE agent to server, the controller manager and the broker to the API server, Dex | the deployment (`deploy/`, `dev/kind/spire/`) | Their group is chosen by their own TLS stack (Go offers the hybrid by default in recent releases); it has never been observed here | Phase 1: observe it in kind, then pin it where the component lets us |
| S-1 | The STS token: ES256 over P-256, the algorithm a constant | `crates/mediatore-sts/src/lib.rs` (`Algorithm::ES256`, `public_jwk`) | `jsonwebtoken` 12.0.0 has no ML-DSA algorithm (source read 2026-12-03); the audiences that verify our tokens read JOSE as it is deployed | A JOSE library on `aws-lc-rs` signs ML-DSA and the consumers can verify it |
| S-2 | Identity-provider tokens verified as ES256, ES384 or RS256 only | `algorithm_of` in `crates/mediatore-entra/src/lib.rs` | The provider chooses; Dex and Entra issue nothing else | The provider publishes a post-quantum key in its JWKS |
| S-3 | The Entra client assertion: PS256 with an RSA key | `crates/mediatore-entra/src/assertion.rs` | Entra accepts certificate credentials of this kind only | Entra accepts a post-quantum credential |
| S-4 | SVIDs and the CA chain above them: ECDSA or RSA from SPIRE (kind runs `ca_key_type: rsa-2048`; the upstream root in kind is EC P-384 with a ten-year life) | `dev/kind/spire/spire.yaml`, `dev/kind/spire/server-conf-patch.yaml`, `dev/kind/openbao-setup.sh`; the trust anchor of ADR-0031 | SPIRE 1.15.3 offers no post-quantum key type | SPIRE issues ML-DSA SVIDs; the long-lived root is the first key to move |
| S-5 | The `x509pop` node certificate and the host intermediates: EC P-256, and the code refuses any other key type | `crates/mediatore-guest/src/nodecert.rs`, `crates/mediatore-spire/src/x509pop.rs`; ADR-0049 decision 3, ADR-0050 ("post-quantum is not decided here") | P-256 is the one type tested against the stock agent's `x509pop` plugin | Phase 2 makes the key type a parameter; the switch waits on the agent's plugin accepting ML-DSA |
| S-6 | TPM attestation: an RSA endorsement key, endorsement certificates signed by a classical CA | `crates/mediatore-guest/src/identity.rs` (`tpm2_createek -G rsa`), `crates/mediatore-proto/src/ek.rs` (fails closed without an RSA EK), `deploy/spire-tpm/` | The vTPMs (swtpm, Cloud Hypervisor's) and the SPIRE tpm plugin implement classical TPM 2.0 key types | A TPM library revision with post-quantum keys is implemented by swtpm and by the plugin (to be confirmed at phase 3) |
| S-7 | notaio's policy and audience bundles under `policy.signatures: any`, a written opt-in since 2026-12-05 (the default is `hybrid`): one valid signature is enough, so an Ed25519 signature alone is still admitted | `crates/mediatore-policy/src/lib.rs` (`trust`; `From<TrustedKeys> for Trust` is `any`, for tests); `policy.signatures` in the broker's config (`hybrid_signatures` in `crates/mediatore/src/config.rs`) | Since 2026-12-04 ([ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md)) a deployment can require the hybrid, and since 2026-12-05 (notaio v0.13.0) it is the default; `any` stays for a deployment between rollout steps 2 and 3, before every bundle carries both signatures | Every deployment reads hybrid bundles only: `any` is removed, and with it this row |
| S-8 | Release artefacts: images signed keyless with Cosign, build provenance attestations | `.github/workflows/build.yaml`; the `cosign verify` in `docs/guides/deploying.md` | Sigstore's certificates and log are classical | Sigstore's public instance issues a post-quantum signature |
| S-9 | The certificates of every TLS server that is not ours (the web PKI, a private PKI named by `ca_file`) | the roots in `crates/mediatore-proto/src/tls.rs` | The authorities issue classical certificates | The authorities issue post-quantum ones; nothing to build here, rustls already verifies ML-DSA |

Threat-model R-8 names S-1 and S-4 only, and says this repo needs no change the day SPIRE issues ML-DSA SVIDs. S-5
and S-6 show that is too narrow: the node certificate's key type is fixed in code and the TPM path is RSA end to end.
Phase 0 corrects it.

## What cannot be fixed here

- **Signatures other projects issue.** SPIRE, the JOSE libraries, notaio, the TPM stack, Entra, Dex and Sigstore each
  have to move first for S-1 to S-8. What this repo can do ahead of them is be ready: no algorithm fixed in code, the
  verifiers already accepting ML-DSA, a test that proves it.
- **A far end that has no ML-KEM.** K-2 can be made visible and, per endpoint, refusable. It cannot be made to
  disappear from here.
- **Traffic already recorded.** The sandbox leg has been hybrid-only since 2026-10-13; anything captured before that
  date on that leg, or on any K-2 session that fell back, keeps its classical exposure. Tokens live fifteen minutes,
  which is what bounds it.

## Phases

### Phase 0: decide and record

- [x] Audit the tree and write the register (this document, 2026-12-03)
- [x] The working rule: `.claude/rules/post-quantum-cryptography.md`, named in `CLAUDE.md` and `AGENTS.md` (2026-12-03)
- [ ] The ADR: the algorithms (ML-KEM-768 in the X25519 hybrid for key exchange; the ML-DSA parameter set for
      signatures, and whether a long-lived root takes a larger one), hybrid or composite signatures against pure
      ML-DSA during the transition, what "both ends ours" covers, and that the register here is the only place an
      exception lives
- [ ] CALM: the relationships carry their key exchange and signature algorithm where they do not already;
      `make calm-validate` and `make calm-diagrams`
- [ ] Threat-model pass: R-8 widened to S-1 through S-9, the sentence "this repo needs no change" corrected, a row
      per K exception under its trust boundary; stamp bumped

### Phase 1: close what is ours, with no one else to wait for

- [ ] **K-1.** Per gateway listener, establish every client that dials it (the forwarder, the pull listener, the
      relay's legs, the bundle fetch). A listener all of whose clients are ours offers `X25519MLKEM768` alone; a test
      first: a classical-only client refused in the gateway kind tier and in `make gateway-render-check`
- [ ] **K-2.** Every outbound client logs the negotiated group once per connection (the broker's sandbox listener
      already does); a per-endpoint setting (an issuer, the store's OpenBao, a registry) that requires the hybrid and
      fails closed, off by default, with e2e coverage in `crates/mediatore/tests/e2e_dev.rs` for the refusal
- [ ] **K-3.** `image/spire-bundle-fetch` and the inject Envoy's upstream floor moved to TLS 1.3 unless a named
      upstream forbids it; the `MEDIATORE_EGRESS_MIN_TLS=1.2` opt-in logs, at start, that the route is classical
- [ ] **K-4.** The kind tiers read and assert the group negotiated by SPIRE agent to server, by the broker to the API
      server and by the broker to Dex and OpenBao; pin it in the component's configuration where one exists
- [ ] **A guard in `make check`.** A `make pqc-check` target that fails when a classical identifier (a TLS version
      below 1.3, a classical group or signature constant, SHA-1, MD5, AES-128) appears outside an allowlist kept
      beside this register, so a new exception cannot arrive unnoticed
- [ ] Kind's SPIRE moved off `rsa-2048` to the strongest key type SPIRE offers, as the stand-in until S-4 closes

### Phase 2: algorithm agility for the signatures we make and check

Depends on the ADR. No algorithm changes yet; the code stops assuming one.

- [ ] **S-1.** The STS takes its algorithm from the signing key's type; the JWKS publishes what the key is; a test
      per key type. ML-DSA added the day the JOSE library signs it (check `jsonwebtoken` and the JOSE registrations
      for ML-DSA at the start of this phase)
- [ ] **S-2.** `algorithm_of` driven by a table, a post-quantum key type added when the library verifies it; an
      unknown type still refused (fail closed, with its test)
- [ ] **S-5.** The node certificate's key type and the host intermediate's a parameter, P-256 the default; the
      verifier in `crates/mediatore-spire/src/x509pop.rs` accepts what `aws-lc-rs` verifies. This is the TPM
      attestation path's neighbour: `make kind-e2e-tpm` on the build host before the change is handed back
- [ ] The test kit's CAs take an algorithm everywhere (`TestCa::with_algorithm` already does), and each e2e suite
      runs once under an ML-DSA trust domain

### Phase 3: ML-DSA where another project had to move first

One item per exception, each opened when its *Revisit when* comes true. Until then the item is a watch, checked at
every bump of the component's pin.

- [ ] **S-4.** SPIRE issuing ML-DSA SVIDs: the server's key types, the upstream authority's root (the ten-year key
      first), the bundle carrying both chains during the switch (ADR-0031's procedure), proven in kind then on a
      live cluster
- [x] **S-7, notaio's side.** notaio v0.12.0 signs each bundle with Ed25519 and ML-DSA-65 (its ADR-0030), the
      envelope names each signature's key, and the verifier takes the algorithm from the consumer's configuration.
      Pinned here since 2026-12-03
- [x] **S-7, the broker's side.** `policy.trusted_keys[].algorithm` and `policy.signatures: any | hybrid`
      ([ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md),
      2026-12-04); checked against a live deployment's twelve hybrid bundles at all three rollout steps, with each
      half stripped and forged
- [x] **S-7, the default.** `signatures: hybrid` the default since 2026-12-05, with the pin to notaio v0.13.0
      (its `Hybrid` default), the upgrade note in the deploying and policy bundle guides; the kind tiers trust both
      of notaio's keys under the default (`dev/kind/notaio-install.sh` creates the ML-DSA-65 transit key)
- [ ] **S-6.** The TPM: a post-quantum endorsement key once swtpm and the SPIRE tpm plugin implement one; until
      then, state plainly that attestation is classical. `make kind-e2e-tpm` on the build host for every step
- [ ] **S-1, S-2, S-3.** The identity providers: Dex and Entra publishing post-quantum keys; our tokens signed with
      ML-DSA once the audiences that read them can verify it
- [ ] **S-8.** Release signatures: a post-quantum signature beside or in place of the keyless one, when Sigstore or
      the registry tooling offers it; `docs/guides/deploying.md` verifies both

### Phase 4: classical switched off

- [ ] Where both ends are ours, a classical signature is refused as a classical key exchange is today (SVIDs, node
      certificates, bundles), with the negative tests
- [ ] The K-2 fallback removed for each far end observed on ML-KEM; the `tls12` feature removed with K-3
- [ ] The register above is empty or holds only rows another party owns, each with an owner and a date; R-8 deleted
      or reduced to them

## Done when

Every row of the register is gone or is owned by a named external party with a dated *Revisit when*, `make pqc-check`
runs in `make check` and in CI, the kind tiers assert the negotiated group and the signature algorithm on every leg,
and the threat model says so with R-8 rewritten to match.
