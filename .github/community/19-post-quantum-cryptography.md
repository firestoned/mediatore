<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 19: Post-quantum cryptography everywhere

**Status: in progress** (phase 0 done and phases 1 and 2 built in part 2026-12-05 by [ADR-0087](../../docs/adr/0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md): K-1 closed, K-3 narrowed to the operator's opt-in, `tls.group` logged and `key_exchange` on every endpoint the broker's and the guest's configuration can carry it for K-2 (a `hybrid-only` route withheld from a guest that does not declare the field since 2026-12-06, [ADR-0088](../../docs/adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md); bundle audiences and a policy's direct egress carrying notaio's signed `keyExchange` since 2026-12-06, [ADR-0089](../../docs/adr/0089-the-key-exchange-notaio-signs-is-read-from-audience-and-policy-bundles.md)), K-4 observed and pinned in the kind tiers where the component lets us (the SPIRE server refusing a classical client since the 1.15.5 pin, 2026-12-06, and `deploy/spire-pq` carrying it to production), every suite that builds a trust domain under ML-DSA-65 too, `make pqc-check`, kind's SPIRE CA on `ec-p384`, S-1, S-2 and S-5 agile; S-7, notaio's bundles, built 2026-12-04, `hybrid` the default since 2026-12-05: [ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md); opened 2026-12-03 with an audit of the tree at `c341693`). The rule is that every piece of
work in this repo is post-quantum or a recorded exception with a way out (`.claude/rules/post-quantum-cryptography.md`).
The audit's answer: **key exchange and symmetric cryptography meet the rule today; signatures do not.** This roadmap
is the path from there to no exception left, and its register is where every remaining classical path is written down.

Depends on roadmap 01 (the mutual TLS it hardens), roadmap 02 (SPIRE on the cluster) and roadmap 10 (the gateway's
Envoy). Its ADR is [ADR-0087](../../docs/adr/0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md)
(accepted 2026-12-05): ML-KEM-768 in the X25519 hybrid for key exchange, the only group where both ends are ours;
ML-DSA-65 for new signing keys and ML-DSA-87 for long-lived roots; hybrid signatures (both required) during the
transition, composite not yet; the algorithm from the key, never from the code; this register the one place an
exception lives.

The register below has a machine-readable mirror: `scripts/pqc-allowlist.txt`, read by `make pqc-check`
(`scripts/pqc-check.sh`, part of `make check` and of CI's build workflow). Every place a classical identifier is
allowed in the tree is a line there naming its row (or `fixture`, for a test modelling a classical peer); the check
reads the row ids from this table, so an entry naming a row that is not here fails, and so does a line that covers
nothing. Adding, closing or narrowing a row changes this table, the allowlist and threat-model R-8 in the same commit.

## Where it is today (audit of 2026-12-03)

### Already post-quantum

| What | How | Proof |
| --- | --- | --- |
| The sandbox leg (guest and jail to the broker, the forwarder to a gateway) | TLS 1.3, X25519MLKEM768 the only group, AES-256-GCM-SHA384 the only suite | `crates/mediatore-tls/src/provider.rs`; `crates/mediatore-tls/tests/handshake.rs` refuses a classical-only peer; the kind tier asserts the group from the broker's log (`dev/kind/mtls-e2e.sh`) |
| Every other TLS client built here | rustls `prefer-post-quantum`: the hybrid is the first key share offered | the unit tests in `crates/mediatore-proto/src/tls.rs` |
| The gateway's Envoy listeners (since 2026-12-05, K-1 closed) | TLS 1.3 only, X25519MLKEM768 the only group in `ecdh_curves`: every client is built here | `image/gateway/envoy/*.yaml.in`, `dev/kind/gateway/envoy.yaml`; `image/gateway/key-exchange-check.sh` in `make gateway-render-check`; the gateway kind tier's classical-client probe (`dev/kind/gateway-e2e.sh`) |
| TLS floors (since 2026-12-05) | TLS 1.3 everywhere we build or render, the inject Envoy's upstream (floor and ceiling both stated) and the bundle fetch included; 1.2 only by the K-3 opt-in | `image/gateway/key-exchange-check.sh`; `image/spire-bundle-fetch-test.sh` (`make bundle-fetch-test`); `make pqc-check` |
| Sealed envelopes and stored output | AES-256-GCM under a 32-byte key, or OpenBao transit `aes256-gcm96` derived | `crates/mediatore-store/src/seal.rs`, `dev/kind/openbao-setup.sh` |
| Keyed hashes and digests | HMAC-SHA-256, SHA-256; no SHA-1, MD5 or AES-128 anywhere in `crates/` | `crates/mediatore-api/src/trapslice.rs`; the search in the rule's last section |
| One provider for TLS and signatures | `aws-lc-rs`; `ring` and OpenSSL banned; two non-TLS deviations recorded (D-1, D-2 below) | `deny.toml`; `cargo tree -i ring` prints nothing; `make pqc-check` refuses a crate manifest naming another cryptographic crate unless the allowlist names its row |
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
| K-1 | **Closed 2026-12-05.** The gateway's listeners accepted X25519 and P-256 after the hybrid, although the clients we ship offer the hybrid alone; they now take `X25519MLKEM768` alone | `image/gateway/envoy/gateway.yaml.in`, `image/gateway/envoy/inject.yaml.in`, `dev/kind/gateway/envoy.yaml` (`ecdh_curves`), pinned by `image/gateway/key-exchange-check.sh` | Every client of both listeners is the egress proxy's forwarder or the test kit's gateway-probe, both on `mediatore_tls::client_config` (ADR-0087 decision 3) | A listener gains a client not built here: it goes back to hybrid-first, and this row reopens |
| K-2 | Clients to systems we do not operate fall back to a classical group when the server has no ML-KEM: identity providers, the Kubernetes API (kube-rs's own config), OpenBao, registries, an audience's or a policy's upstreams, the inject Envoy's upstream, the SPIRE bundle endpoint (`--curves X25519MLKEM768:X25519:P-256`) | `crates/mediatore-proto/src/tls.rs` and its callers; `image/gateway/envoy/inject.yaml.in` (the origination's `ecdh_curves`); `image/spire-bundle-fetch`; since 2026-12-12 ([ADR-0099](../../docs/adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md)) also the CLI's Kubernetes client for `mediatore revoke` (`crates/mediatore/src/revoke.rs`, kube-rs's own config under the CLI's provider, the hybrid first) | The far end chooses; refusing would cut off a provider that has not moved. Since 2026-12-05 every client built in `mediatore_proto::tls` logs the negotiated group once per connection (`tls.group`), and every endpoint the configuration can carry it on takes `key_exchange: hybrid-first \| hybrid-only`: `issuers[].key_exchange`, `audiences[].key_exchange` (carried to the guest's egress proxy as `Route.key_exchange`, and since 2026-12-06 withheld from a guest whose `GET /v1/me` does not list `key_exchange` in `Mediatore-Route-Fields`, [ADR-0088](../../docs/adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md), so an older guest image fails closed for that audience instead of dialling it hybrid-first), the guest's direct pull (`MEDIATORE_REGISTRY_KEY_EXCHANGE`, `--registry-key-exchange`) and the OpenBao endpoints (`store.sealing.transit`, `issuers[].entra.transit`, `policy.audience_definitions.openbao`). Since 2026-12-06 ([ADR-0089](../../docs/adr/0089-the-key-exchange-notaio-signs-is-read-from-audience-and-policy-bundles.md), notaio v0.15.0) audiences from signed bundles (`mode: bundles`, `CatalogView`) and a policy bundle's direct egress (`direct_egress`) carry notaio's signed `keyExchange` the same way. What cannot carry it: the gateway-placed upstream (`inject: gateway`, the Envoy origination in `image/gateway/envoy/inject.yaml.in`, where `hybrid-only` is refused at start in the file and is inadmissible in a bundle). The kube client and the two Envoy and curl legs log nothing | The fallback goes, endpoint by endpoint, once `tls.group` shows that far end on ML-KEM and `hybrid-only` is set for it. What a recorded fallback session discloses is its credential: for a `via: secret` or `via: delegated` audience a long-lived one, so those routes are the first to be set `hybrid-only` |
| K-3 | TLS 1.2, which has no ML-KEM group, only as the egress proxy's operator opt-in `MEDIATORE_EGRESS_MIN_TLS=1.2`, which logs a warning at start naming this row (narrowed 2026-12-05: the inject Envoy's upstream floor and the bundle fetch's curl floor are TLS 1.3, the Envoy's with its ceiling stated since 2026-12-22 because Envoy's default ceiling is TLS 1.2; the one host that cannot is K-5) | `crates/mediatore-guest/src/egress.rs` (`Proxy::with_upstream_trust`), `egress_upstream_config` in `crates/mediatore-proto/src/tls.rs`, the `tls12` feature in `Cargo.toml` | An upstream a bundle lists may have no 1.3 | No listed upstream needs it: the opt-in and the `tls12` feature go (phase 4) |
| K-4 | Sessions between binaries that are not ours: SPIRE agent to server, the SPIRE server to OpenBao, the controller manager and the broker to the API server, Dex | the deployment (`deploy/spire-pq`, `dev/kind/spire/`); the probes in `dev/kind/kx-probe.sh`; `scripts/spire-pq-check.sh` | Their group is chosen by their own TLS stack (Go offers the hybrid by default since 1.24). Pinned since 2026-12-05 where the component lets us: Dex (`tlsMinVersion: "1.3"`, `tlsCurvePreferences: [X25519MLKEM768]`, `dev/kind/dex/dex.yaml`) and OpenBao (`tls_key_exchange_preferences`, `dev/kind/openbao/openbao.yaml`) in kind; the SPIRE agent with `experimental { require_pq_kem = true }` (`dev/kind/spire/values.yaml`, `image/spire/agent.conf`, `image/spire/agent-x509pop.conf`, both `image/cloud-config-deployment*.example.yaml`, and since 2026-12-11 the gateway VM's `image/gateway/cloud-config-deployment.example.yaml`), so it offers ML-KEM groups only; since 2026-12-06 the SPIRE server too (kind pins SPIRE 1.15.5; 1.15.4 hands the policy to the agent and server API listener, spiffe/spire#7167), which refuses a classical-only client, asserted by `kx_refuses_classical` in `dev/kind/mtls-e2e.sh`. In production the server and the in-cluster agents carry the same setting through `deploy/spire-pq` (`server.conf.fragment.hcl`, `agent.conf.fragment.hcl`), merged by the operator (the agent applies it from SPIRE 1.15.3, the server from 1.15.4); `make spire-pq-check` (in `make check` and CI) fails when the fragments, kind's SPIRE (`values.yaml`, `server-conf-patch.yaml`, `spire.yaml`), `image/spire/*.conf` and the cloud-config examples (`image/*/` ones included since 2026-12-11) disagree or any is not `true`. Still classical-capable: a production server below 1.15.4 or without the fragment merged (documented in `docs/guides/deploying.md`, not enforced from here), the SPIRE server's vault upstream authority client and datastore (`require_pq_kem` and 1.15.4's `tls_config` apply to inbound listeners only), and the API server (no setting to pin) | SPIRE applies a TLS policy to its outbound clients (the upstream authority and the datastore); the Kubernetes API server gains a group setting |
| K-5 | **Withdrawn 2026-12-18, open until the platform template drops the marker:** access to that host is being removed, so no sandbox may connect to it any more. TLS 1.2 on one gateway-placed audience's upstream, the inject Envoy's origination to an internal git host that answers a TLS 1.3 handshake with a `protocol version` alert (found 2026-12-11 when the gateways moved to 0.5.9 and a clone through them returned 503). The leg from the sandbox to the gateway stays TLS 1.3 with the hybrid alone (K-1), and every other upstream keeps TLS 1.3 (K-3) | the platform's generated inject template (`gateway/image/inject-hosts.txt`, `gateway/image/gen-inject-template.py`, in the platform repository that builds the gateway image), one cluster's `tls_minimum_protocol_version`; not this repository's `image/gateway/envoy/inject.yaml.in`, whose floor stays TLS 1.3 and is pinned by `image/gateway/key-exchange-check.sh` | The host is not ours and has no TLS 1.3 today; refusing it cuts the audience off. TLS 1.2 has no ML-KEM group, so a recording of that one session is exposed to a later quantum computer, the credential the gateway places inside it included (the same exposure as K-3, for one named host instead of an operator's opt-in) | The platform's inject template drops the marker and its generator branch (its next image rebuild): this row is then marked Closed, or the host serves TLS 1.3 first and the row goes |
| K-6 | The CLI's TLS to the operator's ingress offers the hybrid first and falls back to a classical group: it carries the person's bearer, a delegated bearer or refresh token, and `user:secret` for `credential: basic` | `crates/mediatore-client/src/lib.rs` (`http()` on `mediatore_proto::tls`) | The far end is the operator's ingress, whose TLS stack chooses | The deploying guide pins the ingress to TLS 1.3 with X25519MLKEM768, and the CLI takes `key_exchange: hybrid-only` for the broker URL (refusing a classical ingress), with a test like the issuers' |
| K-7 | No key exchange at all: the ingress to the broker pod is plain HTTP on the pod network (`listen.user`), carrying everything K-6 carries (threat model R-32) | `deploy/base/ingressroute.yaml`; `listen.user` in `crates/mediatore/src/config.rs` | TLS is terminated at the ingress; the cluster network is trusted (threat model §9) | The ingress re-encrypts to the pod over TLS 1.3 with the hybrid (the broker serving TLS on `listen.user`, or a mesh), which also closes R-32 |
| S-1 | The STS token: ES256, ES384, EdDSA or PS256, the algorithm the signing key's type gives (agile since 2026-12-05: `SIGNING_KEY_TYPES`, the JWKS from the key, any other key refused at load) | `crates/mediatore-sts/src/lib.rs` (`SIGNING_KEY_TYPES`, `load_signing_key`) | `jsonwebtoken` 12.0.0 has no ML-DSA algorithm (source read 2026-12-03 and again 2026-12-05); the audiences that verify our tokens read JOSE as it is deployed | A JOSE library on `aws-lc-rs` signs ML-DSA and the consumers can verify it: then an ML-DSA row in `SIGNING_KEY_TYPES` and a new key, no other change |
| S-2 | Identity-provider tokens verified as ES256, ES384 or RS256 only (by table since 2026-12-05: `VERIFYING_KEY_TYPES`, from the JWK's key type and curve; a JWK whose own `alg` disagrees is refused) | `algorithm_of`, `VERIFYING_KEY_TYPES` in `crates/mediatore-entra/src/lib.rs` | The provider chooses; Dex and Entra issue nothing else, and the library verifies no ML-DSA | The provider publishes a post-quantum key in its JWKS and the library verifies it: a row in the table |
| S-3 | The Entra client assertion: PS256 with an RSA key | `crates/mediatore-entra/src/assertion.rs` | Entra accepts certificate credentials of this kind only | Entra accepts a post-quantum credential |
| S-4 | SVIDs and the CA chain above them: ECDSA or RSA from SPIRE (kind runs `ca_key_type: ec-p384` since 2026-12-05, `rsa-2048` before; the upstream root in kind is EC P-384 with a ten-year life) | `dev/kind/spire/spire.yaml`, `dev/kind/spire/server-conf-patch.yaml`, `dev/kind/spire/values.yaml`, `dev/kind/openbao-setup.sh`; the trust anchor of ADR-0031 | SPIRE 1.15.5 offers no post-quantum key type; `ec-p384` is the strongest it offers | SPIRE issues ML-DSA SVIDs; the long-lived root is the first key to move, to ML-DSA-87 by ADR-0031's two-root procedure (ADR-0087 decision 1) |
| S-5 | The `x509pop` node certificate and OpenBao's node CA ([ADR-0104](../../docs/adr/0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md), 2026-12-16: no host holds a CA): EC P-256 (the default) or P-384; a parameter since 2026-12-05 (`--key-type`, `MEDIATORE_NODE_CERT_KEY_TYPE`), and the node CA's type read from its key, anything else refused | `crates/mediatore-guest/src/nodecert.rs` (`NodeKeyType`), `crates/mediatore-spire/src/x509pop.rs` (`NodeCaKeyType`, `check_node_ca_bundle`), `dev/kind/openbao-setup.sh` (the `x509pop` mount's root and role, EC P-256); ADR-0049 decision 3, ADR-0104 (post-quantum posture) | SPIRE 1.15.5's `x509pop` (Go's `crypto/x509`) cannot use an ML-DSA key; the OpenBao role fixes the leaf's key type, P-256 in kind | The agent's plugin and the server accept ML-DSA: then a row in each table, and OpenBao's CA and role move with it (configuration, no algorithm named in mediatore) |
| S-6 | TPM attestation: an RSA endorsement key, endorsement certificates signed by a classical CA; pool members with a vTPM, and gateways only where a deployment keeps the `tpm` configuration (since [ADR-0105](../../docs/adr/0105-gateways-attest-with-x509pop-and-keep-no-identity-on-disk.md) gateways attest with `x509pop`, row S-5) | `crates/mediatore-guest/src/identity.rs` (`tpm2_createek -G rsa`), `crates/mediatore-proto/src/ek.rs` (fails closed without an RSA EK), `deploy/spire-tpm/` | The vTPMs (swtpm, Cloud Hypervisor's) and the SPIRE tpm plugin implement classical TPM 2.0 key types | A TPM library revision with post-quantum keys is implemented by swtpm and by the plugin (to be confirmed at phase 3) |
| S-7 | notaio's policy and audience bundles under `policy.signatures: any`, a written opt-in since 2026-12-05 (the default is `hybrid`): one valid signature is enough, so an Ed25519 signature alone is still admitted | `crates/mediatore-bundle/src/lib.rs` (`trust`; `From<TrustedKeys> for Trust` is `any`, for tests); `signatures` in a pool VM's trust file (`hybrid` by default, `any` logged as a warning, ADR-0119); `policy.signatures` in the broker's config (`hybrid_signatures` in `crates/mediatore/src/config.rs`) | Since 2026-12-04 ([ADR-0085](../../docs/adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md)) a deployment can require the hybrid, and since 2026-12-05 (notaio v0.13.0) it is the default; `any` stays for a deployment between rollout steps 2 and 3, before every bundle carries both signatures | Every deployment reads hybrid bundles only: `any` is removed, and with it this row |
| S-8 | Release artefacts: images signed keyless with Cosign, build provenance attestations | `.github/workflows/build.yaml`; the `cosign verify` in `docs/guides/deploying.md` | Sigstore's certificates and log are classical | Sigstore's public instance issues a post-quantum signature |
| S-9 | The certificates of every TLS server that is not ours (the web PKI, a private PKI named by `ca_file`) | the roots in `crates/mediatore-proto/src/tls.rs` | The authorities issue classical certificates | The authorities issue post-quantum ones; nothing to build here, rustls already verifies ML-DSA |

Threat-model R-8 named S-1 and S-4 only, and said this repo needs no change the day SPIRE issues ML-DSA SVIDs. S-5
and S-6 showed that was too narrow. Since the pass of 2026-12-05 R-8 names every row above (S-1 to S-9, K-2 to K-4; K-5 to K-7 and the rule-4
deviations D-1 and D-2 since 2026-12-11)
and says what still changes here when SPIRE moves: S-5's tables, S-6's RSA path and S-1's JOSE library. Each K row
also has a row under its trust boundary in the threat model's §6.

Reviewed 2026-12-12 against ADR-0095 to ADR-0103: no row is added or removed and no algorithm changes. K-2 now names
the CLI's Kubernetes client for `mediatore revoke` (ADR-0099), and D-1 the `SubjectBlock` name; the sandbox username
widens to 24 hex characters under D-1 (ADR-0101). The bucket keys of ADR-0100 and ADR-0103 are SHA-256 from
`aws-lc-rs` (`crates/mediatore-api/src/load.rs`), names and not secrets, so neither a row nor a deviation. The tunnel
cut (ADR-0102) rides the authorizer's existing mutual TLS (X25519MLKEM768 alone) and netlink.

### Deviations from rule 4 (one implementation)

Rule 4 of `.claude/rules/post-quantum-cryptography.md` makes `aws-lc-rs` the only cryptographic provider. Two crates
outside it are in use. Neither is a classical exception (the algorithms are the ones the rule asks for, or no
algorithm at all), so they are not register rows, but each is recorded here, and `make pqc-check` refuses a crate
manifest that names a third.

| # | Deviation | Where | Why today | Revisit when |
| --- | --- | --- | --- | --- |
| D-1 | SHA-256 outside TLS and the trap HMAC is RustCrypto's `sha2`, not `aws-lc-rs`: the EK hash that names a TPM node, the `sb-` username (24 hex characters since [ADR-0101](../../docs/adr/0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md)), the sealing key id, the PKCE challenge, the image manifest digest check, `x509pop` names, certificate fingerprints, the store's object names (a `PolicyFloor`'s and, since [ADR-0099](../../docs/adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md), a `SubjectBlock`'s) | `Cargo.toml` (`sha2`); `crates/mediatore-proto/src/ek.rs`, `lib.rs`, `cert.rs`, `tls.rs`; `crates/mediatore-store/src/seal.rs`; `crates/mediatore-claims/src/kubestore.rs`; `crates/mediatore-client/src/lib.rs`; `crates/mediatore-guest/src/image.rs`; `crates/mediatore-spire/src/x509pop.rs` | Predates the rule; no ADR accepted it | Moved to `aws_lc_rs::digest::SHA256` (a mechanical change, each caller's test unchanged), or an ADR accepts `sha2` as ADR-0085 accepted notaio's `ml-dsa` |
| D-2 | Certificates (the EK, the `x509pop` node and host certificates) parsed with `x509-cert` and `der` | `Cargo.toml` (`x509-cert`); `crates/mediatore-proto/Cargo.toml`, `crates/mediatore-spire/Cargo.toml`, `crates/mediatore-guest/Cargo.toml`, `crates/mediatore-tls/Cargo.toml` | rustls-webpki verifies but does not expose the fields these checks read | An ADR accepts the parser (parsing is not a primitive, but certificate parsing is on the small-dependency rule's never-copy list, so it is treated as cryptography here) |

## What cannot be fixed here

- **Signatures other projects issue.** SPIRE, the JOSE libraries, notaio, the TPM stack, Entra, Dex and Sigstore each
  have to move first for S-1 to S-8. What this repo can do ahead of them is be ready: no algorithm fixed in code, the
  verifiers already accepting ML-DSA, a test that proves it.
- **A far end that has no ML-KEM.** K-2 can be made visible and, per endpoint, refusable. It cannot be made to
  disappear from here.
- **Traffic already recorded.** The sandbox leg has been hybrid-only since 2026-10-13; anything captured before that
  date on that leg, or on any K-2 session that fell back, keeps its classical exposure. A token mediatore minted lives
  fifteen minutes, which bounds what its recording yields; an operator's key or a delegated credential carried in a
  K-2 fallback session lives as long as its issuer lets it, and a recording of it stays a working credential until
  it is rotated.

## Phases

### Phase 0: decide and record

- [x] Audit the tree and write the register (this document, 2026-12-03)
- [x] The working rule: `.claude/rules/post-quantum-cryptography.md`, named in `CLAUDE.md` and `AGENTS.md` (2026-12-03)
- [x] The ADR: [ADR-0087](../../docs/adr/0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md)
      (accepted 2026-12-05): ML-KEM-768 in the X25519 hybrid for key exchange; ML-DSA-65 for signatures and ML-DSA-87
      for a root living longer than a year; hybrid signatures (both required) during the transition, composite not
      until the libraries implement a standard; what "both ends ours" covers; the register here the only place an
      exception lives
- [x] CALM: every relationship carries its key exchange and signature algorithm and its register rows
      (`docs/architecture/calm/architecture.json`, the table in `docs/architecture/diagrams/system.md`, 2026-12-05)
- [x] Threat-model pass (2026-12-05): R-8 rewritten to name S-1 through S-9 and K-2 through K-4, the sentence "this
      repo needs no change" corrected, a row per K exception under its trust boundary (TB-4, TB-5, TB-7, TB-9, TB-10,
      TB-11, TB-15, TB-16, TB-17), stamp bumped to ADR-0087

### Phase 1: close what is ours, with no one else to wait for

- [x] **K-1.** Every client of both gateway listeners is the egress proxy's forwarder (the tunnel, the pull listener's
      requests, the inject port) or the test kit's gateway-probe; the relay terminates no TLS and the bundle fetch
      crosses it end to end. Both listeners offer `X25519MLKEM768` alone since 2026-12-05, pinned by
      `image/gateway/key-exchange-check.sh` in `make gateway-render-check` (which proves it refuses a classical group
      appended). The gateway kind tier's classical-client probe (`dev/kind/gateway-e2e.sh`, `handshake_failure`
      before any certificate) passed on the build host on 2026-12-08 at `f0f5f0f`
- [x] **K-2.** Built 2026-12-05: every client built in `mediatore_proto::tls` logs the negotiated group once per
      connection (`tls.group`), and `key_exchange: hybrid-first | hybrid-only` is on every endpoint the configuration
      can carry it: `issuers[].key_exchange`, `audiences[].key_exchange` (to the guest as `Route.key_exchange`, left
      off the wire when `hybrid-first`), `MEDIATORE_REGISTRY_KEY_EXCHANGE` / `--registry-key-exchange` for the guest's
      direct pull, and the OpenBao endpoints (`store.sealing.transit`, `issuers[].entra.transit`,
      `policy.audience_definitions.openbao`). Refused at start: `hybrid-only` on an `inject: gateway` audience (the
      gateway's Envoy makes that connection and keeps the fallback) and `hybrid-only` with an `http` URL. Tests:
      `an_endpoint_set_hybrid_only_refuses_a_classical_only_server_at_start` and
      `an_issuer_set_hybrid_only_refuses_a_classical_only_identity_provider` (`crates/mediatore/tests/e2e_dev.rs`),
      `an_upstream_set_hybrid_only_is_refused_when_it_has_no_ml_kem_and_reached_when_it_has` and
      `a_registry_set_hybrid_only_is_refused_when_it_has_no_ml_kem` (`crates/mediatore/tests/egress_upstream_tls.rs`).
      Closed 2026-12-06 by [ADR-0088](../../docs/adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md): a guest image older than ADR-0087 ignored `Route.key_exchange`;
      the guest now sends `Mediatore-Route-Fields: key_exchange` on `GET /v1/me` and the broker withholds every
      `hybrid-only` route (and its endpoint) from a request that does not list it, with a warning per claim naming the
      audience (`withhold_undeclared`, `crates/mediatore-api/src/lib.rs`; e2e
      `a_guest_that_does_not_declare_key_exchange_gets_no_route_to_a_hybrid_only_audience`).
      Bundle audiences and a policy's direct egress followed on 2026-12-06 with notaio's signed `keyExchange`
      ([ADR-0089](../../docs/adr/0089-the-key-exchange-notaio-signs-is-read-from-audience-and-policy-bundles.md)).
      What remains is in the register row: the gateway-placed upstream, and the legs that log no group (the kube
      client, the inject Envoy, the bundle fetch's curl)
- [x] **K-3.** `image/spire-bundle-fetch` (`--tlsv1.3 --curves X25519MLKEM768:X25519:P-256`) and the inject Envoy's
      upstream floor (`TLSv1_3`, the hybrid first) moved to TLS 1.3 on 2026-12-05; the `MEDIATORE_EGRESS_MIN_TLS=1.2`
      opt-in warns once at start that the route is classical
      (`the_tls_1_2_opt_in_warns_once_at_start_that_the_route_is_classical`). The row stays for the opt-in alone
- [x] **K-4.** Written 2026-12-05: the probes in `dev/kind/kx-probe.sh` (`kx_refuses_classical`,
      `kx_accepts_hybrid`, `kx_broker_negotiated`). `dev/kind/dex-e2e.sh` asserts from the broker's `tls.group` that
      it negotiated X25519MLKEM768 with Dex and with OpenBao, and that both refuse a classical-only client (Dex and
      OpenBao pinned to the hybrid alone in `dev/kind/dex/dex.yaml` and `dev/kind/openbao/openbao.yaml`);
      `dev/kind/mtls-e2e.sh` probes the SPIRE server and the API server accepting the hybrid. The SPIRE agent runs
      `experimental { require_pq_kem = true }` in kind and in the guest images, so an agent that attested negotiated
      an ML-KEM group. Since 2026-12-06 the pin is SPIRE 1.15.5 and the server runs the same setting, which 1.15.4
      applies to its API listener (spiffe/spire#7167): `dev/kind/mtls-e2e.sh` asserts it refuses a classical-only
      client (`kx_refuses_classical`, a probe any OpenSSL 3 makes, so CI runs it too), and `deploy/spire-pq` carries
      the setting to a production server and its in-cluster agents, kept in step with kind and the images by
      `make spire-pq-check`. The API server has no setting to pin, and the
      broker's kube-rs side logs no group, so only the far end's acceptance is proven. CI's runners (OpenSSL 3.0, no
      ML-KEM) set `MEDIATORE_KIND_OPENSSL_NO_MLKEM=1` (`.github/workflows/e2e.yaml`) and print `NOT PROVEN` for the
      hybrid-accept probes; the build host proves them: `make kind-e2e` passed there on 2026-12-08 at `f0f5f0f`
      (the SPIRE server, the API server, Dex and OpenBao on X25519MLKEM768, the classical-only clients refused)
- [x] **A guard in `make check`.** `make pqc-check` (`scripts/pqc-check.sh`, its self-test `make pqc-check-test`)
      fails on a classical identifier (a TLS version below 1.3, a classical group or signature constant, SHA-1, MD5,
      AES-128) outside `scripts/pqc-allowlist.txt`, on an entry naming no row or a row this register does not have,
      and on an entry that covers nothing; in `make check` and in CI's build workflow (2026-12-05)
- [x] Kind's SPIRE moved off `rsa-2048` to `ec-p384`, the strongest key type SPIRE 1.15.3 (and 1.15.5) offers, as the stand-in
      until S-4 closes (`dev/kind/spire/spire.yaml`, `server-conf-patch.yaml`, `values.yaml`, 2026-12-05). The TPM
      attestation path under it: `make kind-e2e-tpm` passed on the build host on 2026-12-08 at `f0f5f0f`

### Phase 2: algorithm agility for the signatures we make and check

Depends on the ADR. No algorithm changes yet; the code stops assuming one.

- [x] **S-1.** The STS takes its algorithm from the signing key's type (`SIGNING_KEY_TYPES`: EC P-256 ES256, EC P-384
      ES384, Ed25519 EdDSA, RSA of 2048 bits or more PS256), the JWKS publishes what the key is, a test per key type
      and one that any other key is refused at load (2026-12-05). `jsonwebtoken` 12.0.0 has no ML-DSA (source read
      2026-12-05), so no ML-DSA row yet
- [x] **S-2.** `algorithm_of` driven by a table (`VERIFYING_KEY_TYPES`), a JWK whose own `alg` disagrees with its row
      refused, an unknown type refused, each with its test (2026-12-05); no post-quantum row, since the library
      verifies none
- [x] **S-5.** Built 2026-12-05: the node certificate's key type is a parameter (`--key-type`,
      `MEDIATORE_NODE_CERT_KEY_TYPE`, `ec-p256` the default or `ec-p384`), and `crates/mediatore-spire/src/x509pop.rs`
      reads a node CA's type from its key and accepts EC P-256 and P-384 only: narrower than what `aws-lc-rs`
      verifies, on purpose, since SPIRE 1.15.5's `x509pop` cannot use ML-DSA. Proven 2026-12-08 at `f0f5f0f` on the
      build host: `make kind-e2e-tpm` and the x509pop tier in `make kind-e2e` pass. Since ADR-0104 (2026-12-16) the CA
      is OpenBao's node CA, not a host's (`NodeCaKeyType`), and its type is OpenBao's configuration
- [x] The test kit's CAs take an algorithm everywhere, and `each_trust_domain!` runs every suite that builds a trust
      domain under P-256 and ML-DSA-65: the mutual-TLS, forwarder, gateway and telemetry pipeline suites
      (`e2e_mtls.rs`, `e2e_forward.rs`, `e2e_gateway.rs`, `crates/mediatore-telemetry/tests/pipeline.rs`, 2026-12-05),
      and since 2026-12-06 the sandbox leg's handshake tests (`crates/mediatore-tls/tests/handshake.rs`) and the
      guest's in-crate tests on the test kit's CA (`crates/mediatore-guest/src/{egress,client,forward,report,logs}.rs`:
      the egress proxy against its gateways, the forwarder, the client against the stand-in broker). No verifier
      needed a fix. Left single on purpose, since they build no trust domain: `e2e_dev`, `e2e_egress` and
      `e2e_session` (the peer is the dev header), `e2e_sandbox` (the peer is injected, no handshake), `e2e_entra` and
      `e2e_issuers` (an identity provider's keys), `egress_upstream_tls` and `transit_sealer` (far ends not ours), and
      the live suites, none of which mints an SVID; the `mediatore-tls` unit tests keep a P-256 certificate because the
      test kit cannot be their dependency, and no peer verifies a signature there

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
