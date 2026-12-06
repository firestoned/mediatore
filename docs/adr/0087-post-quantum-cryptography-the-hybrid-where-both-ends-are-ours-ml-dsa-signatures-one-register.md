<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0087: Post-quantum cryptography: the hybrid key exchange where both ends are ours, ML-DSA signatures, one register

**Status:** Accepted · **Date:** 2026-12-05

Roadmap 19 phase 0. The ADR that roadmap 19 said was "not yet written and has no number". It fixes the
algorithms, what "both ends ours" means, the transition shape for signatures, and where an exception
may live. It changes no token shape, no route and no SPIFFE ID; it adds one per-endpoint setting
(decision 4), one log field (decision 4), one `make` target and one allowlist file (decision 8), and
moves one kind configuration value (decision 7). Every register row it names is a row of
[roadmap 19](https://github.com/firestoned/mediatore/blob/main/.github/community/19-post-quantum-cryptography.md) (K-1 to K-4, S-1 to S-9), cited by
its id.

## Context

The working rule (`.claude/rules/post-quantum-cryptography.md`, 2026-12-03) says every piece of work
here is post-quantum or a recorded exception with a way out. Roadmap 19's audit of the same day found
key exchange and symmetric cryptography meeting it and signatures not:

- **Key exchange.** The sandbox leg (guest and jail to the broker, the forwarder to a gateway) is
  TLS 1.3 with X25519MLKEM768 as its only group, on `mediatore_tls::sandbox_provider`
  (`crates/mediatore-tls/src/provider.rs`); `crates/mediatore-tls/tests/handshake.rs` refuses a
  classical-only peer, and the broker's sandbox listener logs the negotiated group per session
  (`crates/mediatore-tls/src/server.rs`). Every other client built here uses
  `mediatore_proto::tls` (`crates/mediatore-proto/src/tls.rs`) with rustls's `prefer-post-quantum`:
  the hybrid is offered first, and a far end without ML-KEM gets a classical group without anyone
  seeing it (K-2). The gateway's Envoy listeners accept X25519 and P-256 after the hybrid although
  every client we ship offers the hybrid alone (K-1). TLS 1.2 survives in three places (K-3).
- **Signatures.** The STS signs ES256 with the algorithm a constant (`crates/mediatore-sts/src/lib.rs`,
  S-1); identity-provider tokens are verified through a `match` that knows ES256, ES384 and RS256
  (`algorithm_of` in `crates/mediatore-entra/src/lib.rs`, S-2); the `x509pop` node certificate is
  P-256 and the code refuses any other key type (`crates/mediatore-guest/src/nodecert.rs`,
  `crates/mediatore-spire/src/x509pop.rs`, S-5); kind's SPIRE runs `ca_key_type: rsa-2048`
  (`dev/kind/spire/spire.yaml`, `dev/kind/spire/server-conf-patch.yaml`, S-4). notaio's bundles are
  the one signed path already hybrid ([ADR-0085](0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md), S-7).

The two classes carry different risks. A classical key exchange recorded today can be decrypted the
day a cryptographically relevant quantum computer exists (harvest now, decrypt later), so a K row is
an exposure that is already accruing. A classical signature can be forged only once that computer
exists, so an S row is a deadline, not an exposure; what matters for it now is that nothing has to be
rewritten when the algorithm can change, and that long-lived keys move first.

Without a decision, each new piece of work picks its own answer: which ML-DSA parameter set, whether a
gateway listener counts as ours, whether a classical fallback is written down. The register only works
if it is the one place the answer lives.

## Decision

1. **The algorithms.**
   - **Key establishment is ML-KEM-768 inside the X25519 hybrid** (`X25519MLKEM768`, FIPS 203, as
     rustls and Envoy name it). The hybrid counts as post-quantum: its secret holds while either half
     holds. Pure ML-KEM is not adopted: it gives up the classical half's assurance for no gain while
     the hybrid is what every TLS stack we meet offers.
   - **Signatures are ML-DSA-65** (FIPS 204, security category 3) for every new signing key on a
     path that can carry it, as notaio's bundles already are.
   - **A long-lived root takes ML-DSA-87** (category 5): a trust anchor whose life is longer than a
     year (the upstream root of [the trust anchor that outlives the servers' CA](0031-a-trust-anchor-that-outlives-the-servers-ca.md),
     a host attestation root of [ADR-0050](0050-host-trust-anchors-roots-in-the-bundle-and-a-short-lived-intermediate-per-host.md)).
     It signs rarely, so its size and cost do not matter, and it is the key whose forgery is worth
     the most and whose replacement is the slowest.
   - **How a root moves.** It is the first key to change, by ADR-0031's procedure: the new ML-DSA-87
     root is generated beside the old one, the trust bundle carries both roots, intermediates are
     re-issued under the new root, and the old root leaves the bundle only once nothing chains to it.
     No step is skipped because the new root is post-quantum. Until SPIRE and OpenBao's PKI engine
     issue ML-DSA, the root stays classical at the strongest type they offer (EC P-384 in kind
     today) and the row is S-4.
   - Symmetric cryptography stays as the rule writes it: AES-256-GCM, SHA-256 or larger, HMAC and
     HKDF over them.

2. **Signatures during the transition: hybrid, then pure ML-DSA; composite not yet.**
   - **Hybrid** means two independent signatures over the same bytes, one classical and one
     ML-DSA, **both required** by the verifier, each key's algorithm from configuration. This is
     ADR-0085's shape for bundles and the shape any new path of ours takes while a consumer of it
     can still only read the classical half. A verifier that accepts either half alone is
     classical, and is a register row (S-7 under `signatures: any`).
   - **Composite** certificates and signatures (one key and one signature value carrying both
     algorithms) are not adopted until the libraries we link (rustls's `webpki`, `aws-lc-rs`) and
     the issuers we depend on (SPIRE, OpenBao) implement a published standard for them. Adopting a
     draft encoding would fix an algorithm in a format we do not control.
   - **Pure ML-DSA** is the end state, per path, once both ends of it read ML-DSA: roadmap 19
     phase 4 removes the classical half and refuses a classical signature where both ends are ours.

3. **What "both ends ours" covers.** A connection is ours at both ends when **every client and the
   server are binaries built from this repo**, or when one end is **configuration this repo renders
   for another binary and every peer of that configuration is a binary built here**. Today that is:
   the broker's sandbox listener and its clients (the guest, the egress proxy, the gateway
   authorizer); the forwarder's tunnel to a gateway listener; the gateway's listeners rendered from
   `image/gateway/envoy/gateway.yaml.in` and `image/gateway/envoy/inject.yaml.in`, whose every
   client is built here (the egress proxy's forwarder, and the test kit's probe in the kind tier),
   which closes K-1; `image/gateway/key-exchange-check.sh` (`make gateway-render-check`) pins their
   single group. The
   OpenTelemetry collector of [ADR-0086](0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md)
   is the operator's, so that connection is not ours at both ends; its client is
   `mediatore_tls::client_config`, which offers the hybrid alone, so it is already stricter than
   this decision asks and a collector without ML-KEM is refused. On a connection ours at both ends
   X25519MLKEM768 is the **only** group offered or accepted (through `sandbox_provider` for our
   binaries, `ecdh_curves: ["X25519MLKEM768"]` for a rendered Envoy listener) and a classical-only
   peer is refused with a test. Every other connection has a far end that is not ours: the hybrid
   is offered first and the classical fallback is register row K-2. A listener of ours that
   accepts classical groups after the hybrid is a register row until it is narrowed (K-1 was
   the gateway's). A session between two
   binaries neither of which is ours (SPIRE agent to server, the controller manager to the API
   server, Dex) is K-4: observed in kind, pinned where the component allows it. Built 2026-12-05:
   the probes in `dev/kind/kx-probe.sh`; Dex (`tlsCurvePreferences: [X25519MLKEM768]`,
   `dev/kind/dex/dex.yaml`) and OpenBao (`tls_key_exchange_preferences`,
   `dev/kind/openbao/openbao.yaml`) take the hybrid alone in kind and `dev/kind/dex-e2e.sh` proves
   each refuses a classical-only client; the SPIRE agent runs `experimental { require_pq_kem = true }`
   in kind and in the guest images (`image/spire/agent.conf`, `image/spire/agent-x509pop.conf`) and
   offers ML-KEM groups only. The SPIRE server carries the same setting in kind, but SPIRE 1.15.3
   never applies it to its API listener (spiffe/spire#7167, fixed in 1.15.4), nor to its vault
   upstream authority client or datastore; the API server has no setting to pin. Those stay K-4.

4. **K-2 is made visible and refusable, per endpoint.**
   - Every outbound TLS client built in this repo logs the negotiated key-exchange group **once per
     connection**, under the field `tls.group`, with rustls's name for it (`X25519MLKEM768`,
     `X25519`, `secp256r1`). A fallback is then a log line an operator can count, not a silent
     property of the far end.
   - Each outbound endpoint (an issuer, the store's OpenBao, a registry, an audience's upstream)
     takes a setting `key_exchange: hybrid-first | hybrid-only`. `hybrid-first` is the default and
     today's behaviour. `hybrid-only` offers X25519MLKEM768 alone and fails closed on a server that
     does not negotiate it: the connection is refused, the refusal logged with the endpoint and the
     group the server wanted, and the caller sees the same error as any other TLS failure. It is off
     by default because a far end that has not moved would otherwise be cut off by an upgrade; an
     operator turns it on per endpoint once `tls.group` shows that endpoint on the hybrid.
   - Built 2026-12-05, on every endpoint the configuration can carry it: `issuers[].key_exchange`
     (`IssuerConfig` in `crates/mediatore-entra/src/lib.rs`); `audiences[].key_exchange`, carried
     to the guest's egress proxy as `Route.key_exchange` (`crates/mediatore-proto/src/lib.rs`,
     omitted from the JSON when `hybrid-first`); `MEDIATORE_REGISTRY_KEY_EXCHANGE` /
     `--registry-key-exchange` on the guest for its direct pull; and the OpenBao endpoints
     `store.sealing.transit`, `issuers[].entra.transit` and `policy.audience_definitions.openbao`.
     The broker refuses to start on `hybrid-only` with an `http` URL (no key exchange to require)
     and on `hybrid-only` for an `inject: gateway` audience (the gateway's Envoy makes that
     connection and keeps the classical fallback). The e2e coverage: `an_endpoint_set_hybrid_only_refuses_a_classical_only_server_at_start`
     and `an_issuer_set_hybrid_only_refuses_a_classical_only_identity_provider` in
     `crates/mediatore/tests/e2e_dev.rs`, `an_upstream_set_hybrid_only_is_refused_when_it_has_no_ml_kem_and_reached_when_it_has`
     and `a_registry_set_hybrid_only_is_refused_when_it_has_no_ml_kem` in
     `crates/mediatore/tests/egress_upstream_tls.rs` (`rules/testing.md`).
   - What cannot carry it yet, and stays K-2: audiences from signed bundles (`mode: bundles`) and a
     policy bundle's direct egress, since notaio's pinned schema has no field for it (it would be
     read in `CatalogView::add` once notaio adds one), and the gateway-placed upstream
     (`image/gateway/envoy/inject.yaml.in`).

5. **TLS 1.3 is the floor; 1.2 only as the recorded opt-in.** TLS 1.2 has no ML-KEM group. Every TLS
   configuration built or rendered here has a TLS 1.3 floor, with one exception: the operator's
   `MEDIATORE_EGRESS_MIN_TLS=1.2` on the guest's egress proxy (`crates/mediatore-guest/src/egress.rs`),
   for an upstream a bundle lists that has no 1.3. When set, the proxy logs at start that the route
   is classical. The inject Envoy's upstream floor and the bundle fetch's curl floor (K-3) move to
   1.3; neither is an opt-in, so neither keeps 1.2.

6. **Algorithm agility: no signing or verifying path fixes its algorithm in code.** The algorithm
   comes from the key's type or from the configuration, never from a constant, a signature's length
   or the token's own header alone. A key type the path does not know is **refused** (fail closed),
   with a test that proves the refusal. For the three paths of ours that fix it today:
   - **S-1, the STS.** The signing algorithm is derived from the signing key's type, and the JWKS
     publishes what the key is (`alg`, `kty`, `crv` from the key). ML-DSA is added the day the JOSE
     library we use signs it and the audiences that read our tokens can verify it.
   - **S-2, identity-provider tokens.** `algorithm_of` becomes a table from the JWK's key type and
     curve to the algorithm; a post-quantum row is added when the library verifies it. An unknown
     type stays a refusal.
   - **S-5, the node certificate.** The key type of the `x509pop` node certificate and of the host
     intermediate is a parameter, **P-256 the default**, and the verifier accepts what `aws-lc-rs`
     verifies. The switch away from P-256 waits on SPIRE's `x509pop` plugin accepting ML-DSA. This is
     the TPM attestation path's neighbour, so a change to it is proven with `make kind-e2e-tpm` on the
     build host before it is handed back (`rules/testing.md`).
   The test kit's CAs already take an algorithm (`TestCa::with_algorithm` in
   `crates/mediatore-testkit/src/svid.rs`); the SVID verifiers already accept an ML-DSA-65 CA
   (`ml_dsa_svids_pass_the_same_verifiers` in `crates/mediatore-tls/tests/handshake.rs`).

7. **Kind's SPIRE moves off `rsa-2048` to `ec-p384`.** `ca_key_type` in `dev/kind/spire/spire.yaml`
   and `dev/kind/spire/server-conf-patch.yaml` becomes `ec-p384`, the strongest key type SPIRE 1.15
   offers, matching the P-384 upstream root kind already runs. It is still classical: S-4 stays open
   until SPIRE issues ML-DSA. Because `dev/kind/spire/` is on the TPM attestation path, the change is
   proven with `make kind-e2e-tpm` on the build host.

8. **The register is the only place an exception lives, and `make pqc-check` enforces it.**
   - A classical algorithm in use or accepted anywhere in this repo is a row in roadmap 19's
     register (what, where, why today, *Revisit when*), and threat-model R-8 names it. It is never
     only a code comment, an ADR paragraph or a default.
   - `make pqc-check`, part of `make check`, searches the tree for classical identifiers (a TLS
     version below 1.3, a classical group or signature constant, SHA-1, MD5, AES-128) and fails on
     any hit not listed in `scripts/pqc-allowlist.txt`. Every allowlist entry names its register row
     (K-n or S-n); an entry without one is itself a failure. A new exception therefore cannot arrive
     without a reviewer seeing the allowlist and the register change in the same diff.
   - Adding, removing or changing a row updates the register, the allowlist and the threat model in
     the same commit (`.claude/rules/post-quantum-cryptography.md`, Exceptions).

## Post-quantum posture

This ADR is the posture. After it, the state of each class is:

- **Key exchange:** post-quantum where both ends are ours (decision 3), the gateway listeners
  included once K-1 is closed; hybrid-first and observable elsewhere (decision 4); the remaining exposure is K-2 to
  K-4, each with a *Revisit when*. Traffic already recorded keeps its exposure; the sandbox leg has
  been hybrid-only since 2026-10-13, and tokens living fifteen minutes is what bounds the rest.
- **Signatures:** classical on S-1 to S-6, S-8 and S-9, each because another party must move first,
  hybrid on S-7 by default (ADR-0085). Nothing here has to be rewritten when one of those parties
  moves: decision 6 removes the constants, and the roots are the first to move (decision 1).
- **One provider:** `aws-lc-rs` stays the only cryptographic provider (ML-KEM per FIPS 203, ML-DSA per
  FIPS 204); `ring` and OpenSSL stay banned in `deny.toml`. No new cryptographic crate is added by
  this ADR; the one second implementation in the graph is notaio's `ml-dsa` verifier, accepted by
  ADR-0085.

## STRIDE

| Threat | STRIDE | Control |
| --- | --- | --- |
| A session recorded today on a leg where both ends are ours is decrypted later by a quantum computer | I | X25519MLKEM768 the only group on that leg (decision 3): `sandbox_provider`, the classical-only peer refused in `crates/mediatore-tls/tests/handshake.rs`; the gateway listeners' `ecdh_curves` pinned to the hybrid alone by `image/gateway/key-exchange-check.sh`. |
| An active attacker strips the hybrid from a far end's handshake so a client falls back to a classical group | T/I | TLS 1.3's signed transcript refuses a downgrade of the offered groups; a fallback the far end really chose is logged as `tls.group` and refusable with `key_exchange: hybrid-only` (decision 4). Remaining exposure: K-2. |
| A TLS 1.2 route, which has no ML-KEM group, is enabled without anyone knowing | I | TLS 1.3 floor everywhere; 1.2 only by `MEDIATORE_EGRESS_MIN_TLS=1.2`, logged at start as classical (decision 5). `make pqc-check` refuses a new `TLSv1_2` outside the allowlist (decision 8). |
| A forged STS token, identity-provider token or SVID once classical signatures fall | S/E | Not prevented today: S-1, S-2, S-4. Bounded by fifteen-minute token lives and the 24-hour intermediate of ADR-0031; the code is made agile (decision 6) so the switch is a key change, not a rewrite. |
| A long-lived root forged, making every chain below it forgeable at once | S/E | The root moves first, to ML-DSA-87, by ADR-0031's two-root procedure (decision 1). Until SPIRE and OpenBao issue ML-DSA it is S-4. |
| A verifier accepts a token under an algorithm the attacker named (algorithm confusion) | S/T | The algorithm comes from the configured key's type, never the token's header alone or a length; an unknown type is refused with a test (decision 6). |
| A hybrid bundle stripped to its classical half and admitted | S/T | Both signatures required under `signatures: hybrid`, the default (ADR-0085); `any` is the written downgrade and register row S-7 (decision 2). |
| A new classical path added silently by a later change | T/R | `make pqc-check` in `make check` with `scripts/pqc-allowlist.txt`, each entry naming its row; the register, allowlist and threat model change in one commit (decision 8). |
| `hybrid-only` set on an endpoint whose far end has no ML-KEM, cutting off a provider | D | Off by default; turned on per endpoint once `tls.group` shows the hybrid; the refusal is logged with the endpoint and the group (decision 4). |
| The negotiated-group log leaks secret material | I | The field carries the group's name only, never a key share, secret or certificate (`rules/no-real-infrastructure.md`, the never-log rule in `CLAUDE.md`). |

## Consequences

- An operator sees, per outbound connection, whether it was post-quantum, and can require it per
  endpoint without a release. A far end that never moves stays reachable under the default.
- Each gateway listener's set of clients is written down beside its `ecdh_curves` (roadmap 19
  phase 1, K-1); a listener later dialled by a client that is not ours stops counting as ours and goes back
  to hybrid-first, with a register row.
- `make check` grows a target, and every classical identifier in the tree needs an allowlist line
  that names its row. That is the cost of the register being enforced rather than remembered.
- The three code paths of decision 6 stop assuming an algorithm before any algorithm changes; S-5's
  parameter touches the TPM attestation path's neighbour and is proven on the build host.
- Kind's SPIRE CA changes key type (decision 7); its SVIDs are EC P-384 after it, still classical,
  and the TPM tier is re-run.
- The guest's SPIRE agent, pinned to ML-KEM groups (decision 3, K-4), refuses a SPIRE server that
  has none: any SPIRE built on Go below 1.24, or run with `GODEBUG=tlsmlkem=0`. Against such a server
  no guest attests; that is an availability failure, loud, never a classical session, and the
  threat model's assumptions say the server negotiates ML-KEM.
- `Route`, the guest's view of an audience, gained an optional field, `key_exchange`. It is left off
  the wire when `hybrid-first`, so a route from an older broker means `hybrid-first` and an older
  guest sees the same JSON it always did. `Route` does not deny unknown fields, so a guest image
  older than this ADR ignores a `hybrid-only` it is handed and stays hybrid-first: the setting
  holds only once the pool runs a guest that reads it. Amended 2026-12-06 by
  [ADR-0088](0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md):
  a guest declares the route fields it enforces, and one that does not list `key_exchange` is
  handed no `hybrid-only` route, so the older guest fails closed for that audience instead.
- ML-DSA signatures are large (3309 bytes for ML-DSA-65, 4627 for ML-DSA-87; keys of 1952 and 2592
  bytes). On the paths that will carry them (bundles today, SVID chains and tokens later) the size is
  accepted; a token that grows past a header limit is a finding for its phase, not a reason to keep
  the classical algorithm.

## Alternatives rejected

- **Pure ML-KEM-768 key exchange where both ends are ours.** Rejected: the hybrid costs a few dozen
  bytes and keeps X25519's assurance against a flaw in a young scheme or implementation.
- **ML-DSA-44 everywhere.** Rejected: category 2 leaves the smallest margin for a key we cannot
  replace quickly; ML-DSA-65 matches notaio's bundles, so one parameter set covers the paths that
  exist.
- **ML-DSA-87 for every key.** Rejected: short-lived keys (SVIDs, tokens) gain little from category 5
  and pay for it in every handshake; the larger set is kept for the keys that live longest.
- **Composite signatures now.** Rejected until a standard is implemented by the libraries we link
  (decision 2).
- **Exceptions recorded where they occur (code comments, each ADR).** Rejected: scattered exceptions
  cannot be counted or checked; one register and an allowlist the build reads can.
- **`hybrid-only` as the default for outbound clients.** Rejected: it would cut off identity
  providers and registries that have not moved, and the rule already allows the far end to choose
  as long as the choice is recorded and visible.
