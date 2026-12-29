<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmap detail docs

Reading order matches the numeric prefix: contiguous from `00`, two digits,
lowercase-hyphen names, renumbered as a whole run when one is inserted or
retired (fix every `roadmap NN` reference in the same commit). The status
board is [`ROADMAPS.md`](../../ROADMAPS.md) at the repo root.

| # | Doc | One line |
| --- | --- | --- |
| 00 | [00-dev-mode-loop.md](00-dev-mode-loop.md) | The loop, end to end, with every network edge faked and fail-closed |
| 01 | [01-spiffe-mtls-and-entries.md](01-spiffe-mtls-and-entries.md) | Real peer identity (SPIFFE mTLS) and entries as `ClusterStaticEntry`, no gRPC |
| 02 | [02-spire-on-the-cluster.md](02-spire-on-the-cluster.md) | A SPIRE server VMs can attest to (the broker on the cluster first, then TPM attestation) |
| 03 | [03-claim-watcher.md](03-claim-watcher.md) | Watch real `VirtualMachineClaim`s; bind on Bound |
| 04 | [04-token-backends-live.md](04-token-backends-live.md) | Entra OBO at work, Dex-refreshed STS at home |
| 05 | [05-persistent-store.md](05-persistent-store.md) | Claims and nodes that survive a broker restart |
| 06 | [06-guest-hardening.md](06-guest-hardening.md) | Rootfs unpack, network policy, Landlock, live-VM proof |
| 07 | [07-egress-proxy.md](07-egress-proxy.md) | Phase 2: tokens the workload never sees |
| 08 | [08-agentsandbox-crd.md](08-agentsandbox-crd.md) | `AgentSandbox` as mediatore's CRD; the declarative way to ask for a sandbox |
| 09 | [09-notaio-bundles-in-shadow.md](09-notaio-bundles-in-shadow.md) | notaio's signed policy bundles, verified and compared with each sandbox, enforcing nothing yet |
| 10 | [10-egress-gateway.md](10-egress-gateway.md) | Envoy gateway on banlieue's proxy VMs, authorizing each tunnel by claim SPIFFE ID |
| 11 | [11-policy-egress-at-the-gateway.md](11-policy-egress-at-the-gateway.md) | A verified bundle's direct egress served at the gateway, behind `policy.egress` |
| 12 | [12-claude-end-to-end.md](12-claude-end-to-end.md) | Every configuration the path to the Anthropic API depends on: Dex, SPIRE, notaio, the policies, the broker, the gateways |
| 13 | [13-declarative-agentsandbox-credentials.md](13-declarative-agentsandbox-credentials.md) | How a resource a requester applies can carry a person's own credential without it sitting in the cluster in the clear: four options, a recommendation, the questions. Design only |
| 14 | [14-secret-expiry-at-the-ttl.md](14-secret-expiry-at-the-ttl.md) | A stored secret removed right on its TTL, not up to a poll interval after: the envelope stays in Kubernetes, five ways to drive its deletion, a spike to choose. Spike only |
| 15 | [15-observability.md](15-observability.md) | OTLP traces and metrics for every component under sixteen invariants: no secret in a signal, no new listener or route, push only over SVID mutual TLS, off by default, never on the request path |
| 16 | [16-per-binary-egress-policy.md](16-per-binary-egress-policy.md) | A route narrowed to the binaries inside the jail that may use it, decided at the guest's egress proxy from the process holding the socket, against digests from the image; shadow first. Design first (its ADR not yet written; phase 2's attribution built for trips alone under ADR-0081, 2026-11-28) |
| 17 | [17-tripwires.md](17-tripwires.md) | Decoys no honest run touches (loopback ports, proxy routes, real-looking credentials in the environment), decided on the VM before anything reaches a gateway, and drawn at random per sandbox from catalogues of possible traps; the first use cuts the jail's network on the VM and releases the claim. Trips on use, never on discovery; every event recorded on the status and in OTel. ADR-0069 (implemented 2026-11-27), ADR-0077, ADR-0079 (off by default), ADR-0080 (in part) and ADR-0081 (all implemented 2026-11-28) |
| 18 | [18-tripwires-beyond-the-sandbox.md](18-tripwires-beyond-the-sandbox.md) | Past the jail the trap is the request no honest build makes: the broker classifies refusals it already gives, the host tables count drops they already make; no bait, no decoy listener. ADR-0070 (implemented 2026-11-27), ADR-0078 (implemented 2026-11-28) |
| 19 | [19-post-quantum-cryptography.md](19-post-quantum-cryptography.md) | Every path post-quantum or a recorded exception: the audit of 2026-12-03 (key exchange and symmetric done, signatures classical), the register of exceptions, and the phases from closing what is ours to switching classical off |
| 20 | [20-federated-audience-credentials.md](20-federated-audience-credentials.md) | An audience's credential as a federated exchange of the broker's STS token at the upstream's token endpoint, signed in OpenBao transit: no stored credential for an upstream that federates. Anthropic first |
| 21 | [21-github-app-installation-tokens.md](21-github-app-installation-tokens.md) | GitHub accepts no outside JWT, so a per-claim App installation token scoped to repository ids and permissions, placed at the gateway, revoked at release, and the person recovered by a `hashed_token` join; ADR-0107 |
| 22 | [22-artifactory-federated-tokens.md](22-artifactory-federated-tokens.md) | JFrog federates: a per-claim token from its OIDC exchange acting as the person's own Artifactory user, a profile of roadmap 20 |
| 23 | [23-fuzzing.md](23-fuzzing.md) | cargo-fuzz targets on the parsers that read untrusted input, run by ClusterFuzzLite in CI |

Dependency shape: 01 unblocks 02 (the agents need something to present SVIDs
to) and 03–05 build on both; 06 needs 02; 07 builds on 04; 08 builds on 03 and narrows 05; 09 builds on 05 and 08; 10 needs 02 and 06's image work, and 07 builds on 10; 15 needs 01, 05 and 10; 16 builds on 06, 07, 09 and 11; 17 builds on 06, 07, 08 and 09, and its OTel signals on 15; 19 builds on 01, 02 and 10, and its later phases wait on SPIRE, notaio and the JOSE libraries; 20 builds on 04 and 19, 21 on 07, 10 and 15, and 22 on 20.
