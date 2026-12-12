<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0007: Broker identity from the Workload API over the SPIFFE CSI driver; the sandbox listener terminates SPIFFE mTLS in-process

**Status:** Implemented · **Date:** 2026-10-10 · **Accepted:** 2026-10-11 ·
**Implemented:** 2026-10-13 (roadmap 01: `crates/mediatore-tls`,
`crates/mediatore/tests/e2e_mtls.rs`, `make kind-e2e-mtls`) · **Amended:** 2026-10-13
(TLS layer: `mediatore-tls` instead of `spiffe-rustls`; decisions 2, 5, 6 and 8, see the
amendment note) · **Amended:** 2026-10-15 by
[ADR-0014](0014-one-binary-roles-as-subcommands.md) decision 5 (decision 5: `sandbox-token`
is `mediatore token`, the one binary bind-mounted into the jail) · **Amended:** 2026-10-30
by [ADR-0025](0025-phantom-token-egress-proxy.md) decision 5 (decision 5: the Workload API
socket is no longer mounted into the jail; the claim SVID is held by the egress proxy
beside the jail) and [ADR-0027](0027-control-plane-relay-on-the-egress-gateway.md)
decision 7 (the claim SVID's TTL is at most 15 minutes) · **Amended:** 2026-11-03 by
[ADR-0028](0028-egress-gateway-envoy-with-spiffe-identity.md) decision 4 (decision 2: the
sandbox listener's authorizer admits the gateway identity `spiffe://<td>/gateway`, exactly
that id, beside node and claim identities; it reaches its own route and nothing else) ·
**Amended:** 2026-11-19 by
[ADR-0053](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) decision 3
(decision 2: the gateway peer the listener admits is `spiffe://<td>/gateway/authorizer`, not
the listeners' ID; a connection ends at the peer certificate's `notAfter`) · **Amended:** 2026-11-27 by [ADR-0056](0056-the-broker-in-a-namespace-of-its-own.md) (where mediatore runs: `mediatore-system`, a namespace of its own, and the `ClusterSPIFFEID` selects it; where this text says `banlieue-system` for the broker, read `mediatore-system`)

Companion: [ADR-0006](0006-registration-entries-as-clusterstaticentry.md) (registration
entries). Together they are roadmap 01 and delete threat-model accepted risk **R-1**.

> **Amendment, 2026-10-13.** Implementation found that `spiffe-rustls` builds its configs
> only from a live `spiffe::X509Source`, which exists only with a Workload API to talk to.
> Decision 8's hermetic suite would therefore have needed a fake Workload API server, that
> is a gRPC service and a vendored proto, which this project does not want. The TLS layer
> is instead the in-repo `crates/mediatore-tls`: rustls verifiers that make the same four
> checks `spiffe-rustls` makes (leaf constraints, local trust domain, chain to the bundle
> through rustls's webpki path validation, authorizer), built over a `MaterialSource` trait
> that the `spiffe` crate's `X509Source` implements in production and a test CA implements
> in tests. The `spiffe` crate stays for the Workload API client and SPIFFE ID and SVID
> parsing. Nothing in the trust boundaries, identities or deployment changes; the text
> below is amended in place where it named the crate.

## Context

The sandbox API (`POST /v1/nodes`, `GET /v1/me`, `POST /v1/token`) is the load-bearing
boundary: whoever it believes is `spiffe://<td>/banlieue/claim/<uid>` gets a delegated token.
Today the peer identity is a header honoured only under `dev_mode`
(`crates/mediatore-api/src/lib.rs`, `peer_spiffe_id`); outside `dev_mode` the scaffold refuses
to start. Production needs mTLS where the peer's SPIFFE ID comes from a certificate chained
to the trust domain, and where the broker itself holds a SPIFFE identity to present and to
be verified against.

Three questions had to be answered precisely, because each is a one-way door for the
threat model.

**Where does mediatore run?** As a `Deployment` in `banlieue-system` on the management
cluster ([the SPIRE topology](0005-spire-topology.md)), two replicas, ServiceAccount `mediatore`, UID 65532, read-only root
filesystem, all capabilities dropped, `RuntimeDefault` seccomp, no `hostPath`
(`deploy/base/deployment.yaml`). That spec is admissible under the Pod Security Standard
`restricted`, and this ADR keeps it so.

**How does the broker obtain its SVID?** The SPIFFE Workload API is a gRPC service on a
Unix socket served by the SPIRE agent on each node. The agent is a DaemonSet with a
`hostPath` socket directory. A pod can reach that socket in four ways:

| Option | What enters the pod | Key at rest | Extra TCB | PSS `restricted` |
| --- | --- | --- | --- | --- |
| `hostPath` volume in the broker pod | the host directory | no | none | **rejected** (hostPath forbidden) |
| **SPIFFE CSI driver, inline ephemeral volume, read-only** | a read-only bind mount of the socket directory | no (in memory) | the CSI DaemonSet (already node TCB) | allowed |
| `spiffe-helper` sidecar writing PEM to a shared `emptyDir` | files with the private key | **yes**, on the volume | a second container image, a file watcher | allowed |
| cert-manager `csi-driver-spiffe` | files with the private key | **yes** | a second issuer (cert-manager) with its own CA | allowed |

The CSI driver exists for exactly this: it gives a pod the Workload API without granting
it a `hostPath`, and it is already deployed on the management cluster
(`spire-system/spire-spiffe-csi-driver`, `csi.spiffe.io`). The driver DaemonSet runs
privileged because it must perform bind mounts into other pods' mount namespaces; that is
the same tier as the kubelet, which already holds every pod's ServiceAccount token on the
node, so the driver adds no authority the node does not already have.

The Workload API is gRPC, but the `spiffe` crate (Apache-2.0, `maxlambrecht/rust-spiffe`,
0.18) wraps it: `X509Source` keeps the SVID and its key in process memory and re-fetches on
rotation. `crates/mediatore-tls` turns that material into rustls client and server configs
with SPIFFE verifiers and authorizers (amended: `spiffe-rustls` was the first choice, see
the note above). No proto is vendored and no RPC is written by hand. Compared with
`spiffe-helper`, the private key never touches a filesystem, rotation is push rather than
poll, and there is one fewer image to patch.

**What verifies what?** The agent's `k8s` workload attestor identifies the calling pod via
the kubelet and emits `k8s:ns`, `k8s:sa`, `k8s:pod-label:*`, `k8s:container-name` and
image selectors. The deployed agent verifies the kubelet's serving certificate
(`skip_kubelet_verification: false`, threat model TB-4). A `ClusterSPIFFEID` maps those
selectors to `spiffe://<td>/mediatore`. On the VM, the `unix` workload attestor identifies
the guest agent by `unix:uid:0` and path, and the jailed workload by `unix:user:sb-…`
([the SPIFFE identity scheme](0004-spiffe-identity-scheme.md)).

## Decision

**1. The broker's identity is `spiffe://<td>/mediatore`, obtained from the Workload API
through the SPIFFE CSI driver, held in memory only.** `deploy/base/deployment.yaml` mounts
`csi.spiffe.io` read-only at `/run/spire/sockets` and sets
`SPIFFE_ENDPOINT_SOCKET=unix:///run/spire/sockets/spire-agent.sock` (the hardened chart's
socket name; configuration, `spire.workload_api_socket`). No `hostPath`, no sidecar, no
PEM on any volume. The `ClusterSPIFFEID` (`deploy/base/clusterspiffeid.yaml`) selects
namespace `banlieue-system`, pod label `app.kubernetes.io/name: mediatore`, and adds
`workloadSelectorTemplates` `k8s:sa:mediatore` and `k8s:container-name:mediatore`, with
`ttl: 1h`, `className` set, and **no** `admin` ([the registration entries](0006-registration-entries-as-clusterstaticentry.md)).

```mermaid
flowchart TB
  subgraph node ["Kubernetes node (management cluster)"]
    kubelet["kubelet<br/>(serving cert verified by the agent)"]
    subgraph ds ["DaemonSets, namespace spire-system (node TCB)"]
      agent["spire-agent<br/>k8s_psat node attestation<br/>k8s workload attestor"]
      csi["spiffe-csi-driver<br/>privileged: bind-mounts the socket dir"]
    end
    sockdir[("/run/spire/agent-sockets<br/>hostPath, agent + driver only")]
    subgraph pod ["mediatore pod, namespace banlieue-system (PSS restricted)"]
      vol["csi.spiffe.io inline volume<br/>read-only at /run/spire/sockets"]
      src["X509Source<br/>SVID + key in memory, rotated"]
      l8443["sandbox listener :8443<br/>mediatore-tls on rustls, TLS 1.3, client cert required"]
      l8080["user listener :8080<br/>HTTP, TLS at the ingress"]
      vol --> src --> l8443
    end
    agent --- sockdir
    csi --- sockdir
    csi -. "bind mount (ro)" .-> vol
    agent -- "pod lookup" --> kubelet
  end
  srv["spire-server<br/>(TCP 8081)"]
  agent -- "attest, fetch SVIDs" --> srv
  lb["Service mediatore-sandbox<br/>type LoadBalancer, no ingress in path"]
  ing["ingress controller<br/>(TLS termination)"]
  vm["pool VMs (sandbox segment)<br/>mediatore-guest, sandbox-token"]
  vm -- "mTLS :443" --> lb --> l8443
  ing --> l8080
```

**2. The sandbox listener terminates SPIFFE mTLS in-process.** `crates/mediatore-tls`
builds the server config from the `X509Source` (through `MaterialSource`): server
certificate is the broker SVID; TLS 1.3 only; session resumption off, since a resumed
handshake would skip the verifier; client certificate **required**; the client leaf must
be SVID-shaped (not a CA, `digitalSignature`, no `keyCertSign`, one URI SAN with a path),
of the local trust domain, and its chain is verified against the trust domain's X.509
bundle from the same Workload API stream; the authorizer accepts a peer whose SPIFFE ID is
under `spiffe://<td>/banlieue/node/` or `spiffe://<td>/banlieue/claim/` and nothing else
(not even another broker), using the same `Naming` parsers the handlers use. The verified
URI SAN becomes the request's peer identity as a typed connection extension
(`PeerSpiffeId`); the existing per-route checks (`/v1/nodes`, `/v1/me` for node IDs,
`/v1/token` for claim IDs, `Naming::claim_uid_from`) run on it unchanged. The config is
rebuilt on every rotation the source reports; a rotation that fails to build keeps the
previous config, which expires on its own.

*Amended 2026-11-19 by
[the authorizer identity](0053-the-gateways-authorizer-has-an-identity-of-its-own.md) decision 3:* beside
node and claim identities the authorizer admits `spiffe://<td>/gateway/authorizer`, exactly, for
the two gateway routes alone; the listeners' `spiffe://<td>/gateway`, admitted since [the egress gateway](0028-egress-gateway-envoy-with-spiffe-identity.md),
no longer completes a handshake (`sandbox_authorizer`, `crates/mediatore-api/src/lib.rs`); the
transition switch that admitted it for one release is removed (2026-12-11). Since the same day a
connection on this listener is ended at the peer certificate's `notAfter` (`lifetime_left`,
`crates/mediatore-tls/src/server.rs`), so a long-lived connection does not outlive the SVID it
was verified with.

**3. The dev header survives only under `dev_mode`, and `dev_mode` is refused unless the
sandbox listener binds a loopback address.** `Config::load` rejects
`dev_mode: true` with a non-loopback `listen.sandbox`, so the header path cannot be reached
from any network. Outside `dev_mode` the header is not read at all.

**4. The listener is exposed without an intermediary.** A dedicated `Service`
(`deploy/base/service-sandbox.yaml`, type `LoadBalancer`, port 443 to 8443) gives the VMs
an address; nothing in the path terminates or inspects TLS. The user API stays on 8080
behind the ingress controller as today. Pool VMs verify the broker by SPIFFE ID, not by
hostname, so the address is free to change and SNI carries no trust.

**5. Guests use the same model.** `mediatore-guest` (root) and `sandbox-token` (jail) read
their SVIDs from the VM agent's socket (`/run/spire/sockets/agent.sock` on the host,
bind-mounted into the jail as `/run/spire/agent.sock`, already in `JailSpec`), present them
as client certificates, and accept the server only if its SPIFFE ID is exactly
`spiffe://<td>/mediatore`, where `<td>` is the trust domain of their own SVID (no flag can
point them at another broker). SNI and hostnames carry no trust. Both binaries have their
`--dev-spiffe-id` path only under a `dev` cargo feature that `make e2e` enables and the
release build does not.

*Amended 2026-10-15 by [the one binary](0014-one-binary-roles-as-subcommands.md) and 2026-10-30
by [the egress proxy](0025-phantom-token-egress-proxy.md) decision 5:* `sandbox-token` is
`mediatore token`, the one binary bind-mounted read-only into the jail. The agent socket is
no longer in `JailSpec`: the claim SVID is held by the egress proxy beside the jail, the
jail reaches the proxy's loopback port and nothing else, and `SPIFFE_ENDPOINT_SOCKET` and
`MEDIATORE_URL` are absent from its environment (pinned in
`crates/mediatore-guest/src/jail.rs`).

```mermaid
sequenceDiagram
  autonumber
  participant J as sandbox-token (jail, user sb-…)
  participant A as spire-agent (VM)
  participant M as mediatore :8443
  participant K as spire-agent (k8s node)

  J->>A: Workload API: fetch X509-SVID (unix:user:sb-…)
  A-->>J: spiffe://td/banlieue/claim/uid + bundle
  M->>K: Workload API: X509Source (k8s:sa:mediatore)
  K-->>M: spiffe://td/mediatore + bundle
  J->>M: TLS 1.3 ClientHello
  M-->>J: Certificate: broker SVID
  J->>J: chain to bundle, URI SAN == spiffe://td/mediatore
  J->>M: Certificate: claim SVID
  M->>M: chain to bundle, URI SAN under /banlieue/claim/
  J->>M: POST /v1/token {audience}
  M->>M: claim_uid_from(peer), claim live, audience allowed
  M-->>J: short-lived token (never a refresh token)
```

**6. One cryptographic provider, post-quantum key exchange.** The process installs
`aws-lc-rs` as the rustls default provider at startup; `rustls` and `tokio-rustls` carry
only that provider feature, `reqwest` and `kube` are built with their no-provider features,
and `cargo deny` bans `ring`, so that `cargo tree -i ring` is empty. rustls is built with
`prefer-post-quantum`, so every key share mediatore offers lists X25519MLKEM768 first
(amended 2026-10-13: without that feature rustls lists the hybrid last, which the first
implementation had missed; a unit test now pins the order). On the sandbox leg both ends
are ours, so nothing is negotiated: `mediatore_tls::sandbox_provider` is `aws-lc-rs` with
X25519MLKEM768 as the only key exchange group and TLS 1.3 AES-256-GCM-SHA384 as the only
cipher suite, on the listener and in the guests' client configs alike; a peer offering only
classical groups does not complete the handshake (`crates/mediatore-tls/tests/handshake.rs`).
Outbound clients to systems mediatore does not operate keep a classical fallback: the
identity-provider client is TLS 1.3 only over the Mozilla roots
(`mediatore_proto::tls::https_client_config`), the Kubernetes client is kube-rs's own
config on the same provider. Signatures stay classical because SPIRE and JOSE issue nothing
else yet; the verifiers already accept ML-DSA SVIDs (tested with an ML-DSA-65 test CA), so
the day SPIRE issues them nothing here changes. That residue is threat-model R-8.

**7. Network policy (deployment).** The namespace carries a `NetworkPolicy` for the broker
pods: ingress to 8443 from the sandbox segment's CIDR only and to 8080 from the ingress
controller only; egress to the API server, the IdP's discovery and token endpoints, and
nothing else. The Workload API is a socket, not a network path, so no egress rule is needed
for it. The manifest is deployment-specific (CIDRs) and lands with roadmap 02. (Landed:
`deploy/overlays/homelab-example/networkpolicy.yaml`, with RFC 5737 placeholders for the
CIDRs.)
*Amended 2026-12-12:* the ingress half is in `deploy/base/networkpolicy.yaml`; the egress
half is an opt-in kustomize component, `deploy/components/broker-egress`, one NetworkPolicy
per destination (DNS, the API server, the identity providers, OpenBao, a TCP Workload API,
delegated audiences' token endpoints, the telemetry collector) behind a default deny, each
per-install peer a placeholder an overlay fills or deletes. It stays out of the base
because those addresses are the install's, and a wrong one stops the broker. The deploying
guide's "Restricting the broker's egress" lists the rows.

**8. Tests.** `mediatore-testkit` gains a test CA (`TestCa`) that mints SPIFFE-shaped X.509
SVIDs (URI SAN, short TTL) and an in-memory, rotatable `MaterialSource`, so the e2e suite
(`crates/mediatore/tests/e2e_mtls.rs`) runs the real listener, verifiers and client configs
over loopback with no SPIRE. Negative cases: no client certificate, certificate from
another trust domain, a `/mediatore` peer calling the sandbox API, an expired SVID, a
CA-shaped leaf, a node SVID calling `/v1/token`, the dev header on an mTLS connection
(ignored) and outside `dev_mode` (refused), a server whose SPIFFE ID is not the broker's,
and a rotation that new handshakes must pick up. The fake is never more permissive than
the real thing (`.claude/rules/testing.md`): only the certificates differ between the
suite and production, never the verification path. The kind tier (`make kind-e2e-mtls`,
`dev/kind/mtls-e2e.sh`, landed 2026-10-13) runs the broker image from `deploy/base` on
the CSI driver's socket and four client pods whose SVIDs a real agent issued: a claim, a
node, an identity outside `/banlieue/` and a second pod holding the broker's own ID. The
first two get HTTP answers about their identities, the last two fail the handshake, and
the broker's log shows X25519MLKEM768 with AES-256-GCM-SHA384 between two agent-issued
SVIDs.

## Security analysis

| Boundary | Threat | S/T/R/I/D/E | Control |
| --- | --- | --- | --- |
| VM / jail → sandbox API (TB-6) | Peer identity forgery | S | Client certificate required; chain to the trust-domain bundle; authorizer restricts the path prefix; peer ID taken from the verified URI SAN only (decision 2) |
| VM / jail → sandbox API | Dev header injected from the network | S | Header read only under `dev_mode`; `dev_mode` refused unless the listener is loopback (decision 3) |
| VM / jail → sandbox API | Broker impersonated to a guest (rogue listener on the segment) | S | Guests accept only `spiffe://<td>/mediatore`, verified against the bundle the VM agent delivered (decision 5); no hostname trust |
| VM / jail → sandbox API | Harvest-now-decrypt-later on issued tokens in flight | I | X25519MLKEM768 via `aws-lc-rs` (decision 6) |
| VM / jail → sandbox API | Revoked claim's SVID still valid for its TTL | E | Entry deleted on release ([the registration entries](0006-registration-entries-as-clusterstaticentry.md)); store refuses `/v1/token` for a revoked claim immediately (existing `is_live`); claim SVID TTL 1 h bounds an offline agent (amended 2026-10-30 by [the control relay](0027-control-plane-relay-on-the-egress-gateway.md) decision 7: at most 15 minutes) |
| pod → agent socket (new) | Another pod obtains the broker SVID | S/E | Agent attests the caller by pod via a kubelet whose certificate it verifies; `ClusterSPIFFEID` requires ns, label, SA and container name; creating a pod with SA `mediatore` in `banlieue-system` is RBAC-gated (deployment; cluster admin trusted, §9) |
| pod → agent socket | Broker SVID or key read from disk | I | Never on disk: in-memory `X509Source`; read-only root filesystem; no sidecar (decision 1) |
| node → pod (CSI) | CSI driver or agent compromised on a node | E | Same tier as the kubelet, which already holds every pod's SA token on that node: no new authority; both DaemonSets come from the hardened chart (deployment) |
| node → pod (CSI) | Driver unavailable: pod cannot start or stop | D | Fail closed: without the socket the broker has no identity and serves nothing; readiness probe stays false |
| ingress → user API | In-cluster hop to 8080 is plaintext | I | Unchanged from today and out of this ADR's scope; recorded as a follow-up (the user listener can present the SVID with a `dnsNames` entry) |

### Threat-model deltas to apply when roadmap 01 lands

- §2 Deployment row: add the CSI inline volume and the `LoadBalancer` service for 8443.
- §5: TB-6 loses *(stub)*; new boundary "broker pod → SPIRE agent (Workload API over the
  CSI mount)" with the two rows above; diagram gains the agent and CSI driver on the node.
- §6 TB-6: every row's control becomes real code, cited by file; TB-4 keeps the kubelet
  verification row and gains "`ClusterSPIFFEID` selector set".
- §7 Hardening: add "SVID and key in memory only", "TLS 1.3, `aws-lc-rs`, client cert
  required", "`dev_mode` requires loopback".
- §8: **R-1 deleted.** R-8 rewritten to signatures only, with its revisit condition
  "ML-DSA in SPIRE and JOSE". No new accepted risk: the CSI driver's privilege is argued
  above to add nothing beyond the kubelet's, and that argument is recorded in TB-4.

## Consequences

- mediatore is admissible under PSS `restricted` and has no secret on any volume: its
  identity lives and dies with the process.
- The `spiffe` crate enters the tree (with `tonic` as its transitive dependency for the
  Workload API only), plus `tokio-rustls` and `hyper-util` for the listener; the SPIFFE
  verifiers are `crates/mediatore-tls`, about three hundred lines that mirror
  `spiffe-rustls`'s checks over rustls's own path validation. `cargo deny` already allows
  Apache-2.0. The `ring` provider leaves the tree.
- The sandbox listener is reachable only by holders of a `/banlieue/` SVID; everything
  else fails the handshake before a byte of HTTP is parsed.
- The broker and the guests agree on one trust source (the trust domain bundle from their
  respective agents) and one verification rule (SPIFFE ID equality or prefix). Nothing
  depends on DNS, SNI or an ingress certificate.
- `dev_mode` becomes strictly local. The `make e2e` demo keeps working on loopback.
- The threat model's R-1 and the dev-header residue are deleted, not weakened, once the
  code lands; the stamp moves to [the broker identity and mutual TLS](0007-broker-identity-and-spiffe-mtls.md).
