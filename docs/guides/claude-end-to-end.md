<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Claude from the sandbox, end to end: every configuration the path depends on

A person logs in, asks for a sandbox, and an agent inside the jail gets an answer from
Claude without ever holding the key that paid for it. That path crosses six things an
operator configures: Dex, SPIRE, notaio, a policy repository, the broker with its
gateways and pool, and the Anthropic side. Each has its own guide; this one reads them
together, with the exact values that have to agree across them. Every name and address
is a placeholder (RFC 2606 and RFC 5737); put yours in.

The hello shape of the path is proven live ([testing](testing.md), runs 5 and 7); the
repository shape, GitHub and Claude under one policy, is tracked as roadmap 12.

## The path

```text
person ── mediatore login (PKCE) ──> Dex ── GitHub OAuth App ──> GitHub
   │                                  │
   │  ID token + refresh token        │ groups claim: org:team
   ▼                                  ▼
mediatore sandbox create ──> broker (/v1/claims): validates the login, seals the refresh token,
   │                          creates the AgentSandbox, compares it with the policy's bundle
   ▼
AgentSandbox ──> VirtualMachineClaim ──> banlieue binds a pool member that attested its vTPM
   │                                      (SPIRE agent, tpm attestor) and registered as a SandboxNode
   ▼
guest on the member: GET /v1/me over mTLS (node SVID) through a gateway's relay
   pulls the image from the mirror on the segment, loads the ruleset, starts the proxy
   and the jail with a phantom token
   ▼
agent in the jail ── x-api-key: <phantom> ──> proxy (127.0.0.1:3128)
   proxy ── claim SVID ──> broker POST /v1/token: the operator's key for audience `anthropic`
   proxy ── CONNECT api.anthropic.com:443 through a gateway's Envoy (authorized on the claim)
   ──> api.anthropic.com, x-api-key: <the key>, anthropic-version beside it
```

## A. Dex: the issuer over GitHub

GitHub mints no ID tokens, so Dex authenticates against it and mints them
([issuers](issuers.md), [homelab walkthrough](homelab-walkthrough.md)
step 3). What the flow needs from it:

| Piece | Value | Why |
| --- | --- | --- |
| GitHub OAuth App | callback `https://dex.<tailnet>/callback` | Dex's connector |
| Dex issuer | `https://dex.<tailnet>` (Tailscale Ingress, TLS by the operator) | the `iss` the broker and banlieue validate |
| Connector `github` | `useLoginAsID: true`, `orgs: [{ name: <org>, teams: [sandbox-users] }]` | `preferred_username` is the GitHub login; the `groups` claim carries `<org>:sandbox-users`, which the policies' `subjects.groups` and the broker's `required_group` name. Without `orgs` (or `loadAllGroups`) Dex emits no groups at all |
| Static client `mediatore` | `public: true`, no secret, any loopback redirect | the CLI's PKCE login (more details [here](../adr/0013-dex-session-delegation.md)) |
| Storage | `kubernetes`, in-cluster CRDs | refresh tokens survive a Dex restart |
| Refresh tokens | Dex's defaults (`expiry.refreshTokens` unset) | one refresh token per claim is delegated to the broker and spent per issue |

```yaml
# dex values, the parts that matter
config:
  issuer: https://dex.<tailnet>
  storage: { type: kubernetes, config: { inCluster: true } }
  oauth2: { responseTypes: [code], skipApprovalScreen: true }
  connectors:
    - type: github
      id: github
      name: GitHub
      config:
        clientID: $GITHUB_CLIENT_ID
        clientSecret: $GITHUB_CLIENT_SECRET
        redirectURI: https://dex.<tailnet>/callback
        useLoginAsID: true
        orgs:
          - name: <org>
            teams: [sandbox-users]
  staticClients:
    - { id: mediatore, name: mediatore, public: true }
```

On the broker:

```yaml
issuers:
  - url: https://dex.<tailnet>
    backend: sts
    client_id: mediatore
    subject_claim: preferred_username
    subject_qualifier: federated_claims.connector_id   # the id is github/<login> (ADR-0097)
    required_group: <org>:sandbox-users     # one gate for the broker; the policy's subjects is per policy
    session: { client_id: mediatore }
```

Known shape of the session: the refresh token Dex hands the CLI is delegated to the broker
on `POST /v1/claims` and sealed into the sandbox's Secret; every `POST /v1/token` refreshes
it. The GitHub token behind Dex's session expires after about eight hours, after which a
refresh fails and token minting with it: log in right before a claim. A claim under
`via: none` or `via: secret` audiences alone never refreshes anything.

## B. SPIRE: one trust domain, three kinds of node

[Homelab walkthrough](homelab-walkthrough.md) steps 2 and 8,
[deploying](deploying.md) steps 6 and 7.

| Piece | Value |
| --- | --- |
| Trust domain | `sandbox.home.example` |
| Server | the hardened chart rendered once (`spire` 0.30.2, server 1.15.3), two replicas, the controller manager with `className: spire-server-spire`, `watchClassless: false`; datastore PostgreSQL over `verify-full` |
| In-cluster attestation | `k8s_psat` for the agents on the nodes; the CSI driver gives the broker pod its socket |
| The broker's identity | `ClusterSPIFFEID` `mediatore` from `deploy/base`: `spiffe://sandbox.home.example/mediatore` for the Deployment's pods |
| VM attestation | the `deploy/spire-tpm` component: the `spiffe/spire-tpm-plugin` server binary (v1.11.3, pinned by digest, `plugin_checksum` in `server.conf`), `ca_path: /tpm/cas` with one PEM per swtpm local CA (the issuing certificate; libvirt's per host, and the Cloud Hypervisor provider's own beside it on a host that runs both); no hash allowlist |
| Upstream authority | the `deploy/spire-upstream` component (more details [here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md)): OpenBao's PKI mount `spire`, Kubernetes auth role `spire-server`, the CA the server chains to in ConfigMap `spire-upstream-ca`; the guests' bundle is the root alone |
| CA TTL | 24 h; the agent fetches its bundle at every boot through the relay's bundle leg (`3131`), so nothing in the image goes stale. Only an image without a bundle endpoint bakes a bundle, and then it is the OpenBao root alone (more details [here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md)), not the CA of the day |
| Server reach for VMs | a LoadBalancer address on the LAN for port 8081, reached by pool members only through a gateway's relay (`3129`) |
| Bundle endpoint | the SPIRE server's `bundle_endpoint` (https_web, a certificate from a CA the image trusts), reached by pool members only through the relay's bundle leg (`3131`) |
| Registry for the image pull | an audience of `role: registry` (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)), granted to the namespaces that pull from it and named by the claim: the pull goes through the claim's egress proxy and a gateway like any egress, so the gateways' egress side must reach the registry; images named by digest. This used to be a mirror on the segment (`reach: segment`) or the relay's registry leg (`3132`), both removed |

Agent configuration in the pool image's deployment layer (and the gateways', with their own
addresses):

```hcl
agent {
  trust_domain      = "sandbox.home.example"
  server_address    = "198.51.100.1"      # a gateway's sandbox address: the relay
  server_port       = "3129"
  trust_bundle_path   = "/run/spire/bundle.json"   # fetched at boot through the relay's bundle leg
  trust_bundle_format = "spiffe"
  socket_path       = "/run/spire/sockets/agent.sock"
  data_dir          = "/var/lib/spire/agent"
}
plugins {
  NodeAttestor "tpm" { plugin_cmd = "/usr/lib/spire/tpm_attestor_agent" plugin_checksum = "<checksum>" plugin_data { pve { enabled = false } } }
  KeyManager "disk" { plugin_data { directory = "/var/lib/spire/agent" } }
  WorkloadAttestor "unix" { plugin_data { discover_workload_path = true } }
}
```

The identities the flow uses, and who declares them:

| SPIFFE ID | Declared by | Selector |
| --- | --- | --- |
| `spiffe://<td>/spire/agent/tpm/<ek-hash>` | the attestor, at the VM's first boot | the EK certificate chaining to a host's CA |
| `spiffe://<td>/banlieue/node/<ek-hash>` | the broker, as a `ClusterStaticEntry` when banlieue publishes the member's certificates | the agent above as parent, `unix:uid:0` and `unix:path:/usr/bin/mediatore` on the member |
| `spiffe://<td>/banlieue/claim/<claim uid>` | the broker, when the claim binds | the member's agent as parent, the sandbox user `sb-<hash>` |
| `spiffe://<td>/gateway` | the operator, one `ClusterStaticEntry` per listener per gateway VM, `gateway-NN-envoy` and, where an audience is gateway-placed, `gateway-NN-envoy-inject` (`deploy/gateway/clusterstaticentries.yaml`), printed before the VM boots by `mediatore gateway-entries` and regenerated with it whenever a gateway VM is recreated (a recreated VM has a new UID, so a new `x509pop` agent ID, [ADR-0105](../adr/0105-gateways-attest-with-x509pop-and-keep-no-identity-on-disk.md)) | `unix:user:envoy`, and `unix:user:envoy-inject`, under the gateway's agent |
| `spiffe://<td>/gateway/authorizer/gateway-NN` (more details [here](../adr/0053-the-gateways-authorizer-has-an-identity-of-its-own.md) and [here](../adr/0103-each-gateways-authorizer-has-an-identity-of-its-own.md)) | the operator, one `ClusterStaticEntry` per gateway VM, `gateway-NN-authorizer`, in the same file and regenerated with the others | `unix:user:mediatore-gateway` under the gateway's agent |
| `spiffe://<td>/mediatore` | `deploy/base/clusterspiffeid.yaml` | the broker's pods |

The admission policy `mediatore-clusterstaticentry` constrains what the broker's
ServiceAccount may declare to the two `banlieue/` shapes; the gateway entries are applied by
hand because of it. A second policy, `mediatore-clusterstaticentry-gateway`, in the same base
and applied with the broker's overlay, judges those hand-applied entries whoever applies them:
it admits the listeners' ID for `unix:user:envoy` or `unix:user:envoy-inject` and one
gateway's authorizer ID for `unix:user:mediatore-gateway`, the entry named for its gateway,
one selector each, and nothing else under `/gateway`. An authorizer entry from before the authorizer had its own identity (the listeners' ID with the selector
`unix:user:mediatore-gateway`) is refused by it, and the broker refuses an authorizer that
still holds that ID: the order of
the move is in [deploying](deploying.md), as is the later move from the shared
`spiffe://<td>/gateway/authorizer` to an identity per gateway (`accept_shared_gateway_authorizer`). The TPM path is proven by `make kind-e2e-tpm` on the build host before
any change to it merges (`.claude/rules/testing.md`).

## C. notaio: the policy certified

[The policy bundle](the-policy-bundle.md), notaio's
own install guide and `dev/kind/notaio-install.sh` as the reference.

| Piece | Value |
| --- | --- |
| Install | notaio's release manifests (CRDs, then the controller and the built-in profiles), image by digest, in `notaio-system` with `pod-security.kubernetes.io/enforce: restricted` |
| Signing key | OpenBao transit key `notaio`, `ed25519`, `exportable=false`; policy `notaio-sign` allowing `transit/sign/notaio` and, since notaio v0.16.0, `read` on `transit/keys/notaio` (its public half, to verify an envelope before publishing it), and nothing else; Kubernetes auth role `notaio` bound to the `notaio` ServiceAccount, audience `openbao`, 15 min tokens |
| What consumers trust | the key's public half, read from OpenBao once (`notaio:v1 <base64>`), never from the cluster: `policy.trusted_keys` on the broker |
| Per policy namespace | Role `notaio-bundles` (ConfigMaps `get`, `list`, `watch`, `create`, `patch`; `list` and `watch` since notaio v0.18.0) for notaio; Role `mediatore-policy-bundles` (`deploy/policy-bundles`, `get`, `list`, `watch`) for the broker |
| The bundle | ConfigMap `<policy>-bundle` beside the policy, key `bundle.dsse.json`, annotations `sandbox.firestoned.io/bundle-version` and `bundle-digest`; payload type `application/vnd.firestoned.sandboxpolicy.bundle.v4+json` (schema v4, the only one notaio writes since v0.10.0 and the only one the broker admits) |
| Profiles that matter | `standard`: K5.3 at R1, one audience, write allowed, tokens of at most 900 s. `lab`: K5.3 at R2, several audiences, but `LabOnly` data scope, so every audience it names must carry `dataScope: LabOnly` on its ceiling |
| Lints that bite here | `L005` the audience set does not fit K5.3; `L006` write without K5.2 or TTL over K5.1; `L014` the policy's exposure exceeds its approved ceiling |

On the broker:

```yaml
policy:
  trusted_keys:
    - { id: "notaio:v1", public_key: "<base64 Ed25519 public key>" }
  namespaces: [sandboxes]      # where the bundle ConfigMaps are read
  egress: enforce              # a bundle's direct egress joins the gateway allowlist
  sources:                     # the sandboxes are created in banlieue-system (section E)
    banlieue-system:           # and their policies are in sandboxes, so say so
      namespaces: [sandboxes]
```

Without the `sources` entry a sandbox in `banlieue-system` finds no policy in `sandboxes`:
under `enforce` a claim naming one is `400 policy_not_resolved`
([the policy bundle](the-policy-bundle.md#which-policies-a-namespace-may-name)).

What the broker does with it: verifies every bundle under those keys, keeps the version
floor as a `PolicyFloor` (more details [here](../adr/0034-the-kubernetes-api-as-the-brokers-store.md)), records on each claim the policy incarnation and the
bundle version it was created under, compares each sandbox with the bundle and reports
`PolicyConformant` with the `P00n` gaps; under `enforce` a bundle's direct `egress[]` is
served to the gateway. A sandbox names its policy with `spec.policyRef` (the CLI's
`--policy`).

## D. The `sandbox-policies` repository

Private, GitOps-only, Flux-applied. Its shape, and the three policies that exist:

| Path | Holds |
| --- | --- |
| `clusters/core/` | the `FluxInstance` (Flux 2.10), two `OCIRepository` sources (`policies`, `ceilings`) with cosign verification: `policies` by the lint workflow's keyless identity, `ceilings` by Security's key, and one `Kustomization` per source |
| `platform/admission/gitops-only.yaml` | the `ValidatingAdmissionPolicy` admitting only `flux-system:kustomize-controller` to `sandboxprofiles`, `sandboxpolicies`, `knobgrants`, `exposureceilings` |
| `namespaces/sandboxes/` | the namespace, notaio's bundle Role, `policies/`, `ceilings/` |
| `keys/security.pub` | the public half of Security's cosign key; the private half stays with Security, off every shared machine |
| `scripts/sign-ceilings.sh` | Security signs a published `ceilings` digest by hand, no transparency log |

The policies as they stand (profile `standard`, subjects `<org>:sandbox-users`):

| Policy | Audience | Access | TTL | Rules | Ceiling (Security-signed) |
| --- | --- | --- | --- | --- | --- |
| `claude-agent` | `anthropic` | Write, `messages:write` | 900 s | `POST /v1/messages`, `POST /v1/messages/count_tokens` | `anthropic` Write 900 s, endpoint `api.anthropic.com:443` |
| `research-agent` | `github` | Write, `repo:read`, `repo:write` | 480 s | `GET /repos/<org>/**`, `PUT /repos/<org>/*/contents/**` | `github` Write 720 s, `api.github.com:443` |
| `proof-agent` | `proof.<lab>` | Read | 480 s | `GET /v1/**` | Read 900 s |

All three: `egress: []`, `tools: []`, lease 1800 s, one concurrent. The audience `endpoints`
on a `v1alpha2` policy are brokered endpoints, reached through the proxy only.

```yaml
# namespaces/sandboxes/policies/claude-agent.yaml, as deployed
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxPolicy
metadata: { name: claude-agent, namespace: sandboxes }
spec:
  profileRef: standard
  subjects: { groups: ["<org>:sandbox-users"] }
  audiences:
    - name: anthropic
      access: Write
      scopes: ["messages:write"]
      ttlSeconds: 900
      endpoints: ["api.anthropic.com:443"]
      rules:
        - { method: POST, path: "/v1/messages" }
        - { method: POST, path: "/v1/messages/count_tokens" }
  egress: []
  tools: []
  lease: { maxDurationSeconds: 1800, maxConcurrent: 1 }
```

How a change gets in: a pull request runs `notaio lint`; anything under `ceilings/` needs
Security's review (CODEOWNERS); on merge the workflow publishes the two OCI artifacts;
Security signs the new `ceilings` digest with `scripts/sign-ceilings.sh`; Flux applies;
notaio lints again, signs, publishes `<policy>-bundle`; the broker admits it
(`policy bundle admitted … version=N`) and the floor moves.

## E. The broker

[Deploying](deploying.md); the overlay copied from
`deploy/overlays/homelab-example`. The parts of `mediatore.yaml` the flow uses:

```yaml
trust_domain: sandbox.home.example
spire:
  workload_api_socket: unix:///run/spire/sockets/spire-agent.sock
  entries: { class_name: spire-server-spire }
issuers:                      # section A
  - { url: https://dex.<tailnet>, backend: sts, client_id: mediatore, subject_claim: preferred_username, subject_qualifier: federated_claims.connector_id, required_group: "<org>:sandbox-users", session: { client_id: mediatore } }
audiences:
  - name: github              # reached bare, the phantom dropped
    via: none
    max_ttl: 480
    egress: ["api.github.com:443"]
    rules:
      - { method: GET, path: "/repos/<org>/**" }
  - name: anthropic           # the operator's key, placed by the proxy
    via: secret
    allow_long_lived_on_vm: true   # the key itself reaches the pool VM (ADR-0098)
    secret_file: /etc/mediatore-audience-secrets/anthropic
    secret_header: x-api-key
    secret_extra_headers:
      - { name: anthropic-version, value: "2023-06-01" }
    max_ttl: 900
    egress: ["api.anthropic.com:443"]
    rules:
      - { method: POST, path: "/v1/messages" }
      - { method: POST, path: "/v1/messages/count_tokens" }
sts: { issuer: https://mediatore.<tailnet>, kid: homelab-1, signing_key_file: /etc/mediatore-sts/sts.pem }
sandboxes: { namespace: banlieue-system }    # where POST /v1/claims creates them; the pool lives there
store: { namespace: mediatore-store, sealing: { key_file: /etc/mediatore-sealing/key } }   # namespace required since v0.6.4 (ADR-0096)
policy: { trusted_keys: [...], namespaces: [sandboxes], egress: enforce, sources: { banlieue-system: { namespaces: [sandboxes] } } }    # section C
gateways: ["198.51.100.1:8443", "198.51.100.2:8443", "198.51.100.3:8443"]  # section F
# The mirror is an audience the claim names, reached through the gateways; with
# gateways set, registries[] is refused.
#   - { name: mirror, via: none, role: registry, egress: ["198.51.100.10:5000"],
#       rules: [{ method: GET, path: "/v2/**" }, { method: HEAD, path: "/v2/**" }] }
```

The audience's `max_ttl`, `egress` and `rules` must agree with the policy audience's
`ttlSeconds`, `endpoints` and `rules`, or the shadow comparison reports the gap (`P002` for
TTL, `P003` for an endpoint, `P004` for a rule) and `PolicyConformant` goes `False`.

Secrets in `mediatore-system`, each a file read once at start:

| Secret | Key | Made by |
| --- | --- | --- |
| `mediatore-sts` | `sts.pem` | `openssl ecparam -name prime256v1 -genkey` to PKCS#8 |
| `mediatore-sealing` | `key` | `openssl rand -hex 32` |
| `mediatore-audience-secrets` | `anthropic` | `read -rs ANTHROPIC_KEY && kubectl create secret generic … --from-literal=anthropic="$ANTHROPIC_KEY"` |
| `mediatore-audience-ca` | `ca.pem` | the private PKI behind a private audience (`ca_file`); not needed for Anthropic |

Mounted `0440` with `fsGroup: 65532`. The deployment facts that bit on 2026-11-09: the
sandbox Service carries `externalTrafficPolicy: Local` (in `deploy/base` since PR #99), the
`NetworkPolicy` admits `8443` from the gateways' masqueraded addresses alone, `8080` from
the ingress namespace, egress to DNS, the control plane and Dex's address; nothing pins the pod to a node.

## F. The gateways, the pool, the mirror

[Deploying](deploying.md) step 7.

| Piece | Value |
| --- | --- |
| Gateway VMs | three, from `ghcr.io/firestoned/mediatore-gateway` at the release's digest, two NICs (`egress` routable with the default route, `sandbox` on the routeless segment), anti-affinity across hosts |
| Gateway env | `TRUST_DOMAIN`, `SANDBOX_IF`, `DATA_PORT=8443`, `RELAY_SPIRE_PORT=3129`, `RELAY_BROKER_PORT=3130`, `RELAY_BUNDLE_PORT=3131`, `SPIRE_BUNDLE_ADDRESS:PORT` (the bundle endpoint, 8443), `SPIRE_SERVER_ADDRESS:PORT` (the LoadBalancer, 8081), `BROKER_ADDRESS:PORT` (the sandbox listener, 443), `MEDIATORE_URL` for the authorizer |
| What a gateway allows | a tunnel only for a claim SVID of the trust domain, to an endpoint the broker lists for that claim (`GET /v1/gateway/claims/{uid}`): the audiences' `egress` plus, under `enforce`, the bundle's direct egress |
| Gateway attestation | each gateway's agent attests with its vTPM against the EK CAs of section B; `envoy-gateway.service` requires the agent, so an agent the server refuses (`Nodeattestor(tpm): could not verify cert`) takes the data plane down with it every few seconds: `8443` open for about 27 s, refused for about 16 s, the relay ports steady. The CA that issued the gateway's EK is missing from the ConfigMap, or the gateway was recreated and its entries name the old agent |
| Admission | banlieue's `ValidatingAdmissionPolicy` on `VirtualMachineClaim` lets a claim name a subject other than its creator only for a listed broker: ConfigMap `banlieue-claim-subject-policy` in banlieue's namespace carries `brokers:` with `system:serviceaccount:mediatore-system:mediatore` and `issuers:` with the Dex issuer URL. Without both, every claim the broker creates is forbidden and the sandbox retries every five seconds, never binding |
| Pool | `VirtualMachinePool` `sandbox-pool`: `readiness: GuestReady`, `recycleOnImageChange: true`, one warm member, `VMClass` with one NIC on the segment, addresses from the pool's `addressing` and a `userData` stage writing the static network file |
| Pool image | `VMImage` `mediatore-guest` on the ISO built from `ghcr.io/firestoned/mediatore-guest` at the release's digest (`auroraboot`), three cloud-config layers: the image's base, banlieue's EK layer, the deployment layer (section B's `agent.conf`, `/etc/mediatore-guest/env` with `MEDIATORE_URL=https://<gateway sandbox address>:3130` and the `SPIRE_BUNDLE_*` lines, `/etc/mediatore/bundle-ca.pem` for the bundle endpoint's CA, `/etc/mediatore/gateways`; no registry setting) |
| Mirror | `registry:2` in proxy mode to `ghcr.io`, reachable from the gateways' egress side; on the broker an audience of `role: registry` the claim names (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)). It used to listen on the segment and was declared with `reach: segment` and in `/etc/mediatore/registries`, both now refused |
| Host table | `inet mediatore_host` on every member: output to the gateways' data port and the relay ports alone; `host-quiet` masks the base's units that would dial out (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)) |

The example image, mirrored by digest: `198.51.100.10:5000/firestoned/research-agent@sha256:<digest>`
(`examples/research-agent`, `make example-image`).

## G. The Anthropic side

| Piece | Value |
| --- | --- |
| The key | an API key from a dedicated workspace with a spend limit: the upstream sees one key for every subject, attribution is the broker's log (more details [here](../adr/0032-operator-held-credentials-as-an-audience-backend.md)); the workspace's cap is the bound, and when it bites the agent sees `400 invalid_request_error: Your credit balance is too low` (run 5 saw it) |
| Where it goes | `x-api-key` on every request, `anthropic-version: 2023-06-01` beside it; the proxy recognises the phantom in `x-api-key` too, so a tool reading `ANTHROPIC_API_KEY` works unchanged |
| What the jail sees | `MEDIATORE_TOKEN` (the phantom) and nothing else from the broker; the example agent sets `ANTHROPIC_BASE_URL=http://127.0.0.1:3128/api.anthropic.com` and `ANTHROPIC_API_KEY=<phantom>` for the SDK itself, so its requests leave through the proxy, which swaps the phantom for the key and tunnels through a gateway |
| Rotation | edit the Secret, restart the broker; every proxy holds the old value for at most `max_ttl` (900 s) |
| OAuth instead of a key | not this flow: an OAuth bearer needs `anthropic-beta: oauth-2025-04-20` and is a per-person credential; `via: secret` is the operator's |

The two claims:

```sh
mediatore login --issuer https://dex.<tailnet>

# hello: one Messages call, policy claude-agent, the one audience
mediatore sandbox create --mediatore https://mediatore.<tailnet> --pool sandbox-pool \
  --audience anthropic --policy claude-agent --ttl 900 --restart never \
  --image 198.51.100.10:5000/firestoned/research-agent@sha256:<digest> \
  --arg /usr/local/bin/python3 --arg /usr/local/bin/research-agent --arg=--hello

# repository: GitHub through the proxy, then Claude; needs a policy naming both audiences
mediatore sandbox create --mediatore https://mediatore.<tailnet> --pool sandbox-pool \
  --audience github --audience anthropic --policy <two-audience policy> --ttl 900 --restart never \
  --image 198.51.100.10:5000/firestoned/research-agent@sha256:<digest> \
  --arg /usr/local/bin/python3 --arg /usr/local/bin/research-agent \
  --arg <org>/mediatore --arg "What does this project do and what would you read first?"
```

What the broker logs for a good run (run 7): `claim created`, the guest's `report` (image
digest, host table loaded), `token issued audience=anthropic backend="secret"
header=x-api-key`, then for a one-shot workload `workload exited and its restart policy
ends the claim code=Some(0)`, `entry retracted`, `claim released`. Argv is absolute: the
jail sets no `PATH` and applies nothing of the image's `ENTRYPOINT` or `ENV`.

## H. The person's own session instead of the operator's key

Claude Code in the jail under the requester's subscription (more details [here](../adr/0035-a-requesters-own-session-delegated-at-claim-time.md)). The audience becomes `via: delegated` (no
`secret_file`, no key on the broker) and keeps `allow_long_lived_on_vm: true`, since at proxy
placement the session itself reaches the pool VM and lives as long as Anthropic keeps it (more
details [here](../adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md);
section I places it at the gateway instead). The policy's rules stay the two Messages calls, and
the claim carries the session:

```sh
mediatore sandbox create --mediatore https://mediatore.<tailnet> --pool sandbox-pool \
  --audience anthropic --policy claude-agent --ttl 900 --restart never \
  --delegate anthropic=claude-code \
  --image registry.internal:5000/firestoned/claude-code@sha256:<digest> \
  --arg /usr/local/bin/claude-sandbox --arg=-p --arg "Summarise what /work holds"
```

| Piece | Value |
| --- | --- |
| The source | `claude-code`: Claude Code's own store (the Keychain item `Claude Code-credentials` on macOS, `~/.claude/.credentials.json` elsewhere), read at that moment, never kept; `env:CLAUDE_CODE_OAUTH_TOKEN` for a `claude setup-token`; `file:<path>` |
| In the broker | sealed with the sandbox UID into `mediatore-session-<sandbox uid>-<audience hash>`, labelled `mediatore.io/audience=anthropic`, beside the issuer's session Secret; emptied at release, deleted by the sweep; the record lists it under `status.record.delegations` with its expiry |
| At `POST /v1/token` | the bearer as delegated, `Authorization: Bearer`, `expires_at` the earliest of the credential's own expiry, the claim's deadline and `max_ttl`; `extra_headers` as configured |
| In the jail | `claude-sandbox` (`examples/claude-code`) sets `CLAUDE_CODE_OAUTH_TOKEN=$MEDIATORE_TOKEN` and `ANTHROPIC_BASE_URL` to the proxy's route; Claude Code sends the phantom as its bearer with its own `anthropic-beta` header, the proxy swaps it |
| Bounds | a login session lives hours, so `--ttl` beyond its expiry is refused (`delegation_expires_first`) until the broker can refresh (phase 3, a configured `refresh` block); a setup-token lives long; the upstream attributes usage to the person |
| Sealed on the desktop | **not built** (phase 2, planned): with the broker on the transit sealer, the CLI would seal the envelope itself under an encrypt-only OpenBao door and complete a two-step claim, so the broker would never hold the plaintext. Today the broker receives the delegation and seals it |

## I. The credential placed at the gateway instead of the pool VM

Section H puts the requester's session in the proxy, on the pool VM (more details [here](../adr/0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)). For an audience that must not put it there, the broker keeps `via: delegated` and adds `inject: gateway`, with `max_ttl: 300`. The proxy sends `api.anthropic.com` requests to a gateway's inject port with no credential; the gateway's third Envoy, `envoy-inject`, terminates the claim's mutual TLS and originates TLS to the host, and the authorizer sets the bearer header from the credential it asked the broker for. Root on the pool VM then yields no credential for this audience.

```yaml
  - name: anthropic
    via: delegated
    inject: gateway
    max_ttl: 300
    egress: ["api.anthropic.com:443"]
    rules:
      - { method: POST, path: "/v1/messages" }
      - { method: POST, path: "/v1/messages/count_tokens" }
```

Beyond sections A to H it needs `gateways` and `gateway_inject_port` on the broker, the third Envoy running on each gateway, and the three operator prerequisites, all in the deploying guide ("Placing an audience's credential at the gateway"). The jail sees no credential for this audience; how the gateway knows which claim a connection belongs to, and which credential to place, is in the deploying guide ("How the gateway knows which credential goes into which connection"). A refusal by the gateway reaches the workload as `502 gateway_refused` and no reachable gateway as `502 gateway_unreachable`. Whether Anthropic accepts a subscription session placed from a gateway address, and whether refreshing it invalidates the person's own login, is the operator's to answer before this is used (more details [here](../adr/0035-a-requesters-own-session-delegated-at-claim-time.md) and [here](../adr/0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)). The inject path itself is proven live: a `Basic` credential placed by a gateway for a git host on 2026-11-16 ([testing](testing.md)); a subscription bearer for `anthropic` placed from a gateway is not.
