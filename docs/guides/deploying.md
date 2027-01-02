<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Deploying on a homelab cluster

The single-cluster shape (more details [here](../adr/0005-spire-topology.md)): one SPIRE server
on the management cluster plays the downstream role, banlieue runs beside it, the
broker runs as a Deployment from `deploy/base` with an overlay for what is yours. This
page is that overlay, in order, for a k0s cluster that already has SPIRE,
banlieue and an issuer; [the walkthrough](homelab-walkthrough.md) is the whole stack
from the empty cluster, with every command. The enterprise split (a root on its own identity cluster) is
[a separate guide](enterprise-spire-topology.md); roadmap 02 tracks what is still
missing for VMs to attest ([`ROADMAPS.md`](https://github.com/firestoned/mediatore/blob/main/ROADMAPS.md)).

Every release attaches what the install needs beside the three images (the server, the
guest and the gateway): the binary for Linux
(`mediatore-<version>-linux-amd64`, static, every role) and for a Mac
(`mediatore-<version>-darwin-arm64`, the CLI: `login`, `logout`, `sandbox`, `session`; also
`brew install firestoned/tap/mediatore`), `mediatore-<version>.yaml`
(this `deploy/base` with the server image pinned by digest), the `VMImage`s of step 6 and
step 7 pinned to the guest and gateway images' digests with the two cloud-config layers
each names, the SBOMs and
`checksums.sha256`, each file attested by the Build workflow. Every binary and all three images
report the release's version (`mediatore --version` prints `mediatore <version>`): the
workspace version is set from the tag before each build, and the release job refuses a
binary that says otherwise. An overlay can name the manifest instead of a checkout, and
every asset verifies offline:

```sh
# <version> is the release, v0.6.0 at the time of writing.
gh release download v<version> --repo firestoned/mediatore --pattern 'mediatore-<version>*' --pattern checksums.sha256 | tee
shasum -a 256 -c checksums.sha256
# The attestation must come from the Build workflow, run for this release's tag: the
# repository alone would also accept a file attested by any other workflow or ref in it.
gh attestation verify mediatore-<version>.yaml --repo firestoned/mediatore \
  --signer-workflow firestoned/mediatore/.github/workflows/build.yaml \
  --source-ref refs/tags/v<version> | tee
# kustomization.yaml of your overlay:
#   resources:
#     - https://github.com/firestoned/mediatore/releases/download/v<version>/mediatore-<version>.yaml
```

## What the cluster must already have

| Piece | Where it comes from | How mediatore uses it |
| --- | --- | --- |
| SPIRE server, agents and the SPIFFE CSI driver | SPIRE's distribution rendered once into manifests ([the walkthrough](homelab-walkthrough.md), step 2), `watchClassless: false`, class name `<namespace>-<release name>` | the broker's SVID over the CSI socket (more details [here](../adr/0007-broker-identity-and-spiffe-mtls.md)); entries as `ClusterStaticEntry` (more details [here](../adr/0006-registration-entries-as-clusterstaticentry.md)) |
| SPIRE Controller Manager | the same manifests | renders the entries the broker declares |
| banlieue with `VirtualMachinePool` and `VirtualMachineClaim` | banlieue's release | the claims mediatore creates (more details [here](../adr/0008-agentsandbox-crd-owned-by-mediatore.md) and [here](../adr/0011-claim-watcher.md)) |
| banlieue's claim subject policy listing mediatore as a broker | ConfigMap `banlieue-claim-subject-policy`, `brokers:` line `system:serviceaccount:mediatore-system:mediatore`, `issuers:` listing yours | every claim mediatore creates names someone else's subject ([requesting a sandbox](requesting-a-sandbox.md)) |
| An issuer with a public client for mediatore | Dex, Google, Auth0 or Entra ([issuers](issuers.md)) | `mediatore login` and the refresh before every issue |
| An ingress for the user API, a LoadBalancer for the sandbox listener | the Tailscale operator's ingress class and MetalLB in the example | `:8080` to people; `:443` on the LoadBalancer (the pod's 8443) to pool VMs, so `MEDIATORE_URL` in the members' env file names the address alone |

The SPIRE server must negotiate an ML-KEM group (built on Go 1.24 or later, and not run with
`GODEBUG=tlsmlkem=0`). The guest image's SPIRE agent runs `experimental { require_pq_kem = true }`
(`image/spire/agent.conf`, `image/spire/agent-x509pop.conf`, and the examples
`image/cloud-config-deployment*.example.yaml`), so it offers ML-KEM groups only: against a server
without one no pool VM attests, and the agent's log shows a handshake failure (roadmap 19, register
row K-4). The in-cluster server and agents get the same setting from `deploy/spire-pq`
([SPIRE negotiates ML-KEM only](#spire-negotiates-ml-kem-only-deployspire-pq), step 6): SPIRE
1.15.3 or later for the agents, 1.15.4 or later for the server's listener to enforce it.

### Where the cluster's datastore and control plane run

Keep the Kubernetes datastore (etcd, or kine and its SQL database) and the control plane off every host that runs
sandbox VMs. A sandbox is hostile by assumption, and a VMM escape plus a privilege escalation on its host is root
there. On a host that also holds the datastore, that root reads every Secret in the cluster: the broker's signing,
sealing and trap keys, the sealed sessions and, with the local sealer, the key that opens them, the audience
credentials and every banlieue provider credential, and with write access it is cluster-admin. One host's
compromise is then everyone's, not one host's guests. banlieue allows the datastore on a VM host (its ADR-0085,
rated Critical in its threat model as A-17); mediatore cannot see or prevent it (threat model R-134). If a VM host
must hold it for now, configure API-server encryption at rest and seal sessions with OpenBao transit, so the keys
are not in the datastore beside what they protect.

### Which platforms a pool may run on

A pool member's network bound against its own root is the segment outside the VM (more details
[here](../adr/0010-no-inbound-to-sandboxes.md), decision 4): banlieue's isolated sandbox bridge on Cloud
Hypervisor, the VLAN and firewall on vSphere, the host's bridge rules on libvirt. EC2, Lambda microVMs and the
Nitro Enclave parent model have no such segment, so they are not pool targets until an ADR of their own
specifies and checks one (more details [here](../adr/0111-a-platform-without-a-segment-outside-the-vm-is-not-a-pool-target.md)).
Azure has the same shape (a subnet, a network security group and a platform resolver the default rules allow) and
takes the same bar (more details [here](../adr/0112-azure-takes-the-segment-gate-the-guest-refuses-it-until-its-segment-is-checked.md)).
The guest refuses to start on EC2 and on Azure (its log names ADR-0111 or ADR-0112 and the member never
registers), and on a Lambda microVM neither attestor works. Cloud Hypervisor, vSphere and libvirt pools are
unchanged; the gateway image runs no guest role and is not gated.

None of those are this repository's to install. What follows is.

## 1. Copy the example overlay and put your values in

Two overlays ship. `deploy/overlays/reference-example` is the posture to deploy: TPM
attestation, every upstream through the egress gateways with credentials placed there, the
sealing key kept in OpenBao (transit), audiences from notaio's signed bundles with policy on
`enforce`, tripwires on, and a NetworkPolicy with egress. `deploy/overlays/homelab-example`
is for development only: the smallest install that runs, with the local sealer, no gateways
and no signed policy. The steps below start from the homelab overlay because it needs the
fewest other pieces; a production install copies the reference overlay instead and follows
the same steps, plus the sections on gateways, OpenBao, policy bundles and tripwires.

```sh
cp -r deploy/overlays/homelab-example ~/.config/mediatore/core
```

Keep the copy outside the repository: it will carry your trust domain, your issuer's
URL, your CIDRs. Edit:

- `mediatore.yaml`: `trust_domain`, `issuers` (from the [issuers guide](issuers.md)),
  `audiences`, each with the `egress` the jail may reach for it (`host:port` pairs; an
  audience without one yields tokens the workload can spend nowhere, [more details here](../adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md);
  an endpoint belongs to one audience only), optionally the `rules` the egress proxy
  enforces for it (`{ method, path }` globs, [more details here](../adr/0025-phantom-token-egress-proxy.md);
  none means every method and path) and, for an audience on a private PKI, the `ca_file`
  the proxy trusts for its endpoints instead of the Mozilla roots (a PEM from a Secret
  volume mounted like the STS key, read at start; the example overlay leaves the key
  commented out),
  `sts.issuer` (what downstream services will see as `iss`), and
  `spire.entries.class_name` if SPIRE was rendered with another namespace or release
  name (the class is `<namespace>-<release name>`, `spire-server-spire` in the example),
  and, with notaio installed, the `policy` section: notaio's signing public keys and the
  namespaces whose bundles to read and compare with each sandbox, which refuses nothing
  yet (more details [here](../adr/0026-notaio-bundles-verified-in-shadow.md)). A key that is not a
  32-byte Ed25519 key, or an id listed twice, stops the start. The broker reads bundles
  with a Role per listed namespace, `get`, `list` and `watch` on ConfigMaps and nothing
  else: `kubectl apply -k deploy/policy-bundles` grants it in `sandboxes`, and another
  namespace is a two-line overlay of that directory setting `namespace:`
  ([the policy bundle, in shadow](the-policy-bundle.md)), and, once the environment has
  its egress gateways, `gateways`: their `sandbox` addresses and data-plane port as
  `host:port` pairs, addresses not names, in the order every guest receives them on
  `GET /v1/me` ([more details here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md); one listed twice stops the start). With it set, every guest's egress proxy
  tunnels its upstreams through one of them as the claim (the forwarder, decisions 3 and
  7) and the sandbox ruleset takes its gateway shape: the relay, the gateways and the
  proxy by address, no DNS, no audience endpoint ([step 7](#7-the-egress-gateways)).
  Leave it out until then: the proxy then dials the audiences' `egress` directly, as
  before, and says so once at start. `spire.entries.claim_svid_ttl` is at most `15m`
  (the default; [more details here](../adr/0027-control-plane-relay-on-the-egress-gateway.md): a claim's identity ends within that of its release or of losing the
  gateways, and never outlives the claim). `sandboxes.max_ttl_seconds` is the longest
  lifetime a claim may ask for, `86400` (one day) unless you write another: a request above
  it is refused (`400 ttl_exceeds_maximum`, or a declarative `AgentSandbox` marked `Failed`
  with the reason), with or without a policy, and a policy's lease only narrows it. It
  must be positive, and the start log names it (`longest lifetime a claim may ask for`).
  The gateways' `TUNNEL_MAX_SECS` (`image/gateway/env.example`, 900 seconds by default)
  bounds one tunnel, not a claim: a client opens a new tunnel past it, which is checked
  again. A released claim's tunnels are cut at the gateway within one sweep (ten seconds)
  of the release, and the cap is the backstop when that cannot happen (see
  "Long streams and the tunnel cap" below). Lowering it does not release a
  claim that is already bound; that claim runs to the TTL it was admitted with
  ([more details here](../adr/0008-agentsandbox-crd-owned-by-mediatore.md), amended
  2026-11-26). **Upgrading:** before this key existed a claim without a policy could ask
  for any lifetime, so a caller that asks for more than a day is now refused until the
  key is raised;
- `networkpolicy.yaml`: the sandbox segment's CIDR for `:8443`, the control-plane
  addresses for the API server, the node CIDR for the kubelet's probe, and the
  issuer's namespace or addresses;
- `ingress.yaml`: the ingress class and hostname, if not Tailscale's;
- `kustomization.yaml`: the server image's digest, the one the release's
  `mediatore-<version>.yaml` carries for
  [the published image](https://github.com/firestoned/mediatore/pkgs/container/mediatore).
  The example carries a placeholder digest of zeros, so an unedited copy pulls nothing.

`kubectl kustomize ~/.config/mediatore/core` renders the whole thing; read it once.

### The broker's own namespace

The base deploys into `mediatore-system` and ships that `Namespace`, labelled
`pod-security.kubernetes.io/enforce: restricted` (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)). It holds the broker and
what is the broker's and nothing else: its `ServiceAccount`, its keys, the watcher's Lease,
and the ConfigMap that names the broker to the admission policies.

The base also ships the store's namespace, `mediatore-store`, labelled the same way (more
details [here](../adr/0096-the-stores-secrets-in-a-namespace-of-their-own.md)). It holds the
session, delegation and log Secrets the store writes and the `SandboxNode`, `PolicyFloor` and
`SubjectBlock` resources, and nothing runs in it. The broker's `Role` on Secrets cannot be narrowed by name
(the store makes one Secret per sandbox), so that namespace is its bound, and the keys in
`mediatore-system` are outside every Role the broker holds. The example overlays' configs
point the broker at it with `store.namespace: mediatore-store`; the release manifest ships no
config, so a config of your own sets it too. Since v0.6.4 the key is required: a broker whose
config does not set it refuses to start, and the error names the key and `mediatore-store`.
Only `dev_mode`, whose store is in memory, runs without it.

- **Overlays set the namespace with a transformer, not `namespace:`.** A kustomize
  `namespace:` moves every object, which would fold the store's Roles into the broker's
  home (or fail to render, two `Namespace` objects becoming one). The base and the example
  overlays use the same `NamespaceTransformer` with `unsetOnly: true`, which sets
  `mediatore-system` on what has no namespace and leaves the store's Roles in theirs:

  ```yaml
  transformers:
    - |-
      apiVersion: builtin
      kind: NamespaceTransformer
      metadata:
        name: mediatore-home
        namespace: mediatore-system
      unsetOnly: true
  ```

- **An install whose store has not moved yet** keeps it at home by naming the home:
  `store.namespace: mediatore-system`, with the component `deploy/components/store-in-home`,
  which keeps the two store Roles in `mediatore-system` and drops the `mediatore-store`
  Namespace. The broker warns at every start in that shape, and a later release may refuse it
  (threat model R-118). Move the store with
  [the procedure below](#moving-the-store-to-its-own-namespace), on any release, the v0.6.4
  upgrade included.

- **Pools, claims and sandboxes live somewhere else**: banlieue's namespace, `sandboxes`, a
  team's. The broker reaches them through its `ClusterRole`, which holds no verb on Secrets
  or ConfigMaps anywhere. A claimable namespace (`sandboxes.namespace`, or a key of
  `sandboxes.namespaces`) that is the broker's own is warned about at start, one line, and
  still works.
- **Tenants hold no `delete` on `virtualmachineclaims`** in the namespaces where their
  sandboxes' claims live. A VM held after a trip is ended by deleting its claim, the
  operator's act alone ([more details here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md),
  [Tripwires](tripwires.md#quarantine-a-tripped-vm-held-for-its-operator)), and the
  same verb lets a tenant destroy a running claim's VM behind mediatore.
- **The home namespace is not configuration.** It is the namespace of the pod's
  `ServiceAccount`; the start-up line `store: the Kubernetes API (ADR-0034)
  namespace=<home>` states it. The broker refuses to start when it is `default`, which is
  what a client outside a pod falls back to: a broker run outside the cluster names its
  namespace in the context of the kubeconfig `spire.entries.kubeconfig` points at.
- **An operator whose namespaces are created elsewhere** deletes the `Namespace` object in
  the overlay (`$patch: delete`) and carries the Pod Security label where the namespace is
  made.
- **An overlay that renames the namespace or the `ServiceAccount`** sets `namespace:` and
  then patches what kustomize does not rewrite, because none of it is object metadata:

  | What | Where | Unpatched |
  | --- | --- | --- |
  | the value of `broker`, `system:serviceaccount:<namespace>:<name>` | ConfigMap `mediatore-agentsandbox-subject-policy` (`deploy/base/admission/agentsandbox-subject.yaml`) | the broker's entries and status writes are refused; it stops at start saying the policy does not name it |
  | `paramRef.namespace` | the four bindings `mediatore-agentsandbox-subject`, `mediatore-agentsandbox-status`, `mediatore-clusterstaticentry`, `mediatore-clusterspiffeid` | no parameter is found: every `AgentSandbox`, status write, `ClusterStaticEntry` and `ClusterSPIFFEID` is refused, and the broker stops at start saying the policy cannot be evaluated |
  | `subjects[0].namespace` | the `ClusterRoleBinding` `mediatore` and the three `RoleBinding`s in `deploy/base/rbac.yaml`, two of them in `mediatore-store` (a subject that names its namespace is left as it is) | the broker has no verb: it stops at start on RBAC |
  | `namespaceSelector` | the `ClusterSPIFFEID` `mediatore` (`deploy/base/clusterspiffeid.yaml`) | the broker is issued no SVID and does not start |
  | the subject's namespace | the `RoleBinding`s of `deploy/policy-bundles` and `deploy/audience-credentials` in each namespace that has one | bundles and credentials there are not read |

  Every row fails closed. The first four rows as kustomize patches, for a broker whose
  namespace is `<namespace>` (each names the base's object as the base ships it):

  ```yaml
  patches:
    - patch: |-
        apiVersion: v1
        kind: ConfigMap
        metadata:
          name: mediatore-agentsandbox-subject-policy
          namespace: mediatore-system
        data:
          broker: system:serviceaccount:<namespace>:mediatore
    - target:
        kind: ValidatingAdmissionPolicyBinding
        name: mediatore-(agentsandbox-subject|agentsandbox-status|clusterstaticentry|clusterspiffeid)
      patch: |-
        - op: replace
          path: /spec/paramRef/namespace
          value: <namespace>
    - target:
        kind: ClusterSPIFFEID
        name: mediatore
      patch: |-
        - op: replace
          path: /spec/namespaceSelector/matchLabels/kubernetes.io~1metadata.name
          value: <namespace>
    - target:
        kind: (ClusterRoleBinding|RoleBinding)
        name: mediatore(-sessions|-store|-watcher-lease)?
      patch: |-
        - op: replace
          path: /subjects/0/namespace
          value: <namespace>
  ```

One parameter names the broker to four admission policies: the key `broker` of that
ConfigMap, read by the subject policy (the broker's exemption), the status policy (the one
writer), the entries policy (the one sender of the broker's SPIRE entries) and the
`ClusterSPIFFEID` policy (the one workload that may be `/mediatore`). Whoever may
edit the ConfigMap can name another account as the broker, so keep `update` on ConfigMaps in
`mediatore-system` to whoever deploys the broker, and audit changes to it. Without the
ConfigMap, or without the key, the first three policies refuse everything they govern, the
gateways' `ClusterStaticEntry` resources included; without the ConfigMap the fourth refuses
every `ClusterSPIFFEID` in the cluster, the SPIRE chart's own included: restore it before
declaring anything.

### What a `ClusterSPIFFEID` may render

The broker trusts SPIFFE IDs by their path, and the SPIRE controller manager makes
registration entries from two kinds: `ClusterStaticEntry`, which the two entries policies
judge, and `ClusterSPIFFEID`, a template rendered per pod. The base's fifth policy,
`mediatore-clusterspiffeid` (`deploy/base/admission/clusterspiffeid.yaml`,
[more details here](../adr/0075-a-clusterspiffeid-renders-none-of-the-identities-the-broker-trusts.md)),
judges every create and every spec-changing update of a `ClusterSPIFFEID`, from anyone:

| A `spiffeIDTemplate` whose path | is |
| --- | --- |
| begins with a wholly literal segment that is not reserved: `/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}`, `/workload/{{ .PodMeta.Name }}` | admitted |
| begins with a template action, or a partly templated segment: `{{ index .PodMeta.Annotations "x/id" }}`, `/{{ .PodMeta.Namespace }}/x`, `/ns-{{ .PodMeta.Name }}` | refused: the first segment could render anything, a claim's included |
| is `/banlieue` or under it, `/gateway` or under it | refused: those are the claims', the nodes' and the gateways' identities, declared only as `ClusterStaticEntry` |
| is exactly `/mediatore`, with `namespaceSelector.matchLabels` `kubernetes.io/metadata.name` and `k8s:sa:<name>` naming the broker as the parameter's `broker` does, neither `admin` nor `downstream` | admitted: the base's own `ClusterSPIFFEID` |
| is `/mediatore` for anything else, or under `/mediatore` | refused |

**Before applying the base to a cluster that already runs workloads, list what it has:**

```sh
kubectl get clusterspiffeids -o custom-columns=NAME:.metadata.name,TEMPLATE:.spec.spiffeIDTemplate
```

A policy does not judge an object that exists, so nothing stops working, but an object the
table refuses cannot be changed until it is rewritten. The SPIRE chart's three defaults
(`spire-server-spire-default`, the fallback; `spire-server-spire-oidc-discovery-provider`;
`spire-server-spire-test-keys`), all
`spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}`,
are admitted on create and on update. A template that begins with a template action is the
one to rewrite: give it a literal first segment. An object that renders a reserved path
gives some pod an identity the broker trusts: find out why before anything else. A test
cluster that needs such fixtures excludes them by name in the binding
(`matchResources.excludeResourceRules[].resourceNames`, as
`dev/kind/broker/clusterspiffeid-fixtures.yaml` does); the base's binding excludes nothing.

## 2. Create the Secrets the overlay expects

The overlay generates no secret. Two Secrets in `mediatore-system`, each a file the
broker reads at startup (the store needs none: it is the cluster's API, [the store](the-store.md)):

```sh
# The STS signing key, whose public half becomes the broker's JWKS. Its type sets the token's
# algorithm: EC P-256 signs ES256 (this one), EC P-384 ES384, Ed25519 EdDSA, RSA of 2048 bits
# or more PS256; any other key stops the broker at start (roadmap 19, register row S-1).
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out sts.pem
kubectl -n mediatore-system create secret generic mediatore-sts --from-file=sts.pem

# The sealing key for refresh material, the local sealer.
openssl rand -hex 32 > sealing.key
kubectl -n mediatore-system create secret generic mediatore-sealing --from-file=key=sealing.key
```

Delete the local files afterwards. With the transit sealer ([the store](the-store.md))
the sealing Secret is not needed; with Entra ([the Entra path](the-entra-path.md)) a
third Secret holds the client credential.

**Rotating the two keys.** Neither rotation is an outage when done in this order.

- *The STS key.* Save the JWKS the broker serves now (`curl -s https://<broker>/.well-known/jwks.json > previous.json`),
  add `previous.json` to the `mediatore-sts` Secret beside a new `sts.pem`, give `sts.kid` a new
  value and set `sts.previous_jwks_file` to the mounted `previous.json`, then roll the broker.
  Every replica then publishes the new key first and the old one after it, and signs with the new
  one alone, so a token minted under the old key verifies until it expires and replicas that roll
  one at a time publish a set that covers both. Remove `previous_jwks_file` after the longest
  audience `max_ttl` has passed. The file holds public keys only: a key with private members
  stops the start.
- *The local sealing key.* Add the new key to the `mediatore-sealing` Secret under another file
  name, point `store.sealing.key_file` at it and list the old file under
  `store.sealing.previous_key_files`, then roll the broker. What the old key sealed still opens;
  everything sealed from then on is under the new key. Remove the old file after the longest
  claim lifetime. The local sealer is the homelab shape: one static key, held in the broker's own
  namespace beside the envelopes it seals. Where the store holds many claims for long, use the
  transit sealer, whose key OpenBao derives per claim and rotates by version.

An audience served from a credential you hold (`via: secret`, [more details here](../adr/0032-operator-held-credentials-as-an-audience-backend.md):
an API key the upstream issued you, Anthropic's for Claude from inside the sandbox) is one
more Secret, one key per file, mounted read-only where `audiences[].secret_file` points,
`defaultMode: 0440` with the `fsGroup` the overlay already sets:

```sh
# Paste the key when prompted, so it is in neither your shell history nor a file.
read -rs ANTHROPIC_KEY && kubectl -n mediatore-system create secret generic mediatore-audience-secrets \
  --from-literal=anthropic="$ANTHROPIC_KEY" && unset ANTHROPIC_KEY
```

The broker reads each file once at start and refuses to start on an empty one; it never
writes the value anywhere. Placed by the proxy (the default), the key reaches the pool VM, so
the audience also says `allow_long_lived_on_vm: true`, or it is placed at the gateway
(`inject: gateway`, below); without either the broker does not start
([ADR-0098](../adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md)). Rotate by editing the Secret and restarting the broker: every
proxy holds the old value for at most that audience's `max_ttl`.

### The deployment's trap catalogue
Optional, and only with tripwires on the VM armed (`policy.traps: shadow` or `enforce`,
[Tripwires](tripwires.md#the-deployments-catalogue)): your own decoy entries, which
the broker alone reads and hands each claim's guest a slice of. Two more Secrets in
`mediatore-system`, never ConfigMaps and never in a tenant namespace:

```sh
# The catalogue, a JSON TrapCatalogue kept in your own (private) repository.
kubectl -n mediatore-system create secret generic mediatore-trap-catalogue \
  --from-file=catalogue.json=./trap-catalogue.json

# The slice key: 32 random bytes that choose each claim's slice.
openssl rand -hex 32 > slice.key
kubectl -n mediatore-system create secret generic mediatore-traps-slice --from-file=key=slice.key
rm slice.key
```

Mount both into the broker in your overlay, beside the STS and sealing Secrets (same
`defaultMode: 0440` and `fsGroup`), without `subPath`, so an edit of the catalogue's Secret
reaches the running broker:

```yaml
containers:
  - name: mediatore
    volumeMounts:
      - { name: trap-catalogue, mountPath: /etc/mediatore-traps, readOnly: true }
      - { name: traps-slice, mountPath: /etc/mediatore-traps-slice, readOnly: true }
volumes:
  - name: trap-catalogue
    secret: { secretName: mediatore-trap-catalogue, defaultMode: 0440 }
  - name: traps-slice
    secret: { secretName: mediatore-traps-slice, defaultMode: 0440 }
```

and point the broker's file at them:

```yaml
tripwires:
  catalogue:
    source: file
    file: /etc/mediatore-traps/catalogue.json
    slice_key_file: /etc/mediatore-traps-slice/key
```

The start log then has `the deployment's trap catalogue is read by the broker alone` with
`source="file" signed=false`, a `digest` and the per-list counts, never an entry. An edit of the
catalogue's Secret is picked up within about two minutes (the kubelet's sync, then the broker's
one-minute read) and logged with the new `digest`; one that does not validate is logged at `warn`
and the previous version is kept. A missing or invalid file or key at start refuses the broker.
Rotating the slice key is an edit of its Secret and a restart. Every replica must mount the same
two Secrets, or one claim gets a different slice per replica.

**Signed by notaio instead** (`source: bundle`): keep only the slice key's Secret and mount, drop
the catalogue's, and let notaio publish the catalogue as the Secret `<name>-traps` in its own
namespace (notaio's `SandboxTrapCatalogue`, `NOTAIO_TRAP_CATALOGUE=<name>`). Give the broker its
one read there, with the `resourceNames` entry and namespace matched to yours:

```sh
kubectl apply -k deploy/trap-catalogue     # Role mediatore-trap-catalogue in notaio-system: get on deployment-traps
```

and point the broker's file at it, with notaio's key under `policy.trusted_keys`:

```yaml
tripwires:
  catalogue:
    source: bundle
    namespace: notaio-system
    name: deployment
    slice_key_file: /etc/mediatore-traps-slice/key
```

The start log then says `source="bundle" signed=true` with notaio's `version`. Apply the Role and
let notaio publish before the broker restarts with this: a missing Secret, a refused bundle or a
denied `get` refuses the start, and with `Recreate` and one replica that is an outage. Later
failures keep the last good catalogue and log at `warn`. The floor `traps/<name>` is kept in the
store with the policy floors, so a catalogue older than one already served is refused after a
restart too.

## 3. Apply, and read the start-up log

```sh
kubectl apply -k ~/.config/mediatore/core
kubectl -n mediatore-system rollout status deploy/mediatore
kubectl -n mediatore-system logs deploy/mediatore | head -40
```

The broker fails the start on anything it cannot use, and says which: a key file that
does not parse, an issuer whose discovery document it cannot fetch, a class name the
controller manager does not serve. What a healthy start logs, in order: the store (the
Kubernetes API), the sealing key loaded, each issuer (and `issuer pinned
to a private CA` when `ca_file` is set), the listeners (`listening`), `broker identity
from the Workload API`, `claim watcher running` on the replica that holds the Lease.

`/healthz` on the user API answers true only while the API server answers the store;
the Ingress routes to it. A replica asks the API server at most once every five seconds
however often `/healthz` is called, so an outage or a recovery shows up to five seconds late.

**Weakened controls are `warn` lines.** Each switch that turns a control off or leaves it
recording without acting is one line, `posture: a control is weakened by configuration`,
with `switch`, `value` and `effect`, at start and again every hour: `dev_mode`, an issuer's
`allow_any_authenticated`, `policy.signatures: any`, any of
`policy.egress`, `policy.audiences`, `policy.follow` and `policy.traps` short of `enforce`,
and an audience's `traps_body: skip`. Alert on the message: a line that appears after a
change of configuration is a posture that moved
([more details here](../adr/0100-bounds-on-what-one-caller-can-make-the-broker-do.md)).

The start also says the posture once, `posture at start`, one `control=mode` pair per control,
the same pairs the `mediatore.posture` gauge exports when telemetry is on
([observability](observability.md)).

**What one caller can make a replica do** is bounded, each replica on its own: twenty calls
a second per node on the node routes with a burst of forty, two hundred a second for each
gateway's authorizer on the gateway routes with a burst of 1,200 (five hundred with a burst of
three thousand for the shared authorizer ID while `accept_shared_gateway_authorizer` is on),
thirty sandbox requests a minute per subject, ten followers of one sandbox's output and 1,024
in all, 256 handshakes at once per source address and 256 connections per SPIFFE ID on the
sandbox listener (2,048 for the shared authorizer ID, which every gateway still on it presents), which also
closes a connection idle for five minutes. Past a bound the answer is `429`, and a token
refused for an ended, tripped or rate-limited claim is one `info` line, `token request
refused`, with the claim's UID, the route and the reason.

**What one subject may hold, and how long a claim waits.** A subject holds at most ten live
sandboxes (`Pending` and `Bound`) at once, across namespaces and through either front door;
`POST /v1/claims` answers the eleventh `429 too_many_sandboxes`, on every replica, and a
sandbox created through the Kubernetes API past it is `Failed` with `too_many_sandboxes`
before it gets a claim. A claim still `Pending` ten minutes after its creation (or after its
own `ttlSeconds`, when that is shorter) is released and its sandbox `Failed` with
`PendingTimeout:` and banlieue's last reason. Before you upgrade an existing install, check
both against what runs today:

- a CI `ServiceAccount` that creates more than ten sandboxes at once needs
  `max_live_per_service_account` on its namespace's `sandboxes.namespaces` entry;
- a pool whose VMs take longer than ten minutes to bind (a clone, a slow image pull) needs its
  own `pending_timeout_secs` under `sandboxes.pools`; a pool that boots in seconds may set a
  shorter one.

```yaml
sandboxes:
  pools:
    sandboxes/vsphere-clones: { pending_timeout_secs: 900 }
  namespaces:
    ci:
      groups: [CI_RUNNERS]
      max_live_per_service_account: 200
```

The keys are in the [configuration reference](../design/configuration.md), and the reasons
for each value in [ADR-0100](../adr/0100-bounds-on-what-one-caller-can-make-the-broker-do.md).

**A restart.** On SIGTERM (a rollout, a drain) the broker tells every `sandbox logs -f`
stream it serves to end: each gets its end line with `"reason": "client"`, which the CLI
reads as "connect again" and resumes after the last record it printed, at whichever replica
answers. Every other answer is short, and whatever is still open five seconds after the
signal is dropped, so the old pod is gone in seconds, not at the end of its grace period
(`terminationGracePeriodSeconds: 15` in `deploy/base/deployment.yaml`; before this a single
open follow stream held a restart for the whole 30 s default). With `strategy: Recreate`, as
in the homelab example, the API gap of a restart is then the new pod's start, a few
seconds; with the base's two replicas and the default rolling update there is none. No
`preStop` hook is set: under `Recreate` nothing else serves meanwhile, so a sleep there would
only lengthen the gap. A guest that calls the broker during the gap gets an error within
its bounds (5 s to connect, 10 s for a call) and retries as it always did.

An upgrade across the change to compare-and-set claim records has an order (the detail is in
[the store](the-store.md)): apply the CRDs first (`kubectl apply -f deploy/base/crds`), since
the record gains two fields the API server would otherwise prune, then replace the broker in
one step, old replicas at zero before the new ones start. A broker from before the change
cannot open an envelope the new one sealed, and if it rewrites the Secret it leaves it
unopenable, so the two never run side by side.

An upgrade to the release that widens the sandbox username to 24 hex characters
([ADR-0101](../adr/0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md)) needs no
order between the broker and the images, and no running VM is touched: a guest of that release
declares the width when it registers, the broker selects that name on the node's claim
entries and names it back on `GET /v1/me`, and a VM still on an older image keeps the 12-hex
name it creates. Apply the CRDs and the admission policy with the broker, as one `kubectl
apply -k` of the overlay does (the `SandboxNode` CRD gains `usernameHashLen`, and the entries
policy admits both widths; an older policy refuses every 24-hex entry, so a broker applied
before it binds no claim on a current image). Then roll the pool and gateway images at your
own pace. Each node still on an older image is named at its registration by the warning
`node registered by a guest that declares no sandbox username width` with its node key;
replace every such member before the following release, which refuses them (ADR-0101
decision 4). To find them at any time:
`kubectl get sandboxnodes -o json | jq -r '.items[] | select(.spec.usernameHashLen == null) | .metadata.name'`.

An upgrade to the release that runs the egress proxy as a user of its own
([ADR-0110](../adr/0110-the-egress-proxy-runs-as-a-user-of-its-own-and-the-claim-entry-selects-it.md))
follows the same staging, with no order between the broker and the images: a guest of that release
declares `proxy_user: true` when it registers, the broker selects the proxy's `sp-` user on the
node's claim entries and names it back on `GET /v1/me`, and a VM on an older image keeps running its
proxy as the sandbox user. Apply the CRDs and the admission policy with the broker, as one `kubectl
apply -k` of the overlay does (the `SandboxNode` CRD gains `proxyUser`, and the entries policy admits
`unix:user:sp-<24 hex>`; an older policy refuses every such entry, so a broker applied before it binds
no claim on a current image, and an older CRD prunes the field, so every node reads as an older guest's
until the CRD is applied). Each node still on an older image is named at its registration by the
warning `node registered by a guest that declares no proxy user`; replace every such member before
the following release, which refuses them. To find them:
`kubectl get sandboxnodes -o json | jq -r '.items[] | select(.spec.proxyUser != true) | .metadata.name'`.

An upgrade to the release that pins notaio v0.13.0 moves `policy.signatures` to `hybrid` by
default (ADR-0085): a `policy` section that trusts notaio's Ed25519 key alone and leaves
`signatures` out stops the start. Before upgrading, trust notaio's ML-DSA-65 key beside it
(`algorithm: ml-dsa-65`), or write `signatures: any`; the order is in
[the policy bundle guide](the-policy-bundle.md).

The start also says what the tripwires are (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) and [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)): `tripwires on the VM are off`
by default, one line per class set to `trip`, and, at a `store.retention_secs` of 900 or less, that `no_record` is not
judged. The example overlay lists every key, commented out at its default. An upgrade to a build with tripwires applies
the CRDs first (the record gains `tripped` and the status `tripwires`), then the broker, and the guest images before
`policy.traps` leaves `off`: the order and the modes are in [the tripwires guide](tripwires.md#the-modes-and-the-order-to-roll-them-out).
Switching `policy.traps` back to `off` on a broker that holds tripped VMs
(`tripwires.quarantine.hold_secs` above `0`) needs `hold_secs: 0` in the same change: under `off`
any other value refuses the start (ADR-0079 decision 1), the broker crash-loops and serves no claim
until the config is fixed. The refusal names the key and the fix.

### The responders' grants

`mediatore revoke` acts with the responder's own kubeconfig, never a broker credential.
`deploy/responder` holds what it needs, bound to nobody; apply it and bind it to your
responders' group ([incident response](incident-response.md)):

```sh
kubectl apply -k deploy/responder
kubectl create clusterrolebinding mediatore-responder --clusterrole mediatore-responder --group <responders group>
kubectl -n mediatore-store create rolebinding mediatore-responder --role mediatore-responder --group <responders group>
```

## 4. Prove the cluster side as the broker's ServiceAccount

Before a single sandbox, run the live admission round trip from your machine, as the
ServiceAccount the broker runs as (impersonated through your admin kubeconfig):

```sh
MEDIATORE_LIVE_KUBECONFIG=~/.kube/core.yaml \
MEDIATORE_LIVE_TRUST_DOMAIN=sandbox.home.example \
MEDIATORE_LIVE_CLASS_NAME=spire-server-spire \
make live-admission-test
```

It declares the two entry shapes, waits for the controller manager to set them, proves
that admission refuses what the entry rules
(more details [here](../adr/0006-registration-entries-as-clusterstaticentry.md)) forbid and that RBAC refuses edits, and retracts everything. Give the API server a
moment after step 3: a policy is stored before it is enforced, and
`dev/kind/admission-settled.sh <sa kubeconfig> <trust domain>` is the dry-run probe
the kind tier waits on (it needs a kubeconfig for the broker's ServiceAccount, which
`dev/kind/sa-kubeconfig.sh` writes from an admin one). It fails rather than
skips when a variable is missing. [Testing tiers](testing.md) has the rest of the
suites.

The broker makes the same proof for itself at every start, and the replica that holds the
Lease repeats it at every resync (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)): a dry-run create
of an entry the policy must refuse, and it does not serve unless the refusal is the policy's.
What it says when it is not:

| The start error says | What it found | What to do |
| --- | --- | --- |
| `is not in force for this identity` | the forbidden entry was admitted: the policy or its binding is absent, or was edited to `Warn` | apply `deploy/base/admission/clusterstaticentry-mediatore.yaml` |
| `does not name this identity as the broker` | the policy refused the broker by its sender validation | set `broker` in `mediatore-agentsandbox-subject-policy` to the username the broker runs as |
| `cannot be evaluated` | the bindings found no parameter, or the parameter has no `broker` key | restore the ConfigMap in the namespace the bindings' `paramRef` names |
| `may not create clusterstaticentries` | RBAC refused before admission was asked | the `ClusterRoleBinding`'s subject |
| `not by the entries admission policy`, `did not answer` | another refusal, or no answer | the message carries the API server's own |

A failure at a resync does not stop the broker. It logs an error (`the entries admission
self-check failed at resync`) and declares no new entry until the check passes again: a claim
that would bind waits, a new pool member gets no node entry, and nothing that is bound is
released on its account. The check is asked again before each declaration, so binding
resumes as soon as the policy answers. A replica that does not hold the Lease runs the
check at its start only.

The two policies on `AgentSandbox` are proven the same way, at every start and at each resync
(more details [here](../adr/0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md)):
a dry-run create of a sandbox carrying a forged `mediatore.io/front-door`, which the subject
policy must refuse, and one carrying `mediatore.io/selfcheck`, which the status policy must
refuse. Apply both files from the release before the broker that expects them. A start error
saying `the status admission policy is not in force` or `does not reserve the annotation
mediatore.io/front-door` names the file to apply; at a resync the same failure is logged as
`the sandbox admission self-check failed at resync`.

The subject policy reserves to the broker its finalizer `mediatore.io/sandbox` and the labels
`mediatore.io/claim-uid` and `mediatore.io/node`: nobody else, an administrator included, may
add, change or remove them. To clear the finalizer of a sandbox whose broker will not come
back, delete the binding `mediatore-agentsandbox-subject` for the time it takes and apply it
again; the API server's audit log records both.

The broker's two ConfigMaps, `mediatore-agentsandbox-subject-policy` and `mediatore-config`,
are the platform team's, kept in git and applied by Flux alone (more details
[here](../adr/0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md),
decision 5). The policy `mediatore-configmap-guard` refuses a create, change or delete of either
from anyone but the usernames in the key `configWriters` of
`mediatore-agentsandbox-subject-policy`; left empty, that is Flux's reconciler,
`system:serviceaccount:flux-system:kustomize-controller`. The broker, a namespace admin and a
cluster administrator are refused alike: change the file in the repository and let Flux apply
it. Where something else applies the base (a hand `kubectl apply`, another reconciler), put its
username in `configWriters` in the same apply that first installs the guard, or the next apply
of either ConfigMap is refused. The list is read from the stored ConfigMap, so moving to another
reconciler is one commit applied by the old one. To edit either by hand when Flux is gone,
delete the binding `mediatore-configmap-guard`, make the change, and apply the binding again.

The policy `mediatore-sandboxnamespace-guard` holds `SandboxNamespace`, the object that opens a
namespace to a team, to the same `configWriters` (more details [here](../adr/0121-a-team-is-onboarded-by-one-object-the-broker-reads-live.md)). An overlay
that runs the broker in another namespace patches its binding's `paramRef.namespace`, as for the
others; without that ConfigMap every write of the kind is refused.

To hold the broker's entries to one SPIRE controller manager, set the key `className` of
`mediatore-agentsandbox-subject-policy` to that manager's class, the same value as the broker's
`spire.entries.class_name` (more details
[here](../adr/0095-admission-holds-what-the-broker-reads-back-from-a-sandbox-and-its-entries.md),
decision 6). The entries policy then refuses any entry it claims whose `spec.className` is
another, the broker's included. The base ships the key blank, which pins nothing. Set it in the
same commit that sets `class_name`, or change both together: with the two apart, every bind
fails with `className is <class>, and the key className ... pins every broker entry to
<class>` in the broker's log, and the start self-check does not catch it.

## 5. Log in and request a sandbox

```sh
mediatore login --issuer https://dex.home.example
mediatore sandbox create --mediatore https://mediatore.<tailnet> --pool pool-a \
  --audience grafana.home.example --image registry.internal:5000/sandbox:latest
```

Each claim spends the delegated refresh token, so log in again before the next one.
The sandbox turns `Bound` when banlieue hands it a member and `Ready` once the member
has registered its node and the entry is set ([requesting a sandbox](requesting-a-sandbox.md)).
`ready` turns true once the attested member's guest has registered (step 6). On a pool
whose members do not attest (no TPM attestor on the server, or an image without the
guest), a claim binds and nothing registers, so `ready` stays false and the claim
fails after `watcher.resolve_timeout_secs`; the API, the issuer, the store, the
entries and the policies are nonetheless live at that point. With the image of step 6
the pool's `GuestReady` is the guest's own announcement after it registered (more details [here](../adr/0019-guestready-after-attestation-and-registration.md)),
so a `GuestReady` pool binds only members that can take the claim.

## 6. Let the VMs attest

This step is about the VM image: the pool member's disk, which every member boots from.
It carries the SPIRE agent, the TPM plugin, the one `mediatore` binary, `nsjail`,
`nftables`, `tpm2-tools` and `qemu-guest-agent`, and nothing of any workload. What a sandbox runs is
the *workload image*, an ordinary OCI container image the requester names on each claim
and the guest pulls at bind ([what "the workload" is](running-workloads.md#what-the-workload-is)).
One VM image serves every workload image.

The VM image is built from this repository (more details [here](../adr/0023-sandbox-vm-image-kairos-derivative.md)): `image/Dockerfile` is a
Kairos Debian 13 derivative with the guest software in the immutable rootfs (`/usr/bin`,
never `/usr/local`, which Kairos mounts the persistent partition over), every listener the
base shipped removed, the `spire` user created, the four units (the agent, the guest, the host table, the bundle fetch) enabled and Yama's `ptrace_scope` raised to 1 (`image/sysctl/`). The Build workflow
publishes it as `ghcr.io/firestoned/mediatore-guest`, signed and attested like the server
image, on every push and release; `make guest-image` builds it locally and
`make guest-image-check` proves what it carries. The image holds no trust bundle, no trust
domain and no key: the deployment's cloud-config layer writes the agent's configuration at
every boot, and the agent's key is generated on each member's first boot onto the sealed
persistent partition. `deploy/overlays/homelab-example/vmimage.yaml`
is the `VMImage` (a libvirt `Url` source pinned by digest, three cloud-config layers:
`image/cloud-config.yaml`, banlieue's EK-certificate layer, your copy of
`image/cloud-config-deployment.example.yaml`) and the `VMClass` with a vTPM; it runs
`installMode: deferred` until a Kairos 4.4 Debian base exists for first-boot sealing.

The image (more details [here](../adr/0067-the-vm-images-are-overlays-on-a-replaceable-base.md))
is an overlay on a VM base (`image/base/Dockerfile`, `make base-image`): the base is Kairos,
Debian 13 and the OS layer, the overlay only mediatore's pieces, so a site can build it on
its own base with `VM_BASE=<image>`. [The VM images](vm-images.md) has the layering, the
`BINARY_FROM` choices, a multi-provider `VMImage` and what Azure still needs.

A `Url` source needs banlieue-imagebuilder and the kairos-operator on the cluster; without
them the `VMImage` stays `BuildPending` on every provider. The other route, the one the
live proof took: merge the three layers yourself (maps deep-merged, lists concatenated, in
that order, with the `#cloud-config` header), build the installer ISO on a host with
AuroraBoot (`build-iso --cloud-config merged.yaml --override-name <name> docker://ghcr.io/firestoned/mediatore-guest@sha256:<digest>`),
put it in the libvirt pool the `VMClass`'s storage class maps to (`virsh pool-refresh`),
and declare `sources: [{providerClass: libvirt, kind: BackingFile, ref: <name>.iso}]` with
`installMode: deferred`: the member installs from the CD-ROM, which is ejected when the
guest reports its phase. Two things to know for either route. The bundle in the deployment
layer is what a member trusts on its first boot: with the server under the OpenBao upstream
authority ([more details here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md), the
`deploy/spire-upstream` block below) it is the PKI root and a layer stays good for the
root's ten years; on a server signing with its own CA it is that CA and the layer admits a
first boot only for its `ca_ttl` (24 h in a default Helm render: the pool churns a day
after the layer was built, which both rc.3 and rc.4 ran into). And
`/etc/mediatore-guest/env` takes whole-line comments only, since systemd's
`EnvironmentFile` keeps an inline comment as part of the value.

```sh
make dist && make guest-image BINARY_FROM=host && make guest-image-check   # or pull a release by digest
# A release's image: attested by the Build workflow, run for that release's tag.
gh attestation verify oci://ghcr.io/firestoned/mediatore-guest@sha256:<digest> --repo firestoned/mediatore \
  --signer-workflow firestoned/mediatore/.github/workflows/build.yaml \
  --source-ref refs/tags/v<version> | tee
# The keyless Cosign signature, pinned to the same workflow and tag (escape the dots of
# <version> in the expression).
cosign verify ghcr.io/firestoned/mediatore-guest@sha256:<digest> \
  --certificate-identity-regexp '^https://github\.com/firestoned/mediatore/\.github/workflows/build\.yaml@refs/tags/v<version>$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The same two commands verify the server image (`ghcr.io/firestoned/mediatore`) and the
gateway image of step 7 (`ghcr.io/firestoned/mediatore-gateway`). An image built from a
merge to `main` rather than a release verifies with `--source-ref refs/heads/main` and
`@refs/heads/main$`.

Pool VMs become SPIRE agents with their vTPM (more details [here](../adr/0018-tpm-attestation-with-the-spiffe-plugin.md)).
On the server side it is a kustomize component, `deploy/spire-tpm`, that your SPIRE
kustomization includes: an init container puts the attestor plugin (pinned by digest)
into the server pod together with the EK trust anchors it copies out of a ConfigMap,
and `server.conf` gains the attestor block with the binary's checksum.

```sh
# One PEM per swtpm local CA: the issuing certificate (CN=swtpm-localca) that signs every
# vTPM's EK certificate the hypervisor creates. libvirt's lives at
# /var/lib/swtpm-localca/issuercert.pem; banlieue's Cloud Hypervisor provider runs its own
# swtpm with its own CA, /var/lib/banlieue/swtpm-localca/issuercert.pem (the statedir in
# /etc/banlieue/swtpm/swtpm-localca.conf), same CN, a different key. A host that runs both
# providers contributes both. Not the root beside either: the attestor verifies an EK
# against these files with no intermediates, so the root alone refuses every VM.
cp -r deploy/spire-tpm ~/.config/mediatore/spire-tpm
for h in hv-01 hv-02; do
  ssh $h sudo cat /var/lib/swtpm-localca/issuercert.pem > $h.pem               # libvirt
  ssh $h sudo cat /var/lib/banlieue/swtpm-localca/issuercert.pem > $h-ch.pem   # Cloud Hypervisor, where it runs
done
# Put them under data: of ~/.config/mediatore/spire-tpm/ek-cas.yaml (one key per CA),
# add the component to your SPIRE kustomization and the block of
# server.conf.fragment.hcl to your rendered server.conf, then:
kubectl apply -k ~/.config/mediatore/spire
kubectl -n spire-server rollout restart statefulset/spire-server   # the init container copies the certificates at start
kubectl -n spire-server rollout status statefulset/spire-server
kubectl -n spire-server exec spire-server-0 -c spire-server -- \
  spire-server bundle show > bundle.pem        # the trust bundle for the VM image
```

A VM whose EK was signed by a CA the ConfigMap lacks is refused at every attempt, and the
server says so: `Nodeattestor(tpm): could not verify cert: x509: certificate signed by
unknown authority (... candidate authority certificate "swtpm-localca")`. Its agent exits
and restarts every few seconds, and so does every unit that `Requires=` it. On a gateway
that is the data plane: `8443` open for half a minute and refused for a quarter, over and
over, while the relay ports hold. Add the CA, restart the servers, and check that the
certificate you added is the one that issued the VM's EK (`VirtualMachine`
`.status.tpmEndorsementCertificates`, `openssl verify -CAfile`).

The trust domain's root lives in OpenBao's PKI engine, not on the server (more details [here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md)): the second
component, `deploy/spire-upstream`, makes the server's CA an intermediate OpenBao signs
every `ca_ttl`, and the bundle every layer carries becomes the root. The OpenBao side is
a PKI mount, a root, a policy that allows signing intermediates and nothing else, and a
Kubernetes auth role for the server's ServiceAccount (the same OpenBao as the transit
sealer, [more details here](../adr/0015-transit-sealer.md); `dev/kind/openbao-setup.sh` is the
reference, with the kind names):

```sh
# At OpenBao, as an administrator. The root is ten years; the mount's maximum lease then
# comes down to a week, which caps any intermediate the server's token could ask for.
bao secrets enable -path=spire pki
bao secrets tune -max-lease-ttl=87600h spire
bao write spire/root/generate/internal common_name=sandbox.home.example key_type=ec key_bits=384 ttl=87600h issuer_name=root
bao secrets tune -max-lease-ttl=168h spire
bao policy write spire-upstream - <<'HCL'
path "spire/root/sign-intermediate" { capabilities = ["update"] }
HCL
bao write auth/kubernetes/role/spire-server bound_service_account_names=spire-server \
  bound_service_account_namespaces=spire-server audience=openbao token_policies=spire-upstream token_ttl=1h
bao read -field=certificate spire/cert/ca > upstream-root.pem   # what every layer's bundle.pem becomes

# On the cluster: the CA that signed OpenBao's TLS certificate, before the server starts,
# then the component and the fragment's block (vault_addr and the role are yours).
kubectl -n spire-server create configmap spire-upstream-ca --from-file=ca.pem=openbao-ca.pem
cp -r deploy/spire-upstream ~/.config/mediatore/spire-upstream
kubectl apply -k ~/.config/mediatore/spire
kubectl -n spire-server rollout status statefulset/spire-server
kubectl -n spire-server exec spire-server-0 -c spire-server -- spire-server bundle show
```

A server that already has a CA keeps it across the restart, and the next one it had
prepared too: the upstream signs only when a new authority is prepared, which the server
does on its own halfway through `ca_ttl`. To have the root in the bundle now rather than
within a day, prepare and activate a new authority on each server:

```sh
for p in spire-server-0 spire-server-1; do
  kubectl -n spire-server exec $p -c spire-server -- spire-server localauthority x509 prepare
  kubectl -n spire-server exec $p -c spire-server -- spire-server localauthority x509 show   # the prepared authority's ID, upstream-signed
  kubectl -n spire-server exec $p -c spire-server -- spire-server localauthority x509 activate -authorityID <prepared>
done
# The servers' own serving certificates were issued by the old CA and rotate at their
# half-life; until then a member holding the root alone logs "Trust Bundle and Server
# don't agree". A restart re-mints them under the new authority, chain included.
kubectl -n spire-server rollout restart statefulset/spire-server
kubectl -n spire-server rollout status statefulset/spire-server
echo | openssl s_client -connect <server address>:8081 -showcerts 2>/dev/null \
  | openssl verify -CAfile upstream-root.pem   # from the root alone, with the chain presented
```

The switch has no cliff. The server's bundle after the rotation holds the OpenBao root
and, until the old CA retires one `ca_ttl` later, the self-signed CA; running agents
receive it over the attested channel; a layer built before the switch still verifies the
server for the rest of that CA's life; the next layer you build carries the root alone
(`upstream-root.pem` above, or `bundle show` once the old CA is gone) and is the last one
you rebuild for this reason. If OpenBao is away when the server prepares its next
intermediate (halfway through `ca_ttl`, so twelve hours of slack) the server keeps
signing with the current one until it expires and issues nothing after; size OpenBao for
that. A chart-managed server reaches the same state through the hardened chart's
`upstreamAuthority.vault` values instead of the component (`caCert` as a ConfigMap with
the key `ca.crt`, `k8sAuth.token.audience` the role's audience); the chart mounts the CA
and the projected token itself, and the rotation above is the same.

A new hypervisor is a new key in the ConfigMap and the same restart. The whole path,
from this component to an agent attesting with a vTPM, a refusal under a CA that did not
sign the EK, and the node entry under the attested agent, runs in kind before it runs
here: `make kind-e2e-tpm` ([testing tiers](testing.md)).

If your SPIRE manifests are a Helm release today, render them once
(`helm template spire spire --repo ... -f your-values.yaml > spire.yaml`), check them
in with placeholders, and apply them with kustomize from then on; the component patches
the standard `spire-server` StatefulSet whichever way the manifests were produced.

The hash allowlist is not configured, because a VM's EK is created with the VM and the
CA route is what admits new members. On the VM side, the image carries the agent and the
plugin (the same release the server runs, pinned by digest in `image/Dockerfile`, the
plugin's checksum verified in the build against `image/spire/agent.conf`), and your
deployment layer writes `/etc/spire/agent.conf` and the bundle at every boot (more details [here](../adr/0023-sandbox-vm-image-kairos-derivative.md)). `make dist-tpm-plugin` still extracts both plugin binaries into
`dist/`, for the record. A VM whose EK certificate chains to no configured host CA never
becomes an agent, and so never a node.

All four units (`image/systemd/spire-agent.service`, `mediatore-guest.service`,
`mediatore-host-nft.service`, `spire-bundle-fetch.service`) start only
when Kairos's installed-disk sentinel exists (`/run/cos/active_mode` or
`passive_mode`), so the live installer, which boots the same image with the same
enabled units, never attests with the member's vTPM, registers or announces
`GuestReady` mid-install (more details [here](../adr/0019-guestready-after-attestation-and-registration.md)).
The image carries no phase stage of banlieue's: the guest announces after it registered.
On a non-Kairos image, drop the two `ConditionPathExists` lines from each unit or provide
the sentinel, and take the installer case on yourself.

When a claim binds, the guest loads a ruleset keyed
by the sandbox user's uid before it starts the jail, and refuses to start the jail
without it (more details [here](../adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md)). Its
shape follows the environment. With egress gateways (the broker's `gateways`, or the
pool's `/etc/mediatore/gateways` when the broker lists none): TCP to the broker, which is
the control relay at a gateway's `sandbox` address, to the three gateways' data port and
to the egress proxy on loopback, every one an address, and nothing else, no DNS rule at
all (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)); a
broker or a gateway given by name refuses the claim, since the segment has no resolver.
Without a gateway: TCP to the broker, to the audiences' `egress` resolved at load and to
the proxy, DNS to the VM's resolvers. In both, the rest is logged under
`mediatore-sandbox drop:` and dropped, and a packet to the proxy's port from any other uid
is dropped too. The guest's log carries the shape and the ruleset's SHA-256 per claim, and
`nft list table inet mediatore_sandbox` on the VM shows what is loaded. Root's own egress
and the input chain are not in that table: they are the host table's (`inet
mediatore_host`, below), loaded when `/etc/mediatore/gateways` is present.

The guest then starts `mediatore egress-proxy` as the sandbox user, outside the jail, on
`127.0.0.1:3128` (`--egress-proxy-port`, or `MEDIATORE_EGRESS_PROXY_PORT`, on the guest's
unit; a claim whose broker or `egress` uses that port is refused), and only then the jail (more details [here](../adr/0025-phantom-token-egress-proxy.md)). The jail has no Workload API
socket and no route to the broker: it reaches the proxy, the proxy reaches the broker (for
tokens, over the claim's SVID) and the audiences' endpoints over TLS 1.3 to the Mozilla
roots, or to the CA named by the audience's `ca_file`, which travels to the guest on the
route. In an environment with `gateways`, that upstream connection is a tunnel through one
of them, opened as the claim with its SVID and `CONNECT host:port`, the upstream's TLS
inside it (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)); the list is walked from a random start, a gateway that is down or answering with its
own `5xx` is skipped, and a gateway's refusal (`4xx`, the authorizer's `403`) is `502` with
`gateway_refused` at the workload and the authorizer's code in the proxy's log. The proxy's log names the audience, the host, the method, the path, the
gateway and the status of every request it forwards or refuses, never a token.

A claim's connections are capped (more details [here](../adr/0117-the-egress-proxys-files-on-a-tmpfs-of-their-own-and-caps-on-a-claims-connections.md)):
the workload may hold at most 256 connections open to the proxy and open 50 new ones a second once a burst of 256
is spent, and the proxy's own dials at most 320 and 100; past either the claim's table refuses the connection at
once, and the proxy accepts no more than 256 at a time. `MEDIATORE_EGRESS_MAX_CONNECTIONS` and
`MEDIATORE_EGRESS_CONNECTION_RATE` in `/etc/mediatore-guest/env` raise the workload's numbers (the proxy's follow);
no value removes a cap. Size them against the host's conntrack table and the number of members on a host: one claim
holds at most about 12,000 entries there at the defaults. The proxy's files (the routes, the gateways, the phantom)
sit on a tmpfs of their own at `egress/`, 4 MiB and 64 inodes, out of the claim's tmpfs bound.

The guest pulls each claim's `workload.image` itself (more details [here](../adr/0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)): over HTTPS with the
Mozilla roots, anonymously, into a tmpfs it mounts at `/mnt/sandbox` for that claim
(`nosuid,nodev`, mode 0711). Two things follow for the deployment. The segment's
firewall must let members reach the registries the images live on, beside the broker
and the audiences' endpoints; and the members need memory for the unpacked image, its
largest layer, `/work` and the jail's `/tmp` on top of the workload (both are directories
on that tmpfs, so they share its bound): `MEDIATORE_SANDBOX_SIZE` in
`/etc/mediatore-guest/env` bounds the tmpfs (`--sandbox-size`; `50%` of RAM, the kernel's
default, when unset). A registry on the segment without TLS is named in
`MEDIATORE_PLAIN_HTTP_REGISTRIES` (`--plain-http-registry`, `host:port`, comma-separated);
pin images from it by digest, since nothing else vouches for the bytes.

A private registry gets its credential from the broker, not from the image (more details [here](../adr/0022-registry-pull-credentials-from-the-broker.md)): list it under `registries` in `mediatore.yaml`, with
the login and a file holding the token, mounted from a Secret like the STS key, and the
broker hands the guest that credential with the claim whose image names the registry.
The token should be read-only and scoped to the pool's images; it is one credential for
every member, which is what a pull secret is anywhere. A registry listed as plain HTTP
never receives a credential.

```yaml
registries:
  - { host: ghcr.io, username: octocat, password_file: /etc/mediatore-registry/ghcr }
```

```sh
kubectl -n mediatore-system create secret generic mediatore-registry --from-file=ghcr=./ghcr-pull-token
```

and in the overlay's Deployment patch, beside the STS volume:

```yaml
volumeMounts:
  - { name: registry, mountPath: /etc/mediatore-registry, readOnly: true }
volumes:
  - name: registry
    secret: { secretName: mediatore-registry, defaultMode: 0440 }
```

### SPIRE negotiates ML-KEM only (`deploy/spire-pq`)

The guest's agent already offers nothing but ML-KEM groups to the server. The server
itself, and the agents of the in-cluster DaemonSet, are your rendering of SPIRE, so the
same setting reaches them as two fragments for you to merge (more details
[here](../adr/0087-post-quantum-cryptography-the-hybrid-where-both-ends-are-ours-ml-dsa-signatures-one-register.md),
roadmap 19, register row K-4): `deploy/spire-pq/server.conf.fragment.hcl` into the server's
`server.conf` and `deploy/spire-pq/agent.conf.fragment.hcl` into the agents' `agent.conf`,
each `experimental { require_pq_kem = true }` (the JSON form is in each file's header, for a
chart-rendered configuration). The directory has no `kustomization.yaml`: both
configurations are one key of one ConfigMap whose shape is your rendering's, so there is
nothing a patch could apply to safely. If you render with SPIRE's chart, the values
`experimental.enabled: true` and `experimental.requirePQKEM: true` under both
`spire-server` and `spire-agent` write the same blocks (`dev/kind/spire/values.yaml` does
this, and `make spire-pq-check` keeps the kind tiers, the guest images and these fragments in
step).

What each side needs:

- **The agents**, SPIRE 1.15.3 or later: the agent dials the server with the ML-KEM groups
  only (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.3, and fails the
  handshake otherwise.
- **The server**, SPIRE 1.15.4 or later (spiffe/spire#7167): the agent and server API
  listener (8081) refuses a client offering only classical groups. 1.15.3 reads the key
  and does not apply it to that listener, so there the server still accepts a classical
  client; the block does no harm and takes effect with the upgrade. The setting does not
  reach the server's own clients (OpenBao for the upstream authority, the datastore).

Merge the agents' fragment first, or with the server's: every agent that dials a server
running the fragment must offer an ML-KEM group, and a SPIRE agent built with Go 1.24 or
later does unless its environment sets `GODEBUG=tlsmlkem=0`. Then:

```sh
kubectl apply -k ~/.config/mediatore/spire
kubectl -n spire-server rollout status statefulset/spire-server
kubectl -n spire-system rollout status daemonset/spire-agent
# The agents attested again over ML-KEM (they log no group; an agent whose handshake
# failed logs it and never reports healthy).
kubectl -n spire-system get pods -l app.kubernetes.io/name=agent

# From any host that reaches the server (a port-forward is enough): a client offering
# only classical groups is refused with handshake_failure, before any certificate.
kubectl -n spire-server port-forward svc/spire-server 18081:443 &
openssl s_client -connect 127.0.0.1:18081 -tls1_3 -groups X25519:P-256:P-384 \
  -servername spire-server.spire-server.svc </dev/null 2>&1 | grep -E 'alert|BEGIN CERTIFICATE'
#   expect: ... alert handshake failure ... (and no BEGIN CERTIFICATE)
# The hybrid alone completes the key exchange (needs OpenSSL 3.5 or later):
openssl s_client -connect 127.0.0.1:18081 -tls1_3 -groups X25519MLKEM768 \
  -servername spire-server.spire-server.svc </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|BEGIN CERTIFICATE'
#   expect: Negotiated TLS1.3 group: X25519MLKEM768, and the server's certificate
kill %1
```

The two probes are `kx_refuses_classical` and `kx_accepts_hybrid` of `dev/kind/kx-probe.sh`,
which the kind tiers run against the same listener. On a server older than 1.15.4 the
first probe completes the handshake: the server is not enforcing yet, which is what the
register's K-4 row records until you upgrade.

### Pools whose guests have no vTPM (x509pop)

A guest with no vTPM (banlieue's `firecracker` class, or a Cloud Hypervisor host whose
guests have none) has no EK to attest with. Its agent attests with SPIRE's built-in
`x509pop` attestor instead (more details [here](../adr/0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md)
and [here](../adr/0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md)):
the guest makes a key at each boot and sends a CSR over vsock to its host's banlieue
provider, which has OpenBao sign a short-lived certificate for that key; the agent proves
possession of it to the server. No host holds a CA. The agent ID is
`spiffe://<td>/spire/agent/x509pop/<provider>/<machine UID>`, where `<provider>` is the name
of the provider's ServiceAccount (banlieue's `workload_name(<class>, <Provider>)`, for
example `banlieue-provider-cloud-hypervisor-hv-01`, hash-truncated past 63 characters). Both
are things the control plane knows before the guest boots, so the node entry is declared in
advance as it is for an EK. Nothing changes for a pool with a vTPM, and one cluster runs
both.

Such a member cannot seal its disk, so its agent keeps nothing of its identity on one: the
shipped configuration (`image/spire/agent-x509pop.conf`, and the pool's example layer)
uses SPIRE's `memory` key manager and a data directory on `tmpfs`, `/run/spire/agent`,
which the agent unit's drop-in makes before the agent starts. An agent that restarts
attests again under the same ID. Keep both settings if you write your own layer:
`make guest-image-check` fails on a `disk` key manager or a path under `/var/lib` there.

What you trust is OpenBao's node CA and the role that signs under it. The provider's name
reaches the agent ID through the leaf's one URI SAN, `x509pop://<td>/provider/<name>`, and
OpenBao's role fills that SAN from the provider's own login (the ServiceAccount the API
server vouched for), so a host can obtain an identity for any guest *under its own name*,
and for no other host's. Three rules make that true, and the SPIRE server checks none of
them:

- **the bundle holds OpenBao's node CA and nothing else** (two CAs during a rotation),
  each **`basicConstraints` CA:TRUE with a path length of zero** and an EC P-256 or P-384
  key, so no CA in the bundle can make another that issues leaves under any provider's
  name. `mediatore x509pop-bundle check` (below) checks this on the files you are about to
  apply; nothing runs it against the bundle a server already holds, so run it every time
  the ConfigMap changes;
- **the PKI role takes the SAN from the login and from nothing else** (a templated
  `allowed_uri_sans`, the CSR's subject and SANs ignored), and **the policy requires it**:
  the role alone would sign a leaf with no SAN;
- **the login role admits only the providers' ServiceAccounts**
  (`banlieue-provider-*` in `banlieue-system`, audience `openbao`), with a token good for
  one signing.

**Upgrading a broker that predates this.** In this order: apply the release's
`deploy/base/admission/clusterstaticentry-mediatore.yaml` and `deploy/base/rbac.yaml`
on their own first (`kubectl apply -f`), then the rest, which rolls the broker. The policy
gains the second parent shape (`spire/agent/x509pop/<segment>/<segment>`), and under the
older policy an entry with such a parent is refused at admission; the ClusterRole gains
`list` on `providers`, and nothing else on them (the broker lists them in every namespace
once per pass, for each machine's Provider and its class, and never reads one by name). A
role you maintain yourself needs the same rule.

**Upgrading from ADR-0049's host CAs.** The server's template changes once, so agent IDs
under a host CA's name and under a provider's name cannot be served together. Replace the
bundle and the template, remove `spec.attestation.hostCa` from your Providers (the broker no
longer reads it), and recycle the listed pools' existing members: they come back under the
new IDs.

Nothing enforces that order: the broker's check at start passes under the older policy
too. A broker of this release under the older policy starts and serves TPM pools as
before, but every `x509pop` node entry is refused at admission (the broker's log has the
refusal), so those machines' guests never register and their claims are failed at
`watcher.resolve_timeout_secs`, until the policy is applied. Under an older ClusterRole
the read of a Provider is an error in the log, and nothing is declared or bound for a
listed pool, nor is any gone node collected, until the rule is there. With
`watcher.x509pop_pools` empty neither matters: no Provider is read and no such entry is
declared.

**OpenBao.** One PKI mount signs every node certificate. `dev/kind/openbao-setup.sh` is the
reference; on your own OpenBao, with your trust domain in `TD`:

```sh
bao secrets enable -path=x509pop pki
bao secrets tune -max-lease-ttl=87600h x509pop
# A root (or an intermediate under your own) that may sign leaves only:
bao write x509pop/root/generate/internal common_name="x509pop node CA ($TD)" \
  key_type=ec key_bits=256 ttl=87600h max_path_length=0 issuer_name=node-ca
bao read -field=certificate x509pop/cert/ca > node-ca.pem
# Kubernetes auth against the cluster the providers run in (bao auth enable kubernetes, then
# its config, as for any Kubernetes auth mount); its accessor names the alias metadata:
ACCESSOR=$(bao auth list -format=json | jq -r '."kubernetes/".accessor')
bao write x509pop/roles/node \
  allow_any_name=true enforce_hostnames=false require_cn=true \
  allowed_uri_sans_template=true \
  "allowed_uri_sans=x509pop://$TD/provider/{{identity.entity.aliases.$ACCESSOR.metadata.service_account_name}}" \
  allow_ip_sans=false allowed_other_sans="" allowed_domains="" \
  server_flag=false client_flag=true key_type=ec key_bits=256 \
  key_usage=DigitalSignature ext_key_usage=ClientAuth \
  use_csr_common_name=false use_csr_sans=false no_store=true ttl=24h max_ttl=24h
bao policy write x509pop-provider - <<'HCL'
path "x509pop/sign/node" {
  capabilities        = ["update"]
  required_parameters = ["csr", "common_name", "uri_sans"]
  allowed_parameters  = { "csr" = [], "common_name" = [], "uri_sans" = [], "exclude_cn_from_sans" = [], "ttl" = [] }
}
HCL
bao write auth/kubernetes/role/x509pop-provider \
  'bound_service_account_names=banlieue-provider-*' \
  bound_service_account_namespaces=banlieue-system audience=openbao \
  token_policies=x509pop-provider token_no_default_policy=true token_ttl=5m token_num_uses=1
```

Kubernetes auth reviews every login with the API server, so a deleted provider
ServiceAccount cannot log in again at once. Where OpenBao cannot reach the API server, a JWT
auth mount against the cluster's issuer with the same bounds, and a `claim_mappings` entry
from `/kubernetes.io/serviceaccount/name` to `service_account_name`, is the fallback; it
loses only the live review. The provider's half (requesting the `openbao`-audience token,
logging in, relaying the leaf) is banlieue's.

**The server.** `deploy/spire-x509pop` is a kustomize component beside `deploy/spire-tpm`:
a ConfigMap, `spire-x509pop-node-ca` (`node-ca.yaml`, key `node-ca.pem`), an init
container that joins its keys into the one file the attestor reads, and the block of
`server.conf.fragment.hcl` for your `server.conf`. Its `agent_path_template` is the
decision, not a preference: copy it as it is. There is no plugin binary and no checksum.

```sh
cp -r deploy/spire-x509pop ~/.config/mediatore/spire-x509pop
openssl x509 -in node-ca.pem -noout -subject -ext basicConstraints   # CA:TRUE, pathlen:0
# Before anything is applied. It exits non-zero and names the certificate when one is not a
# CA with a path length of zero or has a key SPIRE cannot verify; otherwise it prints
# `ok: <n> node CA(s), each a CA with a path length of zero and an accepted key: ...`.
# Stop here on a refusal:
mediatore x509pop-bundle check node-ca.pem
# Put it under data: of ~/.config/mediatore/spire-x509pop/node-ca.yaml in place of the
# placeholder, add the component to your SPIRE kustomization and the fragment's block to
# your rendered server.conf, then:
kubectl apply -k ~/.config/mediatore/spire
kubectl -n spire-server rollout restart statefulset/spire-server   # the bundle is read at start
kubectl -n spire-server rollout status statefulset/spire-server
kubectl -n spire-server logs spire-server-0 -c spire-server | grep 'plugin_name=x509pop'
```

Replace the placeholder before you apply: the attestor loads its bundle when the server
starts, and with no certificate in it the server does not start at all (`unable to load
trust bundle "/x509pop/ca-bundle.pem": no certificates found in file`, then `Server
crashed`; seen in kind with the placeholder alone). The rollout stops at that replica,
and with a single server nothing attests until it is fixed, the TPM pools included. A key
that is no certificate beside one that is gets skipped without a word, so a CA pasted badly
is simply not trusted: its guests are refused with `certificate signed by unknown
authority`. A leaf OpenBao signed with no provider SAN renders an empty segment and is
refused (`invalid agent path suffix`).

**The Provider.** Nothing x509pop-specific goes on it. The broker looks for a machine's
Provider (`status.scheduled.providerName`) in the machine's own namespace, and, when that
namespace has none, in `watcher.provider_namespace` if you set it (banlieue's fallback for
Providers kept in one platform namespace), and computes the provider's name from the
Provider's class and name by banlieue's own naming function, so it declares the same ID the
leaf will carry. To apply that rule it lists the Providers of every namespace, once per
pass (the ClusterRole's `list` on `providers`). A Provider moved to another class changes
its name, so its machines' node entries move to the new key.

**The broker.** Which pools attest this way is your statement, in `mediatore.yaml`, never
a label a pool's owner could set and never guessed from what a machine publishes:

```yaml
watcher:
  x509pop_pools: ["sandboxes/microvm"]   # <namespace>/<the machines' banlieue.io/pool label>
  # provider_namespace: banlieue-system  # only when the Providers are not in the pools' namespaces
```

A machine of a listed pool gets an `x509pop` node entry and never a TPM one, even when it
also publishes an EK certificate; every other machine is `tpm`, as before. The node's key,
which names its entry (`mediatore-node-<key>`), its SPIFFE ID and its `SandboxNode`, is the
SHA-256 of the agent ID, so it does not show the host or the machine; `kubectl get
clusterstaticentries -l app.kubernetes.io/managed-by=mediatore -o
custom-columns=NAME:.metadata.name,PARENT:.spec.parentID` shows which is whose.

**The pool's image layer.** The VM image is the same; the deployment layer is
`image/cloud-config-deployment-x509pop.example.yaml` in place of the other example. It
differs in three things: `/etc/spire/agent.conf` is `image/spire/agent-x509pop.conf` (the
`x509pop` attestor over `/run/spire/x509pop/key.pem` and `cert.pem`, no
`intermediates_path`); a drop-in, `/etc/systemd/system/spire-agent.service.d/x509pop.conf`,
makes the agent require `mediatore-node-cert.service`, which fetches the certificate from
the host before the agent starts and keeps it renewed (no certificate, no agent); and
`MEDIATORE_NODE_ATTESTATION=x509pop` in `/etc/mediatore-guest/env` tells the guest to read
its provider (the leaf's one `x509pop://` URI SAN) and its subject from that certificate and
leave the TPM alone. The three go together with the
pool's line in `watcher.x509pop_pools`: a guest that attests one way while the broker
expects the other gets no SVID and never registers. banlieue's EK-certificate layer has no
use on such a pool. The agent's unit keeps its two TPM device lines; systemd starts a unit
whose allowed device does not exist (checked with `systemd-run` on Debian 13's systemd
257). No member has booted from this layer yet: the server's side, the agent's
configuration, OpenBao's signing and the registration run in kind (`make
kind-e2e-x509pop`, [testing tiers](testing.md)), with the tier standing in for the
provider.

**When nothing is declared.** A listed machine gets no node entry at all while something
its entry is made from is missing or refused, and the broker's log names the machine and
the reason. It never falls back to the machine's EK. The reasons, as the log gives them:

- missing, which may pass, so the watcher looks again: `machine <ns>/<name> is of an
  x509pop pool and publishes no attestationSubject`; `... is not placed on a Provider
  yet`; `... its Provider <name> was not found`;
- refused, which waiting does not cure: `Provider <ns>/<name> or machine <ns>/<name>'s
  attestationSubject gives no x509pop agent ID: <the rule>` (a name or a subject outside the
  path-segment alphabet).

With `sandboxes.source: objects` the list is each team's `pools[].attestation: x509pop` instead
([one object per team](multi-tenant-authorization.md#one-object-per-team-with-no-restart)).

With `watcher.x509pop_pools` set, every `Bound` claim, of a TPM pool too, is resolved
through the machine its `status.virtualMachineRef` names, since the machine's pool label
says which attestor applies (banlieue v0.6.0 writes the reference with the `Bound` phase).
With the list empty nothing is read that was not read before.

A claim bound to such a machine is **failed**, not left unbound: the broker revokes its
record and deletes the `VirtualMachineClaim`, which makes banlieue destroy the member,
and logs `claim failed: record revoked, claim deleted` with the reason. For a refused
cause that happens at the first pass. For a missing one it happens after
`watcher.resolve_timeout_secs` (60 by default), as it does when the claim names no
machine yet, when its machine does not exist, and when everything was declared but the
guest has not registered (`no node registered for the machine's x509pop identity`). A
banned node, and a node registered under another agent ID than its machine attests as,
fail the claim at once. Banning a node (`spec.banned: true` on its `SandboxNode`) also ends
the claim already bound to it: the replica holding the Lease releases it within five seconds
(`node banned: the claim bound to it is released`), its entry retracted and its tokens cut
off. A Provider the broker cannot read at all is an error in the log
and not a verdict: nothing is declared, bound or collected until it can be read.

**A node key registered under another agent ID.** The first registration under a node
key stands. A guest that registers the same key under another agent ID (a machine first
registered under one attestor and now, honestly, under the other) is answered
`409 node_identity_conflict`, stops, and the broker logs `node registration refused: the
key is registered under another agent ID` with the key and both IDs; nothing is changed.
To let it register again, delete the record, after checking that no live sandbox is bound
to it. The record is a `SandboxNode` in the broker's own namespace (`mediatore-system`
here), named by the node key; a sandbox bound to a node carries the label
`mediatore.io/node`, the first 32 hex characters of the SHA-256 of that node's agent ID,
and the agent ID itself in `status.record.nodeId`:

```sh
KEY=<the node key from the log line, its node_key field>
# The agent ID the key is registered under (stored_agent_id in the log line):
NODE_ID=$(kubectl -n mediatore-system get sandboxnode "$KEY" -o jsonpath='{.spec.nodeId}')
echo "$NODE_ID"
# No live sandbox may name that agent ID as its node (live: not revoked, not past its deadline):
LABEL=$(printf '%s' "$NODE_ID" | openssl dgst -sha256 -r | cut -c1-32)
kubectl get agentsandboxes -A -l "mediatore.io/node=$LABEL" -o json \
  | jq -r --arg id "$NODE_ID" --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
      '.items[] | select(.status.record.nodeId == $id and .status.record.revokedAt == null
         and (.status.record.expiresAt == null or .status.record.expiresAt > $now))
       | "\(.metadata.namespace)/\(.metadata.name)"'
kubectl -n mediatore-system delete sandboxnode "$KEY"   # only when the command above printed nothing
```

Then restart the guest (its unit exited on the `409`); it registers under the agent ID it
attests as now.

On the guest the agent may well attest, since the server only needs the CA in its
bundle, but no entry is parented to it: the guest waits for an SVID, never registers,
and never announces `GuestReady`. `spire-server
agent list` showing an `x509pop` agent with no `mediatore-node-` entry under it is this
case: compare the agent's ID with the provider's ServiceAccount name and the machine's
`status.attestationSubject`, and the leaf's SAN (`openssl x509 -noout -ext
subjectAltName`) with both.

**Revoking or retiring a host.** Two operations, neither a change to the bundle (more
details [here](../adr/0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md)):

1. stop new certificates: disable the provider's entity in OpenBao, or delete its
   ServiceAccount (Kubernetes auth refuses its next login). Every other host is untouched;
2. cut what already attested. An attested agent renews its own SVID without presenting its
   certificate again, so step 1 alone stops only new attestations. As a responder:

   ```sh
   mediatore revoke provider banlieue-provider-cloud-hypervisor-hv-01          # dry run: lists the nodes
   mediatore revoke provider banlieue-provider-cloud-hypervisor-hv-01 --yes    # bans them
   ```

   The second run bans each node (never bound again, its claim released by the watcher) and
   prints one `spire-server agent evict -spiffeID ...` command per agent, for you to run with
   your own access to the SPIRE server: neither the broker nor the command holds a SPIRE admin
   identity.

A single guest is cut by evicting its agent (and `mediatore revoke node <key>`): the
certificate lives the role's TTL, and SPIRE's `x509pop` reads no CRL.

**Rotating the node CA.** Done in OpenBao. Add the next CA to the bundle beside the current
one (`x509pop-bundle check` accepts two CAs of one name), restart the servers, switch the
mount's default issuer, and remove the old CA once the leaves it signed have expired (the
role's TTL, 24 hours in the reference). The agent IDs do not change: they carry the
provider's name, not the CA's.

### Nodes of VMs that are gone

Every VM that registers leaves a `SandboxNode`, and a pool that recycles its members (one-shot
claims end their VM) would add one per VM for ever. The broker removes the node of a VM that no
longer exists (more details [here](../adr/0039-a-node-leaves-the-register-when-its-vm-is-gone.md)): at
each resync, on the replica holding the watcher's Lease, when no pool member `VirtualMachine`
gives its node key (its EK hash, or for a pool listed as `x509pop` the key of its agent ID). Two settings matter. `watcher.resync_secs` (five minutes) is how often it
looks; `store.node_grace_secs` (ten minutes, zero refused) is how old a registration must be
before it can go, so a registration that precedes its VM's published certificate is never
collected. `deploy/base/rbac.yaml` already grants `delete` on `sandboxnodes` (the `mediatore-store`
Role) and `list` on `virtualmachines` (the ClusterRole); check a role you maintain yourself has both. A banned node stays
until you delete it. For the pools listed as `x509pop` there is one more hold: a pass that holds
removes no x509pop node and no x509pop node entry, in any listed pool, and logs `an x509pop
machine gives no key yet; no x509pop node or entry is collected in this pass` for the machine that
holds it. Two things hold a pass:

- a listed machine whose Provider is not found, whatever the machine's age, so a Provider deleted
  and applied again costs its idle guests nothing. This hold has no bound: a machine placed on a
  Provider that does not exist holds the collection until the Provider is applied or the machine
  is deleted, so if the line repeats at every resync with `its Provider <name> was not found`,
  find the machine it names and do one or the other;
- a listed machine that still has no `attestationSubject` or is not placed, while it is young:
  its `metadata.creationTimestamp` is less than `store.node_grace_secs` ago, the same grace a
  young node gets. Past that it holds nothing, and the log says so at each pass (`an x509pop
  machine older than the node grace still gives no key; it does not hold the collection`): a
  machine that never gets its subject delays the collection by the grace at most, and is worth
  fixing or deleting for its own sake.

A Provider that moves to another class is not "missing": its machines' old entries are
still retracted. `kubectl get sandboxnodes` should settle at
about the size of the pool plus the grace's worth of churn.

## 7. The egress gateways

With the pool attesting, the environment's egress goes through the three gateway VMs of
the egress gateway design (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)):
Envoy with the identity `spiffe://<td>/gateway`, authorizing every tunnel on the caller's
claim against the broker through the authorizer beside it, which holds an identity of its
own, `spiffe://<td>/gateway/authorizer/<name>`, one per gateway (more details [here](../adr/0053-the-gateways-authorizer-has-an-identity-of-its-own.md) and [here](../adr/0103-each-gateways-authorizer-has-an-identity-of-its-own.md)), and beside
those the control relay
(more details [here](../adr/0027-control-plane-relay-on-the-egress-gateway.md)), through which a pool
VM reaches the SPIRE server and the broker at all (the segment has no route and no
resolver). Everything is image content and ordinary banlieue objects; banlieue gains no
kind.

**The image.** `image/gateway/Dockerfile` is an overlay on the same VM base as the sandbox
image (more details [here](../adr/0067-the-vm-images-are-overlays-on-a-replaceable-base.md)) with Envoy copied from its official image at the digest the kind tier runs
(`dev/kind/gateway/kustomization.yaml`), the authorizer (`mediatore gateway`, the one
binary), the agent and the TPM plugin, the `x509pop` pieces (the two `mediatore
node-cert` units, installed and not enabled, the agent's `x509pop` drop-in and configuration
as references, the per-boot disk key script), `nftables`, and four service users. The Build workflow
publishes it as `ghcr.io/firestoned/mediatore-gateway`, signed and attested; `make
gateway-image` builds it locally and `make gateway-image-check` proves what it carries
(all three Envoys unprivileged with no capability and a read-only root, the inject one
installed but off until a deployment turns it on, the relay kept out of
`/run/spire`, the host table, no sshd, forwarding off, the examples filling every
template). Nothing in it is yours: at every unit start `image/gateway/render` fills the three
Envoy bootstraps, the host table and the sandbox interface's networkd file from two env
files, the deployment's `/etc/mediatore-gateway/env` (`image/gateway/env.example`: the
trust domain, the sandbox NIC's name and prefix, the ports, the SPIRE server's and the
broker's addresses on the egress side, the broker's URL for the authorizer) and the VM's
`vm.env` (`image/gateway/vm.env.example`: its sandbox address). Addresses, not names,
throughout: the gateway is what resolves names for everyone else. A key the gateway does not
read stops the unit with its name (`image/gateway/env.keys` lists the ones it does), so a
misspelt optional key never renders its default; a key an earlier release read
(`AUTHORIZER_ADDRESS`, `AUTHORIZER_PORT`, `REGISTRY_ADDRESS`, `REGISTRY_PORT`,
`RELAY_REGISTRY_PORT`) is reported in the unit's log and skipped: remove it.

**The layers and the objects** are `deploy/gateway/`, with placeholders: the `VMImage`
(two cloud-config Secrets: `image/gateway/cloud-config.yaml` and your copy of
`image/gateway/cloud-config-deployment.example.yaml` with the agent's configuration, the
bundle, the env file and the per-boot disk key step; since ADR-0105 there is no EK-certificate
layer), the two-interface `VMClass` with no vTPM (`tpmEnabled: false`; `egress` first, on a routable class
with the subnet's gateway and resolver, so it carries the static address and the default
route; `sandbox` second, on the segment, with no address from banlieue), and the three
`VirtualMachine`s: the egress address of each in `networkOverrides`, its sandbox address in
a ConfigMap as `userData`, a required anti-affinity across the `host` key so no two share
a failure domain. The same `userData` carries a networkd file for the
egress NIC written from banlieue's placeholders (`${IP}`, `${PREFIX}`, `${GATEWAY}`,
`${DNS}`): a Kairos guest reads no `network-config` from the seed, so `networkOverrides` reaches it through that stage and nothing else. Its
`Name=` is the first NIC's name on your machine type (`ens2` on libvirt's pc-i440fx,
`enp1s0` on q35); the sandbox NIC is `SANDBOX_IF` in the deployment layer's env. On one
host, drop the anti-affinity or set it `preferred`.

```sh
cp -r deploy/gateway ~/.config/mediatore/gateway     # then put your addresses, hashes and names in
kubectl kustomize ~/.config/mediatore/gateway | less  # read it once
kubectl apply -k ~/.config/mediatore/gateway
```

**The identity.** Since [ADR-0105](../adr/0105-gateways-attest-with-x509pop-and-keep-no-identity-on-disk.md)
a gateway attests with `x509pop`, like a pool member without a vTPM: its host's banlieue
provider has OpenBao sign a certificate for the gateway's own key over vsock
([ADR-0104](../adr/0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md)),
the agent keeps its key in memory, and its agent ID is
`spiffe://<td>/spire/agent/x509pop/<provider>/<VM UID>`. So the gateways run on Cloud
Hypervisor hosts opted in to OpenBao signing (banlieue ADR-0193: the host's
`[attestation.openbao]`), with the OpenBao side of the x509pop section above in place and
OpenBao's node CA in the SPIRE server's bundle. A VM on a host that is not opted in publishes
no `attestationSubject` and gets no certificate: its agent never starts.

Both halves of that ID are known once the VM is placed, before it boots, so its entries are
applied before its first boot. You apply them, not the broker, and the command reads what it
needs with your kubeconfig and writes nothing:

```sh
mediatore gateway-entries --name gateway-01 --vm <namespace>/gateway-01 \
  --trust-domain sandbox.home.example | kubectl apply -f -
# --class-name (default spire-server-spire); --provider-namespace when the VM's namespace
# holds no Provider (the broker's watcher.provider_namespace).
```

It names the agent on stderr and prints the three `ClusterStaticEntry` objects of that VM
(the shape of `deploy/gateway/clusterstaticentries.yaml`), one per user since one entry's
selectors are a conjunction, with two identities between them. It refuses a VM that is not
placed yet or publishes no subject, and a Provider it cannot find:

| Entry | `spiffeID` | selector | held by |
| --- | --- | --- | --- |
| `gateway-NN-envoy` | `spiffe://<td>/gateway` | `unix:user:envoy` | the data plane, over SDS |
| `gateway-NN-envoy-inject` | `spiffe://<td>/gateway` | `unix:user:envoy-inject` | the inject listener, where an audience is gateway-placed |
| `gateway-NN-authorizer` | `spiffe://<td>/gateway/authorizer/gateway-NN` | `unix:user:mediatore-gateway` | the authorizer, as a client of the broker |

`spiffe://<td>/gateway` is the name every sandbox's forwarder verifies and no peer of the
broker: the broker's sandbox listener refuses it at the handshake and its gateway routes
answer an authorizer's ID alone. Each gateway's authorizer has its own,
`spiffe://<td>/gateway/authorizer/<name>`, where `<name>` is the gateway's name (an RFC 1123
label: lower-case letters, digits and `-`) and the entry's object name is `<name>-authorizer`
(more details [here](../adr/0103-each-gateways-authorizer-has-an-identity-of-its-own.md)).
The broker takes the gateway's name from that identity: the decision lines, the probes, the
credential issue line and a confirmed tunnel cut all carry it, and one gateway is withdrawn
alone by deleting its entry. The authorizer asks the agent for its own SVID by ID and does not
start without it (Envoy then refuses every tunnel), so never give its user the listeners'
ID, nor a listener's user an authorizer's. You apply the entries, not the broker, and
`deploy/base/admission/clusterstaticentry-gateway.yaml` pins their shape for whoever does:
the listeners' ID and one authorizer ID per gateway, each with its own users' selector, one
selector per entry, the authorizer's object named for its gateway (so no two entries can
hold one name), and nothing else under `/gateway`, the shared `/gateway/authorizer` of
earlier releases included. The relay gets no entry. The data plane refuses
every peer that is not a claim of the trust domain before any check runs, so a sandbox
cannot reach the relay's upstreams through it, and the authorizer asks the broker over
`GET /v1/gateway/claims/{uid}` with its own SVID, on the egress side. The agent ID is
the provider's and the VM's UID, not the VM's name: a gateway recreated (a provider change, a
host move, a deleted VM) comes back with a new UID and so a new agent ID, and its entries name
a parent that no longer attests until you run `mediatore gateway-entries` again and delete
the old entries. Its Envoy then has no SVID to serve and `8443` stays closed, or flaps if the
attestation itself fails (above).

**The disk.** A gateway keeps nothing across a reboot: its configuration is rendered from the
cloud-config at every boot, the agent's key is in memory, and Envoy and the authorizer keep
no state. So its persistent partition is formatted at every boot under a key made at that
boot and never stored (ADR-0105 decision 4): the deployment layer's `rootfs.after` step runs
`/usr/libexec/mediatore-gateway/ephemeral-persistent` in the initramfs, which opens
`COS_PERSISTENT` as AES-256-XTS under 512 random bits and mounts a fresh filesystem on the
mapping at `/usr/local` (labelled `COS_PERSISTENT`, the label immucore mounts read-write; the
raw partition keeps only the mark). A copy of the disk or a snapshot holds nothing readable, and the
journal of a past boot is gone with it: logs that must outlive a boot leave the gateway. The
script fails closed: if it cannot find exactly one partition to use, or cannot open or format
it, nothing from the disk is mounted, `/usr/local` is on tmpfs for that boot, and the reason
is in `/run/mediatore-gateway/ephemeral-persistent` (`encrypted <device>` on a good boot,
`tmpfs <reason>` otherwise). Read that file first on a gateway that lost its disk.

The first boot after install costs more than the others. Before it marks the partition, the
script writes zeros through the whole mapping, so every block past the mark is ciphertext and
nothing of the installer's filesystem is left (its backup superblocks would otherwise keep its
label, UUID and geometry). On a 12 GiB gateway disk the partition is 5.8 GiB, which took
about 25 s, and from then on the host holds it fully allocated, not thin: size the host's
storage for every gateway's whole disk. Later boots do not write it again. The mark is written
last, so a first boot that stops during the write (the VM powered off, the host lost) leaves a
partition with neither label nor mark, which every later boot refuses: that gateway runs with
`/usr/local` on tmpfs at every boot, recording `tmpfs no COS_PERSISTENT filesystem and no
marked partition`, until it is replaced (delete and create the VM, then apply its entries
again, as for a move below).

**Moving a gateway from the TPM attestor.** An existing gateway's agent ID is its EK hash,
and its disk is sealed to its vTPM; neither carries over, so a gateway is replaced, one at a
time so the other two carry the traffic:

1. opt its host in to OpenBao signing (banlieue ADR-0193) and put OpenBao's node CA in the
   SPIRE server's bundle;
2. apply the new image's layers (no EK-certificate Secret) and the class with
   `tpmEnabled: false`, then recreate the gateway's `VirtualMachine` on them;
3. once it is placed, run `mediatore gateway-entries` for it and apply the result;
4. delete its old `gateway-NN-*` entries parented to `spiffe://<td>/spire/agent/tpm/...`.

**Hosts without a signer** keep the TPM attestor: the image still carries it. Use
`image/spire/agent.conf` in the deployment layer, drop its three `x509pop` steps (the
drop-in's directory, the drop-in and the `rootfs.after` step), seal `COS_PERSISTENT` to the
vTPM with `install.encrypted_partitions: [COS_PERSISTENT]`, put the EK-certificate layer back
and `tpmEnabled: true` on the class. Its agent ID is then `spiffe://<td>/spire/agent/tpm/<EK
hash>`, which the SPIRE server logs when it first attests (`openssl x509 -pubkey -noout <
ek.pem | openssl pkey -pubin -outform der | sha256sum` on the first RSA certificate in
`.status.tpmEndorsementCertificates` gives it without the server), and you write its three
entries by hand under that parent.

**What a gateway's own processes may dial.** The host table has an output chain keyed on the
socket's owner, rendered from the same env file as the rest and
loaded in the same transaction: no table, no listener. Established traffic is accepted
first, so each rule is about a new connection.

| User | New connections admitted |
| --- | --- |
| `mediatore-gateway` (the authorizer) | `BROKER_ADDRESS` at `BROKER_PORT`, nothing else |
| `envoy-relay` | its four upstreams (`SPIRE_SERVER_*`, `BROKER_*`, `SPIRE_BUNDLE_*`, `REGISTRY_*`), each by address and port, nothing else |
| `spire` (the agent) | `SPIRE_SERVER_ADDRESS` at `SPIRE_SERVER_PORT`, nothing else |
| `envoy`, `envoy-inject` | any IPv4 destination that is not loopback or one of the VM's own addresses, link-local (`169.254.0.0/16`), one of the four control-plane addresses of the env file, an entry of `EGRESS_DENY_ELEMENTS`, or internal address space (private ranges, `100.64.0.0/10`, loopback) not listed in `EGRESS_ALLOW_INTERNAL_ELEMENTS`; no IPv6. No loopback exception by default: the tunnel Envoy asks the authorizer on a unix socket. It has one, the authorizer's check port, only where you keep the check on loopback TCP on purpose (below) |
| every other user, root included | as before, except `BROKER_ADDRESS`, on any port |

No user opens a new connection by the sandbox interface. Three consequences for your env
file. `MEDIATORE_URL` must be `https://BROKER_ADDRESS` (with `:BROKER_PORT` unless that is
`443`): an address, never a name, and the authorizer's unit refuses to start when the two
differ. The agent's `server_address` and `server_port` in `/etc/spire/agent.conf` must be
`SPIRE_SERVER_ADDRESS` and `SPIRE_SERVER_PORT`. And the refused destinations hold whatever
a name resolved to, at connect time: a claim's allowed name that resolves to the gateway's
loopback, to the segment or to the broker is a `503` for that tunnel and a counted,
logged drop on the gateway (`nft list table inet mediatore_gateway`; the log prefixes begin
`mediatore-gateway out`). These keys are optional, each rendering a safe default when your
env file predates them:

- `EGRESS_DENY_ELEMENTS` (default empty): more addresses and ranges neither Envoy may dial,
  as `, 10.0.0.0/8, 198.51.100.40`. Put your Kubernetes API, secrets store and identity
  provider here at least, whatever the next two keys say: this list wins over them.
- `EGRESS_INTERNAL_ELEMENTS` (default `, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16`, after `0.0.0.0/8`): internal address space neither Envoy
  may dial, so a name an audience allows that resolves into a cluster or a datacenter is
  refused at the gateway (`mediatore-gateway out internal:`, counted as
  `gateway_output_internal`). Set it only to narrow the list.
- `EGRESS_ALLOW_INTERNAL_ELEMENTS` (default empty): internal addresses where an upstream of
  yours lives (an on-premises registry mirror, a git server), as
  `elements = { 192.0.2.30, 198.51.100.0/28 }`. **Upgrading:** a gateway that reached an
  upstream on a private address before 2026-12-11 refuses it after the upgrade until you list
  it here.
- `DATA_CAP` (default `256`): connections one sandbox address may hold to the data port at
  once, as `RELAY_CAP` does for the relay; `GATEWAY_MAX_CONNECTIONS` (default `16384`): the
  data plane's Envoy's limit on downstream connections from every source.
- `CHECK_TCP_ELEMENTS` (default empty): the tunnel Envoy's one loopback port, only for a
  gateway that keeps the authorizer's check on loopback TCP (next paragraph). Empty, there
  is no loopback exception at all.
- `RESOLVER_ELEMENTS` (default empty): a further resolver the Envoys may reach, only where
  the rules would refuse it, as `elements = { <address> }` for an address inside a range you
  denied. The stub on `127.0.0.53` needs no entry: the table admits it to both Envoys whatever
  this key holds (next paragraph).

**How a gateway resolves names.** Both Envoys ask systemd-resolved's stub on `127.0.0.53`
and nothing else: their units bind the image's `resolv.conf` (`image/gateway/resolve`) over
`/run/systemd/resolve` and refuse to start unless `/etc/resolv.conf` then names the stub
alone, and the stub asks the resolver of the egress link, `DNS=` in your `10-egress.network`
(or what DHCP hands out, on Azure). The VM base sets `DNS=` and `FallbackDNS=` empty
(`/usr/lib/systemd/resolved.conf.d/60-mediatore.conf`, `image/base/resolved/`; the gateway's
build refuses a base without it), so the stub knows the link's
resolver and nothing else, and a gateway whose egress link has no resolver fails its lookups
(the stub answers `SERVFAIL` and the tunnel fails) instead of sending your names to a public
resolver. Before 2026-11-28 the Envoys read `/etc/resolv.conf` themselves, once, at start, and
resolved imported the Kairos base's own `/etc/resolv.conf` (a plain file naming two public
resolvers) as global servers whenever it found that file in place: a gateway could then send
private names to a public resolver and keep doing so for the life of its Envoy (seen after a
host reboot, every VM booting at once). On a booted gateway, `resolvectl status` shows no global
`DNS Servers` and no `Fallback DNS Servers`, the egress link with your resolver, and
`resolvectl query <a name your allowlists hold>` answers. A base image other than Kairos must
point `/etc/resolv.conf` into `/run/systemd/resolve` too, or the Envoys do not start.

**Where the tunnel Envoy asks the authorizer.** On a unix socket, by default and with or
without the inject Envoy (built 2026-11-26):
`AUTHORIZER_ENDPOINT=pipe: { path: /run/mediatore-gateway/check/check.sock }` and
`CHECK_TCP_ELEMENTS=` in `image/gateway/env.example`, and the same when your env file names
neither key. The authorizer's unit makes the socket's directory (`2750`, setgid, owner
`mediatore-gateway`, group `envoy`), so the tunnel Envoy's group reaches the check and no
other local user does, and it listens where `AUTHORIZER_ENDPOINT` says: you do not set a
listen flag. To keep loopback TCP (any local user can then ask the check, a yes or no on a
claim's allowlist and a way to make the authorizer ask the broker; this is what the kind
tier's pod does, and it is not recommended on a gateway VM), set both keys, with one port:

```sh
AUTHORIZER_ENDPOINT=socket_address: { address: 127.0.0.1, port_value: 9001 }
CHECK_TCP_ELEMENTS=elements = { 9001 }
```

A gateway whose env file already carries those two lines keeps running as it did, on a new
image too. One whose env file carries the TCP endpoint and no `CHECK_TCP_ELEMENTS` line (a
file from before the output chain) must gain the line or lose the endpoint line: the
authorizer's unit refuses to start, with the reason in its journal, when one key says
loopback TCP and the other does not, since Envoy would dial where nobody listens or the
table would drop every check. To move a gateway to the socket, remove both lines (or set
them as the example does) and restart `mediatore-gateway`, `mediatore-gateway-nft` and
`envoy-gateway`, or reboot it.

What the chain does not bound: root on the gateway, which can rewrite the table; an
internal address you did not list; a name that resolves to a public address you did not
intend (the TLS inside the tunnel is the control there); and unix sockets, so the agent's
socket stays reachable to both Envoys, whose SVID now opens no route at the broker. A
deployment that renders its own copy of the table has none of this until its copy follows.

**Telling the gateways apart.** Each gateway reports its decisions and its probes to the broker
under a name of its own (`gateway decision ... gateway=<name>`, `gateway probe ... gateway=<name>`,
[more details here](../adr/0062-the-gateway-reports-its-decisions-to-the-broker.md)). Every
gateway of a deployment shares one cloud-config, so the image needs no setting for it: the name is
the VM's SMBIOS system UUID, which the hypervisor sets per VM and the authorizer's unit copies
from `/sys/class/dmi/id/product_uuid` at every start. Map it back to a VM with
`kubectl get libvirtmachines -A -o custom-columns=NAME:.metadata.name,UUID:.status.domainUuid`
on libvirt (or `virsh domuuid <domain>` on the host), and with
`kubectl get cloudhypervisormachines -A -o custom-columns=NAME:.metadata.name,UUID:.metadata.uid`
on Cloud Hypervisor, where a machine has one only when it was created after its host's provider
reached banlieue v0.6.1. A gateway with no UUID falls back to its host name, which on Kairos is
`kairos` on every VM unless you set one; its authorizer then logs a `warn` at start
(`reporting under the distribution's default host name`). To choose a name, set
`MEDIATORE_GATEWAY_NAME` (1 to 63 of `a-z`, `0-9`, `-` and `.`) in the VM's `vm.env`, its
`userData`, which is per VM: it wins over the UUID, and a value the broker would refuse stops
the authorizer at start. The authorizer's journal says which it used
(`reporting decisions to the broker under this name`, with `from=`). All of this applies only
while a gateway holds the shared authorizer identity: under its own, the name is the
identity's (`reporting decisions to the broker under the name in this authorizer's
identity`), and a `MEDIATORE_GATEWAY_NAME` that differs stops the authorizer at start.

**Moving the authorizers to an identity per gateway** (more details [here](../adr/0103-each-gateways-authorizer-has-an-identity-of-its-own.md)).
Before it every gateway's authorizer held one shared ID, `spiffe://<td>/gateway/authorizer`,
and a broker of v0.6.0 or later refuses that ID by default. An install whose gateways hold it
moves in this order, each step reversible until the last:

1. *The broker, with the switch on.* Set `accept_shared_gateway_authorizer: true` in the
   broker's config before you roll the v0.6.0 broker. The handshake and the gateway
   routes then accept the shared ID beside the per-gateway ones, the broker says so at start,
   and every ask under the shared ID is a `warn` line naming the peer, the route and the claim
   UID (`accepted because accept_shared_gateway_authorizer is on`). A batch of decisions under
   the shared ID still names its gateway in its body. Rolling the broker without the switch
   refuses every gateway that still holds the shared ID, and every tunnel through it: the fix
   is the switch, not a rollback.
2. *The gateway image.* Boot each gateway on the v0.6.0 image. Its authorizer asks
   the agent for its gateway's own ID first and takes the shared one only when it has no
   other, with a `warn` (`the authorizer holds the shared identity`), so it runs before and
   after step 3 unchanged. An older image refuses a per-gateway ID at start, which is why the
   image comes before the entries.
3. *The entries.* Change each `gateway-NN-authorizer` entry's `spiffeID` in place to
   `spiffe://<td>/gateway/authorizer/gateway-NN`, the object name less `-authorizer`, and apply
   the file (`kubectl apply -f`, the object names unchanged; never a second entry for the same
   user, or the agent hands the authorizer two IDs and it refuses both as ambiguous). The
   admission policy admits the update, since it judges the new object, and refuses a new entry
   of the shared shape. The agent hands the authorizer its new SVID at the entry's next sync;
   the authorizer follows it at the next rotation and sends each batch under the new name, and
   restarting its unit (`systemctl restart mediatore-gateway`) takes the new ID at once. If the
   VM's `vm.env` sets `MEDIATORE_GATEWAY_NAME`, it must be the same name, or remove it.
4. *The switch back to `false`*, once no `accept_shared_gateway_authorizer` `warn` line has
   appeared for an hour (the authorizer SVID's lifetime) and `spire-server entry show` lists
   no entry for the shared ID. The key is removed two minor releases after this one, and a
   config still carrying it then refuses to start.

A new install skips all of it: apply `deploy/gateway/clusterstaticentries.yaml` with your
names, and leave the switch out.

**Long streams and the tunnel cap** (more details [here](../adr/0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md)).
A tunnel is authorized once, when it opens. When the broker says its claim is gone (released
by its owner, past its deadline, or ended by a trap), the authorizer hands the tunnels it
admitted for that claim to `mediatore-gateway-cut.service`, which adds each one's source
address and port to the host table's `released_flows` set: the tunnel stops in both
directions within one sweep, ten seconds, of the release. The journal says
`released claims' established tunnels cut at the host table`, and the broker records the
confirmation on a tripped claim (`a gateway confirmed the tripped claim's established tunnels
cut`). In an environment with gateways a tripped VM is held for its operator
(`tripwires.quarantine`) only once a gateway confirmed the cut, waited for at most 30
seconds; with none by then the claim is deleted as without a hold.

`TUNNEL_MAX_SECS` stays the backstop for a gateway that cannot reach the broker or whose cut
failed: no tunnel outlives it, 900 seconds (the claim SVID's lifetime) unless the gateway's
env file says otherwise. It is per gateway, read from that VM's
`/etc/mediatore-gateway/env` by both the data plane's bootstrap and the authorizer, and
optional. A gateway that carries long streams (a model's streamed answer, a large download,
a long-polling or WebSocket client, an image layer over a slow link) may raise it, at most
86400; past the cap one connection is closed and a well-behaved client opens a new tunnel,
which is checked again. Raising it widens only the backstop: a released claim's tunnels are
still cut within the sweep. A lower value (say 300) narrows the backstop at the cost of more
reconnects.

**Moving gateways that predate the authorizer's own identity.** Before it, the authorizer held the listeners'
ID. The broker, the entries and the image cannot change at one instant, so the order is:

1. *The broker.* The release that carries the authorizer's own identity answers the authorizer's ID alone. Where
   the entries are changed in the same window as the broker, go to step 2 and accept that
   tunnels are refused for the minutes in between. The transition key
   `accept_plain_gateway_identity` that let the broker answer either ID for one release is
   removed: a broker configuration that still carries it, `true` or `false`, refuses the start
   as an unknown field, so delete the line before the upgrade, and move every gateway's entry
   before the broker.
2. *The entries and the image, one gateway VM at a time.* Replace that VM's
   `gateway-NN-mediatore-gateway` entry with `gateway-NN-authorizer` (delete the old object:
   the old image takes whichever SVID the agent hands it first, so never leave a user with
   both), and boot the new image. A new image whose entry is missing does not start its
   authorizer and serves nothing; an old image whose entry was replaced is refused by a
   broker without the switch. Both are closed and both are loud. A gateway that is refused
   keeps serving the allowlists it had already cached for at most its stale bound (300 s by
   default), as in a broker outage, and nothing after.
3. *The admission policy* for gateway entries
   (`deploy/base/admission/clusterstaticentry-gateway.yaml`) belongs after the last entry of
   the old shape is gone. It is part of `deploy/base`, so applying the base with the broker's
   release installs it at step 1 unless your overlay leaves it out until then. It does not
   judge the entries that exist, but from the moment it is installed an entry of the old
   shape can no longer be created or updated (a recreated gateway's new agent ID, say): that
   gateway then moves to the new shape instead.
4. *The switch back to `false`*, once no such `warn` line has appeared for a full claim
   lifetime. The key is removed in the following release, and a config still carrying it
   then refuses to start.

Rolling an image back means rolling its entry back, or the switch.

A gateway drops ICMP, so `ping` proves nothing about one; a TCP connect to its relay
ports from the segment, or `nft list table inet mediatore_gateway` on its console, does.

**The pool behind them.** The pool's deployment layer changes in three places
(`image/cloud-config-deployment.example.yaml` shows them): the agent's `server_address`
is a gateway's sandbox address with port `3129`, `MEDIATORE_URL` is
`https://<the same address>:3130`, `/etc/mediatore/gateways` lists the three sandbox
addresses with the data port, the list the guest uses until the broker's `gateways` arrives (more details [here](../adr/0027-control-plane-relay-on-the-egress-gateway.md)). It names no registry: the image is pulled through the claim's egress
proxy and a gateway (below). Where the
SPIRE servers publish a bundle endpoint with a certificate from a web PKI CA, a fourth
place replaces the baked bundle (more details [here](../adr/0037-the-pool-fetches-its-spire-bundle-at-boot-through-the-relay.md)):
the gateways' env names the endpoint (`RELAY_BUNDLE_PORT=3131`, `SPIRE_BUNDLE_ADDRESS`,
`SPIRE_BUNDLE_PORT=8443`), the pool's `/etc/mediatore-guest/env` names `SPIRE_BUNDLE_HOST` (the
endpoint's hostname, as its certificate names it), `SPIRE_BUNDLE_PORT=3131`,
`SPIRE_BUNDLE_GATEWAY` (a gateway's sandbox address) and `SPIRE_BUNDLE_CA` (a PEM of the CAs
the endpoint's certificate chains to, the only ones trusted for it), and the
agent reads `/run/spire/bundle.json` in the `spiffe` format. The bundle is fetched at every boot
by `spire-bundle-fetch.service`, which the agent requires, so it cannot go stale. Without
`SPIRE_BUNDLE_CA` the fetch refuses to run and the agent stays down: it never falls back to
the image's system trust store. A deployment that does choose the whole store names its file
(`/etc/ssl/certs/ca-certificates.crt` on the Debian base) in `SPIRE_BUNDLE_CA`, so the choice
is written in its layer. The broker's
`gateways` lists the same three. The agent holds one server address, so it fails over
between gateways only when it restarts; the forwarder fails over per connection, asks first
the gateway that last carried a tunnel for the claim, and tries a gateway it could not reach
(a 2 s connect bound) after the others for a backoff of 30 s up to 5 min (more details
[here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md), decision 7 as amended
2026-12-04).

The broker's `gateways` is one list for the environment, and every claim is handed all of
it. That fits one sandbox segment that every gateway sits on. A deployment with a segment
per host, each host's gateway on its own segment only, hands each member gateways it cannot
reach; the forwarder pays for those once per claim (about 2 s each at its first
connections) and not after, but the list is still wrong for the member, and its ruleset
admits addresses that lead nowhere. There is no per-pool or per-segment `gateways` yet: on
such a deployment either put the gateways on one shared segment, or accept that first-use
cost until the list can be scoped (roadmap material, not a setting today). Leaving the
broker's list empty to fall back to each pool's `/etc/mediatore/gateways` is not a way out:
with no `gateways` the broker refuses gateway-placed audiences and registries of
`role: registry`. The
pool's members take their addresses from the pool's `addressing` (the
class's one interface on the segment's network class with `ipam: {}`, a range of the
segment, no gateway and no nameserver), and, the image being Kairos, from a `userData`
stage on the pool's template writing `/etc/systemd/network/10-static.network` with
`Address=${IP}/${PREFIX}`, which banlieue renders per member; without that stage a member
boots with no address at all, since the segment has no DHCP.

**The image pull, through the gateway** (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)).
A pool VM on the segment reaches the gateways and nothing else, and no workload path goes
around them, the pull included: the guest starts the claim's egress proxy first and pulls
through its pull listener, and the proxy sends each request to a gateway, in a tunnel on the
data port or, for a registry the gateway places a credential for (more details [here](../adr/0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)), to the inject
port. The gateway decides the pull like any other request of the claim, against its
allowlist. So a registry is an audience, marked `role: registry`, and a namespace pulls only
from the registries it was granted:

```yaml
audiences:
  - name: mirror
    via: none                      # an anonymous pull-through mirror; delegated + inject: gateway for a person's credential
    role: registry
    egress: ["registry.example.com:443"]
    ca_file: /etc/mediatore-ca/registry-ca.pem   # when the registry is on your PKI
    namespaces:                    # the teams that may pull from it, each with its rules
      team-a: { rules: [{ method: GET, path: "/v2/**" }, { method: HEAD, path: "/v2/**" }] }
      team-b: { rules: [{ method: GET, path: "/v2/team-b/**" }, { method: HEAD, path: "/v2/team-b/**" }] }
```

A claim names the audience beside its others (`--audience mirror`, or `audiences` in the
body); one whose image is on a registry none of its audiences serves is refused at
`POST /v1/claims` with `registry_not_granted`, and an `AgentSandbox` naming one fails before
any claim exists, with a sentence that names no other registry. A registry audience's
routes are the puller's: the workload's proxy listener answers `404 pull_only` for them, and
the jail's ruleset does not list them, so a workload cannot fetch further images. Its rules
may only read (`GET` and `HEAD` under `/v2/`), or the broker refuses to start. With
`gateways` set the broker also refuses `registries[]` and its `reach` (the mirror on the
segment and the relay's registry leg are gone), and the guest
refuses `MEDIATORE_PLAIN_HTTP_REGISTRIES` and `MEDIATORE_RELAY_REGISTRIES` at boot, so an
environment that was not migrated fails loudly. The datacenter firewall must let the
gateways' egress addresses reach the registry. Two limits: the puller answers no auth
challenge through the proxy, so a registry whose anonymous pull needs a token from a realm
is served only with a placed credential, and one that redirects its layers to another host
needs that host in the audience's `egress`. Name images by digest: a tag is the registry's
word. A pull is bounded (`MEDIATORE_PULL_IDLE_SECS`, 60, and `MEDIATORE_PULL_DEADLINE_SECS`,
900, in the guest's env): a registry that stalls fails the attempt before the jail, the
registry named. The pull is attempted at most three times, 5 s and then 15 s apart, all inside
the deadline (more details [here](../adr/0076-a-failed-image-pull-is-retried-shown-to-the-owner-and-ends-the-claim-with-a-reason.md)); a gateway that refuses a pull request or cannot carry it is followed
by the next gateway before the attempt counts as failed. Each failed attempt is one line on the
claim's output for its owner (with `workload.logs`), giving the attempt, the registry and the
kind of failure (`unreachable`, `timeout`, `refused`, `not_found`, `unavailable`, `invalid`,
`failed`), never the error's text. After the last one the guest ends the claim: the exit on the
claim carries `reason=pull_failed attempts=N error=<kind>` in `mediatore sandbox get`, the
broker logs `the claim's image could not be pulled` at `warn`, and the guest stops without
systemd starting it again. The guest's journal keeps the whole error.

Under `policy.audience_definitions.mode: bundles` a registry is a `SandboxAudience` with
`role: registry` (notaio v0.9.1), served exactly as the file's: see "A registry
audience" in [the policy bundle guide](the-policy-bundle.md). Before that pin the broker had no
way to read the marker from a bundle, so with gateways every image was refused there. Run
`shadow` first: the comparison counts `role`, so a file registry whose `SandboxAudience` lacks
the marker is reported as a difference. A registry on your own PKI (`ca_file`) moves to a `caRef`
with its signed `caSha256` (notaio v0.10.0); the comparison counts `ca`, by the digest of the
file's exact bytes, so the ConfigMap must hold the same bytes as the file.

With `/etc/mediatore/gateways` present the image loads a second table at boot,
`inet mediatore_host`, before the agent and the guest may start (`image/host-table`, `mediatore-host-nft.service`): input default drop but loopback and
established traffic, output default drop but loopback, established traffic and TCP to the
three gateways' data port, the relay's two ports (read from `MEDIATORE_URL` and the agent's
`server_address`), the bundle leg and, for a pool with a placed audience, the inject port,
forward dropped, every entry an IPv4 address and a port or the table refuses to load and the
VM stays down. No registry address, for any uid: a registries file that names one, or
`MEDIATORE_RELAY_REGISTRIES`, refuses the table (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)). It loads before
`network-pre.target`, and `host-quiet` then masks, for that boot, the units the Kairos base
enables that would dial out on their own (`systemd-timesyncd`, `systemd-resolved`, the apt
timers) or that the image never uses (iSCSI, VMware tools), and removes the base's DHCP
catch-all before `systemd-networkd` reads it (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)). A direct pool runs
neither, and keeps its resolver and DHCP. That is the bound on root
and every other uid; the sandbox uid's per-claim table sits beside it. Without the
gateways file the unit is skipped and the pool runs as before. `nft list table inet
mediatore_host` on a member shows it; `make host-table-test` pins the text.

**What the network must do**, outside this repository: the segment's VLAN trunked on every
host of the zone, the three gateways' `egress` addresses
allowed to reach the SPIRE server's attestation port, the broker's sandbox listener and the
audiences' endpoints, and the SPIRE server and the broker admitting those three addresses
and nothing from the sandbox range. Add an ingress row to the
broker's `networkpolicy.yaml` for the gateways' `egress` addresses on `8443` (the example
overlay carries only the sandbox segment's row); with the relay in place the sandbox
segment's own row on `8443` is no longer needed, since no sandbox reaches the listener
directly any more.

**What proves it before a VM does.** `make kind-e2e-gateway` runs the data plane end to end
against a real Envoy on the bootstrap the image renders (`make gateway-render-check` keeps
the two identical), `make gateway-image-check` the image, and `nft -c` on the build host
both rulesets ([testing tiers](testing.md)). The live run on three VMs and a pool VM behind
them, roadmap 06's libvirt proof extended with the gateways, happened on 2026-11-05
against v0.2.0-rc.4: the whole path held, and what it found (the three image defects,
the mirror behind a port mapping, the Kairos stages above) is fixed or written here.

### Placing an audience's credential at the gateway
By default the pool VM's proxy fetches an audience's credential and swaps it in as the request leaves (`inject: proxy`, the default). For an audience that must never put its credential on a pool VM, set `inject: gateway`: the proxy then sends the request, with no credential, to a gateway's inject listener over the claim's mutual TLS, and the gateway's third Envoy originates TLS to the audience's host with the credential the authorizer obtained from the broker.

```yaml
gateways: ["192.0.2.10", "192.0.2.11", "192.0.2.12"]   # the gateways' sandbox addresses
gateway_inject_port: 3133                              # the inject listener's own port, never a data-plane port
audiences:
  - name: anthropic
    via: delegated                  # or secret, or sts: something to place
    inject: gateway
    max_ttl: 300                    # the cap for a placed credential is 300 seconds
    egress: ["api.example.com:443"] # exactly one host name and port, never an IP literal
    rules:                          # required: a placed credential is never granted to every path
      - { method: POST, path: "/v1/messages" }
```

The broker refuses at start an audience with `inject: gateway` that has no `gateways`, no `gateway_inject_port`, no `egress`, no `rules`, an IP-literal host, a `max_ttl` above 300 or no credential to place. A placed audience's host is removed from the claim's tunnel lists, so the only path to it is the injecting one. `POST /v1/token` for it answers `403 placed_at_gateway`.

#### How the gateway knows which credential goes into which connection

Identity decides it, not an address or a header the sandbox sends. The pool VM's workload has no credential for a placed audience and no way to name one; what it has is a claim SVID, and everything below keys on that.

1. **One identity per claim.** SPIRE gives each sandbox claim its own SPIFFE identity, through the registration entries the `spire.entries` class reconciles (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)). The gateway's three processes have identities too: `envoy-inject` takes the gateway SVID from its own SPIRE entry (`unix:user:envoy-inject`), and each gateway's authorizer has its own, `spiffe://<trust_domain>/gateway/authorizer/<name>`.
2. **Mutual TLS carries the claim to the gateway.** The proxy on the pool VM sends the request, with no credential, to the gateway's inject port over mutual TLS 1.3 using the claim SVID. `envoy-inject` accepts only a peer whose SAN has the claim prefix (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)). No SVID, no connection. Retracting a claim's SVID makes the listener refuse that claim at once.
3. **The identity is read from the connection.** Envoy hands the authorizer `source.principal` (the verified peer), the method, the host and the path of the request. The authorizer never reads the claim from anything the client sent. It looks up the claim's gateway-placed routes (`GET /v1/gateway/claims/{uid}`, answered only to the gateway), requires the request's authority to equal an entry of that audience's own `egress` and a rule to match the method and the path without its query, and refuses `CONNECT`.
4. **The broker issues the credential to the authorizer only.** The authorizer calls `POST /v1/gateway/claims/{uid}/credential` with the audience. The broker accepts that call only from a gateway's authorizer, `spiffe://<trust_domain>/gateway/authorizer/<name>` (any other peer is `403`), and checks in order that the claim is live, that the claim names the audience, that the audience is gateway-placed, that the claim's policy bundle admits it (under `policy.egress: enforce`, no verified bundle is `403`) and that the per-claim rate limit allows it. It opens the credential sealed for that claim (the delegated envelope, which only that claim's uid can open) and answers with a credential that expires within 300 seconds. Nothing is stored, and every issue is one log line (`gateway credential issued`) with the claim, audience, subject and the gateway that asked, never the credential.
5. **The authorizer alone writes the header.** The response sets the credential header and removes any other credential-bearing header the client sent, so a sandbox cannot smuggle its own. `envoy-inject` then originates TLS to the audience's fixed host. The pool VM's own SVID cannot fetch the credential: `POST /v1/token` for a placed audience is `403 placed_at_gateway`.

An example, with placeholders. A person creates a sandbox with `--delegate gitserver=prompt` for the `gitserver` audience above, and the claim has the UID `<claim-uid>`:

```text
workload on the pool VM              gateway                                   broker
  GET /org/repo/info/refs
  (no credential)
  -- mutual TLS, claim SVID -->
                                     envoy-inject: peer SAN has the claim prefix
                                     ext_authz (mode: inject): principal = claim,
                                       host git.example.com:443, path matches a rule
                                     authorizer -- POST /v1/gateway/claims/<claim-uid>/credential -->
                                                                               peer is .../gateway/authorizer
                                                                               claim live, names gitserver,
                                                                               policy admits it, rate ok
                                                                               opens the sealed envelope
                                     <-- Basic credential, expires_at <= 300 s ahead --
                                     header set, other credential headers removed
                                     originates TLS to git.example.com:443
  <-- response ------------------------
```

A second claim on the same pool VM gets its own SVID, so it can neither obtain nor use the first claim's credential, and a sandbox whose policy does not list `gitserver` is refused at step 4 even though its mutual TLS is valid.

**On each gateway**, nothing changes until a deployment turns the third process on: write the line of `image/gateway/env.inject.example` into `/etc/mediatore-gateway/env` above the rest (the host table admits the inject port; the data plane is on the check socket already, the image's default, and inject is not for a gateway that keeps the check on loopback TCP), start the authorizer with `--check-socket`, `--inject-socket` and `--socket-dir-mode 2750` (two setgid directories, one Envoy's group each, named with `--check-socket-group` and `--inject-socket-group`; `--socket-owner` defaults to the authorizer's own user and `--socket-mode` to `0660`; on the image that is a drop-in for the authorizer's unit, which the example cloud-config writes in its `initramfs` stage so that it is in place before systemd starts the unit, a `boot` stage being too late and costing the authorizer a restart), register the third SPIRE entry for `unix:user:envoy-inject` under the gateway's SPIFFE ID, then `systemctl enable --now envoy-inject.service` (from a Kairos cloud-config, a `boot` stage that enables the unit and starts it with `systemctl start --no-block`: enabling alone starts nothing there). The unit validates its bootstrap before every start. This repository's template renders one upstream; a deployment that places several audiences renders its own from the same shape.

**On each pool VM**, `MEDIATORE_INJECT_PORT` in the guest's env admits the inject port in the host table; the sandbox uid's per-claim table lists it only for a claim with a placed route.

**Operator prerequisites, none of them in this repository** (threat model R-29): the datacenter firewall's allowance for the gateways to reach the audience's host, an OpenBao transit key for `store.sealing.transit` with a policy limited to encrypt and decrypt on it, and the upstream's answer on terms and refresh-token rotation for a delegated session placed from a gateway address. Without the allowance the path fails closed.

**Rollout order and rollback.** Release the broker and authorizer first and confirm the running broker is the new one before editing the config: a broker from before placed credentials (before v0.2.7) did not reject unknown fields, so it ignores `inject: gateway` without a word and keeps the audience in the proxy, which would put the credential on the pool VM; a current broker refuses an unknown key at start. Then roll the gateways, then the pool image, then set `inject: gateway`. To roll back, set the audience back to `inject: proxy` (or remove the line) and restart the broker; the proxy then fetches the credential as before. Stopping `envoy-inject.service` alone fails the placed path closed.

### A person's user name and secret, and a placed registry
An audience for an upstream that wants a person's own user name and secret is `via: delegated` with `credential: basic` and `inject: gateway`; the broker refuses `basic` on anything else, on a header other than `authorization`, or with a `refresh`. The gateway places `Authorization: Basic`, and the audience's `rules` are matched segment by segment (`*` is one segment, `**` zero or more, anything else literal).

```yaml
audiences:
  - name: gitserver
    via: delegated
    credential: basic
    inject: gateway
    max_ttl: 300
    egress: ["git.example.com:443"]
    rules:
      - { method: GET, path: "/*/*/info/refs" }
      - { method: POST, path: "/*/*/git-upload-pack" }
```

**A registry as a placed audience.** To pull a person's image with their credential, make the registry's host an audience of this shape (rules `GET` and `HEAD` on `/v2/**`) and mark it `role: registry` (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)). With `gateways` set, every registry needs a `reach`, and a clean start does not show that: a missing one refuses every claim whose image is on a registry, so **run one claim after any change to the file**. Beyond the broker:

- the registry's host is each gateway's inject upstream (`INJECT_HOST` and `INJECT_DOMAIN` in `/etc/mediatore-gateway/env`, or your own inject template when you place several audiences) and the datacenter firewall lets the gateways reach it (without the allowance the pull fails closed with a connect timeout);
- the pool image carries a guest that has the pull listener (a second loopback port on the claim's egress proxy, `MEDIATORE_EGRESS_PULL_PORT`, default 18129; it must not equal the proxy's own port, and no jail rule lists it, so the workload cannot reach it);
- the pull is made as root with no credential of its own, and a claim's image on a placed registry must name the registry's audience.

**Sealing.** A delegated credential is kept only as ciphertext in a Secret of the broker's namespace while the claim lives, sealed under the OpenBao transit key (`store.sealing.transit`, a derived key per claim), so the broker survives a restart. It is deleted when the claim ends and at the credential's expiry, and never outlives the claim's TTL: the watcher sweeps expired envelopes every 15 seconds. Do not set a longer TTL on the CLI's side expecting a longer life; the broker caps it.

**Rollout.** As for a placed credential: broker and authorizer first, then the gateways (the authorizer needs `--socket-dir-mode 2750` and, from v0.2.9, a unit with `RestrictSUIDSGID=yes` is fine because the directory mode is changed only when it differs), then the pool image, then the audience. On a first boot, make sure the `envoy-inject` group exists before the step that installs files with that group.

## Moving a running broker from `banlieue-system` to `mediatore-system`

Until v0.4.0 the base put the broker in banlieue's namespace. The base now deploys into
`mediatore-system` (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)), and
**applying it over a running environment without this procedure gets you a second, empty
broker beside the first**: its own Lease, none of the keys, and the admission parameter
pointing at it, so the first one is refused its entries. Read the whole section first. The
move has one outage, between steps 4 and 7: no token is issued and no claim binds; running
sandboxes keep their SVIDs and the tokens their proxies hold.

Two brokers must never run at once. The Lease is per namespace, so two namespaces would mean
two leaders.

**Drain or copy.** The recommended path is the drain: let the claims end (they are hours
long at most), then move with nothing in the store but what step 5 copies. Step 6 is for an
environment that cannot drain. It was rehearsed in kind by the copy path on 2026-11-27 (a
claim bound before the move, its token issued after). That half of the rehearsal was retired
for v0.6.4, which refuses the shape it started from (the store at home in `banlieue-system`);
its last version is `dev/kind/migration-rehearsal.sh` in the git history before v0.6.4.
[The testing guide](testing.md#the-store-move-rehearsed) now rehearses the store's move alone.

The commands use `OLD=banlieue-system` and `NEW=mediatore-system`, and this filter, which
re-creates an object in another namespace with the same name, labels and data and none of
what belonged to the object it was:

```sh
OLD=banlieue-system NEW=mediatore-system
copied() {   # a kubectl JSON list on stdin, the copies for $1 on stdout
  jq --arg ns "$1" '.items[] |= (del(.metadata.ownerReferences, .metadata.uid,
      .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields,
      .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"], .status)
    | .metadata.namespace = $ns)' | jq '.items[]'
}
```

1. **Upgrade in place first**, in the old namespace, to the release whose policies fail
   closed and whose broker checks itself at start (v0.4.0 or later), with the old username
   still the one the policies name. On v0.4.0 that username is a literal in the three files
   under `deploy/base/admission/`; on a later base it is the parameter, and your overlay
   keeps the broker in `banlieue-system` with the patches of
   [the table above](#the-brokers-own-namespace) until step 7. From here no rename can leave
   the broker's entries unjudged.

2. **Create the namespace and copy what you created** in the old one: the STS key (the same
   key, so the `kid` and the JWKS do not change and no verifier notices), the sealing key
   with the local sealer (nothing with transit), the audience and registry Secrets, any CA
   bundle, and the config if your overlay does not generate it.

   ```sh
   kubectl apply -f deploy/base/namespace.yaml
   for s in mediatore-sts mediatore-sealing mediatore-audience-secrets mediatore-registry; do
     kubectl -n $OLD get secret $s --ignore-not-found -o json | jq '{items: [.]}' | copied $NEW | kubectl apply -f -
   done
   ```

3. **Where something outside this repository names the broker's username, add the new one
   beside the old.** There are three, and the move finds them by failing if you do not:
   - banlieue's claim subject policy: a second line under `brokers:` in the ConfigMap
     `banlieue-claim-subject-policy`, `system:serviceaccount:mediatore-system:mediatore`;
   - with the transit sealer, the OpenBao Kubernetes auth role
     ([the store](the-store.md)): `bound_service_account_namespaces=banlieue-system,mediatore-system`;
   - with Entra's keyless form ([the Entra path](the-entra-path.md)), a second federated
     credential whose subject is the new username.

   In each policy namespace and each namespace with audience credentials, add the new
   subject to the `RoleBinding` (`mediatore-policy-bundles`, `mediatore-audience-credentials`):

   ```sh
   kubectl -n <namespace> patch rolebinding mediatore-policy-bundles --type=json \
     -p '[{"op":"add","path":"/subjects/-","value":{"kind":"ServiceAccount","name":"mediatore","namespace":"mediatore-system"}}]'
   ```

4. **Let the claims end, or accept step 6. Scale the old broker to zero**, and wait for its
   pods to be gone. The outage starts here.

   ```sh
   kubectl -n $OLD scale deploy/mediatore --replicas=0
   kubectl -n $OLD wait --for=delete pod -l app.kubernetes.io/name=mediatore --timeout=120s
   ```

5. **Copy what must survive**: every `PolicyFloor` (the replay floor; without it an older
   signed bundle would be admitted again), every banned `SandboxNode` (a ban is a security
   record) and every `SubjectBlock` (a responder's block on a subject, on a release that has
   the kind). Unbanned nodes need no copy after a drain: an idle guest is refused once,
   restarts and registers again.

   ```sh
   kubectl -n $OLD get policyfloors -o json | copied $NEW | kubectl apply -f -
   kubectl -n $OLD get sandboxnodes -o json | jq '.items |= map(select(.spec.banned == true))' | copied $NEW | kubectl apply -f -
   kubectl -n $OLD get subjectblocks -o json | copied $NEW | kubectl apply -f -
   ```

6. **Only if claims were not drained**: copy their session and delegation Secrets, their
   stored output, and the `SandboxNode`s they are bound to (copying every node is simplest).

   ```sh
   kubectl -n $OLD get secrets -l mediatore.io/sandbox-uid -o json | copied $NEW | kubectl apply -f -
   kubectl -n $OLD get secrets -l mediatore.io/logs -o json | copied $NEW | kubectl apply -f -
   kubectl -n $OLD get sandboxnodes -o json | copied $NEW | kubectl apply -f -
   ```

   **The copies carry no `ownerReferences`, no `uid` and no `resourceVersion`**, which is
   what the filter removes. An owner reference cannot cross a namespace, and the garbage
   collector deletes an object whose owner it cannot find in the object's own namespace: a
   session copied with its owner reference is collected in the middle of a claim. The
   broker writes none for a sandbox outside its home, and release and the sweep remove the
   copies as they remove any other. A copied envelope opens because it is sealed to the
   sandbox's UID and its purpose and to nothing else: neither the namespace nor the
   Secret's name is in the binding, and the sandbox did not move.

7. **Apply the base in `mediatore-system`**, your overlay now setting `mediatore-system`
   (with the `unsetOnly` transformer of [the namespace section](#the-brokers-own-namespace))
   and none of step 1's patches: the `ServiceAccount`, the `Role`s and
   bindings, the `ClusterRoleBinding`'s subject, the `ClusterSPIFFEID`'s selector, the
   parameter's `broker` and the bindings' `paramRef.namespace` all move with it. If the
   apply says the `ClusterSPIFFEID` `mediatore` was denied by `mediatore-clusterspiffeid`, it
   was judged against the old parameter in the moment before the moved binding was enforced:
   apply again. Give the
   new `mediatore-sandbox` Service the address the old one had (release it from the old
   Service first), since the pool's members and the gateways' relay dial it; the user API
   keeps its host.

   ```sh
   kubectl -n $OLD delete service mediatore-sandbox     # frees the LoadBalancer address
   kubectl apply -k ~/.config/mediatore/core
   kubectl -n $NEW rollout status deploy/mediatore
   kubectl -n $NEW logs deploy/mediatore | grep -E 'store:|claim watcher running'
   # store: the Kubernetes API (ADR-0034) namespace="mediatore-system"
   ```

   The new broker starts only if its self-check passes, rebuilds its records from the
   `AgentSandbox` resources where they are, and opens the copied envelopes.

8. **Verify, then clean the old namespace.** A login, a claim, a token; for a copied claim,
   a token from its running workload. Then remove what the broker left in `banlieue-system`,
   the key Secrets last, and the old subject from the bindings of step 3.

   ```sh
   kubectl -n $OLD delete deployment/mediatore service/mediatore configmap/mediatore-config \
     rolebinding/mediatore-sessions rolebinding/mediatore-store rolebinding/mediatore-watcher-lease rolebinding/mediatore-admission-params \
     role/mediatore-sessions role/mediatore-store role/mediatore-watcher-lease role/mediatore-admission-params serviceaccount/mediatore \
     lease/mediatore-watcher configmap/mediatore-agentsandbox-subject-policy \
     networkpolicy/mediatore --ignore-not-found
   kubectl -n $OLD delete secrets -l mediatore.io/sandbox-uid
   kubectl -n $OLD delete secrets -l mediatore.io/logs
   kubectl -n $OLD delete sandboxnodes,policyfloors,subjectblocks --all
   kubectl -n $OLD delete secret mediatore-sts mediatore-sealing mediatore-audience-secrets mediatore-registry --ignore-not-found
   ```

   Leave banlieue's own objects alone: its controller, its Secrets and ConfigMaps (the claim
   subject policy among them), the pools and the gateways' objects stay where they are.

   From v0.6.4 `store.namespace` is required and may not be `banlieue-system`, so a broker
   whose store is still at home in banlieue's namespace does not start on it: make this move
   on the release the broker runs, before the upgrade. Either copy straight to
   `mediatore-store` in steps 5 and 6 and set `store.namespace: mediatore-store` in step 7,
   or land the store in `mediatore-system` with the broker (`store.namespace:
   mediatore-system` and `deploy/components/store-in-home` in the overlay) and move it with
   the next section, on that release or any later one.

## Moving the store to its own namespace

Before [ADR-0096](../adr/0096-the-stores-secrets-in-a-namespace-of-their-own.md) the store
kept its Secrets, `SandboxNode`s, `PolicyFloor`s and `SubjectBlock`s in the broker's home,
`mediatore-system`, beside the keys the broker mounts, and the `mediatore-sessions` Role,
which cannot be bounded by name, reached all of them. The base now ships `mediatore-store`
and puts the store's two Roles there.

From v0.6.4 `store.namespace` is required: a broker whose config does not set it refuses to
start. An install that keeps its store at home sets it to the home namespace,
`store.namespace: mediatore-system`, and adds `deploy/components/store-in-home` to the
overlay's `components:`, which keeps the two Roles at home. Without the component the base's
Roles are in `mediatore-store` and a broker whose store is still at home is refused every
Secret it reads or writes. The broker accepts that shape and logs at every start:

```text
WARN ... the store's Secrets share the broker's home with the Secrets it mounts ... The next release refuses to start in this shape (ADR-0096) namespace=mediatore-system keys=["sts.signing_key_file", ...]
```

A later release may refuse it (threat model R-118). The move can be made on any release,
including in the same change as the v0.6.4 upgrade: the new image goes in with the apply of step 4.
Or upgrade first, with `store.namespace: mediatore-system` and the component, and move later.

The move has one outage, between steps 2 and 4, as short as a restart: no token is issued and
no claim binds; running sandboxes keep their SVIDs and the tokens their proxies hold. Claims
need not drain: a session envelope is sealed to its sandbox's UID and its purpose, never to a
namespace, so a copy opens in the new one. The commands use the `copied` filter of
[the move above](#moving-a-running-broker-from-banlieue-system-to-mediatore-system), with
`BROKER=mediatore-system STORE=mediatore-store`.

1. **Create the store's namespace.**

   ```sh
   kubectl apply -f deploy/base/store-namespace.yaml
   ```

2. **Scale the broker to zero**, and wait for its pods to be gone. The outage starts here.

   ```sh
   kubectl -n $BROKER scale deploy/mediatore --replicas=0
   kubectl -n $BROKER wait --for=delete pod -l app.kubernetes.io/name=mediatore --timeout=120s
   ```

3. **Copy the store's objects**: the session and delegation Secrets, the stored output, every
   `SandboxNode` (a ban is a security record), every `PolicyFloor` (the replay floor) and
   every `SubjectBlock` (a responder's block on a subject; a block left behind is lifted by
   the move). The filter drops `ownerReferences`, `uid` and `resourceVersion`: an owner
   reference cannot cross a namespace, and the garbage collector would delete a copy that
   carried one.

   ```sh
   kubectl -n $BROKER get secrets -l mediatore.io/sandbox-uid -o json | copied $STORE | kubectl apply -f -
   kubectl -n $BROKER get secrets -l mediatore.io/logs -o json | copied $STORE | kubectl apply -f -
   kubectl -n $BROKER get sandboxnodes -o json | copied $STORE | kubectl apply -f -
   kubectl -n $BROKER get policyfloors -o json | copied $STORE | kubectl apply -f -
   kubectl -n $BROKER get subjectblocks -o json | copied $STORE | kubectl apply -f -
   ```

4. **Remove the two Roles at home, then apply the overlay and start the broker.** Set
   `store.namespace: mediatore-store` in the broker's config and take
   `deploy/components/store-in-home` out of the overlay. Delete the Roles first, while the
   broker is at zero: an overlay with a fixed replica count starts the broker during the
   apply, and a broker started while the Roles are still at home reads the keys there
   through the API, if only for a moment.

   ```sh
   kubectl -n $BROKER delete rolebinding/mediatore-sessions rolebinding/mediatore-store \
     role/mediatore-sessions role/mediatore-store
   kubectl auth can-i get secret/mediatore-sts -n $BROKER \
     --as=system:serviceaccount:mediatore-system:mediatore     # no
   kubectl apply -k <your overlay>
   kubectl -n $BROKER scale deploy/mediatore --replicas=<your replicas>
   kubectl -n $BROKER rollout status deploy/mediatore
   kubectl -n $BROKER logs deploy/mediatore | grep -E 'store:|claim watcher running'
   # store: the Kubernetes API (ADR-0034) namespace="mediatore-store" home=mediatore-system
   ```

   The warning is gone from the start-up log. If the broker logs `403` on a Secret, the
   store's Roles are not in the namespace `store.namespace` names. A responder Role
   (`deploy/responder`) whose namespace was set to the home moves to `mediatore-store` with
   its RoleBinding, and the responders stop passing `mediatore revoke --namespace`.

5. **Verify, then delete the copies left at home.** A login, a claim, a token; for a claim
   that was running, a token from its workload. Then:

   ```sh
   kubectl -n $BROKER delete secrets -l mediatore.io/sandbox-uid
   kubectl -n $BROKER delete secrets -l mediatore.io/logs
   kubectl -n $BROKER delete sandboxnodes,policyfloors,subjectblocks --all
   ```

   The keys (`mediatore-sts`, `mediatore-sealing`, `mediatore-traps-slice`, credential
   Secrets) stay in `mediatore-system`, mounted, and no Role the broker holds reaches them.

**Rolling back** before step 5: scale the broker to zero, copy the store's objects back to
`mediatore-system` with the commands of step 3 in the other direction (a claim that rotated
its session after step 4 has its newer envelope only in `mediatore-store`; the other
originals are still at home), set `store.namespace: mediatore-system` and put
`deploy/components/store-in-home` back in the overlay, apply it, and start the broker. It
warns at start again.

The rehearsal of this section is `make kind-rehearse-migration`
(`dev/kind/migration-rehearsal.sh`, [the testing guide](testing.md#the-store-move-rehearsed)).

## What the NetworkPolicy allows

The object itself is in `deploy/base` (`networkpolicy.yaml`), so the release's install
manifest carries it: ingress to the broker's pods is denied by default, with `8443` and
`8080` opened to placeholder peers (a documentation CIDR and a namespace name no cluster
has) that admit nothing. Until your overlay patches them with the sandbox segment's CIDR
and the ingress controller's namespace, as the example overlay's `networkpolicy.yaml`
does (listed under `patches`, not `resources`; it also adds the egress rules), an
enforcing CNI lets nobody reach the broker.

| Direction | Peer | Port | Why |
| --- | --- | --- | --- |
| ingress | the sandbox segment | 8443 | the guest and the egress proxy, over SPIFFE mTLS (TB-6); with the control relay in place ([step 7](#7-the-egress-gateways)) this row narrows to the gateways' `egress` addresses below, since no sandbox reaches the listener directly any more |
| ingress | the gateways' `egress` addresses | 8443 | a row to add (the example overlay does not carry it): the gateway's authorizer asking what a claim may reach, over SPIFFE mTLS with the gateway SVID (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)), and the control relay carrying the pool VMs' own node and claim sessions to the listener (more details [here](../adr/0027-control-plane-relay-on-the-egress-gateway.md)) |
| ingress | the ingress controller's namespace | 8080 | people and their tools, bearer over the ingress's TLS (TB-1) |
| ingress | the node CIDR | 8080 | the kubelet's readiness probe, where the CNI does not exempt it |
| egress | kube-dns | 53 | names |
| egress | the control-plane addresses | 6443 | the API server: sandboxes, claims, entries, the Lease (TB-2, TB-3) |
| egress | the issuer | 5556 or 443 | discovery, JWKS, the refresh before every issue (TB-5) |

The Workload API is a socket on the node and needs no rule. Nothing else is open: the
broker never reaches the internet unless the issuer or OpenBao is there, in which case
their addresses go in. More details [here](../adr/0007-broker-identity-and-spiffe-mtls.md).

### Restricting the broker's egress

The base restricts ingress only: every address the broker dials is one only your install
knows, and a wrong guess stops the broker from starting. The egress half is an opt-in
component, `deploy/components/broker-egress`, which an overlay takes and fills. It ships
one NetworkPolicy per destination: `mediatore-egress` selects the broker's pods for Egress
with no rule, so what nothing else admits is refused, and each of the others opens one
destination.

| Object | Port | What the broker dials there | Your value |
| --- | --- | --- | --- |
| `mediatore-egress-dns` | 53 UDP and TCP | the cluster DNS, before every name below | none for `k8s-app: kube-dns` in `kube-system`; patch it for another resolver |
| `mediatore-egress-apiserver` | 443, 6443 | the store, claims, entries, the Lease, bundles, the trap catalogue | the `kubernetes` Service's ClusterIP and the control-plane addresses (both: a CNI matches before or after the Service's translation) |
| `mediatore-egress-issuers` | 443 | each issuer's discovery, JWKS, refresh grant, Entra's On-Behalf-Of | each issuer's addresses, and those of the hosts its discovery document names; a selector for an issuer in the cluster |
| `mediatore-egress-openbao` | 8200 | transit (sealing, the Entra assertion key), KV for platform audiences | OpenBao's address and port; delete it under the local sealer with neither of the others |
| `mediatore-egress-spire` | 8081 | the agent's Workload API, when it is a `tcp://` address | that address and port; delete it for the base's socket, which is not a network path |
| `mediatore-egress-token-endpoints` | 443 | delegated audiences' `refresh.token_endpoint` | their addresses; delete it when no audience sets `refresh` |
| `mediatore-egress-telemetry` | 4318 | the OTLP collector (`telemetry.endpoint`) | its address and port; delete it when `telemetry` is unset |

Every per-install peer ships as a documentation address (RFC 5737) that admits nothing
real, so a destination you neither fill nor delete is closed. Fill one with a patch that
restates the whole rule (`egress` has no merge key), and drop one with `$patch: delete`:

```yaml
# kustomization.yaml
components:
  - ../../components/broker-egress
patches:
  - path: broker-egress.yaml
```

```yaml
# broker-egress.yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: mediatore-egress-openbao
spec:
  egress:
    - to:
        - ipBlock: { cidr: 203.0.113.20/32 }
      ports:
        - { port: 8200, protocol: TCP }
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: mediatore-egress-telemetry
$patch: delete
```

`deploy/overlays/reference-example/broker-egress.yaml` fills every row it needs.
NetworkPolicy matches addresses, not names: for an issuer on the internet, put its
published ranges in, or add your CNI's name-based policy beside these. After applying,
check that the broker still starts (`kubectl -n mediatore-system rollout status
deploy/mediatore`) and that a login and a claim go through: a destination left closed
shows in the broker's log as a connection to that address timing out. The homelab example keeps its egress
rules in its own `networkpolicy.yaml` instead. `make kind-broker` applies the component
with kind's values (`dev/kind/broker/broker-egress.yaml`) and probes it from inside the
broker's pod.

The two `8443` rows only hold if the client's source address reaches the pod intact, which
is why `deploy/base/service-sandbox.yaml` sets `externalTrafficPolicy: Local` on the
sandbox Service: with the default `Cluster`, a node that forwards to a broker pod on
another node masquerades the connection as itself and the policy refuses it. Under
`Local` the load balancer (MetalLB in the homelab) announces the address from the pod's
node, and the source stays what the segment sent. With the Kubernetes API as the store, nothing pins the pod to a
node, so this matters on the first reschedule.
