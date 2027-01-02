<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Testing tiers

mediatore is tested in four tiers. Each one proves something the tier below cannot,
and each one runs the same way locally and in CI (`.claude/rules/testing.md`,
`.claude/rules/github-workflows.md`). Nothing in any tier needs a real trust domain,
a real cluster address or a real credential in a tracked file.

| Tier | Command | What it proves | Where it runs |
| --- | --- | --- | --- |
| Unit | `make check` | Every crate's own contract, over fakes that validate like production | everywhere, every commit |
| Dev-mode loop | `make e2e` | The roles of the one binary agree on the wire contract as separate processes | everywhere, every PR |
| Session e2e | `make check` (`crates/mediatore/tests/e2e_session.rs`) | The session path (more details [here](../adr/0013-dex-session-delegation.md)) over real listeners against the fake issuer's real authorization-code and refresh grants: delegation, rotation, fresh groups, outage, revocation, the group gate at refresh, the per-claim limit; the CLI's PKCE login in `crates/mediatore-client` | everywhere, every commit |
| Live against SPIRE in kind | `make kind-e2e` | Kubernetes, the SPIRE Controller Manager and the admission policy behave as designed, as the broker's own ServiceAccount; the broker image runs on the CSI driver's socket and agent-issued SVIDs meet on the sandbox listener | CI on every PR, any laptop with a container runtime |
| TPM attestation in kind | `make kind-e2e-tpm` | A SPIRE agent on the image's own configuration attests with a vTPM through the pinned plugin on both sides, the EK trust bundle refuses what it should, the node entry lands under that agent; the agent starts from the OpenBao PKI root alone and the server's bundle is that root (more details [here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md)) | by hand, a Linux host with `sudo`, swtpm and the `tpm_vtpm_proxy` module (not GitHub's runners) |
| Live against a real cluster | `make live-admission-test` | The same, against a deployment you operate | by hand, before a release or after changing the deployment |
| Live proofs on the homelab | the claims below, by hand | The whole path on real hardware: TPM-attested pool members and gateway VMs, the broker on a real cluster, a workload in the jail reaching a real API through a gateway's Envoy with the credential the design says, and nothing else | by hand, recorded in [Live proofs on the homelab](#live-proofs-on-the-homelab-2026-11-08) |

## Unit: `make check`

`cargo fmt`, clippy with pedantic lints as errors, every test, `cargo deny`. The fakes
are deliberately as strict as the real thing: `MemoryEntries` refuses the same inputs
`KubeEntryManager` refuses, and `KubeEntryManager` itself is driven against a scripted
fake API server (`mediatore_testkit::mock_service`, copied from `tower-test` under
ADR-0090) whose every step asserts the request it received
(`crates/mediatore-spire/src/kube.rs`). A fake more permissive than production hides
bugs, so anything a live tier finds the fake got wrong is fixed in the fake in the
same change.

## Dev-mode loop: `make e2e`

`dev/demo.sh` and `crates/mediatore/tests/e2e_dev.rs` run the whole claim loop over
real HTTP listeners with the fake IdP from `mediatore-testkit`: login, claim, bind,
`/v1/me`, `/v1/token`, verify against the broker's own JWKS, release, cut-off. The peer
identity is a header (`dev_mode`), entries live in memory. Negative cases are part of it:
wrong audience, wrong SVID type, wrong subject, revoked claim. The demo builds the one
binary with the `mediatore/dev` cargo feature, which is the only build whose `guest` and
`token` roles have the header path at all.

`crates/mediatore/tests/e2e_mtls.rs` runs the same sandbox API over the production mTLS
listener (`crates/mediatore-tls`: the verifiers, the accept loop, the client configs) with
the testkit's `TestCa` minting SPIFFE-shaped SVIDs in place of a SPIRE agent. It proves
the handshake refuses what the mutual TLS design says it refuses, before any HTTP is parsed: no client
certificate, a foreign trust domain, the broker's own identity used as a client, an
expired SVID, a CA-shaped leaf, a server that is not `spiffe://<td>/mediatore`. It also
proves the dev header is ignored on an mTLS connection and refused outside `dev_mode`,
and that a rotated SVID is used by the next handshake. It is part of `make check`.

`crates/mediatore-tls/tests/handshake.rs` looks at the handshake itself: TLS 1.3,
X25519MLKEM768 and AES-256-GCM-SHA384 negotiated, a client offering only classical key
exchange refused, and a trust domain whose CA and SVIDs are ML-DSA-65 accepted by the same
verifiers. The unit test in `crates/mediatore-proto/src/tls.rs` pins the provider's group
order so the post-quantum hybrid stays the first key share every client offers.

## Live entries round trip

`crates/mediatore-spire/tests/live_kube.rs` is the test behind both live tiers. It is
`#[ignore]`d and fails loudly, never skips, when its fixture is missing:

| Variable | Meaning |
| --- | --- |
| `MEDIATORE_LIVE_KUBECONFIG` | kubeconfig for the cluster that runs the SPIRE Controller Manager |
| `MEDIATORE_LIVE_TRUST_DOMAIN` | the SPIRE server's trust domain; the test refuses to guess it |
| `MEDIATORE_LIVE_CLASS_NAME` | the controller manager's `className` (the hardened chart derives `<namespace>-<release>`) |
| `MEDIATORE_LIVE_IDENTITY` | `impersonate` (default): the kubeconfig is an admin and every request impersonates `system:serviceaccount:mediatore-system:mediatore`; `self`: the kubeconfig already is that ServiceAccount, for example one built around `kubectl -n mediatore-system create token mediatore` |

| `MEDIATORE_LIVE_ADMIN_KUBECONFIG` | a kubeconfig that may impersonate, for the test of another sender; defaults to `MEDIATORE_LIVE_KUBECONFIG` under `impersonate`, required under `self` (the test fails without it, it never skips) |

Either way, what is exercised is what production gets: the `ClusterRole` in
`deploy/base/rbac.yaml` and the `ValidatingAdmissionPolicy` in
`deploy/base/admission/clusterstaticentry-mediatore.yaml`, never the credential that
runs the test. The scenario, in order:

0. Run the broker's own self-check (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)) as the ServiceAccount: a dry run of an entry the policy must refuse,
   passing only on the policy's refusal, persisting nothing.
1. Declare the node entry for a fixture EK hash (no real TPM has that key) and observe
   the controller manager set it on the server. Declare it again: a 409 is tolerated.
2. Declare a claim entry for a fresh claim UID, observe it set, check its selector and
   `x509SVIDTTL`.
3. List under the `app.kubernetes.io/managed-by=mediatore` label and find both with
   their kinds and the claim UID.
4. Eleven refused shapes through admission: a name outside `mediatore-*`, a SPIFFE ID
   outside `/banlieue/`, a non-tpm parent, a node entry whose EK hash differs from its
   parent's, a non-unix selector, a claim entry with the wrong selector, no `className`,
   a 24 h TTL, and `admin`, `downstream` and `storeSVID` set true. Each must come back
   as a policy denial (403 for `reason: Forbidden`, 422 for `reason: Invalid`) with the
   policy's own message.
5. RBAC refuses `update` and `patch`: entries are replaced, never edited.
6. Retract both entries, retract once more (404 tolerated), confirm the list is clean.

Cleanup runs before the scenario and after it, whether it returned an error or panicked
in an assertion, so a failing run leaves nothing behind.

A second test in the same file, `another_account_is_refused_the_brokers_entries_and_fails_the_self_check`,
is the other half of the namespace move. It impersonates
`system:serviceaccount:banlieue-system:mediatore` (an account of the broker's name in
another namespace, where the broker ran before the move) with the group `system:masters`,
so RBAC lets everything through and admission alone answers: a dry run of a node entry in
exactly the permitted shape is refused by the policy's sender validation, and the
self-check run as that account fails with `NotTheBroker`.

### What the first live run found

`ClusterStaticEntry.status.set` is a transient, not a steady state. The controller
manager writes `set: true` on the reconcile pass that creates the server entry, and the
next pass, which that status write itself triggers, rewrites it to `false` about 20 ms
later because nothing was created or updated. A 500 ms poll never saw it, so every bind
timed out. `KubeEntryManager` now opens a watch before the create and succeeds on the
transition; the entry design records the measurement. That is the kind of thing the
live tiers exist for.

## Live against SPIRE in kind: `make kind-e2e`

`make kind-up` creates a one-node kind cluster (`dev/kind/cluster.yaml`), applies SPIRE
from `dev/kind/spire` (SPIRE's distribution, the same hardened charts and versions the
homelab runs, rendered once by `make kind-spire-render` into tracked manifests from
`dev/kind/spire/values.yaml`, release name `spire` in namespace `spire-server` so the
controller manager's class is `spire-server-spire`; no Helm release, kustomize only)
together with the TPM node attestor component `deploy/spire-tpm` (more details [here](../adr/0018-tpm-attestation-with-the-spiffe-plugin.md)) and the
x509pop one, `deploy/spire-x509pop`, whose
loading `make kind-spire` asserts from the server's log, applies the broker's own
namespace (`mediatore-system`, `deploy/base/namespace.yaml`, Pod Security `restricted`),
its ServiceAccount, RBAC and admission policies from `deploy/base`, and mints a one-hour
token for that ServiceAccount into `.kind/mediatore-sa.yaml` (`dev/kind/sa-kubeconfig.sh`;
the directory is git-ignored). `make kind-e2e` then runs every live suite with
`MEDIATORE_LIVE_IDENTITY=self`. `make kind-e2e-ci` is the CI shape: suites, cluster
state and logs on failure (`make kind-e2e-logs`), cluster deleted after.

The cluster has the shape the guides describe (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)): the broker in
`mediatore-system`, with the tiers' Dex, glauth and OpenBao beside it (all three run under
`restricted`), and the pools, claims and sandboxes of each tier in a namespace of its own
(`mediatore-e2e-*`). So every tier that binds a claim proves the Lease, the session Secrets,
the `SandboxNode`s and the `PolicyFloor`s in a home that is not where the sandboxes are.

Suites today:

| Target | Suite |
| --- | --- |
| `make kind-e2e-entries` | the live entries round trip above; then `dev/kind/clusterspiffeid-admission.sh`, server-side dry runs as an administrator against the `ClusterSPIFFEID` policy (more details [here](../adr/0075-a-clusterspiffeid-renders-none-of-the-identities-the-broker-trusts.md)): the chart's `ns/sa` template and the base's broker object admitted, the reserved paths, a template over a pod annotation, a templated first segment, `/mediatore` for another namespace and `/mediatore/x` refused, an excluded fixture name admitted |
| `make kind-e2e-mtls` | the broker image on the CSI socket, agent-issued client SVIDs over SPIFFE mTLS, below |
| `make kind-e2e-watcher` | the watcher Lease, a member's certificate becoming a node entry, a claim without a record binding nothing, below |
| `make kind-e2e-sandbox` | the `AgentSandbox` CRD and its subject policy (with `issuerPrefixes` set: an unlisted issuer and an unsound list refused; the broker's `mediatore.io/front-door` mark refused to anybody else and immutable; a listed broker's sandbox at an undeclared issuer `Failed` by the reconciler), a sandbox becoming an owned claim and a record on its own status, the claim bound end to end to a claim entry and the guest fetching the subject, a broker restart on the Kubernetes store with the sandbox staying `Ready`, deletion through the finalizer, the released sandbox held and then swept at resync; since the VM traps `status.tripwires` in both served versions and a tripped record failing its sandbox with `Tripped=True`, never claimed again; since the hold a held sandbox (`sb-held`) kept through its owner's delete and the sweep until its hold ends, below |
| `make kind-e2e-dex` | the real CLI logging in at a real Dex from inside the cluster and delegating the session, a refresh at Dex before every issue, the minted `groups` behind `dex:`, a two-namespace map admitting the Dex group in the namespace that lists Dex and refusing it in the one that lists the other issuer, the claim released when the user leaves the gated group in the directory and when the refresh token is deleted at Dex, below |
| `make kind-e2e-policy` | notaio installed from its release manifests and signing with the kind OpenBao, every bundle asserted to carry the v4 payload type and the policy's `subjects.groups`, its bundle admitted by the broker and recorded on each claim, the `PolicyConformant` verdicts and codes on four sandboxes, a newer bundle followed, the earlier one delivered again refused by the version floor before and after a broker restart, nothing refused on the bundle's account, below |
| `make kind-e2e-teams` | a team onboarded by one `SandboxNamespace` while the broker runs: the same person refused before the object and admitted after it, the `Ready` reasons, a signed policy in the team's namespace admitted without a restart, a mistake in a second team leaving the first alone, a write by the broker or an unlisted administrator refused, the group and then the object removed, and one broker pod throughout |
| `make kind-e2e-gateway` | the real egress proxy tunnelling a claim's requests through a real Envoy on the gateway SVID to its one destination and nothing else, the authorizer's cache through a broker outage, the cut-off on release, below |
| `make kind-e2e-gateway-policy` | the gateway tier under a notaio bundle: a direct egress entry refused under `policy.egress: shadow` and opened at the real Envoy under `enforce`, an entry with rules never served, below |
| `make kind-e2e-gateway-audience` | the gateway-policy tier, then notaio's audience bundles serving under `policy.audience_definitions.mode: bundles`: a team `SandboxAudience`'s Secret reaching the claim's destination through the real Envoy and rotated with no broker restart (the destination logs a fingerprint of the credential, never the value), a platform audience read from OpenBao KV, the team audience refused from another namespace; replaces `kind-e2e-gateway-policy` in `make kind-e2e`, below |
| `make kind-e2e-x509pop` | `mediatore gateway-entries` printing a gateway's three entries under the x509pop agent a placed VM attested as, admitted by the gateway entry policy (ADR-0105); OpenBao's `x509pop` mount signing a guest's CSR for a provider's ServiceAccount (Kubernetes auth, audience `openbao`, one signing per login), the provider's name in the leaf's one URI SAN, and refusing a ServiceAccount outside `banlieue-system`, one not named as a provider's, another audience, another provider's name, no SAN and a second signing; an agent attesting with `x509pop` on `image/spire/agent-x509pop.conf`, refused while the server's bundle lacks OpenBao's CA, for another CA's leaf with the right SAN and for OpenBao's leaf with no SAN, listed as `x509pop/<provider>/<machine UID>`; the node entry declared from the `Provider`'s class and name and the machine's subject for a pool in `watcher.x509pop_pools`, nothing for a listed machine without a subject; the guest registering with `--node-attestation x509pop` and only then announcing `GuestReady`; a fresh pod re-attesting as the same agent; a pool that is not listed still getting its `tpm` entry; `mediatore x509pop-bundle check` passing the server's bundle and refusing a loose CA; a sandbox's claim bound under the x509pop node, its entry parented to that agent; needs nothing of the host, so part of `make kind-e2e` and of CI, below |
| `make kind-e2e-tpm` | an agent attesting with a vTPM behind the kind node through the `tpm` plugin, on `image/spire/agent.conf`, refused under a CA that never signed its EK and listed under the EK's hash under the right one, the member's certificate becoming the node entry under that agent, the guest registering over the SVID it issues and only then announcing `GuestReady` (more details [here](../adr/0019-guestready-after-attestation-and-registration.md)), a fresh pod re-attesting as the same agent; since the trust anchor the agent's bundle is the OpenBao PKI root alone and the server's `bundle show` is asserted to be that root and nothing self-signed of its own; not part of `make kind-e2e` and not in CI (it needs `sudo`, swtpm and the kernel's vtpm proxy on the host), below |

### The store: the Kubernetes API, proven by every tier

Every kind tier runs the broker on the store it runs on in production, which is the cluster itself
(more details [here](../adr/0034-the-kubernetes-api-as-the-brokers-store.md)):
the claim record on the `AgentSandbox`'s status, the sealed session in a Secret the sandbox
owns, the attested nodes and the policy floors as `SandboxNode` and `PolicyFloor`
resources. There is no database to deploy and no store Secret; `kubectl get
agentsandboxes,sandboxnodes,policyfloors -A` in the cluster the tier left behind shows the
store. The sandbox tier is the one that proves it on purpose: with a sandbox `Ready`, the
broker is restarted and must come back finding the record, the entry id and the node on
the resources, with no second record and no second entry; after the deletion, the kind
config's zero retention and 15 s resync let the tier see the finalizer hold the sandbox
and the sweep release it. The dex tier parks a real session Secret and the broker claims
it; the policy tier moves a `PolicyFloor` and refuses a replay against it across a restart.
The conformance suite over the in-memory store runs in `make check`; the pure mappings
between records and resources (status, Secret, the two CRDs) have their units in
`crates/mediatore-claims/src/kubestore.rs`.

Every kind tier also runs the broker on the transit sealer (more details [here](../adr/0015-transit-sealer.md)). `make kind-openbao` (a dependency of
`make kind-broker`) mints a certificate for `mediatore-openbao.mediatore-system.svc`,
applies `dev/kind/openbao/openbao.yaml` (OpenBao 2.7.1, in-memory storage, TLS 1.3
only) and runs `dev/kind/openbao-setup.sh`, which initialises and unseals it, enables
transit with a derived key `mediatore`, configures the Kubernetes auth method against the
cluster, writes a policy allowing encrypt and decrypt on that key alone, and a role for
the broker's ServiceAccount with audience `openbao`. The broker overlay's config points
`store.sealing.transit` at it with the CA the target put in a ConfigMap; the base
Deployment's projected token is what the broker logs in with. The broker's startup
probe (a seal and unseal under a random binding, and a refusal under another) is what
every tier's `rollout status` waits on, and the Dex tier's sessions are sealed and
reopened there on every issue.

### The Dex path against a real Dex

`make kind-dex` (a dependency of `make kind-broker`) runs a Dex
(`dev/kind/dex/dex.yaml`, storage in its own CRDs) over TLS with a certificate the
target mints for `mediatore-dex.mediatore-system.svc`, and a glauth LDAP directory
behind it (`dev/kind/dex/glauth.yaml`, the users and groups in `dev/kind/dex/glauth.cfg`:
`octocat` in group `sandbox-users`, the service account Dex binds as). It also mints
the broker's STS signing key into a Secret. The broker overlay's config
names that Dex as a session issuer with `subject_claim: preferred_username`,
`subject_qualifier: federated_claims.connector_id` (the id is `ldap/octocat`, and `sub`
`dex:ldap/octocat`; the CLI asks Dex for `federated:id`), `required_group: sandbox-users` and `ca_file` pointing at the CA the target put in a
ConfigMap, so the broker verifies the issuer exactly as it would one on a private PKI.

`make kind-e2e-dex` (`dev/kind/dex-e2e.sh`) runs the user's side from a pod: the
test-only image (`dev/kind/Dockerfile.e2e`) holds the shipped binary and the testkit's
`dex-driver`, which spawns the real `mediatore login --no-browser --ca-file ...`, plays
the browser it would have opened (follows the authorization URL to Dex, posts the
password into Dex's form, lets Dex redirect to the CLI's loopback listener) and then
spawns the real `mediatore sandbox create`, so what runs against Dex is the CLI as
shipped. Then:

| Step | Expected |
| --- | --- |
| `cli-1` logs in and requests a sandbox | `logged in as octocat` in its log; the broker logs `session parked`; Dex holds exactly one refresh token |
| the claim is patched Bound with the fixture node's certificate (as in the sandbox tier) and a `ClusterSPIFFEID` points at the claim UID | the sandbox turns `Ready`; the guest fetches `octocat`'s subject |
| `token-1` runs `mediatore token` with the claim SVID | a token for `octocat`, `aud` `e2e-sts`, `claim_uid` the claim's; Dex's refresh token record shows `lastUsed` advanced: the issue refreshed first |
| `octocat` is taken out of `sandbox-users` in the directory (the ConfigMap rewritten, glauth restarted) and `token-2` asks again | `403 session_revoked`; the broker logs `upstream session refused; claim released`; the claim entry is gone. Dex re-read the group at refresh (its LDAP connector queries on every refresh) |
| the group restored, `cli-2` logs in again and requests a second sandbox; `token-3` issues | a token for the new claim |
| every refresh token is deleted at Dex (`kubectl delete refreshtokens.dex.coreos.com`) and `token-4` asks again | `403 session_revoked`, the claim released: Dex answered `invalid_grant` |

Dex, glauth and their passwords are fixtures of a throwaway cluster (`dev/kind/dex/`);
nothing in them is a deployment shape, and the Dex tier's namespace, entries and
directory change are undone when the script exits.

### Issuer profiles: Google and Auth0 against the fake

`crates/mediatore/tests/e2e_issuers.rs` runs the real CLI login code, the claim, the
refresh and the group gate against the fake issuer playing Google (`email` subject, no
groups, `access_type=offline`, the installed-app secret at the token endpoint) and
Auth0 (`email` subject, groups under a namespaced claim). The [issuers
guide](issuers.md) is the operator's side; GitHub stays behind Dex and is the kind tier
above.

### The Entra path: by hand, against a tenant

Entra does not run in kind. The Entra path (more details [here](../adr/0016-entra-on-behalf-of.md)) is proven in `make check` against
the fake issuer playing Entra (`crates/mediatore/tests/e2e_entra.rs`: the exchange at
claim creation, the refresh per audience, the refusals, the outage, the three credential
shapes, and `crates/mediatore-entra` for the assertion and the grants), and against a
real tenant by `crates/mediatore/tests/live_entra.rs`, an ignored test that takes the
issuer, client id, credential and a user's token from the environment and fails rather
than skips without them. [The Entra path](the-entra-path.md) has the command. Roadmap 04
closes when that run is green.

### The jail's ruleset: by hand, on the build host

The guest's nftables ruleset (more details [here](../adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md))
is rendered as text and pinned by unit tests in `crates/mediatore-guest/src/net.rs`.
Whether the installed `nft` accepts that text is a different question, and `nft -c` asks
the kernel even to check (it opens netlink, which wants `CAP_NET_ADMIN`), so that check
is an ignored test that takes the command from the environment and fails rather than
skips without it:

```sh
MEDIATORE_NFT='sudo /usr/sbin/nft' cargo test -p mediatore-guest net:: -- --include-ignored
```

Run it on the build host whenever `net.rs` changes; it hands `nft -c` both shapes, the
direct one and the gateway one, the table with a tripwire draw on it (the decoys, the `denied` sets and the metadata
redirect) and the cut a trip loads, ([more details here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md): the relay, the gateways and the proxy by address, no DNS). The gateway host's
own table (`image/gateway/nftables.conf.in`, [more details here](../adr/0027-control-plane-relay-on-the-egress-gateway.md)) is checked the same way, rendered from the examples:

```sh
./image/gateway/render image/gateway/nftables.conf.in /tmp/gw.conf image/gateway/env.example image/gateway/vm.env.example
sudo /usr/sbin/nft -c -f /tmp/gw.conf
```

The pool VM's own host table ([more details here](../adr/0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md), `image/host-table`) is pinned on any host by `make host-table-test` (the exact
render from a pool's files, names and missing inputs refused; a step of the image check in
CI) and checked by `nft -c` the same way on the build host, rendered from any four files of
the shapes the script documents:

```sh
make host-table-test
./image/host-table --render gateways registries env agent.conf | sudo /usr/sbin/nft -c -f -
```

The test pins two renders (more details [here](../adr/0068-the-cloud-platforms-host-addresses-root-alone-on-azure-the-metadata-service-for-nobody.md)): the table off Azure, byte for byte, and on
Azure, chosen by the DMI chassis asset tag, with IMDS dropped first and WireServer admitted to root and
`systemd-networkd`'s DHCP renewal alone. It points `CHASSIS_ASSET_TAG_FILE` at a file of its own for every
render, because a CI runner may itself be an Azure VM. To check the Azure render with `nft -c`, give it a tag
file holding `7783-7084-3265-9085-8269-3286-77`; the check resolves the user `systemd-network`, so run it where
that user exists (the built image: `podman run --rm --cap-add NET_ADMIN --entrypoint sh <image> -c '...'`).

The boot-time bundle fetch ([more details here](../adr/0037-the-pool-fetches-its-spire-bundle-at-boot-through-the-relay.md),
`image/spire-bundle-fetch`) is pinned the same way by `make bundle-fetch-test`, with a stub for
curl: the exact request to the gateway's bundle leg, the atomic write, a gateway given by name,
no `SPIRE_BUNDLE_CA` (curl never runs), a CA file that is missing or holds no certificate, and a reply
that is not a SPIFFE bundle refused. The live proof is a pool member's
boot: `journalctl -u spire-bundle-fetch` shows the write, the relay's access log the
`upstream=bundle` line.

The pull through the gateway ([more details here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md),
which removed the registry leg) is pinned in four places: `make host-table-test` (no registry set, a
registries file or `MEDIATORE_RELAY_REGISTRIES` refused, `host-quiet`'s units and its removal of the DHCP
catch-all), `make gateway-render-check` (three relay legs and no registry), the unit tests (`role: registry` and
its read-only rules, `registry_not_granted` at the front door and the reconciler, `pull_only` routes left out of
the jail's egress, the workload listener's `404 pull_only`, the guest's refusal of a claim with no route for its
registry and of the old variables, the pull's bounds) and `e2e_forward` (a pull through a stand-in gateway's
tunnel as the claim, the same route refused to the jail). The cost was measured on kind (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)). The live proof is a pool member pulling through a gateway: the gateway's tunnel line keyed by the claim SVID,
the guest's `workload image pulled` line with the digest, and the jail's request for the registry refused.

The kind tiers run the guest with `--dev-skip-setup` and load no ruleset; the live proof is
a libvirt member (roadmap 06).

### The jail's confinement: by hand, on the build host

What the workload may touch under Landlock (more details [here](../adr/0024-landlock-inside-the-jail.md))
is a plan pinned by unit tests in `crates/mediatore-guest/src/confine.rs` and `jail.rs` on
every platform. Whether the kernel enforces it is the question an ignored test answers by
running the real `mediatore jail-exec` around a probe: a write inside a granted directory
succeeds and one outside fails, a TCP connect to a granted port succeeds and to another
fails, a bind fails, and a run with no port is refused with exit 125. The same run proves
the seccomp layer (more details [here](../adr/0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md)):
`AF_VSOCK`, `AF_NETLINK` and `AF_PACKET` fail with `EAFNOSUPPORT`, a UDP or raw inet socket and
`io_uring_setup` fail with `EPERM`, a non-blocking inet stream socket and `AF_UNIX` work, and a
forked child keeps the filter. `add_key`, `request_key` and `keyctl` fail with `EPERM`, an x32
call fails with the filter's `EPERM` rather than the kernel's `ENOSYS`, and a connect to an
abstract unix socket outside the jail fails with `EPERM` (Landlock's scope, ABI V6). On a pool
member the same layer shows in the guest's journal as `seccomp_filters=3` (two off `x86_64`)
and `landlock_abi=V6` on the jail's `confinement applied; exec` line. The policy itself is pinned on every platform by
`crates/mediatore-guest/src/seccomp.rs`. It needs Linux with
Landlock (6.7 or later for the ports; Debian 13 is 6.12) and `python3`, and it fails
rather than skips anywhere else:

```sh
cargo test -p mediatore --test jail_exec_live -- --include-ignored
```

CI runs it with the others in `make jail-live-test` (below), which lists the changes that also
need it run on the build host. The kind tiers run the guest with `--dev-skip-setup` and start no jail.

### Tripwires: by hand, on the build host

The VM traps are proven in `make check` against fakes: the draw, the matcher, the proxy's refusals
(`crates/mediatore/tests/e2e_egress.rs`), containment against a fake `nft` and a broker that never answers
(`crates/mediatore-guest/src/trip.rs`), the route, the record and the summary (`crates/mediatore/tests/e2e_dev.rs`,
`crates/mediatore-api`). The classes beyond the sandbox are proven the same way (`crates/mediatore-api/src/classify.rs`, the
claim-scoped classes at both values in `e2e_dev.rs`, the gateway's probes over the real listener in `e2e_gateway.rs`). The naming of a probe's source from the machine
cache is proven the same way (`crates/mediatore-claims/src/machines.rs` against fake machines and claims, the lines and the
unchanged answers in `crates/mediatore-api/src/trip.rs` and `classify.rs`, end to end in `e2e_dev.rs` and `e2e_gateway.rs`);
no kind tier runs its watches with traps on, so they are not proven against a real API server. The hold is
proven the same way (the configuration's refusals in `crates/mediatore/src/config.rs`, `contained` in
`crates/mediatore-proto/src/trip.rs`, the decision, the deadline, `max_held`, the owner's delete and the node entry in
`crates/mediatore-claims/src/sandbox.rs`, the sweep in `kubestore.rs`, the teardown's choice in
`crates/mediatore-guest/src/supervise.rs`, end to end in `crates/mediatore/tests/e2e_sandbox.rs`), and so is the trap catalogue's
slice (`crates/mediatore-api/src/trapslice.rs`, the start refusals in `config.rs`, two claims over the real listener in
`e2e_dev.rs`) and the attribution of the executable (`crates/mediatore-guest/src/attrib.rs` against a fake `/proc` and a fake
socket diag, `trip.rs` for containment never waiting, the proto, the broker's audit line and fold, `e2e_dev.rs`).
What the kernel does is the question fourteen ignored tests in `crates/mediatore/tests/jail_exec_live.rs` answer, beside
`jail_exec_confines_what_it_was_told_and_refuses_otherwise` of the section above: a real
jail (`nsjail`, `jail-exec`, Landlock and seccomp) beside a claim's armed tripwire, with the real draw, the real ruleset
loaded by the real `nft` (the decoy ports redirected to the trap listener, the chaff ports counted), the real trap listener, the real cut and the
real kill. A process of the sandbox uid that
answers `armed` on the trap socket stands in for the proxy (the real one needs a claim SVID), and a recorder, or nothing,
for the broker.

They load a table and cut a uid off, so they refuse to run in the machine's own network or mount namespace: each test
asserts it is root **and** that its namespaces differ from pid 1's, or panics. Run them as root inside throwaway ones,
with a scratch directory on a mount of that namespace and `nsjail`, `nft`, `useradd` and `python3` on `PATH`:

```sh
cargo test -p mediatore --test jail_exec_live --no-run
sudo unshare --net --mount sh -c '
  mount -t tmpfs tmpfs /mnt &&
  MEDIATORE_LIVE_ROOT=/mnt PATH=<dir of nsjail>:/usr/sbin:/usr/bin \
    <the test binary> --ignored --test-threads=1 --nocapture --skip jail_exec_confines'
```

Each test makes a system user of its own (`sbt-` and eight random characters), loads only the guest's own table
(`inet mediatore_sandbox`, never `flush ruleset`) keyed on that user, kills only that user's processes, and removes the
user at the end; the two metadata tests add a dummy interface (`pool0`, `192.0.2.33/24`), a route to `169.254.169.254`
through it and the pool VM's host table (`inet mediatore_host`, rendered by `image/host-table` from a pool's files), all
inside the namespace, and remove them at the end. Check afterwards that no `sbt-` user is left
and that `nft list tables` on the host is unchanged.

| Test | Proves |
| --- | --- |
| `every_drawn_port_trips_from_the_jail` | each drawn decoy port, redirected to the trap listener, answers the jail as that decoy and is reported `would_trip`; root is refused |
| `nothing_is_open_under_off` | under `off`: the guest's three variables, an empty home, no decoy set, no listener, no socket |
| `after_a_trip_nothing_from_the_sandbox_uid_leaves_and_no_jail_process_remains` | the cut and the kill: `containment_ms`, every process of the uid gone, a new process of the uid reaches nothing and root still does; the teardown keeps the cut and the user |
| `containment_holds_with_the_broker_unreachable` | the cut and the kill with no broker; nothing waits on the report |
| `reading_the_bait_files_and_running_env_trips_nothing` | discovery is not use; no bait value in the redacted output; a file the workload wrote in its home persists |
| `a_closed_loopback_port_is_refused_by_landlock_and_trips_nothing` | a port Landlock does not admit fails in the syscall, so no `loopback_port` event, even with the class at `trip` |
| `the_jail_cannot_read_its_connect_ports_or_list_the_listeners` | the jail sees no command line with the `--connect-port` list, no `/proc/net` and no `ss` listing |
| `the_jail_cannot_list_the_decoys_through_its_own_proc_net` | no decoy port in any per-process table the jail can read (`/proc/self/net/tcp`, `/proc/1/net/tcp`, `/proc/thread-self/net/tcp` and their `tcp6`); the listeners listed are the trap listener and, when the image is pulled through the proxy, the proxy's pull listener, both of which Landlock refuses the jail; a direct connection to it is refused to the sandbox uid and to root; nothing is reported |
| `the_metadata_address_trips_from_the_jail_where_it_is_routed` | with the address routed out an interface that is not loopback and the pool VM's host table loaded, the `nat` redirect carries the jail's connect past the host table to the trap listener, which trips as `metadata`; another uid's connect is dropped and trips nothing; no interface carries the address (ADR-0069 decision 13, amended 2026-12-04) |
| `the_metadata_address_trips_beside_the_azure_host_table` | the same beside the Azure render, which drops `169.254.169.254` for every uid first |
| `a_connect_to_a_chaff_port_is_a_use_at_any_address` | under `shadow`, a connect from the jail to a chaff port (more details [here](../adr/0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)) on loopback, at `192.0.2.10` (routed through loopback in the namespace) and at `::1` is each reported `port`/`chaff` with source `drawn`, none as a `denied` class; root reaches a listener of its own on a chaff port and nothing is reported |
| `a_probe_of_a_chaff_port_ends_the_run_under_enforce` | under `enforce`, a probe of a chaff port at `192.0.2.10` is noted by the reader of the claim's table and ends the run: the cut, the kill and the report |
| `teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine` | the hold: after a trip under the hold the teardown kills every process of the uid and keeps the cut, and the claim's tmpfs stays mounted `ro,nosuid,nodev,noexec` with the file the workload wrote |
| `each_use_names_the_executable_that_took_the_bait` | attribution, under `shadow` with `traps.attribution`: each use of a drawn port names its executable from the kernel: `nc` of the image in the jail, a copy under `/work` (`writable`), a binary removed after its exec (`deleted`), a non-dumpable process, a client of the proxy's port (the `route` path through `peer_port`), `python3` of the sandbox uid outside the jail (`outside`, `jail: false`), and a connect-and-close (`gone`), each with the SHA-256 of the file where it finished in time |
| `attribution_never_moves_containment` | attribution, under `enforce`: the attribution runs beside the cut and the kill and names the executable before the kill; `containment_ms` with it stays within the figure without it (the test fails past 50 ms more) |
| `no_unix_socket_under_run_is_reachable_from_the_jail` | the VM's `/run` and `/var/run` are not in the jail: neither lists, and a listening unix socket under `/run`, open to every uid and reached by the same `nc -U` outside, is neither present nor reachable from the jail, nor is the SPIRE agent's socket path |

The run of 2026-11-27 on the merged tree (kernel 6.12, nftables 1.1.3, a debug build): 9 passed; `containment_ms=54`,
every process of the uid gone 242 ms after the verdict, 256 ms with the broker unreachable. An earlier run of the same
day showed the eighth test's reading too narrow: the jail could list every decoy listener in its own
`/proc/self/net/tcp`, which the ninth test now pins and the redirect to one trap listener closed. The run of 2026-11-28 with the chaff (same kernel and nftables, a debug build): 11 passed; a chaff probe under `enforce`
cut in 43 and 61 ms in two runs, every process of the uid gone 263 and 272 ms after the reader's verdict, which comes up to
250 ms after the SYN. The runs of 2026-11-28 with the hold (more details [here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)) and the attribution (more details [here](../adr/0081-a-trip-names-the-executable-that-took-the-bait.md)), a debug build: 12
of 12 with the hold's test, then all 14 together, twice; under `enforce`, `bash` named before the kill in each round, and
`containment_ms` median 50 without and 45 with attribution over three rounds each (single rounds 29 to 68 ms either
way, the build host's noise); `python3` outside the jail named but with no `sha256`, its 7 MB not hashed within the
500 ms by a debug build. Not shown live: a `denied` or chaff use attributed (the throwaway namespace has no route out to
drop) and `anonymous`. That is a namespace, not a VM: the guest binary
end to end as root, the real proxy over the socket, a pool VM beside its host table and Azure are not proven by it.

The run of 2026-12-04 (kernel 6.12, a debug build) after a live run on the homelab found the metadata decoy drawn and
never tripped: with the address routed through `lo`, as the test had it, the redirect worked, and routed out a real
interface beside the host table it did not. The output hook's devices are fixed before the `nat` chain redirects, so
the host table's `oif "lo"` missed the redirected SYN and dropped it. Both metadata tests failed on the table as it was
and pass with the added line (`ip daddr 127.0.0.1 ct status dnat accept`).

The host tables' counters (more details [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)) were proven the same way, by hand in fresh network namespaces on the build host:
both tables load, each class's counter moves for its case and not for honest traffic, a full set fails closed, and the
gateway's reader under its unit's exact `[Service]` lines holds `CAP_NET_ADMIN` alone, opens netlink alone and writes
nowhere but its directory. On every platform, `make host-table-test` and `make gateway-render-check`
(`image/gateway/table-test.sh`) pin both renders and require every verdict unchanged.

### The jail's kernel controls, all at once: `make jail-live-test`

`make jail-live-test` (`scripts/jail-live-test.sh`) runs every ignored test of the three sections above in one go:
all of `jail_exec_live.rs`, then the ignored tests of `mediatore-guest`'s `net::`, `sandboxfs::` and `supervise::`, as
root inside throwaway network and mount namespaces, a fresh pair for each `jail_exec_live.rs` test so no socket or
table an earlier test left is in the next one's view (`sudo unshare --net --mount`, loopback up, a tmpfs for
`MEDIATORE_LIVE_ROOT`, `MEDIATORE_NFT` and `MEDIATORE_SUDO` set for root). It builds nsjail from the commit
`image/Dockerfile` pins (`NSJAIL_COMMIT`) unless `NSJAIL` names one, so the jail under test is the source the sandbox
image carries. It needs Linux with Landlock, `sudo`, `nft`, `useradd`, `ip`, `nc` (with `-U`) and `python3`, and
nsjail's build dependencies; a missing one fails the run.

The E2E workflow runs it on every pull request and every push to `main` (the `jail-live` job, on a GitHub-hosted
runner's kernel). Run it on the build host as well, and state the result in the pull request, when a change touches:

- `crates/mediatore-guest/src/` `jail.rs`, `confine.rs`, `seccomp.rs`, `net.rs`, `sandboxfs.rs` or `supervise.rs`;
- `image/Dockerfile`'s nsjail pin (`NSJAIL_COMMIT`, `NSJAIL_BUILD_IMG`) or `image/sysctl/`;
- the `nono` or `seccompiler` dependency, a bump included.

```sh
make jail-live-test                 # or NSJAIL=/path/to/nsjail make jail-live-test
```

### The egress proxy: in `make check`

The egress proxy (more details [here](../adr/0025-phantom-token-egress-proxy.md)) is proven front to
back in `make check`, with no socket and no jail: `crates/mediatore/tests/e2e_egress.rs`
runs the fake issuer, the dev-mode broker, a TLS upstream from the test kit
(`mediatore_testkit::TlsUpstream`, a fresh CA per test) that records what reaches it, and
the real `Proxy` in between, with a token source that is a client of the dev header path
(the Workload API is the one thing faked). It drives the proxy as the jailed workload
would: plain HTTP on loopback, the host as the first path segment, the phantom in
`Authorization`. The upstream is on the test kit's own CA, which the audience names as its
`ca_file` and the route carries, so the proxy runs through its production constructor and
the private-PKI path is the one proven. The upstream receives an STS token it verifies
against the broker's JWKS in place of the phantom; a second request reuses it (one fetch
for two calls); a request with no header is forwarded bare; a foreign bearer is `401`, a
request outside the audience's rules `403`, a host outside the routes `404`, none of them
reaching the upstream; a released claim gets `502`, not a bare forward; and the same
upstream with the CA stripped from the route is `502` with nothing reaching it, since the
Mozilla roots did not sign it. The policy itself (`judge`, the
route lookup, the rule glob) is unit-tested in `crates/mediatore-guest/src/egress.rs` and
`crates/mediatore-proto/src/lib.rs`, and the ruleset's two new lines in `net.rs`.

### The gateway's authorizer: in `make check`

The authorizer (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)),
`mediatore gateway`, is proven against the broker in `make check`, with no
Envoy and no VM: `crates/mediatore/tests/e2e_gateway.rs` runs the fake issuer, the broker's
sandbox listener over the production mTLS listener under the testkit's `TestCa`, the real
`Authorizer` with its broker client presenting the authorizer's own SVID
(`spiffe://<td>/gateway/authorizer/gateway-02`, its gateway's own) from that CA, and the check
service Envoy would call, on loopback. A stand-in for Envoy sends Envoy's own `Check` call
over gRPC with what Envoy fills in from the downstream connection (the peer's SPIFFE ID as
the principal, the method, the authority). What is proven: a bound claim reaches each
`host:port` of its audiences' egress and nothing else; a foreign method, a malformed
authority, the node that holds the claim, a check with no principal and a claim the broker
never saw are refused with their codes; a released claim still answers from the cache
within the fresh bound and is cut off by the broker's `404` after it; an authorizer whose
broker is down denies from the first check; one presenting a node SVID is refused by the
route and denies; one presenting an identity under the gateway path cannot complete the
handshake and denies. The cache's own bounds (fresh, stale, the claim's deadline, the size,
one ask per claim at a time) are unit tests in `crates/mediatore-gateway/src/lib.rs` over
a scripted source.

### The forwarder: in `make check`

The sandbox leg of the gateway (more details [here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md)),
the dialer inside the egress proxy that
the control relay made of
`mediatore forward`, is proven with no Envoy in `crates/mediatore/tests/e2e_forward.rs`:
the dev-mode broker with `gateways` in its config, the same TLS upstream as the proxy's
suite, and `mediatore_testkit::StandInGateway`, a mutual-TLS listener on the production
sandbox-leg configuration (`TlsConfigs`) presenting whatever SVID the test gives it from
the testkit CA, admitting claim identities only, answering `CONNECT` from a fixed allowlist
and relaying the tunnel. The proxy is built through its production constructor with the
routes and the gateways from `GET /v1/me` and a forwarder presenting the claim SVID. What
is proven: six requests reach the upstream with the STS token through a list whose first
gateway is down and whose second presents a valid SVID that is not the gateway's, every
tunnel recorded at the live gateway from the claim's SPIFFE ID to the upstream's
`host:port` and none at the rogue; a gateway refusing the tunnel is `502 gateway_refused`
with nothing reaching the upstream and no second gateway asked; two dead gateways are
`502 gateway_unreachable`; a forwarder holding the node's SVID gets no tunnel from a live
gateway while the claim's does. The walk itself (the start position, the wrap-around,
failover on a failure and not on a refusal, the one pass, the `CONNECT` line and the
answer's parsing) is unit-tested over a scripted attempt in
`crates/mediatore-guest/src/forward.rs`.

### The egress gateway: in `make kind-e2e`

`make kind-e2e-gateway` runs the gateway's data plane against a real Envoy and a real SPIRE:
`dev/kind/gateway` is a pod standing in for a gateway VM, Envoy from its official image
(pinned by digest, the digest the gateway image copies the binary from) on the bootstrap
the image carries (`image/gateway/envoy/gateway.yaml.in` rendered with
`dev/kind/gateway/envoy.env`; `make gateway-render-check` fails on drift and runs before
the tier) beside `mediatore gateway`, each holding an identity of its own from the agent
through the CSI volume (more details [here](../adr/0053-the-gateways-authorizer-has-an-identity-of-its-own.md)): Envoy's
container `spiffe://<td>/gateway` and the authorizer's `spiffe://<td>/gateway/authorizer`, from
two `ClusterSPIFFEID` fixtures told apart by container name, and a destination
behind it (the testkit's `gateway-probe` in its serve mode, over TLS on a certificate
`make kind-gateway` mints with `tls-fixture`, since the proxy speaks HTTPS to every
upstream). `dev/kind/gateway-e2e.sh` binds a sandbox as the sandbox tier does, so the
broker has a live claim whose allowlist is that one destination, then runs pods shaped
like a sandbox VM: the real `mediatore egress-proxy` as a native sidecar with the claim's
SVID through a fixture entry, the routes (the destination with the fixture CA as the
audience's, and two more the gateway will refuse), the gateway list and a phantom from a
ConfigMap, and beside it a workload with no socket and no route of its own,
`gateway-probe via-proxy`, asking the proxy as the jail does. Proven, as the workload sees
it: its request reaches the destination through the proxy's tunnel with the STS token
swapped in (`200`, the proxy's log naming the gateway and the credential), another host
and another port are `502 gateway_refused` with `not_allowed` in the proxy's log, a proxy
holding a node SVID is refused by Envoy's validator at the handshake and the workload sees
`502 gateway_unreachable`, with the broker scaled to zero the cached allowlist stands in
until the stale bound and then the outage is a refusal with `broker_unreachable`, a
deleted sandbox is cut off with `claim_gone` once its answer is stale, and Envoy's access
log, the authorizer's decisions, the proxy's forwards and the destination's requests agree
on who reached what. The tier also shows that the authorizer's log names its
own ID, that a client holding the listeners' identity is refused by the broker in the
handshake, and, by server-side dry runs that create nothing, what the gateway entries'
admission policy does: the listeners' two shapes and the authorizer's are admitted, and
swapped selectors, two selectors, another path under `/gateway`, `admin`, a long TTL, DNS
names and either gateway ID as the broker's ServiceAccount are refused. Every proxy the tier starts must also log `address families restricted to unix and inet
(seccomp, all threads)`, the line it writes once its seccomp family filter is loaded and proven
(`seccomp::restrict_families`); a proxy without it fails the tier. The tier's gateway is a
pod: it has no `unix:user` selector, no host table and no systemd unit, so the output chain
and the entries of a gateway VM are not what it proves. Nor are the probes: with no host table and no probes
directory the authorizer reports none, silently, and the tier asserts nothing about the broker's request span; both
are proven in process only (`e2e_gateway.rs`, `crates/mediatore-api`). The checks are listed in the script; a
mismatch names the authority, the status and what was expected.

`make kind-e2e-gateway-audience` (more details [here](../adr/0055-audiences-from-signed-sandboxaudience-bundles.md)) runs all of that and then the audience stage: notaio's
platform audience namespace is set, a team `SandboxAudience` defines `e2e-egress` in the claim's
namespace (a `secret` backend, a Secret there, the `deploy/audience-credentials` Role naming it) and a
platform one reads OpenBao KV (`openbao-setup.sh` grants the broker `read` on `audiences/data/platform/*`
and nothing else), and the broker is restarted once into `bundles` with `audiences[]` removed. The
probe's tunnel then reaches the destination with the team Secret (the destination logs
`credential_sha256=` and the first 16 hex digits, never the value); the Secret is rotated and the
next tunnel carries the new one with the broker pod and its restart count unchanged; a sandbox in the
second namespace naming the team audience is `Failed` with `audience e2e-egress is not configured` and
no claim; and neither credential appears in the broker's log. Since notaio v0.9.1 a third
audience, `e2e-registry` in the first namespace with `role: registry`, is asserted signed under
`audience-bundle/v2` (the API ones under `v1`) and admitted with `role=registry`;
no policy in the tier grants it, so its pull-only routes are proven over real listeners
(`a_signed_registry_audience_is_granted_pulled_from_and_kept_from_the_workload`,
`crates/mediatore/tests/e2e_dev.rs`), not in kind. The kind notaio is v0.18.0 (v0.17.0 and v0.15.0 until 2026-12-29, v0.14.0 until 2026-12-06, v0.13.0 until 2026-12-06, v0.12.0 until 2026-12-05, v0.10.0 until 2026-12-04), which signs every bundle Ed25519 and ML-DSA-65 with the `notaio-mldsa` transit key `dev/kind/notaio-install.sh` creates, and
signs and reads bundle schema v4 only and refuses to start with `NOTAIO_BUNDLE_SCHEMA` set to
anything else, so the tier sets nothing (v0.9.2: the tier once per schema, then `kind-e2e-policy`
for v3 and `kind-e2e-policy-v4`, green on 2026-11-30; v0.9.1: both green on 2026-11-28, as on v0.9.0 the same day;
on v0.8.0 and its rc.1 on 2026-11-23; on v0.7.0 and its rc.2 on 2026-11-21; rc.1, the first with
`SandboxAudience`, on 2026-11-20). The tier compares the floor's version and content digest with the published bundle's (since 2026-12-29). Since v0.8.0-rc.1 `make kind-e2e-policy` also writes the older
bundle back into the policy's own object for the floor to refuse (`Downgrade`), and puts a valid
copy under another name for the subject check to refuse (`WrongSubject`), its deletion dropping
nothing from the cache.

`make kind-e2e-gateway-policy` is the same run under a policy (more details [here](../adr/0030-policy-egress-enforced-at-the-gateway.md)): notaio (from
`make kind-notaio`) publishes the bundle of a policy whose direct `egress[]` names the
destination's second port and a host with rules, the broker's configuration gains a `policy`
section trusting notaio's key with `egress: shadow`, and the sandbox names the policy. Under
shadow the second port is refused at the gateway as in the plain run, the broker logs what
enforce would add and the sandbox reports P006; the script then switches the broker to
`enforce`, waits for P007 (the host with rules, never served) in place of P006, and a probe
reaches the second port through a tunnel the authorizer allowed from the broker's answer,
while the host with rules, another host and the audience endpoint behave as before. The
broker's configuration is restored to the overlay's at the end, for the tiers after it.

### The sandbox filesystem and the pull: by hand, on the build host

The tmpfs the guest mounts per claim and the image pull (more details [here](../adr/0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)) are unit-tested
as far as a test can go without root or the network: the mount arguments and the layout
are pinned, and the pull runs against a fake registry in `mediatore-testkit`
(`crates/mediatore-testkit/src/registry.rs`), layers built in the test, hostile ones
included. Two ignored tests go the rest of the way and fail rather than skip without
their variable: the tmpfs mounted for real and its options read back from the kernel,
and an image pulled from a real registry:

```sh
MEDIATORE_SUDO=sudo cargo test -p mediatore-guest sandboxfs:: -- --include-ignored
MEDIATORE_PULL_IMAGE=docker.io/library/busybox:1.37 cargo test -p mediatore-guest image:: -- --include-ignored
```

Run them on the build host whenever `sandboxfs.rs` or `image.rs` changes.

### The gateway's per-boot disk key: `make gateway-ephemeral-test`, as root on the build host

`image/gateway/ephemeral-persistent` ([ADR-0105](../adr/0105-gateways-attest-with-x509pop-and-keep-no-identity-on-disk.md)
decision 4) runs in a gateway's initramfs, so nothing in CI boots it. `make
gateway-ephemeral-test` (`image/gateway/ephemeral-persistent-test.sh`) runs it on loop
devices instead: a GPT disk laid out as a Kairos install leaves it (an OEM, a state and a
persistent partition, each with its filesystem label), and the script run as boots. It needs
root (loop devices, dm-crypt), `cryptsetup`, `sfdisk`, `mkfs.ext4` and `od`, so it runs by hand on
the build host and fails loudly without them:

```sh
sudo make gateway-ephemeral-test
```

| Step | What must happen |
| --- | --- |
| before boot 1 | the fixture's `COS_PERSISTENT` has backup superblocks (its label appears more than once on the raw partition), or the next row would prove nothing |
| boot 1 | `COS_PERSISTENT` marked and replaced: a new `COS_PERSISTENT` filesystem (the label immucore mounts read-write) on a plain dm-crypt mapping, `aes-xts-plain64` with a 512-bit key, past the mark; the layout's `VOLUMES` names that label; the raw partition no longer carries a filesystem label, nor the install's label anywhere (its backup superblocks overwritten); no all-zero 4 KiB block past the mark (every block written through the mapping); a canary written through the mapping is not on the raw partition |
| boot 2 | the partition found by its mark, under a new key, with an empty filesystem: boot 1's file is gone; the OEM and state partitions byte for byte unchanged |
| no candidate partition | refused: no `VOLUMES` and no state paths left bound to the disk, `/usr/local` on tmpfs in the layout, `tmpfs <reason>` recorded, no mapping opened |
| two marked partitions (a cloned disk beside the first) | refused, naming both |
| a disk whose third partition is neither marked nor `COS_PERSISTENT` | refused; that partition not written |
| a first boot that stopped before its mark (the head cleared, no mark) | refused; that partition not written |

Every boot runs the script with nothing on `PATH` but the tools its `# initramfs-tools:`
line names, and `make gateway-image-check` proves the image's `/boot/initrd` carries each:
the Kairos initramfs is not a full system (it has no `head`), and a script that called one
it lacks failed closed at every boot of a real gateway while this test passed.

What it does not do: a Kairos boot. That immucore reads the rewritten layout and mounts
the mapping read-write at `/usr/local` (it mounts a `VOLUMES` source read-write only when
it names `COS_PERSISTENT`), and that the deployment layer's `rootfs.after` step runs from
`/oem`, were shown on a booted gateway on 2026-12-19, and the first boot's write of the
whole partition on a scratch gateway VM on 2026-12-20 (ADR-0105, Proven).

### The VM images: built and checked in CI, booted by the live runs

The sandbox VM image (more details [here](../adr/0023-sandbox-vm-image-kairos-derivative.md)) is a
Kairos derivative that CI builds on every pull request and checks with `image/check.sh`:
the binaries at the paths the units and `agent.conf` name, the plugin's checksum, the
packages, the `spire` user, the four units enabled, the x509pop node-cert units
installed and not enabled with the no-vTPM pool's example layer beside them (a
cloud-config `kairos-agent validate` accepts, its `agent.conf` one `spire-agent validate`
accepts and naming the `x509pop` attestor, its drop-in the image's own, the guest told
`MEDIATORE_NODE_ATTESTATION=x509pop`), the host table script rendering
from a pool's files and refusing a name with the agent and the guest requiring its unit (more details [here](../adr/0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md)), the sysctl that raises Yama's `ptrace_scope`, no `sshd` and no other listener,
the distribution's `nftables` unit masked, no private key. The same on the build host:

```sh
make dist && make guest-image BINARY_FROM=host CONTAINER_CLI=podman && make guest-image-check CONTAINER_CLI=podman
```

The egress gateway image ([more details here](../adr/0028-egress-gateway-envoy-with-spiffe-identity.md), `image/gateway/`) is built and checked the same way, `image/gateway/check.sh`:
Envoy at the pinned version and running, the authorizer, the agent and the plugin, the
render script and the templates, the example env files filling every template and the
three rendered bootstraps (data plane, relay, inject) accepted by `envoy --mode validate`,
no admin block, the relay's bootstrap with no TLS and no SDS, the four service users none
of them in the TPM group, the six units enabled and pointing where the image put things
and the inject Envoy's installed but not enabled, the agent's unit the
gateway's own (requiring the gateway's host table, never the pool's, which a gateway does
not have), the sandbox interface rendered as a `10-` networkd file that sorts before the
base's DHCP catch-all, all three Envoys unprivileged with no capability and a read-only root,
the relay kept out of `/run/spire`, both requiring the table and the interface first,
forwarding off, the table default-drop with the per-source cap, no `sshd`, the
distribution's `nftables` unit masked, no private key. The last two unit checks are what
the first gateway boot found missing (2026-11-05).

```sh
make dist && make gateway-image BINARY_FROM=host CONTAINER_CLI=podman && make gateway-image-check CONTAINER_CLI=podman
```

Nothing here boots either image: the install, the sealed partition, the EK export and a
claim on a real member, and the three gateways with a pool VM behind them, are roadmap
06's live item, run by hand on 2026-10-31 (the sandbox image) and 2026-11-05 (both, behind
the gateways). Each run found defects the checks had not, and each defect became a check
(threat model R-15).

### Broker and client pods over SPIFFE mTLS

`make kind-broker` builds the one musl binary on the host (`make dist`), packages it
with the shipped `Dockerfile` (`BINARY_FROM=host`: the same runtime stage over the
host-built binary), loads that image into the cluster with `kind load` (the node and
workload pods run the same image with the `guest` and `token` subcommands), and
applies `dev/kind/broker`: a kustomize overlay of `deploy/base` as shipped, with the
Traefik route removed, one replica and the image tag changed. The Deployment's CSI
inline volume, ServiceAccount, `ClusterSPIFFEID`, RBAC and admission policy are the
production manifests. The rollout succeeds only once the broker has its SVID: the
listeners answer nothing before `broker_identity` returns.

`dev/kind/mtls-e2e.sh` then applies `dev/kind/mtls/clients.yaml`: a namespace, four
`ClusterSPIFFEID` fixtures an admin creates (nothing goes through mediatore's own entry
path), four pods that get their SVIDs from the real agent through the same CSI
volume and run the shipped binary's `guest` and `token` roles against `mediatore-sandbox` (the same server image):

| Pod | SVID the agent issues | Expected |
| --- | --- | --- |
| `claim` | `spiffe://<td>/banlieue/claim/<fixture uid>` | `mediatore token` gets `403 unknown claim`: the handshake completed and the listener derived that UID from the certificate |
| `node` | `spiffe://<td>/banlieue/node/<fixture EK hash>` | `mediatore guest` logs `node registered`: `POST /v1/nodes` accepted because the peer ID matches the EK hash it claims |
| `intruder` | `spiffe://<td>/intruder` | refused in the handshake, no HTTP answer; the broker logs `peer authenticated but not authorized here` |
| `impersonator` | `spiffe://<td>/mediatore` | the same: the broker's own identity is not a client identity, even when a real agent issued it |
| `lookalike` | none | a pod with the broker's label, a ServiceAccount named `mediatore` and a container named `mediatore`, in the tier's namespace: the `ClusterSPIFFEID` in `deploy/base` selects `mediatore-system`, so the SPIRE server holds no entry that selects this pod's UID (it holds one for the `claim` pod, read the same way), the `ClusterSPIFFEID`'s status counts one namespace, and the pod is still waiting on the Workload API, with no answer from the listener, after the four others have finished (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)) |

The script also reads the broker's log: the claim connection negotiated X25519MLKEM768
and AES-256-GCM-SHA384, the node connected, both refusals were logged by the authorizer.

The key exchange of the legs that are not ours (roadmap 19, register row K-4) is probed with
`dev/kind/kx-probe.sh`: `kx_refuses_classical` (openssl offering classical groups only must
fail), `kx_accepts_hybrid` (openssl offering X25519MLKEM768 alone must succeed) and
`kx_broker_negotiated` (the broker's `tls.group` line for a server says X25519MLKEM768). This
tier probes the SPIRE server refusing a classical-only client and accepting the hybrid, and the
API server accepting the hybrid. The agent and the server both run
`experimental { require_pq_kem = true }` (`dev/kind/spire/values.yaml`), so the agent attested
only over an ML-KEM group, and the server's agent and server API listener (8081) takes ML-KEM
groups alone: SPIRE 1.15.4 and later apply the setting there (spiffe/spire#7167; kind pins
1.15.5), where 1.15.3 read it and never passed it on.
`make kind-e2e-dex` asserts the broker negotiated X25519MLKEM768 with Dex and with OpenBao and
that both, pinned to the hybrid in `dev/kind/dex/dex.yaml` and `dev/kind/openbao/openbao.yaml`,
refuse a classical-only client. The hybrid-accept probe needs OpenSSL 3.5 or later: CI's runners
have 3.0 and set `MEDIATORE_KIND_OPENSSL_NO_MLKEM=1` (`.github/workflows/e2e.yaml`), which prints
`NOT PROVEN` for those probes instead of failing; the build host proves them.

### Claim watcher against banlieue's CRDs

`make kind-banlieue-crds` renders `VirtualMachine` and `VirtualMachineClaim` from the
pinned `banlieue-api` (`cargo run -p mediatore-testkit --bin banlieue-crds`, a `v1/List`
of the CRDs the watcher was compiled against, post-processed by banlieue's own
`crdgen_support::prepared`) and applies them with kubectl's client-side validation off,
because a nullable enum in the schema carries a `null` that only the API server's
structural validation accepts; `make kind-e2e-watcher`
then restarts the broker so its controllers start against existing CRDs and runs
`dev/kind/watcher-e2e.sh`. No banlieue controller runs: the script patches the statuses
banlieue would have written. It proves, as the broker ServiceAccount against the real
admission policy:

| Step | Expected |
| --- | --- |
| the broker pod holds `Lease` `mediatore-watcher` and logs `claim watcher running` | one leader, elected through the namespaced Role in `deploy/base/rbac.yaml` |
| `member-1` (label `banlieue.io/pool`) gets the fixture endorsement certificate patched into `status.tpmEndorsementCertificates` | `ClusterStaticEntry` `mediatore-node-<hash>` appears with `spiffe://<td>/banlieue/node/<hash>`; the broker logs `node entry declared` |
| `member-2` never publishes a certificate | no entry |
| `claim-orphan`, labelled `app.kubernetes.io/managed-by=mediatore`, patched to `Bound` with the same certificate, while the broker has no record for its UID | no claim entry, the claim is not deleted |

The certificate is `mediatore_testkit::ek::RSA_EK_PEM` (`cargo run -p mediatore-testkit
--bin ek-fixture`), a throwaway self-signed key whose hash the guest, the attestor and
the unit tests agree on. The watcher's own logic (bind by EK, the 60 s resolution
timeout, release on every phase, the resync) is unit-tested in
`crates/mediatore-claims/src/watch.rs` over the in-memory store and entries, and the
Lease verdicts in `crates/mediatore-claims/src/lease.rs`.
### AgentSandbox: from request to Ready and back

`make kind-e2e-sandbox` needs both sets of CRDs: banlieue's from the pin (above) and
mediatore's own `agentsandboxes.mediatore.io` from `deploy/base/crds/`, which
`make crds` renders from `crates/mediatore-claims/src/sandbox.rs` and the broker overlay
applies with the subject admission policy
(`deploy/base/admission/agentsandbox-subject.yaml`). The overlay's config names a
placeholder issuer and audience so the reconciler has something to accept, and lists
`e2e-broker` in the policy's `brokers` so the exemption can be exercised. The broker is
restarted so its controllers start against existing CRDs, then
`dev/kind/sandbox-e2e.sh` runs, as the admin and as the broker ServiceAccount
(`.kind/mediatore-sa.yaml`):

| Step | Expected |
| --- | --- |
| a `node` pod runs `mediatore guest` with the fixture EK hash and a `ClusterSPIFFEID` for `spiffe://<td>/banlieue/node/<hash>` | `node registered` over its agent-issued SVID: the broker now knows the node the bind will resolve to |
| the admin creates an `AgentSandbox` naming `octocat`; an impersonated stranger does the same | both denied at admission with `spec.subject.id is ...`: the default is caller-equals-subject |
| the admin names itself; `e2e-broker` (listed) names `octocat`; the broker ServiceAccount names `octocat` | all three admitted: the two exemptions of the sandbox CRD, and the ordinary case |
| `kubectl patch` of `spec.ttlSeconds` on the existing sandbox | denied: `spec is immutable` |
| the reconciler sees `sb-e2e` | a finalizer `mediatore.io/sandbox`; a `VirtualMachineClaim` `sb-e2e` with a controller `ownerReference` to the sandbox, the managed-by label and the sandbox's `subject`, `poolRef` and `ttlSeconds`; the broker logs `record created` with the claim's UID; status `Pending` with `claimUid` |
| the claim is patched `Bound` with the fixture certificate and a `virtualMachineRef` | `ClusterStaticEntry` `mediatore-claim-<uid>` appears; the sandbox's status mirrors the member and `expiresAt`, `entrySet` and `ready` turn true; the `node` pod logs `subject fetched` for `octocat` and that claim UID (`GET /v1/me` over the node SVID) |
| the broker ServiceAccount creates `sb-bad` with audience `nope` | status `Failed`, reason `audience nope is not configured`, no claim |
| the broker ServiceAccount creates `sb-trip`; `status.tripwires` is written through `v1alpha1` and read back through `v1beta1`; an entry with an effect the schema lacks is patched; `status.record.tripped` is written as the API writes it (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)) | the entry read back whole; the bad effect refused by the schema's enum; the sandbox `Failed`, reason `tripped: credential`, exactly one `Tripped=True` with reason `credential`, the record revoked with `tripped` kept, `status.tripwires` kept, its claim deleted, the broker's `sandbox tripped` line; no second claim ever, and the sandbox swept at the retention with its audit line |
| the broker ServiceAccount creates `sb-held`; once its claim and record exist, a `status.quarantine` `{since, until}` (`until` 75 s ahead, `MEDIATORE_KIND_HOLD_SECS`) and a contained `tripped` are written through `v1alpha1` as the reconciler and the API write them (more details [here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)); a hold whose `since` is not a date-time is patched; then the owner deletes the sandbox | the hold read back whole through `v1beta1`; the bad `since` refused by the schema; the sandbox `Failed`, reason `tripped: port`, one `Tripped=True` and one `Quarantined=True` with reason `Held`, the record released while the claim stays; after the delete it stays `Terminating`, not swept at the resync, its claim kept; at `until` the claim is deleted (never before), the broker logs `quarantine ended`, and the sandbox goes. No banlieue binds a claim in kind, so no deadline exists and the reconciler's own decision to hold is not exercised: the step proves what it does with a hold, the schema and the sweep |
| `kubectl delete agentsandbox sb-e2e` | the claim entry is retracted, the claim deleted, the sandbox gone, the broker logs `sandbox released`; no claim entry remains |

No banlieue controller runs, so the bind is the script's patch; everything else (the
policy, the owner reference, the record, the entry through the entries admission policy,
the guest's subject fetch, the finalizer) is the production path. The reconciler's own
logic is unit-tested in `crates/mediatore-claims/src/sandbox.rs` over the in-memory store,
entries and a fake API that refuses what the API server refuses; the user API's front door
(`POST/GET/DELETE /v1/claims` creating, reading and deleting the resource) in
`crates/mediatore/tests/e2e_sandbox.rs` over `mediatore_testkit::MemorySandboxes`.

The trip step writes `status.tripwires` and `tripped` by hand, under the broker ServiceAccount's name (the status
admission policy admits no one else, and that account's RBAC has `patch` on the subresource but not the `get` that
`kubectl patch` makes first, so the script adds the admin's group). It proves the CRD's schema in both served versions
and the reconciler's handling of a tripped record against a real API server. It does not prove `POST /v1/me/trip`, the
classifier or the broker's own status write: no kind tier runs a broker with traps on.

What this tier proves and the hermetic suite cannot: the `ClusterSPIFFEID` in
`deploy/base` renders to `spiffe://<td>/mediatore` for the broker pod; the CSI inline
volume delivers the Workload API under PSS `restricted`; SVIDs the `k8s` workload
attestor issued chain to the bundle the broker got from the same agent.

What kind cannot do, and the real-cluster tier covers: real VMs and jails, banlieue's
claim controller binding a real member, the guest reading the EK from its own TPM
(`tpm2-tools` are the VM image's, not the broker image's), and the broker's
`LoadBalancer` exposure. TPM node attestation itself it can do, below. In every other
tier the parent agent `spiffe://<td>/spire/agent/tpm/<ek>` never exists: the server
accepts entries for a parent that has not attested, which is exactly the order a node
entry is declared in.

### notaio's bundles in shadow

`make kind-e2e-policy` (`dev/kind/policy-e2e.sh`) is policy bundles end to end. `make kind-notaio`
(`dev/kind/notaio-install.sh`) first installs notaio the way its install guide says an
operator should: the CRDs and the controller manifests of the pinned release, downloaded
from GitHub and checked against the SHA-256 values the Makefile pins (from the release's
own `checksums.sha256`, which is sigstore-signed; verify it with `cosign verify-blob` by
hand after a bump), the image pinned by digest inside, the two site-specific edits
applied (where OpenBao is, for the controller and its NetworkPolicy), and the signer set
up in the kind OpenBao as notaio's own setup does: a non-exportable Ed25519 transit key,
a policy that allows signing with it and nothing else, a Kubernetes auth role for
notaio's ServiceAccount. The public key comes out of OpenBao as `notaio:v1` and goes into
the broker's `policy` section for the run; the overlay's configuration is restored after.

The tier then applies notaio's bundle Role and the broker's read Role
(`deploy/policy-bundles`) in the e2e namespace, a `SandboxPolicy` with its
`ExposureCeiling` (notaio's example, the `internal-git` audience the kind configuration
mirrors exactly), waits for the signed bundle ConfigMap, and checks the broker admitted
it. Four sandboxes are created as the broker ServiceAccount: one conformant (`True`),
one asking for an audience the bundle does not list (`False`, `P001`), one without a
`policyRef` (`P010`), one naming a policy with no bundle (`P011`); each gets its claim
and stays `Pending`, which is the point of shadow mode. The policy is then changed, the
newer bundle is admitted and every verdict names it; the earlier envelope is delivered
again under another ConfigMap name and refused as a downgrade, its deletion leaves the
cache alone, and after a broker restart on the Kubernetes store the same replay is refused
again, because the floor came back from the store.

Every broker configuration the tier writes sets `policy.eligibility: shadow`
([more details here](../adr/0066-eligibility-by-group-from-the-signed-bundle.md), built in shadow only),
and the tier asserts one eligibility line per sandbox, read by the sandbox's name: `not_judged`
with `reason="no_groups"` for the two naming the policy, `no_policy_ref` and `policy_not_resolved`
for the other two, never `eligible` or `not_eligible` (each sandbox is created through the
Kubernetes API, whose creator's groups the broker never holds), and every claim created. It also
asserts that `deploy/notaio` in `notaio-system` carries no `NOTAIO_BUNDLE_SCHEMA`, and that every
bundle it reads carries `application/vnd.firestoned.sandboxpolicy.bundle.v4+json` and the
policy's `subjects.groups`, so it cannot pass on another schema. Up to the notaio v0.9.x pins it
ran once per schema, `make kind-e2e-policy-v4` being the v4 run. The judged
verdicts (`eligible`, `not_eligible`) need a requester through `POST /v1/claims` with groups, which
this tier has none of: they are proven over real listeners in `crates/mediatore/tests/e2e_dev.rs`.

### TPM attestation with a vTPM behind the node

`make kind-e2e-tpm` (`dev/kind/tpm-e2e.sh`) runs the attestation path a pool VM takes (more details [here](../adr/0018-tpm-attestation-with-the-spiffe-plugin.md)), with a vTPM in
place of libvirt's, and, with a trust anchor that outlives the server's CA
(more details [here](../adr/0031-a-trust-anchor-that-outlives-the-servers-ca.md)), with the trust
bundle a layer would carry: the OpenBao PKI root `make kind-openbao` read from the `spire`
mount (`.kind/openbao/upstream-root.pem`), not the server's `bundle show`, which the
script asserts to be that root and nothing else before the agent starts. Every kind tier
runs the server under that upstream authority (`make kind-spire` depends on
`make kind-openbao` for it and copies OpenBao's CA into the server's namespace first). `make kind-vtpm` (`dev/kind/vtpm.sh`) starts swtpm behind the
kernel's vtpm proxy (`tpm_vtpm_proxy`), which makes it a character device on the host,
`/dev/tpmrmN`; the EK certificate is signed by a throwaway swtpm local CA the script
creates under `.kind/vtpm`, the way `swtpm_setup` does on a hypervisor, never the host's
own CA. `make kind-create` mounts that device into the node as `/dev/tpmrm0`, so the
vTPM must be up before the cluster exists (`make kind-delete` first; the target refuses
a node without the device). A rerun starts from `make kind-delete` too: the server keeps
the agent a previous run attested, and the first refusal step would find it listed. The server runs `deploy/spire-tpm` as in every tier. A
Deployment then plays the pool member: an init container copies the agent plugin out of
its pinned image, the SPIRE agent runs `image/spire/agent.conf` with its two placeholders
replaced and the trust bundle `spire-server bundle show` exported (the command the
deploying guide gives for the VM image), privileged for the device, and beside it the
guest runs as root on the pinned binary path, over the agent's socket, in the pod's one
PID namespace (the `unix` workload attestor reads its `/proc` entry, as on a VM):

| Step | Expected |
| --- | --- |
| ConfigMap `spire-tpm-ek-cas` replaced with a CA that never signed this EK, the server restarted, the agent started | the agent is refused (`could not verify cert`); `spire-server agent list` has no `tpm` agent |
| the ConfigMap replaced with the vTPM's local CA (its issuing certificate), the server restarted, the agent started again | `Node attestation was successful`; the server lists exactly one `tpm` agent, `spiffe://<td>/spire/agent/tpm/<hash>`, where the hash is what `vtpm.sh` computed from the EK certificate (sha256 of the DER `SubjectPublicKeyInfo`): the plugin's hash and mediatore's agree |
| `VirtualMachine` `member-1` patched with both EK certificates, as a vTPM carries them | `ClusterStaticEntry` `mediatore-node-<hash>` with `parentID` the attested agent; the guest logs `SVID from the Workload API` for `spiffe://<td>/banlieue/node/<hash>` and `node registered`: the entry reached the agent that attested |
| the same guest log, read for order (more details [here](../adr/0019-guestready-after-attestation-and-registration.md)) | `GuestReady announced` with `file=announced` appears after `node registered`, never before: the pool hears a member only once it is attested and registered. In the pod the marker file is the one channel (a tmpfs at `/run/banlieue`, as a VM's `/run` is; without it the guest logs the write failing on the read-only root and stays out of the pool, which is decision 5 observed); the unit tests in `crates/mediatore-guest/src/ready.rs` pin the three payloads |
| the Deployment restarted (a new pod, empty agent state: a VM that lost its disk) | the new agent re-attests as the same ID (the plugin answers `CanReattest`), the server still lists one `tpm` agent, the new guest registers again and announces again, no clone reported |

What it found the first time it ran: the certificate that signs a vTPM's EK is the local
CA's issuing certificate (`issuercert.pem`, `CN=swtpm-localca`), not the root
(`swtpm-localca-rootca-cert.pem`), and the plugin verifies the EK against the files in
`ca_path` as trust anchors with no intermediates, so a bundle holding the root alone
refuses every VM. The deploying guide and `deploy/spire-tpm/ek-cas.yaml` collect
`issuercert.pem`.

The tier is not in `make kind-e2e` and not in CI: it needs `sudo`, `swtpm`,
`swtpm_setup` and the `tpm_vtpm_proxy` module on the host. A laptop with Docker Desktop
has none of that, and the Azure kernels of GitHub-hosted runners do not ship the module
(not even in `linux-modules-extra`, checked 2026-10-24). Debian's and Ubuntu's generic
kernels have it; the build host runs it by hand before a change to the attestation path
merges (`make kind-e2e-ci KIND_E2E_SUITES=kind-e2e-tpm` is the CI shape, cluster deleted
after). `make kind-vtpm` says so and stops when the module is missing.

### x509pop attestation for a guest with no vTPM

`make kind-e2e-x509pop` (`dev/kind/x509pop-e2e.sh`) runs the path a pool guest without a
vTPM takes (more details [here](../adr/0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md)
and [here](../adr/0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md)),
against the same server and OpenBao as every tier: `make kind-spire` applies
`deploy/spire-x509pop` beside the TPM component and asserts `Plugin loaded ...
plugin_name=x509pop` from the server's log, and `make kind-openbao`
(`dev/kind/openbao-setup.sh`) adds the `x509pop` PKI mount (an EC P-256 root with a path
length of zero, written to `.kind/openbao/x509pop-node-ca.pem`), the role `node`, the policy
`x509pop-provider` and the Kubernetes auth role `x509pop-provider`. The component's
ConfigMap ships a placeholder that is no certificate, and a server whose x509pop bundle holds
none does not start, so `dev/kind/spire` replaces it with a throwaway CA whose key was
deleted when it was made (`x509pop-node-ca-patch.yaml`); the tier puts OpenBao's in for the
run.

There is no vsock in a pod, so the provider's relay is not in this tier: the script is the
provider. It creates a ServiceAccount named as banlieue names a provider's
(`banlieue-system/banlieue-provider-cloud-hypervisor-kind-host`), asks the API server for a
token of audience `openbao` for it, logs in to OpenBao and has the guest's CSR (EC P-256,
made with `openssl` under `.kind/x509pop`, asking for a subject and a SAN of its own that
OpenBao must ignore) signed with the machine UID drawn for the run as the common name. The
keys stay in the state directory and are deleted when the script ends; the leaf and its key
go into a Secret of the tier's namespace, standing in for the files `mediatore node-cert`
writes under `/run/spire/x509pop`. A Deployment plays the member: the SPIRE agent on
`image/spire/agent-x509pop.conf` (its two placeholders replaced, the trust bundle the
OpenBao root as in the TPM tier), root with `CAP_SYS_PTRACE` alone and no device, and beside
it the guest with `--node-attestation x509pop`, reading the certificate and never the key.
The broker runs the overlay's configuration plus `watcher.x509pop_pools:
["mediatore-e2e-x509pop/x509pop"]` for the run, and the overlay's is restored after. No
banlieue controller runs: the script creates the `Provider`s and patches the machines'
statuses. Nothing prints a key, a token or a certificate body.

| Step | Expected |
| --- | --- |
| the broker's ServiceAccount, asked with `kubectl auth can-i` | `list` on `providers.banlieue.io`, and none of `get`, `watch`, `create`, `update`, `patch`, `delete` |
| logins with a token of a ServiceAccount in `kube-system`, of one in `banlieue-system` not named `banlieue-provider-*`, and of the provider's for the API server's audience | each refused by OpenBao's Kubernetes auth |
| the provider's login, then a request for another provider's name, a request with no SAN, a good request, and a second signing on the same login | the first two refused; the third signed: one URI SAN, `x509pop://<td>/provider/banlieue-provider-cloud-hypervisor-kind-host`, the CN the machine UID and not the CSR's, no `CA:TRUE`, no `keyCertSign`; the fourth refused (one use) |
| a leaf with no SAN obtained with the root token; a CA outside the bundle and a leaf it signs with the right SAN; a CA with no path length | made for the refusals below |
| ConfigMap `spire-x509pop-node-ca` replaced with the stranger CA, the server restarted, the agent started | the server logs `nodeattestor(x509pop): certificate verification failed` and the agent never `Node attestation was successful`; its ID is not in `spire-server agent list` |
| `mediatore x509pop-bundle check` run in a pod on the server's own ConfigMap, then on OpenBao's CA beside the loose one | the server's bundle passes, `ok: 1 node CA(s), ...`; the other pod ends `Failed`, naming `loose-ca` and `path length constraint must be 0` (the command an operator runs before applying the ConfigMap) |
| OpenBao's CA in the bundle, an agent whose leaf is the stranger CA's with the right SAN | refused the same way: the SAN is not the trust |
| an agent whose leaf is OpenBao's with no SAN | the server logs `invalid agent path suffix`; not listed: the trust is not the name |
| the member's agent started, its leaf OpenBao's | `Node attestation was successful`; the server lists `spiffe://<td>/spire/agent/x509pop/banlieue-provider-cloud-hypervisor-kind-host/<machine UID>` once, the ID the script computed before the pod existed: the server's `agent_path_template` and mediatore agree; the agent's key manager is the memory one |
| a `Provider` `kind-host` of class `cloud-hypervisor`; `VirtualMachine` `member-1` in the listed pool patched with `status.scheduled.providerName` and `status.attestationSubject` | `ClusterStaticEntry` `mediatore-node-<key>` with `spiffeID` `spiffe://<td>/banlieue/node/<key>` and `parentID` the attested agent, where `<key>` is the SHA-256 of the agent ID as the script computes it with `openssl dgst` (ADR-0049 decision 7) |
| `member-nosubject`, listed, with an EK certificate and no subject | no entry after two resyncs, and no entry with a `tpm` parent (no fallback to the EK, ADR-0049 decision 9) |
| the guest's log | `SVID from the Workload API` for `spiffe://<td>/banlieue/node/<key>`, `node registered`, then `GuestReady announced` with `file=announced`, in that order (more details [here](../adr/0019-guestready-after-attestation-and-registration.md)); one `SandboxNode` whose `nodeId` is the x509pop agent ID, and none carrying a `tpm` ID made from that key |
| the Deployment restarted (a new pod, empty agent state, the same key and certificate) | the new agent re-attests as the same ID, listed once; the new guest registers and announces again, no clone reported |
| `elsewhere-1` in pool `e2e`, which is not listed, with the same subject, the same Provider and the fixture EK certificate | `mediatore-node-<EK hash>` under `spiffe://<td>/spire/agent/tpm/<EK hash>`, as in the watcher tier; still exactly one `x509pop` entry: the TPM path is untouched |
| an `AgentSandbox` `sb-x509pop` created as the broker's ServiceAccount for the listed pool; its claim patched `Bound` with `virtualMachineRef` `member-1`, the subject and, as banlieue would mirror it, the EK certificate too | `ClusterStaticEntry` `mediatore-claim-<claim UID>` whose `parentID` is the x509pop agent, never a `tpm` one (the EK counts for nothing in a listed pool); the sandbox `Bound`, entry set, `Ready`; the guest logs `subject fetched` with the claim's UID over its node SVID; the entry retracted when the sandbox is deleted |
| `mediatore gateway-entries --name gateway-01 --vm <ns>/member-1`, the host's `dist/mediatore` with the admin kubeconfig, `member-1` standing in for a placed gateway VM ([ADR-0105](../adr/0105-gateways-attest-with-x509pop-and-keep-no-identity-on-disk.md) decision 2); the output applied with `--dry-run=server`; the same entries under another trust domain's parent; a VM that does not exist | three entries, each parented to the agent ID `member-1`'s agent attested as, admitted by the gateway entry policy; the foreign parent refused; no entries for the missing VM |

What the tier does not do: the vsock exchange with the provider and banlieue's code for it,
`mediatore revoke provider` (its unit tests), a renewal, an
expired certificate, a workload run under the bound claim (the claim is bound and fetched by
the guest, no more), a registration conflict (`409 node_identity_conflict`, in `make check`:
`crates/mediatore/tests/e2e_dev.rs`), a Provider moved to another class and the collection's
hold (the watcher's unit tests), and a booted
image, whose `image/cloud-config-deployment-x509pop.example.yaml` is checked for shape
only (`image/check.sh`).

It needs no vTPM, no `sudo` and no kernel module, only `openssl` and `jq` beside what the
other tiers use, so unlike the TPM tier it is part of `make kind-e2e` and of CI's core
shard. A rerun needs no `make kind-delete`: the machine UID is new at each run, so the
agent a previous run attested is another ID.

Pins live at the top of the `Makefile`: kind, the node image by digest (same
Kubernetes minor as the homelab), the versions of SPIRE's distribution, the placeholder
trust domain `sandbox.test`. Dependabot does not see them; bump them when the homelab
moves, and after a SPIRE bump run `make kind-spire-render` and read the diff of
`dev/kind/spire`: the rendered manifests are what the tier applies, never edited by
hand, the `server.conf` patch generated from the three components' fragments.

Runtimes: kind needs Docker or rootless Podman (`KIND_EXPERIMENTAL_PROVIDER=podman`
and `CONTAINER_CLI=podman` for the image builds) and `kubectl` (`helm` and `jq` only
for `make kind-spire-render`, which CI never runs); the images need
the `x86_64-unknown-linux-musl` target and a musl C compiler (`musl-tools`) for
`aws-lc-rs`. `make kind-install` fetches the pinned kind CLI, checksum verified, into
`KIND_BIN_DIR` (default `/usr/local/bin`).

### The store move, rehearsed

`make kind-rehearse-migration` (`dev/kind/migration-rehearsal.sh`) is the procedure for moving
the store to its own namespace (more details [here](../adr/0096-the-stores-secrets-in-a-namespace-of-their-own.md))
run by the copy path, with the commands
[the deploying guide](deploying.md#moving-the-store-to-its-own-namespace) gives. It is not part
of `make kind-e2e`: run it when that procedure changes, and replace the transcript below.

It starts from `make kind-broker` and puts the broker in the shape of an install that keeps its
store at home on v0.6.4: `dev/kind/store-in-home` (the store's Roles in `mediatore-system`, no
`mediatore-store` Namespace) with `store.namespace: mediatore-system` set in the config. It
checks the start-up warning and that the broker's token reads the STS key through the API in
that shape, then runs the first half of the Dex tier (a login at Dex, a claim, the session
delegated and sealed with the OpenBao transit key, the claim bound, a first token). It makes a
`PolicyFloor`, a banned `SandboxNode` and a `SubjectBlock` at home as fixtures, since the Dex
tier reads no bundle, bans nobody and blocks nobody, and then performs the guide's five steps:
the namespace, the broker to zero, the copies without owner references, the Roles at home
removed before the base is applied and the broker started, and the copies at home deleted
once the second half of the Dex tier has run. That half proves the claim bound before the move
issues a token from the session copied into `mediatore-store` (Dex's record of the refresh
token shows the use), and goes on to the tier's two revocations and a second login and claim.
The three fixtures are found unchanged in `mediatore-store` after it, then removed. Dex,
glauth and OpenBao stay in `mediatore-system` throughout. No banlieue controller runs and the
pool is a fixture, as in the Dex tier.

Until v0.6.4 the rehearsal first moved the broker itself from `banlieue-system` to
`mediatore-system` (ADR-0056 decision 7) under an overlay `dev/kind/migration`, with the store
at home in `banlieue-system`. v0.6.4 refuses that shape, so that half was retired; the last
version that rehearsed it, and its transcript of 2026-11-27, are in the git history before
v0.6.4.

The run of 2026-12-27 (UTC) on the build host (kind, Kubernetes 1.36.4, the transit sealer), as
the script printed it, the terminal's colours and blank lines removed:

```text
$ make kind-rehearse-migration
./dev/kind/migration-rehearsal.sh .kind/kubeconfig sandbox.test .kind/ek.pem .kind/ek.hash .kind
== before: an install that keeps its store at home (dev/kind/store-in-home, store.namespace: mediatore-system)
2026-12-27T01:10:02.334725Z  INFO mediatore: store: the Kubernetes API (ADR-0034) namespace="mediatore-system" home=mediatore-system retention_secs=0
warned at start: the store shares mediatore-system with a mounted Secret, and the broker can read secret/mediatore-sts through the API (ADR-0096)
== broker: running, with the Dex issuer pinned to the CA kind-dex minted
broker mediatore-7f5bbf85f5-6hqj2, Dex and glauth up
== fixtures: a namespace, the directory as shipped, and a node registering the fixture EK over mTLS
node 72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8 registered
== login and claim: the real CLI, from a pod, at the real Dex (PKCE, loopback redirect), the session delegated
sandbox sandbox-6e686765 created for octocat; one refresh token at Dex, delegated and parked
claim d53f1d91-6209-411a-8284-3d32fd6d9591 bound; sandbox-6e686765 Ready; the claim SVID assigned to the workload pods
== issue: the workload's claim SVID becomes an STS token, after a refresh at Dex
groups ["dex:users","dex:sandbox-users"], each behind dex: (ADR-0073)
token for octocat, aud e2e-sts, claim d53f1d91-6209-411a-8284-3d32fd6d9591; Dex refresh token used at 2026-12-27T01:10:52.757729843Z (was 2026-12-27T01:10:45.179554435Z)
== key exchange (roadmap 19, K-2 and K-4): the broker to Dex and to OpenBao over X25519MLKEM768, both refusing a classical-only client
broker to Dex: the broker negotiated X25519MLKEM768 with mediatore-dex.mediatore-system.svc on each of its 1 handshake(s)
broker to OpenBao: the broker negotiated X25519MLKEM768 with mediatore-openbao.mediatore-system.svc on each of its 1 handshake(s)
Dex: classical-only (X25519:P-256:P-384) refused with handshake_failure, no certificate shown
OpenBao: classical-only (X25519:P-256:P-384) refused with handshake_failure, no certificate shown
== PASS (first half): sandbox-6e686765 bound as claim d53f1d91-6209-411a-8284-3d32fd6d9591 and issuing, with the broker in mediatore-system; left standing for the second half
in mediatore-system: 1 store Secret(s), 2 SandboxNode(s), 1 PolicyFloor(s), 1 SubjectBlock(s)
== store step 1: the store's namespace (docs/guides/deploying.md, Moving the store to its own namespace)
namespace/mediatore-store created
== store step 2: the broker scaled to zero (the one outage starts)
deployment.apps/mediatore scaled
no broker pod in mediatore-system
== store step 3: the store's Secrets, SandboxNodes, PolicyFloors and SubjectBlocks copied to mediatore-store, with no ownerReferences, uid or resourceVersion
  secret/mediatore-session-9b21ef03-5549-446c-b6d4-d2def0ae7510 created
  sandboxnode.mediatore.io/72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8 created
  sandboxnode.mediatore.io/ba00000000000000000000000000000000000000000000000000000000000007 created
  policyfloor.mediatore.io/mediatore-e2e-migration.rehearsal created
  subjectblock.mediatore.io/sb-677161b1c9679dba3222e53c9974f30b03d9acbd created
in mediatore-store: the session of sandbox-6e686765 (no owner reference), floor mediatore-e2e-migration.rehearsal, node ba0000000000... banned, block sb-677161b1c967...
== store step 4: the Roles at home removed (the broker at zero), then the base as shipped applied (store.namespace: mediatore-store, the store's Roles there) and the broker started
rolebinding.rbac.authorization.k8s.io "mediatore-sessions" deleted from mediatore-system namespace
rolebinding.rbac.authorization.k8s.io "mediatore-store" deleted from mediatore-system namespace
role.rbac.authorization.k8s.io "mediatore-sessions" deleted from mediatore-system namespace
role.rbac.authorization.k8s.io "mediatore-store" deleted from mediatore-system namespace
auth can-i get secret/mediatore-sts -n mediatore-system as the broker: no
deployment.apps/mediatore scaled
Waiting for deployment "mediatore" rollout to finish: 0 of 1 updated replicas are available...
deployment "mediatore" successfully rolled out
2026-12-27T01:11:09.388522Z  INFO mediatore: store: the Kubernetes API (ADR-0034) namespace="mediatore-store" home=mediatore-system retention_secs=0
2026-12-27T01:11:13.425424Z  INFO mediatore_claims::watch: claim watcher running
the broker keeps its store in mediatore-store, warns no more, and reads no Secret in mediatore-system through the API
== store step 5: verify (the claim bound before the move issues after it, then the tier's revocations and a new login and claim), then delete the copies left at home
== broker: running, with the Dex issuer pinned to the CA kind-dex minted
broker mediatore-7f5bbf85f5-cbqxd, Dex and glauth up
== after the move: the claim bound before it (d53f1d91-6209-411a-8284-3d32fd6d9591, sandbox sandbox-6e686765) issues again, the broker now in mediatore-system
token for octocat, claim d53f1d91-6209-411a-8284-3d32fd6d9591, issued by the broker in mediatore-system from the session copied there; Dex refresh token used at 2026-12-27T01:11:23.693741727Z (was 2026-12-27T01:10:52.757729843Z)
== key exchange (roadmap 19, K-2 and K-4): the broker to Dex and to OpenBao over X25519MLKEM768, both refusing a classical-only client
broker to Dex: the broker negotiated X25519MLKEM768 with mediatore-dex.mediatore-system.svc on each of its 1 handshake(s)
broker to OpenBao: the broker negotiated X25519MLKEM768 with mediatore-openbao.mediatore-system.svc on each of its 1 handshake(s)
Dex: classical-only (X25519:P-256:P-384) refused with handshake_failure, no certificate shown
OpenBao: classical-only (X25519:P-256:P-384) refused with handshake_failure, no certificate shown
== revoked upstream, one way: octocat leaves the gated group in the directory
403 session_revoked; the claim released: entry retracted
== a second login and claim, for the other way
claim 41be0685-eba3-41ab-80ca-2ca56319a1d5 bound; sandbox-33c39912 Ready; the claim SVID assigned to the workload pods
sandbox sandbox-33c39912 created, bound, issuing
== revoked upstream, the other way: the refresh token is deleted at Dex
403 session_revoked; the claim released: entry retracted
== PASS: ADR-0013 holds against a real Dex (the CLI's PKCE login, the delegated session, a refresh before every issue, revocation by group and by token)
after the second half, in mediatore-store as made in mediatore-system: floor mediatore-e2e-migration.rehearsal at version 7, node ba0000000000... banned, block sb-677161b1c967... until 2099-01-01T00:00:00Z
secret "mediatore-session-9b21ef03-5549-446c-b6d4-d2def0ae7510" deleted from mediatore-system namespace
No resources found
sandboxnode.mediatore.io "72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8" deleted from mediatore-system namespace
sandboxnode.mediatore.io "ba00000000000000000000000000000000000000000000000000000000000007" deleted from mediatore-system namespace
policyfloor.mediatore.io "mediatore-e2e-migration.rehearsal" deleted from mediatore-system namespace
subjectblock.mediatore.io "sb-677161b1c9679dba3222e53c9974f30b03d9acbd" deleted from mediatore-system namespace
no store object left in mediatore-system; the keys stay there, mounted, out of every Role the broker holds
== PASS: ADR-0096 by the copy path: claim d53f1d91-6209-411a-8284-3d32fd6d9591 bound with the store in mediatore-system, its token issued with the store in mediatore-store; floor, ban and block carried unchanged
```

What it does not show: a floor, a ban or a block that the broker or a responder wrote (the
fixtures are made with `kubectl`), a responder Role moved with the store, and several
replicas. No running environment was moved by this rehearsal.

## Live against a real cluster: `make live-admission-test`

The same test against a deployment you operate, with the variables above set by hand.
Pass the trust domain and class name from the deployment's own config (the controller
manager's ConfigMap has both); never write them into the repo. With an admin kubeconfig
the default `impersonate` mode is enough (the admin must be allowed to impersonate the
group `system:masters` too, for the test of another sender); where the admin credential is interactive
(an OIDC plugin, say) mint a token for the ServiceAccount and use `self`.

Troubleshooting a timeout: the controller manager's log names every entry it created
or refused (`kubectl -n spire-server logs statefulset/spire-server -c spire-controller-manager`),
and the test prints the resource as the API server last had it. A status that is
present but not `rendered` means the controller manager refused the spec; `masked`
means another entry already claims the same parent, selectors and ID.

## Live proofs on the homelab, 2026-11-08

The transcripts from here to the end of the page are records of the days they were taken.
Until the broker moved to a namespace of its own (more details [here](../adr/0056-the-broker-in-a-namespace-of-its-own.md)) it ran in
`banlieue-system`, which is why they show its Secrets, `SandboxNode`s and `PolicyFloor`s
there; the base now deploys it into `mediatore-system`.

What the tiers above cannot show is the whole path on real hardware: a pool member
attested by its TPM, gateway VMs holding their own SPIFFE identity, the broker on a real
cluster behind a real policy bundle, and a workload in the jail reaching a real API. These
runs were made by hand on the maintainer's homelab on 2026-11-08 and are recorded here
with the lines each component printed, so the proof is in the repository and not only in a
terminal. Every name and address below is a placeholder for the real one (`rules/no-real-infrastructure.md`);
the run log with the real values lives outside the repository. Hashes, claim UIDs, digests
and request ids are as printed. So are timestamps: these runs wrote them as
`2026-11-15 16:46:49 UTC`; a build after the move from chrono to jiff (v0.3.0 and later)
prints RFC 3339, `2026-11-15T16:46:49Z`, and the CLI `expires 2026-11-16T00:36:32.975Z`.

The environment, for all four runs: one cluster (banlieue v0.5.0, then v0.5.1 the same
evening; SPIRE 1.15.3 under the OpenBao upstream authority of), the broker
`mediatore` in `banlieue-system` from the homelab overlay, three gateway VMs
`gateway-01..03` on the hypervisor (each attested through its own TPM), a pool `sandbox-pool` of one warm member on a routeless segment (more details [here](../adr/0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md)), the workload images from a pull-through mirror on that segment
(`registry.internal:5000`: `linuxcontainers/alpine`, the curl project's image, and since
the evening the example `ghcr.io/firestoned/research-agent` from `examples/research-agent`,
`make example-image`), notaio v0.5.1 publishing the bundles of two policies from the
`sandboxes` namespace (`proof-agent`, `research-agent`, each with a ceiling signed by
Security and admitted by Flux), and the CLI on the operator's machine. Every claim below
is `mediatore sandbox create --pool sandbox-pool --audience <a> --policy <p> --image <i>
--arg sh --arg=-c --arg <loop>`, after a `mediatore login` (the refresh token is spent per
claim).

### 1. The 200 with the broker-minted bearer through a gateway (roadmap 06)

v0.2.0-rc.6 end to end, 16:43 to 17:46 UTC; the open item of the gateway design (an allowed
request completing through a gateway's Envoy with a 200). Policy `proof-agent`: one
audience `proof.lab.home.example` (Read, `GET /v1/**`, `ttlSeconds` 480, endpoint
`proof.lab.home.example:443`), a TLS service on the hypervisor on the homelab's private PKI
(`audiences[].ca_file` on the broker) that answers `/v1/hello` with
`bearer=present` or `bearer=absent` according to the `Authorization` it received. The
workload is `linuxcontainers/alpine` (busybox, so `wget -S`), probing four URLs every 20 s.

Claim `sandbox-923281d0` (claim uid `0ce7577f…`), bound in under a
second, `PolicyConformant=True` ("the broker allows nothing bundle v1 of proof-agent does
not"). What each component printed, in order:

```
broker    token issued claim_uid=0ce7577f… audience=proof.lab.home.example subject=octocat
proxy     forwarded audience="proof.lab.home.example" host=proof.lab.home.example:443 method=GET path=/v1/hello status=200 OK credential=true via=192.0.2.13:8443
gateway-03 authorizer   verdict="allow" served="broker" authority=proof.lab.home.example:443
gateway-01 authorizer   verdict="allow" served="cache"  authority=proof.lab.home.example:443   (the next round, another gateway, the cached answer)
envoy     tunnel peer=spiffe://<td>/banlieue/claim/0ce7577f… method=CONNECT authority=proof.lab.home.example:443 status=200 upstream=192.0.2.1:443
workload  PROOF allowed proof.lab HTTP/1.1 200 OK bearer=present
workload  PROOF bare proof.lab    HTTP/1.1 200 OK bearer=absent
workload  PROOF denied outside-rules HTTP/1.1 403 Forbidden
workload  PROOF denied other-host    HTTP/1.1 404 Not Found
```

Read together: the broker minted one STS token for the claim's audience; the proxy
swapped the jail's phantom for it and tunnelled through a gateway, a different one each
round (the forwarder's random start); the authorizer allowed the
tunnel on the claim SVID from the broker's answer and then from its cache; Envoy carried
the CONNECT and logged the 200; the service saw the bearer. The bare probe beside it (no
`Authorization`) reached the same service with no credential, as the phantom token
says; `/admin` was refused at the proxy by the audience's rules; `api.github.com`, not on
this claim, had no route. Released at 17:46:29: `claim released: entry retracted, tokens cut
off`, the claim's entry gone from the SPIRE server, the member destroyed and the pool warm
again within the minute.

Two earlier claims the same afternoon are part of the record. `sandbox-ba355c5a` surfaced
`P002 max_ttl 900 above the bundle's ttlSeconds 480` (the broker's default against the
policy's value; the overlay now says `max_ttl: 480`) and an image without curl.
`sandbox-eb7a47fa` probed without `Authorization` and got `bearer=absent` on every round,
which is the design: the swap needs the phantom. The day also cost a hypervisor reboot
that crash-looped the SPIRE servers' TPM init container (`mkdir` over a surviving
emptyDir; fixed by PR #82 and proven with `make kind-e2e-tpm`), and a ceiling signed with
the wrong key, which Flux refused until re-signed.

### 2. A policy's direct egress at the real Envoy, in kind (roadmap 11)

Not the homelab but the same day and the same Envoy: `make kind-e2e-gateway-policy` on the
build host, twice green (the second run with the credential-less route of the next
section). Under `shadow` the destination's second port is `403 not_allowed` at the gateway,
the broker logs `policy.egress is shadow: direct egress not served … would_add=<the second
port>` and the sandbox reports `P006 the bundle holds 2 direct egress entries the broker
cannot provide`; after the switch to `enforce` and a restart, the tunnel to the second port
opens (Envoy `status=200`, the authorizer's `allow` with `served=broker`, the destination's
request line on that port, the proxy's forward `credential=false` on the credential-less
route), the host with rules stays `not_allowed` and is `P007 … has_rules`, the audience
endpoint and the other host behave as before. Both PASS lines, exit 0, in about thirty
minutes including the cluster.

### 3. `policy.egress: enforce` on the homelab broker (policy egress rollout step one)

22:04 UTC. A week of shadow with no `would_add` line in the broker's log (neither policy
names direct egress), then `egress: enforce` in the overlay, `kubectl apply -k` and a
restart. The broker started on the value (a malformed one refuses the start), `store:
migrated and connected`, `policy bundle reflector running namespaces=["sandboxes"]`,
`policy bundle admitted … policy=proof-agent version=1` and `… policy=research-agent
version=4`, the user API's `/healthz` 200. rc.6 logs no mode line; PR #87 adds one
(`policy.egress … mode=enforce`) for the next release, and the kind tier now waits on it.

### 4. The credential-less route live: GitHub reached bare (roadmap 07)

v0.2.0-rc.7 (the broker upgraded 23:04 UTC by the overlay procedure, store backed up
first; the pool image rebuilt from rc.7 and the pool recycled onto it; the gateways kept
their rc.6 image, nothing in rc.7 touches them). Policy `research-agent`: one audience
`github` (`GET /repos/firestoned/**`, `PUT /repos/firestoned/*/contents/**`, `ttlSeconds`
480, endpoint `api.github.com:443`), declared `via: none` on the broker.

Claim `sandbox-da419aec` (claim uid `9784c3d6…`, the alpine image), bound
in one second, `PolicyConformant=True` ("the broker allows nothing bundle v4 of
research-agent does not"):

```
guest     subject fetched claim_uid=9784c3d6… subject=octocat egress=1 routes=1 gateways=3
guest     egress proxy ready … routes=1 gateways=3 gateways_from=Broker
proxy     forwarded audience="github" host=api.github.com:443 method=GET path=/repos/firestoned/mediatore status=200 OK credential=false via=192.0.2.11:8443
workload  PROOF allowed github phantom HTTP/1.1 200 OK
proxy     forwarded audience="github" host=api.github.com:443 method=GET path=/repos/firestoned/mediatore status=200 OK credential=false via=192.0.2.11:8443
workload  PROOF allowed github bare    HTTP/1.1 200 OK
proxy     request refused method=GET path=/api.github.com/user status=403 Forbidden code="outside_rules"
workload  PROOF denied outside-rules   HTTP/1.1 403 Forbidden
proxy     request refused method=GET path=/proof.lab.home.example/v1/hello status=404 Not Found code="no_route"
workload  PROOF denied other-host      HTTP/1.1 404 Not Found
gateway-01 envoy  tunnel peer=spiffe://<td>/banlieue/claim/9784c3d6… method=CONNECT authority=api.github.com:443 status=200 upstream=<github>:443 rx=1685 tx=11966
broker    (no POST /v1/token at all during the claim)
```

The request carrying the phantom and the request carrying nothing both left the gateway
bare (`credential=false`), GitHub answered 200 with the repository, the broker was never
asked for a token, the rules and the route set still refused around it. Released clean.

Then the same with curl, as a reader would type it. Claim `sandbox-aa923665` (claim uid
`6455eb5c…`), the curl project's own image from GHCR through the mirror,
and inside the jail:

```sh
curl -sS -D - -H "Authorization: Bearer $MEDIATORE_TOKEN" \
  "$MEDIATORE_EGRESS_PROXY/api.github.com/repos/firestoned/mediatore"
```

```
curl 8.23.1-DEV (x86_64-pc-linux-musl) libcurl/8.23.1-DEV OpenSSL/3.5.9 …
proxy=http://127.0.0.1:3128
PROOF curl api.github.com/repos/firestoned/mediatore: HTTP 200 0.352937s
PROOF curl api.github.com/user (outside the rules): HTTP 403 0.000842s "error":"outside_rules"
PROOF curl github.com/firestoned (host not on the policy): HTTP 404 0.000948s "error":"no_route"
RAW response headers from GitHub through the proxy:
HTTP/1.1 200 OK
server: github.com
x-ratelimit-limit: 60
x-ratelimit-remaining: 58
x-github-request-id: <request id>
```

with the proxy's `forwarded … status=200 OK credential=false via=192.0.2.12:8443` for each
200. GitHub's `x-ratelimit-limit: 60` is its unauthenticated bucket, an independent
confirmation that the request arrived bare. `github.com` itself is not on the policy, only
`api.github.com:443` is, so the 404 is the policy's.

### 5. Claude from inside the sandbox (roadmap 04)

v0.2.0-rc.8 on the broker and the pool image (2026-11-09, 00:47 UTC; the store backed up
first, the pool recycled onto the new ISO, the member registered in three minutes). The
operator's Anthropic key in a Secret mounted into the broker, the audience `anthropic`
declared `via: secret` with the key placed in `x-api-key` and `anthropic-version` beside
it, rules `POST /v1/messages` and its token count only; the start-up log reads
`audience served from an operator-held credential (ADR-0032) audience=anthropic
header=x-api-key`. The policy `claude-agent` names that one audience. The workload is the
curl image again; the jail's environment carries the phantom, which it sends as
`ANTHROPIC_API_KEY` would be sent, in `x-api-key`.

Claim `sandbox-9cc8274d`, bound in one second:

```
broker    token issued claim_uid=… audience=anthropic subject=octocat backend="secret" header=x-api-key
proxy     token fetched for the proxy audience="anthropic" expires_at=<now + 900 s> header="x-api-key"
proxy     forwarded audience="anthropic" host=api.anthropic.com:443 method=POST path=/v1/messages status=200 OK credential=true via=192.0.2.13:8443
gateway-03 envoy  tunnel peer=spiffe://<td>/banlieue/claim/… method=CONNECT authority=api.anthropic.com:443 status=200
workload  PROOF claude POST /v1/messages: HTTP 200 1.386741s "model":"claude-opus-5-5" "stop_reason":"end_turn" "output_tokens":20
workload  CLAUDE SAYS: Hello, Erick, the capital of France is Paris!
proxy     request refused method=GET path=/api.anthropic.com/v1/models status=403 Forbidden code="outside_rules"
workload  PROOF claude GET /v1/models (outside the rules): HTTP 403 "error":"outside_rules"
proxy     request refused method=POST path=/api.anthropic.com/v1/messages status=401 Unauthorized code="unknown_credential"
workload  PROOF claude with an image key (owned header): HTTP 401 "error":"unknown_credential"
```

The key never entered the jail: the workload sent the phantom, the proxy fetched the key
from the broker once (expiry `max_ttl`) and placed it as the request left through a
gateway, Anthropic answered `end_turn` with twenty output tokens, and the body carried the
sentence. The GET outside the rules was refused before anything was fetched or forwarded;
a key baked into the image, sent in the header the proxy owns, was refused on arrival.

Two earlier claims the same half hour are part of the record. The first carried a prompt
describing the sandbox and the proxy, and came back `200` with `claude-opus-5-5`, zero
output tokens and no text block: the shape of a zero-token refusal, the plumbing proven
(the broker's issue, the proxy's `credential=true`, Envoy's tunnel with six kilobytes back)
and nothing to quote. The second met a gateway whose Envoy answered `503 DNS resolution
failure` for the name that instant, which the forwarder takes as final (`502
gateway_refused`); a minute later every gateway resolved it. The rule was amended the same day: a gateway's own `5xx` now moves the forwarder to the next
gateway, a `4xx` stays the verdict (`e2e_forward.rs`).

Then the example image, `ghcr.io/firestoned/research-agent`, through the Anthropic SDK
rather than curl: `/usr/local/bin/python3 /usr/local/bin/research-agent --hello`, the SDK
reading `ANTHROPIC_BASE_URL` (the proxy, then `api.anthropic.com`) and `ANTHROPIC_API_KEY`
(the phantom) from the environment the agent sets. Claim `sandbox-92a50de6`:

```
broker    token issued claim_uid=… audience=anthropic backend="secret" header=x-api-key
proxy     forwarded audience="anthropic" host=api.anthropic.com:443 method=POST path=/v1/messages status=200 OK credential=true via=192.0.2.11:8443
gateway-01 envoy  tunnel … method=CONNECT authority=api.anthropic.com:443 status=200 rx=2834 tx=5277 ms=4940
workload  PROOF claude model=claude-opus-5-5 stop=end_turn input_tokens=74 output_tokens=166
workload  CLAUDE SAYS: Hello, operator. I can't see my own runtime or network path, but in a setup like
          that I'd first verify that the egress gateway enforces a strict default-deny allowlist, so that
          injected credentials can only reach their intended destinations and can't be exfiltrated or
          misused elsewhere.
```

Two lessons from this run went into the guides. The jail sets no `PATH` and applies
nothing of the image's `ENTRYPOINT` or `ENV`, so a bare `research-agent` in
`workload.args` was exit `127` and the supervisor restarted it until the claim was
released; the interpreter and the program are named by absolute path. And a workload that
exited `0` before the deadline was restarted too, so a one-shot agent re-ran until the
claim was released by hand, as this one was after its first answer; that became
the one-shot workload the same day (`workload.restart`, the exit recorded and the claim released by the
broker), proven in `e2e_dev.rs` and run live on 2026-11-09 (run 7 below).

The `claude-agent` bundle reached the cluster afterwards (the ceiling signed by Security,
admitted by Flux, the bundle published by notaio and admitted by the broker at 01:31 UTC),
and one more curl claim, `sandbox-a9b83259` at 01:54, ran under it: `PolicyConformant=True`
("the broker allows nothing bundle v1 of claude-agent does not"), the proxy forwarding
`credential=true` through a gateway as before, the 403 and the 401 as before. Anthropic's
answer that time was `400 invalid_request_error: Your credit balance is too low to access
the Anthropic API`: the upstream's own refusal, on a key whose workspace had reached its
cap, which is the bound the guide asks the operator to set and the shape a spend limit
takes when it bites. The two answers above were given before it did.

## Live proofs on the homelab, 2026-11-09

The same environment a day later, on v0.2.0: the broker on the Kubernetes API as its store
(no database anywhere) and the one-shot workload run live. Both were
made by hand on 2026-11-09 after the release; the real values stay outside the repository.

### 6. The Kubernetes API as the store, cut over live (roadmap 05)

The homelab overlay moved from `v0.2.0-rc.8` on a SQLite file to `v0.2.0`: the base at the
tag, the image pinned to the digest the release attested, no PVC, no data volume, no store
URL. The SQLite file was archived from the node and left behind with its PVC and Secret;
nothing of it was migrated (the cutover is a release boundary, the
pool recycled on the new image). `kubectl apply -k` created exactly what the diff said:

```text
customresourcedefinition.apiextensions.k8s.io/policyfloors.mediatore.io created
customresourcedefinition.apiextensions.k8s.io/sandboxnodes.mediatore.io created
role.rbac.authorization.k8s.io/mediatore-sessions created
rolebinding.rbac.authorization.k8s.io/mediatore-sessions created
clusterrole.rbac.authorization.k8s.io/mediatore configured
deployment.apps/mediatore configured
```

The broker's first lines, and what the reflector did with the bundles already in the
cluster, within a second:

```text
INFO mediatore: store: the Kubernetes API (ADR-0034) namespace="banlieue-system" retention_secs=3600
INFO mediatore: sealing: local key loaded key_id="5a6269a11c3f563b"
INFO mediatore_claims::lease: leading lease=mediatore-watcher holder=mediatore-c66d6ddcb-vcs74
INFO mediatore_claims::policy: policy bundle admitted namespace=sandboxes configmap=claude-agent-bundle policy=claude-agent version=1
INFO mediatore_claims::policy: policy bundle admitted namespace=sandboxes configmap=proof-agent-bundle policy=proof-agent version=1
INFO mediatore_claims::policy: policy bundle admitted namespace=sandboxes configmap=research-agent-bundle policy=research-agent version=4
```

```text
$ kubectl -n banlieue-system get policyfloors
NAME                       POLICY           NAMESPACE   VERSION   ISSUED
sandboxes.claude-agent     claude-agent     sandboxes   1         2026-11-09T20:09:15.580026060Z
sandboxes.proof-agent      proof-agent      sandboxes   1         2026-11-09T20:14:46.635839944Z
sandboxes.research-agent   research-agent   sandboxes   4         2026-11-09T20:14:46.635798894Z
```

The pool recycled on the v0.2.0 image and its members registered as resources, the old
member and the new one, then the one that replaced the member the claim below consumed:

```text
$ kubectl -n banlieue-system get sandboxnodes
NAME                                                               HOSTNAME      PROVIDER   BANNED   REGISTERED
7523450863cbd0bdf9703315287df0f21ff842fe7ca22d8f981cf93a53e0d758   kairos-d940              false    3m54s
ce9f137df51dfdf23b046c7715374c49bc4b2570958732762d42d25146c1b8c6   kairos-d216              false    9s
e81b53d5888da5e332a5e9a510544c12d3dcbe11e144350b5323fbd5f0edf5df   kairos                   false    4m1s
```

(`PROVIDER` is empty because at this release the guest sent the hint only when started
with `--provider`, which the image's unit does not pass; since then the guest reads it from
the firmware vendor, `QEMU` being libvirt, when the flag is absent.)

One lesson, and it was the store's doing at one remove. The registrations above came
forty minutes after the recycle, not four: every guest logged `mediatore unreachable;
retrying` against its gateway's relay, and the relay logged `to=<listener>:443 rx=0 tx=0
flags=UF,URX`, a refused connection. With the PVC gone nothing pinned the broker pod to the
node that announced the listener's address, it was scheduled elsewhere, and the announcing
node forwarded to it masqueraded as itself, which the broker's NetworkPolicy
(the segment's addresses alone on `8443`) refused. `externalTrafficPolicy: Local` on the
sandbox Service was the fix, applied live and then to `deploy/base` (PR #99): the source
survives, the load balancer announces from the pod's node, and the two members registered
within seconds of the apply (`mtls connection peer=<segment's masqueraded address>
spiffe_id=spiffe://sandbox.home.example/banlieue/node/e81b53d5…`).

### 7. The one-shot workload live (roadmap 06)

The research agent's `--hello` under `claude-agent` with `--restart never`, right after a
`mediatore login`:

```text
$ mediatore sandbox create --pool sandbox-pool --audience anthropic --policy claude-agent \
    --ttl 900 --restart never --image registry.internal:5000/firestoned/research-agent@sha256:5ad892e2… \
    --arg /usr/local/bin/python3 --arg /usr/local/bin/research-agent --arg=--hello
sandbox-57d995da	Pending	ready=false
```

Ten seconds from the record to the exit, in the broker's log:

```text
20:54:24  claim created          claim_uid=394e173c-d7b2-47dd-afce-7fb1ef8f5c83
20:54:31  report                 image_digest=sha256:5ad892e2… host_table=loaded
20:54:33  token issued           audience=anthropic backend="secret" header=x-api-key
20:54:34  workload exited and its restart policy ends the claim (ADR-0033) code=Some(0) signal=None restarts=0 restart=never
20:54:35  entry retracted        name="mediatore-claim-394e173c-…"
20:54:35  claim released: entry retracted, tokens cut off
20:54:35  sandbox deleting: record released, claim deleted
```

And the whole of it on the resource afterwards, the sandbox held by its finalizer with
`deletionTimestamp` set, the record the store's and the Secret emptied to its labels:

```text
$ kubectl -n banlieue-system get agentsandbox sandbox-57d995da -o jsonpath='{.status.record}'
{"bundleVersion":1,"claimUid":"394e173c-d7b2-47dd-afce-7fb1ef8f5c83","createdAt":"2026-11-09T20:54:24Z",
 "entryId":"mediatore-claim-394e173c-d7b2-47dd-afce-7fb1ef8f5c83",
 "exit":{"code":0,"exited_at":"2026-11-09T20:54:34.936207200Z","restarts":0},
 "expiresAt":"2026-11-09T21:09:24Z","nodeId":"spiffe://sandbox.home.example/spire/agent/tpm/e81b53d5…",
 "policyUid":"c18e8d1b-…","refresh":false,"revokedAt":"2026-11-09T20:54:35Z"}
$ kubectl -n banlieue-system get secret mediatore-session-<sandbox uid> -o jsonpath='{.metadata.labels} {.metadata.ownerReferences[0].name} {.data}'
{"mediatore.io/sandbox-uid":"<sandbox uid>","mediatore.io/session":"claimed"} sandbox-57d995da {created_at, issuer, subject}
```

`PolicyConformant=True` ("the broker allows nothing bundle v1 of claude-agent does not").
The member that ran it was recycled by the pool as a consumed member, and a fresh one
registered in its place (the third `SandboxNode` above). An hour and a resync after the
exit, the leader swept it (more details [here](../adr/0034-the-kubernetes-api-as-the-brokers-store.md)): the audit line below, then the resource
and its Secret were gone (`agentsandboxes.mediatore.io "sandbox-57d995da" not found`,
`secrets "mediatore-session-<sandbox uid>" not found`).

```text
21:55:42  INFO mediatore_claims::kubestore: claim swept after its retention (ADR-0034 decision 4): the audit line
          sandbox=sandbox-57d995da claim_uid=394e173c-d7b2-47dd-afce-7fb1ef8f5c83 subject=octocat
          node_id="spiffe://sandbox.home.example/spire/agent/tpm/e81b53d5…" created_at=2026-11-09 20:54:24 UTC
          expires_at=Some(2026-11-09T21:09:24Z) revoked_at=Some(2026-11-09T20:54:35Z) report=true exit=Some((Some(0), None, 0))
21:55:42  INFO mediatore_claims::watch: resync released=0 swept=0 archived=1
```

## Live proofs on the homelab, 2026-11-12 to 2026-11-15

### 8. Claude Code in the jail under the requester's own session (delegated sessions phase 1, roadmap 12)

The audience `anthropic` moved from `via: secret` to `via: delegated` on the broker
(`anthropic-beta: oauth-2025-04-20` among its `extra_headers`, the rules unchanged), the
policy `claude-agent` as in runs 5 and 7, and the workload the `examples/claude-code` image,
mirrored by digest. The claim carries the requester's own Claude Code session, read from
the Keychain at that moment by `--delegate anthropic=claude-code`, after a `claude auth login`
and a `mediatore login`:

```text
$ mediatore sandbox create --pool sandbox-pool --audience anthropic --policy claude-agent \
    --ttl 600 --restart on-failure --delegate anthropic=claude-code \
    --image registry.internal:5000/firestoned/claude-code@sha256:4488a082… \
    --arg /usr/local/bin/claude-sandbox --arg=-p --arg "Say hello in one line and name the current working directory."
delegating your anthropic credential to the broker for this claim (expires 2026-11-16 00:36:32.975 UTC)
sandbox-25b4321c	Pending	ready=false
```

Thirteen seconds from the claim to the exit, 2026-11-15 16:36 UTC, in the broker's log:

```text
16:36:48  sandbox created        subject=octocat pool=sandbox-pool
16:36:48  delegation parked      sandbox_uid=… subject=octocat audience=anthropic expires_at=Some(2026-11-16T00:36:32.975Z)
16:36:48  record created         claim_uid=979abce9-… delegated=true delegations=1 policy="claude-agent" bundle_version=Some(1)
16:36:49  claim bound: entry set claim_uid=979abce9-… ek_hash="cc53fbc7…"
16:36:59  token issued           claim_uid=979abce9-… audience=anthropic subject=octocat backend="delegated" header=authorization expires_at=2026-11-15 16:46:49 UTC
16:37:01  workload exited and its restart policy ends the claim (ADR-0033) code=Some(0) signal=None restarts=0 restart=on-failure
16:37:01  entry retracted; claim released: entry retracted, tokens cut off; sandbox deleting: record released, claim deleted
```

Exit `0` ends the claim under `on-failure` as under `never`, and the pool recycled the member
with Claude's answer in its journal. The same claim ten minutes later with the workload
wrapped as `/bin/sh -c '/usr/local/bin/claude-sandbox -p "…"; echo "[claude exited $?]"; sleep 240'`,
so the member outlived the answer by four minutes, `sandbox-723de555`, claim
`03e0baf1-…`, read on the member (`journalctl -u mediatore-guest`):

```text
guest     subject fetched claim_uid=03e0baf1-… subject=octocat user=sb-eebd588b20ec egress=1 routes=1 gateways=3
guest     workload image pulled image_digest=sha256:4488a082… layers=9 bytes=306769124
guest     sandbox ruleset loaded user="sb-eebd588b20ec" uid=101 shape=gateways destinations=5 proxy_port=3128
guest     report recorded at the broker image_digest=sha256:4488a082… host_table=Loaded { sha256: "df8ff5e3…" }
proxy     SVID from the Workload API spiffe_id=spiffe://sandbox.home.example/banlieue/claim/03e0baf1-…
proxy     upstreams are tunnelled through the egress gateways as the claim gateways=["192.0.2.11:8443", "192.0.2.12:8443", "192.0.2.13:8443"] gateway_id=spiffe://sandbox.home.example/gateway
proxy     egress proxy listening addr=127.0.0.1:3128 routes=1 dial=3 gateway(s)
nsjail    Mount: 'none' -> '/proc' type:'proc' options:'subset=pid,hidepid=invisible'
jail      Landlock sandbox fully enforced; confinement applied; exec writable=["/home/sandbox", "/tmp", "/work"] connect_ports=[3128]
proxy     request refused method=HEAD path=/api.anthropic.com/api/hello status=403 Forbidden code="outside_rules"
proxy     token fetched for the proxy audience="anthropic" expires_at=2026-11-15 16:56:56 UTC header="authorization"
broker    token issued claim_uid=03e0baf1-… audience=anthropic subject=octocat backend="delegated" header=authorization
proxy     forwarded audience="anthropic" host=api.anthropic.com:443 method=POST path=/v1/messages?beta=true status=200 OK credential=true via=192.0.2.13:8443
workload  Hello! The current working directory is `/work`.
workload  [claude exited 0]
broker    workload exited and its restart policy ends the claim (ADR-0033) code=Some(0) restarts=0 restart=on-failure   (16:51:10, after the sleep)
```

Claude Code started in the jail (the jail's `/proc` is the mount nsjail prints), probed
`HEAD /api/hello` at its base URL and was refused as outside the rules, which it takes in its
stride, then sent its one Messages call with the phantom as its bearer and its own
`anthropic-beta` header; the proxy fetched the delegated session from the broker once,
placed it in `Authorization`, tunnelled through gateway-03, and the body came back with the
sentence. The session never entered the jail, and the request is attributed to the person
on the Anthropic side, not to a key of the operator's. The gateway's own tunnel line was not
read this time: the gateways run on Cloud Hypervisor since 2026-11-11 and expose no guest
agent to the host; the proxy's `via=` names the gateway.

The record on the resource afterwards names the delegation without its material, as
the design says it should:

```text
$ kubectl -n banlieue-system get agentsandbox sandbox-723de555 -o jsonpath='{.status.record}'
{"bundleVersion":1,"claimUid":"03e0baf1-…","createdAt":"2026-11-15T16:46:55Z",
 "delegations":[{"audience":"anthropic","expiresAt":"2026-11-16T00:36:32Z"}],
 "entryId":"mediatore-claim-03e0baf1-…","exit":{"code":0,"exited_at":"2026-11-15T16:51:10.298342049Z","restarts":0},
 "expiresAt":"2026-11-15T16:56:56Z","nodeId":"spiffe://sandbox.home.example/spire/agent/tpm/534e9ed1…",
 "policyUid":"c18e8d1b-…","refresh":false,"report":{…},"revokedAt":"2026-11-15T16:51:10Z"}
```

Four claims between 2026-11-12 and 2026-11-14 came before it, each ending at a different
layer, and each is in the guides now:

1. **Pending forever** (2026-11-12). banlieue's upgrade had added a `ValidatingAdmissionPolicy`
   on `VirtualMachineClaim`: a claim may name a subject other than its creator only if the
   creator is listed in ConfigMap `banlieue-claim-subject-policy`. The broker logged
   `is forbidden ... subject-authorization` every five seconds and the sandbox never bound.
   The broker's ServiceAccount and the Dex issuer went into the ConfigMap ([deploying](deploying.md),
   the end-to-end guide section F).
2. **Nothing to place** (2026-11-12). The delegation parked with that first claim was swept
   after an hour (`SESSION_GRACE_SECS`), so when the pool finally bound a member the record
   read `delegated=false delegations=0` and the workload ran with no session behind the
   phantom. Since v0.2.2 the reconciler refuses such a sandbox before a member binds
   (`delegation_required`, the claim deleted).
3. **Exit 1 within a second** (2026-11-12). `Can't access working directory /work: Path
   "/work" does not exist`, the directory present all along: Node reads `/proc/self` on start
   and the jail had no `/proc`. The fix (more details [here](../adr/0036-proc-inside-the-jail-the-workloads-own-processes-only.md))
   mounts one showing the workload's own processes alone; v0.2.2 carries it.
4. **Exit 1 after three minutes** (2026-11-14, on v0.2.2). The delegation was parked and
   recorded, the token minted `backend="delegated"`, and Claude Code retried for three minutes
   and gave up: every gateway's `8443` was open for about 27 seconds and refused for about 16,
   staggered across the three, while the relay ports held. The SPIRE server's log said why,
   several times a minute: `Nodeattestor(tpm): could not verify cert: x509: certificate
   signed by unknown authority ... candidate authority certificate "swtpm-localca"`. The
   gateways had moved from libvirt to Cloud Hypervisor three days earlier, and banlieue's
   Cloud Hypervisor provider runs its own swtpm with its own local CA, same `CN`, different
   key; the server's EK CA ConfigMap carried libvirt's issuer alone, so each gateway's agent
   was refused at every attempt and exited, taking Envoy with it (`envoy-gateway.service`
   `Requires=spire-agent.service`). Their agent IDs had changed with their vTPMs too, so the
   six `ClusterStaticEntry` still named the old parents. The second issuer went into the
   ConfigMap, the servers were restarted, the entries regenerated; the three agents attested
   and `8443` held. [Deploying](deploying.md) now says one PEM per swtpm local
   CA, not per host, and that a recreated gateway VM needs its entries regenerated.

Two bounds the run fixed in the guides: Claude Code refreshes its access token in memory
and never writes it back to the Keychain item the `claude-code` source reads, so the
source is fresh for eight hours after `claude auth login` and the CLI refuses it after
(`the credential expired at …`), which makes delegated sessions phase 3 (the CLI refreshing with the
refresh token it already reads) required rather than optional; and the Dex session is spent
by each claim (the refresh token travels with it), so a second claim without a
new `mediatore login` is `400 session_required`.

### What is not proven live yet

The full agent reading a repository and asking Claude about it, which needs a policy
naming both the `github` and the `anthropic` audiences under a profile that allows two.
Recorded here when it has happened.

## The gateway places the credential (offline proofs, 2026-11-15)

What ran, all offline: the unit and e2e tests of the crates (the broker's credential route and its refusals, the authorizer's inject check, cache and sockets, a real gRPC client against both sockets, the guest's route and ruleset, the config's refusals), `make host-table-test` (the inject port), `make gateway-render-check` (the inject template on and off, and the committed kind bootstrap unchanged), `envoy --mode validate` on a gateway against the rendered bootstrap, and a loopback spike of Envoy 1.40.2 with an HTTP-service authorizer (filter order, header overwrite, forged headers, authority matching, `request_headers_to_remove` stripping the placed header; the spike's facts shaped the template).

**Not proven, and so not claimed:** a request through the real Envoy and the real authorizer over gRPC (header overwrite and removal, the refusal marker reaching the client, a streamed response through the listener's timeouts), the per-claim limit (a placeholder in the template), and any live claim: the gateways' egress allowance, the OpenBao transit key and a release carrying the ADR are missing. The threat model records the first two as R-28 and the third as R-29. The integration test belongs in `crates/mediatore/tests/e2e_gateway.rs` beside the tunnel's, and `make kind-e2e-gateway` is the tier to extend.

## A person's user name and secret, placed at the gateway (live, 2026-11-16)

Run on the dev cluster with broker, gateways and pool on v0.2.9 (hostnames and identities omitted per `no-real-infrastructure`).

**Proven live:**

- **The seal.** A live claim's delegated credential was sealed under the OpenBao transit key (`key_id` `transit:transit/<key>`), and the claim was served from the sealed envelope.
- **Basic through a gateway to an on-premises git host.** A claim with `--delegate <audience>=prompt` reached the host through a gateway's inject listener; with a password the host answered `403 Password authentication is not available for Git operations`, and with a personal access token the same path succeeded (exit 0). That is the host's policy, not the path's: placed user credentials records that such a host needs a token.
- **The artifact registry spike** (before the code): `Authorization: Basic` is accepted on `/v2/` and on a manifest, a blob `HEAD` answers 200 with no redirect, and a bearer from the token endpoint has a lifetime of 9000 seconds.
- **What the first roll found, and the fix.** The authorizer crash-looped on the first gateway because its unit's `RestrictSUIDSGID=yes` makes `chmod 2750` fail. The fix (v0.2.9) changes a socket directory's mode only when it differs. A second finding: setting `gateways` without `registries[].reach` started cleanly and refused every claim for 45 minutes; the lesson is to run a claim after any configuration change.

**Offline, in `make check` (563 tests):** the max-TTL rule (a parked credential never outlives the claim's TTL; the 15-second sweep of expired envelopes; a released claim's envelope deleted, not blanked), the Keychain item's claim-TTL limit, the placed-registry pull (no credential, a `401` is an error, a redirect is refused), the pull listener (one host, placed routes only, loopback), and the admission refusal of an image on a placed registry that does not name its audience.

**Not proven live, and so not claimed:** the placed-registry pull (more details [here](../adr/0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)) end to end, which needs v0.2.10 or later deployed, the registry as an audience, its host as the gateways' inject upstream (`INJECT_HOST`, `INJECT_DOMAIN`) with the firewall allowance, and a pool image with the new guest; a connect attempt from the jail to the pull port (so far only the absence of a rule shows it); the streaming of a large layer through the inject listener's timeouts; SSH-key authentication for git (needs its own ADR); and the exact-expiry spike (roadmap 14: today the sweep is every 15 seconds).

## An anonymous pull from a public mirror (live, 2026-11-30)

A pool of three gateways on 0.5.1, the broker and the guest on 0.5.2. The mirror is an audience with `role: registry` and no
credential, granted by a policy that also lists the registry's token host as direct egress. Names are placeholders:
`mirror.home.example` serves the registry API and `auth.home.example` is the token host its `401` names.

Before, with the guest of 0.5.1, the same claim was admitted and ended `pull_failed`, `error="refused"`, three attempts. The
gateway had returned `200` to the claim's `CONNECT` to the mirror and there was no tunnel to any other host: with gateways
every pull is a placed pull, which answers no challenge, and the proxy refuses a client `Authorization`. A request to the
mirror with no `Authorization` header at all, made by hand, was `401` for the ping, a manifest and a blob alike; the same
requests with an anonymous token from the realm were `200` (a blob `206` for a range, from the mirror itself, no redirect).

After:

```text
$ mediatore sandbox create --pool infra-pool-03 --audience mirror --policy mirrors \
    --ttl 600 --restart never --logs --image mirror.home.example/library/git \
    --arg=/bin/sh --arg=-c --arg='id; echo "proxy: $MEDIATORE_EGRESS_PROXY"'
sandbox-<id>	Pending	ready=false
```

- **The resource afterwards:** `PolicyConformant=True`, `PolicyFollowed=True`, the record's `exit` `{"code":0,"restarts":0}`.
- **The gateway decisions of that claim, by authority:** one tunnel to `auth.home.example:443` (the realm, one token request) and
  six to `mirror.home.example:443` (the manifests and blobs, the token sent first after the first challenge), every one
  `allow` under the claim's allowlist.
- **No credential anywhere:** the claim was created with no `--delegate`; the token went to nobody but the registry.

