<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0104: OpenBao signs every `x509pop` node certificate, and no host holds a CA

**Status:** Accepted 2026-12-16 · **Date:** 2026-12-16 · **Amends:** [ADR-0049 (x509pop)](0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md) decisions 2, 4, 6 and 10 · **Supersedes:** [ADR-0050](0050-host-trust-anchors-roots-in-the-bundle-and-a-short-lived-intermediate-per-host.md) (never accepted)

Builds on [ADR-0004](0004-spiffe-identity-scheme.md) (the identity scheme),
[ADR-0006](0006-registration-entries-as-clusterstaticentry.md) (entries declared as
`ClusterStaticEntry`) and ADR-0049 (x509pop) decisions 1, 3, 5, 7, 8, 9 and 11, which stand.
Needs a banlieue decision of its own for the provider's half (decision 3 below); banlieue
ADR-0146 decisions 7 and 8 (OpenBao signs a host CA) are what it replaces there.

## Context

ADR-0049 (x509pop) gives every Cloud Hypervisor host a signing CA of its own. The provider
holds the key; the CA's certificate goes into the SPIRE server's `x509pop` bundle; the
server's `agent_path_template` names the agent after the leaf's issuer,
`x509pop/<issuer CN>/<subject CN>`, and that is what confines a host: a CA can mint IDs only
under its own name (decision 2). ADR-0050 kept the per-host CA but moved it under a root,
as a short-lived intermediate per host, renewed and enrolled by hardware attestation.

Both put a CA on every host. The deployment this has to serve has two to three thousand
hosts. At that size:

- **Revoking one host is a CA operation.** With ADR-0049 the host's CA leaves the bundle,
  which is a change to the SPIRE server's configuration, rolled to every server. With
  ADR-0050 the intermediate is revoked, and nothing in SPIRE's `x509pop` checks revocation,
  so the host keeps attesting until the intermediate expires.
- **Every host is a CA to operate:** created at install, renewed (ADR-0050), its name kept
  unique across thousands of hosts by the operator (ADR-0049 decision 2's load-bearing
  rule), its key on a disk that is, by construction, the hypervisor's.
- **The bundle grows with the fleet** (ADR-0049), or the fleet's intermediates live in
  OpenBao and on the hosts at once (ADR-0050).

The maintainer's requirement (2026-12-16): OpenBao is the CA and the only signer; the
provider on each host asks OpenBao to sign, per guest; no host holds an issuer or an
intermediate; revoking a host is an OpenBao operation.

What SPIRE 1.15.5's `x509pop` server plugin offers the template, read from its source
(`pkg/common/plugin/x509pop/x509pop.go`, `agentPathTemplateData`): the whole leaf
(`*x509.Certificate`, so `.Subject`, `.Issuer`), `SerialNumberHex`, `Fingerprint`,
`PluginName`, `TrustDomain`, `SVIDPathTrimmed`, and `URISanSelectors`, a map built from the
leaf's URI SANs of the form `x509pop://<trust domain>/<key>/<value>`
(`parseUriSanSelectors`, server plugin). A key the leaf does not carry renders as an empty
segment (`index` on a map yields its zero value), and the server refuses the resulting ID
("invalid agent path suffix", seen in the prototype of 2026-12-16).

## Decision

### 1. One issuer: the SPIRE server's `x509pop` bundle is OpenBao's

The server's `x509pop` bundle holds the CA of one OpenBao PKI mount (root or intermediate,
managed in OpenBao and rotated there), and nothing per host. ADR-0049 decision 10's reading
of a host CA from the Provider goes, and so does decision 2's unique-common-name rule: the CA's
name is no agent-ID segment any more. The path-length rule stays, for a new reason: a CA in the
bundle free to sign a further CA could make one that issues leaves under any provider's name,
outside OpenBao's role. `mediatore x509pop-bundle check` keeps it and the key-type rule, and
now passes two CAs of one name (a rotation's current and next).

### 2. The host's name is a URI SAN that OpenBao sets, and the agent ID is built from it

Every node certificate carries exactly one URI SAN, `x509pop://<td>/provider/<provider>`,
where `<provider>` is the name of the banlieue provider that asked (decision 4 says which
name). The server's template is

```
/x509pop/{{ index .URISanSelectors "provider" }}/{{ .Subject.CommonName }}
```

so the agent ID is `spiffe://<td>/spire/agent/x509pop/<provider>/<VM UID>`: the same shape as
ADR-0049's, with the provider's name where the issuer's CN was. It keeps ADR-0049 decision 2's
three properties:

- **stable across renewal:** neither field changes for the same guest;
- **declarable before the guest boots:** the provider's name and the VM's UID are both
  control-plane facts;
- **confined:** OpenBao, not the requester, puts the provider's name in the SAN (decision 3),
  so a host can mint IDs only under its own name. A leaf without the SAN is refused by the
  server (an empty segment), and OpenBao's policy refuses a provider's request without one
  (decision 3), so there is no default path a host could fall into.

The subject CN is still the VM's UID, chosen by the provider as today (ADR-0049 decision 3):
a compromised host can mint any UID under its own name, as with its own CA, and nothing
under another host's.

### 3. The provider asks OpenBao to sign each guest's CSR, under its own identity

The guest side does not change: `mediatore node-cert fetch` and `renew` send a CSR on vsock
1025 and write what comes back (ADR-0049 decisions 5 and 6). On the host, the provider no
longer signs: it sends the CSR to OpenBao's `sign` endpoint and returns the leaf and the
chain up to, not including, OpenBao's CA.

- **Authentication:** OpenBao's Kubernetes auth method, with a token the provider requests
  for its own ServiceAccount at each login (TokenRequest, audience `openbao`, ten minutes),
  never its API token. OpenBao reviews every login with the API server (TokenReview), so a
  deleted ServiceAccount (or Provider) cannot log in again, at once, rather than when a
  token expires; the audience keeps an OpenBao token useless at the API server and the API
  token useless at OpenBao. Kubernetes auth needs OpenBao to reach the API server; where it
  cannot, the JWT auth method against the cluster's issuer is the fallback, with the same
  role settings (decision 4), losing only the live review. Each login gives a token for one
  signing (`token_num_uses` 1, five minutes, no default policy).
- **One PKI role for every provider.** The role sets the URI SAN from the caller's identity
  (`allowed_uri_sans` templated on the login alias's `service_account_name` metadata,
  `allowed_uri_sans_template`), refuses any other SAN, ignores the CSR's subject and SANs
  (`use_csr_common_name` and `use_csr_sans` false: the CN is the provider's request
  parameter), fixes the key usage (`digitalSignature`, client auth), the key type and the TTL.
  Three thousand hosts mean three thousand logins and one role, not three thousand roles.
- **The policy allows that one endpoint with exactly the five parameters a provider sends**
  (`csr`, `common_name`, `uri_sans`, `exclude_cn_from_sans`, `ttl`), with `csr`,
  `common_name` and `uri_sans` required: the role alone would sign a leaf with no SAN.
- **`no_store`:** OpenBao keeps no copy of each leaf. Per-leaf revocation is not used
  (decision 5 says why), and storage then does not grow with the fleet.

### 4. The provider's name is the ServiceAccount name in its token, signed by the cluster

The entries are declared by the broker (ADR-0049 decision 9) before the guest boots, from the
machine's placement, so the name OpenBao stamps must be computable from the machine alone, and
no host may choose it.

- **OpenBao takes it from the login, not from the request.** Kubernetes auth records the
  ServiceAccount the API server vouched for in the login alias's metadata
  (`service_account_name`), and the PKI role's templated `allowed_uri_sans` admits only
  `x509pop://<td>/provider/<that name>`. A host can present only its own token, and nothing
  per host is written into OpenBao by an operator, so there is no mapping to get wrong or to
  tamper with. (Under the JWT fallback, a `claim_mappings` entry on the token's
  `/kubernetes.io/serviceaccount/name` claim gives the same metadata.)
- **The login role binds the namespace and the name's prefix**
  (`bound_service_account_namespaces` `banlieue-system`, `bound_service_account_names`
  `banlieue-provider-*`) and the audience (`openbao`), so no other ServiceAccount of the
  cluster can obtain a node certificate at all.
- **The broker derives the same name from the machine:** the provider ServiceAccount's name is
  banlieue's naming of a Provider, `workload_name(<class>, <Provider>)`
  (`banlieue-provider-cloud-hypervisor-<Provider>`, truncated with a hash past 63
  characters). The watcher reads the Provider it already finds from
  `status.scheduled.providerName` and calls banlieue's own function
  (`banlieue_api::naming::workload_name`, moved into `banlieue-api` for this), so the two
  sides cannot drift. A name outside the segment alphabet gives no entry (fail closed).
- **Revocation per host stays possible without a per-host object:** OpenBao creates one
  entity per login alias at the first login; disabling that entity stops the host, and so
  does deleting the provider's ServiceAccount (decision 5).

### 5. Revoking a host is two operations, neither a CA change

1. **In OpenBao (or the cluster):** the provider's entity is disabled, or its ServiceAccount
   deleted, so the host gets no new certificate, for any guest. Every other host is untouched.
2. **In mediatore and SPIRE:** `mediatore revoke provider <identity>` ([ADR-0099](0099-cutting-a-running-claim-without-waiting-for-its-deadline.md)'s
   responder command, with the responder's kubeconfig) lists the nodes attested under
   `x509pop/<identity>/` and, only with `--yes`, bans each (never bound again, its claim
   released by the watcher). An attested agent renews its own SVID without presenting its
   certificate again, so it then prints the `spire-server agent evict` command for each
   agent, which the operator runs with their own access to the SPIRE server: neither the
   broker nor the command holds a SPIRE admin identity
   ([ADR-0006](0006-registration-entries-as-clusterstaticentry.md)), and a Kubernetes exec
   client would bring a websocket handshake that needs SHA-1, which roadmap 19 keeps out of
   the binary. A name outside the segment alphabet is refused before anything is listed.

A single guest is revoked the same way, by evicting its agent: the certificate is short-lived
(its TTL is the role's), and nothing in SPIRE's `x509pop` reads a CRL, so per-leaf revocation
in OpenBao would change nothing SPIRE checks.

### 6. What mediatore changes

- `deploy/spire-x509pop`: the bundle is OpenBao's CA (`node-ca.yaml`, ConfigMap
  `spire-x509pop-node-ca`); the template is decision 2's; `host-cas.yaml` and the
  unique-name rule of `mediatore x509pop-bundle check` go.
- The watcher's `x509pop` node entry (`crates/mediatore-claims/src/watch.rs`,
  `crates/mediatore-spire/src/x509pop.rs`): the parent's first segment is the provider's
  identity computed from the Provider's class and name, not a host CA's CN; the rival-CA
  check goes. The broker keeps `list` on `providers`, now for the class.
- The guest (`crates/mediatore-proto/src/x509pop.rs`, `crates/mediatore-guest`): it reads its
  provider from the leaf's one `x509pop://` URI SAN, refusing none or two, and registers it
  as `provider` (the wire field `issuer_cn` goes; a guest that still sends it is refused).
- `mediatore revoke provider` (decision 5).
- The kind tier `make kind-e2e-x509pop` runs against the kind OpenBao, which gains the
  `x509pop` mount, role, policy and login role (`dev/kind/openbao-setup.sh`), with the script
  standing in for the provider.
- The admission policy (ADR-0049 decision 11) is unchanged: the parent shape is the same.

## Consequences

- No host holds a CA key. A compromised host can still mint certificates for its own name
  while OpenBao answers it (the same reach ADR-0049 gives it), and loses that the moment its
  entity is disabled, which no other host notices.
- OpenBao is on the attestation path of every guest's first boot and every renewal. An
  OpenBao outage stops new attestations; running agents keep their SVIDs, and a guest whose
  certificate expires keeps its agent for one SVID lifetime (ADR-0049 decision 5). OpenBao's
  availability becomes a requirement of the pools, and the threat model records it.
- The signing rate scales with the fleet: with two to three thousand hosts and tens of guests
  each, renewal at half a 24-hour TTL is a few signatures a second. `no_store` keeps that
  from growing OpenBao's storage.
- ADR-0050 is superseded and is not implemented. The live scripts that issue a one-year CA
  to each host (banlieue ADR-0146 decisions 7 and 8) are not used on core.
- The cut-over: the server's template changes once, so ADR-0049 and ADR-0104 agent IDs cannot
  be served together; a deployment's existing `x509pop` guests are recycled when it upgrades
  (question 2). Core runs none.

## Post-quantum posture

Unchanged in kind from ADR-0049: the node certificate is EC P-256 or P-384 (roadmap 19,
register row S-5), because SPIRE 1.15.5's `x509pop` does not take ML-DSA. OpenBao's CA type
is OpenBao's configuration; when SPIRE's `x509pop` accepts ML-DSA, the role's key type and
the CA move with it and nothing in mediatore names the algorithm. The provider's TLS session
to OpenBao offers X25519MLKEM768 first (OpenBao's listener is not ours: rule 1's second case).

## Proven

- **Prototype, 2026-12-16** (OpenBao 2.7.1 and SPIRE 1.15.5 in throwaway containers on the
  build host, JWT auth with a token shaped as the cluster's): a login outside
  `banlieue-system` or under another name refused; a provider refused another provider's name;
  the leaf's one SAN its own name, its CN the requested UID and not the CSR's, no `CA:TRUE` and
  no `keyCertSign` (OpenBao's leaves carry no basicConstraints at all, which is no CA under RFC
  5280 and Go's chain building); the token spent after one signing; nothing stored; the agent
  attested as `x509pop/banlieue-provider-cloud-hypervisor-host-a/<uid>`; a leaf with no SAN
  refused by the server ("invalid agent path suffix").
- **`make kind-e2e-x509pop`, PASS 2026-12-16** on the build host, against the kind OpenBao's
  Kubernetes auth: the login refusals (namespace, name, audience), another provider's name and
  a request with no SAN refused, one signing per login; the server refusing a bundle without
  OpenBao's CA, another CA's leaf with the right SAN and OpenBao's leaf with no SAN; the agent
  attested as `x509pop/banlieue-provider-cloud-hypervisor-kind-host/<uid>`, the node entry
  declared from the Provider's class and name, the guest registered and re-attested, a claim
  bound under the x509pop node.

- **Live, 2026-12-19 and 2026-12-20** (OpenBao 2.7.1, then 2.7.4; SPIRE 1.16.1; banlieue
  0.7.7 on three Cloud Hypervisor hosts): the provider's login refused outside
  `banlieue-system`, under another provider's name and with another audience; one signing per
  login; a request with no SAN or another provider's name refused; the leaf's one URI SAN the
  provider's own name and its CN the machine UID, not the CSR's. A CSR written to a running
  VM's signer socket came back signed through OpenBao with no CA on the host. Every pool
  member of two Cloud Hypervisor pools (twelve guests across the three hosts) and three
  gateways attested as `x509pop/banlieue-provider-cloud-hypervisor-<host>/<uid>`, the broker
  declared their node entries from `watcher.x509pop_pools`, and four claims bound to members
  on all three hosts served their egress through each host's gateway.

## Not proven

- A whole pool renewing its SVIDs on the node certificate's lifetime, and an OpenBao outage
  seen from a running guest (the consequence above, not observed).

## Questions for the maintainer, answered (2026-12-16)

1. **The provider's name in OpenBao:** the token claim (decision 4). It is the more secure of
   the two: the cluster signs the name, no operator writes a per-host mapping, and the
   auto-created entity still gives a per-host revocation.
2. **Cut-over:** recycling a deployment's existing `x509pop` guests when the template changes
   is the documented upgrade; the two shapes are not served together.
3. **Eviction by prefix:** a subcommand, dry by default (decision 5). Built as `mediatore
   revoke provider`, which bans in mediatore and prints the SPIRE evictions rather than
   performing them: the most secure shape, since the binary gains no SPIRE power and no SHA-1.
