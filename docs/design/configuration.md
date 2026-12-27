<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Configuration

The broker is configured by one YAML file, read at start (`crates/mediatore/src/config.rs`, `Config::load`). Its path is
`--config` or `MEDIATORE_CONFIG`. A file that fails any rule below stops the process before it listens: a
misconfiguration is refused, not served. The guide [Deploying](../guides/deploying.md) shows a whole deployment; this
page is the reference for what each section means and where it is read.

Every value in the example is a placeholder.

## The sections

| Section | Fields | Read by |
| --- | --- | --- |
| `trust_domain` | the SPIFFE trust domain of the deployment | the identity scheme, the mTLS verifiers ([Identity and mTLS](identity-and-mtls.md)) |
| `listen` | `user`, `sandbox`: the two listener addresses | [Broker API](broker-api.md) |
| `spire` | `workload_api_socket`; `entries.class_name` (the SPIRE Controller Manager's class) | [Identity and mTLS](identity-and-mtls.md) |
| `issuers[]` | `url`, `backend`, `client_id`, `subject_claim`, `required_group`, `required_groups`, `allow_any_authenticated`, `groups_claim`, `session`, `entra`, `ca_file`, `subject_prefix`, `subject_qualifier`, `single_account_system`, `authorized_parties`, `allow_any_authorized_party`, `key_exchange` (as below) | [Issuers and audiences](issuers-and-audiences.md) |
| `audiences[]` | `name`, `via`, `max_ttl`, `egress`, `rules`, `ca_file`, `secret_file`, `secret_header`, `secret_extra_headers`, `header`, `extra_headers`, `refresh`, `inject`, `allow_long_lived_on_vm`, `credential`, `traps_body` (`match`, the default, or `skip`:), `key_exchange` (as below) | [Issuers and audiences](issuers-and-audiences.md) |
| `sts` | `issuer`, `kid`, `signing_key_file` | the token service |
| `registries[]` | `host`, `username`, `password_file`, `reach` (`segment` or `relay`) | the pull ([The guest](guest.md)) |
| `gateways`, `gateway_inject_port` | each gateway's sandbox address and data-plane port; the inject listener's own port | [The gateway](gateway.md), [Broker API](broker-api.md) |
| `sandboxes` | `namespace`: where `POST /v1/claims` creates `AgentSandbox` resources; or `namespaces`: a map from a namespace to the groups whose members may claim there, and the issuers those groups are read from (the two are exclusive); `max_ttl_seconds`: the longest lifetime a claim may ask for (default `86400`, one day; positive); `declarative_issuers`: the issuers an `AgentSandbox` created through the Kubernetes API may name (default the one issuer, or none with two or more); `max_live_per_subject`: the live sandboxes one subject may hold (default `10`; a `namespaces` entry may set its own, and `max_live_per_service_account` for a `ServiceAccount` subject); `pending_timeout_secs`: how long a claim may stay `Pending` (default `600`), and `pools`, a map from `<namespace>/<pool>` to a pool's own `pending_timeout_secs` | [Claims and reconcilers](claims-and-reconcilers.md) |
| `watcher` | `resync_secs`, `resolve_timeout_secs`, `lease_duration_secs`; `x509pop_pools`: the pools, each as `<namespace>/<pool>`, whose machines attest with `x509pop` and never with a TPM (empty by default, every machine is `tpm`; an entry of another shape, or one listed twice, is a start error); `provider_namespace`: where a machine's `Provider` is read when the machine's own namespace holds none (decision 10; unset by default, read only for the machines of `x509pop_pools`). With `x509pop_pools` set, the Providers of every namespace are listed once per pass (for each machine's Provider and its class, which give the provider's name in the agent ID, ADR-0104), and every `Bound` claim is resolved through the machine its `status.virtualMachineRef` names; with it empty no machine and no Provider is read for a claim. The files of the SPIRE server's x509pop bundle (OpenBao's node CA) are checked with `mediatore x509pop-bundle check <file>...`, a subcommand of the same binary that needs no configuration | [Claims and reconcilers](claims-and-reconcilers.md), [the deploying guide](../guides/deploying.md#pools-whose-guests-have-no-vtpm-x509pop) |
| `store` | `namespace` (where the store's Secrets, `SandboxNode`s and `PolicyFloor`s live; required outside `dev_mode` since v0.6.4; v0.6.0 to v0.6.3 kept an unset key in the broker's home, with a warning at start; [ADR-0096](../adr/0096-the-stores-secrets-in-a-namespace-of-their-own.md)), `retention_secs` (at 900 or less the `no_record` tripwire class is not judged), `node_grace_secs`, `sealing` (`key_file` or `transit`; `transit.key_exchange`, as below) | [The store and the sealing](store-and-sealing.md) |
| `token` | `rate_per_minute`: the per-claim limit on `POST /v1/token` | [Broker API](broker-api.md) |
| `logs` | `enabled` (default `false`), `max_bytes` (the newest output kept per claim, 64 KiB to 4 MiB, default 1 MiB), `max_total_bytes` (every claim's output together, default 256 MiB, at least `max_bytes`; past it a batch is `429 log_storage_full`), `retention_secs` (default `store.retention_secs`): the workload output ring, written only for a sandbox that opted in with `workload.logs` | [The store and the sealing](store-and-sealing.md), [the store guide](../guides/the-store.md#workload-output) |
| `policy` | `trusted_keys[]` (each with an `algorithm`, `ed25519` by default or `ml-dsa-65`, ADR-0085), `signatures` (`hybrid`, the default since notaio v0.13.0, or `any`), `namespaces[]`, `egress` (`shadow` or `enforce`); `traps` (`off`, the default, `shadow` or `enforce`) and `traps_denied` (`loopback_port`, `private_range`, `unknown_host`, each `report`, the default, or `trip`): tripwires on the VM; `eligibility` (`off`, the default, or `shadow`): whether each claim's requester holds one of the groups of the policy's signed v4 bundle, recorded in one log line and acted on nowhere (built in shadow only) | [Policy](policy.md), [Tripwires](../guides/tripwires.md), [The policy bundle](../guides/the-policy-bundle.md) |
| `tripwires` | the twelve tripwire classes (`identity_shape`, `foreign_route`, `unknown_route`, `no_record`, `audience_outside_rendered`, `claim_never_issued`, `credential_outside_inject`, `deny_outside_rendered`, `gateway_port`, `gateway_output`, `pool_inbound`, `pool_output`), each `report` (the default) or `trip`; only `foreign_route`, `unknown_route` and `audience_outside_rendered` may be `trip` (`deny_outside_rendered` records only: the claim it names is the authorizer's word) | [Tripwires](../guides/tripwires.md#past-the-jail-the-twelve-classes) |
| `dev_mode` | `true` for a local run only | everywhere a peer identity could be read from a header |

## An example

```yaml
trust_domain: sandbox.home.example
listen: { user: 0.0.0.0:8080, sandbox: 0.0.0.0:8443 }
spire:
  workload_api_socket: unix:///run/spire/sockets/agent.sock
  entries:
    class_name: spire-server-spire

issuers:
  - url: https://login.home.example
    backend: sts
    client_id: mediatore
    subject_claim: preferred_username
    subject_qualifier: federated_claims.connector_id   # id <connector>/<name>, or single_account_system: true (ADR-0097)
    required_group: org:sandbox-users
    ca_file: /etc/mediatore-ca/root.pem
    session: { client_id: mediatore }       # claims from this issuer delegate a refresh token
    key_exchange: hybrid-first              # default | hybrid-only (roadmap 19, register row K-2)

# The pool and the gateways. With `gateways` set, `registries[]` is refused: a registry is an
# audience of `role: registry` the claim names, pulled through its proxy and a gateway.
gateways: ["192.0.2.10:8443", "192.0.2.11:8443", "192.0.2.12:8443"]
gateway_inject_port: 3133

audiences:
  # The registry the pool pulls from: read-only rules, its routes the puller's alone.
  - name: mirror
    via: none
    role: registry
    egress: ["mirror.example.com:443"]
    rules:
      - { method: GET, path: "/v2/**" }
      - { method: HEAD, path: "/v2/**" }
  # A person's own user name and token, placed by the gateway as Authorization: Basic.
  - name: gitserver
    via: delegated
    credential: basic
    inject: gateway
    max_ttl: 300
    egress: ["git.home.example:443"]
    rules:
      - { method: GET, path: "/*/*/info/refs" }
      - { method: POST, path: "/*/*/git-upload-pack" }

sandboxes: { namespace: sandboxes }       # or the `namespaces` map, below
store:
  namespace: mediatore-store              # required outside dev_mode; deploy/base ships it (ADR-0096)
  retention_secs: 3600
  sealing:
    transit:
      url: https://openbao.home.example
      ca_file: /etc/mediatore-ca/root.pem
      mount: transit
      key: mediatore-seal
      role: mediatore
      auth_mount: kubernetes
      key_exchange: hybrid-first          # default | hybrid-only (roadmap 19, register row K-2)
policy:
  trusted_keys:
    - { id: "notaio:v1", public_key: "<base64 of a 32-byte Ed25519 public key>" }
    # ADR-0085: notaio's ML-DSA-65 key, beside the Ed25519 one; `algorithm` is ed25519 when left out
    - { id: "notaio-mldsa:v1", algorithm: ml-dsa-65, public_key: "<base64 of a 1952-byte ML-DSA-65 public key>" }
  signatures: hybrid              # ADR-0085: hybrid (the default), both of notaio's signatures required | any
  namespaces: [sandboxes]
  egress: shadow
logs:                                     # off unless enabled
  enabled: true
  max_bytes: 1048576
  max_total_bytes: 268435456
```

## Who may claim where

An issuer states its login gate and the `sandboxes` section states where a person may create a sandbox (more details [here](../adr/0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md)).

```yaml
issuers:
  - url: https://dex.home.example
    backend: sts
    client_id: mediatore
    subject_claim: preferred_username
    subject_qualifier: federated_claims.connector_id
    # Exactly one of required_group, required_groups, allow_any_authenticated: true.
    # Any-of, exact and case-sensitive: list both spellings of a group when both are wanted.
    required_groups: ["example-org:APP_EXAMPLE_ADMIN", APP_EXAMPLE_ADMIN, APP_EXAMPLE_TEAM_A_USER]

sandboxes:
  # `namespace:` is not written with the map: there is no default namespace.
  namespaces:
    infra:
      groups: ["example-org:APP_EXAMPLE_ADMIN", APP_EXAMPLE_ADMIN]
    team-a:
      groups: [APP_EXAMPLE_TEAM_A_USER]
```

- `required_groups` admits a token that carries at least one listed value. `required_group: X` is the alias for
  `required_groups: [X]`. `allow_any_authenticated: true` is the written-down "no group gate"; `false` counts as absent.
  An issuer with none of the three, or with more than one, does not start.
- `sandboxes.namespaces` maps a namespace (an RFC 1123 label) to `groups`, a non-empty list of exact values with no
  empty or whitespace-padded entry and no repeat inside one entry. The same group may appear under several namespaces.
  An entry takes `groups` and `issuers`; a typo such as `group:` is a start error.
- `issuers` on an entry lists the `issuers[].url` values whose tokens its groups are read from
  (more details [here](../adr/0074-a-namespaces-groups-read-only-from-the-issuers-it-names.md)): a token of another issuer does not
  qualify, whatever its groups, and gets the answer of a caller without the group. With two or more issuers every entry
  writes it; with one it is optional and read as that issuer.
- `sandboxes.declarative_issuers` lists the issuers an `AgentSandbox` created through the Kubernetes API, not by
  `POST /v1/claims`, may name in `spec.subject.issuer`
  (more details [here](../adr/0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md)). Not written, it is the
  one issuer when there is one and none when there are two or more, so adding a second issuer closes that path until it
  is written; `[]` closes it. A sandbox the broker created carries the annotation `mediatore.io/front-door: api`, which
  the admission policy reserves to the broker, and is not asked. Where the list leaves an issuer out, the broker proves
  at start that the policy guards the annotation (a dry-run create it must refuse) and does not start otherwise.
- With the map set, a request must name its namespace (`namespace` in the body, `?namespace=` on `GET` and `DELETE`);
  omitted is `400 namespace_required`. A namespace outside the map, or one the caller holds no listed group for, is `403`
  on create and `404` on get and delete, with one message that names neither the groups nor the other namespaces.
  The issuer's gate still applies first: the namespace groups only narrow it.
- Without the map, `sandboxes.namespace` (default `sandboxes`) is the one namespace, open to every caller who passed
  the issuer gate, exactly as before.
- Under a map, list `policy.namespaces` explicitly when a `policy` section is present: there is no default namespace to
  fall back to, and the map does not widen it.
- `sandboxes.max_ttl_seconds` (default `86400`) is the longest lifetime a claim may ask for, with either form of the
  namespaces and with or without a policy: above it `POST /v1/claims` answers `400 ttl_exceeds_maximum` and a declarative
  `AgentSandbox` is `Failed` before any claim exists. A policy's lease only narrows it. Zero or a value that is not a
  number of seconds is a start error. The gateways' `TUNNEL_MAX_SECS` (900 seconds by default, set per gateway in its
  env file) bounds one tunnel, not a claim: a client opens a new tunnel past it, which is checked again, and a released
  claim's tunnels are cut at the gateway within one sweep, the cap being the backstop. It is read when a claim is created: lowering it leaves the claims already bound to run to their TTL
  (more details [here](../adr/0008-agentsandbox-crd-owned-by-mediatore.md)).
- `sandboxes.max_live_per_subject` (default `10`) bounds the sandboxes one issuer-qualified subject holds at once,
  `Pending` and `Bound`, counted in every namespace, through either front door. `POST /v1/claims` past it answers
  `429 too_many_sandboxes` and creates nothing; a sandbox created through the Kubernetes API past it is `Failed` with
  `too_many_sandboxes` before any claim exists. An entry of
  `sandboxes.namespaces` may set `max_live_per_subject` for that namespace and `max_live_per_service_account` for a
  subject that is a Kubernetes `ServiceAccount` (`system:serviceaccount:<namespace>:<name>`), such as a CI identity
  creating sandboxes for a team; the value of the namespace the sandbox is created in applies. Zero is a start error.
  It is a soft cap: sandboxes of one subject reconciled at the same moment can overshoot it by about one each
  (more details [here](../adr/0100-bounds-on-what-one-caller-can-make-the-broker-do.md)).
- `sandboxes.pending_timeout_secs` (default `600`) is how long a claim may stay `Pending`, counted from its creation,
  and never longer than the claim's own `ttlSeconds`: a claim of five minutes waits five minutes at most. Past it the broker releases the claim and sets the sandbox `Failed` with `PendingTimeout:` and banlieue's last
  reason. `sandboxes.pools` gives a pool its own value, keyed `<namespace>/<pool>`: `60` suits a pool that boots in a
  second, a pool that clones a VM in minutes needs more. A claim that selects its pool by label takes the default
  until a pool is chosen. Every value must be positive and below `sandboxes.max_ttl_seconds`, or the broker does not
  start.

  ```yaml
  sandboxes:
    pending_timeout_secs: 600
    pools:
      team-a/firecracker: { pending_timeout_secs: 60 }
    namespaces:
      ci:
        groups: [CI_RUNNERS]
        max_live_per_service_account: 200
  ```

## The TLS key exchange of an outbound endpoint

The clients built here to systems we do not operate offer X25519MLKEM768 first and, when the far
end has no ML-KEM, accept a classical group (roadmap 19, register row K-2). Every TLS 1.3 connection
one of them opens logs, once, the group it negotiated: `tls.group` (the rustls name, `X25519MLKEM768`
or a classical group), `tls.server` and `tls.post_quantum`. Each outbound endpoint below takes a
`key_exchange` setting:

- `hybrid-first` (the default): the hybrid first, a classical fallback;
- `hybrid-only`: the hybrid alone, so a server that does not negotiate it fails the handshake and
  the call fails closed, with an error that names the setting.

| Endpoint | Setting | Where `hybrid-only` fails |
| --- | --- | --- |
| OpenBao | `store.sealing.transit.key_exchange`, `issuers[].entra.transit.key_exchange`, `policy.audience_definitions.openbao.key_exchange` | at start |
| An identity provider | `issuers[].key_exchange`: discovery, JWKS and token requests to that issuer, with or without its `ca_file` | at the first login or refresh that fetches from it: no token of that issuer is validated |
| An audience's upstreams | `audiences[].key_exchange`: carried on each of the audience's routes (`GET /v1/me`), the guest's egress proxy reaching those endpoints with the hybrid alone, through the route's own CA or the default trust, at TLS 1.3 whatever `MEDIATORE_EGRESS_MIN_TLS` says. A `role: registry` audience's pull through the proxy follows it too. Withheld from a guest that does not send `Mediatore-Route-Fields: key_exchange` (below) | at the request: the workload gets `502`; from an older guest, `404 no_route` |
| The guest's direct pull (a pool without gateways) | `MEDIATORE_REGISTRY_KEY_EXCHANGE` (`--registry-key-exchange`) on the guest, beside `MEDIATORE_REGISTRY_CA` | at the pull: the claim ends `pull_failed` |

`hybrid-only` needs an `https` URL for OpenBao and for an issuer.

An audience defined by a signed bundle (`policy.audience_definitions.mode: bundles`) and a policy
bundle's direct egress take the setting from the bundle, not from this file: notaio v0.15.0 signs
`keyExchange: hybrid-only` on a `SandboxAudience` and on a `SandboxPolicy` egress entry, and the
broker carries it on their routes as it carries `audiences[].key_exchange`
([ADR-0089](../adr/0089-the-key-exchange-notaio-signs-is-read-from-audience-and-policy-bundles.md)).
Under `shadow` the comparison of the file with the bundle names a `key_exchange` the two disagree
on. Every broker reading the bundle runs a release that reads the field before an author writes it:
an older one refuses the bundle, and the audience or policy is unavailable there.

What does not take the setting, and keeps the logged fallback: an `inject: gateway` audience. Its
upstream TLS is originated by the gateway's Envoy, not by the egress proxy, so `key_exchange:
hybrid-only` on it is refused at start, and a bundle audience signed `hybrid-only` with gateway
placement is not taken (and one held before is withdrawn), rather than promising what nothing
there enforces.

`Route.key_exchange` is left off the wire when `hybrid-first`. A guest image older than ADR-0087
does not know the field and would ignore it, so the broker hands a `hybrid-only` route only to a
guest that says it enforces the field: the guest sends `Mediatore-Route-Fields: key_exchange` on
`GET /v1/me` ([ADR-0088](../adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md)).
From a guest that does not (an image built before ADR-0088), every `hybrid-only` route and its
endpoint are withheld: the audience is unreachable from that sandbox (the proxy answers `404
no_route`), its other audiences work, and the broker logs a warning naming the claim and the
audience, at most once a minute per claim. Rolling the pool to a current image restores it.

## What is refused at start

These rules live in `Config::parse` and the section types, so a bad file never reaches a listener:

- an audience that uses the `sts` backend with no `sts` section;
- an issuer that requires a session (`session`) with no sealing configured (`store.sealing.key_file` **or**
  `store.sealing.transit`, not both, and a transit `url` must be `https` outside `dev_mode`);
- an OpenBao endpoint or an issuer set `key_exchange: hybrid-only` whose `url` is not `https`, `dev_mode` or not;
  an `inject: gateway` audience set `key_exchange: hybrid-only`; and any `key_exchange` other than `hybrid-first`
  and `hybrid-only`;
- `inject: gateway` on an audience with no `gateways` and `gateway_inject_port`, no `egress` or `rules`, an IP-literal
  host, a `max_ttl` above 300, a gateway whose data-plane port is the inject port, or no credential to place;
- a `via: secret` or `via: delegated` audience placed by the proxy (`inject: proxy`, the default) without
  `allow_long_lived_on_vm: true`, and that key on any other audience; an audience `max_ttl` outside 1 to 3600 seconds
  (more details [here](../adr/0098-a-long-lived-credential-reaches-a-pool-vm-only-when-the-operator-says-so.md));
- an issuer whose `subject_claim` is a name (`preferred_username`, `name`, `nickname`, `given_name`) with neither
  `subject_qualifier` nor `single_account_system: true`, or with both, and a `subject_qualifier` that is not a dotted
  claim path (more details [here](../adr/0097-a-subject-is-keyed-on-an-id-one-upstream-account-system-keeps-unique.md));
- `credential: basic` on an audience that is not `via: delegated`, `inject: gateway`, header `authorization` and without a
  `refresh`;
- with `gateways` set, a registry with no `reach`, or one listed twice (Docker Hub and its API host are one host);
- an issuer with no gate (`required_group`, `required_groups` or `allow_any_authenticated: true`), with more than one,
  or with an empty or padded `required_groups` list;
- an issuer with both `authorized_parties` and `allow_any_authorized_party: true`, or an `authorized_parties` entry that
  is blank, padded or listed twice (more details
  [here](../adr/0046-who-may-claim-a-list-of-groups-and-a-namespace-to-groups-mapping.md), decision 20);
- `sandboxes.namespaces` empty, with a key that is not an RFC 1123 label, a duplicate key, an entry with no, empty,
  padded or repeated `groups`, or written together with `sandboxes.namespace`; and, outside `dev_mode`, a map on a broker
  with no Kubernetes front;
- with two or more issuers, a namespace entry without `issuers`; on any entry an empty `issuers`, a value that is not an
  `issuers[].url` byte for byte, or one listed twice (more details [here](../adr/0074-a-namespaces-groups-read-only-from-the-issuers-it-names.md));
- outside `dev_mode`, no `store.namespace` (required since v0.6.4; `deploy/base` ships `mediatore-store`); a `store.namespace` that is not an RFC 1123 label, is `default` or a namespace of Kubernetes or of the platform
  (`kube-system`, `kube-public`, `kube-node-lease`, `banlieue-system`, `notaio-system`, `spire-system`, `spire-server`,
  `spire-mgmt`), or is a namespace the file names for another purpose (`sandboxes.namespace` or a key of
  `sandboxes.namespaces`, `policy.namespaces`, `policy.audience_definitions.platform_namespace`,
  `tripwires.catalogue.namespace`, `watcher.provider_namespace`, a namespace of `watcher.x509pop_pools`) (more details
  [here](../adr/0096-the-stores-secrets-in-a-namespace-of-their-own.md));
- a `sandboxes.declarative_issuers` value that is not an `issuers[].url` byte for byte, or one listed twice (more details [here](../adr/0072-a-hand-created-sandbox-names-only-an-issuer-its-creator-can-come-from.md));
- a key the file spells wrongly at any level of `Config` and its sections, the top level included
  (`deny_unknown_fields`): a misspelt `sandboxes` is not silently the default;
- an audience field the file spells wrongly (`deny_unknown_fields`): a misspelt `inject` must not fall back to the default;
- a value of `policy.traps` other than `off`, `shadow` and `enforce`, and an unknown class or value in
  `policy.traps_denied` or `tripwires` (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md));
- `policy.eligibility: enforce`, refused as `policy.eligibility: enforce is not built: ADR-0066 is built in shadow only;
  set off or shadow`, and any value other than `off` and `shadow`;
- `trip` on a class of `tripwires` that records only: the four `segment` classes, the authorizer's two
  (`claim_never_issued`, `credential_outside_inject`), `deny_outside_rendered` (a claim named on the authorizer's word)
  and the two scoped to nothing (`identity_shape`, `no_record`), refused as `tripwires.<class>: trip is refused, this
  class records only: ...`.

`store.retention_secs` is not refused at any value. At 900 seconds or less (the claim SVID's longest lifetime) the
`no_record` class is not judged, since an honest claim released a moment ago would read as one, and the start log says
so. `policy.traps` needs the `policy` section, and so `trusted_keys`: a deployment with no signed policy cannot turn
tripwires on the VM on.

A broker that starts logs what it understood: each issuer's gate form (`required_groups`, `required_group` or
`none (explicit)`) with its group values, `single open namespace <ns>` or `map of <n> namespaces` with each namespace's
group values (configuration, never a token), the sealing mode, the egress mode, each issuer's CA, each audience served
and how, and the tripwires mode with one line per class set to `trip`. Read it off the log instead of inferring it from the start succeeding, and run **one claim** after any change
to the file, since a clean start does not show that a claim can be served (a `gateways` list with no audience of
`role: registry` starts cleanly and then refuses every claim, `registry_not_granted`).

## Rules this part keeps

- A secret is a path to a file or a reference to OpenBao, never a value in the YAML.
- A file that is wrong stops the process; nothing falls back to a permissive default.
- The configuration is read at start: changing the file means restarting the broker. A changed `ConfigMap` alone does not
  reach the running pods.

## Read next

Why it is built this way: the [decision records](../adr/0001-record-architecture-decisions.md). Guides:
[Deploying](../guides/deploying.md), [Tripwires](../guides/tripwires.md).
