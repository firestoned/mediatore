<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The policy bundle, in shadow

notaio certifies a `SandboxPolicy`: it lints it against its profile and its approved
ceiling, compiles it, signs the result and publishes it beside the policy as a ConfigMap.
The broker reads that
bundle (more details [here](../adr/0026-notaio-bundles-verified-in-shadow.md)), verifies it, keeps a version floor that survives restarts, and compares every
sandbox with it. It refuses nothing on the bundle's account: this is shadow mode, where the
broker's configuration is still the policy and the bundle says where the two disagree.
Enforcing the bundle is the next step (notaio's roadmap 00, phase 2).

This page is the operator's and the requester's side of it: installing notaio beside the
broker, which keys the broker trusts, naming a policy on a sandbox, and reading what the
comparison says.

## What shadow mode does, and does not

Does:

- verify each bundle notaio writes, under the keys you configured and nothing read from
  the cluster;
- keep, per policy, the highest bundle version it accepted, in the store with the claims,
  so an older bundle is refused after a restart too;
- record on each claim the policy a sandbox named and the bundle version current when the
  claim was created;
- compare each sandbox, on every reconcile and whenever its policy's bundle changes, with
  what the broker's configuration would allow it, and report the gaps as a condition on
  the `AgentSandbox` and a log line per gap.

Does not:

- refuse a sandbox, a claim or a token because of a bundle, a missing bundle or a gap;
- grant anything because a sandbox names a policy;
- change what the guest renders: the jail, the ruleset and the proxy's routes still come
  from `audiences[]` in `mediatore.yaml`.

The one new way to fail is at start: a `policy` section with a malformed key refuses the
start, as a malformed STS key does.

## notaio beside the broker

Install notaio from its release manifests as its install guide says (the CRDs, then the
controller and the built-in profiles, the image pinned by digest), signing with an OpenBao
transit key. `make kind-notaio` (`dev/kind/notaio-install.sh`) does exactly that in kind
and is the reference for the OpenBao side: a non-exportable Ed25519 key, a policy that
allows signing with it and nothing else, a Kubernetes auth role for notaio's
ServiceAccount.

notaio writes one ConfigMap per policy, `<policy>-bundle`, in the policy's own namespace,
labelled `app.kubernetes.io/managed-by=notaio`, with the signed envelope under
`bundle.dsse.json`. It needs its bundle Role in every namespace that holds policies
(`deploy/policy-namespace/notaio-bundles.yaml` in notaio's repository, applied per
namespace); the broker needs its read Role there too:

```sh
kubectl apply -k deploy/policy-bundles      # the Role and RoleBinding, in `sandboxes`
```

For another namespace, a two-line overlay of that directory setting `namespace:`. The
Role is `get`, `list` and `watch` on ConfigMaps and nothing else: the broker never writes
a bundle.

The name is part of what the broker checks (notaio v0.8.0): the ConfigMap
`<policy>-bundle` must hold the bundle of `<policy>`, and an audience's `<audience>-audience`
the bundle of that audience. A valid bundle copied under another name, or into an object
notaio would not have written, is refused with `WrongSubject` and the broker's log names the
object; nothing is cached and no floor moves. Copy nothing by hand: notaio writes these.

The bundle schema is v4, the only one notaio writes (the pin is notaio v0.10.0, which removed
schema v3). v4 carries the groups that may use the policy (`subjects.groups`); the broker reads
them only under `policy.eligibility: shadow`, to record who would be eligible, and refuses nothing
on their account (see "Who may use a policy, in shadow" below,
[more details here](../adr/0066-eligibility-by-group-from-the-signed-bundle.md)). Any other schema
or payload type is refused (`Schema` or `PayloadType`), with nothing cached and no floor moved; a
v3 bundle an older notaio wrote is refused on its payload type before its signature is read, so
its policy does not resolve until notaio signs it again as v4. Move notaio to v0.9.2 or later
(v4 by default) and let every policy re-sign before a broker on this pin starts; mediatore v0.5.3
and earlier still read v3.

## The keys the broker trusts

The broker trusts exactly the keys in its own configuration, never a key read from the
cluster (more details [here](../adr/0026-notaio-bundles-verified-in-shadow.md)): whoever could write a ConfigMap could otherwise choose the
policy. notaio's key id is `notaio:v<N>`, the version of its transit key, and the public
key is what OpenBao reports for that version, standard base64:

```sh
bao read -format=json transit/keys/notaio \
  | jq -r '.data.keys | to_entries | max_by(.key | tonumber) | "notaio:v\(.key) \(.value.public_key)"'
```

```yaml
# mediatore.yaml
policy:
  trusted_keys:
    - { id: "notaio:v1", public_key: "<base64 Ed25519 public key>" }
    # notaio signing hybrid (its ADR-0030): its ML-DSA-65 key too, named as such
    - { id: "notaio-mldsa:v1", algorithm: ml-dsa-65, public_key: "<base64 ML-DSA-65 public key>" }
  signatures: hybrid             # hybrid (the default): both signatures required | any (ADR-0085)
  namespaces: [sandboxes]        # default: sandboxes.namespace (no default once sandboxes.namespaces is set)
  egress: shadow                 # a bundle's direct egress at the gateway: shadow | enforce
  audiences: shadow              # the bundle as the source of a claim's audiences: shadow | enforce
  # sources: { ... }             # optional: which of those namespaces a sandbox namespace draws from (below)
```

During a key rotation list the old and the new version side by side until every bundle
has been re-signed, then drop the old one. A key that is not a key of its `algorithm`
(32 bytes for `ed25519`, the default; 1952 bytes for `ml-dsa-65`), an algorithm notaio
does not name, or an id listed twice, stops the start.

**One signing key per cluster.** A bundle names its namespace, its policy and its version,
and nothing about which cluster it was signed for, so any broker that trusts a key admits
whatever that key signed for the same namespace and policy name. Give each cluster
(production, staging, a second region) its own notaio transit keys and list only that
cluster's keys here. A bundle signed for another environment under a shared key is admitted
as a new incarnation of the policy, whatever its version.

**Naming the pair a key belongs to** (optional). Under `signatures: hybrid`, any trusted
Ed25519 key and any trusted ML-DSA-65 key complete a hybrid. During a rotation that keeps
the retired keys listed, give every key a `pair`, the same name on the two keys of one
rotation, and both halves of a bundle must then verify under one pair:

```yaml
policy:
  trusted_keys:
    - { id: "notaio:v1", pair: "2026-11", public_key: "<base64 Ed25519>" }
    - { id: "notaio-mldsa:v1", pair: "2026-11", algorithm: ml-dsa-65, public_key: "<base64 ML-DSA-65>" }
    - { id: "notaio:v2", pair: "2026-12", public_key: "<base64 Ed25519>" }
    - { id: "notaio-mldsa:v2", pair: "2026-12", algorithm: ml-dsa-65, public_key: "<base64 ML-DSA-65>" }
```

A bundle whose halves come from two pairs is refused as `Unpaired`. A `pair` on some keys
only, a pair with two keys of one algorithm, or under `hybrid` a pair without a key of each
algorithm, stops the start.

**Bounds on an envelope.** An envelope with more than four signatures, or a payload above
512 KiB of base64, is refused before any signature is checked (`TooManySignatures`,
`PayloadTooLarge`): notaio writes two, and four covers a rotation that signs under both
pairs. Verification runs off the broker's request workers, so a burst of deliveries does not
hold up accepting a connection.

**Hybrid signatures** ([ADR-0085](../adr/0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md)).
`signatures: hybrid` is the default since the release that pins notaio v0.13.0, whose
verifier requires both halves by default and whose controller signs every bundle with
Ed25519 and ML-DSA-65 (its ADR-0030). A bundle with either half missing, forged or under an
untrusted key is refused as `HybridIncomplete`, so a forger needs both an Ed25519 and an
ML-DSA-65 forgery. `hybrid` without a trusted key of each algorithm stops the start.

**Upgrading from a release that defaulted to `any`.** A `policy` section that lists
notaio's Ed25519 key alone and leaves `signatures` out stops the start after the upgrade.
Before upgrading, either add notaio's ML-DSA-65 key with `algorithm: ml-dsa-65` (once
notaio signs hybrid, which notaio v0.13.0 requires), or write `signatures: any` to keep one
signature enough for now. The safe order is two restarts: first, on the old release, add
the ML-DSA-65 key and write `signatures: any`, so nothing that was admitted is refused and
the start logs both keys with their algorithms; then upgrade, and once every bundle in the
watched namespaces carries both signatures remove the `signatures: any` line, so the
default applies.

While any broker runs `hybrid`, do not take notaio back to Ed25519 alone: every bundle it
signs would be refused, and policies stop resolving as their bundles expire. Return the
brokers to `any` first. Leaving the `policy` section out is how the broker
reads no bundle; a section without keys is refused, not read as "off".

With the section present the broker logs `policy bundle reflector running` at start, then
`policy bundle admitted` with the policy and the version for each bundle it accepts, and
`policy bundle refused; nothing changed` with the reason for each it does not. A refusal
leaves the cache and the floor as they were: an expired bundle, one signed by a key not
listed, one below the floor, one copied from another namespace are all logged and ignored.

## The version floor

Every bundle carries a version that notaio bumps when the content changes. The broker
keeps, per policy, the highest version it admitted, with the policy's incarnation (its
`uid`) and the bundle's `issuedAt`, as a `PolicyFloor` resource in the broker's namespace (more details [here](../adr/0034-the-kubernetes-api-as-the-brokers-store.md)), written before the bundle is used (decision 5). A bundle below the floor is refused as a
`Downgrade`, one from an earlier incarnation of a recreated policy as `StaleIncarnation`,
and both stay refused after a restart because the floor came back from the store. The floor
also holds the content digest of that version (`contentDigest`), and a bundle with other content
under the same version is refused as `ConflictingContent`; a floor written by an earlier release
has none, and the next bundle admitted records it. Apply the CRDs before the broker when you
upgrade: under the old schema the API server drops the field and this one check does not hold. The
rule is notaio's (`next_floor`); the store's part is a compare-and-set, so two replicas
cannot move a floor down between them. A floor is never deleted with its policy.

notaio re-signs every bundle when half its lifetime is left (the default lifetime is 15
minutes, a site value between 5 minutes and a day; the broker refuses a bundle signed to
live longer than a day, `LifetimeTooLong`, whatever signed it): the same version and content digest,
a later `issuedAt` and `notAfter`. The broker admits that refresh as it admits any bundle
at or above the floor, replaces the held copy so the new `notAfter` takes, and compares no
sandbox again, since nothing the comparison reads has changed. Expiry is strict: a bundle
past `notAfter` is gone for every reader at once, with no skew allowance, so the broker's
clock may run ahead of notaio's by less than the refresh margin (half the lifetime) or the
policy briefly reads as having no bundle (`P011`, and under the policy egress's `enforce` the
gateway's answer shrinks to the audience endpoints on its next ask). Keep both on NTP.

## Naming a policy on a sandbox

`spec.policyRef` names the `SandboxPolicy` the sandbox is under, looked up in the
namespaces the sandbox's own namespace draws its policies from: its own namespace alone,
unless the operator wrote a `policy.sources` entry for it
([which policies a namespace may name](#which-policies-a-namespace-may-name),
[more details here](../adr/0054-which-policies-a-namespace-may-name.md)). A build before namespace-scoped policies
also looked in every namespace of `policy.namespaces`; that is gone. It is optional in this
release and, like the rest of the spec, immutable after creation.

```yaml
spec:
  policyRef: { name: agents }
```

```sh
# through the API
curl -sS https://mediatore.sandbox.example/v1/claims -H "Authorization: Bearer $TOKEN" \
  -d '{ "pool_ref": "agents", "ttl_seconds": 3600, "audiences": ["api://trading-data"],
        "workload": { "image": "registry.internal:5000/sandbox/claude:latest", "args": ["sh"] },
        "policy_ref": "agents" }'

# with the CLI
mediatore sandbox create --pool agents --audience api://trading-data \
  --image registry.internal:5000/sandbox/claude:latest --policy agents
```

When the reconciler creates the claim record it looks the policy up in the bundles it
holds and writes the policy's uid and the bundle's version on the record
(`status.record.policyUid`, `status.record.bundleVersion` on the `AgentSandbox`), for the
audit and for the enforcing step.
While `policy.egress` is `shadow`, a sandbox naming a policy with no verified bundle in
its namespace's sources is admitted exactly like one naming none, with nothing recorded;
under `enforce` it is refused (below). The record is never rewritten by a later bundle.

## Which policies a namespace may name

`policy.namespaces` says where the broker reads bundles, and nothing else. Which of those
namespaces a sandbox may take its policy from is a second, separate statement (more details [here](../adr/0054-which-policies-a-namespace-may-name.md)):

- with nothing written, a sandbox finds a policy in **its own namespace only**;
- With `sandboxes.source: objects` the `namespaces` and `sources` keys are not written: a team's
  `SandboxNamespace` says it ([one object per
  team](multi-tenant-authorization.md#one-object-per-team-with-no-restart)).
- `policy.sources` gives a sandbox namespace the list of policy namespaces it draws from.

```yaml
# mediatore.yaml
policy:
  trusted_keys: [ ... ]
  namespaces: [team-a, team-b, infra-policies]   # where bundles are read
  egress: enforce
  sources:                                       # optional
    infra:
      namespaces: [infra-policies]               # the whole of where infra finds a policy
```

Here `team-a` and `team-b` have no entry: each draws from itself and from nowhere else.
`infra` has one, and the list is the whole of its sources: an entry replaces the default,
it does not add to it, so list the namespace itself if its own policies are to stay
nameable. Every listed namespace must also be in `policy.namespaces`, with the bundle
`Role` there, or the broker refuses to start. So do an empty `sources`, an entry with an
empty list or no `namespaces`, a namespace listed twice, a name that is not a DNS label,
a duplicate key and an unknown field: leaving the key out is how you say "no mapping".

The mapping is the broker's configuration and never a label or an annotation in the
cluster, for the reason the keys are: whoever could write that object would choose which
policies a tenant runs under. Review it as you review the keys.

**Within one policy namespace nothing separates tenants.** Whoever may place a sandbox in
a namespace may name every policy that namespace draws from; the broker does not check
which groups a policy was written for (the signed bundle does not carry them). If two
tenants draw from one policy namespace under `enforce`, both get every policy in it. To
keep tenants apart, give each its own policy namespace and let only that tenant draw from
it; share a namespace only for policies every tenant mapped to it is meant to have.

At start the broker logs, per namespace it knows, `policy sources: where this namespace
draws its policies from` with `namespace=` and `sources=`, and a warning, `no policy source
of this namespace is in policy.namespaces`, for one whose sources the broker does not read:
every `policyRef` there will be reported or refused. The warning does not stop the start.

What a name that does not resolve gets depends on the switch:

| | `policy.egress: shadow` (default) | `policy.egress: enforce` |
| --- | --- | --- |
| the name is in none of the namespace's sources (nowhere, expired, or only in a namespace it does not draw from) | created; `P011`; nothing recorded | refused: `400 policy_not_resolved` from `POST /v1/claims`, or the `AgentSandbox` goes `Failed` with `policy_not_resolved: no verified bundle for policy <name> in the namespaces <namespace> draws its policies from`; no claim is created |
| two of the namespace's sources hold the name | created; `P012`; nothing recorded | refused, the same answer; the order of the list never decides |
| a source has not been read yet on this replica | created; `Unknown` | held with `Unknown` / `BundlesNotRead` until it has; no claim meanwhile |
| no `policyRef` | created; `P010` | created; `P010`; the audience endpoints only |

The answer to the requester is the same whether the policy exists nowhere or in a namespace
theirs does not draw from: it never says where else a name exists. The broker's own log
does, for the operator: `policy held by a watched namespace outside this sandbox's sources`
with `held_in=` and `sources=`. Under `shadow` the API logs `enforce would refuse this
claim` for a request it would refuse.

Under `enforce` the check is made again whenever the broker answers a gateway: a claim
whose bundle was signed for a namespace outside its own namespace's sources is served the
audience endpoints only and no gateway-placed credential, and the broker logs `the claim's
bundle is outside its namespace's policy sources`. So removing a source takes effect on
running sandboxes on the gateway's next ask, as a tightened policy does; it does not fail
them. A sandbox held as `Unknown` / `BundlesNotRead` for longer than a broker start is a
watched namespace the broker cannot list: check the bundle `Role` there.

### Upgrading to a build with namespace-scoped policies

Sandboxes and policies in one namespace: nothing to write, nothing changes.

Sandboxes in one namespace and policies in another (for example a pool in the controller's
namespace and policies in `sandboxes`): this build stops finding those policies until you
say so.

1. Add the entry, the policy namespace being one already in `policy.namespaces`:

    ```yaml
    policy:
      namespaces: [sandboxes]
      sources:
        banlieue-system:                 # the namespace the sandboxes are created in
          namespaces: [sandboxes]        # where their policies are
    ```

2. Roll the image and the configuration out together. An older broker refuses to start on
   the `sources` key it does not know; a newer one without the entry applies the
   own-namespace default. A rollback removes the key with the image.
3. Read the start log: one `policy sources` line per namespace, and no warning.
4. Without the entry, under `shadow`, new sandboxes report `P011` where they reported a
   comparison. Under `enforce`, new sandboxes naming a policy are refused, and running ones
   lose the policy's direct egress and their gateway-placed credentials on the gateway's
   next ask.
5. Before turning `enforce` on with this build, or back on: one week of `shadow` with no
   `P011`, no `P012` and no `outside this sandbox's sources` line that you did not expect.

## Reading the findings

With a `policy` section configured, every sandbox carries a `PolicyConformant` condition
(decision 7), recomputed on each reconcile and whenever its policy's bundle changes. A
`Failed` sandbox keeps it, and keeps following the bundle: the verdict is about the spec,
not the claim.

| Status | Reason | Meaning |
| --- | --- | --- |
| `True` | `Conformant` | the broker's configuration allows this sandbox nothing the bundle does not |
| `False` | `Gaps` | the message lists each gap as `<code> <detail>`, separated by `;` |
| `Unknown` | `BundlesNotRead` | the broker has not finished reading the bundles of the namespaces this sandbox's namespace draws from; the message names the ones still unread |

```
$ kubectl -n agents get agentsandbox ledgers-2026-10-14 \
    -o jsonpath='{.status.conditions[?(@.type=="PolicyConformant")]}'
{"lastTransitionTime":"2026-11-02T09:14:07Z","message":"P002 max_ttl 900 for api://trading-data is above the bundle's ttlSeconds 300","observedGeneration":1,"reason":"Gaps","status":"False","type":"PolicyConformant"}
```

The codes, each also a `policy gap` warning in the broker's log with the sandbox, the
policy and the bundle version when it appears or changes:

| Code | The broker would allow |
| --- | --- |
| `P001` | an audience on the sandbox that the bundle does not list |
| `P002` | a `max_ttl` for an audience above the bundle audience's `ttlSeconds` |
| `P003` | an `egress` endpoint for an audience that the bundle audience does not list |
| `P004` | a rule for an audience that no bundle rule covers, or no rules where the bundle has some |
| `P005` | a sandbox `ttlSeconds` above the bundle's `lease.maxDurationSeconds` |
| `P006` | nothing: the bundle holds direct `egress[]`, which the broker does not provide while `policy.egress` is `shadow` (under `enforce` it does, and only an entry it cannot serve is reported, as `P007`) |
| `P010` | no `policyRef` on the sandbox |
| `P011` | a `policyRef` to no verified, unexpired bundle in the namespaces the sandbox's namespace draws its policies from |
| `P012` | a `policyRef` that more than one of those namespaces holds: the name is ambiguous and no bundle is compared |

Reading them: `P001` to `P005` are the places where `audiences[]` in `mediatore.yaml`, or
the request itself, is looser than the reviewed policy; each becomes a refusal one for one
when the bundle is enforced, so the fix is in the configuration or the policy, now, while
nothing breaks. `P006` is a policy that expects direct egress while the broker is in
`shadow`; under `enforce` the exact `host:port` entries are served to the gateway and the
proxy gets a route for each with no credential (more details [here](../adr/0030-policy-egress-enforced-at-the-gateway.md) and [here](../adr/0025-phantom-token-egress-proxy.md)), and what cannot be
served (rules, a wildcard, an IP literal) is `P007`. `P010` says the sandbox is
outside the policy altogether; `P011` that it names one notaio has not published a bundle
for, one the broker does not trust, or one in a namespace the sandbox's namespace does not
draw from: check the broker's log for the refusal, or for the `outside this sandbox's
sources` line. `P012` is two policies of one name in two of the namespace's sources: rename
one, or drop a source. Under `policy.egress: enforce`, `P011` and `P012` come with a
refused sandbox ([above](#which-policies-a-namespace-may-name)).

Two things the comparison deliberately does not claim. A bundle rule covers a broker rule
only when it admits every request the broker rule does: the same method or `*`, and a
path glob matching every path the broker's glob matches (`**` covers `*`, `*` does not
cover `**`); a covering the broker cannot prove is reported. And an audience grant without
`ttlSeconds`, whose ceiling lives in notaio's knob registry rather than in the bundle, is
not compared on `P002`.

## Proving it on a cluster

`make kind-e2e-policy` ([testing](testing.md#notaios-bundles-in-shadow)) runs this page
end to end in kind: notaio from its release signing with OpenBao, the bundle admitted and
recorded, four sandboxes with their verdicts and their claims, a newer version followed,
the earlier one replayed and refused before and after a broker restart.

## Enforcing a claim's audiences (`policy.audiences`)

Shadow mode is the default and changes nothing. With `policy.audiences: enforce` the verified bundle
of the sandbox's policy decides what a claim may use:

- the claim must name a policy (`policy_ref`, `--policy`): `400 policy_required`, and a declarative `AgentSandbox` without one fails;
- the policy must resolve to a verified, unexpired bundle: `400 unknown_policy`. Until every watched namespace has been listed once the
  answer is `503 policy_not_synced` and nothing is created, and a declarative sandbox is held rather than failed;
- every audience must be one the bundle grants, else `400 unknown_audience`, the same answer as an audience that does not exist;
- `ttl_seconds` must fit the bundle's `lease.maxDurationSeconds`: `400 ttl_exceeds_policy`. The broker's own
  `sandboxes.max_ttl_seconds` (one day by default) applies as well, with or without a policy, so the bound is the
  smaller of the two (`400 ttl_exceeds_maximum`).

What the claim then gets is the bundle's grant **bounded by the broker's own configuration**, never wider than either: a bundle rule is
kept only if the audience's own `rules` in `mediatore.yaml` (its ceiling) cover it, and a grant with no rules reads as the ceiling; a grant
whose rules all fall outside the ceiling makes the audience unusable (never an empty, every-path list); the audience's endpoints are those
the grant lists; and a credential lives at most the grant's `ttlSeconds`. The proxy's routes, the gateway's routes, the tunnel allowlist and
every token or credential read the **current** bundle at each ask, so a policy that tightens narrows running claims on their next ask, and a
bundle that is missing, expired or unverified takes the audiences away (fail closed). A claim created before `enforce`, with no recorded
policy, loses its audiences the same way.

Roll it out as the policy egress's egress was: `shadow` everywhere, read the `P001` to `P005`, `P010` and `P011` lines and conditions for a week,
make sure no live claim lacks a policy, then `enforce` in dev and each tier in turn. Setting `shadow` again restores today's behaviour on the
next ask. The cost is a dependency: under `enforce` a notaio outage longer than the bundle lifetime (15 minutes by default), or a broker clock
ahead of notaio's by more than the refresh margin, takes the audiences away from every claim under a policy.

## A running claim and a newer bundle (`policy.follow`)

Under `policy.audiences: enforce` every answer for a claim reads its policy's **current** bundle. The guest, though, renders its
ruleset, its proxy's routes and rules and Landlock's ports once, from its first `GET /v1/me`, and the lease is checked only at the
claim. A running claim follows a
newer version only while it is still inside it:

- the policy's name still resolves, in the namespace's sources, to the claim's policy, and `ttl_seconds` fits the newer lease;
- nothing the guest was handed (kept on the record as `status.record.rendered` at its first `GET /v1/me`) is wider than the newer
  version allows: every route's rules covered, every destination still served.

Otherwise, under `policy.follow: enforce` (which bites only with `policy.audiences: enforce`), the mint answers `403 policy_changed`
with the reason, the gateway denies the claim as it does a released one, and the sandbox's `PolicyFollowed` condition is `False`
with `Refused`, the reason and both versions. The refusal is final for the claim; its owner claims again, and tokens already minted
run out. Under `shadow` (the default) nothing is refused: the same line is logged with `enforced=false` and the condition reads
`WouldRefuse`, cleared once the claim is inside again. A claim whose guest rendered under a broker older than following a newer bundle has no
`rendered` and is refused as `rendered_unknown` at the first changed version. Roll it out after `policy.audiences`: shadow for a week,
read the `WouldRefuse` conditions, then `enforce`.

## Audience definitions from notaio (`policy.audience_definitions`)

An audience's definition (its backend, where its credential is placed, its endpoints, the widest
rules and token any grant may have) can come from notaio as a signed audience bundle instead of
from `audiences[]` in `mediatore.yaml` (more details [here](../adr/0055-audiences-from-signed-sandboxaudience-bundles.md)). notaio publishes one `<audience>-audience` ConfigMap per `SandboxAudience`, the
envelope under `audience.dsse.json`, once `NOTAIO_AUDIENCE_PLATFORM_NAMESPACE` is set on its side.

```yaml
# mediatore.yaml
policy:
  trusted_keys: [ ... ]                  # the same keys verify both kinds of bundle
  audience_definitions:
    mode: shadow                         # config (default) | shadow | bundles
    platform_namespace: sandbox-platform # must match NOTAIO_AUDIENCE_PLATFORM_NAMESPACE
    credential_refresh_secs: 60          # default 60
    team_internal_endpoints: false       # default false: a team audience may not name a cluster-internal host
    # openbao:                           # only for platform audiences whose credential is in OpenBao KV
    #   url: https://openbao.home.example:8200
    #   role: mediatore                  # the Kubernetes auth role (auth_mount, token_file, ca_file, key_exchange as for transit)
```

- **`config`** (or no `audience_definitions`): `audiences[]` serves and no audience bundle is read.
- **`shadow`**: the broker reads audience bundles in the platform namespace, in every sandbox
  namespace and in every `policy.namespaces` entry, verifies each (payload type, a trusted key, schema, digest, lifetime) and keeps a version
  floor per audience in the store beside the policy floors. `audiences[]` still serves.
- **`bundles`**: the catalog serves, in the API (`POST /v1/claims`, `POST /v1/token`, `GET /v1/me`,
  the gateway's allowlist and credential routes) and in the watcher, and `audiences[]` must be
  empty. A definition change reaches a claim at its next ask, with no restart. Until the platform
  namespace and a claim's namespace have been listed after a start, the API answers `503
  audiences_not_synced` and the watcher holds the sandbox. A `secret` audience whose credential is
  not readable answers `503 credential_unavailable`. Not served yet, and refused when admitted
  (`NotBuilt`): a `caRef` with `placement: gateway`, `keyExchange: hybrid-only` with
  `placement: gateway`, and an operator-held credential in `basic` format.
- **An upstream on your own PKI** (`caRef`, notaio v0.10.0, more details [here](../adr/0084-a-bundle-audiences-ca-reference-is-read-live-and-pinned-on-its-route.md)):
  put the CA bundle in a ConfigMap in the audience's namespace, and set `spec.caSha256` on the
  `SandboxAudience` to the SHA-256 of its exact bytes
  (`kubectl get configmap <name> -o jsonpath='{.data.<key>}' | sha256sum`). The broker reads the
  ConfigMap with the credentials, and the proxy trusts those certificates and nothing else for the
  audience's endpoints, only while the bytes match the signed digest. A `caRef` with no digest, a
  ConfigMap rewritten without signing again, or one that cannot be read for two refresh periods
  leaves the audience with no route and `503 credential_unavailable`; it is never served against the
  public roots. To rotate the CA without a gap, put the new bundle under a second key, point the
  `SandboxAudience` at it with its digest, then remove the old key.
- **An upstream reached post-quantum only** (`keyExchange: hybrid-only`, notaio v0.15.0, more
  details [here](../adr/0089-the-key-exchange-notaio-signs-is-read-from-audience-and-policy-bundles.md)):
  set it on the `SandboxAudience` spec, or on a `SandboxPolicy` `spec.egress[]` entry, and the
  egress proxy offers that upstream X25519MLKEM768 alone and refuses one without ML-KEM, as
  `audiences[].key_exchange` does in the file. A guest image that does not declare the field is
  handed no route there (ADR-0088). Upgrade every broker that reads the bundle first: an older one
  refuses the bundle (`audience-bundle/v3`, bundle v5), and the audience or policy is unavailable
  there. Under `policy.follow: enforce` a running claim whose policy tightens an upstream to
  `hybrid-only` is refused `policy_changed` at its next ask.

An audience in the platform namespace is a platform audience, usable from every namespace; one in any
other namespace is a team audience, usable only by claims in that namespace. The kind comes from the
namespace, never from a field of the bundle. The broker checks each definition again as notaio does: a
team audience's backend is `secret` or `none` and its credential is never in OpenBao; no header is
reserved (`host`, `content-length`, `proxy-authorization` and the rest); every endpoint is an exact DNS
`host:port`. A team audience may not name a cluster-internal host (a single label, `localhost`, or a
name under `.localhost`, `.svc` or `.cluster.local`): such a definition is not taken (`L017`, "a
cluster-internal name") unless `team_internal_endpoints: true`, which a test cluster whose upstreams
are Services sets. A platform audience is the operator's and may name one. A name or an endpoint that two audiences share is refused, for both, from every namespace
that can see both, and nowhere else.

**A registry audience.** Since notaio v0.9.1 a `SandboxAudience` may carry
`role: registry`, and notaio signs it under `sandbox.firestoned.io/audience-bundle/v2` (an API
audience, the field absent, stays `v1`, byte for byte). The broker reads the role from the signed
definition and serves it as it serves a file audience of `role: registry` (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)):
with `gateways`, a claim may pull only from a registry one of its own registry audiences serves
(`registry_not_granted` otherwise, at `POST /v1/claims` and in the watcher), the audience's routes
are the puller's alone (`404 pull_only` to the workload, absent from the jail's egress), and a
gateway-placed one must be named by a claim whose image is on it. It checks notaio's `L037` again:
at least one endpoint and at least one rule, every rule `GET` or `HEAD` under `/v2/`; anything else
is not taken (`L037`). That is stricter than the file, which allows a registry audience with no
rules. A registry on your own PKI is a `caRef` with its signed `caSha256` and `placement: proxy`,
as above.

```yaml
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata: { name: mirror, namespace: sandbox-platform }   # a platform registry; a team one lives in its namespace
spec:
  role: registry
  credential: { backend: none, placement: proxy }          # an anonymous pull-through mirror
  endpoints: ["registry.example.com:443"]
  rules:
    - { method: GET, path: "/v2/**" }
    - { method: HEAD, path: "/v2/**" }
  maxTtlSeconds: 300
```

**A mirror with no credential, and a registry that challenges anyway** (more details [here](../adr/0082-a-registry-audience-with-no-credential-answers-a-bearer-challenge-anonymously-at-the-proxy.md)).
A pull from a registry audience with no credential (`backend: none`) is sent with no `Authorization`
header, as it always was. Some registries answer even an anonymous pull with `401` and a
`WWW-Authenticate: Bearer realm=...` challenge: their anonymous mode is a token that anyone can ask
for. Then, and only then, the claim's egress proxy fetches that token itself from the challenge's
realm (a `GET`, no credential, one request per repository, kept at most five minutes) and sends the
request again with it; the puller never sees the challenge or the token. The realm is a second host,
so it must be in the claim's allowlist: list its `host:port` in the policy's direct `egress` (and in
its ceiling's `egressHosts`). A realm the claim does not list is never contacted; the pull ends
`pull_failed` and the proxy's log says which host to add. A registry that serves a header-less pull
needs none of this.

The broker needs the bundle `Role` of `deploy/policy-bundles` in the platform namespace and in each
sandbox namespace it does not already read policies in. At start it logs `policy.audience_definitions
(ADR-0055)` with the mode, the platform namespace and the namespaces read, then `audience definition
admitted` with the namespace, name, kind, role and version of each bundle it takes, `audience bundle
refused; nothing changed` for one that does not verify, and `audience definition not taken` with the
rule (`L022`, `L023`, `L026`, `L017`, `L037`) for one that verifies but breaks a rule; that one also withdraws
any earlier definition of the audience.

Each admitted audience with a credential source has its credential read, under `shadow` as well,
so the access is proven before `bundles` serves from it: a team audience's Secret with a `get` by
name in its own namespace, a platform audience's from its Secret in the platform namespace or from
OpenBao KV. Every `credential_refresh_secs`, and at once when a definition changes. The broker needs
the `deploy/audience-credentials` Role in each namespace that holds such a Secret, with
`resourceNames` replaced by those Secrets' names (an empty list would grant them all, so the
component ships a name that matches nothing). The log says `audience credential read (ADR-0055)` the
first time and after a failure, and `audience credential not read (ADR-0055)` with `reason` (`not
found`, `denied`, `unavailable`, `malformed`, `no reader for this source`) when a read fails; never
the Secret's name, the path or the value. A failed read keeps the last good value for two refresh
periods, then the audience has no credential until a read succeeds.

Under `shadow`, once every namespace has been listed, each audience gets one `audience shadow
(ADR-0055)` line whenever its verdict changes: `matches the file`, `differs from the file in:` and
the fields (`role`, `backend`, `placement`, `format`, `header`, `extra_headers`, `endpoints`, `rules`,
`max_ttl`), `in the file, no platform definition`, or `would appear:` for a definition the file does
not have. A matching verdict is `info`; the others are `warn`. Neither a credential nor where it is
read from is ever logged. Run `shadow` until no audience logs a difference before `bundles` is built
and switched on: remove `audiences[]` and set `mode: bundles`. That switch is the last rollout an
audience needs.

## Traps: not in the bundle

An earlier design put a deployment's own catalogue of tripwires in a `traps` section of the signed policy bundle,
with admission refusing an entry that overlaps a grant as `P017`. **That decision is superseded**
by a later one (2026-11-28, more details [here](../adr/0080-the-deployments-trap-catalogue-read-by-the-broker-alone-each-claim-handed-a-slice.md)): a policy bundle is published as a ConfigMap in the policy's namespace, readable by
the tenants who create sandboxes there and by anyone bound to the built-in `view` role, and a
catalogue its attackers can read is worth little. The catalogue is not in a policy bundle at all,
and neither the section nor `P017` is asked of notaio.

The catalogue is an object of its own, read by the broker alone, and each claim's guest is handed
a slice of it, never the whole: see
[Tripwires, the deployment's catalogue](tripwires.md#the-deployments-catalogue). Today it
comes from a file the operator mounts from a Secret of the broker's namespace
(`tripwires.catalogue.source: file`); a catalogue signed by notaio, as a kind of its own, is
decided and waits on notaio.

What else holds:

- The body mark is `audiences[].traps_body: skip` in the broker's own file under
  `audience_definitions.mode: config` and `shadow`, and under `bundles` the `SandboxAudience`'s own
  `traps.body: skip`, which notaio (v0.12.0 and later) signs beside the definition and publishes
  for a policy only when that policy's Security ceiling approves it. Every `policy.traps` mode
  starts under every `audience_definitions` mode.
- `policy.traps` itself lives in this file's `policy` section, so it needs `trusted_keys` even
  though no bundle carries a trap.

## Who may use a policy, in shadow
A schema v4 bundle lists the identity provider groups whose members may claim a sandbox under the
policy (`subjects.groups`; `[]` means nobody). eligibility by group makes that list a rule
the broker applies at the front door. It is **built in shadow only**: the broker judges every claim
and writes what it found, and refuses, delays or changes nothing. The switch is
`policy.eligibility`:

```yaml
policy:
  trusted_keys: [...]
  eligibility: shadow   # off (the default) | shadow; enforce is not built and does not start
```

Under `shadow`, each `POST /v1/claims` writes one line, after the namespace check:

```text
INFO policy eligibility decision (ADR-0066, shadow): recorded, nothing refused mode=shadow eligibility="not_eligible" code=P015 reason="none" path="front_door" namespace=team-a sandbox=None policy="agent" policy_namespace="policies" bundle_version=Some(7) issuer=https://dex.example.com subject=octocat matched_group="none" policy_groups=Some(2)
```

- `eligibility="eligible"` names in `matched_group` the one group of the policy's list the
  requester holds (a value of the signed bundle);
- `eligibility="not_eligible"`, `code=P015`: the requester holds none of them. `policy_groups`
  says how many the policy lists, so `Some(0)` is the empty list, nobody;
- `eligibility="not_judged"` with a `reason`: `no_policy_ref`, `policy_not_resolved`,
  `no_subjects` (`code=P016`: a payload that is not schema v4, which the verifier refuses, so not
  seen in practice; up to mediatore v0.5.3 a v3 bundle was admitted and said `v3_bundle` here), or
  `no_groups` with `path="declarative"`, below.

`sandbox` is `None` at the front door, which names the sandbox after the check, and the
sandbox's name on the declarative path.

The line never carries a token, the requester's own group list, or the policy's list.

**Spelling.** The groups compared are the validated token's, exactly as its issuer spells them,
the same list the issuer's gate and `sandboxes.namespaces` read. The `subject_prefix` is never
added or stripped (group qualification qualifies groups in minted tokens only). A policy that lists
`dex:platform` does not admit a Dex token's `platform`: list the spelling the issuer sends, and
both spellings where two connectors send different ones. Under a namespace map the token's issuer is
one the namespace entry lists (more details [here](../adr/0074-a-namespaces-groups-read-only-from-the-issuers-it-names.md)); under the single-namespace form a name is read from every
issuer the broker trusts, and the line's `issuer` says which one matched.

**The declarative path is not covered.** A sandbox created through the Kubernetes API carries no
groups the broker could read. Under `shadow` the reconciler writes one line for it, before its claim
exists, with `path="declarative"` and `reason="no_groups"`; that path stays governed
by Kubernetes RBAC and the admission policy.

**Rolling it out.** With every policy signed as v4 (above), set `policy.eligibility: shadow`.
Read the lines: every `not_eligible` is a claim `enforce` would refuse once it is built. There is no
metric: the broker has no metrics facility yet (roadmap 15), so the log line is the signal.

## The guest checks the bundle too

Everything above is the broker's reading of the bundle, and a sandbox VM takes the broker's word for
it. With notaio's public keys in the VM's own configuration the guest does not: it asks the broker for
the claim's signed bundle, verifies it, and refuses the claim unless every route, every destination
and the deadline it was handed lie inside it
(more details [here](../adr/0119-the-guest-verifies-the-signed-policy-bundle-before-it-serves-a-claim.md)).

The keys are a file in the pool's deployment layer. They are the same keys as `policy.trusted_keys`,
written a second time on purpose: a key the broker handed out would prove nothing about the broker.

```json
{
  "trusted_keys": [
    { "id": "notaio:v1", "algorithm": "ed25519", "public_key": "<base64 Ed25519 public key>" },
    { "id": "notaio-mldsa:v1", "algorithm": "ml-dsa-65", "public_key": "<base64 ML-DSA-65 public key>" }
  ],
  "signatures": "hybrid",
  "max_lifetime_seconds": 900,
  "policies": ["sandboxes/research-agent"]
}
```

| Field | Meaning |
| --- | --- |
| `trusted_keys` | as `policy.trusted_keys`, `pair` included |
| `signatures` | `hybrid` (the default) or `any`, which the guest logs as a warning |
| `max_lifetime_seconds` | the longest life a bundle may be signed for; a day by default. Set it to notaio's own (`NOTAIO_BUNDLE_LIFETIME_SECONDS`, 900 by default): a VM keeps no version floor, so this is how old a replayed bundle can be |
| `policies` | the policies this pool may run, `<namespace>/<name>` or `<namespace>/*`. Left out, any policy the keys signed. Set it: it is what keeps a claim from being run under another team's policy |

The guest reads `/etc/mediatore/bundle-trust.json`, or the path in `MEDIATORE_BUNDLE_TRUST`. With the
file there it enforces. A path that is named and missing, and a file that does not parse, stop the
guest before it registers, so the pool never hands that member out. With no file it logs
`no bundle trust file` at every start and verifies nothing.

**Turn it on in this order:**

1. Upgrade the CRDs and the broker.
2. Set `policy.audiences: enforce` and `policy.egress` to what you run, and give every sandbox a
   `policyRef`. Without `enforce` the broker does not narrow a claim to its policy, and the guest
   refuses the claim it would have over-served; a claim with no policy is always refused.
3. Roll the pools to a guest image of this release, without the file.
4. Add the file to one pool's layer, watch a claim through, then add it to the rest.

To go back, remove the file from the layer. **When notaio's keys rotate**, add the new pair to the
file on every pool before notaio signs with it, and remove the old pair afterwards.

A refused claim ends, and `mediatore sandbox get` shows `reason=policy_refused` with one word:

| `error` | Meaning | Look at |
| --- | --- | --- |
| `missing` | the broker sent no bundle | the sandbox's `policyRef`, whether the bundle expired, the broker's release |
| `invalid` | the bundle did not verify, or its policy is not in `policies` | the keys in the file, `max_lifetime_seconds`, the VM's clock |
| `outside` | the broker handed more than the policy signs | `policy.audiences`; if it is `enforce`, treat this as an incident |

The guest's journal says which check, on which route. A `mediatore` CLI of v0.6.5 or older cannot read
this reason and `sandbox get` fails with `unknown variant`: upgrade it with the broker.

What it does not cover: the guest is told which bundle is the claim's, so `policies` is the only bound
on that choice; an audience's CA, credential placement and key exchange, the image, the command and
the subject are still the broker's word; and a running claim is checked once, at its start.

## What comes next

`policy.audiences` enforces a claim's audiences, rules, endpoints and lifetimes (above), and `policy.sources` decides which namespace may
name which policy (above). Still shadow-only: eligibility by group from the bundle (above: recorded, `enforce` not built), a default
policy per namespace applied without being named, and removing `egress` and `rules` from the broker's configuration (the audience's
`rules` stay as the ceiling for now). Until `policy.audiences` is `enforce` in your environment, the condition on the sandbox is the
list of what would break.
