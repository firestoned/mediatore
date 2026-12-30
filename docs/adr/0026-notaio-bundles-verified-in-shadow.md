<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0026: notaio's policy bundles, verified by the broker and compared in shadow

**Status:** Implemented · **Date:** 2026-11-01 · **Implemented:** 2026-11-02 (roadmap 09; the threat-model pass of that day) · **Amended:** 2026-11-05 (decision 6: a `policyRef` resolved across the watched namespaces, from the first live run) · 2026-11-09 by
[ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md) (decision 5: the floor is a
`PolicyFloor` resource, moved by compare-and-set on `resourceVersion`) · 2026-11-19 by
[ADR-0054](0054-which-policies-a-namespace-may-name.md) (decision 6: a `policyRef` is resolved
in the sources of the sandbox's namespace; the resolution across the watched namespaces is
withdrawn) · 2026-11-28 (decision 1: the pin is notaio v0.9.0, bundle schema v3 and v4 both
admitted, v4 not required; the same day v0.9.1, which adds the registry audience of notaio
ADR-0022) · 2026-12-04 by
[ADR-0085](0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md)
(decision 2: each trusted key names its algorithm, `ed25519` or `ml-dsa-65`, and
`policy.signatures: hybrid` requires both of notaio's signatures) · 2026-12-29 (decision 5: the pin is
notaio v0.17.0, and the floor keeps the content digest, so other content at the held version is
refused as `ConflictingContent`; a floor without one takes the next bundle and records it; the same
day v0.18.0, whose verifier is unchanged) and by
[ADR-0119](0119-the-guest-verifies-the-signed-policy-bundle-before-it-serves-a-claim.md)
(decision 1: the verifier's keys and bounds move to `mediatore-bundle`, which the guest links)

Roadmap 09, the first step of notaio's roadmap 00 (M3, "integrate the consumers"), phase 1.
Decides notaio's question D3 (where a sandbox names its policy) for this phase. Amends
[ADR-0008](0008-agentsandbox-crd-owned-by-mediatore.md) (a new, optional, immutable field on
`AgentSandbox`) and [ADR-0012](0012-persistent-store.md) (a new table). Changes nothing
about what the broker admits or mints: every decision here is observation, and the broker's
`audiences[]` configuration stays the authority until the enforcing ADR.

## Context

The broker's configuration is the sandbox policy today. Per audience it holds the backend, a
`max_ttl`, the `egress` endpoints the guest admits and the `rules` the egress proxy enforces
([the egress proxy](0025-phantom-token-egress-proxy.md)). Changing any of it is a change to the broker's
deployment, reviewed as such and checked by nothing.

notaio compiles a `SandboxPolicy` into a signed bundle and publishes it, per policy, in a
ConfigMap `<policy>-bundle` (key `bundle.dsse.json`, label
`app.kubernetes.io/managed-by=notaio`) in the policy's namespace. The bundle is a DSSE envelope
over the effective policy: per audience its access, scopes, `ttlSeconds`, `endpoints` and
`rules` (bundle schema v3, in the broker's own `{ method, path }` rule shape, a notaio decision);
direct `egress[]`; the lease's `maxDurationSeconds`; the policy's namespace, name and `uid`; a
version that only goes up; and a `notAfter`. It is signed by a key in OpenBao transit that notaio
holds no copy of, and the policy behind it was reviewed in a policy repository, linted against a
Security-approved ceiling and applied only by GitOps. notaio ships the verifier,
`sandboxpolicy-bundle`, for consumers to link (a notaio decision: a git dependency on a release
tag), with conformance vectors every consumer's verifier must agree with, and a version floor
(a notaio decision) that stops a consumer accepting an older, looser bundle after a newer one.

Nothing reads the bundle. The research agent walkthrough says so in its section 5: the policy
someone reviewed and the policy the broker applies are two documents, and nothing tells when
they differ. Moving the authority to the bundle in one step would refuse, on the first day,
every sandbox whose configuration and policy disagree, and the first time anyone would learn
where they disagree is from refused sandboxes. This ADR reads the bundle first and reports.

## Decision

1. **The verifier is notaio's, linked, not rewritten.** `sandboxpolicy-bundle` as a git
   dependency pinned to a notaio release tag, notaio's repository added to `allow-git` in
   `deny.toml`. It brings `ed25519-dalek`, new here, and no `kube`, `schemars`, `ring` or
   `openssl-sys`; `cargo deny` stays as strict as it is. A bump of the tag is an ordinary
   dependency change, reviewed with the release notes of the notaio version it moves to. The
   conformance vectors run in this repository's tests through the same calls the broker makes,
   so the broker is shown to reach notaio's verdict on every vector, at the pinned tag.

   *Amended 2026-11-28: the pin is notaio v0.9.0, the release that verifies bundle schema v3
   and v4 (a notaio decision, release N of its rollout). Both are admitted through the same
   `admit`, each under its own payload type; `min_schema` stays at notaio's default, v3, so v4
   is not required, and a v4 bundle is read exactly as its v3 twin (the `subjects` it adds are
   carried, not enforced: that is [the eligibility by group](0066-eligibility-by-group-from-the-signed-bundle.md)).
   Any other schema or payload type is refused. The conformance tests run notaio's v3 and v4
   vectors separately and check every accepted vector against the kit's schema of its version
   (`crates/mediatore-policy/src/lib.rs`).*

   *Amended 2026-11-28, later the same day: the pin is notaio v0.9.1. The policy bundle is
   unchanged; the release adds `role: api | registry` on an audience definition and the
   `audience-bundle/v2` schema a registry definition is signed under (a notaio decision), which the
   broker reads under [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md) and
   [the image pull through the proxy](0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)
   as amended that day.*

   *Amended 2026-11-30: the pin is notaio v0.9.2, which signs schema v4 by default and still
   reads v3 (release N+1 of notaio's rollout); no API change.*

   *Amended 2026-11-30, later the same day: the pin is notaio v0.10.0 (release N+2), which removed schema v3: its
   types, payload type and conformance vectors are gone, `subjects` is required on every bundle,
   and `verify_bundle` refuses a v3 envelope on its payload type before the signature is read
   (`PayloadType`). The broker therefore admits schema v4 alone; a v3 bundle an older notaio left
   in a ConfigMap is refused with nothing cached and no floor moved, so its policy does not
   resolve until notaio signs it again. The conformance tests run notaio's 23 vectors, all v4
   but `v3-refused`, through one admission (`crates/mediatore-policy/src/lib.rs`), and the kind
   policy tier runs once, against notaio as released.*

2. **The trusted keys are configuration, never cluster state.** A new `policy` section:

   ```yaml
   policy:
     trusted_keys:
       - id: notaio:v1                 # notaio's key id: transit key name and version
         public_key: <base64 Ed25519>
     namespaces: [sandboxes]           # default: [sandboxes.namespace]
   ```

   A key read from the cluster could be replaced by whoever can write the object it lives in,
   and would then choose the policy. Listing two versions of the key covers a rotation: the
   operator adds the new version, notaio re-signs every bundle with it, the old version is
   removed. A key that does not decode to 32 bytes, or a duplicate `id`, refuses the start
   (*amended 2026-12-04 by ADR-0085: a key is checked against its configured `algorithm`, and
   an ML-DSA-65 key is 1952 bytes*). An
   empty or missing `policy` section turns the whole of this ADR off: no watch, no comparison, no
   condition, exactly today's broker.

3. **Bundles are read by a reflector on the ConfigMaps notaio labels,** in each namespace of
   `policy.namespaces`, on the roadmap 03 controller loop. RBAC is a Role per listed namespace
   granting `get`, `list` and `watch` on ConfigMaps, and nothing else: the broker can neither
   write a bundle nor read any other kind there. A ConfigMap that is not a bundle notaio would
   write (no `bundle.dsse.json`, an envelope that does not parse) is logged and ignored.

4. **Verify, decide the floor, persist, then use.** For each bundle the broker verifies the
   envelope against the configured keys at the current time, applies notaio's floor rule (the
   same `uid` may not go down; a new `uid` is accepted only if issued after the held one), writes
   the new floor to the store, and only after the write succeeds puts the verified payload in the
   in-memory cache the comparison reads. A bundle refused at any step is logged with its reason
   (the error name the conformance vectors use) and changes nothing; an expired bundle is dropped
   from the cache. Every replica runs this, so each has the cache it will need when the bundle
   is enforced; the floor is shared, in the store.

   The floor rule is notaio's, not re-implemented: notaio's `VersionFloor` trait is synchronous
   and `ClaimStore` is async, so notaio exposes the decision as a pure function (the held entry
   and a verified payload in; the next entry or a refusal out), released as a patch, and its own
   `accept` uses it. The store applies it inside one transaction that reads the held row and
   writes the next one, so two replicas racing on the same bundle cannot move the floor down.

5. **The floor lives in the store** (amends [the sealed store](0012-persistent-store.md)). A `policy_floors` table keyed by
   (`namespace`, `name`), holding `uid`, `version` and `issued_at`, in the SQLite and PostgreSQL
   migrations and in the store conformance suite. It survives broker restarts with the claims,
   which is the point: a broker that forgot its floor could be handed an older bundle that is
   still signed and inside its validity. Rows are not deleted with their policy (a notaio decision, consequences); they are a few dozen bytes each. `dev_mode`'s memory store keeps
   them in memory, as it keeps the claims.

   *Amended 2026-11-09 by [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md): there
   is no table. The floor is a `PolicyFloor` resource in the Kubernetes API, one per
   (namespace, name), and decision 4's compare-and-set is an update conditioned on its
   `resourceVersion` (`crates/mediatore-claims/src/kubestore.rs`); a replica that lost the race
   gets the API server's `409`.*

6. **A sandbox names its policy with `spec.policyRef`** (amends [the sandbox CRD](0008-agentsandbox-crd-owned-by-mediatore.md); notaio's D3). The name
   of a `SandboxPolicy`, resolved in the sandbox's own namespace first and then across
   `policy.namespaces` in their listed order (amended 2026-11-05: the first live run had the pool
   and its sandboxes in the controller's namespace and notaio's policies in `sandboxes`, as the
   section's default already suggests, and a lookup bound to the sandbox's namespace found
   nothing; the bundle names its policy's namespace and `uid`, so the record stays exact).
   Immutable, as the whole spec already is
   under the [the sandbox CRD](0008-agentsandbox-crd-owned-by-mediatore.md) admission policy. Optional in this ADR: a sandbox without one is reported
   (decision 7), never refused, so no existing sandbox or client breaks. The claim record gains
   the policy's `uid` and the bundle version current when the claim was created, for the audit
   and for the enforcing ADR. Who may name which policy (eligibility by group, notaio's K7.2) is
   the enforcing ADR's: in shadow, naming a policy grants nothing.

   *Amended 2026-11-19 by [the policy namespaces](0054-which-policies-a-namespace-may-name.md): the
   resolution across `policy.namespaces` that the 2026-11-05 amendment introduced is
   withdrawn. A `policyRef` is resolved in the namespaces the sandbox's own namespace draws
   from: itself alone by default, or the list the operator writes for it under
   `policy.sources` (`PolicySources` and `BundleCache::resolve`,
   `crates/mediatore-claims/src/policy.rs`). The deployment that amendment was written for,
   sandboxes in one namespace and policies in another, writes a `sources` entry.
   `policy.namespaces` says where bundles are read and nothing else. The question the last
   sentence deferred is answered at the level of the namespace: whoever may place a sandbox
   in a namespace may name every policy that namespace draws from. Eligibility by group is
   still not decided and not built ([the policy namespaces](0054-which-policies-a-namespace-may-name.md) decision 7). And "naming a policy grants
   nothing" holds in shadow only: under `policy.egress: enforce` the name decides the direct
   egress and the placed audiences a claim gets, and a name that does not resolve is refused
   at creation.*

7. **The comparison reports every way the broker would allow more than the bundle,** on each
   reconcile of a sandbox and whenever its policy's bundle changes. Each gap has a stable code:

   | Code | The broker would allow |
   | --- | --- |
   | `P001` | an audience on the sandbox that the bundle does not list |
   | `P002` | a `max_ttl` for the audience above the bundle audience's `ttlSeconds` |
   | `P003` | an `egress` endpoint for the audience that the bundle audience does not list |
   | `P004` | a rule for the audience that admits a request no bundle rule admits, or no rules where the bundle has some |
   | `P005` | a sandbox `ttlSeconds` above the bundle's `lease.maxDurationSeconds` |
   | `P006` | nothing: the bundle holds direct `egress[]`, which the broker has no way to provide |
   | `P010` | no `policyRef` on the sandbox |
   | `P011` | a `policyRef` to no bundle in the cache (no policy, or none that verified and is unexpired) |

   `P004` compares rules as sets of `(method, path-glob)` and reports a broker rule unless a
   bundle rule covers it (same or `*` method, a path glob that matches every path the broker's
   does); a rule it cannot prove covered is reported, never assumed fine. The broker has no
   metrics endpoint, so gaps surface twice: a log line per gap with the code, the sandbox, the
   policy and the bundle version, and a `PolicyConformant` condition on the `AgentSandbox`,
   `True` with no gaps, `False` with the codes in its message, `Unknown` while `policy` is
   configured but no bundle has been read yet. Metrics wait for a metrics endpoint of their own.

8. **Nothing fails open, and nothing new fails closed.** A bundle that does not verify is never
   used, not even to compare. The comparison changes no admission, no claim and no mint: a
   sandbox with every code above is served exactly as today. The only new refusal is decision 2's,
   at start, for a malformed key.

## Implementation notes

What roadmap 09 fixed within the decisions above, so a reader of the code finds it here:

- **The floor's write is a compare and set** (decision 4). `ClaimStore::advance_policy_floor`
  takes the floor the caller read and decided from and the next one, and writes only if the
  row is still exactly what was read: an `INSERT` when there was none, an `UPDATE` matching
  `uid`, `version` and `issued_at` otherwise. A replica that lost a race gets `Conflict`,
  reads again and decides again. This gives decision 4's guarantee with no row lock, which
  sqlx's `Any` driver cannot express on SQLite. (Historical since [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md), 2026-11-09: the
  compare-and-set is now the `resourceVersion` precondition on the `PolicyFloor` resource,
  and the lost race is the API server's `409`.)
- **The crate is `mediatore-policy`,** shared with the guest when it verifies too (notaio
  roadmap 00, phase 3). `trusted_keys` checks the configured keys (decision 2), refusing a
  duplicate id itself before notaio's `TrustedKeys` sees it; since notaio v0.3.4 `TrustedKeys`
  refuses one too (it used to replace the first key silently), so the broker's check is belt and
  braces. `admit` is decision 4: verify, decide with notaio's `next_floor`, compare and set, retry
  a lost race twice, then use. A refusal carries a stable `code()`, notaio's error name where it
  is notaio's refusal.
- **A bundle must be read from its own policy's namespace.** `admit` takes the namespace the
  ConfigMap was read from and refuses a payload naming another (`Misplaced`): a bundle copied
  next to someone else's policy is a copy, not that policy's.
- **A `policy` section without keys is refused,** not read as "off" (decision 2 says an
  empty section turns this ADR off): `policy:` with only `namespaces`, or with an empty
  `trusted_keys`, is more likely a key someone forgot than a choice. Leaving the section out
  is how the broker reads no bundle. Namespaces must be Kubernetes names, listed once.
- **`issued_at` is kept to the nanosecond,** as RFC 3339 text, unlike the store's other
  timestamps (microseconds): notaio's `issuedAt` has nanoseconds, and the floor orders
  incarnations by it.
- **The reflector runs on every replica, outside the Lease** (decision 4), one watch per
  listed namespace on the label notaio writes (`crates/mediatore-claims/src/policy.rs`). The
  cache is keyed by policy and remembers which `ConfigMap` filled it: the `ConfigMap`'s
  deletion drops the policy, and a relist (a restart, a reconnect) drops any policy whose
  `ConfigMap` was not listed again. The floor stays (decision 5). A bundle is admitted
  through `mediatore-policy::admit` and nothing else, so a re-delivery at the same floor is
  admitted again without a write, and a replay below it is refused before it reaches the
  cache. The RBAC is `deploy/policy-bundles`, one copy per namespace.
- **A `policyRef` is resolved across the watched namespaces** (decision 6 as amended
  2026-11-05): `BundleCache::resolve` tries the sandbox's own namespace, then
  `policy.namespaces` in order, and `PolicyConformant` stays `Unknown`/`BundlesNotRead` until
  every watched namespace completed its first list (`BundleCache::synced_all`), since the
  policy may sit in any of them. Found on the homelab: the pool in `banlieue-system`, the
  policies in `sandboxes`, the condition `Unknown` for a bundle the reflector had admitted.
  The kind policy tier shares one namespace and could not see it; the unit tests now hold the
  two apart.
- **The record reads the cache once** (decision 6). `spec.policyRef` is a `{ name }` like
  `poolRef`, optional, rendered into the CRD by `make crds`; the admission policy's
  `object.spec == oldObject.spec` already freezes it. When the reconciler creates the claim
  record it looks the named policy up in the reflector's cache, on the replica holding the
  Lease, and writes `policy_uid` and `bundle_version` (migration 4, both engines; since
  [the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md) the two fields of `RecordStatus` in `status.record`) from the
  verified bundle valid at that moment, or nothing when there is none. The record is never
  rewritten by a later bundle: it says what was current when the claim was created, and a
  later bundle is the comparison's business. `POST /v1/claims` carries the name as
  `policy_ref`, the CLI as `--policy`.
- **The comparison is a pure function** (decision 7), `mediatore_claims::shadow::compare`,
  over the sandbox's spec, the broker's audiences as configured and the verified bundle; the
  reconciler writes its findings as the `PolicyConformant` condition (`True`/`Conformant`,
  `False`/`Gaps` with `<code> <detail>` per gap in the message, `Unknown`/`BundlesNotRead`
  until the namespace's first list completed) and logs each gap when the verdict's message
  changes. Rule covering (`P004`) is segment-wise over the proxy's own glob: `**` covers
  anything, `*` covers `*` or a literal, a literal only itself; what it cannot prove is
  reported. A grant without `ttlSeconds` is not compared on `P002`: its ceiling is notaio's
  knob registry, which the bundle does not carry in seconds. The cache announces each
  policy whose bundle was admitted at a new version or dropped, and the sandbox controller
  reconciles every sandbox on each announcement, after the reflector on that replica
  updated the cache, so the comparison never reads a cache that has not caught up. The
  condition is written on every pass, a `Failed` sandbox's included (refused, its claim gone
  or not its own): the verdict is about the spec and the bundle, not the claim. Without a
  `policy` section no condition is written.

### Amended 2026-12-11: bounds before verification, and off the request workers

`admit`, `admit_audience` and `admit_trap_catalogue` refuse an envelope with more than four
signatures (`TooManySignatures`) or a payload above 512 KiB of base64 (`PayloadTooLarge`) before
any signature is decoded or checked, so the cost of one delivery is bounded whatever a writer
of the object puts in it (`an_envelope_with_more_than_four_signatures_is_refused_unchecked`,
`crates/mediatore-policy/src/lib.rs`). notaio writes two signatures; four covers a rotation
that signs under two pairs. The verification itself runs under `block_in_place` on the
multi-threaded runtime, and the policy and audience reflectors run as tasks of their own
instead of inside the join with the accept loops (`own_task`, `crates/mediatore/src/main.rs`),
so verifying a delivery never holds up accepting a connection.

## Consequences

- The operator learns, per sandbox and before anything is enforced, where the reviewed policy and
  the broker's configuration disagree, in codes that the enforcing ADR turns into refusals one
  for one: `P001` to `P005` become refused claims or mints, `P010` and `P011` a refused claim.
- The broker gains a trust anchor (the configured keys) and a new input across TB-2 (bundles read
  from the Kubernetes API). Neither can loosen anything in this phase; both become load-bearing
  when the bundle is enforced, which is why the keys come from configuration, reviewed with the
  broker's deployment, and never from the cluster.
- A new dependency on notaio's release cadence. A notaio release that changes the bundle schema
  is a tag bump here, gated by the conformance vectors.
- The store schema grows a table; a downgrade of the broker past this ADR leaves an unused table
  behind, which is harmless.
- notaio needs a patch release before decision 4 can be built.
- `spec.policyRef` is the field the enforcing ADR makes required; adding it now, optional, means
  sandboxes can name their policy before it matters.

## Alternatives considered

- **Enforce from the start.** Rejected: the first evidence of a gap would be refused sandboxes.
  Shadow first costs one roadmap and finds the gaps safely.
- **Keys from a ConfigMap or Secret in the cluster.** Rejected (decision 2): whoever writes the
  object chooses the policy.
- **The floor in a file, notaio's `FileFloor`.** Rejected: the broker runs replicas with no
  shared disk, and the store already survives restarts and is shared.
- **`block_in_place` around a store write inside notaio's synchronous `VersionFloor`.** Workable,
  but ties a store write to a Tokio runtime flavour and puts an await behind a sync trait; the
  pure decision function keeps the rule in notaio and the I/O here.
- **Name the policy by annotation instead of a spec field.** Rejected: an annotation is mutable
  and outside the admission policy's immutability, and would be replaced by the spec field in the
  enforcing ADR anyway.
- **A ValidatingAdmissionPolicy comparing the sandbox with the policy.** Not possible in shadow
  (admission would refuse) and not sufficient later: admission cannot verify a signature.
