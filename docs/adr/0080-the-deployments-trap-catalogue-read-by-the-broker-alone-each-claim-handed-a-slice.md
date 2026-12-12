<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0080: The deployment's trap catalogue read by the broker alone, each claim handed a slice

**Status:** Accepted 2026-11-28; implemented 2026-11-28 in part (the `file` source and the
per-claim slice, `crates/mediatore-api/src/trapslice.rs`, `tripwires.catalogue` in
`crates/mediatore/src/config.rs`, ADR-0069 decision 4 superseded) and 2026-12-04 in full: the
`bundle` source signed by notaio (decisions 2 and 3: notaio's `SandboxTrapCatalogue` kind and
payload type, notaio ADR-0033; the Role `deploy/trap-catalogue/rbac.yaml`; the floor
`traps/<name>`), see *As built (2026-12-04)*. Amended 2026-12-04 (decision 3: the same version with
another content is refused within a broker's lifetime only) · **Date:** 2026-11-28

Answers [ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s
open question 2 ("Whether a separate, narrower-read source for the deployment catalogue is worth
its cost") and its unbuilt "deployment's own catalogue (the bundle's `traps` section)". If
accepted, it **supersedes ADR-0069 decision 4** (the catalogue as a `traps` section of the
signed policy bundle, served whole in `GET /v1/me`, and the admission code `P017`) and amends
the consequence "The policy repository's readers can read the deployment catalogue". It keeps
ADR-0069 decision 3 (the guest draws, from the OS CSPRNG, and the draw never leaves the VM).
Uses the envelope, the trusted keys and the floor of
[ADR-0026](0026-notaio-bundles-verified-in-shadow.md) and
[ADR-0055](0055-audiences-from-signed-sandboxaudience-bundles.md), and the broker's namespace of
[ADR-0056](0056-the-broker-in-a-namespace-of-its-own.md). Changes no token shape, no SPIFFE ID
and no wire type the guest reads. It adds a source the broker reads, a key it holds and a floor
it keeps, so the full ADD cycle and a threat-model pass apply when it is accepted.

## Context

**What a guest receives today**, from the code. Under `shadow` and `enforce` the broker answers
`GET /v1/me` with `traps: TrapsPolicy { mode, denied, catalogue }`
(`Tripwires::policy`, `crates/mediatore-api/src/tripwires.rs`; the type in
`crates/mediatore-proto/src/trip.rs`). `catalogue` is `Tripwires::catalogue`, **one value for
the whole broker**, today always `None`. The guest, root outside the jail, passes it to the
draw (`Arming::policy`, `arm`, `crates/mediatore-guest/src/arm.rs`, into
`DrawInputs::catalogue`, `crates/mediatore-guest/src/draw.rs`), which weights its entries 6
against the seeds' 2, the generated entries' 2 and the derived entries' 2. The proxy is handed
only the drawn result (`ProxyTraps`: decoy routes and bait values) over the trap socket; the
jail gets the drawn variables, the drawn files in its home and the decoy routes' variables. The
catalogue is not on the record (`Rendered` holds routes and destinations only,
`record_rendered`, `crates/mediatore-api/src/follow.rs`) and not in a log line.

So, once a catalogue is served:

- **A jailed workload** learns only the entries drawn for it, as decoys it sees. Which other
  entries exist it cannot read from the jail.
- **Root on a pool VM** ([the tripwires beyond the sandbox](0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)'s actor: an escape, a compromised image) holds the node SVID
  and can read the **whole catalogue**: from the guest's memory, or by calling `GET /v1/me`
  itself, as often as it likes.
- **Under [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 4 as written**, the catalogue would sit in notaio's policy bundle,
  which notaio publishes as the ConfigMap `<policy>-bundle` in the policy's own namespace (the
  policy bundle guide; `deploy/policy-bundles/rbac.yaml` applies the broker's read Role to
  `sandboxes`, "where the pool and the sandboxes already live"). Its readers are then not only
  "the policy repository's readers" ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s consequence) but **whoever may read ConfigMaps
  in that namespace**: in the default layout the tenants who create `AgentSandbox`es there, and
  anyone bound to Kubernetes' built-in `view` role, which grants ConfigMaps and not Secrets.

The catalogue's value is exactly that an attacker has not read it: [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s red-team
simulation (`a_prober_that_avoids_every_seed_still_trips_within_n_probes_with_a_deployment_catalogue`,
`draw.rs`) gives a prober who avoids every public seed 19.5% of the traps avoided with a
deployment catalogue against 42.6% without. A catalogue the tenants can read is worth little
against a tenant's workload, which is the actor it exists for.

Also: the draw already redraws an entry that collides with the claim's routes, the guest's
variables and the lookup families (decision 3, amended), so a catalogue entry that overlaps a
grant cannot end an honest run on its own; `P017` was a second guard, at admission, that needed
the policy and the catalogue in one object.

## Decision

1. **The catalogue is an object of its own, deployment-wide, outside every tenant's
   namespace.** One catalogue per broker, which is what the code already holds
   (`Tripwires::catalogue`). Its content is today's `TrapCatalogue` exactly (seed ports, host
   stems, host suffixes, variables each with a generator from the fixed set, counts within the
   built-in bounds, at most `MAX_CATALOGUE_ENTRIES` per list): no literal value, no fixed set.
   It is never in a policy bundle; a policy bundle's `traps` section is not asked of notaio.

2. **Two sources, chosen in `tripwires.catalogue.source`** (`crates/mediatore/src/config.rs`),
   absent by default (no catalogue, today's draw):
   - **`bundle`, signed by notaio.** A notaio kind of its own (`SandboxTrapCatalogue`), linted
     for shape and signed with the same DSSE envelope and keys as the policy bundles
     ([the policy bundles](0026-notaio-bundles-verified-in-shadow.md) decision 2: the broker trusts only `policy.trusted_keys`), under a payload type
     of its own so that no policy or audience bundle can verify as a catalogue, nor the
     reverse. notaio publishes it as a **Secret**, `<name>-traps` (key `traps.dsse.json`), in
     **notaio's own namespace**, named in `tripwires.catalogue.namespace` and `.name`. The
     broker reads it with a Role there granting `get` on that one `resourceNames` entry and
     nothing else (`deploy/trap-catalogue/rbac.yaml`, new), polled with `get` as [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md)
     decision 5 reads audience bundles. notaio keeps no write in the broker's namespace, so it
     gains no reach over the broker's own Secrets.
   - **`file`, the operator's own.** A JSON `TrapCatalogue` at `tripwires.catalogue.file`,
     mounted from a Secret in the broker's namespace (`mediatore-system`), unsigned. Its writers
     are the namespace's administrators, who already hold the broker's STS and sealing keys
     (`deploy/base/namespace.yaml`), so a signature would bound no one new; what it gives up is
     notaio's review and the floor. It exists so that a deployment can use a catalogue before
     notaio carries the kind, and without notaio at all.

   Either source is verified and validated (`TrapCatalogue::validate`, the same bounds the
   draw checks) before use; one that fails refuses the broker at start and, read again later,
   keeps the last good catalogue, logged at `warn`. Neither is a ConfigMap: Secrets stay out of
   the built-in `view` role.

3. **The replay floor, for `bundle`.** The broker keeps a version floor per catalogue, under
   notaio's floor rule and in the store with the others (a `PolicyFloor` named as [the signed audiences](0055-audiences-from-signed-sandboxaudience-bundles.md)
   names the audience floors, under notaio's floor name `traps/<name>`): a lower version is
   refused after a restart too, and the same version with another content digest is refused.
   The floor moves only after the floor write succeeds, then the catalogue is used ([the policy bundles](0026-notaio-bundles-verified-in-shadow.md)
   decision 4's order). `file` has no floor: a rollback of the file is a rollback of the
   broker's configuration, the operator's act.

4. **The broker hands each claim a slice, never the catalogue.** `GET /v1/me` carries in
   `traps.catalogue` a `TrapCatalogue` whose every list is a subset of the catalogue's, chosen
   per claim (`Tripwires::policy_for(claim_uid, routes)`, a new `trapslice` module in
   `crates/mediatore-api/src/`). The wire type is unchanged, so **the guest is unchanged**: it
   draws from what it is handed, mixed with the seeds, the generated and the derived entries,
   as today, and the draw never leaves the VM.
   - **Size.** Each list keeps `min(n, max(2 × u, ceil(n / 4)))` entries, where `n` is the
     list's length and `u` the upper count of its kind (five ports, three routes, six
     credentials): enough for any draw, about a quarter of a long list (16 of the 64 a list may
     hold). A short list, at most twice its kind's upper count, is handed whole: a catalogue
     that small gains nothing from this decision on a VM. `counts` is passed as is.
   - **Stable per claim.** The choice is seeded with
     `HMAC-SHA256(slice_key, catalogue content digest || claim UID)`, so every `GET /v1/me` for
     one claim, on any replica, returns the same slice: a VM's root that asks a thousand times
     learns one slice. `slice_key` is 32 random bytes in a Secret of the broker's namespace
     (`mediatore-traps-slice`, read at start like the STS key); a configured source with no key
     refuses the broker at start. A new catalogue version changes a claim's slice (the digest is
     in the seed); a guest draws once each time it serves the claim, so a running claim keeps
     its draw, and a root that asks after each new version learns one more slice per version.
   - **Filtered against the claim.** Entries that collide with the claim's own routes (a host,
     a port, a variable a routed tool reads) are left out of that claim's slice before the
     choice, so the guest's redraw is the second guard rather than the only one. This replaces
     `P017`.
   - **Never kept, never logged.** The slice is computed per request and stored nowhere: not on
     the record, not in `rendered`, not in a log line at any level. The broker logs, at start
     and on each new version, the catalogue's name, version and per-list counts, never an entry.

5. **Nothing else reads the catalogue.** The broker's process memory, the Secret, and its
   source in the operator's or notaio's repository. The gateway, the proxy, the CLI, the
   `AgentSandbox` status and every tenant-facing route carry no part of it. `status.tripwires`
   carries a trap's name only once that trap was used ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 9), as today.

   *Amended 2026-12-04: a catalogue port that is also a built-in seed's port is that seed in
   the draw, by name as by banner (`port_candidate`, `crates/mediatore-guest/src/draw.rs`). It
   answered with the seed's banner and was reported with the trap `service`, which told whoever
   reads the trip that the port was the deployment's. Now port 25 from the catalogue reads
   `smtp`, as the seed does. For the same reason a catalogue port no seed has is named and
   answers as a generated port does (`dev-server`, the HTTP development server's banner), no
   longer `service`: a trip report cannot tell a catalogue port from a seed or a generated one,
   only the operator, who knows the catalogue, can (test
   `a_catalogue_port_reads_as_a_seed_or_a_generated_port_never_as_the_catalogues`).*

## Security analysis

| Boundary | Threat | STRIDE | Control |
| --- | --- | --- | --- |
| TB-2 | A tenant, or anyone bound to `view`, reads the deployment's catalogue and avoids it | I | Decisions 1 and 2: a Secret outside every tenant namespace (notaio's namespace or `mediatore-system`), read by the broker through a Role with one `resourceNames` entry |
| TB-6 | Root on a pool VM reads the catalogue through `GET /v1/me` or the guest's memory | I | Decision 4: it reads one slice, about a quarter, stable per claim; repeated requests return the same slice. Across `m` compromised claims about `(3/4)^m` of a long list stays unseen: an accepted residue (a new R row), not a bound |
| TB-12 | A jailed workload learns the catalogue | I | Unchanged: it sees only the entries drawn for it |
| TB-2 / TB-9 | A forged or altered catalogue (narrowed to nothing, or overlapping grants) | T/D | `bundle`: verified under `policy.trusted_keys`, its own payload type; `file`: writers already hold the broker's keys. Either is validated to the built-in bounds and can never narrow a draw below them; decision 4 filters collisions per claim and the guest still redraws |
| TB-2 | An older, leaked catalogue replayed | T | Decision 3's floor for `bundle` |
| TB-9 | The slice key leaks | I | Without the catalogue it yields indices into an unknown list; with the catalogue it adds nothing. Rotating it changes the slices of claims whose guests restart |
| TB-6 | A guest is handed a different slice per replica, widening what one VM learns | I | The seed depends on the key, the digest and the claim UID only, shared by every replica |

## Consequences

- A tenant who can read its own namespace, and every holder of the `view` role, no longer reads
  the catalogue; root on one VM reads a quarter of it.
- The guest and the proxy are unchanged: an older guest takes a slice as it would have taken a
  whole catalogue. The broker and the RBAC are the change.
- notaio gains a kind, a payload type and a publication target in its own namespace; until it
  ships them, `source: file` is the way in. The bundle guide's "Traps: not yet in the bundle"
  section is rewritten to say the catalogue is not in the bundle at all.
- `P017` is not needed and is not asked of notaio; [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 4 is superseded.
- One more Secret (`mediatore-traps-slice`), one more floor object, one more Role.
- [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s red-team number must be measured again with slices, and its live number still
  needs a deployment catalogue, which `source: file` makes possible without notaio.
- Readers of the source repository (the operator's or notaio's) still read the catalogue:
  accepted, and the narrowest set that can review it.

## Alternatives rejected

- **The `traps` section of each policy bundle** ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 4): its readers are the
  policy namespace's, tenants included, and a policy author is not necessarily trusted with the
  deployment's decoys.
- **The broker makes the draw** and hands it to the guest: rejected by [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) for good
  reasons (the draw leaves the VM and sits wherever the broker keeps it); a slice is an input
  to the draw, not the draw.
- **A fresh random slice per request**: a VM's root asks again until it has everything.
- **A slice stored on the record**: readable by whatever reads the record, which is the
  `AgentSandbox` status ([the Kubernetes store](0034-the-kubernetes-api-as-the-brokers-store.md)).
- **Encrypting the catalogue to the guest** (sealed in the bundle): the guest's root is one of
  the readers this ADR narrows, and sealing does not narrow it.
- **A ConfigMap in the broker's namespace**: the `view` role reads ConfigMaps.
- **notaio writing into `mediatore-system`**: a Role there that can create Secrets could
  overwrite the broker's keys.

## What must be proven

- Hermetic (`make check`): the slice's size per list
  (`a_slice_keeps_twice_the_upper_count_or_a_quarter_whichever_is_more`), its stability
  (`every_request_for_one_claim_gets_the_same_slice_on_any_replica`), its spread
  (`two_claims_get_different_slices_of_a_long_catalogue`), the collision filter
  (`a_catalogue_entry_that_names_a_route_of_the_claim_is_never_in_its_slice`), nothing logged
  (`no_catalogue_entry_reaches_a_log_line_the_record_or_the_status`, in the canary scan); the
  source checks (`a_catalogue_bundle_signed_by_an_untrusted_key_or_under_another_payload_type_is_refused`,
  `a_policy_bundle_never_verifies_as_a_catalogue`), the floor
  (`an_older_catalogue_version_is_refused_after_a_restart`), the start refusals (no key; an
  invalid catalogue); `GET /v1/me` under `off` byte for byte unchanged.
- The red-team simulation again, with slices
  (`a_prober_that_avoids_every_seed_still_trips_within_n_probes_with_a_sliced_catalogue`), and
  one for a prober that holds one slice.
- kind: the Role's single `resourceNames` grant read by the broker; a tenant's ServiceAccount
  refused `get` on the Secret; under `source: file`, two claims' `GET /v1/me` differ and one
  claim's repeats agree.
- Live on the homelab under `shadow`: a deployment catalogue from `source: file`, the soak, and
  [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s red-team live number.

## Open questions

1. **Is it worth its cost?** ([the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)'s own question.) Recommendation: yes, and `source: file`
   first. It is a broker-only change, it unblocks the deployment catalogue without waiting on
   notaio, and it moves the catalogue out of the tenants' reach, which [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 4
   would have put it in.
   *Answered 2026-11-28 by the maintainer's acceptance: yes, `source: file` first.*
2. **The slice fraction.** Recommendation: a quarter, with twice the kind's upper count as a
   floor; revisit after the red-team measurement with slices.
   *Answered 2026-11-28: a quarter, with twice the upper count as a floor, as built.*
3. **One catalogue per broker, or per namespace.** Recommendation: one per broker. A catalogue
   per tenant namespace would be readable by whoever administers that namespace's sources.
   *Answered 2026-11-28: one per broker, as built (`Tripwires::catalogue`).*
4. **Should `source: file` remain once notaio carries the kind?** Recommendation: yes, for
   deployments without notaio; the start line says which source is used and whether it is
   signed.
   *Answered 2026-11-28: yes; the start line carries `source` and `signed`.*

## As built (2026-11-28)

Accepted by the maintainer on 2026-11-28, with the open questions answered by their
recommendations. Built: decision 1, decision 2's `file` source, decision 4 whole, decision 5, and
the superseding of [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 4. Not built: decision 2's `bundle` source and decision 3's
floor. Where the build says more than the text:

- **The slice** is `DeploymentCatalogue::slice` in `crates/mediatore-api/src/trapslice.rs`,
  called from `Tripwires::policy_for(claim_uid, routes)` (`crates/mediatore-api/src/tripwires.rs`),
  which replaces `Tripwires::policy()`; `GET /v1/me` passes the claim's UID and the routes it is
  handed in the same response. The seed is `HMAC-SHA256(slice key, SHA-256 digest || claim UID
  bytes)`; each entry's rank is `HMAC-SHA256(seed, label || list tag || position)`, and the
  lowest-ranked `min(n, max(2 x u, ceil(n / 4)))` of the entries left after the filter are kept,
  in the catalogue's order. `n` is the list's length before the filter, so a claim whose routes
  remove entries is handed the same number when enough remain. `u` is the upper bound of
  `PORT_COUNT`, `ROUTE_COUNT` (for stems and suffixes) and `CREDENTIAL_COUNT` (for variables).
  The HMAC and the digest are aws-lc-rs, which mediatore-api now depends on directly (it was in
  the graph already).
- **The digest** is SHA-256 of the parsed catalogue serialised by serde_json in its one field
  order, so a file reformatted or with its keys reordered is the same version on every replica.
  Its first 12 hex characters are the version the start and reload lines carry.
- **The collision filter** leaves out, per claim: a port equal to a route's port or its gateway
  inject port; a stem equal to the first label of a routed host; a suffix a routed host ends
  with; a variable whose generator's provider serves a routed host, by the same wide test as the
  guest's (`Provider::serves` in `draw.rs`, copied as `serves` in `trapslice.rs`: a label that
  contains the provider's name, the registry hosts, port 6443 for `kube_bearer`, a
  `traps_body: skip` route for `openai_key`). The guest's redraw is unchanged.
- **The `file` source** is `tripwires.catalogue: { source: file, file, slice_key_file }`. The
  file is the JSON `TrapCatalogue` (unknown fields refused), at most 256 KiB, validated by
  `TrapCatalogue::validate`. The slice key is 32 raw bytes or 64 hex characters (as the local
  sealer's key is read), wrapped in a type whose `Debug` prints `[redacted]`; a refusal names
  its shape, never its bytes. Both are read in `Config::tripwires()` at start, and a missing or
  invalid one refuses the broker naming the key. The catalogue (not the key) is read again every
  minute (`DeploymentCatalogue::watch`, spawned by `Tripwires::watch_catalogue` from `main.rs`): a
  valid new digest is served and logged at `info`, a failure logged at `warn` with the last good
  version kept. Under `policy.traps: off` the catalogue is read and nothing is handed out, and
  the start says so.
- **`source: bundle`** parses, and refuses the broker at start ("not built yet: it needs a
  SandboxTrapCatalogue kind signed by notaio"), failing closed rather than starting without the
  catalogue the operator asked for. Its `namespace` and `name` keys are not added until it is
  built; the Role `deploy/trap-catalogue/rbac.yaml` and the floor `traps/<name>` do not exist.
  Revisit when a notaio release carries the kind. (Built 2026-12-04: see the next section.)
- **Never kept, never logged.** The slice is computed per request; the `Debug` of the catalogue
  shows its path and summary only. No deploy manifest changed: the Secrets are mounted by the
  operator's overlay (`docs/guides/deploying.md`).

What was proven, hermetically (`make check`): in `trapslice.rs`,
`a_slice_keeps_twice_the_upper_count_or_a_quarter_whichever_is_more`,
`every_request_for_one_claim_gets_the_same_slice_on_any_replica` (two instances loaded apart,
another key and another version choose otherwise),
`two_claims_get_different_slices_of_a_long_catalogue` (and every entry reaches some claim),
`a_catalogue_entry_that_names_a_route_of_the_claim_is_never_in_its_slice`, the key's shapes, the
file source's refusals and its reload keeping the last good version, a `Debug` naming no entry;
in `config.rs`, the start refusals (`bundle`, no `file`, no key, an unknown key, an invalid
catalogue or key, neither printed) and a catalogue read at start handing two claims two slices
and nothing under `off`; in `e2e_dev.rs` over the real listener,
`no_catalogue_entry_reaches_a_log_line_the_record_or_the_status` (two claims' `GET /v1/me` differ,
one claim's repeats agree, a quarter of each long list, no entry in any line of the broker at
any level nor in the owner's view of either claim). `GET /v1/me` under `off` is unchanged (the
existing tests, and `policy_for` returns `None`).

Not proven: the bundle source's tests (`a_catalogue_bundle_signed_by_an_untrusted_key_or_under_another_payload_type_is_refused`,
`a_policy_bundle_never_verifies_as_a_catalogue`, `an_older_catalogue_version_is_refused_after_a_restart`),
which wait on the source; the red-team simulation with slices
(`a_prober_that_avoids_every_seed_still_trips_within_n_probes_with_a_sliced_catalogue`), which
lives in the guest's `draw.rs` and was not run in this change; the kind tier (no manifest
changed; the single-`resourceNames` Role belongs to the bundle source); the live run under
`shadow`.

## As built (2026-12-04): the `bundle` source and its floor

Built against notaio ADR-0033, which adds the kind (`SandboxTrapCatalogue`), the payload type
`application/vnd.firestoned.sandboxtrapcatalogue.bundle.v1+json`, the schema
`sandbox.firestoned.io/trap-catalogue-bundle/v1`, the verifier `verify_trap_catalogue_bundle` and
the floor helpers (`next_trap_catalogue_floor`, `trap_catalogue_floor_name`, `check_trap_catalogue`)
to `sandboxpolicy-bundle`. Where the build says more than the text:

- **Configuration.** `tripwires.catalogue: { source: bundle, namespace, name, slice_key_file }`.
  `namespace` is notaio's namespace and `name` the `SandboxTrapCatalogue`'s; the broker reads the
  Secret `<name>-traps`, key `traps.dsse.json`. `namespace` and `name` are refused under
  `source: file`, `file` under `source: bundle`; the bundle source needs `policy.trusted_keys`
  (the keys it verifies under) and a cluster client. Each refusal names the key.
- **The read.** A `get` of that one Secret through the broker's ServiceAccount, at start and then
  every minute (`RELOAD_EVERY`), from `main.rs`; the Role is `deploy/trap-catalogue/rbac.yaml`,
  `get` on one `resourceNames` entry in notaio's namespace, bound to `mediatore-system:mediatore`.
  An envelope larger than 256 KiB is refused unread.
- **Verification and the floor** are `mediatore_policy::admit_trap_catalogue`: notaio's verifier
  under the broker's `policy.trusted_keys` and `policy.signatures`, so `hybrid` refuses a catalogue
  without both of notaio's signatures as it does a policy or audience bundle
  ([the hybrid signatures](0085-notaios-hybrid-bundle-signatures-an-algorithm-per-key-and-a-signature-requirement.md))
  (any other payload type refused, a policy or audience
  bundle included, before the signature is checked; the consumer's bounds checked again), then the
  subject check (the payload names `namespace`/`name` and was read from `<name>-traps` in that
  namespace), then notaio's floor rule on the `PolicyFloor` named `traps/<name>` in that namespace,
  persisted by compare and set before the payload is returned. Only then is the catalogue served.
  The signed `traps` is notaio's `TrapCatalogue`, turned into mediatore-proto's by its JSON form,
  whose unknown fields are refused, then validated again by `TrapCatalogue::validate`.
- **Last good.** At start a refusal (no Secret, a forged or expired bundle, a version below the
  floor, a catalogue past its bounds) refuses the broker, naming the reason and never an entry.
  Read again later, any refusal keeps the version served and logs `warn` with the reason; a new
  content digest is served and logged at `info` with notaio's version; a refresh of the same
  content (a new `issuedAt`, the same version) changes nothing. An expired bundle is a refusal like
  any other, so a notaio down for longer than a bundle's lifetime leaves the last good catalogue
  served and a `warn` each minute.
- **Decision 3, the same version with another content.** notaio's floor rule, and the
  `PolicyFloor` that keeps it, hold a version and an incarnation, not a digest. The broker refuses
  the same version with another content digest against the version it serves, so within one
  broker's lifetime; across a restart it is not detected. notaio never signs two contents under one
  version (the version moves with the digest, notaio ADR-0033 decision 4), so such a bundle means a
  signer misused, which the floor was not going to catch either. Recorded as an accepted residue.
- **The start line** says `source="bundle" signed=true version=<n> digest=<12 hex>` and the
  per-list counts; never an entry.

What was proven, hermetically (`make check`): in `crates/mediatore-policy/src/lib.rs`,
`a_catalogue_bundle_signed_by_an_untrusted_key_or_under_another_payload_type_is_refused`,
`a_policy_bundle_never_verifies_as_a_catalogue`, `an_older_catalogue_version_is_refused_after_a_restart`
(a fresh admission over the same store, as a restarted broker does), and the subject and
placement refusals; in `crates/mediatore-api/src/trapslice.rs`, the bundle source's start refusal,
a reload keeping the last good catalogue on a forged, older or same-version bundle and serving a
new one, and notaio's wire form read as mediatore's `TrapCatalogue` for every generator; in
`crates/mediatore/src/config.rs`, the configuration refusals. On kind, `make kind-e2e-trap-catalogue`
(`crates/mediatore/tests/live_trap_catalogue.rs`): the broker's own token reads the one Secret
`deployment-traps` in `notaio-system` through `deploy/trap-catalogue/rbac.yaml` and admits it with
`secret_key_reader` and `DeploymentCatalogue::from_bundle`; a new version is followed; a policy
bundle in its place is refused; another Secret, a list and a write are refused; a tenant's
ServiceAccount is refused the Secret. The Secret there is written by the test with a test key in
notaio's wire form, so the tier needs no notaio release. Not proven: a Secret that notaio itself
published, read by a running broker (notaio's `e2e_traps` proves the publishing half), and the
live run, which need a notaio release carrying ADR-0033 on the cluster.

## Amended 2026-12-11: no slice past the catalogue's `notAfter`

A refused re-read keeps the last good catalogue (decision 2), and until now its slices were
handed out past the signed `notAfter`, where a policy or audience bundle is dropped. The held
catalogue now keeps the bundle's `notAfter`, and past it `slice` refuses: `GET /v1/me` carries
no `traps.catalogue`, the guest keeps its built-in traps, and the broker warns at each such
ask (`a_catalogue_past_its_not_after_yields_no_slice`, `crates/mediatore-api/src/trapslice.rs`).
A newer bundle read again is sliced again. The `file` source has no `notAfter` and is unchanged.
