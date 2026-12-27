<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0096: The store's Secrets in a namespace of their own

**Status:** Accepted and implemented. The owner decided the three open questions on 2026-12-11 (see "Decided" below); decisions 1 to 5 were built the same day, with the differences the notes under each decision give. The migration of a running environment is its operator's to run · **Date:** 2026-12-11 · **Amends:** [ADR-0056](0056-the-broker-in-a-namespace-of-its-own.md) decisions 1 and 3

## Context

The store keeps three kinds of Secret in the broker's home namespace, `mediatore-system`
([ADR-0034](0034-the-kubernetes-api-as-the-brokers-store.md), [ADR-0056](0056-the-broker-in-a-namespace-of-its-own.md)):
each sandbox's sealed session, each claim's delegations, and the segments of a workload's
output ([ADR-0045](0045-a-sandbox-workloads-output-streamed-to-its-owner.md)). They are made at
run time under names nobody knows in advance, so the Role that lets the broker write them,
`mediatore-sessions` in `deploy/base/rbac.yaml`, cannot be bounded by `resourceNames`: it grants
`get`, `list`, `create`, `update`, `patch` and `delete` on every Secret in the namespace.

The same namespace holds the Secrets the broker only mounts as files: the STS signing key
(`mediatore-sts`), the sealing key under the local sealer (`mediatore-sealing`), the trap
slice key (`mediatore-traps-slice`), and, in a typical install, an audience's CA or credential
file. The broker never reads any of them through the API. But the Role covers them all the same:
the broker's ServiceAccount token can read the STS key and the sealing key, and can replace or
delete them, although no code path needs to.

RBAC only adds. No rule can take one Secret out of a namespace-wide grant, and a pod can mount
only Secrets of its own namespace, so the keys cannot move away from the broker instead. What can
move is the store.

The rest of the broker's grants were narrowed to the verbs the code calls (2026-12-11, no
decision needed): nothing on `virtualmachineclaims/status`, no `get` on `clusterstaticentries`,
`sandboxnodes` without `watch` and `update`, and `policyfloors` with `get`, `create` and
`update` alone, so the broker cannot delete its own anti-rollback floors. The Secret grant is
what is left, and it is the widest.

## Decision

1. **`store.namespace`: where the store's objects live.** A new key in `mediatore.yaml`, an
   RFC 1123 label. The store's Secrets (sessions, delegations, output segments), its
   `SandboxNode`s and its `PolicyFloor`s are read and written there, and nowhere else. Absent,
   it is the broker's home namespace, as today, so an existing install does not move until its
   operator moves it (until v0.6.4, which requires the key: decided item 2). Equal to a
   sandbox namespace, a namespace of the platform's (notaio's, SPIRE's, banlieue's) or
   `default`, it is refused at start.

   *Built.* `StoreSection::namespace` and `Config::check_store_namespace`
   (`crates/mediatore/src/config.rs`), test
   `the_stores_namespace_is_its_own_or_the_start_is_refused`; `KubeStore::in_namespace`
   (`crates/mediatore-claims/src/kubestore.rs`). "A namespace of the platform's" is read two
   ways, both refused: a fixed list of Kubernetes' own namespaces and the platform's default
   ones (`default`, `kube-system`, `kube-public`, `kube-node-lease`, `banlieue-system`,
   `notaio-system`, `spire-system`, `spire-server`, `spire-mgmt`), and every namespace the
   configuration names for another purpose: `sandboxes.namespace` or a key of
   `sandboxes.namespaces`, `policy.namespaces`,
   `policy.audience_definitions.platform_namespace`, `tripwires.catalogue.namespace`,
   `watcher.provider_namespace` and the namespaces of `watcher.x509pop_pools`. A platform
   installed under other names is the operator's to keep apart; the release notes say so.
   The Lease stays in the home namespace: it is not the store's.
2. **The base ships the store's namespace, and the broker holds no Secret verb in its home.**
   `deploy/base` adds the `Namespace` `mediatore-store` (Pod Security `restricted`, nothing
   runs in it) and moves the Roles `mediatore-sessions` and `mediatore-store` there, bound to the
   broker's ServiceAccount in `mediatore-system`. `mediatore-system` keeps the Lease Role and
   nothing on the core group. The key Secrets stay in `mediatore-system`, mounted, and covered by
   no Role the broker holds. A deployment that reads a Secret by name there (an audience's
   credential, the trap catalogue) keeps doing it through a `Role` with `resourceNames`, as
   `deploy/audience-credentials` and `deploy/trap-catalogue` already do.

   *Built.* `deploy/base/store-namespace.yaml` and the two Roles in `deploy/base/rbac.yaml`.
   One difference from the text: a kustomize `namespace:` rewrites every namespaced object, so
   with it the base could not ship a `Role` in a second namespace, and an overlay's own
   `namespace:` would rename both `Namespace` objects to one (a conflict). The base, the
   example overlays and the kind overlay set the home with a `NamespaceTransformer` that sets
   only what is unset (`unsetOnly: true`); the store's Roles keep theirs. An overlay copied
   from an older example that still has `namespace: mediatore-system` fails to render, which
   is visible; the deploying guide gives the replacement. The overlays' configs set
   `store.namespace: mediatore-store` (the release manifest ships no config). For an install
   that keeps the store at home for now, `deploy/components/store-in-home` puts the two
   Roles back in the home namespace and drops the store's `Namespace`; the broker warns
   while it runs that way.
3. **Owner references are unchanged in rule.** A store Secret is owned by its `AgentSandbox`
   only when the two share a namespace; in the store's own namespace they never do, so the
   retention sweep, which already handles every sandbox outside the home namespace, removes them.

   *Built as written*: the rule compares the sandbox's namespace with the store's, so a
   sandbox in the broker's home no longer owns its Secrets either once the store has moved.
   Test: `the_store_in_a_namespace_of_its_own_keeps_every_secret_there_and_owns_none`
   (`crates/mediatore-claims/src/kubestore.rs`), which also has the retention sweep remove
   them.
4. **Migration is ADR-0056 decision 7's, for the store's objects alone.** Scale the broker to
   zero, copy the store's Secrets (without owner references), `SandboxNode`s and `PolicyFloor`s
   to the store's namespace, set `store.namespace`, apply the Roles, start the broker, and delete
   the copies left in the home namespace. The store already opens a Secret without an owner
   reference in a new home (`a_session_secret_without_an_owner_reference_in_a_new_home_opens_for_its_sandbox`).
   `dev/kind/migration-rehearsal.sh` gains the step.

   *Built.* The procedure is in `docs/guides/deploying.md` ("Moving the store to its own
   namespace"). The rehearsal brings the broker into `mediatore-system` with its store still
   at home (`dev/kind/store-in-home`), checks the start-up warning, moves the store with the
   guide's commands, and has the claim bound before both moves issue after them.

   *Amended 2026-12-26.* The procedure copied and cleaned no `SubjectBlock`
   ([the revocation commands](0099-cutting-a-running-claim-without-waiting-for-its-deadline.md),
   kept in the store's namespace), so a move made by it lifted every block: step 3 and step 5
   now carry them. Step 4 deletes the Roles at home before the overlay is applied, so a
   broker that the apply starts never reads the home keys through the API. The rehearsal is
   now the store move alone, from a broker with `store.namespace: mediatore-system` and the
   component (the shape v0.6.4 accepts with the warning), with a `PolicyFloor`, a banned
   `SandboxNode` and a `SubjectBlock` carried unchanged; ADR-0056's namespace move, which it
   also ran, was retired from it (that version is in the git history before v0.6.4).
5. **Pinned.** The Role pin asserts that no Role in the broker's home namespace grants a verb on
   `secrets`, and that the store's Roles are in the store's namespace. Amended 2026-12-20 by
   [the issuerPrefixes start check](0113-two-declarative-issuers-the-broker-reads-issuerprefixes-and-refuses-to-start-without-them.md)
   decision 3: the home namespace also holds one `get` on the ConfigMap
   `mediatore-agentsandbox-subject-policy` by name, the only core-group rule there, and the pin
   asserts exactly that. The kind tier checks
   `kubectl auth can-i get secret/mediatore-sealing -n mediatore-system
   --as=system:serviceaccount:mediatore-system:mediatore` answers `no`.

   *Built.* `the_secrets_role_is_namespaced_and_its_rules_are_pinned`,
   `the_base_deploys_into_mediatore_system_and_ships_the_namespace`,
   `no_overlay_of_the_base_folds_the_stores_namespace` and
   `the_store_in_home_component_moves_the_two_store_roles_alone`
   (`crates/mediatore-claims/src/sandbox.rs`); `scripts/check_release_assets.py` holds the
   release manifest to the two `Namespace`s and to the four store objects in the store's.
   The `can-i` checks run in `make kind-broker`, so in every kind tier that deploys the
   broker: no `get` on `mediatore-sealing` or `mediatore-sts` and no `list` on Secrets in
   `mediatore-system`, `create` on Secrets in `mediatore-store`.

6. **The start-up warning (decided).** When the store's namespace is the broker's home and
   the configuration mounts a Secret there, the broker logs a warning at start naming
   ADR-0096 and the configuration keys, never a file's content. A mounted Secret is known
   from the configuration alone, by the keys whose contract is a Secret volume:
   `sts.signing_key_file`, `store.sealing.key_file`, `tripwires.catalogue.slice_key_file`,
   an audience's `secret_file` and a registry's `password_file` (a pod mounts only Secrets
   of its own namespace, so each one is in the home). No API read is added: the narrowed
   RBAC grants none in the home namespace. Built: `Config::mounted_secret_files`,
   `warn_store_beside_keys` (`crates/mediatore/src/main.rs`), tests
   `the_mounted_secret_files_are_the_keys_that_name_a_secret` and
   `a_store_at_home_beside_a_mounted_secret_is_warned`.

### Post-quantum posture

No change: no key, algorithm or TLS configuration moves. The sealed blobs and their transit key
are what they were.

## Consequences

- The broker's token no longer reaches the STS signing key or the local sealing key through the
  API. A foothold in the broker's pod still reads the mounted files, which is the boundary this
  decision does not move.
- One more namespace in the base and in every overlay; the release manifest's kinds gain a
  `Namespace` and the two Roles change namespace.
- An install that keeps `store.namespace` unset keeps today's grant, through
  `deploy/components/store-in-home`, and a warning at every start. The release notes say how
  to move.
- An overlay sets its namespace with the `unsetOnly` transformer, not with `namespace:`.

## Alternatives

- **A `ValidatingAdmissionPolicy` refusing the broker's writes to the key Secrets by name.**
  Possible today, and narrower than nothing, but admission never sees a `get`: the reads stay.
  Worth adding beside decision 2 only if decision 2 is not taken.
- **A name prefix with `resourceNames`.** RBAC matches whole names only; a Role cannot say
  `mediatore-session-*`, and `create` cannot be bounded by name at all.
- **Moving the keys out instead of the store.** A pod mounts only Secrets of its own namespace.
- **The keys in OpenBao only.** The transit sealer already keeps the sealing key out of the
  cluster; the STS key and the slice key would need a signing and a derivation service each.
  A larger change, not excluded by this one.

## Decided (2026-12-11)

1. **The name** is `mediatore-store`, shipped by `deploy/base`; an overlay may rename it (the
   `Namespace`, the two Roles and their bindings, and `store.namespace`, together).
2. **This release** (v0.6.0) ships the namespace and `store.namespace`. Absent, the store stays in the
   home namespace, so an existing install keeps working until its operator migrates, as
   ADR-0056 decision 7 did. **The release after v0.6.0 makes `store.namespace` required**: a
   configuration without it refuses to start.

   *Implemented in v0.6.4* (v0.6.1 to v0.6.3 shipped with the key still optional):
   `Config::check_store_namespace` refuses a configuration outside `dev_mode` that does not
   set it, naming the key and `mediatore-store`, and the broker never falls back to its home
   namespace. `dev_mode` keeps its store in memory, so the key may be absent there. Test:
   `a_config_outside_dev_mode_without_the_stores_namespace_is_refused`
   (`crates/mediatore/src/config.rs`). An install whose store is still at home moves it on the
   release it runs before taking v0.6.4. *Corrected 2026-12-26:* or it keeps the store at home
   by naming it, `store.namespace: mediatore-system` with `deploy/components/store-in-home`,
   which v0.6.4 accepts with the warning of decision 6; the move can be made on any release.
3. **This release (v0.6.0) warns** at start when the store's namespace is the home namespace and that
   namespace holds a Secret the broker mounts (decision 6). **The release after v0.6.0 refuses** to
   start in that shape, and `deploy/components/store-in-home` is removed with it.

   *Not yet built* (v0.6.4 still warns): the refusal needs the migration rehearsal
   (`dev/kind/migration-rehearsal.sh`) reworked first, since it runs a broker with its store
   at home through `deploy/components/store-in-home`. *2026-12-26:* reworked to the store
   move alone, starting from `store.namespace: mediatore-system` with the component; the
   refusal would still make that starting shape fail, so the release that refuses it also
   changes what the rehearsal starts from (an older image, or the rehearsal retired).

## Follow-on work

- [x] Owner's decision on this ADR and its open questions (2026-12-11).
- [x] CALM: the store's namespace as a node inside TB-9 (`system-mediatore-store-namespace`).
- [x] Tests first: the config refusal, the store on a second namespace on the fake API server,
      the Role pin of decision 5, the warning, the kind `can-i` check.
- [x] Docs: the deploying guide's migration section, the store guide's table.
- [ ] Threat-model full pass (TB-2, TB-9).
- [x] `store.namespace` required outside `dev_mode` (v0.6.4).
- [ ] The warning of decision 6 a refusal, `deploy/components/store-in-home` removed.
