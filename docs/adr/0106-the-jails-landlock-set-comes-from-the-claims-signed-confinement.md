<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0106: The jail's Landlock set comes from the claim's signed confinement

**Status:** Proposed · **Date:** 2026-12-16 · **Amends:** [ADR-0024](0024-landlock-inside-the-jail.md) decision 2 · **Depends on:** [ADR-0091](0091-the-jails-landlock-layer-on-the-landlock-crate-without-nono.md), notaio ADR-0036

## Context

[Landlock inside the jail](0024-landlock-inside-the-jail.md) decision 2 made what the workload may
touch a plan, held as data, and fixed it in the guest: read and execute on the jail's root (`/`),
read, write and execute on `/work`, `/tmp` and the home (`WRITABLE_IN_JAIL`,
`crates/mediatore-guest/src/jail.rs`), write on `/dev/null` alone, TCP connect to the egress proxy's
port and the decoy and chaff ports, and no `bind()`. Every claim gets that plan, whatever its policy.

notaio ADR-0036 adds a signed `confinement` to the policy bundle: path grants (`read`,
`readExecute`, `readWrite`, `readWriteExecute`) and bind ports, with the ceiling on the
`SandboxProfile` and the policy only narrowing it. Bundles carrying one are schema v6. This ADR is
the consumer's half: how the broker carries the confinement to the guest and how the jail enforces
it.

What a confinement buys, given what the jail already is:

- The jail's root is the workload's own image, pulled from the registry
  ([ADR-0021](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)), and the VM holds no
  secret the jail can read. Narrowing **reads** therefore mostly protects the workload from itself;
  it is not the main gain.
- The gains are in **write**, **execute** and **bind**: an analysis agent that may write nothing, a
  build agent that may write `/work` but not run what it wrote there (a downloaded payload stays
  inert), a test agent that may serve on one loopback port.
- `nono`'s `AccessMode` folds execute into read, so the split of decision 3 needs the `landlock`
  crate's rights directly. This ADR is implemented after
  [ADR-0091](0091-the-jails-landlock-layer-on-the-landlock-crate-without-nono.md).

## Decision

1. **The broker carries the effective confinement on `GET /v1/me`.** `Me` gains
   `confinement: Option<Confinement>`, copied from the verified bundle the claim's answer is computed
   under (the type is `sandboxpolicy-types`' own, re-exported from `mediatore-proto`). The broker
   reads bundle v6 beside v4 and v5. Absent (no bundle, a v4 or v5 bundle, `policy` off, `dev_mode`
   without a bundle) means today's plan, byte for byte.

2. **A guest declares that it enforces a confinement, and a claim with one is refused to a guest
   that does not.** The guest appends the token `confinement` to `Mediatore-Route-Fields`
   ([ADR-0088](0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md)
   decision 1; the header now lists the `/v1/me` fields the guest enforces, and keeps its name). When
   the claim's bundle carries a confinement and the request does not declare it, the broker answers
   `409 confinement_unsupported` and ends the claim with that reason. Unlike a withheld
   `hybrid-only` route, this is the whole claim: an older guest would apply the default plan, which
   is wider than most confinements, so there is no narrower answer to give it.

3. **The mapping to Landlock rights is a table**, pinned by a unit test against the ABI, extending
   [ADR-0091](0091-the-jails-landlock-layer-on-the-landlock-crate-without-nono.md) decision 2:

   | `access` | Landlock rights |
   | --- | --- |
   | `read` | `ReadFile`, `ReadDir` |
   | `readExecute` | `read` plus `Execute` |
   | `readWrite` | `read` plus `WriteFile`, the seven `Make*`, `RemoveFile`, `RemoveDir`, `Refer`, `Truncate` |
   | `readWriteExecute` | `readWrite` plus `Execute` |

   A grant on a file is narrowed to the rights that apply to a file (`AccessFs::from_file`). Each
   path is canonicalised inside the jail and opened `O_PATH` once, as today. A path that does not
   exist in the jail's root fails the jail with exit 125, and the claim ends with
   `confinement_path_missing: <path>` (a path is not secret). `IoctlDev` is granted only by the
   floor, on `/dev/null`.

4. **The guest always grants a floor, which a confinement cannot remove.** What the jail itself and
   the tripwires need:
   - `readExecute` on the mediatore binary at `JAIL_BINARY` (`jail-exec` runs before the workload);
   - `read` on the three devices (`DEVICES_IN_JAIL`) and the `IoctlDev`-capable write on
     `/dev/null` alone (`WRITABLE_FILES_IN_JAIL`);
   - `read` on the jail's `/proc` ([ADR-0036](0036-proc-inside-the-jail-the-workloads-own-processes-only.md));
   - `readWrite` on the home. The bait files are planted there
     ([ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)), and a
     home that refused writes would tell an armed jail from an unarmed one.

   With a confinement, its grants replace the default `/` and `WRITABLE_IN_JAIL` grants; the floor
   is added to them. Without one, the plan is today's. A confinement that lists the home is merged
   with the floor's grant, never narrowed below it.

5. **Bind ports are loopback servers for the workload itself.** Each `bindPorts` entry becomes a
   Landlock `BindTcp` rule (`--bind-port`). Nothing else changes: the pool VM's host table
   (`image/host-table`, [ADR-0029](0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md) decision 3) still drops every new inbound connection that
   does not arrive on loopback, so a bound port is reachable from inside the VM alone, and connect ports
   are not taken from the confinement (the proxy, decoys and chaff stay the guest's). The trap draw
   skips the bind ports when it picks decoy and chaff ports
   ([ADR-0077](0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)), so a decoy is
   never a port the workload may bind; a bind port equal to the proxy's port fails the jail (125).

6. **A running claim and a new bundle.** The jail cannot be widened or narrowed after its exec.
   `Rendered` gains `confinement`, the one the guest was handed. Under
   [the follow rule](0061-a-running-claim-follows-a-new-bundle-only-while-it-is-still-inside-it.md),
   a new bundle whose confinement does not cover the rendered one (by notaio ADR-0036 decision 3's
   order, the floor excluded) ends the claim; a wider one leaves it running under the rendered set,
   which is what Landlock enforces anyway. Adding a confinement where there was none counts as a
   narrowing; removing one counts as a widening.

7. **`jail-exec`'s arguments carry the plan.** `--read`, `--read-exec`, `--writable` (now without
   execute), `--writable-exec`, `--writable-file` and `--bind-port`, each repeatable; `Plan` gains the
   per-access lists and `bind_ports`. Without a confinement the guest passes `--read-exec /` and
   `--writable-exec` for the three directories, which is today's set exactly; a unit test pins that
   argument list against the one before this ADR. The `confinement applied` line gains the counts
   per access and the bind ports, never a path list longer than the claim's own record holds.

8. **What does not change.** nsjail's mounts, namespaces and limits; the seccomp filter
   ([ADR-0051](0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md)); the
   Landlock scopes (signal and abstract UNIX socket, always on); connect ports; the exit statuses.

9. **Tests.** Unit: the table of decision 3 against the ABI; the floor survives any confinement,
   including an empty one; no confinement yields today's argument list. `e2e_dev`: a v6 bundle's
   confinement on `/v1/me`; the `409` to a guest that does not declare it; a narrowing bundle ends a
   running claim. The live jail test (`crates/mediatore/tests/jail_exec_live.rs`) gains rows: a write
   outside every grant refused; a file written under `readWrite` refused at `execve`, allowed under
   `readWriteExecute`; a dynamically linked binary runs only when its loader and libraries are under
   `readExecute` (the kernel checks `Execute` on the interpreter too); a bind on a listed port and a
   refused one elsewhere; a missing path exits 125. A kind policy run with a v6 bundle.

## Consequences

- A confinement that forgets the dynamic loader or the libraries (`/lib`, `/usr/lib`) gives a jail
  where nothing runs. That fails closed and shows on the first command; the guide gets an example
  confinement for a typical image, and the builtin profiles (notaio's follow-up) start from it.
- An older guest cannot run a claim under a confining policy at all (decision 2). Pools roll to a
  guest that declares `confinement` before any profile sets one; notaio ADR-0036 decision 10 already
  holds policies back from consumers that cannot read v6.
- The jail now builds its Landlock set from signed input. The input is checked twice (notaio's
  `validate`, then canonicalisation and type checks in the guest), and the floor keeps the jail's own
  needs out of the policy's reach.
- Read narrowing is available but buys little while the jail's root is the workload's own image;
  the docs say so rather than sell it as secrecy.

## Post-quantum posture

No cryptography. The confinement rides inside the bundle notaio signs with Ed25519 and ML-DSA-65,
which the broker already verifies; nothing new is signed or negotiated.

## Architecture and threat model

Proposed, so not yet modeled. When implemented: CALM gains the confinement on the broker-to-guest
flow; the threat model's jail rows (Landlock) cite the floor and the mapping table, a new row covers
a confinement that reaches an older guest (decision 2), and R-41 is rechecked against the
`landlock` crate.
