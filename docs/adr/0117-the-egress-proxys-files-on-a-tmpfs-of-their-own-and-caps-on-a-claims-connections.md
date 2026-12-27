<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0117: The egress proxy's files on a tmpfs of their own, and caps on a claim's connections

**Status:** Accepted, implemented 2026-12-26 (`crates/mediatore-guest/src/sandboxfs.rs`, `net.rs`, `egress.rs`,
`guest.rs`, `supervise.rs`, unit-tested) · **Date:** 2026-12-26 · **Amends:** [ADR-0020](0020-jail-network-nftables-keyed-by-sandbox-uid.md)
(the claim's table gains the caps), [ADR-0021](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md) decision 1
(`egress/` is a mount of its own), [ADR-0025](0025-phantom-token-egress-proxy.md) (the proxy bounds what it accepts) ·
**Depends on:** [ADR-0110](0110-the-egress-proxy-runs-as-a-user-of-its-own-and-the-claim-entry-selects-it.md)

## Context

[The egress proxy](0025-phantom-token-egress-proxy.md) runs outside the jail, as a user of its own
([ADR-0110](0110-the-egress-proxy-runs-as-a-user-of-its-own-and-the-claim-entry-selects-it.md)), and serves every
connection the workload opens to its loopback port. Two resources it touches were bounded only by the member's size:

1. **Its files.** The routes, the gateways and the phantom live in `egress/`, a directory of the claim's tmpfs
   (`sandboxfs::prepare_split`). That tmpfs also holds the rootfs, `/work` and the jail's `/tmp`, and is sized at
   `MEDIATORE_SANDBOX_SIZE`, 50% of RAM by default. The proxy owns `egress/` (0700) and nothing bounds what it, or a
   process of its uid, writes there short of the whole claim's bound. tmpfs pages are memory.
2. **Connections.** Each connection the workload opens costs the proxy a task and its buffers, an entry in the
   member's conntrack table for the loopback leg, and, for every request the proxy forwards, a second connection
   (one upstream connection per request, no pool: §6 TB-12 of the threat model) with a conntrack entry in the member
   and, where the hypervisor tracks the VM's traffic, one in the host's table, which every VM on that host shares.
   A closed TCP connection keeps its entry for the `TIME_WAIT` timeout (120 s by default), so a workload that opens
   and closes connections in a loop fills a table without ever holding many open. The threat model recorded "nothing
   else bounds it in the proxy today" (TB-12, "the workload exhausts its own proxy") and "nothing bounds a claim's
   tunnel count on the gateway today" (TB-13).

The member is the requester's own, so exhausting its memory mostly costs the requester. The host's conntrack table
is not: one claim filling it drops new connections for every VM on that host.

## Decision

1. **`egress/` is a tmpfs of its own.** After the claim's tmpfs is mounted and the layout prepared, the guest mounts
   a second tmpfs at `egress/`: `size=4m,nr_inodes=64,nosuid,nodev,noexec,mode=0700`, owned by the proxy's uid and
   gid (`sandboxfs::EgressTmpfs`). Everything the guest writes for the proxy and anything the proxy or its uid writes
   there is bounded by 4 MiB and 64 inodes, and nothing the workload writes in the claim's tmpfs can take that space.
   The proxy writes no file at run time; this is the one directory of its own it could. A claim whose files do not
   fit is refused before the proxy starts (fail closed, the error names the mount).
2. **The teardown takes it first.** `egress/` is unmounted before the claim's tmpfs, so the outer unmount is not
   refused as busy; on a held VM ([ADR-0079](0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md) decision 2) it is
   remounted read-only and `noexec` with the rest.
3. **The claim's table caps each uid's connections.** With caps set (the guest always sets them), every rule of the
   claim's table that admits a new connection jumps to a chain that refuses it (`reject`, so the client's `connect`
   fails at once) past a count of open connections (`ct count over N`) or past a rate of new ones (`limit rate over
   R/second burst N packets`), then accepts it:
   - the sandbox uid's chain (`admit_sandbox`): its connections to the proxy's port, at most **256 open** and **50
     new per second** after a burst of 256;
   - the proxy uid's chain (`admit_proxy`): everything it dials (the broker, the gateways or the claim's egress,
     DNS), at most **320 open** (the workload's 256 and 64 for the proxy's own calls: tokens, the anonymous realm,
     the pull listener's upstream) and **100 new per second** (one upstream connection per request, so twice the
     workload's connection rate) after a burst of 320;
   - the one-uid table of a guest whose broker names no proxy user (ADR-0110 decision 3) has one chain for both, at
     the sum: **576 open**, **150 new per second**.
   The trap listener, the chaff ports and the `denied` sets are outside these chains: a refused connection is never
   a missed use ([ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md),
   [ADR-0077](0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)). A refusal logs nothing (the counter on the rule counts it), so a loop cannot
   flood the member's journal.
4. **The proxy caps what it accepts.** `mediatore egress-proxy --max-connections N` (default 256) holds at most N
   connections from the jail at once; the next one waits in the kernel's backlog until one ends. The guest passes
   the same N it puts in the table, so the table refuses before the proxy would queue. The pull listener is root's
   puller's, not the workload's, and is not capped.
5. **Two settings on the guest, defaults that fail closed.** `MEDIATORE_EGRESS_MAX_CONNECTIONS` (`--egress-max-connections`,
   1 to 16384, default 256) and `MEDIATORE_EGRESS_CONNECTION_RATE` (`--egress-connection-rate`, new connections per
   second, 1 to 10000, default 50) set the workload's numbers; the proxy's and the one-uid numbers follow from them as
   in decision 3. There is no setting that removes a cap.

What one claim can then put in a conntrack table is bounded: in the member, about 256 + 50 x 120 = 6,256 entries for
the loopback leg and 320 + 100 x 120 = 12,320 for the proxy's; in the host's table, the proxy's 12,320 at most. The
host's table size is the hypervisor's to set (banlieue), and the operator sizes the two settings against it and the
number of members per host.

## Security analysis (STRIDE)

| Threat | Before | After |
| --- | --- | --- |
| **D**enial of service: the workload opens connections until the proxy runs the member out of memory | Bounded by the member's memory | 256 open at the table, 256 accepted by the proxy (decisions 3, 4) |
| **D**enial of service: the workload opens and closes connections in a loop until the member's or the host's conntrack table is full | Bounded by the table sizes | 50 new per second for the workload, 100 for the proxy; the entries one claim can hold are bounded as above (decision 3) |
| **D**enial of service: the workload sends many requests on one connection so the proxy dials once per request | Unbounded | The proxy's chain caps its open and new connections whatever the workload's chain admitted (decision 3) |
| **D**enial of service: the workload fills the claim's tmpfs so the guest cannot write the proxy's files, or a process of the proxy's uid fills it | Shared bound | `egress/` is its own 4 MiB, 64-inode tmpfs (decision 1) |
| **E**levation: a tripwire evaded by saturating the caps first, so a decoy's connection is refused rather than taken | Not applicable | The trap listener, the chaff and the `denied` sets are outside the capped chains (decision 3) |
| **T**ampering: the caps removed by the workload | Not applicable | The table is root's (ADR-0020); the settings are the guest's environment file, root's |

Spoofing, repudiation and information disclosure are unchanged: no identity, record or secret moves.

## Post-quantum posture

No key exchange, symmetric algorithm, signature or key is added or changed.

## Consequences

- A workload that needs more than 256 connections open at once, or opens more than 50 a second for long, sees
  `connection refused` from the loopback port; the operator raises the two settings in `/etc/mediatore-guest/env`.
  A build tool's default parallelism (tens of connections) is well inside the defaults.
- The table's text, and so the `sandbox_ruleset_sha256` in the guest's report, changes for every claim.
- The member's conntrack table size is not set by the image: `nf_conntrack_max` is read when the module loads, after
  `systemd-sysctl` ran, so a sysctl line would not reliably apply. The per-uid caps bound one claim instead.
- What a process of the proxy's uid could write in the member's world-writable directories (`/tmp`, `/dev/shm`) is
  not bounded here; the proxy writes no file, and a process that runs code as the proxy's uid holds the claim's
  tokens, which is the larger loss and the one the threat model already weighs (TB-12, R-16).

## Alternatives rejected

- **A `MemoryMax=` or `TasksMax=` on `mediatore-guest.service`.** It bounds the guest, the proxy and the jail
  together and ends the guest under pressure, which ends the claim and the member's registration with it; it bounds
  no conntrack table.
- **Caps at the gateway only (Envoy's per-downstream limits).** They bound the gateway, not the member's memory or
  either conntrack table, and they do not see a pool without gateways. A per-claim tunnel cap at the gateway stays
  possible later (TB-13).
- **`nf_conntrack_max` or a conntrack zone per claim in the image.** The sysctl does not apply reliably (above), and
  a whole-member cap lets the workload take the guest's own connections (the broker, SPIRE) with it.
- **Landlock on the proxy, writes to `egress/` alone.** The proxy hardens itself after its runtime's threads exist,
  and `landlock_restrict_self` applies to the calling thread only; moving it before the runtime is a change of its
  own, for a process that writes no file.
- **Caps in the proxy alone.** The proxy does not see its own dials as connections from the jail, nor DNS, and the
  host's table fills from the proxy's side.

## Tests

- `crates/mediatore-guest/src/net.rs`: the split table jumps the proxy's port to `admit_sandbox` and every proxy
  destination and resolver to `admit_proxy`, with the counts and rates of decision 3, the chains before the output
  chain, the trap listener still a plain accept; the one-uid table's chain at the sum; a table without caps is byte
  for byte what it was; a cap of zero is refused; `nft_accepts_the_rendered_ruleset` (ignored, needs `nft` with
  `CAP_NET_ADMIN`) checks the capped scripts through netlink.
- `crates/mediatore-guest/src/egress.rs`: the proxy with a cap of one holds a second connection unanswered until the
  first ends; the argument the guest passes; the default of 256 when none is passed.
- `crates/mediatore-guest/src/sandboxfs.rs`: the `egress/` mount's options (size, inodes, `noexec`, mode, owner).
- `crates/mediatore-guest/src/guest.rs`: the two settings' defaults and their refusal of zero.
