<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The guest

What runs on a pool VM, in `crates/mediatore-guest`. The guest is the `guest` role of the one binary, started as root
by a systemd unit at boot. It turns a VM that is idle and attested into a jailed, identity-bearing workload for one
claim, and then back into nothing. The jail and the egress proxy have their own page,
[The egress proxy](egress-proxy.md); this page is the sequence and the parts around them.

## The lifecycle, in order

`guest::run` is one straight line of steps, each logged. Anything that fails ends the claim and tears the VM's state
down: there is no partial-trust mode.

1. **Who am I, as a node.** The EK hash (from the vTPM, `identity.rs`) and the DMI UUID. Together they identify the VM
   to the broker and anchor its SPIFFE identity in the hardware. On a pool without a vTPM the guest runs with
   `--node-attestation x509pop`: it never opens a TPM and reads the issuer and subject common names from
   the certificate `mediatore node-cert` fetched from its host (`/run/spire/x509pop/cert.pem`), or does not start.
2. **Register.** `POST /v1/nodes` over SPIFFE mutual TLS, retried until accepted. A `409` is **fatal**: that node
   identity (the EK, or the x509pop names) is already registered for another VM, which is exactly the cloned-TPM case
   (`duplicate_ek`), or the node key is registered under another agent ID (`node_identity_conflict`, cleared by an
   operator deleting the `SandboxNode`). An x509pop guest reads its certificate's names again before every attempt
   (`refresh_attestation`, `guest.rs`), so a certificate renewed under other names while it retries is registered
   under those, with the line `the node certificate's names changed; registering under the new ones`.
3. **Announce `GuestReady`** (`ready.rs`) on whatever channel the hypervisor reads (a marker under `/run`, guestinfo or
   vsock), only after the VM is attested and registered, so the pool never hands out a member that is not.
4. **Wait for a claim.** Poll `GET /v1/me` (a `404` means none yet) until one is bound to this node. The answer carries
   the subject, the deadline, the workload, the routes, the gateways and any registry credential. Every request carries
   `Mediatore-Route-Fields: key_exchange` (`client.rs`), the route fields this guest enforces; without it the broker
   withholds a `hybrid-only` route ([ADR-0088](../adr/0088-a-guest-declares-the-route-fields-it-enforces-and-a-hybrid-only-route-is-withheld-from-one-that-does-not.md)).
5. **Check what was asked, before building anything.** The workload has a command; the image reference parses; the
   pinned binary exists at its path.
6. **Create the sandbox user** (`user.rs`): a Linux user derived from the subject (`sb-` and twelve hex characters), the
   one the claim's registration entry selects.
7. **`serve_claim`**, below.
8. **Tear down** (`supervise::teardown`), also on an error: the tmpfs is unmounted and the user's processes are gone.

## Before anything is built: the signed policy

With a trust file (`/etc/mediatore/bundle-trust.json`, or the path in `MEDIATORE_BUNDLE_TRUST`) the
guest checks the broker's answer in `bundle.rs` as soon as it has one: the claim's policy bundle is
verified under the file's keys, and every route, every destination and the deadline must lie inside
it. A refused claim is asked for twice more and then ended with `policy_refused`; no user, tmpfs,
ruleset, pull or jail exists by then. A trust file that is named and missing, or that does not parse,
stops the guest before it registers. Without one the guest logs a warning at every start and verifies
nothing (more details [here](../adr/0119-the-guest-verifies-the-signed-policy-bundle-before-it-serves-a-claim.md)).

## `serve_claim`: building the sandbox

| Step | Module | What it does |
| --- | --- | --- |
| tmpfs | `sandboxfs.rs` | a fresh tmpfs per claim at the sandbox root, `nosuid,nodev`, mode `0711`, size-bounded (`--sandbox-size`), holding the rootfs, the layers and the proxy's files |
| pull the image | `image.rs` | the workload's rootfs from its registry, **as root**, every blob digest-verified, nothing escaping the rootfs, setuid bits dropped and device nodes skipped (more details [here](../adr/0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md)); the manifest digest is logged and reported |
| choose gateways | `net.rs` | the broker's list from `GET /v1/me`, or the pool's bootstrap file when the broker lists none, or none (the proxy then dials directly) |
| the ruleset | `net.rs` | one `nftables` table per claim whose output hook sends the **sandbox uid's** packets to a chain admitting a short list of TCP destinations: with gateways, the broker as the relay has it, the gateways' sandbox addresses and the proxy on loopback, every one an address and nothing on port 53 (`Shape::Gateways`); without, the resolved broker and egress addresses, the proxy, and DNS to the VM's resolvers (`Shape::Direct`); everything else from that uid is dropped |
| the proxy's files | `egress.rs` | the routes, the gateways and a fresh phantom token, written as read-only files of the sandbox user |
| load the ruleset | `net.rs` | `nft` loads the table and its hash is recorded |
| start the egress proxy | `egress.rs` | a second process as the sandbox user, outside the jail, waited on until it says it is ready; its first act is a seccomp filter that leaves it unix and inet sockets and no other family ([The egress proxy](egress-proxy.md#running-it)) |
| report | `report.rs` | tell the broker what ran: the image digest, the ruleset's hash, the host table as `nft` lists it (the record, not a gate) |
| the jail | `jail.rs`, `confine.rs` | `nsjail` as the outer layer, then `jail-exec` as the inner layer, applying Landlock to itself and exec-ing the workload |
| supervise | `supervise.rs` | run the workload until the claim's deadline, restart it as its restart policy says, end the claim when the proxy goes, and post the exit when the workload is done by its policy (`POST /v1/me/exit`). With the opt-in (`workload.logs`) the jail's stdout and stderr are pipes the guest reads |
| the output | `logs.rs`, `redact.rs` | when the claim opted in: each line redacted in the VM (the phantom and every secret-bearing environment value, literally and encoded; JWTs, `Authorization` values and private keys by shape; best effort), written through to the console, queued (1 MiB, drop-oldest, the loss counted) and shipped to `POST /v1/me/logs` over the node SVID on the leading edge (at once after a quiet half second, otherwise every half second, or at 32 KiB), never blocking the workload; a line ends at a newline or a bare carriage return, and one that has not ended after 150 ms of silence is shipped as a `partial` record, less the end the redactor holds back; flushed, five seconds at most, before the exit is posted

### Under tripwires (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md))

When `GET /v1/me` carries `traps` with the mode `shadow` or `enforce` (`arm.rs`), the guest arms the claim before the jail,
in this order: the draw (`draw.rs`, from the OS's random source, the claim's routes, ports and variables reserved), the
ruleset with the decoys (`Ruleset::with_decoys`), the home planted on the claim's tmpfs (`sandboxfs::plant_home`), the
tripwire (`trip::start`), the table loaded so that the sandbox uid's connections to the decoy ports (and to the metadata
address, when drawn) are redirected to one trap listener on a port drawn per claim and no other uid reaches either, the
trap listener (`decoy.rs`), which names the decoy from the connection's original destination, the trap socket (`/run/mediatore-guest/trap/trap.sock`, admitting the sandbox uid alone), the proxy started with
`--trap-socket` and waited on until it says `armed`, and the reader of what the chain dropped. Under `enforce` any failure
there is an error before the jail; under `shadow` the claim runs unarmed. Under `off`, or with no `traps`, none of it
happens and the ruleset, the jail's arguments and the proxy's are byte for byte what they were.

A trip ends the supervision with `Outcome::Tripped` ahead of anything else: the guest tells the proxy (which then answers
`403 trap` to everything), cuts the sandbox uid's network with one `nft` transaction (`trip::drop_all_ruleset`), kills
every process of the uid, flushes the output with a final line, reports `POST /v1/me/trip` and waits at most 120 s for
the broker's acknowledgement (`trip::REPORT_WAIT`), and sends no exit. Under `enforce`, a run that ends for any other
reason is held `trip::SETTLE` (600 ms) for a trip still on its way, and one found then takes the same path. The teardown then keeps the cut table and the
user (`teardown_after`). After registration the guest also reads the pool's host table every 60 s and reports what it
dropped as `segment` events (`segment.rs`). See [Tripwires](../guides/tripwires.md).

**The order is the point.** There is no jail without the ruleset (more details [here](../adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md)), no ruleset without the rootfs
layout, and no workload before its only route out, the proxy, exists (more details [here](../adr/0025-phantom-token-egress-proxy.md)).

### A registry the gateway places a credential for

When the image is on a registry that is a gateway-placed audience (more details [here](../adr/0043-a-persons-registry-credential-is-placed-at-the-gateway-the-vm-never-sees-it.md)), the pull cannot be made as root with a
credential, because the VM must never hold one. The order changes for that claim only:

1. build the tmpfs, choose the gateways, build and **load the ruleset**, and **start the egress proxy**, with a second
   listener for the pull;
2. **then** pull the image, through that listener, with no credential;
3. then report, build the jail spec and run.

The proxy must come first because it holds the claim's identity, and the gateway's inject listener accepts a claim
identity only. The pull goes to `127.0.0.1` on the **pull port** (`MEDIATORE_EGRESS_PULL_PORT`, 18129 by default), a
port that no jail rule lists, so the sandbox cannot reach it; the guest refuses the claim if that port is the proxy's or
a destination's. The puller in this mode sends no credential, answers no challenge (a `401` is the gateway's refusal and
an error, never a call to the realm) and follows no redirect off the VM. Every other claim keeps the older order:
pull as root, then the ruleset, then the proxy.

### How long a pull may take

Every pull is bounded (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)): a connection opens within 10 seconds, a response brings something at
least every `MEDIATORE_PULL_IDLE_SECS` (60 by default, the headers included), and the whole pull, manifests and every
layer, finishes within `MEDIATORE_PULL_DEADLINE_SECS` (900 by default), cut to what is left of the claim when that is
less. Past any of them the claim fails before the jail, and the error names the registry and the variable. Neither may
be zero. A registry that stalls no longer holds a claim until its TTL.

## What the jail is

The workload runs as the sandbox user in a PID namespace of its own, with `/proc` showing only its own processes (more details [here](../adr/0036-proc-inside-the-jail-the-workloads-own-processes-only.md)), a root filesystem that is the pulled image on the tmpfs, the pinned binary mounted read-only, no Workload
API socket and no route to the broker. Landlock, applied by `jail-exec` before the workload runs, bounds what it may
write and which TCP ports it may connect to: **only the proxy's port** (a refusal ends the claim); under tripwires also the drawn decoy ports, and 80 with the metadata
decoy. The environment it
gets carries `MEDIATORE_EGRESS_PROXY` (the proxy's base URL) and `MEDIATORE_TOKEN` (the phantom token, 256 random bits
that mean nothing anywhere but at this proxy during this claim). It holds no credential. Under tripwires it also
gets the decoy routes' variables and bait values, and its home is a bind mount of a directory the guest planted, which
persists across the workload's restarts within the claim (under `off` the home is a fresh tmpfs at each start).

Two firewalls bound the VM. The **claim's table** (above) binds the sandbox uid. The **host table**
(`image/host-table`) binds the VM: output is default-drop, admitting only the gateways and the relay legs, no registry for
any uid (more details [here](../adr/0063-the-image-pull-goes-through-the-claims-proxy-and-the-gateway-like-any-egress.md)); the loopback interface is admitted both ways, which is how root's puller reaches the proxy's pull port.
It loads before the network, and `image/host-quiet` then masks for the boot the base's units that would dial out.

## The other roles

- `token` (`token.rs`) fetches the claim SVID from a Workload API socket and calls `POST /v1/token`, printing the token.
  It was the workload's way to a credential before the egress proxy. Now the jail has **neither** the
  socket **nor** a route to the broker, so inside a jail it cannot work by design; the workload's way is the proxy.
  The role remains for a context that does have both.
- `client.rs` is the HTTP client both VM-side roles use to the sandbox listener, over SPIFFE mTLS with the SVID from
  the Workload API; it fails closed without a transport identity.

## Rules this part keeps

- A claim that cannot be fully built is torn down, never run half-built.
- The workload holds a phantom, never a credential, and the jail reaches the proxy's port and nothing else.
- The VM presents no credential for a gateway-placed registry and holds none.
- The jail never starts before the ruleset is loaded and the proxy is ready.
- A cloned TPM is refused at registration.

## Read next

Why it is built this way: the [decision records](../adr/0001-record-architecture-decisions.md). Threat model TB-6, TB-11, TB-12, TB-15. Roadmap 06.
