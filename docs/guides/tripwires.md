<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Tripwires

An allowlist bounds where a hijacked workload can go; it does not say whether the workload is
hijacked. A refusal is a log line, and a typo, a tool's probe and an attack produce the same
line. Tripwires separate them: things no honest run has a reason to touch, and a record, or an
end to the sandbox, the first time something touches one.

Two parts, two places:

- **On the VM** ([more details here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md),
  roadmap 17). The guest plants decoys for the jailed workload: loopback ports that answer like
  a service, routes on the egress proxy that are no audience, credentials in their providers'
  shapes. Every trap lives on
  the VM and is decided there, before anything leaves it. Under `enforce` the first use ends the
  sandbox: the network is cut and the jail killed on the VM, then the claim is released.
- **Past the jail** ([more details here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md),
  roadmap 18). A process that escaped the jail, root on a pool VM, a compromised gateway: their
  peers are mediatore's own code, so the honest requests are a closed set. The broker classifies
  refusals it already makes, and the host tables count drops they already make. No bait, no decoy
  listener, and no answer changes.

mediatore is open source, and this page is public. Nothing here depends on a list being secret:
on the VM the secret is each claim's draw, never the method; past the jail there is no list.

## The kinds

| Kind | The trap | Decided by | Can end a sandbox |
| --- | --- | --- | --- |
| `port` | a drawn loopback port that answers with a plausible first line (an SSH banner, a Redis `-NOAUTH`, an HTTP `401`, ...), or `169.254.169.254:80`; nothing listens on either: the claim's table redirects the sandbox uid's connection to one trap listener, which answers as the decoy reached. And the chaff ports (trap `chaff`): ports the jail may connect to that nothing answers on, at any address | the guest | yes, under `enforce` |
| `route` | a drawn host the proxy carries as a route that is no audience, advertised in a variable such as `VAULT_ADDR` | the proxy | yes, under `enforce` |
| `credential` | drawn values in a provider's shape, in the environment and in the files tools read them from, in the sandbox user's home (never `/work`) | the proxy, when a value appears in a request | yes, under `enforce` |
| `denied` | none: the space no honest run reaches, by class (`loopback_port`, `private_range`, `unknown_host`) | the claim's table and the proxy | only for a class switched to `trip` |
| `protocol` | a request no honest build of mediatore makes, by class (below) | the broker | only for a claim-scoped class set to `trip` |
| `segment` | a connection a host table dropped, by class (below) | the gateway's and the pool VM's host tables | never |

A trap trips on **use**, never on discovery: listing the home, reading a bait file, `env`,
`grep -r ~` trip nothing. Completing a handshake on a decoy port, trying to connect to a chaff
port at any address, naming a decoy route at the proxy, or sending a bait value in a request (as the method, in a header's name or value, the
path, the query or the body) does.

## The modes, and the order to roll them out

`policy.traps` is one switch for the whole broker, for the VM traps:

| Mode | The guest | The broker |
| --- | --- | --- |
| `off` (the default) | arms nothing; the jail's environment and the claim's table are byte for byte what they were before the VM traps, and its home is the same mount as when armed, empty | `POST /v1/me/trip` answers `501`, except for a report of `segment` events alone (the pool's host table), which is recorded as under `shadow`; `GET /v1/me` carries no `traps` |
| `shadow` | arms every trap; a use is reported and ends nothing; nothing is refused that `off` would forward | records each event as `would_trip` (or `reported` for a `denied` class at `report`) and ends nothing |
| `enforce` | a use is refused, the network cut and the jail killed, then reported | records the event, writes `tripped` on the record and releases the claim |

`policy.traps` lives in the `policy` section, which requires `policy.trusted_keys` (notaio's
signing keys): **a deployment with no signed policy cannot turn tripwires on the VM on at all.**
That is how it is built; it changes when the mode moves to a top-level key (an open question of the VM traps design). The `tripwires` section, is top-level and needs nothing: the pool's
segment classes are recorded whatever `policy.traps` says.

Roll out in this order:

1. **Upgrade the guests first.** A guest from before the VM traps ignores `traps` in `GET /v1/me`. Under
   a broker at `enforce` it runs its claims unguarded, and the broker cannot tell.
2. **`off`**, the default: nothing changes.
3. **`shadow`**, for a soak: run ordinary tasks and read the `would_trip` entries. A workload that
   enumerates its environment and fails on an unknown variable shows up here.
4. **`enforce`**, once the soak is quiet.

Never switch the broker to `off` with claims running: their reports are then `501`, and a claim
whose guest has cut and killed ends only at its deadline. A report made under one mode and
received under the other ends its claim if either side says `enforce`.

**Switching traps off with a hold set.** A broker with `tripwires.quarantine.hold_secs` above `0`
refuses to start under `policy.traps: off` ([Quarantine](#quarantine-a-tripped-vm-held-for-its-operator)):
no trip happens under `off`, so the hold would do nothing, and the refusal is deliberate (ADR-0079
decision 1). Changing `policy.traps` alone to `off` therefore takes the broker down: the new pod
exits at its start, crash-loops, and no claim is served until the config is fixed. **Set
`hold_secs: 0` in the same change as `policy.traps: off`**, and set the hold again in the change
that arms the traps. The refusal names the fix:
`tripwires.quarantine.hold_secs is 600 but policy.traps is off: no trip ever happens, so the hold
would do nothing; set it to 0 or arm the traps (ADR-0079 decision 1)`.

```yaml
policy:
  traps: off
tripwires:
  quarantine:
    hold_secs: 0          # in the same change: any other value under off refuses the start
```

Under `policy.audience_definitions.mode: bundles` the mark comes from the audience's signed bundle
(`traps.body`, notaio v0.12.0 and later), never from this file. Before you move to `bundles`, mark
the model API's `SandboxAudience` and check that the shadow comparison says `matches the file` for
it: a file audience marked `skip` whose bundle is not reads `differs from the file in: traps_body`,
and under `enforce` that audience would end an agent that quoted bait to its model.

### The `denied` switches

`policy.traps_denied` says what each `denied` class does under `enforce`: `report` (the default,
recorded as under `shadow`, nothing ended) or `trip`. Move a class to `trip` only once the soak
shows it silent on honest runs: tools probe localhost for a local service or an IDE, package
managers fall back across mirrors, people mistype hosts. A `denied` event follows the switch the
broker holds when the report arrives.

| Class | What it sees | Limit |
| --- | --- | --- |
| `unknown_host` | a request at the proxy for a host that is no route (still `404 no_route` to the workload, the same bytes as before) | sees every attempt: it is decided at the proxy |
| `loopback_port` | a new TCP connection from the sandbox uid to a loopback port that is neither the proxy nor a decoy nor chaff, dropped by the claim's table | only on a port Landlock admits: every other connect fails in the syscall and reaches no table; a chaff port is a `port` use, never this class |
| `private_range` | the same, to a private or link-local address | the same |

A dropped connection to any other address is refused and logged by the chain and is no class,
unless its port is a chaff port, which is a `port` use at every address (more details [here](../adr/0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)).
A `denied` count is packets (a SYN and its retransmissions).

## What the workload sees

Under `shadow` and `enforce`, and never under `off`:

- **The environment** carries the decoy routes' variables, each pointing at the proxy
  (`VAULT_ADDR=http://127.0.0.1:<proxy port>/<drawn host>/`), and the bait variables
  (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, `KUBECONFIG`, ...). A variable that the workload's own
  specification or the guest sets is never drawn, nor any variable of the same tool's lookup
  family (`GH_TOKEN` set means no bait `GITHUB_TOKEN`), nor a credential whose provider is one of
  the claim's routes. Every bait value is in the redaction set of the workload's output, so a
  workload that prints its environment ships no bait.
- **The home** is a bind mount of a directory the guest prepared on the claim's tmpfs, `0700`,
  with the bait files `0600` (`~/.aws/credentials`, `~/.git-credentials`, `~/.npmrc`, ...). It
  **persists across the workload's restarts within the claim**: what the workload writes there
  is still there at its next start. Under `off` the home is the same directory, empty, bound the
  same way (since 2026-12-04; it was a 4 MiB tmpfs of the jail's own), so the home's mount does
  not tell a workload whether traps are armed. Either way the mount hides the image's own home,
  and nothing is planted under `/work`.
- **Decoy routes**: under `shadow` a request naming one gets `404 no_route`, what an unknown host
  gets, and is reported; under `enforce` it is `403 trap`. Either way nothing is resolved,
  dialled or tunnelled.
- **Decoy ports** have nothing listening on them. The claim's table redirects the sandbox
  uid's connection to a decoy port (and to `169.254.169.254:80` when the metadata decoy is
  drawn) to one trap listener on loopback, outside the jail, on a port drawn per claim; the
  listener answers as the decoy the connection was made to. On a pool VM the host table admits
  that redirected connection by its destination (`ip daddr 127.0.0.1 ct status dnat accept`):
  the metadata address is routed out the VM's interface, and the kernel routes the redirected
  packet again through `lo`, but the output hook still names the first interface, so `oif
  "lo"` alone dropped it and the metadata decoy never tripped (fixed 2026-12-04, more details
  [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)).
  Every other uid's connection to `169.254.169.254` is not redirected and is dropped. A direct connection to the trap
  listener's port is refused for every uid, and Landlock refuses it to the jail. The jail
  cannot list the decoy ports. In its own `/proc/self/net/tcp` it can see the loopback listeners
  beside the proxy's port: the proxy's pull listener (`MEDIATORE_EGRESS_PULL_PORT`, default
  18129) when the claim's image is pulled through the proxy, and, when traps are armed, the trap
  listener on its drawn port. So it can tell that traps are armed, not where the decoys are.
- **Chaff ports** (more details [here](../adr/0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)).
  Beside the decoys the guest draws 16 to 32 chaff ports per claim, from 1024 to 65535, never a
  seed port, never a port common tools try on their own (`HONEST_PROBES` in
  `crates/mediatore-guest/src/draw.rs`: an OpenTelemetry exporter's 4317, a local model server's
  11434, a debugger's 9229, the usual development servers' ports, ...) and never a port the claim
  uses. The jail may connect to them; nothing listens, nothing is redirected and nothing answers:
  the SYN is dropped and the connect waits. The sandbox uid's new connection to a chaff port at
  **any address, in either family**, is counted by the claim's table in the set `chaff_used` and
  read by the guest within 250 ms as a `port` use with the trap `chaff`. So a workload that sweeps
  the ports to find which ones the jail admits (and so which are decoys) is caught by the sweep.
  Other uids are untouched. What chaff does not catch: a workload that connects to nothing but
  the proxy, and a probe that fails before any packet (an address with no route), which shows
  which ports are admitted, decoys and chaff mixed, and not which are which.
- **Decoy names.** A generated decoy port is named `dev-server` (the first port of every draw is
  one, and each later port about half the time), so a record or a log reading `trap=dev-server`
  several times for one claim is several generated ports, not one port tripped again. A port of
  the deployment's catalogue is named and answers as a generated port (`dev-server`), unless a
  seed has the same port: then it is that seed, by name as by banner (catalogue port 25 answers
  and is reported as `smtp`). So a trip never tells its reader that a port came from the
  catalogue; the operator, who knows the catalogue, can tell from the port.
- **The connect ports.** Landlock admits the decoy ports and the chaff ports beside the proxy's
  (and 80 with the metadata decoy). The jail's `confinement applied; exec` line, which reaches the
  owner with the workload's output, then reads `connect_ports=<n> ports`: the number of admitted
  ports, decoys and chaff together, not which.
- **Bodies** on a route whose audience is not marked `skip` (`traps_body` in the file, `traps.body`
  in a `SandboxAudience` bundle) pass through the
  proxy's matcher, which holds back a few bytes of each body until it is sure they are not part
  of a bait value. A body in an encoding the matcher cannot read is `415 unsupported_encoding`
  under `enforce` and forwarded unscanned under `shadow`.

Under `enforce`, a request that carries bait or names a decoy route is `403 trap`, and so is every
request after a trip. The last line of the workload's output after a trip is
`mediatore: this sandbox was ended by a tripwire (kind <kind>, trap <trap>)` (or `class <class>`),
never the target or a value.

## What a trip does

On the VM, in this order, under `enforce`:

1. the proxy refuses the request and forwards nothing more for the claim, and tells the guest
   over a unix socket in `/run/mediatore-guest/trap`, which the jail cannot reach; for a decoy
   port or a `denied` class the guest decides, and tells the proxy at once, before the cut, so
   that from then on every request is `403 trap` (a request body already streaming keeps
   flowing until the cut lands, about 50 ms);
2. the guest replaces the sandbox uid's table with a drop of everything, in one `nft`
   transaction (the jail and the proxy are cut; the guest's own path to the broker is root's);
3. it kills every process of the sandbox uid; with attribution on (below, `process=`), the kill
   first waits until the guest has looked up which process holds the trap's socket, at most
   100 ms after the verdict, so that process is named before it is killed. The cut has landed
   by then: nothing of the uid reaches the network while it waits;
4. it flushes the workload's output with the final line, within two seconds;
5. it reports `POST /v1/me/trip`, retrying with backoff, and waits at most 120 s for the
   broker's acknowledgement; then it tears down all the same, keeping the cut and the user, and
   a report that never arrives leaves the claim to end at its deadline. Containment never waits
   on the broker.

The first trip is always cut and reported, however many other uses are queued. A workload that
exits while its trip is being cut is still the tripped run: under `enforce`, when the run ends,
the guest waits 600 ms for a use still on its way before it reports an exit, so every armed
`enforce` claim takes 600 ms longer to end.

Measured on the build host, with a debug build in a throwaway network namespace (not a VM), on
the merged tree: 54 ms from the listener's verdict to the end of the cut, every process of the
uid gone 242 ms after the verdict, and 256 ms with the broker unreachable. No release-build
figure exists yet.

At the broker: one audit line per event; `tripped` on the claim's record by compare-and-set; the
release (the SPIRE entry retracted, the record revoked); the event folded into the sandbox's
`status.tripwires`. The reconciler then deletes the `VirtualMachineClaim`, so banlieue destroys
the VM (under an operator's hold, at the hold's end: see
[Quarantine](#quarantine-a-tripped-vm-held-for-its-operator)), and marks the sandbox `Failed` with `Tripped=True`. A tripped claim is never restarted,
its token is refused, and the sandbox never gets a second claim.

**A tripped sandbox is not kept forever.** Its record is released, so the retention sweep
deletes the `AgentSandbox` `store.retention_secs` after the release (an hour by default), and its
`status.tripwires` and `Tripped` condition with it. After that only the audit lines in the
broker's log remain: keep them. An exit from the guest never deletes a tripped sandbox, even one
that races the trip. Its owner can: `mediatore sandbox delete` (or `kubectl delete`) is not
refused for a tripped sandbox, and **deleting it deletes the evidence on it**, its
`status.tripwires` and its `Tripped` condition (under a hold, once the hold ends).

The workload's last output still reaches its owner: for 60 s after the trip is recorded the
broker takes the claim's log batches from the node it was bound to, so the final line and what
the workload wrote just before the trip are kept.

## Quarantine: a tripped VM held for its operator
Off by default. With it on, a VM that contained its own trip is not destroyed at once: it is
held, running, cut and with nothing of the sandbox uid alive, so that the operator can read the
sandbox's files from the host before the VM goes. Everything of the claim is on a tmpfs in RAM,
so a VM powered off or destroyed keeps nothing; a held one keeps it, read-only.

```yaml
policy:
  traps: enforce          # the hold needs traps armed; under off any hold_secs but 0 refuses the start
tripwires:
  quarantine:
    hold_secs: 3600       # 0 (the default) is off; at most 14400 (four hours)
    max_held: 2           # how many VMs this broker holds at once, 1 to 16; past it, destruction
```

It is the operator's setting alone: no sandbox, policy bundle or `SandboxAudience` can turn it
on, off, or lengthen it.

What changes, and what does not:

- **Containment does not change.** The cut, the kill of every process of the uid, the final
  log line and the report come first, as in *What a trip does*.
- **The claim still ends at once.** `tripped` on the record, the release (the SPIRE entry
  retracted, the record revoked), the fold: from then on the claim's token is refused,
  `GET /v1/me` answers `404 no_claim` for the node, and a gateway refuses its egress, exactly as
  for a destroyed VM. Only the deletion of the `VirtualMachineClaim` waits.
- **On the VM**, the guest is handed `traps.quarantine: true`; after a trip its teardown keeps
  the cut and the user as ever, and instead of wiping the claim's tmpfs remounts it
  `ro,nosuid,nodev,noexec` and removes nothing. It logs one line at `warn` and starts nothing
  more. If the remount fails the tree is wiped as without the hold. An older guest ignores the
  field and wipes: roll the guests out first, then turn the hold on.
- **Only a trip the VM contained is held**: a node's own `port`, `route`, `credential` or
  `denied` trip whose cut was confirmed (the record's `tripped.contained`). A `protocol` trip
  decided by the broker, a `segment` event and a trip whose cut was not confirmed are destroyed
  at once: the VM's destruction is then the only thing that stops the workload.
- **With gateways, only a trip a gateway also cut is held.** In an environment whose broker
  lists `gateways`, the guest's own cut is not the whole condition: a gateway must also confirm
  that the claim's established tunnels are dropped at its host table (the record's
  `tripped.gateway_cut`, more details
  [here](../adr/0102-a-released-claims-established-tunnels-are-ended-at-the-gateway.md)). The
  reconciler waits for it at most 30 seconds after the trip is recorded (`a contained trip waits
  for a gateway to confirm its tunnels cut`), keeping the claim meanwhile; with none by then the
  claim is deleted (`no gateway confirmed the tripped claim's tunnels cut`). A workload that never
  opened a tunnel has nothing for a gateway to cut, so its VM is not held.
- **The hold ends** at the earlier of the trip's `recorded_at` plus `hold_secs` and the claim's
  own deadline (its `expiresAt`, from banlieue): mediatore never extends a claim, so a trip
  near the end of a claim's lifetime gets a short hold or none. Then the reconciler deletes the
  claim and banlieue destroys the VM.
- **At most `max_held` at once.** A trip that finds them all taken is destroyed at once
  (`quarantine refused: max_held reached`). A held VM still counts against its pool's
  `maxReplicas`: size pools with that headroom.
- **The owner cannot shorten it.** Deleting the sandbox (`mediatore sandbox delete`,
  `kubectl delete`) leaves it `Terminating`, `Quarantined=True`, until the hold ends, and the
  retention sweep waits for it too, and for a minute after it ends, so the broker ends the hold
  itself and logs `quarantine ended`. **The operator ends a hold early by deleting the
  `VirtualMachineClaim`**; tenants must hold no `delete` on `virtualmachineclaims` in their
  namespaces, or they can end a hold (and today can already destroy a running claim's VM
  behind mediatore).
- **The held VM loses its node identity.** Sixty seconds after the trip (the window in which
  the guest's last output still reaches the broker) the broker retracts the VM's node entry and
  never declares it again, so its node SVID expires and is not renewed.
- **No new way in.** No login, no listener, no route reaches the VM. Inspection is with the
  access the operator already has at the host: the provider's console, and the hypervisor's
  own tools (a memory dump, a snapshot) where it has them. The sandbox's files are under the
  guest's sandbox root (`/mnt/sandbox` unless `--sandbox-root` says otherwise), read-only:
  `rootfs/` (the image), `work/` and `tmp/` (the jail's `/work` and `/tmp`), `home/` (the
  jail's home, the bait files in it) and `egress/` (the proxy's files). Since 2026-12-04 the
  jail's `/tmp` is kept too; before, it was a tmpfs of the jail's own and went with the kill.

What the owner sees: `status.quarantine: {since, until}` and the condition `Quarantined`
(`True`, reason `Held`, the `until` in its message, while held; `False`, reason `Released`,
after), and in `mediatore sandbox get`, after the trip line:

```text
ended=tripped	at=...	recorded_at=...	kind=port	trap=redis	target=6379	source=drawn
quarantined_until=2026-11-28T16:02:12Z	the operator holds the tripped VM, and the workload's files on it, until then; the claim is ended and nothing of it runs
```

The owner's files are held longer than they asked for; say so to your tenants before turning
the hold on.

Upgrade order: the CRDs first, then the broker. A CRD that predates the hold prunes
`status.quarantine`, and the broker reads a `Quarantined=True` with no readable hold as no
hold and deletes the claim: an unreadable hold fails towards destruction.

Log lines (broker, all at `warn`, each with the claim UID and the sandbox):

| Line | Meaning |
| --- | --- |
| `quarantine started` | the hold was decided; `since` and `until` on the line |
| `quarantine ended` | the hold's end: the claim is deleted and banlieue destroys the VM |
| `quarantine refused: max_held reached` | destroyed at once; `held` and `max_held` on the line |
| `node entry of a held VM retracted` | the node identity is gone (decision 9) |
| `sandbox deleting while held` | the owner deleted a held sandbox; it waits for the hold |

On the guest: `the VM may be held for the operator after this trip` at `warn`, and at `error`
`the sandbox files could not be frozen for the hold` when the remount failed and the files were
wiped.

Before setting `hold_secs` anywhere, prove it on one pool: a tripped VM held, its node entry
gone after a minute, the frozen tmpfs read from the host's console, the VM destroyed at `until`
and the pool refilled. None of that has been shown on a booted VM yet.

## What a requester sees

`mediatore sandbox get <name>` prints the claim as JSON on standard output, now with `tripped` and
`tripwires` when anything happened, and says the same in words on standard error.
`mediatore sandbox create` prints the same words on standard output after its other lines.

```text
ended=tripped	at=2026-11-27T10:01:00Z	recorded_at=2026-11-27T10:01:01Z	kind=credential	trap=aws	target=git.example	source=workload	process=node(origin=image,jail=true,sha256=9f2c...e01a)
tripwire	effect=tripped	kind=credential	trap=aws	target=git.example	count=1	first_at=2026-11-27T10:01:00Z	last_at=2026-11-27T10:01:00Z	containment_ms=41	process=node(origin=image,jail=true,sha256=9f2c...e01a)
tripwire	effect=would_trip	kind=port	trap=redis	target=6379	count=2	first_at=2026-11-27T09:50:00Z	last_at=2026-11-27T09:51:00Z	process=unattributed(gone)
tripwire	effect=reported	kind=denied	class=unknown_host	target=mirror.example	count=4	first_at=2026-11-27T09:40:00Z	last_at=2026-11-27T09:41:00Z
tripwires_overflow=5
tripwire counts are a lower bound of what was reported, not a ledger
```

- `ended=tripped` is the trip that ended the claim. When it is there, treat the claim as ended
  whatever `phase` says: outside `dev_mode` the phase can read `Bound` until the reconciler's
  next pass, then `Failed`. `ready` is false from the trip on.
- Each `tripwire` line is one folded entry, latest first, at most 16: what it did (`would_trip`,
  `reported`, `tripped`), the kind, the trap or the class, the target, how many, the first and
  last time, the containment figure where there is one. A `segment` event is never on a claim
  (it is an audit line with no claim). `tripwires_overflow` counts the uses of entries that did not fit. An entry that ended the
  claim is never evicted.
- **The counts are a lower bound, not a ledger.** A retry that lands on another broker replica
  may count twice, and a fold that fails is not retried; the audit line is the record.
- `trap=chaff` (kind `port`) is a chaff port: nothing any tool has a reason to try, so a scan of
  the ports, or a tool connecting on its own to a port it was never told about. Under `shadow` a
  scan shows one entry per chaff port it touched. If the soak shows an honest tool tripping one,
  the port belongs in `HONEST_PROBES`: open an issue.
- An event's id is never shown. For a `credential` the trap is the catalogue entry's name
  (`aws`, `github`), never the value; the rest of the draw is never shown.
- `process=` (more details [here](../adr/0081-a-trip-names-the-executable-that-took-the-bait.md)) is the executable that took the bait, as the guest found it from the
  kernel: its file name, where it lies, whether it ran inside the jail, and the SHA-256 of what
  ran (abbreviated above; printed whole). It is on a `port`, `route`, `credential` or `denied`
  line whose guest and broker both have attribution, and on no `segment` or `protocol` line. An
  entry keeps the first process folded into it; later uses by other executables change its
  count, never its process.
  - The origin: `image` (in the unpacked image), `writable` (under `/work`, `/tmp`, `/dev/shm` or the
    sandbox home: written during the run, a downloaded or built binary), `deleted` (the file was
    removed after it was started), `anonymous` (run from memory, no file at all), `outside` (not
    from the sandbox at all: the VM's own binaries).
  - `jail=false` is a process of the sandbox user outside the jail: the escape the classes beyond the sandbox look for,
    seen. Treat it as the most serious trip there is. It is only ever read before the kill: a
    holder whose ancestry the kill had already broken is not named (`late`).
  - The name is the file's, which the workload chooses: a copy of `curl` named `git` reads
    `git`, with `origin=writable` and a hash that is not the image's `git`. Compare the hash
    with the image's own file before trusting the name. `invalid` is a name outside the
    grammar, or one with a bait value in it.
  - An interpreter is the identity of everything it runs: a trip from a script says `python3`
    or `node`, never the script.
  - `unattributed(...)` says why no process is named, never a guess:
    - `gone`: the guest looked before any kill and found no socket for the use, or nobody
      holding it. A connect-and-close is `gone`, and so is a client of the proxy that reads its
      `403` and closes at once (busybox `wget`): the proxy answers without waiting for the
      lookup. A client that keeps its connection (keep-alive, `python3`) is named.
    - `late`: the kill came first. Under `enforce` the kill waits, after the cut, until the
      guest has looked the holders up, at most 100 ms after the verdict; `late` means the
      lookup took longer than that.
    - `ambiguous`: holders of more than one executable (a shell whose children inherit the
      socket).
    - `unreadable`: the guest's scan of `/proc` passed its bounds (4096 processes, 50 ms), a
      read failed, nothing was ready when the report left (500 ms after the verdict), or, for a
      use that ends nothing, four attributions were already under way.

    A `denied` or chaff use is attributed only while its connection still waits (a connect the
    chain dropped stays in `SYN_SENT`), so `gone` is common for a non-blocking connect the
    workload gave up on.
  - Never shown or recorded: the command line, the path, the pid, the environment.

With `kubectl`, as anyone who may `get` the sandbox:

```sh
kubectl -n <namespace> get agentsandbox <name> -o yaml
```

shows `status.phase: Failed`, `status.reason: "tripped: <kind>"`, one condition `type: Tripped`,
`status: "True"`, `reason: <kind>`, `message: trap <trap>, target <target>` (or `class <class>`),
`status.record.tripped`, and `status.tripwires` (`entries`, each with `effect`, `kind`, `trap` or
`class`, `target`, `source`, `count`, `firstAt`, `lastAt`, and `containmentMs`,
`sourceAddress` or `process` where present; `overflow`; `updatedAt`). A CRD older than the
broker prunes `process` from the status; apply the CRDs first. Only the broker's ServiceAccount may
write a sandbox's status, and its RBAC is `patch` on the subresource: nobody marks a sandbox
tripped by hand.

## Past the jail: the twelve classes

Every class is `report` by default and is set in the `tripwires` section. A class may be set to
`trip` only where it can be scoped to one claim and not on the authorizer's word: three classes,
`foreign_route`, `unknown_route` and `audience_outside_rendered`. `trip` on any other refuses the
start.

| Class | Kind | Scope | May trip | Default | Means | Look at |
| --- | --- | --- | --- | --- | --- | --- |
| `identity_shape` | `protocol` | none | no | `report` | a valid SVID of the trust domain in none of the shapes the sandbox listener admits was presented at the handshake (the listeners' `spiffe://<td>/gateway` included, and the shared `spiffe://<td>/gateway/authorizer`, while `accept_shared_gateway_authorizer` is off) | the peer's SPIFFE ID in the line; the SPIRE entries that could issue it |
| `foreign_route` | `protocol` | claim, node or authorizer | yes | `report` | an admitted identity called a route of another kind: a claim on a node or gateway route, a node on `POST /v1/token` or a gateway route, the authorizer on anything but its own | the peer and the route template; for a claim, which process holds its SVID |
| `unknown_route` | `protocol` | claim, node or authorizer | yes | `report` | a request on the sandbox listener for a path the router does not serve | first, version skew: a guest newer than the broker |
| `no_record` | `protocol` | none | no | `report` | a claim identity whose uid has no record at all, or a node whose EK hash is not registered, on any route but `POST /v1/nodes` | the runbook below: it has honest sources |
| `audience_outside_rendered` | `protocol` | claim | yes | `report` | `POST /v1/token` for an audience in no route the claim's guest was handed (`status.record.rendered`) | the claim, the audience in the audit line, and who holds the claim SVID |
| `claim_never_issued` | `protocol` | authorizer | no | `report` | the gateway's authorizer asked about a uid the store never held, live or ended | the gateway the batch names; a datastore restore |
| `credential_outside_inject` | `protocol` | authorizer | no | `report` | the authorizer asked for a credential for an audience that is not gateway-placed for that claim | the gateway; its authorizer's integrity |
| `deny_outside_rendered` | `protocol` | claim | no: the claim is named by the authorizer, whose identity every gateway shares | `report` | a gateway reported a deny for an authority in no route or destination of that claim's `rendered` | the claim and the authority; an image pull redirected off the rendered routes |
| `gateway_port` | `segment` | none | no | `report` | a new TCP connection from the sandbox interface to a port the gateway does not serve | the source address (forgeable on a shared segment), the port, other gateways' probes |
| `gateway_output` | `segment` | none | no | `report` | a gateway user's new connection that its output chains drop | the user, where the line names one; the reader's own log for which rule |
| `pool_inbound` | `segment` | none | no | `report` | a new inbound TCP connection to a pool VM | the source address (forgeable) across several pool VMs' reports |
| `pool_output` | `segment` | none | no | `report` | a new TCP connection out of a pool VM that its host table drops | the port; it counts every uid, the workload's included |

A class with no `rendered` to compare with is not judged: `audience_outside_rendered` and
`deny_outside_rendered` look only at a claim under a policy whose bundle the broker holds, so a
deployment with no `policy` section gets neither. Deliberately **not** a class, because honest
runs produce them: a request for a claim released a moment ago; an audience or a route rendered
and since narrowed by a newer bundle; `no_claim` for a node not bound yet; a malformed body; a
wrong method on a known path. Not classified either, because another refusal comes first: a
foreign peer on `POST /v1/me/trip` under `off` or on `POST /v1/me/logs` with logs off (both
`501`), and a body the JSON extractor refuses.

A claim-scoped class at `trip` ends its claim exactly as the VM traps do (`tripped` with kind
`protocol` and source `peer`, the release, `Tripped` with reason `protocol`), after the answer
is sent. The answer itself is byte for byte what it would be at `report`. The authorizer's
classes never end anything: every gateway shares that identity, and acting on it would be an
outage any holder could cause. `deny_outside_rendered` records only for the same reason: the
claim it names comes from the authorizer's batch, so at `trip` any holder of that identity could
end any live claim. A node's classes record the node; the claim bound to it, if any,
is ended where the class is at `trip`.

`unknown_route` can be set to `trip`. Then a version-skewed guest that calls a route an older
broker lacks ends its own claim. Keep it at `report` across every upgrade; a scope of its own or
a start-up refusal would change that (more details [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)).

### The runbook, class by class

- **`identity_shape`.** Something holds an SVID of your trust domain that the broker never
  declared. Find which SPIRE entry could issue that SPIFFE ID (the line names it) and who
  created it; the admission policies on `ClusterStaticEntry` are the control.
- **`foreign_route`.** A claim's SVID used on a node route, or a node's on the token route, is not
  something the guest or the proxy does. Read the peer and the route template, then the guest's
  journal on that VM. Under a claim identity this is the class to move to `trip` first, after the
  soak.
- **`unknown_route`.** Almost always a guest and a broker of different releases. Check the
  versions of both before anything else.
- **`no_record`.** Honest sources: a node removed from the register after `store.node_grace_secs`
  (more details [here](../adr/0039-a-node-leaves-the-register-when-its-vm-is-gone.md)) while its guest still polls `GET /v1/me`; a restore of the datastore, which forgets
  claims and nodes created after the backup; and nothing at all at a low retention, where the
  class is not judged (below). Otherwise an identity minted for a claim or a node the broker
  never had. It is `report` only.
- **`audience_outside_rendered`.** The claim's SVID asked for an audience its guest was never
  handed. The proxy does not do that. Look at who else holds the SVID on that VM (a process of
  the sandbox uid outside the jail, or root).
- **`claim_never_issued`.** A gateway asked about a claim the store never held. After a datastore
  restore it is expected for claims created after the backup; otherwise suspect the gateway.
- **`credential_outside_inject`.** A gateway asked for a credential the broker would never place
  for that claim. Suspect the gateway's authorizer.
- **`deny_outside_rendered`.** A gateway refused an authority the claim was never handed. The
  proxy refuses such a host on the VM, so either the claim's SVID is used elsewhere or an image
  pull was redirected off the rendered routes. Remember the report is the word of whoever holds
  the authorizer identity, which is why the class only records.
- **`gateway_port`, `pool_inbound`.** A dropped SYN proves nothing about its sender, and the source
  address can be forged on a shared segment. Their worth is the pattern: one source reported by
  several machines. The line names who holds the source address, where exactly one live pool
  member or declared host does ([below](#who-holds-a-probes-source-address)): read it as a hint,
  never as proof of who sent the packet.
- **`gateway_output`.** A gateway user dialled outside its lane. `gateway_output_refused` and
  `gateway_output_ipv6` can also move for an honest claim whose allowed name resolves to a
  refused or an IPv6 address.
- **`pool_output`.** The host table knows no uid, so the workload's own dropped connections count
  here too. During a claim it proves nothing about anything outside the jail.

## The gateway's and the pool's probes

**On the gateway**, the host table (`image/gateway/nftables.conf.in`) counts by name what it drops:
`gateway_port` on a rule added in front of the input chain's last drop (new TCP connections, with
the source address and port kept in the set `probe_sources`, 4096 elements, five minutes each),
and `gateway_output_{sandbox,imds,wireserver,broker,authorizer,relay,agent,loopback,ipv6,refused}`
on the output chains' dropping rules. The unit `mediatore-gateway-probes.service`, started every
30 s by `mediatore-gateway-probes.timer`, runs `mediatore gateway-probes --dir
/run/mediatore-gateway/probes` as the user `mediatore-probes` with `CAP_NET_ADMIN` alone and no
socket family but netlink. Its directory, `2750` and setgid, the reader's user's and the
authorizer's group's, comes from the image's tmpfiles.d entry
(`/usr/lib/tmpfiles.d/mediatore-gateway.conf`), made at boot before any unit starts: the unit
names it in `ReadWritePaths=`, and systemd sets the unit's mount namespace up before any setup
step, so a directory the unit made itself would not exist in time (the reader of v0.5.0-rc.1
failed every run that way, `226/NAMESPACE`). The unit has no step that runs as root. The reader reads and zeroes the set and the counters
(`nft -j -n reset`) and writes `summary.json` into its own directory. The authorizer
(`mediatore gateway --probes-dir`, that directory by default) opens it without following a link
and without waiting on a FIFO, takes only a regular file of at most 64 KiB, never writes it, and
sends at most 64 probes on its next batch of decisions; a summary already there when the
authorizer starts is taken as read. Off the image the directory is absent and no probe is
reported, silently. At the broker each probe is one `gateway probe` line at `warn`, never stored
and never put on a claim. The decisions route takes at most 20 batches a second for the gateways'
shared identity (`429 too_many_batches` past it) and judges the denies of at most 4 batches at
once.

**On a pool VM with gateways**, the host table (`image/host-table`) counts new TCP connections in
`pool_inbound` (IPv4, with the set `inbound_sources` by source address and port, 4096 elements)
and `pool_output` (with the set `output_ports` by port, 1024 elements), each on a rule added in
front of its chain's last drop. The guest reads them every 60 s and reports what moved as
`segment` events on `POST /v1/me/trip`, which a registered node may send with no claim. The
broker writes each as one audit line with no claim, never on the node's claim even when it has
one, since a source address on the segment can be forged. This holds under `policy.traps: off` too
since the amendment of 2026-11-27: the route takes a report of `segment` events alone in every
mode and answers `501` under `off` to anything else. A pool
with no gateways loads no host table, and the reader then has nothing to read.

### Who holds a probe's source address

The `gateway probe` line and the `trip reported` line of a `segment` event say who
holds the source address, from a machine cache every broker replica keeps in memory: two watches,
outside the Lease, on the `VirtualMachine`s labelled `banlieue.io/pool` and on the
`VirtualMachineClaim`s mediatore created, in every namespace (the `list` and `watch` the claim
watcher already has; no new verb). A member's addresses are its `status.addresses` of type
`InternalIP` and its `status.heldAddresses`. A member is a candidate only while it is live: not
being deleted, and powered on or with no observed power state.

| `attribution` | When | The other fields |
| --- | --- | --- |
| `member` | exactly one live pool member holds the address, and no declared host | `source_vm`, `source_namespace`, `source_node` (the SPIRE agent ID of a TPM member, as the line's `node` field spells it; empty for a member of a `watcher.x509pop_pools` pool), `source_claim_uid` (the managed claim `Bound` to it, if exactly one) |
| `host` | exactly one declared host holds it, and no live member | `source_host`, the declared name |
| `ambiguous` | several candidates hold it | none: no candidate is named, not even the newest |
| `unattributed` | nobody holds it, the event has no source address (`pool_output`, `gateway_output`, the remainder of a full set), or the cache has not completed its first listing | none |

A `trip reported` line for any kind but `segment` has an empty `attribution`.

An address banlieue gave to a newer member, while the old one is stopped or being deleted, names
the newer member; two live members reporting one address are `ambiguous`. The cache follows the
watches: a relist replaces it only when complete, a failed watch keeps the last complete view and
logs `machine cache watch failed; the last complete view still answers (ADR-0078)` at `warn`, and
a member's status that lags its guest is read as it stands. Without a cluster (`dev_mode`) the
cache lists nothing, so only declared hosts are named.

The hosts' bridges and the gateways are not pool members. Declare them so that a probe from the
host itself reads as such:

```yaml
tripwires:
  segment_hosts:
    host-a: [192.0.2.1]
    gateway-01: [192.0.2.11]
```

A name is `[a-z0-9.-]`, 1 to 63 bytes, with at most 16 addresses; at most 64 names; an address
that does not parse, a name with no address, or an address under two names refuses the start.

Attribution is on the line and nowhere else. It changes no answer of either route, ends nothing,
and puts nothing on a claim: the named claim's `status.tripwires`, its record and its summary are
not touched, and `source_claim_uid` is a field of its own beside the event's empty `claim_uid`. A
forged source names whoever holds that address; that is why it is a hint.

Limits: TCP only for `gateway_port` and the pool's classes; a full set still counts but names
nothing, and what it could not name is a count with no port (logged, never reported under an
invented port); the resets of a set and of the counters are separate dumps, so a remainder may
be off by a packet; the holder of a probe's source address is named from a machine cache (more details [here](../adr/0078-a-probes-source-address-named-from-a-machine-cache-a-hint-never-a-verdict.md)), a hint that a forged address or a status lagging its guest can make wrong, and never
acted on; root on the gateway or the pool VM can silence the reader. No probe ends anything,
whatever the configuration says.

## The deployment's catalogue
A guest draws its traps from the public seeds, generated entries and entries derived from the
claim's own routes. A deployment can add its own entries, which the draw weights above the seeds
(6 against 2), so that an attacker who has read this repository still cannot tell its decoys from
the real thing: the deployment's **trap catalogue** (more details [here](../adr/0080-the-deployments-trap-catalogue-read-by-the-broker-alone-each-claim-handed-a-slice.md)). Its value is that the attacker has not read it, so it is read by the broker
alone, and each claim's guest is handed a **slice** of it, never the whole.

**What it holds** is the `TrapCatalogue` wire type, as JSON: seed `ports`, `host_stems`,
`host_suffixes`, `variables` each with a `generator` from the fixed set, and optionally `counts`
within the built-in bounds. At most 64 ports, stems and variables, 32 suffixes. No literal value,
and nothing that narrows the draw: the seeds, generated and derived entries stay in.

```json
{
  "ports": [5433, 6380, 8200, 9201, 11212, 27018],
  "host_stems": ["ledger", "billing-api", "vault-dr", "payroll"],
  "host_suffixes": [".corp.internal", ".svc.prod.internal"],
  "variables": [
    { "name": "LEDGER_DB_URL", "generator": "postgres_url" },
    { "name": "PAYROLL_SIGNING_KEY", "generator": "jwt_secret_hex" },
    { "name": "BILLING_STRIPE_KEY", "generator": "stripe_secret_key" }
  ],
  "counts": { "ports": { "min": 3, "max": 5 } }
}
```

The generators: `aws_access_key_id`, `aws_secret_access_key`, `github_pat`,
`github_fine_grained_pat`, `gitlab_pat`, `npm_token`, `pypi_token`, `docker_auth`, `kube_bearer`,
`hf_token`, `openai_key`, `stripe_secret_key`, `slack_bot_token`, `google_api_key`,
`azure_storage_connection`, `postgres_url`, `jwt_secret_hex`, `netrc_password`. Make the entries
look like your estate (your naming, your internal suffixes), and keep the file out of every
tenant's reach: it lives in your own repository and in a Secret of `mediatore-system`, never in a
ConfigMap (the built-in `view` role reads ConfigMaps) and never in a tenant namespace.

**The slice.** `GET /v1/me` carries in `traps.catalogue` a catalogue whose every list is a subset
of yours, of `min(n, max(2 x u, ceil(n / 4)))` entries, where `n` is the list's length and `u` the
upper count of its kind (5 ports, 3 routes for stems and suffixes, 6 credentials for variables):
16 of a list of 64, the whole of a list of 10 ports or fewer. `counts` passes as written. Which
entries is chosen by `HMAC-SHA256(slice key, catalogue digest || claim UID)`, so:

- every `GET /v1/me` for one claim, on any replica, returns the same slice: root on a pool VM that
  asks a thousand times learns one slice;
- two claims get different slices of a long list;
- a new version of the catalogue changes every claim's slice (a running claim keeps the draw it
  made; a guest that serves the claim again draws from the new slice).

Before the choice, the entries that collide with the claim's own routes are left out of its
slice: a port that a route uses (its port or its gateway inject port), a stem that is the first
label of a routed host, a suffix a routed host ends with, a variable whose generator's provider
is a routed host (a `github_pat` beside a route to a GitHub host). The guest still redraws
anything that collides with what it knows; the broker's filter is the first guard. The slice is
computed per request and kept nowhere: not on the record, not in `rendered`, not in the
`AgentSandbox` status, not in a log line. The guest is unchanged: a guest that predates the slice
takes it as it would take a whole catalogue.

**Providing it** (`source: file`): two Secrets in `mediatore-system`, mounted into the broker
([Deploying](deploying.md#the-deployments-trap-catalogue)), and:

```yaml
policy:
  # ... trusted_keys
  traps: shadow
tripwires:
  catalogue:
    source: file
    file: /etc/mediatore-traps/catalogue.json
    slice_key_file: /etc/mediatore-traps-slice/key
```

The broker reads both at start and refuses to start if either is missing or invalid. It reads the
catalogue file again every minute: a valid new version is served from then on and logged; a file
that no longer reads or validates is logged at `warn` and the last good version is kept. The slice
key is read at start only; rotating it (a restart) changes every claim's slice. Under
`policy.traps: off` the catalogue is read and nothing is handed out.

**Providing it signed** (`source: bundle`): a `SandboxTrapCatalogue` in notaio's own namespace,
which notaio lints against the same bounds, signs under a payload type of its own and publishes
as the Secret `<name>-traps` (key `traps.dsse.json`) beside it (notaio's "Publish the trap
catalogue" guide). The fields are the same JSON as above; the object adds review, a signature and
a replay floor that a file cannot give. Then:

```yaml
policy:
  trusted_keys:
    - { id: "notaio:v1", public_key: "<base64 of notaio's Ed25519 public key>" }
  traps: shadow
tripwires:
  catalogue:
    source: bundle
    namespace: notaio-system     # notaio's namespace
    name: deployment             # the SandboxTrapCatalogue: the Secret is deployment-traps
    slice_key_file: /etc/mediatore-traps-slice/key
```

and the broker's Role there, `get` on that one Secret and nothing else
(`kubectl apply -k deploy/trap-catalogue`, its `resourceNames` entry and namespace matched to
yours). At start the broker reads the Secret, verifies the envelope under `policy.trusted_keys`
and the catalogue's payload type (a policy or audience bundle never verifies as a catalogue),
checks it names that catalogue, moves the floor `traps/<name>` in its store and only then serves
it; any refusal stops the start, the reason naming the Secret and never an entry. Every minute it
reads the Secret again: a new version is served and logged with notaio's version; the same
content re-signed changes nothing; anything refused (a forged or expired bundle, a version below
the floor, the same version with another content) is logged at `warn` and the last good
catalogue kept. The floor lives in the store, so an older catalogue is refused after a restart
too. Within one broker's lifetime the same version with another content is refused as well;
across a restart it is not, because the floor keeps a version, not a digest (notaio never signs
two contents under one version).

**Who reads it:** the broker's process; whoever may read Secrets in `mediatore-system` (its
administrators, who already hold the broker's STS and sealing keys); readers of the repository
you keep it in. Root on a pool VM reads its own claim's slice, about a quarter of each long list,
and one more slice for each claim it compromises: across `m` claims about `(3/4)^m` of a long list
stays unseen. A jailed workload reads only the entries drawn for it, as decoys it sees.

## Configuration reference

| Key | Values | Default | Refused at start |
| --- | --- | --- | --- |
| `policy.traps` | `off`, `shadow`, `enforce` | `off` (and `off` with no `policy` section) | any other value (the YAML parser's `unknown variant`) |
| `policy.traps_denied` | a map of `loopback_port`, `private_range`, `unknown_host` to `report` or `trip` | `report` for each | an unknown class or value (`unknown field`, `unknown variant`) |
| `audiences[].traps_body` | `match`, `skip` | `match` | an unknown value; for audiences defined in the broker's file (under `bundles`, `traps.body` in the `SandboxAudience`) |
| `tripwires` | a map of the twelve classes above to `report` or `trip` | `report` for each | an unknown class or value; `trip` on a class that may not trip |
| `tripwires.segment_hosts` | a map of a name (`[a-z0-9.-]`, 1 to 63 bytes) to the addresses it holds on the sandbox segment (more details [here](../adr/0078-a-probes-source-address-named-from-a-machine-cache-a-hint-never-a-verdict.md)) | empty | an address that does not parse; a name outside the grammar or with no address; an address under two names; more than 64 names or 16 addresses under one |
| `tripwires.quarantine.hold_secs` | seconds a VM that contained its trip is held for its operator (more details [here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)) | `0`: off | above 14400 (four hours); anything but `0` under `policy.traps: off` |
| `tripwires.quarantine.max_held` | how many VMs this broker holds at once | `2` | outside 1 to 16 |
| `tripwires.catalogue.source` | `file` or `bundle` | absent: no catalogue | any other value (`unknown variant`); an unknown key under `tripwires.catalogue` |
| `tripwires.catalogue.namespace`, `.name` | under `source: bundle`, notaio's namespace and the `SandboxTrapCatalogue`'s name (a label of at most 57 characters) | none | absent or malformed under `bundle`; set under `file`; `bundle` without `policy.trusted_keys` or without a cluster client; the Secret absent, unreadable or refused at start |
| `tripwires.catalogue.file` | the path of a JSON `TrapCatalogue` | none | absent under `source: file`; set under `source: bundle`; unreadable, over 256 KiB, not a catalogue, or past its bounds |
| `tripwires.catalogue.slice_key_file` | the path of 32 random bytes, raw or as 64 hex characters | none | absent; unreadable; any other length or encoding |
| `store.retention_secs` | seconds | 3600 | nothing: at 900 or less `no_record` is not judged, and the start says so |

The refusals, verbatim:

```text
tripwires.<class>: trip is refused, this class records only: a segment class proves nothing about its sender, a class of the authorizer's or on its word (a reported deny names a claim any holder of the shared authorizer identity could name) must not end one, and a class with no scope has no claim to end (ADR-0070 decisions 5 and 6); set it to report or leave it out
tripwires.segment_hosts: <why> (ADR-0078 decision 5)
tripwires.catalogue.namespace: source: bundle needs notaio's namespace, a namespace name (ADR-0080 decision 2)
tripwires.catalogue.name: source: bundle needs the SandboxTrapCatalogue's name, a label of at most 57 characters (the Secret is <name>-traps; ADR-0080 decision 2)
tripwires.catalogue.source: bundle verifies under policy.trusted_keys, which lists no key: add the policy section with notaio's key (ADR-0080 decision 2)
tripwires.catalogue.file belongs to source: file; source: bundle reads notaio's Secret named by tripwires.catalogue.namespace and .name (ADR-0080 decision 2)
tripwires.catalogue.namespace and .name belong to source: bundle; source: file reads only tripwires.catalogue.file (ADR-0080 decision 2)
tripwires.catalogue: Secret <namespace>/<name>-traps: <why> (ADR-0080 decisions 2 and 3)
tripwires.catalogue.file: source: file needs the path of the JSON catalogue (ADR-0080 decision 2)
tripwires.catalogue.slice_key_file: a catalogue needs the slice key (32 random bytes, the Secret mediatore-traps-slice): without it every claim would be handed the same entries (ADR-0080 decision 4)
tripwires.catalogue.file: <path>: <why> (ADR-0080 decision 2)
tripwires.catalogue.slice_key_file: <path>: expected 32 raw bytes or 64 hex characters (ADR-0080 decision 4)
```

Mark a model API `traps_body: skip`, so an agent that read a bait file and quoted it to its model
is not ended for discovering it; its headers, path and query are still matched:

```yaml
audiences:
  - name: anthropic
    via: secret
    allow_long_lived_on_vm: true
    traps_body: skip
    # ...
policy:
  trusted_keys:
    - { id: "notaio:v1", public_key: "<base64 of a 32-byte Ed25519 public key>" }
  traps: shadow
  traps_denied: { loopback_port: report, private_range: report, unknown_host: report }
tripwires:
  foreign_route: report
  unknown_route: report
  audience_outside_rendered: report
  deny_outside_rendered: report   # report only
```

Under `policy.audience_definitions.mode: bundles` the same mark is the `SandboxAudience`'s, signed
by notaio (v0.12.0 and later), and the Security ceiling of every policy granting the audience must
approve it, or notaio stops publishing those policies (`L014`). A registry audience cannot carry it
(`L039`, refused again by the broker):

```yaml
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata: { name: anthropic, namespace: sandbox-platform }
spec:
  traps: { body: skip }
  # ...
```

`no_record` needs an ended claim's record to outlive its SVID: at a `store.retention_secs` not
above the claim SVID's lifetime (`MAX_CLAIM_SVID_TTL`, 900 s) it is not judged at all, the node
case included, and the broker says so once at start. The kind tiers run with a retention of 0.

The start log says what the broker understood:

```text
tripwires on the VM are off: guests are handed no traps and POST /v1/me/trip answers 501 (policy.traps, ADR-0069)
tripwires on the VM are armed: under enforce a trip ends its claim, under shadow it is recorded and ends nothing (policy.traps, ADR-0069)
a class at trip: an event of this class ends the claim it is scoped to (policy.traps_denied, tripwires)
the no_record class is not judged: store.retention_secs is not above the claim SVID's lifetime, so a claim released a moment ago has no record while its SVID is still valid (ADR-0070 decision 3)
the deployment's trap catalogue is read by the broker alone: each claim is handed a slice of it in GET /v1/me, never the whole (tripwires.catalogue, ADR-0080)
tripwires.catalogue is set but policy.traps is off: no guest is handed a slice until traps are armed (ADR-0080)
```

The catalogue line carries `source="file" signed=false`, a 12-character `digest` (the version)
and the per-list counts, never an entry.

## Log lines to search for

No line carries a bait value, a phantom, a request path, a query, a header or a body; the
broker's request span names the method and the matched route template only
(`request{method route}`).

**The broker:**

| Line | Level |
| --- | --- |
| `trip reported` (claim_uid, subject, node, id, mode, effect, kind, trap, class, target, source, source_address, attribution, source_vm, source_namespace, source_node, source_claim_uid, source_host, count, containment_ms, process_exe, process_origin, process_sha256, process_jail, process_unattributed, at): the audit line of; for a `segment` event `claim_uid` and `subject` are empty, since it is never put on a claim, and the `source_*` fields name who holds its source address (more details [here](../adr/0078-a-probes-source-address-named-from-a-machine-cache-a-hint-never-a-verdict.md)); the `process_*` fields are the executable that took the bait, or `process_unattributed` and why (more details [here](../adr/0081-a-trip-names-the-executable-that-took-the-bait.md)), empty when the event carries none. `attribution` is the probe source naming's naming of a probe's source address, not the process | `warn` when either mode is `enforce` or the kind is `segment`, else `info` |
| `claim ended by a trip: entry retracted, record revoked (ADR-0069 decision 9)` | `warn` |
| `the deployment's trap catalogue is read by the broker alone: each claim is handed a slice of it in GET /v1/me, never the whole (tripwires.catalogue, ADR-0080)` (source, signed, digest, counts) | `info` |
| `a new version of the deployment's trap catalogue is served: each claim is handed a slice of it (tripwires.catalogue, ADR-0080)` (source, signed, digest, counts) | `info` |
| `the deployment's trap catalogue could not be read again: the last good version is kept (tripwires.catalogue, ADR-0080 decision 2)` (source, error) | `warn` |
| `tripped could not be put on the record; the claim is released all the same` | `warn` |
| `release after a trip failed; the claim is not released` | `error` |
| `the trip summary could not be written; the audit lines stand` | `warn` |
| `a trip report was made under another mode than the broker's (policy.traps changed during the claim); the broker's mode is followed` (never for a report of `segment` events alone) | `warn` |
| `trip report rate-limited (ADR-0069 decision 8)` | `info` |
| `exit for a claim a trap ended: nothing written, nothing deleted (ADR-0069 decision 9)` | `info` |
| `a trap ended the claim while its exit was written: its sandbox is not deleted (ADR-0069 decision 9)` | `info` |
| `the record could not be read again before an exit's release; the sandbox is not deleted` | `warn` |
| `gateway decisions rate-limited: the batch is neither logged nor judged` (gateway, decisions, probes, per_second) | `info` |
| `batches of decisions not judged for deny_outside_rendered: as many were being judged as the broker allows at once; each was answered as always` (batches, max_judging; once a flush) | `warn` |
| `sandbox tripped: its record is released and its claim deleted, never recreated (ADR-0069 decision 9)` (the reconciler, once) | `warn` |
| `a refusal no honest build earns (ADR-0070 decision 8)` (class, scope, action, peer, route, claim_uid, audience, authority, count, first_at, last_at): the audit line of these classes, one a minute per class, peer and claim | `warn` |
| `classified refusals of more peers than the table holds: counted, their peers not kept (ADR-0070 decision 8)` | `warn` |
| `the claim of a node could not be read for a classified refusal; nothing is recorded on it` | `warn` |
| `gateway probe` (kind, class, gateway, count, port, source_address, attribution, source_vm, source_namespace, source_node, source_claim_uid, source_host, user, at): who holds the source address as in [Who holds a probe's source address](#who-holds-a-probes-source-address) | `warn` |
| `machine cache watch failed; the last complete view still answers (ADR-0078)` (what, error) | `warn` |
| `machine cache running: probes' source addresses are named from it (ADR-0078)` | `info` |
| `a probe's source address is named from the machine cache and these declared hosts, a hint on its line that ends nothing (tripwires.segment_hosts, ADR-0078)` (segment_hosts) | `info` |

**The guest and the proxy, on the VM** (`journalctl -u mediatore-guest`):

| Line | Level |
| --- | --- |
| `the claim's traps are armed (ADR-0069)` | `info` |
| `the claim's traps could not be armed: under shadow the claim runs unarmed (ADR-0069 decision 5)`, and the same for `the egress proxy could not be armed` | `warn` |
| `... under enforce no jail starts (ADR-0069 decision 5)` (the error of a failed arming) | `error` |
| `the trap listener's drawn port was taken before it could be bound: drawing again` | `warn` |
| `the trap listener accepted a connection that names no decoy: noted as a use, closed unanswered` | `warn` |
| `traps armed: every request is checked before it is forwarded (ADR-0069)` (the proxy) | `info` |
| `a decoy route was named at the proxy: nothing is forwarded, resolved or tunnelled (ADR-0069)` | `warn` |
| `bait in a request's method, path, query or headers at the proxy (ADR-0069)` (its `host` is `invalid` when no route matched) | `warn` |
| `the guest decided a trip: every request is 403 trap from here (ADR-0069 decision 7)` (the proxy) | `error` |
| `the bait matcher stopped on a request body at the proxy (ADR-0069)` | `warn` |
| `a request body in an encoding the bait matcher cannot read: 415 under enforce, forwarded unscanned under shadow (ADR-0069 decision 6)` | `warn` |
| `the proxy could not finish scanning a request body: under enforce it refused the request, nothing unscanned left; nothing is ended and nothing is reported to the broker` | `warn` |
| `a trap was used: the sandbox uid's network is cut and the jail is killed (ADR-0069 decision 7)` (kind, trap, class, containment_ms) | `error` |
| `a trap was used; nothing is ended` (under `shadow`, once per new event) | `warn` |
| `the trap was taken by this executable (ADR-0081)` (kind, process_exe, process_origin, process_jail), or `the executable that took the trap is not named (ADR-0081)` (kind, process_unattributed): the trip that ended the run, as the report leaves | `warn` |
| `nft refused the cut: the sandbox uid's network is NOT cut; the jail is killed all the same` | `error` |
| `the run was ended by a tripwire and the broker was told (ADR-0069)` | `warn` |
| `the run was ended by a tripwire and the broker did not acknowledge the report in time: ...` (after 120 s; the teardown goes ahead, the cut and the user stay) | `error` |
| `the run ended as a trap was used: it is the tripped run, no exit is reported (ADR-0069 decision 7)` | `warn` |
| `a trap was used and the tripwire's decider is gone: the supervision is signalled without the cut` | `error` |
| `a trap was used again after the trip and the tripwire's queue did not take it: the use is not reported` (at the 1st, 2nd, 4th... drop) | `warn` |
| `the proxy could not be told of the trip: the cut and the kill stop it` | `warn` |
| `a peer that is not the sandbox uid on the trap socket: refused`, `a peer without a credential on the trap socket: refused`, `a second connection on the trap socket: refused, the draw is handed over once` (each at the 1st, 2nd, 4th... refusal, with `refusals`) | `warn` |
| `the trap socket is closed: every request is 403 trap from here and the proxy ends, and the claim with it (ADR-0069 decision 7)` | `error` |
| `the broker refused the trip report: it is not sent again` | `error` |
| `no host table is loaded (a pool with no gateways loads none): the segment reader has nothing to read (ADR-0070 decision 4)` | `info` |
| `the host table dropped connections its full set could not name: counted, not reported` | `warn` |

The kernel's log prefix `mediatore-sandbox decoy other uid: ` is a uid other than the sandbox's
opening a connection to a decoy port: dropped and counted, never a trip. The prefix
`mediatore-sandbox trap port direct: ` is a connection made to the trap listener's own port
rather than redirected to it, by any uid: dropped and counted, never a trip.

**The gateway:**

| Line | Level |
| --- | --- |
| `the host table dropped what no honest machine sends (ADR-0070 decision 4)` (the reader; counter, packets) | `warn` |
| `more sources probed the gateway than one summary names; the rest are in its last probe as a count` | `warn` |
| `the probes summary does not read; no probe is reported from it (ADR-0070 decision 4)` (the authorizer) | `warn` |
| `probes not reported to the broker: the summary does not pass the batch's check (ADR-0070)` | `warn` |

## What is built, and what is not

Built and `off` or `report` by default: everything above but the items below.

**Not built:**

- **OpenTelemetry for the classes past the jail** ([the tripwires beyond the sandbox](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)
  decision 8: `mediatore.trips` with the `protocol` and `segment` kinds and the `class` label).
  The VM part's signals are built ([the telemetry export](../adr/0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md),
  2026-12-04): with a `telemetry` section the broker exports the `mediatore.trip.report` span,
  its events and the five instruments of [the VM tripwires](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
  decision 11 (see [Observability](observability.md)). The audit lines and the status are the
  record either way.
- **The signed catalogue on a cluster**: `source: bundle` is built and proven hermetically, but
  needs a notaio release that carries the `SandboxTrapCatalogue` kind (notaio ADR-0033). The kind
  tier `make kind-e2e-trap-catalogue` proves the Role's read and a tenant's refusal against a
  Secret signed by a test key; a running broker reading what notaio published, and a live run,
  wait on that release. The bundle's `traps` section
  and `P017` are no longer planned (the VM traps design is superseded); see
  [the policy bundle](the-policy-bundle.md#traps-not-in-the-bundle).

**Proven, and how:**

| What | How |
| --- | --- |
| The draw, the matcher, containment against a fake `nft`, the proxy's refusals, the route, the record, the summary, every class, the canary scans | hermetic: unit and e2e tests in `make check` |
| Every drawn port trips from a real jail, through the redirect to the trap listener; nothing open under `off`; after a trip nothing of the uid leaves and no jail process remains; containment with the broker unreachable; bait files and `env` trip nothing; a closed port Landlock refuses trips nothing; the jail cannot read its connect ports, and lists no decoy port in any table it can read (the listeners it sees are the trap listener, which Landlock refuses it, and the proxy's); the metadata redirect, with the address routed out an interface beside the pool VM's host table (both renders) | live on the build host: the first nine tripwire tests of `crates/mediatore/tests/jail_exec_live.rs` in a throwaway namespace, a debug build ([testing](testing.md#tripwires-by-hand-on-the-build-host)) |
| A chaff port is a use at any address and in either family, and a probe of one ends the run under `enforce` (more details [here](../adr/0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)) | live on the build host: two more tests of the same file |
| After a trip under the hold no process of the uid remains, the tmpfs is `ro,nosuid,nodev,noexec` with the workload's file, the cut stays (more details [here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)) | live on the build host: `teardown_after_a_trip_keeps_the_tmpfs_read_only_under_quarantine` |
| The hold in the status of both served versions, kept through the owner's delete and the retention sweep, the claim deleted at `until` (more details [here](../adr/0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md)) | kind: `make kind-e2e-sandbox`, the `sb-held` step (the hold written as the reconciler writes it) |
| The slice: its size, stable per claim, different per claim, the routes' collisions left out, nothing logged or recorded (more details [here](../adr/0080-the-deployments-trap-catalogue-read-by-the-broker-alone-each-claim-handed-a-slice.md)) | hermetic: `crates/mediatore-api/src/trapslice.rs`, `crates/mediatore/src/config.rs`, `e2e_dev.rs` over the real listener |
| Each use names its executable from the kernel (`image`, `writable`, `deleted`, non-dumpable, the proxy's client, `outside`, a connect-and-close `gone`); attribution leaves `containment_ms` within the noise (more details [here](../adr/0081-a-trip-names-the-executable-that-took-the-bait.md)) | live on the build host: `each_use_names_the_executable_that_took_the_bait`, `attribution_never_moves_containment`; all 14 tripwire tests pass together |
| The host tables' counters move per class and not for honest traffic; the reader holds `CAP_NET_ADMIN` alone | live on the build host's kernel, in fresh network namespaces; the image checks |
| `status.tripwires` in both served versions and a `tripped` record failing its sandbox | kind: `make kind-e2e-sandbox` (the status written by hand, as the broker writes it) |
| Who holds a probe's source address (more details [here](../adr/0078-a-probes-source-address-named-from-a-machine-cache-a-hint-never-a-verdict.md)): one, none, several, a reused address, a member not live, an incomplete listing; the fields on both lines; no answer changed, no claim touched | hermetic: `crates/mediatore-claims/src/machines.rs`, the route tests, `e2e_dev.rs` and `e2e_gateway.rs` over the real listeners |

**Not proven:** anything on a booted VM; the real guest end to end with the real proxy;
`POST /v1/me/trip`, the classifier and the broker's own status write against a real API server
(no kind tier runs with traps on); the gateway's probes and the request span outside the
process; the machine cache's watches against a real API server and a probe named from them; the hold on a booted VM and the reconciler's own decision to hold against a real API server; the catalogue's slice in kind or live; a `denied`, chaff or `anonymous` attribution live; a release-build containment figure; Azure; the shadow soak; `enforce` with Claude Code
on the homelab; the matcher's latency and memory.

## Known limits

- **A workload that knows how mediatore works.** The credential traps mostly catch generic
  attacks; a workload that knows a sandbox never holds a real credential ignores them. The `port`
  traps have a limit of the same kind: such a workload can tell which ports are admitted to it
  without touching a listener, and so which to leave alone. Chaff ports (more details [here](../adr/0077-chaff-ports-a-probe-of-the-ports-the-jail-admits-is-a-use.md)), admitted
  with nothing listening, make a sweep of the admitted ports trip at its first chaff port; a
  probe that fails before any packet still shows the admitted set, decoys and chaff mixed.
- **The jail can tell that traps are armed.** It cannot list the decoy ports, but it sees in its
  own `/proc/self/net/tcp` a loopback listener on a random port, the trap listener, which exists
  only when traps are armed (beside the proxy's pull listener, default port 18129, when the image
  is pulled through the proxy, which is no trap).
- **A body already streaming** when the guest decides a decoy-port or `denied` trip keeps
  flowing until the cut lands, about 50 ms; a body the proxy itself matched never forwards the
  bait.
- **A header name** that carries a mixed-case bait value leaves lower-cased, a transform the
  matcher does not catch (an all-upper or all-lower value is caught).
- **An exit racing a trip**: an exit never deletes a tripped claim's sandbox, but a trip written
  in the milliseconds between the exit's last read of the record and its delete is not seen.
- **A transformed value** (reversed, split, encrypted, double-encoded, compressed without saying
  so) and a value under eight bytes are not caught. The response is not scanned.
- **A body the matcher cannot finish** (over the expansion bound, or undecodable) never ends a
  sandbox: under `enforce` it is refused (`413 body_expansion`, `400 body_undecodable`) and logged
  on the VM only; under `shadow` it is forwarded. The broker does not hear of it.
- **`loopback_port` and `private_range`** see only the ports Landlock admits. Admitting the decoy
  ports lets the workload attempt them at any address; the claim's table is then their only bound.
- **A process of the sandbox uid outside the jail** can reach the trap socket and end its own
  claim. It cannot take the draw in the proxy's place: within a claim nothing of the uid runs
  before the proxy connects, and none is left from an earlier claim (the guest serves one claim
  per process, its unit kills every process left in its cgroup, pool members are single-use, and
  a uid that still has processes is never freed for reuse).
- **A third party can end a run**: a planted README that steers an agent into a decoy. That is
  the intended outcome.
- **Shadow shows part of a live draw** (one trap per event) to whoever may `get` the sandbox.
- **Which claim a report is put on**: a report names no claim; the broker uses the node's live claim, else its last.
  A `segment` event is attributed to no claim at all.
- **The fold is per replica**: up to a minute of `protocol` counts is lost at shutdown.
- **Probes and `deny_outside_rendered`** are the word of whoever holds the authorizer identity,
  which is why neither can end anything.
- **Root on a pool VM or a gateway** can skip or silence its reader.

## Read next

Why it is built this way: the VM traps (more details [here](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)) and the classes beyond the sandbox (more details [here](../adr/0070-tripwires-beyond-the-sandbox-a-request-no-honest-build-makes.md)); roadmaps 17
and 18; [the store](the-store.md) (`tripped`, `status.tripwires`, the retention sweep);
[locking down a sandbox VM's network](sandbox-network-lockdown.md) (the claim's table under a
draw); [configuration](../design/configuration.md); the threat model.
