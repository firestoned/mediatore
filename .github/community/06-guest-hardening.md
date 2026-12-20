<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# 06: Guest completion + hardening

**Status: in progress.** Finish runbook Part 6 on a real VM.

- [x] Rootfs population: unpack the claim's OCI workload image into
      `/mnt/sandbox/rootfs`. Done 2026-10-26 as
      [ADR-0021](../../docs/adr/0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md): the guest
      pulls the image itself (`crates/mediatore-guest/src/image.rs`), no `skopeo` or
      `umoci` in the VM: the distribution API over HTTPS with the Mozilla roots,
      anonymously, one bearer challenge followed; OCI and Docker manifests, an index
      resolved to `linux/<arch>`; every blob verified against its digest, a digest-pinned
      reference checked against the manifest, the manifest digest logged with the claim;
      layers applied in order with whiteouts, an entry out of the rootfs (by `..` or
      through a symlink) refuses the image, setuid bits dropped, device nodes skipped,
      tar and tar+gzip only. Tested against a fake registry in `mediatore-testkit`
      (`registry.rs`) and against a real one by an ignored test on the build host
- [x] `/mnt/sandbox` as size-limited tmpfs, `nosuid,nodev`, mode 0700. Done 2026-10-26
      as [ADR-0021](../../docs/adr/0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md): a
      fresh tmpfs mounted per claim before the pull (`--sandbox-size`, half the
      member's RAM by default), `rootfs/` root's and `work/` the sandbox user's (mode
      0700, which also fixes `/work` having been unwritable by the `sb-` user), one
      `umount` at teardown (`crates/mediatore-guest/src/sandboxfs.rs`); the mount proven
      for real by an ignored test on the build host
- [x] Host nftables keyed by sandbox UID (`meta skuid`): broker + allowed downstream
      APIs only; Kube API and SPIRE server unreachable from the jail. Done 2026-10-24 as
      [ADR-0020](../../docs/adr/0020-jail-network-nftables-keyed-by-sandbox-uid.md):
      `nsjail` keeps the VM's network namespace (it had been isolating the jail
      entirely, so `mediatore token` could not have reached the broker), and before the
      jail starts the guest loads `table inet mediatore_sandbox`
      (`crates/mediatore-guest/src/net.rs`): the sandbox uid's packets go to a chain
      that admits TCP to the broker and to the `egress` endpoints the claim's audiences
      declare (`audiences[].egress`, the union returned by `GET /v1/me` as `Me::egress`)
      and DNS to the VM's resolvers, then logs and drops; no ruleset, no jail; the table
      deleted at teardown; the SHA-256 logged per claim. Ruleset text pinned by unit
      tests, accepted by `nft -c` on the build host
- [x] The rest of ADR-0010's ruleset outline, with the image: root's egress and the
      input chain. Done 2026-11-04 as
      [ADR-0029](../../docs/adr/0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md)
      decisions 1 to 4: roadmap 10's routeless segment had left the image pull with no
      path, so a gateway-era pool pulls from a mirror on the segment (`registries[].reach`,
      an anonymous entry allowed, the claim refused for any other registry, the mirror's CA
      beside the Mozilla roots), and the image loads `inet mediatore_host` from the pool's
      own files before the agent and the guest (`image/host-table`,
      `mediatore-host-nft.service`: input and forward dropped, output to the gateways' two
      planes and the registries alone, names refused; `make host-table-test`, `nft -c` on
      the build host, `image/check.sh`). A pool without gateways loads none (decision 4).
      Since ADR-0063 (2026-11-22) the mirror on the segment is refused and the pull goes
      through the claim's egress proxy and a gateway
- [x] The pull through the relay where no registry can sit on the segment. Done 2026-11-15 as
      [ADR-0038](../../docs/adr/0038-the-pull-reaches-the-operators-registry-through-a-fourth-relay-leg.md):
      `MEDIATORE_RELAY_REGISTRIES` maps a declared registry name to the gateway's registry leg
      (`crates/mediatore-guest/src/image.rs`), redirects refused off the declared names, and the host
      table admits the leg to uid 0 alone (`image/host-table`); the jail's table never lists it.
      Removed 2026-11-22 by ADR-0063
- [x] The ruleset hashes and the image digest reported to the broker so a flush is
      detected and the record says which bytes ran. Done 2026-11-04 as ADR-0029 decision 5:
      `POST /v1/me/report` over the node SVID once the tables are loaded and before the
      jail (`crates/mediatore-guest/src/report.rs`), the image digest, the sandbox table's
      hash and the host table as `nft` lists it (or `missing`), kept on the record and in
      the audit row (`claims.report`, migration `0005`), shown on `GET /v1/claims/{name}`
      and by `mediatore sandbox get`; a broker-side comparison stays open in the ADR
- [x] Pull credentials. Done 2026-10-27 as
      [ADR-0022](../../docs/adr/0022-registry-pull-credentials-from-the-broker.md):
      `registries[]` in the broker's config (host, username, a token file read at
      start, mounted from a Secret like the STS key); `GET /v1/me` carries the
      credential for the registry the claim's image names and no other
      (`Me::registry_credential`, the password a `Secret` that prints redacted); the
      guest presents it at the registry's token endpoint as HTTP Basic, or on the
      content when the registry challenges with `Basic`, for one pull, never over plain
      HTTP, and keeps nothing; the reference grammar moved to `mediatore-proto`
      (`ImageReference`) and `POST /v1/claims` refuses a `workload.image` it cannot
      parse. The fake registry demands the credential at `/token` or challenges with
      `Basic` in the tests
- [x] Kernel confinement inside the jail, beyond what the mounts and file modes give. Done
      2026-10-30 as [ADR-0024](../../docs/adr/0024-landlock-inside-the-jail.md): `nsjail`
      execs the one binary's `jail-exec` role, which applies Landlock to its own process
      through the `nono` library before the workload's argv runs
      (`crates/mediatore-guest/src/confine.rs`): the rootfs readable and executable,
      `/work`, `/tmp` and the home writable whatever the image says, TCP connect only to
      the ports of the ruleset's destinations, no bind, signals and abstract sockets
      scoped; a kernel that cannot enforce it or a claim with no port is refused with exit
      125 and the supervisor ends the claim instead of restarting. The plan is pinned by
      unit tests, the enforcement proven by an ignored test on the build host. The item
      had been "a real seccomp policy for nsjail": a syscall allowlist per arbitrary image
      is not writable and says nothing about paths or ports; a seccomp layer on top is a
      later item only if a threat needs it
- [x] A seccomp filter on the workload's socket families and `io_uring`, the third layer
      in the jail after nftables and Landlock. Done 2026-11-19 as
      [ADR-0051](../../docs/adr/0051-socket-families-and-io-uring-denied-to-the-workload-by-seccomp.md)
      (proposed 2026-11-18): `jail-exec` installs it after Landlock and before the argv
      (`crates/mediatore-guest/src/seccomp.rs`, `confine.rs`), refusing every socket family
      but `AF_UNIX`, `AF_INET` and `AF_INET6` with `EAFNOSUPPORT` (`AF_VSOCK`, `AF_PACKET` and
      `AF_NETLINK` are the ones nothing else names), any inet socket that is not a stream (the
      workload's own UDP, in both network shapes) and `io_uring` with `EPERM`, and a filter
      that cannot load is exit 125. A denylist of three things, the same for every image,
      not the per-image syscall allowlist ADR-0024 rejected. The carrier is `seccompiler`
      (`nono` 0.81.0 has no custom denylist; the policy is data, unit-tested on every
      platform), the kernel behaviour proven by the ignored live test in
      `crates/mediatore/tests/jail_exec_live.rs`. Open: `AF_NETLINK` is denied outright, with
      `NETLINK_ROUTE` the exception to add if an image's runtime needs it
      (`getifaddrs`), and whether the providers already refuse a guest vsock
- [x] `GuestReady` (banlieue ADR-0043) emitted after the SPIRE healthcheck so Ready
      means attested (runbook 2.5). Done 2026-10-24 as
      [ADR-0019](../../docs/adr/0019-guestready-after-attestation-and-registration.md):
      `mediatore guest` announces right after `POST /v1/nodes` is accepted
      (`crates/mediatore-guest/src/ready.rs`), on every channel the guest has (the
      `/run/banlieue/phase` marker, `vmware-rpctool`, vsock to the host), payloads byte for
      byte what banlieue's providers parse; both VM units gain
      `ConditionPathExists=|/run/cos/active_mode` and `passive_mode` so the live installer
      never attests, registers or announces; the kind TPM tier asserts the order in the
      guest's log, at first boot and after the pod is replaced. The image carries no phase
      stage of banlieue's
- [x] Image baking. Done 2026-10-27 as
      [ADR-0023](../../docs/adr/0023-sandbox-vm-image-kairos-derivative.md): a Kairos
      Debian 13 derivative built from `image/Dockerfile` (the binary, the SPIRE agent and
      the plugin pinned by digest in the immutable rootfs, `nsjail` built from a pinned
      source commit (added 2026-10-28: the first build omitted it), `tpm2-tools`,
      `qemu-guest-agent`, `nftables`, listeners removed, the `spire` user, units enabled),
      checked by `image/check.sh` in CI and on the build host, published as
      `ghcr.io/firestoned/mediatore-guest` signed and attested; the pinned path moved to
      `/usr/bin/mediatore` (Kairos mounts the persistent partition over `/usr/local`);
      `/var/lib/spire` bound from the sealed partition for the agent's key; the trust
      bundle and `agent.conf` from the deployment's cloud-config layer
      (`image/cloud-config-deployment.example.yaml`); banlieue's EK-certificate layer in,
      its phase layer out; the `VMImage` and `VMClass` for libvirt in the homelab overlay
      (`deferred` until a Kairos 4.4 Debian base allows first-boot sealing)
- [x] `kernel.yama.ptrace_scope = 1` in the image's sysctl: Debian 13 ships 0, and since
      [ADR-0025](../../docs/adr/0025-phantom-token-egress-proxy.md) the egress proxy
      holds the claim's tokens as the same uid as the workload. The PID namespace and the
      absent `/proc` (since ADR-0036 a `/proc` of the jail's own processes alone,
      `subset=pid,hidepid=invisible`) are what keep the workload from naming the proxy's
      process; the scope is a second line, cheap. Done 2026-10-31:
      `image/sysctl/99-mediatore.conf`, copied to `/etc/sysctl.d` by `image/Dockerfile` and
      proven present by
      `image/check.sh`; threat model TB-12 and R-16 cite it. In the same change the
      Workload API connect gained a bound (`WorkloadApiSource::connect(endpoint, wait)`,
      90 s for a VM-side role, since a process started at bind waits for the claim entry
      to reach the agent, 60 s for the broker; the guest's readiness wait for the proxy
      raised to 120 s to outlast it): a role whose agent socket is absent or silent fails
      closed with the cause instead of hanging, which the egress proxy did behind the
      guest's readiness wait
- [x] Live proof on a libvirt member: reboot mid-claim re-attests with the same EK and
      recreates the jail (runbook 8.7 last row). Done 2026-10-31 against v0.2.0-rc.3 on
      the homelab cluster (banlieue v0.4.8, SPIRE 1.15.3 with the `tpm` NodeAttestor, Dex):
      a Kairos member installed from an AuroraBoot ISO with the three layers embedded
      (a `BackingFile` VMImage, `installMode: deferred`, a vTPM class) attested as
      `spiffe://sandbox.home.example/spire/agent/tpm/6ed87b22…`, registered, went
      GuestReady; a claim ran the public curl image under nsjail and Landlock, and the
      four ADR-0025 cases came back 200 with the real token at the audience (a private
      CA), 401 `unknown_credential`, 403 `outside_rules`, 404 `no_route`; after
      `systemctl reboot` mid-claim the same agent ID loaded from the sealed partition, the
      guest re-registered, re-fetched the claim, recreated the proxy and the jail, and the
      workload's heartbeats through the proxy resumed within 40 s. The proof needed a
      deployment layer carrying stopgaps for defects the kind tier (the guest in a pod)
      cannot see: the image has no `/mnt`, the sandbox tmpfs is unreadable by the sandbox
      user, nsjail's user namespace maps the jail to global root and fails its remount on a
      systemd host, `/etc/spire` is created without the execute bit, and the agent unit
      lacks a writable `/tmp` and `CAP_SYS_PTRACE`. Fixed in the change after the proof
      (`image/Dockerfile` carries `/mnt/sandbox` and `/etc/spire`; the agent unit gains
      `PrivateTmp`, `AmbientCapabilities=CAP_SYS_PTRACE` and its runtime directory; the
      tmpfs is 0711, ADR-0021 amended; the jail runs without a user namespace, ADR-0020
      amended; `image/check.sh` proves the directories and the unit lines). Proven again
      on 2026-11-05 against v0.2.0-rc.4, this time behind the egress gateways (roadmap
      10): a member on the routeless segment installed from the AuroraBoot ISO, attested
      and registered through a gateway's control relay, loaded the host table, pulled the
      workload image from the mirror on the segment, reported to the broker, and ran a
      claim whose proxy tunnelled through Envoy on the gateway SVID with the claim SVID as
      the peer; the three gateway VMs booted from the published gateway image. Proven a third
      time on 2026-11-08 against v0.2.0-rc.6 (banlieue v0.5.0, the trust anchor the
      OpenBao root of ADR-0031): an allowed request completed through a gateway's Envoy
      with a 200 from the upstream and the broker-minted bearer present at it (the proxy's
      `credential=true`, the broker's `token issued`), a path outside the rules 403 at the
      proxy, a host outside the routes 404 at the proxy, `PolicyConformant` true against
      the signed bundle, and the release retracted the entry while the pool recycled the
      member. That closes banlieue ADR-0109's one open item. Both images
      have now run end to end (threat model R-15 revised). The run surfaced three defects
      of the never-booted gateway image, one banlieue fact (a Kairos guest takes its static
      address from `userData` placeholders, not the seed) and one broker gap (a
      `policyRef` was looked up in the sandbox's namespace only, ADR-0026 amended), all
      fixed in the change after the run; the deployment layers carried stopgaps for them
      during the run, as the rc.3 layer had.
- [x] A one-shot workload. The supervisor restarted a workload that exited before the
      deadline whatever its status (a crash loop and a finished agent looked the same to
      it): on 2026-11-09 the example agent answered once and was started again every two
      seconds, calling Claude each time, until the claim was released by hand. Done the
      same day, [ADR-0033](../../docs/adr/0033-a-one-shot-workload-the-restart-policy-and-the-claim-released-when-it-is-done.md):
      `workload.restart` (`always`, the default; `on-failure`; `never`), the guest telling
      the broker `POST /v1/me/exit` when the policy ends the claim, the broker recording
      the exit and releasing the claim as a delete does; `--restart` on `sandbox create`,
      the exit on `sandbox get`. The live run with the example agent: 2026-11-09, `docs/guides/testing.md` run 7
- [x] The workload's output. Nothing captured what the jailed workload printed: a one-shot
      agent's answer was readable only on the VM console. Done 2026-11-17 as
      [ADR-0045](../../docs/adr/0045-a-sandbox-workloads-output-streamed-to-its-owner.md),
      the capture a per-sandbox opt-in (`workload.logs`, `--logs`): `supervise::run` spawns
      the jail with piped stdout and stderr when the claim asks, `logs.rs` redacts every line
      in the VM (`redact.rs`: the phantom and every secret-bearing environment value literally
      and encoded, JWTs, `Authorization` values and private keys by shape; best effort, the
      ADR says why that bounds nothing), writes the redacted copy to the console, queues it
      (1 MiB, drop-oldest, the loss counted and sent as a gap) and ships batches to
      `POST /v1/me/logs` over the node SVID every two seconds or at 32 KiB, honouring `429`,
      stopping on `501`, flushing for five seconds before the exit is reported. The broker and
      CLI side is roadmap 08's item. Not yet run live on a Kairos VM
- [ ] A tier that runs the guest under the image's own units on a Kairos VM, on the
      build host: the kind tiers run the guest in a pod with `--dev-skip-setup`, which is
      how six of the defects above reached a release candidate. The shape: the ISO built
      by AuroraBoot from the image under test with the three layers, booted by libvirt
      with a vTPM against the kind cluster's SPIRE, one claim through the real sandbox
      listener, the four egress cases and the reboot, then the member destroyed.

## ADR-0101: the sandbox username carries 96 bits (2026-12-12)

[ADR-0101](../../docs/adr/0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md), accepted and built 2026-12-11,
with ADR-0024 and ADR-0051 amended the same day.

- [x] `sb-` and 24 hex characters, the width declared by the guest at registration and named back on
      `GET /v1/me`; the entries policy and `validate_unix_user` take 24 and 12 hex (kind tpm, sandbox and
      entries tiers)
- [x] Landlock ABI 6 required with its scopes; seccomp refuses the keyring calls and x32; a capability
      bounding set and native syscalls on the guest's unit; a broker URL refused unless `https`; GECOS
      sanitised; no console autologin
- [x] The jail's kernel suite in CI (`jail-live`, `make jail-live-test`); threat model R-114 closed
- [x] Threat model pass (2026-12-12): TB-3 and TB-12 rows; R-122 new
- [ ] The release after v0.6.0: a registration without `username_hash_len: 24` refused, no claim bound to a node
      that declared none, the 12-hex username refused by the guest, the admission policy and
      `validate_unix_user` (ADR-0101 decision 4, threat model R-122); every pool member replaced with
      a v0.6.0 image first

## ADR-0108 and ADR-0109: no user namespace, a syscall allowlist (2026-12-19)

[ADR-0108](../../docs/adr/0108-the-workload-cannot-create-a-user-namespace.md) and
[ADR-0109](../../docs/adr/0109-the-jails-seccomp-policy-is-an-allowlist.md), accepted and built
2026-12-19, both amending ADR-0051.

- [x] `clone` with a namespace flag refused, `clone3` answered `ENOSYS`, `unshare` and `setns` still refused
- [x] The jail's seccomp default is `EPERM` for a call off the allowlist, `ENOSYS` above its highest number
- [x] `user.max_user_namespaces = 0` in the image's sysctl, asserted by `image/check.sh`
- [x] Live tests: the namespace calls refused as root, threads and children still start, a shell, git,
      Node, Python and curl under the whole policy (`jail_exec_live.rs`, `make jail-live-test`)
- [x] Threat model pass (2026-12-19): TB-12 rows; R-42 narrowed
- [ ] A pool VM booted from an image with the sysctl runs a claim to the end; then R-42 is deleted

## ADR-0110: the egress proxy runs as a user of its own (2026-12-19)

[ADR-0110](../../docs/adr/0110-the-egress-proxy-runs-as-a-user-of-its-own-and-the-claim-entry-selects-it.md),
accepted and built 2026-12-19. A process of the sandbox uid that leaves the jail no longer holds what the
proxy holds.

- [x] `sp-` and the sandbox user's 24 hex, declared at registration (`proxy_user`) and named back on
      `GET /v1/me`; the claim entry selects it; the entries policy and `validate_unix_user` admit
      `sp-<24 hex>` (unit, conformance, e2e; kind sandbox and entries tiers)
- [x] The claim's table in two chains: the sandbox uid to the proxy's port alone (and the trap listener when
      armed), the proxy's uid to what it dials; the cut drops both; `denied` read from the sandbox chain alone
- [x] `egress/` and its files the proxy user's; the proxy non-dumpable (`PR_SET_DUMPABLE` 0, read back); the
      trap socket admits the proxy's uid alone; the teardown kills and removes both users (`jail-live`)
- [x] Threat model pass (2026-12-19): R-16 and R-92 rewritten, TB-12 and the actors
- [ ] The release after v0.6.0, with ADR-0101's window: a registration without `proxy_user: true` refused, the
      guest refusing an answer without `proxy_user`, the policy and `validate_unix_user` taking `sp-<24 hex>`
      alone
