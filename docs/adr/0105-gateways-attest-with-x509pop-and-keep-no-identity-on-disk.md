<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0105: Gateways attest with `x509pop` and keep no identity on disk

**Status:** Accepted 2026-12-16 · **Date:** 2026-12-16 · **Depends on:** [ADR-0104](0104-openbao-signs-every-x509pop-node-certificate-and-no-host-holds-a-ca.md) · **Amends:** [ADR-0018](0018-tpm-attestation-with-the-spiffe-plugin.md) for gateways only (pool members keep their choice, ADR-0049 (x509pop) decision 9) · **Amended:** 2026-12-19 (decision 4's label; the first booted gateway), 2026-12-20 (decision 4: the first boot writes the whole partition)

## Context

A gateway VM attests to SPIRE with the `tpm` plugin ([ADR-0018](0018-tpm-attestation-with-the-spiffe-plugin.md)),
on a vTPM the hypervisor emulates with `swtpm`, and seals its persistent partition to that
vTPM (`install.encrypted_partitions: [COS_PERSISTENT]`,
`image/gateway/cloud-config-deployment.example.yaml`), because the agent's key is written
there (`KeyManager "disk"`, `/var/lib/spire/agent`).

That puts the gateways, which every claim's traffic crosses, on the hypervisor's TPM
emulation. On 2026-12-05 a hypervisor upgrade dropped a fix to that emulation (Cloud
Hypervisor's response read from `swtpm`); from the next boot on, gateways logged
`tpm_recv: error -5`, could not renew, and every gateway was down until the fix was rebuilt
and installed by hand on each host. The agent ID is also known only after the VM's first
boot (the EK hash), so a gateway's entries are written after it starts, by a roll script
that waits for the EK certificate.

Pool members without a vTPM already attest with `x509pop`
([ADR-0049 (x509pop)](0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md));
ADR-0104 makes OpenBao the signer and leaves no CA on any host. A gateway is a banlieue VM
like a member, on the same provider, so the same path is open to it.

## Decision

1. **A gateway attests with `x509pop`, never `tpm`.** Its agent ID is ADR-0104's,
   `spiffe://<td>/spire/agent/x509pop/<provider>/<VM UID>`. The gateway image ships both
   agent configurations; the deployment's cloud-config chooses, and the documented and
   example choice is `x509pop`. The `tpm` configuration stays for a deployment whose
   hypervisor has no vsock signer.
2. **The gateway's entries are declared before it boots.** The VM's UID is known when the
   `VirtualMachine` is created and the provider's name when it is placed, so the
   `<g>-envoy`, `<g>-envoy-inject` and `<g>-authorizer` entries
   ([ADR-0103](0103-each-gateways-authorizer-has-an-identity-of-its-own.md)) are written
   before the first boot, parented to that agent ID. The gateway entry policy
   (`deploy/base/admission/clusterstaticentry-gateway.yaml`) already admits any
   `spire/agent/<attestor>/...` parent and does not change. The entries stay the platform
   team's to apply, never the broker's: `mediatore gateway-entries --name <gateway> --vm
   <namespace>/<vm> --trust-domain <td>` reads the VM and its Provider with the operator's
   kubeconfig, computes the agent ID with the watcher's own functions (`provider_of`,
   `provider_identity`, `x509pop_agent_id`) and prints the three entries for `kubectl apply`.
   It writes nothing, and refuses a VM that is not placed or publishes no subject.
3. **The agent keeps nothing on disk.** `KeyManager "memory"`, and the agent's data
   directory and the node key and certificate on tmpfs, as ADR-0049 (x509pop) amended
   2026-11-27 has for members. A reboot is a fresh attestation with a fresh certificate under
   the same agent ID.
4. **The persistent partition stays encrypted, with a key made at each boot and never
   stored.** It is no longer sealed to a vTPM: at every boot the gateway formats
   `COS_PERSISTENT` under a fresh random key held only in the kernel (dm-crypt), so a copy of
   the disk, a snapshot or the host's storage holds nothing readable, and nothing outside the
   VM (no vTPM, no key service) is on the boot path. Built as
   `image/gateway/ephemeral-persistent`, which the deployment's cloud-config runs in Kairos'
   `rootfs.after` stage, in the initramfs, after the image's layout step and before the
   partition is mounted:
   - the first boot after install finds the one ext4 filesystem labelled `COS_PERSISTENT`,
     zeroes its first MiB and writes a fixed mark there; every later boot finds the one
     partition carrying the mark. None, or two, is a refusal, and a partition that is neither
     is never touched;

     *Amended 2026-12-20:* before the mark, the first boot writes zeros through the whole
     dm-crypt mapping (below), so every block past the first MiB is ciphertext. The first
     booted gateway's raw partition still held the install's ext4 backup superblocks (its
     label, UUID and geometry) past the zeroed MiB, and a thin disk showed which blocks a
     boot had written; both are gone after the first boot. The mark is written last, so a
     first boot that stops during the write leaves a partition with neither label nor mark,
     which later boots refuse rather than take as done. The cost is one write of the
     partition, at the first boot only: on a 12 GiB gateway disk Kairos grows the partition
     to 5.8 GiB, which took about 25 s, and the host then holds the partition fully
     allocated rather than thin;
   - it opens the partition past that MiB as plain dm-crypt, AES-256-XTS under 512 bits read
     from the kernel's random source, makes an ext4 filesystem labelled `COS_PERSISTENT` on
     the mapping, and points the layout's `VOLUMES` at that label;

     *Amended 2026-12-19:* the filesystem was labelled `COS_EPHEMERAL` until the first
     booted gateway showed immucore mounting it read-only: immucore (v0.12.0,
     `pkg/state/steps_shared.go`) mounts a `VOLUMES` source read-write only when it names
     `COS_PERSISTENT`. The raw partition carries no label once its first MiB is zeroed, so
     the label names the open mapping alone;
   - **fail closed:** on any refusal nothing from the disk is mounted, `/usr/local` and the
     state paths go on tmpfs for that boot (the shape Kairos uses for recovery), and the
     reason is left in `/run/mediatore-gateway/ephemeral-persistent`. Nothing is written to
     the disk in the clear on any path;
   - **no step, no identity:** the agent's drop-in refuses to start unless that record
     exists for this boot, so a deployment layer that lost the step gives a gateway with no
     SVIDs, never one quietly running on a disk in the clear.

   Kairos keeps `/etc/machine-id` on that partition, so a gateway has a new machine ID at each
   boot; nothing of the gateway keys on it. This is possible because a gateway keeps
   nothing it needs across a reboot: its configuration is rendered from the cloud-config at
   every boot (`/etc` is an ephemeral overlay on Kairos), the agent's key is in memory
   (decision 3), and Envoy and the authorizer keep no state. The journal of a past boot is lost
   with it; logs that must survive leave the gateway (its log shipping).
   *Fallback, if building shows a gateway does need something across reboots:* the key is
   instead a per-gateway secret in OpenBao, read at boot with the node certificate (OpenBao's
   certificate auth, the same issuer and URI SAN as ADR-0104), so revoking the host also
   locks its gateways' disks. The gateway no longer needs a vTPM in either case; how its VM is
   created without one is banlieue's, and is checked when this is built.
5. **The image:** `mediatore-node-cert.service` and `mediatore-node-cert-renew.service`
   (already in `image/systemd/`, ADR-0049 (x509pop) decision 5) are installed in the gateway
   image, not enabled; the `x509pop` example's drop-in
   (`image/gateway/systemd/spire-agent-x509pop.conf`, shipped as a reference) makes the agent
   require them and drops the unit's TPM devices and `tss` group. The image also carries
   `image/spire/agent-x509pop.conf` as an example and the per-boot key script.
   `image/gateway/check.sh` pins all of it. The gateway's `VMClass`
   (`deploy/gateway/vmimage.yaml`) has `tpmEnabled: false` and its image no longer takes
   banlieue's EK-certificate layer.

## Consequences

- The gateways leave the hypervisor's TPM emulation: an `swtpm` or Cloud Hypervisor TPM
  regression no longer stops them. They depend on OpenBao instead (ADR-0104's consequence):
  an OpenBao outage stops a gateway's re-attestation after a reboot, and a running gateway
  keeps its SVID.
- A gateway's identity is rooted in its host's provider and OpenBao, not in a (software)
  TPM. With `swtpm` the host already held the TPM's state and its local CA, so the host's
  reach over its own gateways is the same; what changes is that revoking the host
  (ADR-0104 decision 5) now revokes its gateways too.
- Rolling a gateway no longer waits for an EK certificate, and its entries exist before it
  starts, so the first boot attests at once.
- A gateway's disk is plain. Anything later written to it that is secret needs its own
  protection; the threat model records the assumption that nothing is.

## Post-quantum posture

The node certificate is ADR-0104's (roadmap 19, register row S-5, EC). The TPM path it
replaces for gateways was classical too (the EK, RSA or EC); no exception is added, and the
register's TPM row narrows to pool members.

## Proven

- **`make gateway-ephemeral-test`** (root, on loop devices): a GPT disk as a Kairos install
  leaves it and three boots. The first marks `COS_PERSISTENT` and replaces it; what it wrote
  is not on the raw partition, nor is the install's label (its backup superblocks), and no
  block past the mark is left unwritten. The second finds the partition by its mark and gets
  an empty filesystem under a new key. The OEM and state partitions do not change. Refused,
  with `/usr/local` on tmpfs: no candidate, two marked partitions, a partition neither marked
  nor labelled, a first boot that stopped before its mark.
- **`make kind-e2e-x509pop`**: `mediatore gateway-entries` prints three entries for a placed
  VM, parented to the agent ID that VM's agent really attested as, and the gateway entry
  policy admits them (server-side dry run); the same entries under another trust domain's
  parent are refused, and a VM that does not exist gets none.
- **`make gateway-image-check`**: the built image carries the units, the drop-in, the
  `x509pop` configuration and the script, and `cryptsetup` and `mkfs.ext4`; every tool the
  script's `# initramfs-tools:` line names is in the image's own `/boot/initrd` (the loop
  test runs the script with nothing else on `PATH`); and with the drop-in, every path the
  agent may write exists before it starts.
- **A live gateway (2026-12-19)**, created on a Cloud Hypervisor host with no vTPM from this
  image and the example cloud-config: its host's provider had OpenBao sign the node
  certificate, the agent attested under the `x509pop` agent ID `mediatore gateway-entries`
  had printed before it booted, and the data port opened within the same second. `/usr/local`
  and the state paths Kairos binds under it were read-write on the mapping; a canary written
  at one boot was gone at the next, under a new key, with the agent re-attesting under the
  same ID and no entry changed. With the VM off, the persistent partition showed no
  filesystem and only the mark in clear. A claim's tunnels through it were decided by the
  broker for that gateway.

  That run found three faults the tiers above could not, fixed before this amendment: the
  script read its mark back with `head`, which the Kairos initramfs lacks, so every boot
  failed closed to tmpfs; the agent's base unit names `/var/lib/spire` in
  `ReadWritePaths=`, which the image lacks and the `x509pop` layout no longer makes, so
  systemd refused to start it (226/NAMESPACE; the drop-in now resets the list to
  `/run/spire`, and the pool's drop-in the same); and the `COS_EPHEMERAL` label above.

- **The first boot's fill on a booted gateway (2026-12-20):** a scratch VM of the gateway
  class on a Cloud Hypervisor host, from an image built with the change. Its first boot
  marked the partition after writing it and mounted `/usr/local` read-write on the mapping;
  with the VM stopped, the raw partition (5.8 GiB) carried the mark, no filesystem, no
  `COS_PERSISTENT` label anywhere, no ext4 magic where the install's backup superblocks had
  been, and not one all-zero 4 KiB block past the mark (of 1,517,312). Its second boot found
  the partition by its mark, did not write it again, and got a new filesystem.

- **Three gateways in service (2026-12-20):** one per Cloud Hypervisor host, recreated with
  no vTPM from the release image of v0.6.2 (before the first boot's fill above), their entries
  printed by `mediatore gateway-entries` and applied before each booted. Each attested through
  its host's OpenBao signer and opened its ports; one went through three power cycles and
  re-attested under the same agent ID each time. Four claims on members spread over the three
  hosts were each served through the gateway on their member's host: the allowed route
  answered with and without the injected credential, a path outside the rules got 403, and
  another host and a pull-only registry got 404. One gateway's first boot did not attest within
  20 minutes and its next boot did; the cause was not found.

## Not proven

- Which blocks a later boot rewrote, between two copies of the disk taken at different
  times: the first boot hides the pattern from one copy only.
- A Kairos boot on the libvirt provider, and a gateway pool rather than one VM.

## Questions for the maintainer, answered (2026-12-16)

1. **Disk:** encryption is required. Decision 4 keeps it, with a per-boot key: the most secure
   at rest (no key exists anywhere once the VM stops) and the one with nothing new on the boot
   path; the OpenBao-delivered key is the fallback.
2. **Order:** ADR-0104 is built and proven on pool members first (they already have the
   `x509pop` path and its kind tier, and the gateways run on the patched hypervisor today),
   then this ADR on the gateways.
