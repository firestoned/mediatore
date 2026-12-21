<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0111: A platform without a segment outside the VM is not a sandbox pool target

**Status:** Accepted as a gate 2026-12-19; decision 2's metadata rules and decision 5's refusal built
(`image/host-table`, `make host-table-test`, `crates/mediatore-guest/src/ready.rs`,
`crates/mediatore-guest/src/guest.rs`), decisions 2 (the rest), 3 and 4 are the bar a later ADR per platform
must meet, not built · **Date:** 2026-12-19

Builds on [no inbound to sandboxes](0010-no-inbound-to-sandboxes.md) decision 4 (enforcement that holds
against guest root sits outside the guest) and amends [the cloud host addresses](0068-the-cloud-platforms-host-addresses-root-alone-on-azure-the-metadata-service-for-nobody.md)
decision 3 (the metadata service is dropped by an explicit rule on EC2 too, at both its addresses). Changes no
identity, token shape, SPIFFE ID or storage contract.

## Context

mediatore's network containment has two layers in the guest and one outside it. The sandbox uid's per-claim table
([the jail network](0020-jail-network-nftables-keyed-by-sandbox-uid.md)) and the pool VM's host table
([the pull on a routeless segment](0029-the-pull-on-a-routeless-segment-and-the-pool-vms-root-rules.md)) are
both loaded by root on the VM, and guest root can flush both (threat model R-13). What holds then is the
provider's network segment, which ADR-0010 decision 4 names as the real bound: on Cloud Hypervisor, banlieue
ADR-0144's isolated sandbox bridge (`IFLA_BRPORT_ISOLATED`, host chains dropping the bridge's INPUT and FORWARD,
only the two gateway VMs reachable); on vSphere and libvirt, the VLAN, the distributed firewall or the host's
bridge rules. In each, the segment is enforced by a kernel or switch the guest does not run on.

banlieue now runs, or proposes to run, VMs where no such host-side segment exists:

- **AWS EC2** (banlieue ADR-0174, ADR-0175): no instance profile, IMDSv2 with a hop limit of 1, IMDS turned
  off after `GuestReady`, user data kept on the disk at `/oem/91_ec2_userdata.yaml`. Once guest root flushes the
  tables, what bounds it is the instance's security group and the subnet's route table, both the site's choice
  (banlieue treats VPC topology as the site's). AWS also documents that security groups and network ACLs do not
  filter traffic to the Amazon-provided DNS resolver, DHCP, the instance metadata service or the Time Sync
  Service: a tight security group alone still leaves guest root a resolver to tunnel through.
- **AWS Lambda microVMs** (banlieue ADR-0168, ADR-0169): Firecracker run by AWS, no vTPM, every member restores
  one memory snapshot so anything made before the snapshot is shared by every member (banlieue threat model
  A-42), and egress is the public internet unless the network class maps a VPC egress connector. By default
  nothing bounds guest root at all: it goes straight to the internet, around the gateways.
- **Nitro Enclaves** (banlieue ADR-0187, Proposed): the enclave has vsock to its parent instance and nothing
  else; the parent relays all traffic, so the parent is the segment.

mediatore's guest today names three platforms from the DMI system vendor (`ready::provider_of`: vSphere,
Cloud Hypervisor, libvirt) as an audit hint, and registers on any other vendor with no hint. Nothing in the
guest or the broker knew that some platforms have no segment at all.

## Decision

1. **A sandbox pool runs only where a segment exists outside the VM.** The segment is a network bound that guest
   root cannot change and that leaves a pool member exactly two reachable things: the gateways' data port (and
   the inject port where a pool has a gateway-placed audience) and the control relay's ports (broker, SPIRE,
   bundle). EC2, Lambda microVMs and the Nitro Enclave parent model are not supported pool targets until their
   segment is specified, built and checked in an ADR of its own, to the bar decisions 2 to 4 set. The guest
   refuses the platforms it can recognise (decision 5); the others fail closed at attestation today, and each
   later ADR says how its platform's gate is lifted.

2. **EC2: the segment is a sandbox subnet and VPC the guest cannot route around.** Before a guest may claim on
   EC2:
   - **Routes.** The sandbox subnet's route table has the local route and nothing else that leaves the subnet's
     reach to the gateways: no internet gateway, no NAT gateway, no egress-only internet gateway, no VPC peering,
     no transit gateway attachment, no virtual private gateway, no gateway endpoint (S3 and DynamoDB endpoints
     add prefix-list routes). The gateways sit in a separate subnet, and their sandbox-facing address is the only
     thing in the VPC the sandbox subnet can reach.
   - **Security groups.** The members' security group has no inbound rule and egress rules that allow only TCP
     to the gateways' data port, the inject port where it is used, and the control relay's broker, SPIRE and
     bundle ports, by the gateways' security group or addresses. The gateways' security group admits those ports
     from the members' group alone. No interface endpoint in the VPC admits the members' group.
   - **What security groups do not filter.** The Amazon-provided resolver is unreachable from the sandbox
     subnet: the sandboxes have a VPC of their own whose DNS support is off, or a Route 53 Resolver DNS Firewall
     rule group that blocks every domain is associated with it (both are per-VPC, which is why the sandbox subnet
     cannot share a VPC with anything that resolves). How the gateways span the sandbox VPC and their egress
     network is the implementing ADR's. The Time Sync Service and DHCP remain: platform services that answer the
     VM, not a route out, recorded as such there.
   - **IMDS.** banlieue already turns it off after `GuestReady` (banlieue ADR-0174). The host table also drops
     the metadata service at `169.254.169.254` and at `fd00:ec2::254` for every uid, root's included, by
     explicit rules in the place ADR-0068 puts Azure's IMDS drop (**built**, `image/host-table`, pinned by `make
     host-table-test`). The table reads the platform from the DMI system vendor, `Amazon EC2`, the word banlieue's
     EC2 guest layer keys on (banlieue ADR-0175); ADR-0068 reads Azure from the chassis asset tag, the word Azure
     documents. Like Azure's, the gate is the hypervisor's word and a false one is harmless: it adds two drops to
     a table whose policy already drops both addresses, and admits nothing.
   - **Node attestation.** NitroTPM through the SPIRE TPM plugin, the node entry keyed on the EK public key that
     banlieue reads host-side with `GetInstanceTpmEkPub` and mirrors to the machine's status, writable by an EC2
     provider identity alone (banlieue ADR-0167). The key is never one the guest reports: the broker's watcher
     takes it from banlieue, as it takes the endorsement certificate on the other providers (R-26).
   - **The check.** A deployment's word that the subnet is right is not enough (ADR-0068 rejected a deployment
     flag for the same reason). The implementing ADR decides who reads the route table, the security groups and
     the VPC's DNS settings before a pool is admitted (a read-only AWS role for the broker, or banlieue publishing
     them on the `Provider`), and the refusal of decision 5 is lifted only for a pool that passes that check.

3. **Lambda microVMs: a mandatory connector, an attestation that does not exist yet, and nothing in the
   snapshot.**
   - **Segment.** A Lambda pool's network class must map a VPC egress connector into a sandbox subnet that meets
     decision 2; a pool whose class maps none is refused (the default is the public internet).
   - **Node identity.** No vTPM, and no host of the operator's to run a signer (the `x509pop` path of
     [the x509pop attestation](0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md)
     needs a banlieue provider on the host, over vsock, TB-19). What attestation would be required: a statement
     made by something other than the guest, naming this one microVM, fresh after its restore, that a member
     restored from the same snapshot cannot replay. A one-time join token placed in the run hook's payload by
     whoever launches the member is a candidate, and has its own trust question (who reads the payload). That is
     an ADR of its own; until it is accepted and built, Lambda is refused. Today both attestors fail closed there:
     the TPM path errors with no TPM (`identity::ek_hash`) and the `x509pop` path has no certificate to read
     (`identity::x509pop_names`), so the guest stops before it registers.
   - **Snapshot hygiene.** Any per-node key, nonce or identity (the SPIRE agent's key and data directory, the
     guest's state under `/run/mediatore-guest`, a node certificate, a join token) is made after the restore,
     never before the snapshot (banlieue A-42: what the snapshot holds, every member holds). The image build must
     prove it: the build fails if, at snapshot time, the agent's or the guest's unit has ever been active or the
     agent's data directory holds a file. That check is the implementing ADR's to write; it is a condition of
     lifting the refusal, not optional hardening.

4. **Nitro Enclaves: the parent is the segment, and needs an ADR of its own.** An enclave reaches only its
   parent over vsock, so the parent instance is both the segment and the gateway's network position. What that
   implies:
   - root on the parent sees and can alter everything the enclave sends or receives, except what is protected
     inside the enclave: plaintext that KMS releases only to an enclave whose attestation matches, and TLS that
     terminates inside it. A parent compromise is a gateway compromise for its enclaves (R-20) and a segment
     compromise at once;
   - enclaves run in production mode only: a debug-mode enclave's attestation carries zeroed PCRs and a readable
     console, so nothing may be released to it;
   - the attestation document is signed by the Nitro hypervisor and carries PCRs over the image, the parent's
     IAM role and instance, and the signing certificate. Pinned to known PCR values it proves which image runs,
     which the vTPM EK attestation of the other platforms does not (R-6), so this platform could be stronger
     than the others for node identity, if the parent's position is accepted.
   The guest cannot run there today: its transport is TCP to `MEDIATORE_URL`, and an enclave has no network
   device, so it never reaches the broker. A pool on a parent instance is an EC2 pool and is refused by
   decision 5.

5. **The gate in code: the guest refuses a platform known to lack a segment, before it registers.** At the start
   of the guest role, before the node identity is read or anything is sent, the guest reads the DMI system
   vendor and refuses to start when it names `Amazon EC2` (`ready::platform_without_segment`,
   `guest::refuse_platform_without_segment`, **built**, unit-tested), whatever `--provider` says (that flag is an
   audit hint). The member never registers, so it is never ready and never handed a claim. On an unknown
   vendor the guest behaves as before: it registers with no provider hint. This ADR does not make the guest
   refuse every vendor it does not know, because the vendor is not evidence of a segment either way (a QEMU VM
   can run without one), Azure is a vendor the guest does not name and ADR-0068 prepared for, and the kind tiers
   run the guest in pods that read their host's vendor. The gate names what is known to be wrong; each platform's
   own ADR adds its vendor to this refusal until its segment is checked. A guest started with `--dev-skip-setup`
   (every kind tier's node pod) builds no jail and runs no workload, so nothing is left for a segment to bound: it
   starts with a warning naming the platform instead of the refusal. Found when a kind tier's job landed on one of
   GitHub's hosted runners on EC2 and its node pod refused to start.

### STRIDE

| Threat | Where | Control in this decision |
| --- | --- | --- |
| **E**levation: guest root flushes both tables and reaches the internet or the VPC | EC2, Lambda | Refused platform (decision 5; Lambda fails at attestation, decision 3); the later ADR's segment (decisions 2, 3) is the condition of lifting it |
| **I**nformation disclosure: guest root tunnels data out through the Amazon resolver, which no security group filters | EC2, Lambda through a connector | Decision 2: no Amazon-provided DNS in the sandbox VPC; required before the gate lifts |
| **I**nformation disclosure: IMDS reached for metadata or user data | EC2 | banlieue turns IMDS off after `GuestReady`; the host table drops both addresses for every uid (built). Guest root can flush the table; banlieue's switch is outside the VM |
| **S**poofing: a member restored from a shared snapshot presents another member's agent key | Lambda | Decision 3: per-node material made after restore and a build check that the snapshot holds none; refused until then |
| **S**poofing: a guest reports an EK of its choosing | EC2 | Decision 2: the EK public key comes from banlieue, host-side (banlieue ADR-0167), never from the guest |
| **T**ampering: the parent alters an enclave's traffic | Nitro Enclaves | Decision 4: accepted only with traffic end to end inside the enclave and PCR-pinned release; an ADR of its own |
| **R**epudiation: what guest root reached on the segment leaves no record mediatore sees | EC2 | Out of mediatore's reach; VPC flow logs on the sandbox subnet are the site's evidence, named in the implementing ADR |
| **D**enial of service | all | No change: a refused member is never ready, so a pool on a refused platform has no members, visibly |

### Post-quantum posture

No trigger of `rules/post-quantum-cryptography.md` applies to what is built: no TLS configuration, key,
signature or external system. Two later paths would carry classical signatures and get rows in roadmap 19 when
they are built: NitroTPM's EK and its activation (the classical TPM path of register row S-6, on a new platform), and a Nitro attestation document (ECDSA P-384, imposed by AWS).

## Consequences

- No pool member registers on EC2. A deployment that has pointed banlieue's EC2 provider at a mediatore pool sees
  its members' guests exit at start with the ADR named, and the pool never fills: a refusal, not a silent
  degrade.
- The kind tiers' node pods read their host's DMI, and GitHub's hosted runners include EC2 hosts; they run with
  `--dev-skip-setup`, so they start there with a warning (decision 5). The host table's tests pin the vendor file
  (`SYS_VENDOR_FILE`) so they render the same table anywhere.
- The host table's hash on an EC2 member differs from the pinned one (two added lines and a comment), as Azure's
  does; both renders are pinned.
- Azure has the same shape as EC2 (a subnet, a network security group, a platform resolver at `168.63.129.16`),
  and this ADR does not refuse it: ADR-0068 shipped the Azure host addresses and no Azure pool has booted (R-67).
  Whether Azure takes the same bar before a pool claims there is an open decision for the maintainer, recorded
  here so it is not mistaken for a supported segment. Decided 2026-12-20 by
  [the Azure gate](0112-azure-takes-the-segment-gate-the-guest-refuses-it-until-its-segment-is-checked.md): it does,
  and the guest refuses Azure beside EC2.
- The gateway image is not gated: it runs no guest role. Its host table already drops IPv4 IMDS for every user
  (ADR-0068 decision 4); `fd00:ec2::254` is not named there, and the gateway's Envoys are kept from IPv6 already.
  A gateway on EC2 is part of decision 2's implementing ADR.
- `image/check.sh` renders the host table inside the built image with the vendor file pinned to an absent path
  (`SYS_VENDOR_FILE`), as the host table's tests do: unpinned, the image check on an EC2 build runner rendered the
  EC2 rules and failed its Azure check, which GitHub's hosted runners on EC2 showed.

## Alternatives rejected

- **Refuse every vendor the guest does not name** (an allow-list): breaks Azure, which ADR-0068 prepared, and every
  kind tier on a host whose vendor is not one of three, and proves nothing, since a named vendor can run without
  a segment too.
- **Accept EC2 with a security group alone**: leaves the Amazon resolver, which no security group filters, as a
  channel out for guest root.
- **Accept Lambda on its default network**: guest root reaches the internet directly, and the gateways see
  nothing.
- **Let the deployment declare the segment** (an env key or a broker setting): a statement nobody checks, wrong in
  both directions, the reason ADR-0068 keyed on the hypervisor's word.
