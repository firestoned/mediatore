<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0112: Azure takes the segment gate: the guest refuses it until its segment is checked

**Status:** Accepted and implemented (`crates/mediatore-guest/src/ready.rs`, `crates/mediatore-guest/src/guest.rs`,
unit-tested) · **Date:** 2026-12-20

Settles the decision [the segment gate](0111-a-platform-without-a-segment-outside-the-vm-is-not-a-pool-target.md)
left open in its consequences (whether Azure takes the EC2 bar), and adds Azure to its decision 5 refusal. Keeps
[the cloud host addresses](0068-the-cloud-platforms-host-addresses-root-alone-on-azure-the-metadata-service-for-nobody.md)
as they are: the pool table's Azure render and the gateway's are unchanged. Changes no identity, token shape,
SPIFFE ID or storage contract.

## Context

ADR-0111 refuses a sandbox pool on any platform where no segment outside the VM bounds guest root once it flushes
the tables, and names EC2 in code. It did not refuse Azure, because ADR-0068 had prepared the Azure host addresses,
and recorded the question as open.

Azure has the shape that made EC2 a refusal:

- What bounds guest root on an Azure VM is the subnet's network security group, its route table (user-defined
  routes, peering, a NAT gateway, the default outbound access of a subnet that has not turned it off) and the
  virtual network's DNS settings, all the site's choice. mediatore reads none of them.
- The platform address `168.63.129.16` answers DNS, the VM agent's WireServer and the health probes. Azure filters
  it only when the network security group says so (the `AzurePlatformDNS` service tag for DNS), and the default
  rules allow it; a subnet a site built for something else resolves for guest root, a channel out around the
  gateways.
- No Azure pool has booted under mediatore's tables (threat model R-67), so the render ADR-0068 shipped is proven
  as text, and nothing has checked an Azure segment.

Leaving it as "unsupported until decided" (the deploying guide's wording until now) is a statement nobody
enforces, which ADR-0068 and ADR-0111 both reject.

## Decision

1. **Azure is not a sandbox pool target until an ADR of its own specifies and checks its segment**, to the bar
   ADR-0111 decision 2 sets for EC2, restated for Azure: a sandbox subnet whose route table leaves nothing but the
   gateways' subnet reachable (no NAT gateway, no default outbound access, no peering, no virtual network gateway,
   no service endpoint); a network security group with no inbound rule and egress only to the gateways' data and
   inject ports and the control relay's ports; the platform resolver denied by an outbound rule on the
   `AzurePlatformDNS` service tag or a virtual network of its own with no resolver path; IMDS dropped by the pool
   table for every uid (built, ADR-0068); WireServer root's alone for the ready report (built, ADR-0068); and a
   reader other than the deployment's word (a read-only role for the broker, or banlieue publishing the network on
   the `Provider`) before a pool is admitted.

2. **The guest refuses Azure at start, before it registers**, beside EC2: `ready::platform_without_segment`
   reads the DMI chassis asset tag Azure sets on every VM (`7783-7084-3265-9085-8269-3286-77`, `ready::AZURE_ASSET_TAG`),
   the word ADR-0068 and the pool table key on, and `guest::refuse_platform_without_segment` stops the guest naming
   ADR-0111 and ADR-0112. The system vendor (`Microsoft Corporation`) is not used: every Hyper-V host says it, on
   Azure or not, and a Hyper-V host on premises is a platform the guest does not know, not one known to lack a
   segment. A guest started with `--dev-skip-setup` (the kind tiers' node pods, which read their host's firmware,
   and GitHub's hosted runners are Azure VMs) starts with a warning instead, as on EC2.

3. **The gateway image is not gated**, as in ADR-0111: it runs no guest role, and its Azure render (ADR-0068
   decision 4) stays. A gateway on Azure is part of decision 1's implementing ADR.

### STRIDE

| Threat | Where | Control in this decision |
| --- | --- | --- |
| **E**levation: guest root flushes both tables and reaches the virtual network or the internet | Azure | Refused platform (decision 2); the later ADR's segment (decision 1) is the condition of lifting it |
| **I**nformation disclosure: guest root tunnels out through the platform resolver at `168.63.129.16` | Azure | Decision 1: denied by the segment before the gate lifts; until then no member registers |
| **S**poofing: a VM elsewhere carries Azure's asset tag | any | The guest refuses to start: a false tag denies, it admits nothing (threat model §9) |
| **D**enial of service | Azure | A refused member is never ready, so an Azure pool has no members, visibly |

### Post-quantum posture

No trigger of `rules/post-quantum-cryptography.md` applies: no TLS configuration, key, signature or external
system.

## Consequences

- No pool member registers on Azure. A deployment that pointed banlieue's Azure provider at a mediatore pool sees
  its members' guests exit at start naming ADR-0112, and the pool never fills: a refusal, not a silent degrade.
- The pool table's Azure render (ADR-0068) is still built and pinned; it is what the implementing ADR boots first.
  R-67 now closes on that ADR's first member, not on any Azure boot.
- The kind tiers on GitHub's hosted runners (Azure VMs) keep running: their node pods use `--dev-skip-setup`.
- A Hyper-V host on premises is not refused. Like any platform the guest does not name, its segment is the site's
  to provide (ADR-0010 decision 4).

## Alternatives rejected

- **Leave Azure open, documented as unsupported**: the guest registers there and is handed claims; nothing
  enforces the word.
- **Key on the system vendor `Microsoft Corporation`**: refuses every Hyper-V host, Azure's or not, and is not the
  word ADR-0068 reads.
- **Accept Azure with a network security group alone**: the default rules allow the platform resolver, the
  channel ADR-0111 refused EC2 for.
