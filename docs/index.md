<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# mediatore

> **mediatore** (Italian: *broker*, *go-between*; IPA /me.dja.ˈto.re/, "meh-dyah-TOH-reh")
>
> A trusted go-between for [banlieue](https://github.com/firestoned/banlieue) sandbox VMs.
> mediatore takes a person's login at the front, an attested virtual machine at the back, and
> makes sure the two are bound to each other before anything inside the VM can act on that
> person's behalf.

banlieue schedules VMs and hands them out through `VirtualMachineClaim`s, but deliberately
carries no credential: a claim records *who* a sandbox is for, and stops there. mediatore is
the component that finishes the story.

- **Front door.** Accepts a token from an issuer it trusts (Google, Auth0 or a Dex-bridged
  GitHub login; Entra ID is experimental, not tested against a real tenant), validates it, and creates an `AgentSandbox`
  with the subject taken from the token; its reconciler creates the `VirtualMachineClaim`.
- **Binding.** When the claim binds to a pool member that has already attested its vTPM to
  SPIRE, mediatore registers a SPIFFE identity for that claim, scoped to that VM and to the
  per-subject Linux user the in-guest agent creates.
- **Delegation.** The egress proxy beside the jail presents the claim's SVID and asks for a
  credential for one downstream audience; the jail itself only ever holds a phantom.
  mediatore answers with an audience-scoped credential: a token its own STS mints (fifteen
  minutes at most; Entra On-Behalf-Of is experimental), or an operator-held key or the
  requester's own session, which live as long as their issuer lets them, placed on the
  request by the proxy or by a gateway. The user's original token never
  enters the VM.
- **Cut-off.** When the claim expires or is deleted, mediatore removes the SPIFFE entry and
  stops issuing; a lent credential stays valid at its service until it is revoked there.

## Where to start

- [Locking down a sandbox VM's network](guides/sandbox-network-lockdown.md): the best practice that a VM reaches only its own
  segment's gateway and no other sandbox, in the guest's cloud-config, and how to check it.
- [Running workloads on a claimed VM](guides/running-workloads.md): the user, OBO-agent and
  app-only paths, end to end.
- [The research agent, front to back](guides/research-agent-walkthrough.md): one agent
  image from publication to the report it pushes, under a policy notaio certifies, with
  what enforces each line of it today.
- [Claude from the sandbox, end to end](guides/claude-end-to-end.md): every configuration
  the path to the Anthropic API depends on, Dex to the key, with the values that must agree
- [Requesting a sandbox](guides/requesting-a-sandbox.md): the `AgentSandbox` resource,
  through the API or declaratively, who may name which subject, and what its status says.
- [The store](guides/the-store.md): the Kubernetes API as the store, what survives a restart,
  sealed refresh material, retention and the audit line.
- [The policy bundle, in shadow](guides/the-policy-bundle.md): notaio beside the broker, the
  keys it trusts, naming a policy on a sandbox, and reading the `PolicyConformant` verdict.
- [Design](design/index.md): how the code is built, part by part: the broker API, the reconcilers, the
  store and the sealing, identity, issuers and audiences, policy, the guest, the egress proxy, the gateway, the CLI,
  the configuration and the tests.
- [System architecture](architecture/diagrams/system.md) and
  [flows](architecture/diagrams/flows.md), rendered from the
  [CALM](https://calm.finos.org/) architecture-as-code model.
- [ADRs](adr/0001-record-architecture-decisions.md): every decision that shaped the trust
  boundaries, token shapes and SPIFFE ID scheme.
- [Threat model](security/threat-model.md): the living STRIDE pass over every trust boundary,
  re-verified after each implemented decision.
- [NIST AI 800-1 crosswalk](security/nist-ai-800-1.md): which of NIST's practices for managing
  misuse risk mediatore covers, with the control for each, and the gaps.

## Project

mediatore is Apache-2.0 licensed and developed in the open at
[firestoned/mediatore](https://github.com/firestoned/mediatore). The roadmap status board
lives in [`ROADMAPS.md`](https://github.com/firestoned/mediatore/blob/main/ROADMAPS.md).
