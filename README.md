<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# mediatore

> **mediatore** (Italian: *broker*, *go-between*; "meh-dyah-TOH-reh")

[![Build](https://github.com/firestoned/mediatore/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/build.yaml)
[![E2E](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml)
[![Documentation](https://github.com/firestoned/mediatore/actions/workflows/docs.yaml/badge.svg?branch=main)](https://firestoned.github.io/mediatore/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.96%2B-orange.svg?logo=rust)

**mediatore lets you run code (an AI agent, a script, a build) in a throwaway virtual
machine that can act for you, without ever giving that machine your password or your login.**

[banlieue](https://github.com/firestoned/banlieue) hands out the virtual machines (we call
them *sandboxes*). mediatore is the **broker** that sits between you, the sandbox, and
everything the sandbox wants to talk to. It decides who gets a sandbox, makes sure the
sandbox really is the one you asked for, and hands out short-lived, narrow permissions so the
code inside can do its job and nothing more.

## The idea in one picture

Think of a hotel front desk.

- You show your ID at the desk (**you log in**).
- The desk gives you a room (**a sandbox VM**), and a key card that opens that room only.
- When you need something, the desk calls the service for you. The room never gets a copy
  of your credit card (**your credentials never enter the VM**).
- At checkout, the key card stops working (**the sandbox's permissions end**).

mediatore is the front desk.

```mermaid
flowchart LR
    you([You]) -- "1. log in, ask for a sandbox" --> broker[mediatore<br/>the broker]
    broker -- "2. ask banlieue for a VM" --> vm[Sandbox VM<br/>your code runs here]
    vm -- "3. 'I need to call GitHub'" --> broker
    broker -- "4. a short-lived pass,<br/>for GitHub only" --> vm
    vm -- "5. the call, through a gateway" --> gw[Gateway] --> api([GitHub, Claude,<br/>a registry, ...])
```

## What the broker does, situation by situation

### 1. You ask for a sandbox

You log in with your usual account (Entra ID at work; GitHub through Dex, Google or Auth0
elsewhere) and ask for a sandbox, saying which program to run in it.

**The broker:** checks your login is real and that you belong to a group allowed to have a
sandbox (and in that namespace). It records the sandbox as *yours* (your name comes from your
login, never from what you typed), then asks banlieue for a VM. Your login token itself is
never passed on.

### 2. A VM starts up and proves what it is

banlieue boots a VM from a pool. Before it can do anything, the VM proves to SPIRE (the
system that hands out machine identities) that it is a genuine VM from our pool, using its
virtual TPM chip or a certificate its host signed.

**The broker:** remembers that VM as a trusted machine. A VM that cannot prove itself is never
used.

### 3. Your request is matched to a VM

banlieue picks one of the ready VMs for your request.

**The broker:** gives that pairing an identity of its own (a SPIFFE ID, like an employee badge
for "this VM, working for this person, right now"). Only that VM can get that badge, and only
while the sandbox lives. The VM then asks the broker "who am I working for, and what should I
run?", and starts your program inside a locked-down jail as a Linux user made for you.

### 4. Your code needs to call something (GitHub, Claude, an internal API)

Your code never holds a real password or token. It holds a fake placeholder (a *phantom
token*) and sends its request to a small proxy on the VM.

**The broker:** when the proxy asks for a real credential, the broker checks the badge, checks
that this sandbox is allowed to reach that service, and hands back a credential for **that one
service only**, good for minutes, not days. The credential is one of:

- a token the broker signs itself;
- a token from Entra ID, issued on your behalf;
- a key the operator stored (for example, the Anthropic API key for Claude);
- your own token or password you chose to lend to this one sandbox.

Some credentials never reach the VM at all: the gateway adds them to the request on the way
out. The proxy swaps the phantom for the real thing, so a program that prints its environment
or gets tricked into leaking it leaks nothing useful.

### 5. Your code's traffic leaves the VM

The VM cannot reach the internet directly. Every outside connection goes through a gateway VM.

**The broker:** tells the gateway, connection by connection, whether this sandbox may reach
this destination. Anything not on the sandbox's list is refused. Each decision is logged, so
you can see which sandbox talked to what.

### 6. The sandbox needs a container image

Your program usually ships as a container image.

**The broker:** treats the image download like any other outside call: only from registries
this sandbox is allowed to use, through the gateway, with the credential added on the way.
The VM checks every piece of the image against its fingerprint before running it.

### 7. A policy says what a sandbox may do

An organization can write the rules for a kind of sandbox (which services, which groups of
people may use it) as a policy, signed by [notaio](https://github.com/firestoned/notaio).

**The broker:** only trusts policies signed with keys it was configured with, refuses an older
copy replayed in place of a newer one, and follows the policy when deciding what a sandbox may
reach. A new policy can start in "shadow" mode, where the broker only reports what it would
have refused.

### 8. Your code does something it should not

The VM carries traps: fake credentials, fake ports, fake services that no honest program has
any reason to touch.

**The broker:** if a trap is touched, the VM cuts the program's network and stops it, and the
broker ends the sandbox at once, marks it as failed, and records what happened (and, where it
can, which program did it). Requests that no honest sandbox would ever make are also flagged.

### 9. You want to see what your program printed

**The broker:** if you asked for it, the VM sends the program's output (with secrets scrubbed
out) to the broker, which stores it encrypted, and only you can read it back
(`mediatore sandbox logs`).

### 10. The sandbox is done

The program finishes, its time runs out, you delete it, or your access is taken away (for
example, you were removed from a group).

**The broker:** removes the sandbox's badge and stops handing out credentials. Anything it held
for you is wiped. A token already handed out expires on its own within minutes.

## What the broker never does

- It never puts your login token, password or long-lived keys inside the VM.
- It never opens a way **into** the VM: no SSH, no remote shell. The program is chosen when
  the sandbox is created and can only reach out.
- It never gives a "yes" by default. Anything not configured or not built is refused.
- It never logs a token or a secret.

## Words you will see

| Word | Plain meaning |
| --- | --- |
| Sandbox / `AgentSandbox` | Your request for a VM, and the VM while it is yours |
| Claim | banlieue's record that a VM is taken by a sandbox |
| SPIRE, SPIFFE ID, SVID | The system that gives machines identity badges, the badge's name, the badge itself |
| Audience | A service a sandbox may call (GitHub, Claude, a registry) |
| Phantom token | The fake placeholder your code holds instead of a real credential |
| Egress proxy | The small program on the VM that swaps the phantom for the real credential |
| Gateway | The VM every outside connection goes through |
| notaio | The project that signs policies the broker reads |

## Where to go next

- [Running workloads on a claimed VM](docs/guides/running-workloads.md): getting your code
  into a sandbox, as a person, an agent or a service.
- [Claude from the sandbox, end to end](docs/guides/claude-end-to-end.md): the full path from
  a login to a Claude answer.
- [Deploying](docs/guides/deploying.md) and the
  [homelab walkthrough](docs/guides/homelab-walkthrough.md): standing it up.
- [Feature status](docs/status.md): every piece, in detail, with how far it is proven.
- [Roadmaps](ROADMAPS.md), [decisions (ADRs)](docs/adr) and the
  [threat model](docs/security/threat-model.md).
- The full documentation: <https://firestoned.github.io/mediatore/>.

## For developers

```bash
make check      # the quality gate: format, lint, tests, licences and advisories, the post-quantum check
./dev/demo.sh   # the whole loop on your machine with a fake login provider
```

The code lives in `crates/` (one binary, `mediatore`, with a subcommand per role), the
Kubernetes manifests in `deploy/`, the VM image in `image/`. Changes follow
`ADR → CALM → TDD → implement → docs → threat model`, with the rules in
[`.claude/rules/`](.claude/rules/).

## License

Apache License 2.0. See [LICENSE](LICENSE).
