<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# mediatore

> **mediatore** (Italian: *broker*, *go-between*; "meh-dyah-TOH-reh")

[![Build](https://github.com/firestoned/mediatore/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/build.yaml)
[![E2E](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml)
[![Documentation](https://github.com/firestoned/mediatore/actions/workflows/docs.yaml/badge.svg?branch=main)](https://firestoned.github.io/mediatore/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19034/badge)](https://www.bestpractices.dev/projects/19034)

**mediatore lets you run code (an AI agent, a script, a build) in a throwaway virtual
machine that can act for you, without ever giving that machine your password or your login.**

[banlieue](https://github.com/firestoned/banlieue) hands out the virtual machines, called
*sandboxes*. mediatore is the **broker** between you, the sandbox, and everything the sandbox
wants to talk to. It decides who gets a sandbox, makes sure the sandbox is the one you asked
for, and hands out short-lived, narrow permissions so the code inside can do its job and
nothing more.

## The idea

Think of a hotel front desk. You show your ID at the desk, and you get a room and a key card
that opens that room only. When you need something, the desk calls the service for you: the
room never gets a copy of your credit card. At checkout, the key card stops working.

mediatore is the front desk.

```mermaid
flowchart LR
    you([You]) -- "log in, ask for a sandbox" --> broker[mediatore]
    broker -- "a VM, for you" --> vm[Sandbox VM<br/>your code runs here]
    vm -- "I need to call GitHub" --> broker
    broker -- "a short-lived pass,<br/>for GitHub only" --> vm
    vm -- "the call, through a gateway" --> gw[Gateway] --> api([GitHub, Claude,<br/>a registry, ...])
```

## What the broker does

**When you ask for a sandbox.** It checks your login (GitHub through Dex, Google or Auth0;
Entra ID is experimental: built, but not tested against a real tenant) and that you are allowed a sandbox, records the sandbox as yours, and asks banlieue for a VM.
Your login itself is never passed on.

**When a VM starts.** It only uses VMs that have proved they are genuine machines from the
pool. A VM that cannot prove it is genuine (with its TPM, or with a certificate its host
signed) is never used.

**When your sandbox gets its VM.** It gives that VM a badge that says "working for you, right
now". Only that VM can hold it, and only while the sandbox lives. The VM then runs your
program, locked down, as a user made for you.

**When your code calls a service** (GitHub, Claude, an internal API). Your code holds only a
fake placeholder. The broker checks the badge and that this sandbox may reach that service,
then hands out a credential for that one service. It can be a token the broker signs (good
for fifteen minutes), one from your identity provider, a key the operator stored, or a
credential of your own you chose to lend (those last as long as their issuer lets them). Some
never reach the VM at all: they are added at the gateway, on the way out (`inject: gateway`).
The others are held by a proxy on the VM, outside your program's reach. A program that leaks
its environment leaks nothing useful.

**When traffic leaves the VM.** Where gateways are set up, everything goes through one, and the
broker tells the gateway, connection by connection, what this sandbox may reach. The rest is refused, and every
decision is logged.

**When the sandbox needs a container image.** Same rules: only from registries this sandbox
may use, through the gateway. Every piece of the image is checked before it runs.

**When an organization sets rules.** It follows signed policies (from
[notaio](https://github.com/firestoned/notaio)) for what a kind of sandbox may reach and who
may use it, and refuses a policy it cannot verify. A new policy can run in a "report only"
mode first.

**When code misbehaves.** The VM carries traps: fake secrets and fake services no honest
program touches. When the operator turns traps on (they are off by default), touching one stops the
program, cuts its network, and ends the sandbox, marked failed, with a record of what happened.

**When you want to see the output.** If you asked for it, your program's output is stored
encrypted with secrets scrubbed out, and only you can read it.

**When the sandbox is done** (finished, timed out, deleted, or your access was removed). It
stops handing out credentials and wipes what it held for you. Where the identity provider keeps
a session, a login it refuses, or your removal from a namespace's group, stops new credentials
within a minute. An operator can also end every sandbox of one person at once and block new
ones (`mediatore revoke`). A token the broker minted expires within minutes; a credential you or
the operator lent stays valid at its service until it is revoked there.

## What it never does

- Put your login, password or long-lived keys inside your program's jail. (A credential the
  proxy places is on the VM, outside the jail, and a long-lived one only where the operator
  said so; one the gateway places never is on the VM.)
- Open a way **into** the VM. No SSH, no remote shell: the sandbox can only reach out. (The
  hypervisor host can still read the VM's files through the guest agent, as any hypervisor
  can.)
- Hand out a credential nobody configured. Several checks start in a "report only" mode or
  off, so an environment can watch before it enforces; the
  [threat model](docs/security/threat-model.md) lists them.
- Log a token or a secret.

## Learn more

- [Documentation](https://firestoned.github.io/mediatore/)
- [Running workloads in a sandbox](docs/guides/running-workloads.md) and
  [Claude from a sandbox, end to end](docs/guides/claude-end-to-end.md)
- [Deploying mediatore](docs/guides/deploying.md)
- [Feature status](docs/status.md) and the [roadmap](ROADMAPS.md)
- [Security and the threat model](docs/security/threat-model.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
