<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# mediatore

> **mediatore** (Italian: *broker*, *go-between*; "meh-dyah-TOH-reh")

[![Build](https://github.com/firestoned/mediatore/actions/workflows/build.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/build.yaml)
[![E2E](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml/badge.svg?branch=main)](https://github.com/firestoned/mediatore/actions/workflows/e2e.yaml)
[![Documentation](https://github.com/firestoned/mediatore/actions/workflows/docs.yaml/badge.svg?branch=main)](https://firestoned.github.io/mediatore/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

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

**When you ask for a sandbox.** It checks your login (Entra ID, or GitHub, Google or Auth0)
and that you are allowed a sandbox, records the sandbox as yours, and asks banlieue for a VM.
Your login itself is never passed on.

**When a VM starts.** It only uses VMs that have proved they are genuine machines from the
pool. A VM that cannot prove it is never used.

**When your sandbox gets its VM.** It gives that VM a badge that says "working for you, right
now". Only that VM can hold it, and only while the sandbox lives. The VM then runs your
program, locked down, as a user made for you.

**When your code calls a service** (GitHub, Claude, an internal API). Your code holds only a
fake placeholder. The broker checks the badge and that this sandbox may reach that service,
then hands out a credential for that one service, good for minutes. It can be a token the
broker signs, one from your identity provider, a key the operator stored, or a credential of
your own you chose to lend. Some never reach the VM at all: they are added on the way out.
A program that leaks its environment leaks nothing useful.

**When traffic leaves the VM.** Everything goes through a gateway, and the broker tells the
gateway, connection by connection, what this sandbox may reach. The rest is refused, and every
decision is logged.

**When the sandbox needs a container image.** Same rules: only from registries this sandbox
may use, through the gateway. Every piece of the image is checked before it runs.

**When an organization sets rules.** It follows signed policies (from
[notaio](https://github.com/firestoned/notaio)) for what a kind of sandbox may reach and who
may use it, and refuses a policy it cannot verify. A new policy can run in a "report only"
mode first.

**When code misbehaves.** The VM carries traps: fake secrets and fake services no honest
program touches. Touch one and the program is stopped, its network cut, and the sandbox ended
and marked failed, with a record of what happened.

**When you want to see the output.** If you asked for it, your program's output is stored
encrypted with secrets scrubbed out, and only you can read it.

**When the sandbox is done** (finished, timed out, deleted, or your access was removed). It
stops handing out credentials and wipes what it held for you. Anything already handed out
expires within minutes.

## What it never does

- Put your login, password or long-lived keys inside the VM.
- Open a way **into** the VM. No SSH, no remote shell: the sandbox can only reach out.
- Say "yes" by default. Anything not configured is refused.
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
