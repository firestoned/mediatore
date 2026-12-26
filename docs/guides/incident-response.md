<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Incident response: cutting a running claim

A claim ends at its deadline unless something ends it earlier. This page lists every way to end
one early, how long each takes to reach the workload, and what it does not reach (more details
[here](../adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md)).

`mediatore revoke` acts through the Kubernetes API with **your own kubeconfig**: no broker
route is called and the broker grants nothing, so what you may do is what RBAC lets you do.
Apply `deploy/responder` once and bind it to your responders' group
([deploying](deploying.md#the-responders-grants)). Every command takes `--namespace`, the
store's namespace (`store.namespace`), `mediatore-store` by default; pass the broker's home
namespace where the store is kept there.

## The cuts

| Cut | Command | Takes effect | Does not reach |
| --- | --- | --- | --- |
| One claim | `mediatore revoke claim <namespace>/<name>` (or `kubectl delete agentsandbox`) | at once: a sandbox being deleted gets no token and no gateway route on any replica, before its release lands | a credential already handed out, to the end of its hold time |
| One node | `mediatore revoke node <node key>` (sets `spec.banned` on the `SandboxNode`) | the next bind refuses it at once; the claim bound to it is released within five seconds by the replica holding the Lease | the same; while no replica holds the Lease, only the next bind |
| One subject, now and next | `mediatore revoke subject <issuer> <id> [--for 7d] [--reason TEXT]` | the block at once: the subject's next claim is refused (`403 subject_blocked`) and every issue for a running claim of the subject is refused and releases it; then every `AgentSandbox` of the subject is deleted | credentials already handed out, to the end of their hold time; the block ends at its expiry (7 days by default, 90 at most) |
| A person, at the identity provider | disable the account, or remove it from the gated group | for an issuer with a `session` block: the next issue past the 60 s window releases the claim, so at most the proxy's hold time plus 60 s | an issuer without a session: nothing re-checks the person (see [issuers](issuers.md#an-issuer-without-a-session)) |
| A policy | remove its bundle under `policy.follow: enforce` | the claim's next issue | as above |

The flags `mediatore revoke` took before these subcommands were hidden aliases in v0.6.0
alone; since v0.6.4 they are refused as unknown arguments. A script that still uses them
moves to the subcommands:

| Removed in v0.6.4 | Use |
| --- | --- |
| `mediatore revoke --claim <namespace>/<name>` | `mediatore revoke claim <namespace>/<name>` |
| `mediatore revoke --claim <name>` (a name only one namespace has) | `mediatore revoke claim <namespace>/<name>` (`kubectl get agentsandbox -A` finds the namespace) |
| `mediatore revoke --claim <name> --ban-node` | `mediatore revoke node <node key>`, then `mediatore revoke claim <namespace>/<name>` |
| `mediatore revoke --subject <id> --issuer <issuer> [--for 7d] [--reason TEXT]` | `mediatore revoke subject <issuer> <id> [--for 7d] [--reason TEXT]` |

The hold time is the audience's `max_ttl` (a bundle grant's `ttlSeconds` under `enforce`, if
smaller): how long the egress proxy or the gateway keeps a credential before it asks again. An
STS token already minted lives to its `exp`, and a tunnel already open lives to the gateway's
bound. Rotate an operator-held credential at its upstream when it must stop at once.

## Blocking a subject

The block is keyed on the subject as its claims record it: the issuer URL and the subject id at
that issuer (`spec.subject.issuer` and `spec.subject.id` on its `AgentSandbox`). The same id at
another issuer is another subject. Writing the block first and deleting after means no new claim
slips in between.

```sh
mediatore revoke subject https://dex.example.com octocat --for 3d --reason "ticket 1234"
mediatore revoke blocks
mediatore revoke lift https://dex.example.com octocat
```

`revoke blocks` lists every block, `active` or `expired`; an expired block refuses nothing and
stays until it is lifted. A second `revoke subject` for the same subject replaces the block, a
shorter one included. The reason is printed and stored on the `SubjectBlock`: never put a
credential in it. The broker reads a block on every claim creation and every issue; when it
cannot read one (the API server away), it answers `503`, never as if there were no block.

A block does not disable anyone at the identity provider. Do that too: the block covers the
time until the refresh tokens the person still holds have expired.

## When nothing seems to happen

Releases, binds and the ban's release run on the one replica holding the watcher's Lease. If
none holds it, deletes are accepted and nothing is released: the token and gateway routes still
refuse a sandbox being deleted and a blocked subject, but nothing ends the VM. Watch
`mediatore.lease.held` and `mediatore.lease.renewal.age`
([observability](observability.md#alerting-on-the-watchers-lease)); after
`watcher.refuse_claims_after_stale_lease_secs` (300 s by default) new claims are refused with
`503 lease_stale`. Readiness does not follow the Lease, by design.
