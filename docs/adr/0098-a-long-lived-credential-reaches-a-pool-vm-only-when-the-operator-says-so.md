<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0098: A long-lived credential reaches a pool VM only when the operator says so

**Status:** Accepted · **Date:** 2026-12-11 · **Relates to:** [ADR-0025](0025-phantom-token-egress-proxy.md), [ADR-0035](0035-a-requesters-own-session-delegated-at-claim-time.md), [ADR-0040](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)

## Context

An audience's credential is placed either by the guest's egress proxy on the pool VM
(`inject: proxy`, the default for an audience in the broker's file) or by a gateway
(`inject: gateway`, ADR-0040), in which case the pool VM never holds it. At `inject: proxy`,
`POST /v1/token` hands the proxy:

- an STS token the broker minted, which lives at most fifteen minutes and names the claim;
- for `via: secret`, the operator's credential as stored (an API key that lives until it is
  rotated);
- for `via: delegated`, the requester's bearer as delegated (a session token that lives as long
  as its issuer says, hours or weeks).

`expires_at` in the answer is the earliest of the claim's deadline, the credential's own expiry
when known, and `max_ttl`: a bound on how long the proxy keeps its copy before it asks again,
not on how long the credential itself is good for. Whoever is root on the pool VM while the
claim is bound can read the second and third kind and use them after the claim ends. The
threat model trusts root on a pool VM (it is reached from the workload only through a jail
escape), but the documentation's "fifteen minutes" holds for STS tokens only, and a reader
choosing `via: secret` or `via: delegated` is not told that the credential itself reaches the
VM. `max_ttl` had no upper bound off the gateway.

The reference Claude guide places the requester's Anthropic session at `inject: proxy`, and
deployments built from it do the same, with the audience defined in a policy bundle rather than
in the broker's file.

## Options

1. **`inject: gateway` becomes the default** for `via: secret` and `via: delegated`. The safe
   placement without a word from the operator, but every deployment without gateways stops at
   start until each such audience says `inject: proxy`.
2. **An explicit opt-in.** `inject: proxy` stays the default, and a `via: secret` or
   `via: delegated` audience at proxy placement is refused at start unless it says
   `allow_long_lived_on_vm: true`. The same rule in notaio's audience lint for bundle audiences
   (its lint for a proxy-placed `secret` becomes an error), and in the broker when it reads an
   audience bundle, so a bundle cannot bring in what the file would refuse.
3. **Documentation only.** Say which credentials reach the VM and for how long; change no
   behaviour.

## Decision

Option 2: an explicit opt-in, off by default.

1. **`allow_long_lived_on_vm`.** A new key on an audience in the broker's file, `false` when
   absent. An audience `via: secret` or `via: delegated` placed by the proxy (`inject: proxy`,
   written or by default) is refused at start unless it says `allow_long_lived_on_vm: true`;
   the error names the audience and the two ways out (`inject: gateway`, or the key)
   (`crates/mediatore/src/config.rs`, `check_long_lived_on_vm`).
2. **Refused where it states nothing.** The key under `inject: gateway` (the credential never
   reaches the VM) or on any other backend (`sts`, `none`, `entra-obo`, whose tokens the broker
   mints short) is refused at start, so it is never copied around as boilerplate.
3. **`max_ttl` has a ceiling**, as the interim put in place: an audience in the broker's file
   with `max_ttl` outside 1 to 3600 seconds is refused at start
   (`AUDIENCE_MAX_TTL_CEILING_SECS`). The default stays 900; the gateway's cap of 300
   (ADR-0040) is unchanged.
4. **Bundle audiences: notaio refuses the same, in the same release.** notaio's audience lint
   makes a proxy-placed `secret` or `delegated` audience without the opt-in an error, so a
   signed bundle never brings in what the file refuses. The opt-in field is part of notaio's
   audience schema (`sandboxpolicy-types`); once a release of it carries the field, the broker
   reads it and refuses such a bundle audience as inadmissible as well
   (`crates/mediatore-claims/src/audience.rs`, `audience_of`), the second check behind the
   signer's. Until then a bundle audience is checked by notaio alone.

## Consequences

- **An operator of an existing install** adds `allow_long_lived_on_vm: true` to each `via:
  secret` or `via: delegated` audience in the broker's file that stays at proxy placement, or
  moves it to `inject: gateway`, before the upgrade; otherwise the broker does not start and
  the error names the audience. The same line goes into each such audience definition notaio
  signs once notaio's release has the field.
- The documentation (README, the threat model's TB-7 and R-8, roadmap 19) qualifies "fifteen
  minutes" to STS tokens, and says which credentials reach the pool VM under `inject: proxy`
  and for how long. That is its owners' change, not this ADR's code.
- Tests that keep it fixed: a `via: secret` and a `via: delegated` audience at proxy
  placement, by default and written out, are refused at start without the opt-in and start
  with it; the key is refused under `inject: gateway` and on `sts` and `none`; `max_ttl` outside
  1 to 3600 is refused (unit, `crates/mediatore/src/config.rs`).
