<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0102: A released claim's established tunnels are ended at the gateway

**Status:** Accepted · **Date:** 2026-12-11, accepted 2026-12-12 · **Amends:** [ADR-0028](0028-egress-gateway-envoy-with-spiffe-identity.md) (the tunnel's life), [ADR-0079](0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md) (when a hold is granted)

Accepted by the maintainer on 2026-12-12; the questions at the end are answered there, and
the decision below is the one those answers give, as built.

## Context

The data plane's Envoy asks the authorizer once per `CONNECT`, when the tunnel opens
([ADR-0028](0028-egress-gateway-envoy-with-spiffe-identity.md) decision 4). After that the
tunnel's bytes are relayed untouched until either end closes it or Envoy's
`max_connection_duration` and `max_stream_duration` end it (`TUNNEL_MAX_SECS`,
`image/gateway/envoy/gateway.yaml.in`). When the broker answers `404` for a released claim,
the authorizer drops what it cached (`Authorizer::forget_claim`,
`crates/mediatore-gateway/src/lib.rs`) and refuses every new tunnel with `claim_gone`; a
tunnel already open is not touched. The admin interface, the one Envoy API that could close
connections, is off by design (decision 8), and it closes listeners, not one peer's streams.

So a claim that is released, by its deadline, by its owner or by a trip
([ADR-0069](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
decision 9), keeps every tunnel it already holds until the VM is destroyed or the cap
passes. With the tripped VM hold ([ADR-0079](0079-a-tripped-vm-held-for-its-operator-running-and-cut-for-a-bounded-time.md))
the VM is kept running for up to `hold_secs`, and its containment is the guest's own cut,
reported by the guest.

Interim bounds, built 2026-12-11 without a decision of their own:

- `TUNNEL_MAX_SECS` defaults to 900 seconds, the claim SVID's lifetime, in
  `image/gateway/env.example` (was 86400): no tunnel outlives that, and a client that needs
  a longer exchange opens a new tunnel, which is checked again (ADR-0028, amended).
- The broker follows its own `policy.traps` mode, never the report's `mode`: a report that
  says `enforce` to a broker at `shadow` ends nothing and earns no hold (ADR-0069, amended).

What is left: under `enforce` with a hold, a VM whose guest reports a contained trip is held
for up to `hold_secs` while its tunnels opened before the trip stay up for up to the cap,
and the containment is still the guest's word.

## Decision

1. **The gateway ends a released claim's tunnels within one sweep.** A tunnel is one TCP
   connection to the data port: the forwarder opens one per `CONNECT`, and the data plane
   speaks HTTP/1 only. At each admitted check the authorizer keeps the connection's source
   address and port, which Envoy's `CheckRequest` carries (`attributes.source.address`),
   under the claim's UID, for at most the tunnel cap (`TUNNEL_MAX_SECS`, decision 3), at most
   65,536 flows in all (`MAX_TUNNELS`, `crates/mediatore-gateway/src/lib.rs`). It learns a
   claim is gone at a check or at its sweep (every `sweep_every`, 10 s), which since this ADR
   asks about every claim holding a tunnel as well as every claim holding a credential; a
   claim whose deadline has passed is gone without an ask. On `Gone` it hands the claim's
   flows to a small privileged helper on the gateway VM:
   - The authorizer writes the flows still inside the cap, atomically, as `request.json` in
     its own directory, `/run/mediatore-gateway/cut` (`2750`, the authorizer's user and the
     helper's group, made by the image's `tmpfiles.d` entry). It holds at most 16,384
     pending flows; past that the oldest are left to the cap, with a `warn`.
   - `mediatore gateway-cut`, a oneshot, runs as the probes reader's user
     (`mediatore-probes`, which already holds `CAP_NET_ADMIN` for the same table and nothing
     else), with netlink as its only address family and no listener. A path unit starts it
     when the request changes, and a timer every 10 s as a backstop; each run is idempotent.
     It opens the request without following a link or waiting on a FIFO, checks every flow
     (an IPv4 source, a port above zero, an end in the future and at most a day ahead), and
     adds each to the host table's `released_flows` set (`ipv4_addr . inet_service`, a
     timeout of the flow's remaining time) with one `nft -f -`. It then writes the UIDs of
     the claims it cut as `cut.json` in its own directory (`/run/mediatore-gateway/probes`,
     which the authorizer's group reads and cannot write).
   - The input chain drops a packet from a member to the data port **before** its
     `ct state established,related accept`, and the output chain drops a packet from the
     data port to a member before its own, so the tunnel stops at once in both directions;
     Envoy then closes the upstream side on its own timeouts.
   The set is keyed on the flow, not the address: a new connection from the same address
   (the same VM under a new claim, or the address recycled to another VM) is not touched and
   is checked as any other. The authorizer stays without a capability. Off the image (no
   `/run/mediatore-gateway/cut`, as in the kind tier) no flow is kept and nothing is written,
   the start says so once, and the cap is the bound. The sweep's answer for a claim it asks
   about for its tunnels alone does not refresh the allowlist cache: a check keeps asking the
   broker past its fresh bound as before.
2. **A hold is granted only when a gateway confirmed the cut.** The authorizer reports the
   claims the helper confirmed on its next decision batch (`cut`, at most 64 UIDs a batch,
   `POST /v1/gateway/decisions`). The broker writes the first confirmation for a tripped
   claim onto its record, `tripped.gateway_cut` (the gateway's name from its certificate,
   [ADR-0103](0103-each-gateways-authorizer-has-an-identity-of-its-own.md), and the broker's
   clock), by compare and set; a confirmation for a claim no trap ended is a `debug` line and
   is stored nowhere. ADR-0079's `tripped.contained` stays the guest's report, and in an
   environment with gateways (`gateways` in the broker's configuration not empty) the
   reconciler also requires `tripped.gateway_cut` before it decides a hold. It waits for it
   at most `GATEWAY_CUT_WAIT`, 30 seconds after `tripped.recorded_at` (one sweep, one batch
   and the helper's run, with room), keeping the claim meanwhile; with none by then, no hold,
   and the claim is deleted as before ADR-0079. An environment with no gateway has no tunnel
   to cut, and the guest's report stays the condition there.
3. **The cap stays** as the backstop for a gateway the broker cannot reach, for a helper
   that failed, and for flows past the authorizer's bound: 900 seconds by default, the claim
   SVID's lifetime, set per gateway in its env file (`TUNNEL_MAX_SECS`, optional since this
   ADR; absent, 900). The authorizer reads the same key (`--tunnel-max-secs`, rendered by
   `image/gateway/authorizer-start`) so a flow is kept as long as a tunnel can live.

### Options considered

- *Envoy's admin drain:* closes a listener, every claim's tunnels at once, and needs the
  admin interface ADR-0028 turned off.
- *A filter chain per claim keyed by the certificate's SAN, removed by an SDS or LDS
  update:* filter chain matching happens before the handshake, so the SAN is not available
  to key on; and a listener update drains, it does not cut.
- *A periodic connection-level re-check (`ext_authz` as a network filter on a timer):* Envoy
  has no such timer; it would need a Wasm or Lua extension, a second runtime in the data
  plane.
- *The authorizer relaying the tunnel's bytes itself* (Envoy's upstream a local socket of
  ours): ends streams precisely, at the cost of putting every byte through a second process
  and moving TLS-independent relaying into code we own.
- *Conntrack deletion of the claim's flows:* the same reach as decision 1 with no persistent
  state, but a deleted entry is re-created by the next packet as `new` and then dropped only
  by the input chain's default, which admits new connections to the data port; the set is
  simpler to reason about.
- *A set keyed on the source address alone* (the proposal): a VM's address is not a claim's,
  and an address recycled to a new VM inside the window would have been refused until the
  entry expired. Keyed on the flow, the entry names one connection and nothing after it.

## Consequences

- A released claim's tunnels end within `sweep_every` of the broker's `404` (plus the
  helper's run, a few milliseconds), or at the cap if the broker cannot be reached or the
  helper fails.
- A tunnel the authorizer admitted while its flow table was full, or one from an IPv6
  source (the data plane listens on IPv4), is not tracked and ends at the cap.
- In an environment with gateways, a contained trip whose workload never opened a tunnel
  is not held: no gateway saw it, so none confirms a cut, and the claim is deleted 30
  seconds after the trip instead of at once. The hold is for forensics of a workload that
  reached for something; one that reached nothing leaves less to read.
- A hold now also rests on the gateway's word about its own table. A gateway's authorizer
  could confirm a cut it did not make; it holds an identity of its own since ADR-0103 and is
  named on the record, and the guest's own cut stays required beside it.
- A new oneshot on the gateway VM under an existing user and capability, a new set and two
  rules in the host table (`image/gateway/nftables.conf.in`), a field on the decision batch
  and one on the trip record: a threat-model pass (TB-13, TB-17).

## Post-quantum posture

No new key exchange, key, signature or encrypted format: the confirmation rides the decision
batch on the authorizer's existing mutual TLS (X25519MLKEM768 only, ADR-0087), and the
helper speaks netlink to the local kernel.

## Questions for the maintainer, answered (2026-12-12)

1. *Decision 1 or the relay option?* **Decision 1, keyed on the flow.** The relay would put
   every tunnel's bytes through a second process of ours and make the authorizer a data
   path; the set keeps the bytes in Envoy and the capability in a oneshot that already holds
   it for the same table. Keying the set on the source address and port rather than the
   address removes the recycled-address case the proposal had to work around.
2. *Require the gateway's confirmation, or refuse the hold whenever tunnels were open?*
   **Require the confirmation.** Knowing whether tunnels were open needs the same report
   from the gateway, and "open" is a weaker statement than "cut": the confirmation says the
   table now drops them. The wait is bounded (30 s) and fails towards destruction, as every
   other undecided case of ADR-0079 does.
3. *A lower cap once decision 1 exists, or 900 seconds as the backstop?* **900 seconds, as
   the backstop, configurable per gateway.** Lower would cut long transfers on every
   gateway to bound a case (no broker, no helper) that decision 1 already narrows; a
   gateway carrying long streams (a model's streamed answer, a large download, a
   long-polling client) may raise it in its own env file, and one that wants a tighter
   bound may lower it. The deploying guide says how.
