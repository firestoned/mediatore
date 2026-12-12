<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Observability (OpenTelemetry)

The broker can export traces and metrics to an OpenTelemetry collector you run. It is off
unless the broker's configuration has a `telemetry` section, and with it on the rules of
[the telemetry export](../adr/0086-telemetry-exported-over-otlp-http-on-the-brokers-svid-a-closed-schema-off-by-default.md)
and roadmap 15 hold: security first, speed second, insight third.

Only the broker exports, in this release. The gateway, the guest, the egress proxy and the CLI
send nothing (the CLI never will). The audit lines on stderr stay the record; what is exported is
an extra copy that may lose data.

## What is exported

**Traces.** Every span is a root the broker started itself: a `traceparent`, `tracestate` or
`baggage` a caller sends is never read, and nothing the broker sends carries one. Spans of one
sandbox are joined on `mediatore.claim.uid`, not on a shared trace.

| Span | When | Attributes |
| --- | --- | --- |
| `request` | every request to the user or the sandbox API | `mediatore.api`, `http.request.method`, `http.route` (the template, `(unknown)` for no match), `http.response.status_class` |
| `mediatore.trip.report` | every `POST /v1/me/trip` ([the VM tripwires](../adr/0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md) decision 11) | `mediatore.claim.uid`, `mediatore.trip.mode`, `.kind`, `.source`, `.result`, `.port`; `.target` and `.trap` only for a drawn trap, `.target_class` for a workload's target; a refusal's `.refusal` |
| `mediatore.trip.record`, `.release`, `.status` | children of the above: the `tripped` write, the release, the status fold | none |
| any `tracing` span the broker opens at the configured `RUST_LOG` level | the allowlist layer | only `mediatore.claim.uid`, `mediatore.spiffe_id` (the shapes the broker trusts), `k8s.namespace.name`, `http.request.method`; an event inside keeps its callsite's name, never its message |

A trip report's span has one event, `mediatore.trip`, per trip event, with the same attributes
and `mediatore.trip.count`.

**Metrics.** Every label is a closed enum; a claim UID, a subject, a SPIFFE ID, a trap or a target
is never a label.

| Instrument | Kind, unit | Labels |
| --- | --- | --- |
| `http.server.request.duration` | histogram, s | `mediatore.api`, `http.request.method`, `http.route`, `http.response.status_class` |
| `mediatore.trips` | counter | `mediatore.trip.mode`, `.kind`, `.source` |
| `mediatore.trip.containment` | histogram, ms (the guest's figure) | `mediatore.trip.kind` |
| `mediatore.trip.report.lag` | histogram, ms (event time to acceptance) | `mediatore.trip.mode` |
| `mediatore.trip.release` | histogram, ms (record write to release done) | `mediatore.trip.result` |
| `mediatore.trip.reports.refused` | counter | `mediatore.trip.refusal` |
| `mediatore.telemetry.dropped` | counter | `mediatore.telemetry.signal`, `mediatore.telemetry.reason` (`queue_full`, `export_failed`) |
| `mediatore.lease.held` | gauge, 1 or 0 | none: 1 on the replica holding the watcher's Lease, 0 on every other |
| `mediatore.lease.renewal.age` | gauge, s | none: how long ago the Lease was last renewed, as this replica last read it (each third of `watcher.lease_duration_secs`); it keeps growing while the reads fail |
| `mediatore.posture` | gauge, value 1, one point per control | `mediatore.posture.control` (`policy_egress`, `policy_audiences`, `policy_follow`, `policy_signatures`, `traps`, `traps_body`, `key_exchange`, `gateway_compartment`, `group_gate`, `peer_identity`), `mediatore.posture.mode` (`off`, `shadow`, `enforce`, `hybrid`) |

The posture gauge answers "is any control still in shadow, or off?" from the metrics: a query for
`mediatore.posture{mediatore.posture.mode=~"off|shadow"}` lists the controls each broker runs
turned off or recording only (`hybrid` is the post-quantum mode of `policy_signatures` and
`key_exchange`, not a weakening). It is the configuration the broker started with, the same pairs as its `posture at
start` log line ([more details here](../adr/0100-bounds-on-what-one-caller-can-make-the-broker-do.md)).

## What is never exported

A token, a refresh token, a phantom, a password, an assertion, a private key, a bait value, an
`Authorization` or `Cookie` value; a request's path, query, header or body; a host, path or image
a workload asked for; the text of an error from Kubernetes, OpenBao, an IdP or the collector; the
person behind a claim, unless you set `include_subject: true`. The code enforces this with a
closed schema (`crates/mediatore-telemetry/src/schema.rs`): an attribute outside it cannot be
built. The test suite plants known secret values on every path it drives and fails on any of
them in anything exported (`crates/mediatore-testkit/src/telemetry.rs`).

## Configuring it

```yaml
telemetry:
  endpoint: https://otel-collector.observability.svc:4318   # https only
  collector_spiffe_id: spiffe://sandbox.home.example/telemetry/collector
  # optional, with their defaults:
  sampling_ratio: 1.0          # head sampling of root spans, 0 to 1; metrics are never sampled
  queue_size: 2048             # spans held for export; one more is dropped and counted
  batch_size: 512
  export_timeout_secs: 10      # one export, its retries included (at most 3, 100 ms to 1.6 s)
  metrics_interval_secs: 60
  include_subject: false
```

The broker refuses to start with: an `http://` endpoint, or one with credentials, a path, a query
or a fragment; no `collector_spiffe_id`, one in another trust domain, or one the broker trusts for
something else (`/mediatore`, `/gateway...`, `/banlieue/...`, `/spire/...`); a value out of its
bounds; an unknown key (there is no `insecure` and no `headers`); and the section under
`dev_mode`, which has no SVID to present.

`OTEL_EXPORTER_OTLP_*` environment variables change nothing: the endpoint comes from this
section, and the broker's HTTP client sends no header but the content type and encoding.

## The collector

The broker reaches the collector over mutual TLS 1.3: it presents its own SVID
(`spiffe://<td>/mediatore`) and accepts the collector only if its certificate is an SVID of the
same trust domain with exactly `collector_spiffe_id`. So the collector needs:

- an SVID: a `ClusterSPIFFEID` that selects the collector's pods and renders
  `spiffe://<td>/telemetry/collector` (or the ID you configure), and the SPIFFE CSI driver or a
  helper that writes the SVID, its key and the bundle to files the collector reads;
- an OTLP/HTTP receiver with TLS on those files, requiring a client certificate signed by the
  trust domain's bundle (`client_ca_file`);
- for a broker whose egress a `NetworkPolicy` limits, a rule admitting the collector's port.

Nothing listens on the broker for this: export is push only.

## When the collector is down

Nothing waits on it. A finished span goes into a bounded queue; a full queue drops the span and
counts it, and a failed export drops its batch and counts it, on `mediatore.telemetry.dropped`.
Requests and trip reports are answered exactly as without telemetry.

## Alerting on the watcher's Lease

One replica holds the watcher's Lease and runs the watcher, the reconcilers and every release
(more details [here](../adr/0099-cutting-a-running-claim-without-waiting-for-its-deadline.md),
decision 3). The others wait by design, so a Lease nobody renews never fails readiness: the API
keeps serving, token issue keeps checking each claim's liveness and deadline, and nothing is
released or bound until a replica holds the Lease again. Alert on it instead. With the gauges
exported as Prometheus series (`.` becomes `_`), for the default 15 s lease duration:

```yaml
- alert: MediatoreLeaseNotHeld
  expr: max(mediatore_lease_held) == 0 or absent(mediatore_lease_held)
  for: 2m
  annotations:
    summary: No broker replica holds the watcher's Lease; nothing is bound or released.
- alert: MediatoreLeaseStale
  expr: max(mediatore_lease_renewal_age_seconds) > 30
  for: 2m
  annotations:
    summary: A broker replica has not seen the watcher's Lease renewed for over twice its duration.
```

Use twice your `watcher.lease_duration_secs` as the threshold. Once the age passes
`watcher.refuse_claims_after_stale_lease_secs` (300 s by default, `0` turns it off), `POST
/v1/claims` answers `503 lease_stale` and creates nothing, since nothing would bind the claim.
