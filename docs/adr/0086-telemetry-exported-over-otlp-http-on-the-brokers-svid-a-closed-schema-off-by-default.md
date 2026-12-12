<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0086: Telemetry exported over OTLP/HTTP on the broker's SVID, a closed schema, off by default

**Status:** Accepted 2026-12-04; implemented 2026-12-04 for the broker (roadmap 15 phases 0 to 2 in part, see *What is built*) · **Date:** 2026-12-04 · **Amended:** 2026-12-11 by [ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md) (the posture gauge, see *Amendment 2026-12-11*)

Roadmap 15. Adds the first exporter of the project, one crate (`mediatore-telemetry`), one optional
section of the broker's configuration (`telemetry`), one outbound call from the broker (to an
OpenTelemetry collector the operator runs) and one identity to
[the SPIFFE identity scheme](0004-spiffe-identity-scheme.md): the collector's, which the operator
declares and the broker pins. Changes no token shape, no route of either API, nothing on the
gateway or in the guest, and nothing in the audit lines
([the gateway-placed credential](0040-the-gateway-places-an-audiences-credential-the-pool-never-holds-it.md)'s capture
tests among them). Makes [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
decision 11 buildable, and builds it.

## Context

Roadmap 15 fixed, before any code, how telemetry may look in mediatore: sixteen invariants (I-1 to
I-16), security first, speed second, insight third. Its phase 0 asks for this ADR: the export path,
its identity, the switch, and the invariants turned into decisions a test can hold.

Three facts shape it.

- **The SDK's defaults are not ours.** `opentelemetry-otlp` builds its own HTTP client (a second
  `reqwest`, or `hyper`) unless handed one, reads `OTEL_EXPORTER_OTLP_*` from the environment
  (an endpoint, headers such as a bearer, a protocol), and `tracing-opentelemetry` exports every
  field of every span. Each of those defeats an invariant (I-9, I-1, I-3).
- **The broker already has the transport.** Every client it builds is rustls on aws-lc-rs
  ([ADR-0007](0007-broker-identity-and-spiffe-mtls.md)); its SVID comes
  from the Workload API and rotates; `mediatore_tls::client_config` presents it and accepts one
  server SPIFFE ID exactly.
- **The phase 0 spike** (2026-12-04): `opentelemetry` 0.33, `opentelemetry_sdk` 0.33 and
  `opentelemetry-otlp` 0.33 with `default-features = false` and `http-proto`, `trace`, `metrics`
  bring `prost` (Apache-2.0) and the OTLP protobuf types, no HTTP client, no `tonic`, no `ring`
  and no `openssl`; `cargo deny check` is green with them. `tonic` is in the graph already, through
  the `spiffe` crate, and this ADR adds no path to it.

## Decision

1. **One crate owns telemetry.** `crates/mediatore-telemetry` is the only crate that depends on
   `opentelemetry*`. The rest of the workspace sees a `Telemetry` handle (`Clone`, cheap) whose
   disabled form is one `None`: every method on it returns at once, starts no span and records no
   point. The broker's `AppState` carries one. No global tracer or meter provider is installed,
   so a library that reaches for the OpenTelemetry globals gets the API's no-op.

2. **Off by default (I-11).** The broker's configuration gains an optional `telemetry` section.
   Without it nothing in this ADR exists in the process: no exporter, no thread, no task, no
   allocation per request, and the broker's behaviour is the same byte for byte. Only the `serve`
   role reads it; the CLI, the guest, the egress proxy, the gateway and every other role export
   nothing, on or off (the CLI never will, roadmap 15 *Not in this roadmap*).

3. **OTLP over HTTP with protobuf bodies, never gRPC.** Traces to `<endpoint>/v1/traces` and
   metrics to `<endpoint>/v1/metrics`, by the SDK's OTLP exporter with its own clients compiled
   out and one of ours in their place (decision 4). No logs signal: the audit lines stay on stderr
   and stay the record (I-12); an exported log stream is a later decision.

4. **Mutual TLS on the broker's SVID, the collector pinned (I-9).** The HTTP client is
   `reqwest` with the config `mediatore_tls::client_config` builds from the broker's current SVID
   (TLS 1.3 only, X25519MLKEM768, AES-256-GCM, aws-lc-rs) and the collector's SPIFFE ID: a server
   whose certificate is not exactly that ID in the broker's trust domain fails the handshake, and
   the batch is dropped. The client is built from the material current at each export, so a
   rotated SVID is used by the next batch. The same client also refuses, before anything is sent:
   a URL that is not one of the two above; a scheme that is not `https`; a content type that is not
   `application/x-protobuf`. It sends no header but `content-type` and `content-encoding` (so
   `OTEL_EXPORTER_OTLP_HEADERS` sends nothing), follows no redirect, and reads no more than 64 KiB
   of an answer. The environment cannot change where telemetry goes or what it carries: the
   endpoint is set in code from the configuration, which the SDK ranks above its variables.

5. **The collector's identity.** The operator runs the collector and declares its SPIFFE ID with
   a `ClusterSPIFFEID` of its own (the suggested ID is `spiffe://<td>/telemetry/collector`).
   `telemetry.collector_spiffe_id` is required; the broker refuses to start when it is absent, is
   not a SPIFFE ID, is in another trust domain than `trust_domain`, or names an identity the
   broker trusts for something else: `/mediatore`, anything under `/banlieue/`, `/spire/` or
   `/gateway` ([ADR-0004](0004-spiffe-identity-scheme.md), amended). Pinning an identity the
   broker already trusts would let that holder read the stream; pinning the collector alone means
   no other workload of the trust domain can.

6. **Refused configurations (fail closed, I-9).** `Config::parse` refuses, and the process does
   not start with: an endpoint that is not `https://` (an `http://` one included, there is no
   `insecure`), one with credentials, a query or a fragment; a missing or refused collector ID
   (decision 5); a sampling ratio outside 0 to 1; a queue, batch, timeout or interval outside its
   bounds; any unknown key; and a `telemetry` section under `dev_mode`, which has no SVID to
   present (a stdout exporter for `dev_mode`, which I-11 allows, is not built).

7. **A closed attribute schema (I-3, I-4, I-13).** Every exported attribute key is a variant of
   one enum, `mediatore_telemetry::Key`; nothing else can be exported. Its values are typed: an
   enum (`&'static str` from our own `as_str`, so a request's bytes cannot become one), an integer,
   a UUID, a SPIFFE ID that parses, a route template from the routers' fixed list, or one of the
   identifiers whose grammar the code checked already (a trap name, a drawn target). The keys are
   the claim UID, the SPIFFE ID (only the shapes the broker issues or trusts), the namespace, the
   HTTP method, route and status class, the API (user or sandbox), the subject, the trip keys of
   [the VM tripwires](0069-tripwires-on-the-vm-a-decoy-the-workload-takes-ends-its-sandbox.md)
   decision 11 with the refusal code, and the exporter's own signal and reason. The audience, the
   issuer name and an error code join the schema with the token spans that need them (roadmap 15
   phase 2, not built), each from a closed or configured set: a requested audience is the
   workload's bytes, so it is never taken as free text. A unit test holds that no key matches
   `token|secret|password|key|auth|cookie|refresh|assertion`. The subject (`enduser.id`) is in the
   schema and is exported only with `telemetry.include_subject: true`, `false` by default.

8. **The allowlist layer for `tracing` (I-1, I-5).** Beside the `fmt` layer, which is unchanged
   and still writes every line to stderr, the broker's subscriber gains one layer. Until the
   `telemetry` section installs a tracer it returns at its first check. Once installed it turns a
   `tracing` span into an OpenTelemetry span named by the callsite, with only the fields whose
   name maps to a schema key and whose value passes that key's check; every other field is dropped
   at export, not at the callsite. An event inside an exported span becomes a span event with the
   callsite's name and the allowlisted fields: never its formatted message, so the `Display` of a
   foreign error (`kube`, `reqwest`, OpenBao, an IdP) stays on stderr. Spans are filtered by the
   same `RUST_LOG` as the lines: the layer adds no callsite the filter disabled.

9. **No trace context crosses a boundary (I-6, I-7).** Nothing in the broker extracts or injects
   trace context, and no propagator is installed (the API's global is a no-op). Every request span
   is a root with a fresh trace ID, whatever `traceparent`, `tracestate` or `baggage` the caller
   sent, and no span link is recorded either. Outbound clients carry no trace header. Correlation
   across components is by `mediatore.claim.uid`, never by propagated context (roadmap 15, *Why
   correlation by claim UID*).

10. **Off the request path, bounded (I-10).** Spans go through the SDK's batch processor (its own
    thread) behind a bound of ours: when the configured queue is full a finished span is dropped
    and counted, never waited on. Metrics are read by the SDK's periodic reader (its own thread)
    every `metrics_interval_secs`. Each export has `export_timeout_secs`, and inside it at most
    three retries with exponential backoff from 100 ms, capped at 1.6 s. A dropped span and a
    failed export each count on `mediatore.telemetry.dropped` (`signal`, `reason`). No handler
    awaits anything of this; a collector that is down, slow or refusing costs batches and a
    counter, never a request.

11. **Bounded cardinality (I-14).** A metric's labels are enums only: the claim UID, the subject,
    a SPIFFE ID, a trap name or a target is a span attribute and never a label. Every instrument
    declares its label set as a product of closed enums, and a test enumerates the products and
    holds them under a ceiling.

12. **Random identifiers (I-15).** Trace and span IDs come from the SDK's default generator
    (a CSPRNG seeded by the OS); the crate never replaces it, and a test holds that two spans with
    the same attributes get different IDs.

13. **What the broker exports in this ADR.**
    - **Request spans and RED metrics** on both APIs: one root span per request, `request`, with
      the API, the method, the route template and the status class; and
      `http.server.request.duration` (a histogram in seconds) with the same four labels. A path, a
      query, a header and a body are never read by this code.
    - **The trip signals of ADR-0069 decision 11**: the `mediatore.trip.report` span with its
      children and events, and the five instruments, exactly as that decision names them.
    - **The exporter's own counter**, `mediatore.telemetry.dropped`.
    - **Whatever `tracing` span the allowlist layer passes** (decision 8).
    - **Amended by [ADR-0099](0099-cutting-a-running-claim-without-waiting-for-its-deadline.md)
      decision 3 (2026-12-11):** two gauges with no label, `mediatore.lease.held` and
      `mediatore.lease.renewal.age`, under the same schema and series ceiling test.

## What is built

Built 2026-12-04 (`crates/mediatore-telemetry`, the `telemetry` section in
`crates/mediatore/src/config.rs`, the wiring in `crates/mediatore/src/main.rs`, the request
middleware and the trip signals in `crates/mediatore-api`, the canary harness in
`crates/mediatore-testkit/src/telemetry.rs`): decisions 1 to 13. **Not built**, each left to
roadmap 15 by name: the speed budget's baseline and benches (phase 0 and 1), token issue,
refresh, OBO, STS, OpenBao and Kubernetes client spans, reconciler, Lease, sweep and store
metrics, the bundle reflector's metrics (phase 2), everything on the gateway (phase 3, including
the Envoy spike), in the guest and the egress proxy (phase 4, including the summary route's own
ADR), the reference collector and its kind tier (phase 5) and the live proof (phase 6).

## Amendment 2026-12-11: the posture gauge (ADR-0100)

[ADR-0100](0100-bounds-on-what-one-caller-can-make-the-broker-do.md) decision 11 adds one
instrument and two keys to what decision 13 exports, under decisions 7 and 11 as they stand.

- **The instrument**: `mediatore.posture`, an observable gauge of value 1, one point per control
  the broker's configuration sets, read at every collection. The posture is the configuration's
  and fixed for the life of the process; the broker registers it once, at start, and only when
  the `telemetry` section is present.
- **The keys**: `mediatore.posture.control` and `mediatore.posture.mode`, variants of
  `mediatore_telemetry::Key`. Their values are two closed enums of the crate,
  `PostureControl` (ten controls) and `PostureMode` (`off`, `shadow`, `enforce`, `hybrid`),
  taken as `&'static str` from their own `as_str`. Neither key is a field the allowlist layer
  maps (decision 8), so no `tracing` field can become one.
- **Cardinality** (decision 11): the gauge's series are the product of the two enums, forty,
  listed in `SERIES` with the other instruments; the series test counts them under the ceiling.
- **What stays out**: a configuration hash, a policy name, a namespace name, an issuer or an
  audience. The posture says which controls are weakened, never where.
- **Tests**: the schema test enumerates both enums exhaustively (a new variant fails it until
  the count is revisited) and holds that neither key is a mapped field; the pipeline test holds
  that every point carries exactly the two keys, each value from its enum, and the canary scan
  (an attribute key outside the schema fails it) passes over the export.

## Consequences

- **A deployment that sets nothing sees nothing change.** The section is optional, the default is
  off, and the tests that drive the routers with telemetry disabled are the existing suite.
- **One new outbound call, from the broker only, to one identity.** The collector is a new
  destination on the broker's egress (a `NetworkPolicy` that limits the broker's egress must admit
  it) and a new reader of claim UIDs, SPIFFE IDs, audiences, timings and, for drawn traps, trap
  names and targets. It is a lower-trust store than the audit log (roadmap 15 *Risks*): the
  person behind a claim is not in it unless `include_subject` says so.
- **A lost signal is by design.** The audit line is the record; a dropped batch is a counter.
- **The broker's binary grows** by the OTLP types and the SDK (recorded with the speed budget,
  not measured in this ADR). The guest's build carries the code too (one binary,
  [ADR-0014](0014-one-binary-roles-as-subcommands.md)) and never runs it.
- **`RUST_LOG` filters both.** An operator who lowers the level to `warn` exports fewer `tracing`
  spans; the request spans and trip signals of decision 13 are started by the code directly and
  do not depend on it.

## Alternatives rejected

- **`tracing-opentelemetry` as the bridge.** It exports every field of every span; an allowlist
  on top of it would filter after the fact. The layer of decision 8 never builds a disallowed
  attribute.
- **OTLP over gRPC.** The project's rule (Envoy's `ext_authz` is the one exception), and `tonic`
  with TLS would be a second stack to keep provider-clean.
- **OTLP/HTTP with JSON bodies.** A first-class transport too, but roadmap 15 I-9 names protobuf,
  and the SDK's protobuf encoder is the reviewed one.
- **A `/metrics` endpoint for a scraper.** A new listener (I-2).
- **A bearer token for the collector.** A secret in an environment variable or a file, where the
  SVID already proves the broker and the pinned ID proves the collector.
- **The SDK's own `reqwest` client.** A second `reqwest` major in the graph, a client with the
  platform's roots and no client certificate.

## What must be proven

- Unit (`crates/mediatore-telemetry`): the schema has no forbidden key; every key's check refuses
  free text (a host, a path, a header value, a bait-shaped value); the layer drops every field
  not in the schema and every message; the subject only with `include_subject`; the HTTP client
  refuses another URL, `http`, another content type, and strips every other header; a full queue
  drops and counts; the cardinality ceiling; random IDs; an incoming `traceparent` starts nothing.
- Config (`crates/mediatore/src/config.rs`): absent is off; each refusal of decision 6, by test.
- The canary harness (`crates/mediatore-testkit/src/telemetry.rs`) plants known secret values (a
  bearer, a refresh token, a phantom, a bait credential, an assertion, a private key line) on
  every path a test drives and fails on any hit in any span name, attribute, event or metric
  label; it is used by the trip route's tests and by an e2e run of the dev loop with telemetry on.
- e2e: a request carrying `traceparent` and `baggage` gets a root span with a fresh trace ID.
- Live (roadmap 15 phase 6, not done): the broker exporting to a collector over its SVID on the
  homelab, then with the collector down.
