// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The telemetry pipeline end to end (ADR-0086, *What must be proven*): what is exported, what
//! never is, the bound, the cardinality, the identifiers, and the export over mutual TLS to a
//! collector pinned by SPIFFE ID. Over the test kit's in-memory exporters, and for the export,
//! a collector served by `mediatore_tls` on the test CA.
//!
//! Every test that builds a trust domain runs twice (`mediatore_testkit::each_trust_domain!`):
//! `<name>::p256` and `<name>::ml_dsa_65`, the CA and every SVID on that algorithm
//! (roadmap 19 phase 2).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mediatore_proto::trip::{TripEvent, TripKind, TripMode, TripSource, TripTarget};
use mediatore_telemetry::{
    AllowlistLayer, Api, Method, PostureControl, PostureMode, Settings, Telemetry, TripRefusal,
    TripResult, series_count,
};
use mediatore_testkit::svid::{MemoryMaterial, TestCa};
use mediatore_testkit::telemetry::{CANARIES, Capture, settings};
use mediatore_tls::MaterialSource;
use tracing_subscriber::layer::SubscriberExt as _;
use uuid::Uuid;

const CLAIM: &str = "0b7f7d3e-34d1-4f6a-9d2b-3c1b2a0e9f11";

fn event(kind: TripKind, source: TripSource, target: &TripTarget, trap: Option<&str>) -> TripEvent {
    serde_json::from_value(serde_json::json!({
        "id": Uuid::new_v4(),
        "at": jiff::Timestamp::now().to_string(),
        "kind": kind,
        "source": source,
        "target": target,
        "trap": trap,
        "count": 3,
    }))
    .expect("an event")
}

#[test]
fn disabled_is_one_none_and_every_signal_returns_at_once() {
    // I-11: no exporter, nothing recorded.
    let t = Telemetry::disabled();
    assert!(!t.is_enabled());
    t.request(Api::User, Method::Get, "/healthz").finish(200);
    let mut trip = t.trip_report(Some(TripMode::Enforce));
    trip.claim(Uuid::new_v4());
    trip.event(
        TripMode::Enforce,
        &event(
            TripKind::Port,
            TripSource::Drawn,
            &TripTarget::Port(2375),
            None,
        ),
    );
    drop(trip.child("mediatore.trip.release"));
    trip.finish(TripResult::Released, false);
    t.flush();
    t.shutdown();
    assert_eq!(format!("{t:?}"), "Telemetry(\"disabled\")");
}

#[test]
fn a_request_span_is_a_root_with_a_fresh_trace_and_only_enum_labels() {
    // I-6, I-15: every request is a root, and two alike get different IDs.
    let cap = Capture::new();
    cap.telemetry
        .request(Api::Sandbox, Method::Post, "/v1/token")
        .finish(403);
    cap.telemetry
        .request(Api::Sandbox, Method::Post, "/v1/token")
        .finish(200);
    let spans = cap.spans();
    assert_eq!(spans.len(), 2);
    for s in &spans {
        assert_eq!(s.name, "request");
        assert!(s.is_root());
        assert_eq!(s.links, 0, "no link to anything a caller sent");
        assert_eq!(s.attr("http.route"), Some("/v1/token"));
        assert_eq!(s.attr("mediatore.api"), Some("sandbox"));
        assert_eq!(s.attr("http.request.method"), Some("POST"));
    }
    assert_ne!(spans[0].trace_id, spans[1].trace_id);
    assert_ne!(spans[0].span_id, spans[1].span_id);
    let points = cap.points_of("http.server.request.duration");
    let classes: Vec<_> = points
        .iter()
        .filter_map(|p| {
            p.labels
                .iter()
                .find(|(k, _)| k == "http.response.status_class")
                .map(|(_, v)| v.clone())
        })
        .collect();
    assert!(classes.contains(&"4xx".to_owned()) && classes.contains(&"2xx".to_owned()));
    cap.scan(&CANARIES);
}

#[test]
fn the_allowlist_layer_exports_schema_fields_and_never_a_message_or_a_secret() {
    // I-1, I-3, I-5: fields outside the schema, values that fail their grammar, and every
    // event's message stay out, whatever was logged.
    let cap = Capture::new();
    let (layer, slot) = AllowlistLayer::new();
    let subscriber = tracing_subscriber::registry().with(layer);
    // Before the install, nothing.
    tracing::subscriber::with_default(subscriber, || {
        tracing::info_span!("before", claim_uid = CLAIM).in_scope(|| {});
        slot.install(&cap.telemetry);
        let span = tracing::info_span!(
            "issue",
            claim_uid = CLAIM,
            spiffe_id = "spiffe://sandbox.test/mediatore",
            namespace = "team-a",
            subject = "octocat",
            token = CANARIES[0],
            refresh = CANARIES[1],
            audience = CANARIES[3],
            host = "api.example.com",
        );
        span.in_scope(|| {
            tracing::warn!(
                claim_uid = %CLAIM,
                error = CANARIES[7],
                authorization = CANARIES[0],
                "upstream said {} and {}",
                CANARIES[1],
                CANARIES[2]
            );
            tracing::info_span!("child", spiffe_id = CANARIES[5]).in_scope(|| {
                tracing::info!(method = "POST", "{}", CANARIES[8]);
            });
        });
        span.record("namespace", "Not A Label");
    });
    let spans = cap.spans();
    assert!(
        spans.iter().all(|s| s.name != "before"),
        "nothing before the install"
    );
    let issue = spans.iter().find(|s| s.name == "issue").expect("the span");
    assert!(issue.is_root());
    assert_eq!(issue.attr("mediatore.claim.uid"), Some(CLAIM));
    assert_eq!(
        issue.attr("mediatore.spiffe_id"),
        Some("spiffe://sandbox.test/mediatore")
    );
    assert_eq!(issue.attr("k8s.namespace.name"), Some("team-a"));
    assert_eq!(
        issue.attr("enduser.id"),
        None,
        "the subject is off by default (I-13)"
    );
    assert_eq!(issue.attributes.len(), 3, "{:?}", issue.attributes);
    assert_eq!(issue.events.len(), 1);
    assert!(
        issue.events[0].0.starts_with("event "),
        "the callsite's name"
    );
    assert_eq!(issue.events[0].1.len(), 1, "only claim_uid");
    let child = spans.iter().find(|s| s.name == "child").expect("the child");
    assert_eq!(child.parent_span_id, issue.span_id);
    assert_eq!(child.trace_id, issue.trace_id);
    assert!(child.attributes.is_empty(), "a SPIFFE ID of no known shape");
    cap.scan(&CANARIES);
}

#[test]
fn the_subject_is_exported_only_with_include_subject() {
    let cap = Capture::with_settings(&settings(true));
    let (layer, slot) = AllowlistLayer::new();
    slot.install(&cap.telemetry);
    tracing::subscriber::with_default(tracing_subscriber::registry().with(layer), || {
        tracing::info_span!("issue", subject = "octocat").in_scope(|| {});
    });
    let spans = cap.spans();
    assert_eq!(spans[0].attr("enduser.id"), Some("octocat"));
}

#[test]
#[allow(clippy::too_many_lines)] // one report, every signal it exports
fn a_trip_exports_a_drawn_target_and_trap_and_never_a_workloads_target() {
    // ADR-0069 decision 11: the root span, its children and events, and the five instruments.
    let cap = Capture::new();
    let mut trip = cap.telemetry.trip_report(Some(TripMode::Enforce));
    let uid: Uuid = CLAIM.parse().unwrap();
    trip.claim(uid);
    trip.subject("octocat");
    let drawn = event(
        TripKind::Credential,
        TripSource::Drawn,
        &TripTarget::Host("db.internal.home.example".into()),
        Some("aws-credentials"),
    );
    let workload = event(
        TripKind::Denied,
        TripSource::Workload,
        &TripTarget::Host("exfil.example.com".into()),
        None,
    );
    let mut workload = workload;
    workload.class = Some(mediatore_proto::trip::TripClass::UnknownHost);
    let port = event(
        TripKind::Port,
        TripSource::Drawn,
        &TripTarget::Port(2375),
        None,
    );
    let mut port = port;
    port.containment_ms = Some(42);
    trip.event(TripMode::Enforce, &workload);
    trip.event(TripMode::Enforce, &drawn);
    trip.event(TripMode::Enforce, &port);
    trip.decided_by(&drawn);
    let started = std::time::Instant::now();
    {
        let _record = trip.child("mediatore.trip.record");
    }
    drop(trip.child("mediatore.trip.release"));
    trip.release_took(started, TripResult::Released);
    drop(trip.child("mediatore.trip.status"));
    trip.finish(TripResult::Released, false);
    let refused = cap.telemetry.trip_report(None);
    refused.refused(TripRefusal::InvalidTrip);

    let spans = cap.spans();
    let root = spans
        .iter()
        .find(|s| {
            s.name == "mediatore.trip.report" && s.attr("mediatore.trip.result") == Some("released")
        })
        .expect("the report's span");
    assert!(root.is_root());
    assert_eq!(root.attr("mediatore.claim.uid"), Some(CLAIM));
    assert_eq!(root.attr("enduser.id"), None);
    assert_eq!(root.attr("mediatore.trip.mode"), Some("enforce"));
    assert_eq!(
        root.attr("mediatore.trip.target"),
        Some("db.internal.home.example")
    );
    assert_eq!(root.attr("mediatore.trip.trap"), Some("aws-credentials"));
    for child in [
        "mediatore.trip.record",
        "mediatore.trip.release",
        "mediatore.trip.status",
    ] {
        let c = spans.iter().find(|s| s.name == child).expect(child);
        assert_eq!(c.parent_span_id, root.span_id, "{child}");
    }
    assert_eq!(root.events.len(), 3);
    let on_workload = &root.events[0].1;
    let get = |attrs: &Vec<(String, String)>, k: &str| {
        attrs
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        get(on_workload, "mediatore.trip.target"),
        None,
        "a workload's target is never exported"
    );
    assert_eq!(
        get(on_workload, "mediatore.trip.target_class").as_deref(),
        Some("unknown_host")
    );
    assert_eq!(
        get(on_workload, "mediatore.trip.count").as_deref(),
        Some("3")
    );
    assert_eq!(
        get(&root.events[2].1, "mediatore.trip.port").as_deref(),
        Some("2375")
    );
    let printed = format!("{spans:?}");
    assert!(
        !printed.contains("exfil.example.com"),
        "the workload's target"
    );

    let trips = cap.points_of("mediatore.trips");
    assert_eq!(
        trips.iter().map(|p| p.value).sum::<f64>(),
        9.0,
        "the counts"
    );
    for p in &trips {
        let keys: Vec<_> = p.labels.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys.len(), 3, "{keys:?}");
    }
    assert_eq!(cap.points_of("mediatore.trip.containment").len(), 1);
    assert_eq!(cap.points_of("mediatore.trip.report.lag").len(), 1);
    assert_eq!(cap.points_of("mediatore.trip.release").len(), 1);
    let refusals = cap.points_of("mediatore.trip.reports.refused");
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].labels[0].1, "invalid_trip");
    cap.scan(&CANARIES);
}

#[test]
fn a_full_queue_drops_and_counts_and_never_waits() {
    // I-10: a finished span beyond the queue is dropped and counted.
    let mut s = settings(false);
    s.queue_size = 64;
    s.batch_size = 64;
    let cap = Capture::with_settings(&s);
    let started = std::time::Instant::now();
    for _ in 0..5_000 {
        cap.telemetry
            .request(Api::User, Method::Get, "/healthz")
            .finish(200);
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no wait on the exporter"
    );
    let spans = cap.spans();
    let dropped: f64 = cap
        .points_of("mediatore.telemetry.dropped")
        .iter()
        .filter(|p| p.labels.iter().any(|(_, v)| v == "queue_full"))
        .map(|p| p.value)
        .sum();
    #[allow(clippy::cast_precision_loss)]
    let expected = (5_000 - spans.len()) as f64;
    assert!(dropped > 0.0, "a burst of 5000 into a queue of 64 drops");
    assert!(
        (dropped - expected).abs() < f64::EPSILON,
        "{dropped} vs {expected}"
    );
}

#[test]
fn every_instruments_series_count_is_known_and_under_the_ceiling() {
    // I-14: the label domains are closed enums. Each proto enum is listed in full here; a new
    // variant fails this match and the count must be revisited.
    fn kinds(k: TripKind) -> usize {
        match k {
            TripKind::Port
            | TripKind::Route
            | TripKind::Credential
            | TripKind::Denied
            | TripKind::Protocol
            | TripKind::Segment => 6,
        }
    }
    fn modes(m: TripMode) -> usize {
        match m {
            TripMode::Shadow | TripMode::Enforce => 2,
        }
    }
    fn sources(s: TripSource) -> usize {
        match s {
            TripSource::Drawn | TripSource::Workload | TripSource::Peer => 3,
        }
    }
    assert_eq!(kinds(TripKind::Port), 6);
    assert_eq!(modes(TripMode::Shadow), 2);
    assert_eq!(sources(TripSource::Drawn), 3);
    let trips = mediatore_telemetry::signals::SERIES
        .iter()
        .find(|(n, _)| *n == "mediatore.trips")
        .unwrap()
        .1;
    assert_eq!(trips, &[2, 6, 3]);
    // The routers serve 16 templates (crates/mediatore-api holds its own count).
    assert!(series_count(16) <= 2_000, "{}", series_count(16));
}

#[test]
fn the_lease_gauges_carry_no_label_and_read_the_replicas_view_at_each_collection() {
    // ADR-0099 decision 3: two gauges, under the closed schema, labelled by nothing.
    use std::sync::atomic::{AtomicBool, Ordering};
    let cap = Capture::new();
    let held = Arc::new(AtomicBool::new(false));
    let read = held.clone();
    cap.telemetry.observe_lease(Arc::new(move || {
        (
            read.load(Ordering::SeqCst),
            std::time::Duration::from_secs(42),
        )
    }));
    let points = cap.points_of("mediatore.lease.held");
    assert_eq!(points.len(), 1, "{points:?}");
    assert!(points[0].labels.is_empty() && points[0].value.abs() < f64::EPSILON);
    let age = cap.points_of("mediatore.lease.renewal.age");
    assert_eq!(age.len(), 1, "{age:?}");
    assert!(age[0].labels.is_empty() && (age[0].value - 42.0).abs() < f64::EPSILON);
    held.store(true, Ordering::SeqCst);
    assert!((cap.points_of("mediatore.lease.held")[0].value - 1.0).abs() < f64::EPSILON);
    for name in ["mediatore.lease.held", "mediatore.lease.renewal.age"] {
        let domains = mediatore_telemetry::signals::SERIES
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1;
        assert!(domains.is_empty(), "{name} has no label");
    }
    // Disabled, nothing is registered and nothing is read.
    mediatore_telemetry::Telemetry::disabled().observe_lease(Arc::new(|| unreachable!()));
}

#[test]
fn the_posture_gauge_is_one_point_per_control_with_its_mode_and_no_other_label() {
    // ADR-0100, amending ADR-0086: value 1, two labels, both closed enums.
    let cap = Capture::new();
    let posture = [
        (PostureControl::PolicyEgress, PostureMode::Shadow),
        (PostureControl::Traps, PostureMode::Enforce),
        (PostureControl::PolicySignatures, PostureMode::Hybrid),
    ];
    cap.telemetry.posture(&posture);
    let points = cap.points_of("mediatore.posture");
    assert_eq!(points.len(), posture.len(), "{points:?}");
    for (control, mode) in posture {
        let p = points
            .iter()
            .find(|p| {
                p.labels
                    .iter()
                    .any(|(k, v)| k == "mediatore.posture.control" && v == control.as_str())
            })
            .unwrap_or_else(|| panic!("{control:?}"));
        assert!((p.value - 1.0).abs() < f64::EPSILON);
        let mut keys: Vec<&str> = p.labels.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            ["mediatore.posture.control", "mediatore.posture.mode"]
        );
        assert!(
            p.labels
                .iter()
                .any(|(k, v)| k == "mediatore.posture.mode" && v == mode.as_str())
        );
    }
    // Every key is in the closed schema: `scan` fails on any other.
    cap.scan(&CANARIES);
    let posture_series = mediatore_telemetry::signals::SERIES
        .iter()
        .find(|(n, _)| *n == "mediatore.posture")
        .unwrap()
        .1;
    assert_eq!(
        posture_series,
        &[PostureControl::ALL.len(), PostureMode::ALL.len()]
    );
    // Disabled, nothing is registered and nothing fails.
    Telemetry::disabled().posture(&posture);
}

#[test]
fn no_propagator_is_installed_so_an_incoming_traceparent_starts_nothing() {
    // I-6, I-7: building the pipeline installs no global propagator.
    use opentelemetry::trace::TraceContextExt as _;
    let _cap = Capture::new();
    let mut headers = HashMap::new();
    headers.insert(
        "traceparent".to_owned(),
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01".to_owned(),
    );
    headers.insert("baggage".to_owned(), "user=canary".to_owned());
    let cx = opentelemetry::global::get_text_map_propagator(|p| p.extract(&headers));
    assert!(!cx.span().span_context().is_valid());
    let mut out = HashMap::new();
    opentelemetry::global::get_text_map_propagator(|p| p.inject_context(&cx, &mut out));
    assert!(out.is_empty(), "nothing is injected either");
}

#[test]
fn settings_refuse_plaintext_credentials_and_out_of_bounds_values() {
    // ADR-0086 decision 6.
    let ok = settings(false);
    ok.check().unwrap();
    for endpoint in [
        "http://collector.sandbox.test:4318",
        "collector.sandbox.test:4318",
        "https://user:pw@collector.sandbox.test:4318",
        "https://collector.sandbox.test:4318/v1",
        "https://collector.sandbox.test:4318?x=1",
        "https://",
    ] {
        let s = Settings {
            endpoint: endpoint.into(),
            ..ok.clone()
        };
        assert!(s.check().is_err(), "{endpoint}");
    }
    for bad in [
        Settings {
            sampling_ratio: 1.5,
            ..ok.clone()
        },
        Settings {
            queue_size: 1,
            ..ok.clone()
        },
        Settings {
            batch_size: 8192,
            ..ok.clone()
        },
        Settings {
            export_timeout: Duration::from_secs(120),
            ..ok.clone()
        },
        Settings {
            metrics_interval: Duration::from_secs(1),
            ..ok.clone()
        },
    ] {
        assert!(bad.check().is_err(), "{bad:?}");
    }
    assert!(
        mediatore_telemetry::check_collector_id(
            "spiffe://sandbox.test/telemetry/collector",
            "sandbox.test"
        )
        .is_ok()
    );
    for refused in [
        "spiffe://other.test/telemetry/collector",
        "spiffe://sandbox.test/mediatore",
        "spiffe://sandbox.test/gateway",
        "spiffe://sandbox.test/gateway/authorizer",
        "spiffe://sandbox.test/banlieue/claim/x",
        "spiffe://sandbox.test/spire/agent/tpm/x",
        "not a spiffe id",
    ] {
        assert!(
            mediatore_telemetry::check_collector_id(refused, "sandbox.test").is_err(),
            "{refused}"
        );
    }
}

/// What the fake collector saw of each request.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    content_type: String,
    headers: Vec<String>,
    peer: String,
    bytes: usize,
}

async fn collector(
    ca: &TestCa,
    id: &str,
    broker: &str,
) -> (
    String,
    Arc<Mutex<Vec<Seen>>>,
    tokio::sync::oneshot::Sender<()>,
) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let router = axum::Router::new().fallback(
        move |peer: axum::Extension<mediatore_tls::PeerSpiffeId>,
              req: axum::http::Request<axum::body::Body>| {
            let record = record.clone();
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                record.lock().unwrap().push(Seen {
                    path: parts.uri.path().to_owned(),
                    content_type: parts
                        .headers
                        .get("content-type")
                        .map(|v| v.to_str().unwrap().to_owned())
                        .unwrap_or_default(),
                    headers: parts.headers.keys().map(ToString::to_string).collect(),
                    peer: peer.0.0.clone(),
                    bytes: bytes.len(),
                });
                axum::http::StatusCode::OK
            }
        },
    );
    let source: Arc<dyn MaterialSource> = MemoryMaterial::new(ca.svid(id));
    let configs = mediatore_tls::TlsConfigs::spawn(
        source,
        mediatore_tls::exact(mediatore_tls::SpiffeId::new(broker).unwrap()),
    )
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(mediatore_tls::serve(listener, configs, router, async {
        let _ = stopped.await;
    }));
    (format!("https://{addr}"), seen, stop)
}

mediatore_testkit::each_trust_domain!(
    spans_and_metrics_reach_a_collector_pinned_by_spiffe_id_over_the_brokers_svid,
    flavor = "multi_thread",
    worker_threads = 2
);
async fn spans_and_metrics_reach_a_collector_pinned_by_spiffe_id_over_the_brokers_svid() {
    // I-9: mutual TLS with the broker's SVID, the collector pinned, protobuf, no other header.
    mediatore_proto::tls::ensure_provider();
    let ca = TestCa::new("sandbox.test");
    let broker = "spiffe://sandbox.test/mediatore";
    let (endpoint, seen, _stop) =
        collector(&ca, "spiffe://sandbox.test/telemetry/collector", broker).await;
    let mut s = settings(false);
    s.endpoint = endpoint;
    let source: Arc<dyn MaterialSource> = MemoryMaterial::new(ca.svid(broker));
    let t = Telemetry::start(&s, &source).unwrap();
    t.request(Api::User, Method::Get, "/healthz").finish(200);
    let flushed = t.clone();
    tokio::task::spawn_blocking(move || flushed.flush())
        .await
        .unwrap();
    let seen = seen.lock().unwrap().clone();
    let traces = seen
        .iter()
        .find(|r| r.path == "/v1/traces")
        .expect("the spans reached the collector");
    assert!(traces.bytes > 0);
    assert_eq!(traces.content_type, "application/x-protobuf");
    assert_eq!(
        traces.peer, broker,
        "the broker's SVID was the client certificate"
    );
    for h in &traces.headers {
        assert!(
            [
                "content-type",
                "content-length",
                "host",
                "accept",
                "user-agent",
                "content-encoding"
            ]
            .contains(&h.as_str()),
            "a header beyond the allowed: {h}"
        );
    }
    assert!(seen.iter().any(|r| r.path == "/v1/metrics"), "{seen:?}");
    tokio::task::spawn_blocking(move || t.shutdown())
        .await
        .unwrap();
}

mediatore_testkit::each_trust_domain!(
    a_collector_under_another_spiffe_id_gets_nothing,
    flavor = "multi_thread",
    worker_threads = 2
);
async fn a_collector_under_another_spiffe_id_gets_nothing() {
    mediatore_proto::tls::ensure_provider();
    let ca = TestCa::new("sandbox.test");
    let broker = "spiffe://sandbox.test/mediatore";
    // A workload of the trust domain that is not the pinned collector.
    let (endpoint, seen, _stop) = collector(&ca, "spiffe://sandbox.test/impostor", broker).await;
    let mut s = settings(false);
    s.endpoint = endpoint;
    s.export_timeout = Duration::from_secs(2);
    let source: Arc<dyn MaterialSource> = MemoryMaterial::new(ca.svid(broker));
    let t = Telemetry::start(&s, &source).unwrap();
    t.request(Api::User, Method::Get, "/healthz").finish(200);
    let flushed = t.clone();
    tokio::task::spawn_blocking(move || flushed.flush())
        .await
        .unwrap();
    assert!(
        seen.lock().unwrap().is_empty(),
        "the handshake failed first"
    );
    tokio::task::spawn_blocking(move || t.shutdown())
        .await
        .unwrap();
}
