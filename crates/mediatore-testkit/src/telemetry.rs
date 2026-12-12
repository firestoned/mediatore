// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The canary harness of roadmap 15 phase 1 (ADR-0086, *What must be proven*): a
//! [`Telemetry`] whose exporters are in memory, a structured read of everything it exported, and
//! a scan that fails on any planted secret in any span name, attribute, event, metric name or
//! label, and on any attribute key outside the closed schema.

use std::time::Duration;

use mediatore_telemetry::schema::Key;
use mediatore_telemetry::{Settings, Telemetry};
use opentelemetry::KeyValue;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::{
    InMemoryMetricExporter, InMemoryMetricExporterBuilder, Temporality,
};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SpanData};

/// Known secret values a test plants on every path it drives: a bearer, a refresh token, a
/// phantom, bait credentials of three providers, a client assertion, a private key line, a
/// password and a cookie. None is a real credential.
pub const CANARIES: [&str; 10] = [
    "eyJhbGciOiJFUzI1NiJ9.Y2FuYXJ5LWJlYXJlcg.c2ln",
    "canary-refresh-6b1d0f",
    "mediatore-phantom-canary-77e2",
    "AKIACANARYEXAMPLE7Q2Z",
    "ghp_canaryCANARYcanaryCANARYcanary0000",
    "xoxb-1111-2222-canarycanary",
    "eyJhc3NlcnRpb24iOiJjYW5hcnkifQ.YQ.Yg",
    "-----BEGIN PRIVATE KEY-----canary",
    "hunter2-canary-password",
    "session=canary-cookie-9f",
];

/// One exported span, as plain strings.
#[derive(Debug, Clone)]
pub struct CapturedSpan {
    /// The span's name.
    pub name: String,
    /// Its trace ID, hex.
    pub trace_id: String,
    /// Its own ID, hex.
    pub span_id: String,
    /// Its parent's ID, hex; all zeros for a root.
    pub parent_span_id: String,
    /// Its attributes, key and printed value.
    pub attributes: Vec<(String, String)>,
    /// Its events: name and attributes.
    pub events: Vec<(String, Vec<(String, String)>)>,
    /// Its links (always none: I-6).
    pub links: usize,
}

impl CapturedSpan {
    /// The value of attribute `key`, if set.
    #[must_use]
    pub fn attr(&self, key: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Whether this span is a root.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.parent_span_id.bytes().all(|b| b == b'0')
    }
}

/// One exported metric point: the instrument's name and the point's labels.
#[derive(Debug, Clone)]
pub struct CapturedPoint {
    /// The instrument.
    pub name: String,
    /// The labels, key and printed value.
    pub labels: Vec<(String, String)>,
    /// A counter's value or a histogram's count.
    pub value: f64,
}

/// A telemetry pipeline whose exporters are in memory.
pub struct Capture {
    /// The handle to give the code under test.
    pub telemetry: Telemetry,
    spans: InMemorySpanExporter,
    metrics: InMemoryMetricExporter,
}

impl std::fmt::Debug for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Capture").finish_non_exhaustive()
    }
}

/// Settings a test pipeline is built with: everything sampled, the subject as given.
///
/// # Panics
/// Never: the collector ID is a constant.
#[must_use]
pub fn settings(include_subject: bool) -> Settings {
    Settings {
        endpoint: "https://collector.sandbox.test:4318".into(),
        collector: mediatore_tls::SpiffeId::new("spiffe://sandbox.test/telemetry/collector")
            .expect("a SPIFFE ID"),
        sampling_ratio: 1.0,
        queue_size: 4096,
        batch_size: 512,
        export_timeout: Duration::from_secs(5),
        metrics_interval: Duration::from_secs(3600),
        include_subject,
    }
}

fn kv(kv: &KeyValue) -> (String, String) {
    (kv.key.as_str().to_owned(), kv.value.to_string())
}

impl Capture {
    /// A pipeline that does not export the subject.
    #[must_use]
    pub fn new() -> Self {
        Self::with_settings(&settings(false))
    }

    /// A pipeline with `settings`.
    #[must_use]
    pub fn with_settings(settings: &Settings) -> Self {
        let spans = InMemorySpanExporter::default();
        let metrics = InMemoryMetricExporterBuilder::new()
            .with_temporality(Temporality::Cumulative)
            .build();
        let telemetry = Telemetry::with_exporters(settings, spans.clone(), metrics.clone());
        Self {
            telemetry,
            spans,
            metrics,
        }
    }

    /// Every span exported so far (flushes first).
    ///
    /// # Panics
    /// The in-memory exporter failed.
    #[must_use]
    pub fn spans(&self) -> Vec<CapturedSpan> {
        self.telemetry.flush();
        self.spans
            .get_finished_spans()
            .expect("the in-memory span exporter")
            .iter()
            .map(captured)
            .collect()
    }

    /// Every metric point of the latest collection (flushes first).
    ///
    /// # Panics
    /// The in-memory exporter failed.
    #[must_use]
    pub fn points(&self) -> Vec<CapturedPoint> {
        self.telemetry.flush();
        let all = self
            .metrics
            .get_finished_metrics()
            .expect("the in-memory metric exporter");
        all.last().map(points_of).unwrap_or_default()
    }

    /// The points of instrument `name`.
    #[must_use]
    pub fn points_of(&self, name: &str) -> Vec<CapturedPoint> {
        self.points()
            .into_iter()
            .filter(|p| p.name == name)
            .collect()
    }

    /// Fail when any canary of `canaries` appears anywhere in what was exported (a span's name,
    /// an attribute's key or value, an event's name or attributes, a metric's name or labels),
    /// or when any attribute or label key is outside the closed schema. The failure names the
    /// canary by its index and where it was found, never the value.
    ///
    /// # Panics
    /// That is its purpose.
    pub fn scan(&self, canaries: &[&str]) {
        let spans = self.spans();
        let points = self.points();
        let mut texts: Vec<(String, String)> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for s in &spans {
            texts.push((format!("span {}", s.name), s.name.clone()));
            for (k, v) in &s.attributes {
                keys.push(k.clone());
                texts.push((format!("span {} attribute {k}", s.name), format!("{k}={v}")));
            }
            for (name, attrs) in &s.events {
                texts.push((format!("span {} event", s.name), name.clone()));
                for (k, v) in attrs {
                    keys.push(k.clone());
                    texts.push((
                        format!("span {} event {name} attribute {k}", s.name),
                        format!("{k}={v}"),
                    ));
                }
            }
        }
        for p in &points {
            texts.push((format!("metric {}", p.name), p.name.clone()));
            for (k, v) in &p.labels {
                keys.push(k.clone());
                texts.push((format!("metric {} label {k}", p.name), format!("{k}={v}")));
            }
        }
        for (i, canary) in canaries.iter().enumerate() {
            for (place, text) in &texts {
                assert!(
                    !text.contains(canary),
                    "canary #{i} was exported, in {place}"
                );
            }
        }
        let schema: Vec<&str> = Key::ALL.iter().map(|k| k.name()).collect();
        for key in keys {
            assert!(
                schema.contains(&key.as_str()),
                "an attribute key outside the schema was exported: {key}"
            );
        }
    }
}

impl Default for Capture {
    fn default() -> Self {
        Self::new()
    }
}

fn captured(s: &SpanData) -> CapturedSpan {
    CapturedSpan {
        name: s.name.to_string(),
        trace_id: s.span_context.trace_id().to_string(),
        span_id: s.span_context.span_id().to_string(),
        parent_span_id: s.parent_span_id.to_string(),
        attributes: s.attributes.iter().map(kv).collect(),
        events: s
            .events
            .iter()
            .map(|e| (e.name.to_string(), e.attributes.iter().map(kv).collect()))
            .collect(),
        links: s.links.len(),
    }
}

#[allow(clippy::cast_precision_loss)] // test counts, far below 2^53
fn points_of(rm: &ResourceMetrics) -> Vec<CapturedPoint> {
    let mut out = Vec::new();
    for scope in rm.scope_metrics() {
        for metric in scope.metrics() {
            let name = metric.name().to_owned();
            let mut push = |labels: Vec<(String, String)>, value: f64| {
                out.push(CapturedPoint {
                    name: name.clone(),
                    labels,
                    value,
                });
            };
            match metric.data() {
                AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                    for p in sum.data_points() {
                        push(p.attributes().map(kv).collect(), p.value() as f64);
                    }
                }
                AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                    for p in h.data_points() {
                        push(p.attributes().map(kv).collect(), p.count() as f64);
                    }
                }
                AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                    for p in g.data_points() {
                        push(p.attributes().map(kv).collect(), p.value() as f64);
                    }
                }
                AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                    for p in g.data_points() {
                        push(p.attributes().map(kv).collect(), p.value());
                    }
                }
                other => push(vec![("unexpected".into(), format!("{other:?}"))], 0.0),
            }
        }
    }
    out
}
