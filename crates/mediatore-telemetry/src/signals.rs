// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The signals the broker starts by code (ADR-0086 decision 13): the request span and its
//! duration, and the trip signals of ADR-0069 decision 11. Every label of every instrument is a
//! closed enum (I-14); [`SERIES`] states each instrument's label domains and a test holds their
//! product under a ceiling.

use std::time::Instant;

use jiff::Timestamp;
use mediatore_proto::trip::{TripClass, TripEvent, TripKind, TripMode, TripSource, TripTarget};
use opentelemetry::metrics::{Counter, Histogram, Meter, MeterProvider as _, ObservableGauge};
use opentelemetry::trace::{SpanKind, Status, TraceContextExt as _, Tracer as _};
use opentelemetry::{Context, KeyValue};
use uuid::Uuid;

use crate::Inner;
use crate::schema::{self, Api, Attr, Key, Method, PostureControl, PostureMode, status_class};

/// Seconds, OpenTelemetry's HTTP semantic conventions' boundaries.
const REQUEST_BOUNDS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];
/// Milliseconds, for containment and the release.
const FAST_MS_BOUNDS: [f64; 13] = [
    1.0, 2.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0,
];
/// Milliseconds, for the report's lag.
const LAG_MS_BOUNDS: [f64; 12] = [
    10.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0, 300_000.0,
];

/// The instruments, built once per process.
pub(crate) struct Instruments {
    request_duration: Histogram<f64>,
    trips: Counter<u64>,
    containment: Histogram<f64>,
    report_lag: Histogram<f64>,
    release: Histogram<f64>,
    refused: Counter<u64>,
}

impl Instruments {
    pub(crate) fn new(meter: &Meter) -> Self {
        Self {
            request_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duration of a request to the user or the sandbox API")
                .with_boundaries(REQUEST_BOUNDS.to_vec())
                .build(),
            trips: meter
                .u64_counter("mediatore.trips")
                .with_description("Trip events accepted (ADR-0069 decision 11)")
                .build(),
            containment: meter
                .f64_histogram("mediatore.trip.containment")
                .with_unit("ms")
                .with_description("The guest's containment figure for a trip")
                .with_boundaries(FAST_MS_BOUNDS.to_vec())
                .build(),
            report_lag: meter
                .f64_histogram("mediatore.trip.report.lag")
                .with_unit("ms")
                .with_description("From a trip event's time to the broker's acceptance")
                .with_boundaries(LAG_MS_BOUNDS.to_vec())
                .build(),
            release: meter
                .f64_histogram("mediatore.trip.release")
                .with_unit("ms")
                .with_description("From the record write to the release done")
                .with_boundaries(FAST_MS_BOUNDS.to_vec())
                .build(),
            refused: meter
                .u64_counter("mediatore.trip.reports.refused")
                .with_description("Trip reports refused, by code")
                .build(),
        }
    }
}

/// Every instrument and the sizes of its label domains, the route's being the routers' list,
/// given by the caller. The product is the instrument's series count; it is known before the
/// process starts (I-14).
pub const SERIES: [(&str, &[usize]); 10] = [
    // api, method, route (given), status class
    (
        "http.server.request.duration",
        &[
            Api::ALL.len(),
            Method::ALL.len(),
            0,
            schema::STATUS_CLASSES.len(),
        ],
    ),
    // mode, kind, source
    ("mediatore.trips", &[2, 6, 3]),
    // kind
    ("mediatore.trip.containment", &[6]),
    // mode
    ("mediatore.trip.report.lag", &[2]),
    // result
    ("mediatore.trip.release", &[TripResult::ALL.len()]),
    // code
    ("mediatore.trip.reports.refused", &[TripRefusal::ALL.len()]),
    // signal, reason
    ("mediatore.telemetry.dropped", &[2, 2]),
    // no label (ADR-0099 decision 3)
    ("mediatore.lease.held", &[]),
    ("mediatore.lease.renewal.age", &[]),
    // control, mode (ADR-0100, amending ADR-0086)
    (
        "mediatore.posture",
        &[PostureControl::ALL.len(), PostureMode::ALL.len()],
    ),
];

/// The series count of every instrument, with `routes` route templates (one more for the
/// fallback's).
#[must_use]
pub fn series_count(routes: usize) -> usize {
    SERIES
        .iter()
        .map(|(_, domains)| {
            domains
                .iter()
                .map(|&d| if d == 0 { routes + 1 } else { d })
                .product::<usize>()
        })
        .sum()
}

// ---------- the watcher's Lease ----------

/// What the Lease gauges read at each collection (ADR-0099 decision 3): whether this replica
/// holds the watcher's Lease, and how long ago it was last renewed as this replica last read it.
pub type LeaseReading = std::sync::Arc<dyn Fn() -> (bool, std::time::Duration) + Send + Sync>;

/// The two Lease gauges, held so their callbacks live as long as the pipeline.
pub(crate) struct LeaseGauges {
    _held: ObservableGauge<u64>,
    _age: ObservableGauge<f64>,
}

impl crate::Telemetry {
    /// Export `mediatore.lease.held` (1 on the holder, 0 elsewhere) and
    /// `mediatore.lease.renewal.age` (seconds), read from `read` at each collection, with no
    /// label (ADR-0099 decision 3). Disabled, nothing is registered. A second call replaces
    /// the first.
    pub fn observe_lease(&self, read: LeaseReading) {
        let Some(inner) = self.inner() else { return };
        let meter = inner.meter_provider.meter("mediatore");
        let r = read.clone();
        let held = meter
            .u64_observable_gauge("mediatore.lease.held")
            .with_description("1 on the replica holding the watcher's Lease, 0 elsewhere")
            .with_callback(move |o| o.observe(u64::from(r().0), &[]))
            .build();
        let age = meter
            .f64_observable_gauge("mediatore.lease.renewal.age")
            .with_unit("s")
            .with_description("Seconds since the watcher's Lease was last renewed, as read")
            .with_callback(move |o| o.observe(read().1.as_secs_f64(), &[]))
            .build();
        if let Ok(mut slot) = inner.lease.lock() {
            *slot = Some(LeaseGauges {
                _held: held,
                _age: age,
            });
        }
    }
}

// ---------- posture ----------

impl crate::Telemetry {
    /// The `mediatore.posture` gauge (ADR-0100, amending ADR-0086): one point of value 1 per
    /// control in `posture`, labelled by the control and its mode, read at every collection.
    /// The posture is the configuration's, fixed for the life of the process. Disabled, it
    /// registers nothing.
    pub fn posture(&self, posture: &[(PostureControl, PostureMode)]) {
        let Some(inner) = self.inner() else { return };
        let points: Vec<[KeyValue; 2]> = posture
            .iter()
            .map(|(c, m)| {
                [
                    Attr::enumerated(Key::PostureControl, c.as_str()).into_key_value(),
                    Attr::enumerated(Key::PostureMode, m.as_str()).into_key_value(),
                ]
            })
            .collect();
        let _gauge = inner
            .meter
            .u64_observable_gauge("mediatore.posture")
            .with_description(
                "The mode each control runs in, from the configuration (ADR-0100); value 1",
            )
            .with_callback(move |o| {
                for labels in &points {
                    o.observe(1, labels);
                }
            })
            .build();
    }
}

// ---------- requests ----------

/// The span and the clock of one request, ended by [`Request::finish`]. Disabled, it is empty.
#[must_use]
pub struct Request {
    live: Option<LiveRequest>,
}

struct LiveRequest {
    cx: Context,
    started: Instant,
    labels: [KeyValue; 3],
    inner: std::sync::Arc<Inner>,
}

impl crate::Telemetry {
    /// Start the span of one request: a root, always (I-6: whatever trace context the caller
    /// sent is never read). `route` is a template from the routers' own list, a
    /// `&'static str`, so a request's path cannot become one.
    pub fn request(&self, api: Api, method: Method, route: &'static str) -> Request {
        let Some(inner) = self.inner() else {
            return Request { live: None };
        };
        let labels = [
            Attr::enumerated(Key::Api, api.as_str()).into_key_value(),
            Attr::method(method).into_key_value(),
            Attr::enumerated(Key::HttpRoute, route).into_key_value(),
        ];
        let builder = inner
            .tracer
            .span_builder("request")
            .with_kind(SpanKind::Server)
            .with_attributes(labels.to_vec());
        let span = inner.tracer.build_with_context(builder, &Context::new());
        Request {
            live: Some(LiveRequest {
                cx: Context::new().with_span(span),
                started: Instant::now(),
                labels,
                inner: inner.clone(),
            }),
        }
    }
}

impl Request {
    /// End the span with the answer's status class and record the duration.
    pub fn finish(self, status: u16) {
        let Some(live) = self.live else { return };
        let class = Attr::enumerated(Key::HttpStatusClass, status_class(status)).into_key_value();
        let span = live.cx.span();
        span.set_attribute(class.clone());
        if status >= 500 {
            span.set_status(Status::error(""));
        }
        span.end();
        let mut labels = live.labels.to_vec();
        labels.push(class);
        live.inner
            .instruments
            .request_duration
            .record(live.started.elapsed().as_secs_f64(), &labels);
    }
}

// ---------- trips (ADR-0069 decision 11) ----------

/// What a trip report came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripResult {
    /// This report ended the claim.
    Released,
    /// The claim was ended before, by a trip.
    AlreadyReleased,
    /// Recorded, nothing ended (`shadow`, a reported class, a claim already over).
    Recorded,
    /// The report was refused.
    Refused,
}

impl TripResult {
    /// All four.
    pub const ALL: [Self; 4] = [
        Self::Released,
        Self::AlreadyReleased,
        Self::Recorded,
        Self::Refused,
    ];

    /// As exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Released => "released",
            Self::AlreadyReleased => "already_released",
            Self::Recorded => "recorded",
            Self::Refused => "refused",
        }
    }
}

/// Why a trip report was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TripRefusal {
    /// `501`: tripwires are off.
    NotImplemented,
    /// `400 invalid_trip`.
    InvalidTrip,
    /// `403` and kin: not a registered node.
    NotANode,
    /// `429 too_many_trips`.
    TooMany,
    /// Anything else (a store failure).
    Other,
}

impl TripRefusal {
    /// All five.
    pub const ALL: [Self; 5] = [
        Self::NotImplemented,
        Self::InvalidTrip,
        Self::NotANode,
        Self::TooMany,
        Self::Other,
    ];

    /// As exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotImplemented => "not_implemented",
            Self::InvalidTrip => "invalid_trip",
            Self::NotANode => "not_a_node",
            Self::TooMany => "too_many_trips",
            Self::Other => "other",
        }
    }
}

/// The `mediatore.trip.report` span of one report (a fresh root, I-6), ended by
/// [`TripSpan::finish`] or [`TripSpan::refused`]. Disabled, it is empty and every method returns
/// at once.
#[must_use]
pub struct TripSpan {
    live: Option<LiveTrip>,
}

struct LiveTrip {
    cx: Context,
    inner: std::sync::Arc<Inner>,
    decided: bool,
}

/// A child span of a [`TripSpan`] (the record write, the release, the status write), ended
/// when dropped.
#[must_use]
pub struct TripChild {
    cx: Option<Context>,
}

impl Drop for TripChild {
    fn drop(&mut self) {
        if let Some(cx) = self.cx.take() {
            cx.span().end();
        }
    }
}

impl TripChild {
    /// Mark the step failed (no text: I-5).
    pub fn failed(&self) {
        if let Some(cx) = &self.cx {
            cx.span().set_status(Status::error(""));
        }
    }
}

/// The attributes of one event (ADR-0069 decision 11): kind, source, the port when the target
/// is one, the target and the trap only when the source is `drawn`, else the target's class.
fn event_attrs(event: &TripEvent) -> Vec<KeyValue> {
    let mut attrs = vec![
        Attr::enumerated(Key::TripKind, event.kind.as_str()).into_key_value(),
        Attr::enumerated(Key::TripSource, event.source.as_str()).into_key_value(),
    ];
    if let Some(TripTarget::Port(p)) = event.target {
        attrs.push(Attr::int(Key::TripPort, i64::from(p)).into_key_value());
    }
    if event.source == TripSource::Drawn {
        match &event.target {
            Some(TripTarget::Host(h) | TripTarget::Address(h)) => {
                attrs.extend(schema::drawn_target(h).map(Attr::into_key_value));
            }
            Some(TripTarget::Port(_)) | None => {}
        }
        if let Some(trap) = event.trap.as_deref() {
            attrs.extend(schema::trap_name(trap).map(Attr::into_key_value));
        }
    } else if let Some(class) = target_class(event) {
        attrs.push(Attr::enumerated(Key::TripTargetClass, class).into_key_value());
    }
    attrs
}

/// The class a workload's target is exported as, in place of the target.
fn target_class(event: &TripEvent) -> Option<&'static str> {
    match (event.class, event.kind) {
        (Some(class), _) => Some(TripClass::as_str(class)),
        (None, TripKind::Route) => Some("route_host"),
        _ => None,
    }
}

impl crate::Telemetry {
    /// Start the span of one trip report under `mode` (the report's, else the broker's).
    pub fn trip_report(&self, mode: Option<TripMode>) -> TripSpan {
        let Some(inner) = self.inner() else {
            return TripSpan { live: None };
        };
        let mut attrs = Vec::new();
        if let Some(mode) = mode {
            attrs.push(Attr::enumerated(Key::TripMode, mode.as_str()).into_key_value());
        }
        let builder = inner
            .tracer
            .span_builder("mediatore.trip.report")
            .with_kind(SpanKind::Server)
            .with_attributes(attrs);
        let span = inner.tracer.build_with_context(builder, &Context::new());
        TripSpan {
            live: Some(LiveTrip {
                cx: Context::new().with_span(span),
                inner: inner.clone(),
                decided: false,
            }),
        }
    }
}

impl TripSpan {
    /// The claim the report is about.
    pub fn claim(&self, uid: Uuid) {
        if let Some(live) = &self.live {
            live.cx
                .span()
                .set_attribute(Attr::claim_uid(uid).into_key_value());
        }
    }

    /// The subject of the claim, exported only with `include_subject` (I-13).
    pub fn subject(&self, subject: &str) {
        if let Some(live) = &self.live
            && live.inner.include_subject
            && let Some(attr) = Attr::subject(subject)
        {
            live.cx.span().set_attribute(attr.into_key_value());
        }
    }

    /// One accepted event, first seen: a span event `mediatore.trip` with its attributes and
    /// count, `mediatore.trips`, and the containment and lag histograms. The first event given
    /// also sets the span's own kind, source and target attributes unless
    /// [`TripSpan::decided_by`] did.
    pub fn event(&mut self, mode: TripMode, event: &TripEvent) {
        let Some(live) = &mut self.live else { return };
        let attrs = event_attrs(event);
        let mut with_count = attrs.clone();
        with_count.push(
            Attr::int(
                Key::TripCount,
                i64::try_from(event.count).unwrap_or(i64::MAX),
            )
            .into_key_value(),
        );
        live.cx.span().add_event("mediatore.trip", with_count);
        if !live.decided {
            live.cx.span().set_attributes(attrs);
            live.decided = true;
        }
        let mode_kv = Attr::enumerated(Key::TripMode, mode.as_str()).into_key_value();
        let kind_kv = Attr::enumerated(Key::TripKind, event.kind.as_str()).into_key_value();
        let source_kv = Attr::enumerated(Key::TripSource, event.source.as_str()).into_key_value();
        let inst = &live.inner.instruments;
        inst.trips
            .add(event.count, &[mode_kv.clone(), kind_kv.clone(), source_kv]);
        if let Some(ms) = event.containment_ms {
            inst.containment.record(f64::from(ms), &[kind_kv]);
        }
        let lag = Timestamp::now().duration_since(event.at).as_millis().max(0);
        #[allow(clippy::cast_precision_loss)] // a lag in ms, far below 2^53
        inst.report_lag.record(lag as f64, &[mode_kv]);
    }

    /// The event that decided the report's result: its kind, source and target become the
    /// span's own attributes.
    pub fn decided_by(&mut self, event: &TripEvent) {
        if let Some(live) = &mut self.live {
            live.cx.span().set_attributes(event_attrs(event));
            live.decided = true;
        }
    }

    /// A child span, `mediatore.trip.record`, `mediatore.trip.release` or
    /// `mediatore.trip.status`.
    pub fn child(&self, name: &'static str) -> TripChild {
        let Some(live) = &self.live else {
            return TripChild { cx: None };
        };
        let builder = live
            .inner
            .tracer
            .span_builder(name)
            .with_kind(SpanKind::Internal);
        let span = live.inner.tracer.build_with_context(builder, &live.cx);
        TripChild {
            cx: Some(Context::new().with_span(span)),
        }
    }

    /// The time from the record write to the release done, under the report's result.
    pub fn release_took(&self, started: Instant, result: TripResult) {
        if let Some(live) = &self.live {
            live.inner.instruments.release.record(
                started.elapsed().as_secs_f64() * 1000.0,
                &[Attr::enumerated(Key::TripResult, result.as_str()).into_key_value()],
            );
        }
    }

    /// End the span with its result; an error status when the release failed (no text).
    pub fn finish(self, result: TripResult, failed: bool) {
        let Some(live) = self.live else { return };
        let span = live.cx.span();
        span.set_attribute(Attr::enumerated(Key::TripResult, result.as_str()).into_key_value());
        if failed {
            span.set_status(Status::error(""));
        }
        span.end();
    }

    /// End the span as refused, and count the refusal by code.
    pub fn refused(self, code: TripRefusal) {
        let Some(live) = self.live else { return };
        let span = live.cx.span();
        span.set_attributes([
            Attr::enumerated(Key::TripResult, TripResult::Refused.as_str()).into_key_value(),
            Attr::enumerated(Key::TripRefusal, code.as_str()).into_key_value(),
        ]);
        span.end();
        live.inner.instruments.refused.add(
            1,
            &[Attr::enumerated(Key::TripRefusal, code.as_str()).into_key_value()],
        );
    }
}
