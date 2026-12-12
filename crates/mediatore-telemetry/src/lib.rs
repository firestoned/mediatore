// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! OpenTelemetry for the broker, under roadmap 15's invariants (ADR-0086).
//!
//! The only crate of the workspace that depends on `opentelemetry*`. Everything else holds a
//! [`Telemetry`] handle, whose disabled form ([`Telemetry::disabled`], the default) is one
//! `None`: no exporter, no thread, no task, and every method returns at once (I-11).
//!
//! Enabled ([`Telemetry::start`]), it exports traces and metrics over OTLP/HTTP with protobuf
//! bodies to `<endpoint>/v1/traces` and `<endpoint>/v1/metrics`, over mutual TLS with the
//! broker's SVID and the collector pinned by SPIFFE ID (I-9), off the request path behind a
//! bounded queue that drops and counts (I-10). Only the closed schema of [`schema`] leaves (I-3).
//! No propagator is installed and no trace context is read or sent (I-6, I-7).

pub mod export;
pub mod layer;
pub mod schema;
pub mod signals;

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use mediatore_tls::{MaterialSource, SpiffeId};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::{Protocol, WithExportConfig as _, WithHttpConfig as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{
    BatchConfigBuilder, BatchSpanProcessor, Sampler, SdkTracer, SdkTracerProvider, SpanExporter,
};

pub use layer::{AllowlistLayer, LayerSlot};
pub use schema::{Api, Method, PostureControl, PostureMode};
pub use signals::{
    LeaseReading, Request, TripChild, TripRefusal, TripResult, TripSpan, series_count,
};

use export::{
    Bounded, CountedMetrics, CountedSpans, Dropped, METRICS_PATH, SvidClient, TRACES_PATH,
};

/// Bounds of the settings, which `Config::parse` enforces and [`Settings::check`] checks again.
pub mod bounds {
    use std::ops::RangeInclusive;
    use std::time::Duration;

    /// Spans held at once before one is dropped.
    pub const QUEUE: RangeInclusive<usize> = 64..=65_536;
    /// Spans in one export.
    pub const BATCH: RangeInclusive<usize> = 16..=4_096;
    /// One export, retries included.
    pub const EXPORT_TIMEOUT: RangeInclusive<Duration> =
        Duration::from_secs(1)..=Duration::from_secs(30);
    /// Between two metric exports.
    pub const METRICS_INTERVAL: RangeInclusive<Duration> =
        Duration::from_secs(10)..=Duration::from_secs(3_600);
}

/// What the `telemetry` section of the broker's configuration says (ADR-0086 decision 6).
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// `https://host:port`, no path, no credentials, no query, no fragment.
    pub endpoint: String,
    /// The collector's SPIFFE ID, pinned.
    pub collector: SpiffeId,
    /// Head sampling at the root, 0 to 1.
    pub sampling_ratio: f64,
    /// Spans held at once.
    pub queue_size: usize,
    /// Spans per export.
    pub batch_size: usize,
    /// One export, retries included.
    pub export_timeout: Duration,
    /// Between metric exports.
    pub metrics_interval: Duration,
    /// Export the subject (`enduser.id`) where a signal knows it (I-13); `false` by default.
    pub include_subject: bool,
}

/// A refused setting or an exporter that could not be built.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// A setting outside what ADR-0086 decision 6 allows.
    #[error("telemetry: {0}")]
    Refused(&'static str),
    /// The OTLP exporter could not be built.
    #[error("telemetry: the exporter: {0}")]
    Build(String),
}

impl Settings {
    /// Check every setting; the broker does not start on an error (fail closed).
    pub fn check(&self) -> Result<(), TelemetryError> {
        check_endpoint(&self.endpoint)?;
        if !(0.0..=1.0).contains(&self.sampling_ratio) {
            return Err(TelemetryError::Refused("sampling_ratio is not 0 to 1"));
        }
        if !bounds::QUEUE.contains(&self.queue_size) {
            return Err(TelemetryError::Refused("queue_size is not 64 to 65536"));
        }
        if !bounds::BATCH.contains(&self.batch_size) || self.batch_size > self.queue_size {
            return Err(TelemetryError::Refused(
                "batch_size is not 16 to 4096, at most queue_size",
            ));
        }
        if !bounds::EXPORT_TIMEOUT.contains(&self.export_timeout) {
            return Err(TelemetryError::Refused(
                "export_timeout_secs is not 1 to 30",
            ));
        }
        if !bounds::METRICS_INTERVAL.contains(&self.metrics_interval) {
            return Err(TelemetryError::Refused(
                "metrics_interval_secs is not 10 to 3600",
            ));
        }
        Ok(())
    }

    fn urls(&self) -> [String; 2] {
        let base = self.endpoint.trim_end_matches('/');
        [
            format!("{base}{TRACES_PATH}"),
            format!("{base}{METRICS_PATH}"),
        ]
    }
}

/// An endpoint as decision 6 admits one: `https://` and an authority, nothing else.
///
/// # Errors
/// Anything else, named.
pub fn check_endpoint(endpoint: &str) -> Result<(), TelemetryError> {
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err(TelemetryError::Refused(
            "endpoint is not https:// (plaintext export is refused)",
        ));
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() {
        return Err(TelemetryError::Refused("endpoint has no host"));
    }
    if authority.contains(['@', '?', '#', '/', ' ', '\\']) {
        return Err(TelemetryError::Refused(
            "endpoint carries credentials, a path, a query or a fragment",
        ));
    }
    if endpoint.parse::<http::Uri>().is_err() {
        return Err(TelemetryError::Refused("endpoint is not a URI"));
    }
    Ok(())
}

/// The collector's SPIFFE ID as decision 5 admits one: in `trust_domain`, and none of the
/// identities the broker trusts for anything else.
///
/// # Errors
/// Anything else, named.
pub fn check_collector_id(id: &str, trust_domain: &str) -> Result<SpiffeId, TelemetryError> {
    let parsed = SpiffeId::new(id)
        .map_err(|_| TelemetryError::Refused("collector_spiffe_id is not a SPIFFE ID"))?;
    if parsed.trust_domain().to_string() != trust_domain {
        return Err(TelemetryError::Refused(
            "collector_spiffe_id is not in the broker's trust domain",
        ));
    }
    let path = parsed.path();
    let reserved = path.is_empty()
        || path == "/mediatore"
        || path == "/gateway"
        || path.starts_with("/gateway/")
        || path.starts_with("/banlieue/")
        || path.starts_with("/spire/");
    if reserved {
        return Err(TelemetryError::Refused(
            "collector_spiffe_id names an identity the broker trusts for something else",
        ));
    }
    Ok(parsed)
}

/// The handle. Cheap to clone; the disabled one is a `None`.
#[derive(Clone, Default)]
pub struct Telemetry(Option<Arc<Inner>>);

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Telemetry")
            .field(&if self.0.is_some() {
                "enabled"
            } else {
                "disabled"
            })
            .finish()
    }
}

pub(crate) struct Inner {
    pub(crate) tracer: SdkTracer,
    tracer_provider: SdkTracerProvider,
    meter_provider: SdkMeterProvider,
    pub(crate) include_subject: bool,
    pub(crate) instruments: signals::Instruments,
    /// The Lease gauges once registered (ADR-0099 decision 3), kept for the pipeline's life.
    pub(crate) lease: std::sync::Mutex<Option<signals::LeaseGauges>>,
    /// The meter, for the instruments registered after start (the posture gauge).
    pub(crate) meter: opentelemetry::metrics::Meter,
}

impl Telemetry {
    /// Off: no exporter, no thread, no task (I-11).
    #[must_use]
    pub const fn disabled() -> Self {
        Self(None)
    }

    /// Whether anything is exported.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn inner(&self) -> Option<&Arc<Inner>> {
        self.0.as_ref()
    }

    /// Export to the collector `settings` names, over mutual TLS with the SVID `source` supplies.
    /// Must be called on the broker's runtime: exports run there.
    ///
    /// # Errors
    /// A setting refused by [`Settings::check`], or an exporter that could not be built.
    pub fn start(
        settings: &Settings,
        source: &Arc<dyn MaterialSource>,
    ) -> Result<Self, TelemetryError> {
        settings.check()?;
        let [traces_url, metrics_url] = settings.urls();
        let client = || SvidClient {
            source: source.clone(),
            collector: settings.collector.clone(),
            allowed: settings.urls(),
            timeout: settings.export_timeout,
            runtime: tokio::runtime::Handle::current(),
        };
        let retry = opentelemetry_otlp::RetryPolicy::recommended();
        let spans = opentelemetry_otlp::SpanExporter::builder()
            .with_http()
            .with_http_client(client())
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(traces_url)
            .with_timeout(settings.export_timeout)
            .with_retry_policy(retry.clone())
            .build()
            .map_err(|e| TelemetryError::Build(e.to_string()))?;
        let metrics = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_http_client(client())
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(metrics_url)
            .with_timeout(settings.export_timeout)
            .with_retry_policy(retry)
            .build()
            .map_err(|e| TelemetryError::Build(e.to_string()))?;
        Ok(Self::with_exporters(settings, spans, metrics))
    }

    /// The same pipeline over any exporters: what [`Telemetry::start`] builds, and what the test
    /// kit's canary harness builds with in-memory ones.
    #[must_use]
    pub fn with_exporters<S, M>(settings: &Settings, spans: S, metrics: M) -> Self
    where
        S: SpanExporter + 'static,
        M: PushMetricExporter,
    {
        // The resource is ours alone: never OTEL_RESOURCE_ATTRIBUTES or OTEL_SERVICE_NAME.
        let resource = Resource::builder_empty()
            .with_attributes([
                opentelemetry::KeyValue::new("service.name", "mediatore"),
                opentelemetry::KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
            ])
            .build();
        let dropped = Dropped::default();
        let meter_provider = SdkMeterProvider::builder()
            .with_reader(
                PeriodicReader::builder(CountedMetrics {
                    inner: metrics,
                    dropped: dropped.clone(),
                })
                .with_interval(settings.metrics_interval)
                .build(),
            )
            .with_resource(resource.clone())
            .build();
        let meter = meter_provider.meter("mediatore");
        dropped.set(
            meter
                .u64_counter("mediatore.telemetry.dropped")
                .with_description(
                    "Signals dropped by the exporter: a full queue or a failed export",
                )
                .build(),
        );
        let in_flight = Arc::new(AtomicUsize::new(0));
        let batch = BatchSpanProcessor::builder(CountedSpans {
            inner: spans,
            in_flight: in_flight.clone(),
            dropped: dropped.clone(),
        })
        .with_batch_config(
            BatchConfigBuilder::default()
                .with_max_queue_size(settings.queue_size)
                .with_max_export_batch_size(settings.batch_size)
                .with_scheduled_delay(Duration::from_secs(5))
                .build(),
        )
        .build();
        let tracer_provider = SdkTracerProvider::builder()
            .with_span_processor(Bounded {
                inner: batch,
                in_flight,
                cap: settings.queue_size,
                dropped,
            })
            // Parent-based ratio at the root; every root here is ours (I-6), so the ratio is the
            // operator's alone and no request can force itself into the sample.
            .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
                settings.sampling_ratio,
            ))))
            .with_resource(resource)
            .build();
        let tracer = tracer_provider.tracer("mediatore");
        Self(Some(Arc::new(Inner {
            tracer,
            tracer_provider,
            instruments: signals::Instruments::new(&meter),
            meter,
            meter_provider,
            include_subject: settings.include_subject,
            lease: std::sync::Mutex::new(None),
        })))
    }

    /// Export what is queued now (spans and a metric collection), waiting for it. Blocks the
    /// calling thread: for tests and the broker's shutdown, never for a handler.
    pub fn flush(&self) {
        if let Some(inner) = &self.0 {
            let _ = inner.tracer_provider.force_flush();
            let _ = inner.meter_provider.force_flush();
        }
    }

    /// Flush and stop both pipelines. Blocks the calling thread.
    pub fn shutdown(&self) {
        if let Some(inner) = &self.0 {
            let _ = inner.tracer_provider.shutdown();
            let _ = inner.meter_provider.shutdown();
        }
    }
}
