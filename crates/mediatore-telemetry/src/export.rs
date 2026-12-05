// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The export path (ADR-0086 decisions 3, 4 and 10): the HTTP client the OTLP exporter is
//! handed, the bound in front of the batch span processor, and the counting of what is dropped.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, header};
use mediatore_tls::{MaterialSource, SpiffeId};
use opentelemetry::Context;
use opentelemetry::metrics::Counter;
use opentelemetry_http::{HttpClient, HttpError};
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::metrics::Temporality;
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::trace::{Span, SpanData, SpanExporter, SpanProcessor};

use crate::schema::{Attr, Key};

/// The one content type the client sends: OTLP's protobuf encoding.
pub(crate) const PROTOBUF: &str = "application/x-protobuf";
/// The most of a collector's answer the client reads.
pub(crate) const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// The OTLP paths, appended to the configured endpoint.
pub(crate) const TRACES_PATH: &str = "/v1/traces";
/// See [`TRACES_PATH`].
pub(crate) const METRICS_PATH: &str = "/v1/metrics";

/// Why the client refused a request before sending it.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Not one of the two URLs the configuration names.
    #[error("not the configured collector URL")]
    Url,
    /// Not `POST`.
    #[error("not POST")]
    Method,
    /// Not OTLP's protobuf encoding.
    #[error("not application/x-protobuf")]
    ContentType,
}

/// The parts of a request the client sends: the URL (one of the two allowed), the body and the
/// two headers it keeps. Every other header is dropped here.
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) url: String,
    pub(crate) content_encoding: Option<http::HeaderValue>,
    pub(crate) body: Bytes,
}

/// Check a request the OTLP exporter built against what decision 4 allows.
pub(crate) fn check(allowed: &[String; 2], request: Request<Bytes>) -> Result<Checked, Refused> {
    let (parts, body) = request.into_parts();
    if parts.method != http::Method::POST {
        return Err(Refused::Method);
    }
    let url = parts.uri.to_string();
    if !allowed.contains(&url) {
        return Err(Refused::Url);
    }
    let protobuf = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes() == PROTOBUF.as_bytes());
    if !protobuf {
        return Err(Refused::ContentType);
    }
    Ok(Checked {
        url,
        content_encoding: parts.headers.get(header::CONTENT_ENCODING).cloned(),
        body,
    })
}

/// The HTTP client of the OTLP exporter: `reqwest` on the broker's SVID, the collector pinned.
pub(crate) struct SvidClient {
    pub(crate) source: Arc<dyn MaterialSource>,
    pub(crate) collector: SpiffeId,
    pub(crate) allowed: [String; 2],
    pub(crate) timeout: Duration,
    /// The broker's runtime: the SDK's processors call from threads of their own.
    pub(crate) runtime: tokio::runtime::Handle,
}

impl std::fmt::Debug for SvidClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvidClient")
            .field("collector", &self.collector.to_string())
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl HttpClient for SvidClient {
    async fn send_bytes(&self, request: Request<Bytes>) -> Result<Response<Bytes>, HttpError> {
        let checked = check(&self.allowed, request)?;
        let tls = mediatore_tls::client_config(self.source.current()?.as_ref(), &self.collector)?;
        let timeout = self.timeout;
        let send = async move {
            let client = reqwest::Client::builder()
                .tls_backend_preconfigured(tls)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(timeout)
                .build()?;
            let mut req = client
                .post(&checked.url)
                .header(header::CONTENT_TYPE, PROTOBUF);
            if let Some(enc) = checked.content_encoding {
                req = req.header(header::CONTENT_ENCODING, enc);
            }
            let mut resp = req.body(checked.body).send().await?;
            let status = resp.status();
            let mut body = Vec::new();
            while let Some(chunk) = resp.chunk().await? {
                let room = MAX_ANSWER_BYTES.saturating_sub(body.len());
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if body.len() >= MAX_ANSWER_BYTES {
                    break;
                }
            }
            let answer = Response::builder()
                .status(status.as_u16())
                .body(Bytes::from(body))?;
            Ok::<_, HttpError>(answer)
        };
        self.runtime.spawn(send).await?
    }
}

/// The dropped-signal counter's two signals.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Signal {
    Traces,
    Metrics,
}

impl Signal {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Metrics => "metrics",
        }
    }
}

/// The dropped-signal counter's two reasons.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Reason {
    QueueFull,
    ExportFailed,
}

impl Reason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::ExportFailed => "export_failed",
        }
    }
}

/// `mediatore.telemetry.dropped`, filled in once the meter exists.
#[derive(Debug, Clone, Default)]
pub(crate) struct Dropped(Arc<std::sync::OnceLock<Counter<u64>>>);

impl Dropped {
    pub(crate) fn set(&self, counter: Counter<u64>) {
        let _ = self.0.set(counter);
    }

    pub(crate) fn add(&self, n: u64, signal: Signal, reason: Reason) {
        if let Some(c) = self.0.get() {
            c.add(
                n,
                &[
                    Attr::enumerated(Key::TelemetrySignal, signal.as_str()).into_key_value(),
                    Attr::enumerated(Key::TelemetryReason, reason.as_str()).into_key_value(),
                ],
            );
        }
    }
}

/// A bound in front of a span processor: a span finished while `cap` are already on their way
/// is dropped and counted, never waited on (I-10). The count goes down as the exporter
/// ([`CountedSpans`]) finishes with each batch, so the inner processor's own queue, of the same
/// size, never fills without this bound seeing it first.
#[derive(Debug)]
pub(crate) struct Bounded<P> {
    pub(crate) inner: P,
    pub(crate) in_flight: Arc<AtomicUsize>,
    pub(crate) cap: usize,
    pub(crate) dropped: Dropped,
}

impl<P: SpanProcessor> SpanProcessor for Bounded<P> {
    fn on_start(&self, span: &mut Span, cx: &Context) {
        self.inner.on_start(span, cx);
    }

    fn on_end(&self, span: SpanData) {
        if self.in_flight.fetch_add(1, Ordering::AcqRel) >= self.cap {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            self.dropped.add(1, Signal::Traces, Reason::QueueFull);
            return;
        }
        self.inner.on_end(span);
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }
}

/// A span exporter that gives [`Bounded`] its room back and counts a failed batch.
#[derive(Debug)]
pub(crate) struct CountedSpans<E> {
    pub(crate) inner: E,
    pub(crate) in_flight: Arc<AtomicUsize>,
    pub(crate) dropped: Dropped,
}

impl<E: SpanExporter> SpanExporter for CountedSpans<E> {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        let n = batch.len();
        let result = self.inner.export(batch).await;
        self.in_flight.fetch_sub(n, Ordering::AcqRel);
        if result.is_err() {
            self.dropped
                .add(n as u64, Signal::Traces, Reason::ExportFailed);
        }
        result
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }
}

/// A metric exporter that counts a failed export.
#[derive(Debug)]
pub(crate) struct CountedMetrics<E> {
    pub(crate) inner: E,
    pub(crate) dropped: Dropped,
}

impl<E: PushMetricExporter> PushMetricExporter for CountedMetrics<E> {
    async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
        let result = self.inner.export(metrics).await;
        if result.is_err() {
            self.dropped.add(1, Signal::Metrics, Reason::ExportFailed);
        }
        result
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> [String; 2] {
        [
            "https://collector.home.example:4318/v1/traces".to_owned(),
            "https://collector.home.example:4318/v1/metrics".to_owned(),
        ]
    }

    fn req(uri: &str, ct: &str) -> Request<Bytes> {
        Request::post(uri)
            .header(header::CONTENT_TYPE, ct)
            .header(header::AUTHORIZATION, "Bearer canary-bearer")
            .header("x-api-key", "canary-key")
            .header(
                "traceparent",
                "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
            )
            .body(Bytes::from_static(b"\x0a\x00"))
            .unwrap()
    }

    #[test]
    fn only_the_two_configured_urls_in_protobuf_by_post_are_sent() {
        let ok = check(
            &allowed(),
            req("https://collector.home.example:4318/v1/traces", PROTOBUF),
        )
        .expect("the traces URL");
        assert_eq!(ok.url, "https://collector.home.example:4318/v1/traces");
        assert!(
            check(
                &allowed(),
                req("https://collector.home.example:4318/v1/metrics", PROTOBUF)
            )
            .is_ok()
        );
        for uri in [
            "http://collector.home.example:4318/v1/traces",
            "https://collector.home.example:4318/v1/logs",
            "https://elsewhere.example:4318/v1/traces",
            "https://collector.home.example:4318/v1/traces?x=1",
        ] {
            assert_eq!(
                check(&allowed(), req(uri, PROTOBUF)).unwrap_err(),
                Refused::Url,
                "{uri}"
            );
        }
        assert_eq!(
            check(
                &allowed(),
                req(
                    "https://collector.home.example:4318/v1/traces",
                    "application/json"
                )
            )
            .unwrap_err(),
            Refused::ContentType
        );
        let get = Request::get("https://collector.home.example:4318/v1/traces")
            .header(header::CONTENT_TYPE, PROTOBUF)
            .body(Bytes::new())
            .unwrap();
        assert_eq!(check(&allowed(), get).unwrap_err(), Refused::Method);
    }

    #[test]
    fn no_header_but_the_encoding_survives_the_check() {
        // ADR-0086 decision 4: OTEL_EXPORTER_OTLP_HEADERS (a bearer, an API key) and any trace
        // header the SDK might add are dropped; only the content type, which the client sets
        // itself, and the content encoding go out.
        let mut r = req("https://collector.home.example:4318/v1/traces", PROTOBUF);
        r.headers_mut().insert(
            header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        let ok = check(&allowed(), r).unwrap();
        assert_eq!(ok.content_encoding.as_ref().unwrap(), "gzip");
        let printed = format!("{ok:?}");
        assert!(!printed.contains("canary"), "{printed}");
        assert!(!printed.contains("traceparent"), "{printed}");
    }
}
