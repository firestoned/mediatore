// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The allowlist layer for `tracing` (ADR-0086 decision 8, roadmap 15 I-1, I-3, I-5).
//!
//! It sits beside the `fmt` layer, which it never changes. Until a tracer is installed in its
//! [`LayerSlot`] every callback returns at its first check. Once one is, a `tracing` span becomes
//! an OpenTelemetry span named by its callsite, carrying only the fields [`Key::of_field`] maps
//! and whose value passes that key's grammar; an event in such a span becomes a span event with
//! the callsite's name and the same allowlisted fields, never its message. Nothing is read from
//! OpenTelemetry's thread-local context: a span's parent is the enclosing `tracing` span's, or
//! none.

use std::fmt;
use std::sync::{Arc, OnceLock};

use opentelemetry::trace::{SpanKind, TraceContextExt as _, Tracer as _};
use opentelemetry::{Context, KeyValue};
use opentelemetry_sdk::trace::SdkTracer;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context as LayerContext;
use tracing_subscriber::registry::LookupSpan;

use crate::schema::Key;

/// What the layer exports with, once installed.
#[derive(Debug)]
pub(crate) struct Installed {
    pub(crate) tracer: SdkTracer,
    pub(crate) include_subject: bool,
}

/// Where the broker installs the layer's tracer once it has read its configuration (the
/// subscriber is built before). Empty, the layer does nothing.
#[derive(Debug, Clone, Default)]
pub struct LayerSlot(Arc<OnceLock<Installed>>);

impl LayerSlot {
    /// Install `telemetry`'s tracer. A disabled handle installs nothing; a second install is
    /// ignored (the broker installs once).
    pub fn install(&self, telemetry: &crate::Telemetry) {
        if let Some(inner) = telemetry.inner() {
            let _ = self.0.set(Installed {
                tracer: inner.tracer.clone(),
                include_subject: inner.include_subject,
            });
        }
    }

    fn get(&self) -> Option<&Installed> {
        self.0.get()
    }
}

/// The layer. Build it with [`AllowlistLayer::new`] and keep the [`LayerSlot`].
#[derive(Debug, Clone)]
pub struct AllowlistLayer {
    slot: LayerSlot,
}

impl AllowlistLayer {
    /// A layer and the slot its tracer will be installed in.
    #[must_use]
    pub fn new() -> (Self, LayerSlot) {
        let slot = LayerSlot::default();
        (Self { slot: slot.clone() }, slot)
    }
}

/// The OpenTelemetry context of a `tracing` span the layer exported, in the span's extensions.
struct Exported(Context);

/// Collects the allowlisted fields of a span or an event.
struct Allow {
    include_subject: bool,
    attrs: Vec<KeyValue>,
}

impl Allow {
    fn new(include_subject: bool) -> Self {
        Self {
            include_subject,
            attrs: Vec::new(),
        }
    }

    fn take(&mut self, field: &Field, value: &str) {
        if let Some(attr) =
            Key::of_field(field.name()).and_then(|k| k.checked(value, self.include_subject))
        {
            self.attrs.push(attr.into_key_value());
        }
    }
}

impl Visit for Allow {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.take(field, value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        // Formatted only when the field is one the schema maps: everything else, `message`
        // among it, is never even rendered for export.
        if Key::of_field(field.name()).is_some() {
            self.take(field, &format!("{value:?}"));
        }
    }
}

impl<S> Layer<S> for AllowlistLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: LayerContext<'_, S>) {
        let Some(installed) = self.slot.get() else {
            return;
        };
        let Some(span) = ctx.span(id) else { return };
        let parent = span
            .parent()
            .and_then(|p| p.extensions().get::<Exported>().map(|e| e.0.clone()))
            .unwrap_or_default();
        let mut allow = Allow::new(installed.include_subject);
        attrs.record(&mut allow);
        let builder = installed
            .tracer
            .span_builder(attrs.metadata().name())
            .with_kind(SpanKind::Internal)
            .with_attributes(allow.attrs);
        let otel = installed.tracer.build_with_context(builder, &parent);
        span.extensions_mut()
            .insert(Exported(Context::new().with_span(otel)));
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: LayerContext<'_, S>) {
        let Some(installed) = self.slot.get() else {
            return;
        };
        let Some(span) = ctx.span(id) else { return };
        let ext = span.extensions();
        let Some(exported) = ext.get::<Exported>() else {
            return;
        };
        let mut allow = Allow::new(installed.include_subject);
        values.record(&mut allow);
        exported.0.span().set_attributes(allow.attrs);
    }

    fn on_event(&self, event: &Event<'_>, ctx: LayerContext<'_, S>) {
        let Some(installed) = self.slot.get() else {
            return;
        };
        let Some(span) = ctx.event_span(event) else {
            return;
        };
        let ext = span.extensions();
        let Some(exported) = ext.get::<Exported>() else {
            return;
        };
        let mut allow = Allow::new(installed.include_subject);
        event.record(&mut allow);
        exported
            .0
            .span()
            .add_event(event.metadata().name(), allow.attrs);
    }

    fn on_close(&self, id: Id, ctx: LayerContext<'_, S>) {
        if self.slot.get().is_none() {
            return;
        }
        let Some(span) = ctx.span(&id) else { return };
        if let Some(exported) = span.extensions_mut().remove::<Exported>() {
            exported.0.span().end();
        }
    }
}
