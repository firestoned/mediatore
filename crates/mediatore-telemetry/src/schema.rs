// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The closed attribute schema (ADR-0086 decision 7, roadmap 15 I-3, I-4, I-13).
//!
//! Every attribute that leaves the process has a key from [`Key`] and a value of one of the
//! types below. A value is built by a constructor that takes one of our own enums (as a
//! `&'static str`, which a request's bytes cannot become), an integer, a parsed UUID, or a string
//! whose grammar the constructor checks and refuses otherwise. There is no constructor from free
//! text: a host, a path, a header, an upstream's error, a token or a bait value has no way in.

use opentelemetry::KeyValue;
use uuid::Uuid;

/// Every attribute key the process may export. Nothing else is ever exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    /// A claim's UID: the join key across components (roadmap 15, correlation by claim UID).
    ClaimUid,
    /// A SPIFFE ID of one of the shapes the broker issues or trusts.
    SpiffeId,
    /// A Kubernetes namespace (a DNS label).
    Namespace,
    /// Which API served a request: `user` or `sandbox`.
    Api,
    /// The request's method, from a closed set.
    HttpMethod,
    /// The matched route's template, from the routers' fixed list; never a path.
    HttpRoute,
    /// The answer's status class (`2xx` ... `5xx`).
    HttpStatusClass,
    /// The person behind a claim; exported only with `include_subject` (I-13).
    Subject,
    /// ADR-0069 decision 11: `shadow` or `enforce`.
    TripMode,
    /// ADR-0069 decision 11: the event's kind.
    TripKind,
    /// ADR-0069 decision 11: `drawn`, `workload` or `peer`.
    TripSource,
    /// ADR-0069 decision 11: `released`, `already_released`, `recorded` or `refused`.
    TripResult,
    /// ADR-0069 decision 11: the port, when the target is one.
    TripPort,
    /// ADR-0069 decision 11: a drawn target (the guest's value), never a workload's.
    TripTarget,
    /// ADR-0069 decision 11: a drawn trap's name.
    TripTrap,
    /// ADR-0069 decision 11: the class of a workload's target, in place of the target.
    TripTargetClass,
    /// ADR-0069 decision 11: an event's count.
    TripCount,
    /// Why a trip report was refused, from a closed set.
    TripRefusal,
    /// The exporter's own counter: `traces` or `metrics`.
    TelemetrySignal,
    /// The exporter's own counter: `queue_full` or `export_failed`.
    TelemetryReason,
    /// ADR-0100, amending this ADR: which control a `mediatore.posture` point is about.
    PostureControl,
    /// ADR-0100, amending this ADR: the mode that control runs in.
    PostureMode,
}

impl Key {
    /// Every key, for the tests that hold the schema closed.
    pub const ALL: [Self; 22] = [
        Self::ClaimUid,
        Self::SpiffeId,
        Self::Namespace,
        Self::Api,
        Self::HttpMethod,
        Self::HttpRoute,
        Self::HttpStatusClass,
        Self::Subject,
        Self::TripMode,
        Self::TripKind,
        Self::TripSource,
        Self::TripResult,
        Self::TripPort,
        Self::TripTarget,
        Self::TripTrap,
        Self::TripTargetClass,
        Self::TripCount,
        Self::TripRefusal,
        Self::TelemetrySignal,
        Self::TelemetryReason,
        Self::PostureControl,
        Self::PostureMode,
    ];

    /// The exported name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ClaimUid => "mediatore.claim.uid",
            Self::SpiffeId => "mediatore.spiffe_id",
            Self::Namespace => "k8s.namespace.name",
            Self::Api => "mediatore.api",
            Self::HttpMethod => "http.request.method",
            Self::HttpRoute => "http.route",
            Self::HttpStatusClass => "http.response.status_class",
            Self::Subject => "enduser.id",
            Self::TripMode => "mediatore.trip.mode",
            Self::TripKind => "mediatore.trip.kind",
            Self::TripSource => "mediatore.trip.source",
            Self::TripResult => "mediatore.trip.result",
            Self::TripPort => "mediatore.trip.port",
            Self::TripTarget => "mediatore.trip.target",
            Self::TripTrap => "mediatore.trip.trap",
            Self::TripTargetClass => "mediatore.trip.target_class",
            Self::TripCount => "mediatore.trip.count",
            Self::TripRefusal => "mediatore.trip.refusal",
            Self::TelemetrySignal => "mediatore.telemetry.signal",
            Self::TelemetryReason => "mediatore.telemetry.reason",
            Self::PostureControl => "mediatore.posture.control",
            Self::PostureMode => "mediatore.posture.mode",
        }
    }

    /// The key a `tracing` field of this name maps to in the allowlist layer, if any
    /// (ADR-0086 decision 8). Only fields whose value can be checked against a grammar that
    /// admits no free text are mapped; every other field, `message` among them, is dropped.
    #[must_use]
    pub fn of_field(field: &str) -> Option<Self> {
        match field {
            "claim_uid" => Some(Self::ClaimUid),
            "spiffe_id" => Some(Self::SpiffeId),
            "namespace" => Some(Self::Namespace),
            "method" => Some(Self::HttpMethod),
            "subject" => Some(Self::Subject),
            _ => None,
        }
    }

    /// A `tracing` field's value as this key's attribute, or `None` when it fails the key's
    /// grammar (and is then dropped). The subject passes only when `include_subject`.
    #[must_use]
    pub fn checked(self, value: &str, include_subject: bool) -> Option<Attr> {
        match self {
            Self::ClaimUid => Uuid::try_parse(value)
                .ok()
                .filter(|u| u.hyphenated().to_string() == value)
                .map(Attr::claim_uid),
            Self::SpiffeId => Attr::spiffe_id(value),
            Self::Namespace => Attr::namespace(value),
            Self::HttpMethod => Method::of(value).map(Attr::method),
            Self::Subject if include_subject => Attr::subject(value),
            _ => None,
        }
    }
}

/// An exported attribute: a key of the schema and a value of its type.
#[derive(Debug, Clone, PartialEq)]
pub struct Attr {
    key: Key,
    value: AttrValue,
}

/// The value types the schema admits.
#[derive(Debug, Clone, PartialEq)]
enum AttrValue {
    /// One of our own enums.
    Static(&'static str),
    /// An integer.
    Int(i64),
    /// A string whose grammar a constructor checked.
    Checked(String),
}

/// The HTTP methods a request span names; anything else is `_OTHER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
    /// `HEAD`.
    Head,
    /// `OPTIONS`.
    Options,
    /// Any other.
    Other,
}

impl Method {
    /// Every method.
    pub const ALL: [Self; 8] = [
        Self::Get,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
        Self::Head,
        Self::Options,
        Self::Other,
    ];

    /// The method's name as exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Other => "_OTHER",
        }
    }

    /// The method of `http`'s type.
    #[must_use]
    pub fn of_http(m: &http::Method) -> Self {
        Self::of(m.as_str()).unwrap_or(Self::Other)
    }

    /// The method named exactly `s`, if it is one of the seven.
    #[must_use]
    pub fn of(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|m| *m != Self::Other && m.as_str() == s)
    }
}

/// The API a request was served by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    /// The user API (TB-1).
    User,
    /// The sandbox API (TB-6).
    Sandbox,
}

impl Api {
    /// Both.
    pub const ALL: [Self; 2] = [Self::User, Self::Sandbox];

    /// As exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Sandbox => "sandbox",
        }
    }
}

/// A control whose mode the `mediatore.posture` gauge reports (ADR-0100, amending ADR-0086).
/// Closed: a control the broker gains is a new variant, and the series count moves with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PostureControl {
    /// `policy.egress` (ADR-0030).
    PolicyEgress,
    /// `policy.audiences` (ADR-0053).
    PolicyAudiences,
    /// `policy.follow` (ADR-0061).
    PolicyFollow,
    /// `policy.signatures` (ADR-0085).
    PolicySignatures,
    /// `policy.traps` (ADR-0069).
    Traps,
    /// Every audience's `traps_body` (ADR-0069).
    TrapsBody,
    /// The key exchange of the issuers and audiences of the file (roadmap 19).
    KeyExchange,
    /// The gateway authorizers' compartment (ADR-0053, ADR-0103):
    /// `accept_shared_gateway_authorizer`.
    GatewayCompartment,
    /// Every issuer's group gate, `allow_any_authenticated` (ADR-0046).
    GroupGate,
    /// The peer identity read from the mTLS certificate, not a header (`dev_mode`, ADR-0007).
    PeerIdentity,
}

impl PostureControl {
    /// Every control.
    pub const ALL: [Self; 10] = [
        Self::PolicyEgress,
        Self::PolicyAudiences,
        Self::PolicyFollow,
        Self::PolicySignatures,
        Self::Traps,
        Self::TrapsBody,
        Self::KeyExchange,
        Self::GatewayCompartment,
        Self::GroupGate,
        Self::PeerIdentity,
    ];

    /// As exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyEgress => "policy_egress",
            Self::PolicyAudiences => "policy_audiences",
            Self::PolicyFollow => "policy_follow",
            Self::PolicySignatures => "policy_signatures",
            Self::Traps => "traps",
            Self::TrapsBody => "traps_body",
            Self::KeyExchange => "key_exchange",
            Self::GatewayCompartment => "gateway_compartment",
            Self::GroupGate => "group_gate",
            Self::PeerIdentity => "peer_identity",
        }
    }
}

/// The mode of a [`PostureControl`] (ADR-0100, amending ADR-0086). Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PostureMode {
    /// Not in force.
    Off,
    /// Recorded, not acted on.
    Shadow,
    /// Acted on.
    Enforce,
    /// Post-quantum and classical together: both signatures required, or the hybrid key
    /// exchange offered first with a classical fallback.
    Hybrid,
}

impl PostureMode {
    /// Every mode.
    pub const ALL: [Self; 4] = [Self::Off, Self::Shadow, Self::Enforce, Self::Hybrid];

    /// As exported.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
            Self::Hybrid => "hybrid",
        }
    }
}

/// A status code's class.
#[must_use]
pub const fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}

/// Every status class [`status_class`] returns.
pub const STATUS_CLASSES: [&str; 5] = ["1xx", "2xx", "3xx", "4xx", "5xx"];

/// The longest subject exported under `include_subject`.
const MAX_SUBJECT_BYTES: usize = 256;

impl Attr {
    /// A claim's UID.
    #[must_use]
    pub fn claim_uid(uid: Uuid) -> Self {
        Self::checked_string(Key::ClaimUid, uid.hyphenated().to_string())
    }

    /// A SPIFFE ID, only if it has one of the shapes the broker issues or trusts:
    /// `spiffe://<td>/mediatore`, `/gateway`, `/gateway/authorizer`,
    /// `/banlieue/node/<64 hex>`, `/banlieue/claim/<uuid>` or `/spire/agent/<attestor>/<id>`
    /// with an identifier of hex or of `[a-z0-9._-]`. A trust domain of `[a-z0-9.-]` alone.
    #[must_use]
    pub fn spiffe_id(id: &str) -> Option<Self> {
        let rest = id.strip_prefix("spiffe://")?;
        let (td, path) = rest.split_once('/')?;
        let td_ok = !td.is_empty()
            && td.len() <= 255
            && td
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
        if !td_ok {
            return None;
        }
        let segments: Vec<&str> = path.split('/').collect();
        let shaped = match segments.as_slice() {
            ["mediatore" | "gateway"] | ["gateway", "authorizer"] => true,
            ["banlieue", "node", hash] => hash.len() == 64 && is_lower_hex(hash),
            ["banlieue", "claim", uid] => {
                Uuid::try_parse(uid).is_ok_and(|u| u.hyphenated().to_string() == *uid)
            }
            ["spire", "agent", attestor, rest @ ..] => {
                ident(attestor, 32) && !rest.is_empty() && rest.iter().all(|s| ident(s, 128))
            }
            _ => false,
        };
        shaped.then(|| Self::checked_string(Key::SpiffeId, id.to_owned()))
    }

    /// A Kubernetes namespace: an RFC 1123 label.
    #[must_use]
    pub fn namespace(ns: &str) -> Option<Self> {
        let ok = !ns.is_empty()
            && ns.len() <= 63
            && ns
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !ns.starts_with('-')
            && !ns.ends_with('-');
        ok.then(|| Self::checked_string(Key::Namespace, ns.to_owned()))
    }

    /// The request's method.
    #[must_use]
    pub fn method(m: Method) -> Self {
        Self::enumerated(Key::HttpMethod, m.as_str())
    }

    /// The person behind a claim, printable ASCII without spaces, at most 256 bytes. The
    /// caller decides whether `include_subject` allows it.
    #[must_use]
    pub fn subject(s: &str) -> Option<Self> {
        let ok = !s.is_empty()
            && s.len() <= MAX_SUBJECT_BYTES
            && s.bytes().all(|b| b.is_ascii_graphic());
        ok.then(|| Self::checked_string(Key::Subject, s.to_owned()))
    }

    /// One of our own enums under `key`. Only a `&'static str` is accepted, which nothing a
    /// request carries can become.
    #[must_use]
    pub const fn enumerated(key: Key, value: &'static str) -> Self {
        Self {
            key,
            value: AttrValue::Static(value),
        }
    }

    /// An integer under `key`.
    #[must_use]
    pub const fn int(key: Key, value: i64) -> Self {
        Self {
            key,
            value: AttrValue::Int(value),
        }
    }

    /// A string whose grammar the caller in this crate checked.
    pub(crate) const fn checked_string(key: Key, value: String) -> Self {
        Self {
            key,
            value: AttrValue::Checked(value),
        }
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> Key {
        self.key
    }

    /// As OpenTelemetry's type.
    #[must_use]
    pub fn into_key_value(self) -> KeyValue {
        let key = self.key.name();
        match self.value {
            AttrValue::Static(s) => KeyValue::new(key, s),
            AttrValue::Int(i) => KeyValue::new(key, i),
            AttrValue::Checked(s) => KeyValue::new(key, s),
        }
    }
}

/// `[a-z0-9._-]`, 1 to `max` bytes.
fn ident(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
        })
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A trap's name, as [`mediatore_proto::trip::TripReport::validate`] admits one: 1 to 63 of
/// `a-z`, `0-9`, `.` and `-`. Checked again here, so this crate never relies on the caller.
pub(crate) fn trap_name(s: &str) -> Option<Attr> {
    let ok = !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    ok.then(|| Attr::checked_string(Key::TripTrap, s.to_owned()))
}

/// A drawn target, host or address, in the grammar the report's validation checked: lower-case
/// letters, digits, `.`, `-`, `:` and `[` `]`, 1 to 253 bytes.
pub(crate) fn drawn_target(s: &str) -> Option<Attr> {
    let ok = !s.is_empty()
        && s.len() <= 253
        && s.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
        });
    ok.then(|| Attr::checked_string(Key::TripTarget, s.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_key_of_the_schema_names_a_secret() {
        // Roadmap 15 I-3: the schema has no key a credential would be filed under.
        let forbidden = [
            "token",
            "secret",
            "password",
            "key",
            "auth",
            "cookie",
            "refresh",
            "assertion",
        ];
        for key in Key::ALL {
            let name = key.name().to_ascii_lowercase();
            for word in forbidden {
                assert!(!name.contains(word), "{name} contains {word}");
            }
        }
    }

    #[test]
    fn every_key_has_a_name_of_its_own() {
        let mut names: Vec<_> = Key::ALL.iter().map(|k| k.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Key::ALL.len());
    }

    #[test]
    fn only_checkable_fields_are_mapped_and_message_never_is() {
        for field in [
            "message",
            "error",
            "target",
            "host",
            "path",
            "uri",
            "authorization",
            "token",
            "audience",
            "route",
            "body",
            "id",
            "uid",
            "trap",
        ] {
            assert_eq!(Key::of_field(field), None, "{field}");
        }
        assert_eq!(Key::of_field("claim_uid"), Some(Key::ClaimUid));
    }

    #[test]
    fn free_text_fails_every_grammar() {
        // Roadmap 15 I-4: a host, a path, a header, a bait-shaped value, an error text.
        let free = [
            "api.example.com",
            "/v1/claims/abc?x=1",
            "Bearer eyJhbGciOi.x.y",
            "AKIAIOSFODNN7EXAMPLE",
            "xoxb-1234-5678-abcdefghijkl",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
            "connection refused (os error 111)",
            "spiffe://sandbox.test/banlieue/claim/AKIAIOSFODNN7EXAMPLE",
            "spiffe://sandbox.test/whatever",
            "",
        ];
        for value in free {
            for key in [Key::ClaimUid, Key::SpiffeId, Key::HttpMethod] {
                assert_eq!(key.checked(value, true), None, "{key:?} took {value:?}");
            }
        }
        assert_eq!(Key::Namespace.checked("Bearer x", true), None);
        assert_eq!(Key::Namespace.checked("a.b", true), None);
        assert_eq!(Key::Subject.checked("has space", true), None);
    }

    #[test]
    fn the_shapes_the_broker_trusts_pass() {
        let uid = "0b7f7d3e-34d1-4f6a-9d2b-3c1b2a0e9f11";
        for (case, id) in [
            "spiffe://sandbox.test/mediatore".to_owned(),
            "spiffe://sandbox.test/gateway".to_owned(),
            "spiffe://sandbox.test/gateway/authorizer".to_owned(),
            format!("spiffe://sandbox.test/banlieue/claim/{uid}"),
            format!("spiffe://sandbox.test/banlieue/node/{}", "ab".repeat(32)),
            format!("spiffe://sandbox.test/spire/agent/tpm/{}", "c0".repeat(32)),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(Attr::spiffe_id(&id).is_some(), "case {case}");
        }
        assert!(Key::ClaimUid.checked(uid, false).is_some());
        assert!(
            Key::ClaimUid.checked(&uid.to_uppercase(), false).is_none(),
            "only the form we print"
        );
        assert!(Key::Namespace.checked("team-a", false).is_some());
    }

    #[test]
    fn the_subject_is_exported_only_when_included() {
        // Roadmap 15 I-13.
        assert_eq!(Key::Subject.checked("octocat", false), None);
        assert!(Key::Subject.checked("octocat", true).is_some());
    }

    /// ADR-0100, amending ADR-0086 decisions 7 and 11: the posture gauge's two labels are keys
    /// of the schema, and their values are the closed enums' names alone. A variant added to
    /// either enum fails the match below until the series count and this test are revisited.
    #[test]
    fn the_posture_labels_are_two_keys_of_the_schema_over_closed_enums() {
        fn controls(c: PostureControl) -> usize {
            match c {
                PostureControl::PolicyEgress
                | PostureControl::PolicyAudiences
                | PostureControl::PolicyFollow
                | PostureControl::PolicySignatures
                | PostureControl::Traps
                | PostureControl::TrapsBody
                | PostureControl::KeyExchange
                | PostureControl::GatewayCompartment
                | PostureControl::GroupGate
                | PostureControl::PeerIdentity => 10,
            }
        }
        fn modes(m: PostureMode) -> usize {
            match m {
                PostureMode::Off
                | PostureMode::Shadow
                | PostureMode::Enforce
                | PostureMode::Hybrid => 4,
            }
        }
        assert_eq!(controls(PostureControl::Traps), PostureControl::ALL.len());
        assert_eq!(modes(PostureMode::Off), PostureMode::ALL.len());
        assert!(Key::ALL.contains(&Key::PostureControl) && Key::ALL.contains(&Key::PostureMode));
        let mut names: Vec<_> = PostureControl::ALL.iter().map(|c| c.as_str()).collect();
        names.extend(PostureMode::ALL.iter().map(|m| m.as_str()));
        for n in &names {
            assert!(
                n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{n}"
            );
        }
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "every value names one thing");
        // Neither label is a field the allowlist layer maps: a `tracing` field can never
        // become one.
        assert_eq!(Key::of_field("control"), None);
        assert_eq!(Key::of_field("mode"), None);
    }

    #[test]
    fn methods_are_a_closed_set() {
        assert_eq!(Method::of("GET"), Some(Method::Get));
        assert_eq!(Method::of("_OTHER"), None);
        assert_eq!(Method::of("BREW"), None);
        assert_eq!(
            Method::of_http(&http::Method::from_bytes(b"BREW").unwrap()),
            Method::Other
        );
    }

    #[test]
    fn a_trap_name_and_a_drawn_target_keep_their_grammar() {
        assert!(trap_name("aws-credentials").is_some());
        assert!(trap_name("AKIAIOSFODNN7EXAMPLE").is_none());
        assert!(trap_name(&"a".repeat(64)).is_none());
        assert!(drawn_target("db.internal.home.example").is_some());
        assert!(drawn_target("169.254.169.254:80").is_some());
        assert!(drawn_target("Bearer x").is_none());
        assert!(drawn_target("/etc/passwd").is_none());
    }
}
