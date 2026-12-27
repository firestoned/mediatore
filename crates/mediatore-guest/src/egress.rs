// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore egress-proxy`: the jail's only way out (ADR-0025).
//!
//! One process per claim, started by the guest outside the jail as a user of its own, the
//! claim's `sp-` user, which the claim entry selects and the workload's uid is not (ADR-0110;
//! as the sandbox user on a node whose guest predates it), and not dumpable. A
//! reverse proxy on loopback: the workload calls `http://127.0.0.1:<port>/<host>[:<port>]/<path>`
//! with the phantom token in `Authorization`, the proxy finds the route the host names (one
//! of the claim's audiences and its `egress` endpoint, or a direct egress entry of its
//! policy bundle, from `GET /v1/me`), checks the method and path against the route's
//! rules, swaps the phantom for a token for the route's audience (fetched over the claim
//! SVID at `POST /v1/token`, cached until shortly before its expiry), or drops it on a route
//! that carries no credential (ADR-0025 decision 8), and forwards over TLS 1.3 to the
//! Mozilla roots, or to the CA the route carries for an upstream on a private PKI
//! (`audiences[].ca_file`). The token is in this process's memory and nowhere else; the
//! workload holds a phantom that is useless anywhere but here. In an
//! environment with egress gateways (ADR-0028) the upstream is not dialled directly: the
//! proxy opens a tunnel through one of them as the claim, `CONNECT host:port` over mutual
//! TLS with the claim SVID, and the upstream TLS runs inside it ([`crate::forward`], the
//! forwarder of ADR-0028 decision 3, a dialer in this process by ADR-0027 decision 8).
//!
//! A route the gateway places the credential for (`credential: gateway`, ADR-0040 decision 7) takes
//! a different path: the proxy never asks for a token and holds none. After the same checks (the
//! rules, a foreign credential is `401`) it strips the phantom and sends the request in origin
//! form, `Host` the audience's authority, over the claim's mutual TLS to a gateway's inject port,
//! where the gateway terminates the audience's TLS and places the credential; the body and the
//! response are streamed. A gateway's own refusal ([`GATEWAY_REFUSAL_HEADER`]) is `502
//! gateway_refused`, none reachable `502 gateway_unreachable`; a route with nowhere to be sent
//! refuses the proxy at start, so it is never tunnelled or given a token instead.
//!
//! Refusals: `405` for a `TRACE` or a `CONNECT`, `404` for a host outside the routes, `400` for
//! a path that is not canonical (a `.` or `..` segment, an empty one, a backslash, an encoded
//! dot, slash or backslash: the rules match the path as sent), `403` for a request outside the
//! audience's rules, `401` for an `Authorization` that is not the phantom (the workload has no credential
//! of its own this layer carries) and for any header of [`CREDENTIAL_HEADERS`] that no route
//! owns, `502` when the token or the upstream cannot be had. A
//! request with no `Authorization` is forwarded bare; `502` with `gateway_refused` when the
//! gateway answered the tunnel with the environment's no (the authorizer's code is logged),
//! `gateway_unreachable` when no gateway carried it. Nothing but the audience, the host,
//! the method, the path, the gateway and the status is logged.
//!
//! With `--trap-socket` the proxy is armed (ADR-0069): the guest hands it the claim's drawn
//! decoy routes and bait values over a unix socket, and every request is checked before any
//! upstream is opened. A host that is a decoy route, or bait in the path, the query or any
//! header, is `403 trap` and a trip told to the guest; a host that is no route is the same `404`
//! as ever and a `denied` event; a request body on a route that is not marked `traps_body: skip`
//! is streamed through the matcher ([`crate::trapmatch::ScanBody`]), which never forwards a
//! complete bait value. Under `shadow` every use is told to the guest and everything is
//! forwarded as it came. After a trip under `enforce` every request is `403 trap`. Without the
//! socket nothing of this exists and the proxy is what it was. The query is in no log line, and
//! a request a trap matched logs no path (decision 12).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use jiff::{SignedDuration, Timestamp};
use mediatore_proto::tls::UpstreamTls;
use mediatore_proto::trip::{
    ClassAction, GuestToProxy, ProxyToGuest, ProxyTraps, ProxyTrip, TRAP_FRAME_MAX, TrapsBody,
    TripClass, TripKind, TripMode,
};
use mediatore_proto::{Credential, Endpoint, Route, Secret, TokenRequest, TokenResponse};
use rustls::pki_types::ServerName;
use tokio::io::AsyncBufReadExt as _;
use tokio::net::TcpListener;

use crate::client::SandboxClient;
use crate::forward::{DialError, Dialer, Forwarder};
use crate::trapmatch::{
    Encoding, Hit, HitSink, Matcher, ScanBody, TRAP_EXPANSION, TRAP_UNDECODABLE, encoding_of,
};

/// The proxy's loopback port unless the guest is told otherwise.
pub const DEFAULT_PORT: u16 = 3128;
/// The jail's environment variable naming the proxy's base URL.
pub const PROXY_URL_ENV: &str = "MEDIATORE_EGRESS_PROXY";
/// The jail's environment variable carrying the phantom token (decision 3).
pub const PHANTOM_ENV: &str = "MEDIATORE_TOKEN";
/// The one line the proxy prints on standard output once it listens; the guest waits for it.
pub const READY_LINE: &str = "ready";
/// The response header with which a gateway marks its own refusal of a gateway-placed request
/// (the authorizer's `403`, ADR-0028 decision 4 and ADR-0040 decision 4) as opposed to the
/// upstream's answer, which crosses unchanged: the value is the authorizer's code. A response
/// that carries it is `502 gateway_refused` to the workload; anything else is relayed as it came.
pub const GATEWAY_REFUSAL_HEADER: &str = "x-mediatore-refusal";
/// A cached token is replaced this long before its `expires_at`.
const REFRESH_MARGIN_SECS: i64 = 30;
/// The longest one token fetch from the broker may take. The fetch holds its audience's slot
/// ([`TokenCache`]), so without a bound a request that never answers (a connection through the
/// control relay left half open by a broker restart) would hold every later request for that
/// audience behind it for the rest of the claim, and none of them would reach the broker, a
/// gateway or a log. Bounded, the request fails closed (`502 token_unavailable`) and the next
/// one asks again. Well above a broker's answer (milliseconds) and the relay's own connect
/// timeout (5 s, `image/gateway/envoy/relay.yaml.in`).
const TOKEN_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// File names under the sandbox's `egress/` directory.
const ROUTES_FILE: &str = "routes.json";
const GATEWAYS_FILE: &str = "gateways.json";
const PHANTOM_FILE: &str = "phantom";

/// Arguments of the `egress-proxy` role.
#[derive(Debug, clap::Args)]
pub struct EgressArgs {
    /// Loopback address and port to listen on
    #[arg(long, default_value_t = SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)))]
    pub listen: SocketAddr,
    /// mediatore sandbox-facing base URL
    #[arg(long, env = "MEDIATORE_URL")]
    pub mediatore_url: String,
    /// SPIRE Workload API socket
    #[arg(
        long,
        env = "SPIFFE_ENDPOINT_SOCKET",
        default_value = "/run/spire/sockets/agent.sock"
    )]
    pub workload_api_socket: String,
    /// The claim's routes, JSON as `GET /v1/me` returned them
    #[arg(long)]
    pub routes: PathBuf,
    /// The environment's egress gateways, JSON as `GET /v1/me` returned them (ADR-0028);
    /// an empty list dials the upstreams directly
    #[arg(long)]
    pub gateways: PathBuf,
    /// The file holding the phantom token the jail was given
    #[arg(long)]
    pub phantom_file: PathBuf,
    /// A PEM of CA certificates trusted beside the Mozilla roots for an upstream that has
    /// no CA of its own: a policy bundle's direct egress, on the operator's private PKI
    /// (`MEDIATORE_EGRESS_CA` on the guest)
    #[arg(long, value_name = "PEM")]
    pub upstream_ca: Option<PathBuf>,
    /// The lowest TLS version offered to such an upstream: `1.3` (the default) or `1.2`, for
    /// an upstream that has no 1.3 (`MEDIATORE_EGRESS_MIN_TLS` on the guest)
    #[arg(long, default_value_t = UpstreamTls::Tls13)]
    pub upstream_min_tls: UpstreamTls,
    /// A second loopback listener for the guest's image pull (ADR-0043 decision 3): root's puller reaches the one
    /// registry named by `--pull-host` through it, as a gateway-placed route and nothing else. A port no jail rule
    /// lists, so the sandbox cannot reach it.
    #[arg(long, requires = "pull_host")]
    pub pull_listen: Option<SocketAddr>,
    /// The registry the pull listener serves, as an image reference names it (`host`, or `host:port` when the port is
    /// not 443).
    #[arg(long, requires = "pull_listen")]
    pub pull_host: Option<String>,
    /// The guest's trap socket (ADR-0069 decision 7): the proxy connects, is handed the claim's drawn traps, and
    /// reports ready only once its matcher is built. Absent, the proxy holds no trap and is what it was.
    #[arg(long, value_name = "PATH")]
    pub trap_socket: Option<PathBuf>,
    /// The most connections from the jail served at once (ADR-0117 decision 4); the next waits in
    /// the kernel's backlog until one ends. The guest passes the cap it puts in the claim's table.
    #[arg(
        long,
        default_value_t = DEFAULT_MAX_CONNECTIONS,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub max_connections: u32,
}

/// The proxy's accept cap when none is passed (ADR-0117 decision 4): the guest's default for the
/// claim's table, so a proxy started by hand is capped the same.
pub const DEFAULT_MAX_CONNECTIONS: u32 = crate::net::DEFAULT_MAX_CONNECTIONS;

/// The trust the guest hands the proxy for upstreams that carry no CA of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamArgs {
    /// A PEM of CA certificates trusted beside the Mozilla roots.
    pub ca: Option<PathBuf>,
    /// The lowest TLS version offered.
    pub min_tls: UpstreamTls,
}

/// The phantom token (decision 3): 256 random bits as hex, handed to the jail, swapped by
/// the proxy. Prints redacted; useless anywhere but at this proxy during this claim.
#[derive(Clone, PartialEq, Eq)]
pub struct Phantom(String);

impl Phantom {
    /// A fresh phantom from the provider's random source.
    ///
    /// # Errors
    /// When the random source fails, which the guest treats as fatal for the claim.
    pub fn generate() -> anyhow::Result<Self> {
        let mut bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("the random source failed"))?;
        Ok(Self(mediatore_proto::hex::encode(bytes)))
    }

    /// From its stored text (the file the guest wrote), trimmed; refuses an empty one.
    ///
    /// # Errors
    /// When `text` is empty after trimming.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let t = text.trim();
        anyhow::ensure!(!t.is_empty(), "the phantom token is empty");
        Ok(Self(t.to_owned()))
    }

    /// The value, for the jail's environment and the file.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether `authorization` is exactly `Bearer <this phantom>`, compared in constant time.
    fn is_bearer(&self, authorization: &[u8]) -> bool {
        let Some(token) = authorization.strip_prefix(b"Bearer ") else {
            return false;
        };
        aws_lc_rs::constant_time::verify_slices_are_equal(token, self.0.as_bytes()).is_ok()
    }

    /// Whether `value`, found in `header`, presents this phantom: `Bearer <phantom>` in
    /// `Authorization`, the bare phantom in a header a route names for its credential
    /// (ADR-0032 decision 3). Constant time either way.
    fn presented_in(&self, header: &HeaderName, value: &[u8]) -> bool {
        if *header == header::AUTHORIZATION {
            self.is_bearer(value)
        } else {
            aws_lc_rs::constant_time::verify_slices_are_equal(value, self.0.as_bytes()).is_ok()
        }
    }
}

impl std::fmt::Debug for Phantom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Phantom([redacted])")
    }
}

/// The claim's routes, indexed by the endpoint a request names.
#[derive(Debug, Clone)]
pub struct Routes {
    by_endpoint: BTreeMap<Endpoint, Route>,
    by_host: BTreeMap<String, Vec<Endpoint>>,
    /// The request headers the proxy owns on every route (ADR-0032 decision 3):
    /// `Authorization`, and every header a route names for its credential. A value in one
    /// of them is the phantom or a refusal, and none of them crosses the proxy as sent.
    owned: Vec<HeaderName>,
}

impl Routes {
    /// Index `routes`; an endpoint on two routes is refused (the host must choose one
    /// token, decision 4; the broker checks the same at its config).
    ///
    /// # Errors
    /// On a duplicate endpoint.
    pub fn new(routes: Vec<Route>) -> anyhow::Result<Self> {
        let mut by_endpoint = BTreeMap::new();
        let mut by_host: BTreeMap<String, Vec<Endpoint>> = BTreeMap::new();
        let mut owned = vec![header::AUTHORIZATION];
        for r in routes {
            let e = r.endpoint.clone();
            anyhow::ensure!(
                !r.injects() || r.audience.is_some(),
                "route {e} injects a token but names no audience; the proxy cannot choose one"
            );
            if r.placed_at_gateway() {
                // The gateway places the credential, so the proxy must know where to send the
                // request and for whom; a route that cannot be sent anywhere refuses the
                // proxy (the claim does not start) rather than falling back to a tunnel or
                // to asking for a token, which would put the credential where this
                // placement exists to keep it from.
                anyhow::ensure!(
                    r.audience.is_some(),
                    "route {e} is placed at the gateway but names no audience; the gateway cannot choose a credential (ADR-0040 decision 7)"
                );
                anyhow::ensure!(
                    r.inject_port.is_some_and(|p| p != 0),
                    "route {e} is placed at the gateway but carries no inject_port: there is nowhere to send it, and it is never tunnelled or given a token in its place (ADR-0040 decision 7)"
                );
            }
            if let Some(h) = &r.credential_header {
                let name = HeaderName::from_bytes(h.as_bytes()).map_err(|_| {
                    anyhow::anyhow!("route {e}: credential_header {h:?} is not a header name")
                })?;
                if !owned.contains(&name) {
                    owned.push(name);
                }
            }
            if let Some(other) = by_endpoint.insert(e.clone(), r) {
                anyhow::bail!(
                    "endpoint {e} is on two routes ({} and {}); the proxy cannot choose a credential",
                    other.audience_label(),
                    by_endpoint[&e].audience_label()
                );
            }
            by_host.entry(e.host.clone()).or_default().push(e);
        }
        Ok(Self {
            by_endpoint,
            by_host,
            owned,
        })
    }

    /// The headers the proxy owns on every route (ADR-0032 decision 3).
    #[must_use]
    pub fn owned_headers(&self) -> &[HeaderName] {
        &self.owned
    }

    /// The first route the gateway places the credential for, if any (ADR-0040).
    #[must_use]
    pub fn first_gateway_placed(&self) -> Option<&Route> {
        self.by_endpoint.values().find(|r| r.placed_at_gateway())
    }

    /// How many routes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_endpoint.len()
    }

    /// No routes: the proxy forwards nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_endpoint.is_empty()
    }

    /// The route for the first path segment of a request: `host:port` exactly, or `host`
    /// alone when that host is on one route only (decision 2).
    fn resolve(&self, segment: &str) -> Option<&Route> {
        if let Ok(e) = segment.parse::<Endpoint>()
            && let Some(r) = self.by_endpoint.get(&e)
        {
            return Some(r);
        }
        let host = segment
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(segment);
        match self.by_host.get(host).map(Vec::as_slice) {
            Some([one]) => self.by_endpoint.get(one),
            _ => None,
        }
    }
}

/// The inject ports of the claim's gateway-placed routes (ADR-0040 decision 7), sorted and
/// without repeats: what the sandbox uid's table must name at each gateway, and nothing
/// when the claim has no such route.
#[must_use]
pub fn inject_ports(routes: &[Route]) -> std::collections::BTreeSet<u16> {
    routes
        .iter()
        .filter(|r| r.placed_at_gateway())
        .filter_map(|r| r.inject_port)
        .collect()
}

/// Why a request is not forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The status the workload gets.
    pub status: StatusCode,
    /// The stable code in the JSON body.
    pub code: &'static str,
}

impl Refusal {
    const fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }
}

/// What goes upstream when a request is admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward<'a> {
    /// The route the host segment named.
    pub route: &'a Route,
    /// The path and query the upstream gets: everything after the host segment.
    pub path_and_query: String,
    /// Whether the phantom was presented and the route injects (decision 8): a token for
    /// the route's audience goes in. On a route without a credential the phantom is
    /// dropped and the request leaves bare.
    pub inject: bool,
}

/// Decide a request from its method, its path and query, and its `Authorization` header
/// (decisions 2 to 4 and 8). Pure, so the whole policy is unit-tested without a socket.
/// The shape every caller had before ADR-0032; [`judge_headers`] reads the whole header
/// map, so a phantom in a route's named header counts too.
///
/// # Errors
/// The refusal the workload gets.
pub fn judge<'a>(
    routes: &'a Routes,
    phantom: &Phantom,
    method: &Method,
    path_and_query: &str,
    authorization: Option<&[u8]>,
) -> Result<Forward<'a>, Refusal> {
    let mut headers = http::HeaderMap::new();
    if let Some(v) = authorization {
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(v)
                .map_err(|_| Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"))?,
        );
    }
    judge_headers(routes, phantom, method, path_and_query, &headers)
}

/// [`judge`] over the request's headers: every header the proxy owns (`Authorization` and
/// each route's `credential_header`, ADR-0032 decision 3) is read on every route; a value
/// that is not the phantom is `401`, the phantom in any of them is the phantom presented.
/// A header of [`CREDENTIAL_HEADERS`] that no route owns is `401` as well, whatever its
/// value, on every kind of route.
///
/// Two refusals come before any route is consulted and hold on every kind of route: a
/// `TRACE` or a `CONNECT` is `405` (this proxy forwards requests, it opens no tunnel for the
/// workload, and an upstream that echoes a request would hand the placed credential back),
/// and a path that is not in its one canonical spelling
/// ([`mediatore_proto::path_is_canonical`]) is `400`, since the rules are globs over the
/// path as sent and the path is forwarded as sent. The query is not part of that check.
///
/// # Errors
/// The refusal the workload gets.
pub fn judge_headers<'a>(
    routes: &'a Routes,
    phantom: &Phantom,
    method: &Method,
    path_and_query: &str,
    headers: &http::HeaderMap,
) -> Result<Forward<'a>, Refusal> {
    if method == Method::TRACE || method == Method::CONNECT {
        return Err(Refusal::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ));
    }
    let rest = path_and_query
        .strip_prefix('/')
        .ok_or(Refusal::new(StatusCode::BAD_REQUEST, "bad_request"))?;
    let (segment, tail) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if segment.is_empty() {
        return Err(Refusal::new(StatusCode::NOT_FOUND, "no_route"));
    }
    let route = routes
        .resolve(segment)
        .ok_or(Refusal::new(StatusCode::NOT_FOUND, "no_route"))?;
    let path_and_query = if tail.starts_with('/') {
        tail.to_owned()
    } else {
        format!("/{tail}")
    };
    let path = path_and_query.split('?').next().unwrap_or("/");
    if !mediatore_proto::path_is_canonical(path) {
        return Err(Refusal::new(StatusCode::BAD_REQUEST, "bad_request"));
    }
    if !route.admits(method.as_str(), path) {
        return Err(Refusal::new(StatusCode::FORBIDDEN, "outside_rules"));
    }
    let mut presented = false;
    for owned in routes.owned_headers() {
        for v in headers.get_all(owned) {
            if phantom.presented_in(owned, v.as_bytes()) {
                presented = true;
            } else {
                return Err(Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"));
            }
        }
    }
    if carries_unowned_credential(headers, routes.owned_headers(), phantom) {
        return Err(Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"));
    }
    let inject = presented && route.injects();
    Ok(Forward {
        route,
        path_and_query,
        inject,
    })
}

/// Request headers that carry a credential on widely used APIs, beside the ones the proxy
/// owns (`Authorization` and each route's `credential_header`, [`Routes::owned_headers`]).
/// The workload has no credential of its own this layer carries (ADR-0025 decision 3): with
/// one of these it could act on an allowed host as some other account, which is a way to
/// move data to an account the policy never named. A request that carries any of them is
/// `401 unknown_credential` on every kind of route (token, `credential: none`, gateway-placed)
/// and nothing is forwarded.
///
/// Refused, not stripped: that is what an `Authorization` that is not the phantom gets, and
/// a refusal tells the workload's author that the credential was not used, where a silent
/// strip would send the request bare and leave an upstream `401` or an anonymous answer to
/// be explained.
///
/// A header a route names as its `credential_header` is not judged here: the proxy owns it
/// on every route, so [`judge_headers`] has already accepted the phantom in it and refused
/// anything else (ADR-0032 decision 3).
///
/// This list is a floor, not a claim of completeness: an upstream may read a credential
/// from a header of any name, and from the query string or the body, which this proxy does
/// not parse (a credential in the query is out of scope here; a route's rules and the
/// upstream's own authorization are what bound it). Names are lower-case, as
/// [`HeaderName`] holds every name it parses, so the match is case-insensitive on the wire;
/// [`HeaderName::from_static`] refuses an upper-case name at compile time.
pub const CREDENTIAL_HEADERS: [HeaderName; 14] = [
    header::COOKIE,
    header::PROXY_AUTHORIZATION,
    HeaderName::from_static("x-api-key"),
    HeaderName::from_static("api-key"),
    HeaderName::from_static("apikey"),
    HeaderName::from_static("x-auth-token"),
    HeaderName::from_static("x-access-token"),
    HeaderName::from_static("x-goog-api-key"),
    HeaderName::from_static("private-token"),
    HeaderName::from_static("job-token"),
    HeaderName::from_static("deploy-token"),
    HeaderName::from_static("x-amz-security-token"),
    HeaderName::from_static("x-vault-token"),
    HeaderName::from_static("ocp-apim-subscription-key"),
];

/// Whether `headers` carry a credential of the workload's own in one of
/// [`CREDENTIAL_HEADERS`] that is not among `owned`, the headers the proxy owns and has
/// judged by their value. The phantom there is not the workload's own: a client that sends
/// its one key in two headers (an SDK given `MEDIATORE_TOKEN` as its API key) is let through,
/// and [`rewrite`] drops the header, so the phantom never leaves the VM.
fn carries_unowned_credential(
    headers: &http::HeaderMap,
    owned: &[HeaderName],
    phantom: &Phantom,
) -> bool {
    CREDENTIAL_HEADERS
        .iter()
        .filter(|denied| !owned.contains(denied))
        .any(|denied| {
            headers
                .get_all(denied)
                .iter()
                .any(|v| !phantom.presented_in(denied, v.as_bytes()))
        })
}

/// Headers that belong to one hop and never cross the proxy, either way.
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

/// Drop from a request's `headers` what belongs to the hop from the workload: the fixed
/// [`HOP_BY_HOP`] list, and every header the request's own `Connection` names (RFC 9110
/// section 7.6.1). Without the second part a workload could mark a header as hop-by-hop
/// that this proxy forwards and the upstream, or something in front of it, drops or keeps
/// by a different reading. `close` and `keep-alive` in `Connection` name no header that
/// outlives this: `Connection` itself goes either way, and the connection to the upstream
/// is this proxy's own.
fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .filter_map(|option| HeaderName::from_bytes(option.trim_ascii()).ok())
        .collect();
    for h in &named {
        headers.remove(h);
    }
    for h in HOP_BY_HOP {
        headers.remove(&h);
    }
}

/// Where tokens come from: the broker over the claim SVID in production, a fake in tests.
#[async_trait::async_trait]
pub trait TokenSource: Send + Sync {
    /// One token for `audience`.
    async fn token(&self, audience: &str) -> anyhow::Result<TokenResponse>;
}

/// The broker, over the claim SVID: `POST /v1/token`.
pub struct BrokerTokens {
    client: SandboxClient,
}

#[async_trait::async_trait]
impl TokenSource for BrokerTokens {
    async fn token(&self, audience: &str) -> anyhow::Result<TokenResponse> {
        let resp = self
            .client
            .send(
                reqwest::Method::POST,
                "/v1/token",
                Some(&TokenRequest {
                    audience: audience.to_owned(),
                }),
            )
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!(
                "mediatore refused a token for {audience}: {} {}",
                resp.status(),
                resp.text().await.unwrap_or_default()
            );
        }
        Ok(resp.json().await?)
    }
}

/// A credential as the proxy places it (ADR-0032 decision 2): the header, its value, and
/// the headers that travel beside it. For a minted token, `Authorization: Bearer <token>`.
#[derive(Clone)]
struct Placement {
    header: HeaderName,
    value: HeaderValue,
    extra: Vec<(HeaderName, HeaderValue)>,
}

impl Placement {
    /// From the broker's answer; a header name or value the wire cannot carry is an error,
    /// and the request is refused rather than forwarded without the credential.
    fn from_response(resp: &TokenResponse) -> anyhow::Result<Self> {
        let (header, value) = match resp.header.as_deref() {
            None | Some("authorization") => (
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {}", resp.access_token)),
            ),
            Some(name) => (
                HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    anyhow::anyhow!("credential header {name:?} is not a header name")
                })?,
                HeaderValue::from_str(&resp.access_token),
            ),
        };
        let value = value.map_err(|_| anyhow::anyhow!("the credential is not a header value"))?;
        let mut extra = Vec::with_capacity(resp.extra_headers.len());
        for h in &resp.extra_headers {
            extra.push((
                HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| {
                    anyhow::anyhow!("extra header {:?} is not a header name", h.name)
                })?,
                HeaderValue::from_str(&h.value).map_err(|_| {
                    anyhow::anyhow!(
                        "extra header {:?} has a value the wire cannot carry",
                        h.name
                    )
                })?,
            ));
        }
        Ok(Self {
            header,
            value,
            extra,
        })
    }
}

/// One audience's credential and its expiry, behind the lock that makes its fetch single flight.
type TokenSlot = Arc<tokio::sync::Mutex<Option<(Placement, Timestamp)>>>;

/// Credentials by audience, replaced [`REFRESH_MARGIN_SECS`] before they expire. One
/// fetch at a time per audience: two requests arriving together for the same audience do not
/// both spend the claim's rate limit, and a request for an audience whose credential is fresh
/// does not wait behind another audience's fetch. The audiences are the ones the claim's
/// routes name ([`Proxy::handle`] takes the audience from the route, never from the request),
/// so there are no more slots than routes. A fetch is bounded ([`TOKEN_FETCH_TIMEOUT`]): one
/// that does not answer in time fails its request and frees the slot for the next.
struct TokenCache {
    slots: std::sync::Mutex<HashMap<String, TokenSlot>>,
    /// How long one fetch may hold its slot ([`TOKEN_FETCH_TIMEOUT`]).
    fetch_timeout: std::time::Duration,
}

impl Default for TokenCache {
    fn default() -> Self {
        Self::with_fetch_timeout(TOKEN_FETCH_TIMEOUT)
    }
}

impl TokenCache {
    /// A cache whose fetches are bounded by `fetch_timeout`.
    fn with_fetch_timeout(fetch_timeout: std::time::Duration) -> Self {
        Self {
            slots: std::sync::Mutex::default(),
            fetch_timeout,
        }
    }

    /// The slot for `audience`, made on first use. The map's lock is held for the lookup and
    /// nothing else, never across an await.
    fn slot(&self, audience: &str) -> TokenSlot {
        // A panic under this lock leaves the map as it was: a slot is inserted whole or not at all.
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get(audience) {
            return slot.clone();
        }
        slots.entry(audience.to_owned()).or_default().clone()
    }

    async fn placement(
        &self,
        source: &dyn TokenSource,
        audience: &str,
    ) -> anyhow::Result<Placement> {
        let slot = self.slot(audience);
        let mut held = slot.lock().await;
        if let Some((placed, expires_at)) = held.as_ref()
            && expires_at.duration_since(Timestamp::now())
                > SignedDuration::from_secs(REFRESH_MARGIN_SECS)
        {
            return Ok(placed.clone());
        }
        // Bounded: the slot is held across this await (single flight), so a fetch that never
        // answers must not hold the audience for the rest of the claim (TOKEN_FETCH_TIMEOUT).
        let fresh = tokio::time::timeout(self.fetch_timeout, source.token(audience))
            .await
            .map_err(|_| {
                anyhow::anyhow!("the broker did not answer within {:?}", self.fetch_timeout)
            })??;
        tracing::info!(audience, expires_at = %fresh.expires_at, header = fresh.header.as_deref().unwrap_or("authorization"), "token fetched for the proxy");
        let placed = Placement::from_response(&fresh)?;
        *held = Some((placed.clone(), fresh.expires_at));
        Ok(placed)
    }
}

/// The proxy: the claim's routes, its phantom, where tokens come from, how an upstream is
/// reached (directly, or through the environment's gateways as the claim) and how it is
/// trusted, per route.
pub struct Proxy {
    routes: Routes,
    phantom: Phantom,
    tokens: Arc<dyn TokenSource>,
    cache: TokenCache,
    dialer: Dialer,
    /// The trust for a route without a CA of its own.
    tls: Arc<rustls::ClientConfig>,
    /// Per endpoint, the trust for a route that carries a CA (`Route::ca_pem`): exactly that
    /// CA and nothing else (decision 7); keyed by the endpoint since a route without a
    /// credential may carry one too and names no audience (decision 8). Also every route set
    /// `key_exchange: hybrid-only` (roadmap 19, register row K-2): its CA or the default
    /// trust, offering X25519MLKEM768 alone.
    tls_by_endpoint: HashMap<Endpoint, Arc<rustls::ClientConfig>>,
    /// The claim's traps (ADR-0069), when the guest armed the proxy; `None` under `off`.
    traps: Option<Arc<Traps>>,
    /// The anonymous tokens a registry with no credential has asked for (ADR-0082), per claim.
    anon: AnonPulls,
}

type Body = BoxBody<Bytes, hyper::Error>;

/// What a request body's error is to a client connection of hyper's.
type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// `tls` with HTTP/1.1 as the one application protocol.
fn http1_only(mut tls: rustls::ClientConfig) -> Arc<rustls::ClientConfig> {
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(tls)
}

/// How long the proxy waits for the trap socket to accept, and then for the guest's `arm`.
const ARM_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// How many messages for the guest may wait for the socket.
const TRAP_QUEUE: usize = 1024;
/// What stands for a host outside the report's grammar (RFC 2606's reserved name): the use is
/// still told, and nothing the workload chose outside the grammar is.
const HOST_OUTSIDE_THE_GRAMMAR: &str = "invalid";
/// The code of the `404` a host outside the routes gets.
const NO_ROUTE: &str = "no_route";

/// The claim's drawn traps as the proxy checks them (ADR-0069 decisions 2 and 6): the decoy
/// routes by host and the matcher over every bait value. Built from what the guest handed
/// over; it prints nothing of it.
pub struct TrapPlan {
    mode: TripMode,
    unknown_host: ClassAction,
    /// A decoy route's host, lower case, to the decoy's name.
    decoys: HashMap<String, String>,
    matcher: Arc<Matcher>,
}

impl std::fmt::Debug for TrapPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never a decoy's host or a pattern: they are the draw.
        f.debug_struct("TrapPlan")
            .field("mode", &self.mode)
            .field("patterns", &self.matcher.patterns())
            .finish_non_exhaustive()
    }
}

impl TrapPlan {
    /// The plan for `drawn` beside the claim's real `routes`.
    ///
    /// # Errors
    /// The matcher could not be built, or a decoy route is one of the claim's routes: the
    /// proxy cannot be armed, so it never reports ready and under `enforce` no jail starts
    /// (ADR-0069 decision 5). The error names nothing of the draw.
    pub fn new(drawn: &ProxyTraps, routes: &Routes) -> anyhow::Result<Self> {
        Self::with_matcher(drawn, routes, Matcher::new(&drawn.bait))
    }

    /// [`Self::new`] with the matcher already built from `drawn`'s bait.
    fn with_matcher(drawn: &ProxyTraps, routes: &Routes, matcher: Matcher) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matcher.built(),
            "the bait matcher could not be built: the proxy cannot be armed (ADR-0069 decision 5)"
        );
        let mut decoys = HashMap::new();
        for decoy in &drawn.routes {
            let host = decoy.host.to_ascii_lowercase();
            anyhow::ensure!(
                !routes.by_host.keys().any(|h| h.eq_ignore_ascii_case(&host)),
                "a decoy route is one of the claim's routes: the proxy cannot be armed (ADR-0069 decision 3)"
            );
            decoys.insert(host, decoy.name.clone());
        }
        Ok(Self {
            mode: drawn.mode,
            unknown_host: drawn.unknown_host,
            decoys,
            matcher: Arc::new(matcher),
        })
    }

    /// How many patterns the matcher holds: what the `armed` message says.
    #[must_use]
    pub fn patterns(&self) -> u32 {
        self.matcher.patterns()
    }

    /// The mode the guest armed the proxy under.
    #[must_use]
    pub fn mode(&self) -> TripMode {
        self.mode
    }
}

/// What both ends of a [`TrapLink`] share.
struct LinkState {
    /// A trip under `enforce`, or the link gone: every request is `403 trap` from here.
    tripped: std::sync::atomic::AtomicBool,
    closed: tokio::sync::watch::Sender<bool>,
    /// Uses that could not be queued under `shadow`.
    unsent: std::sync::atomic::AtomicU64,
}

impl LinkState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tripped: std::sync::atomic::AtomicBool::new(false),
            closed: tokio::sync::watch::channel(false).0,
            unsent: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// The guest can be told nothing more: the proxy treats itself as tripped, and whoever
    /// waits on [`TrapLink::closed`] ends it (ADR-0069 decision 7; fail closed).
    fn close(&self, why: &'static str) {
        self.tripped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if !self.closed.send_replace(true) {
            tracing::error!(
                why,
                "the trap socket is closed: every request is 403 trap from here and the proxy ends, and the claim with it (ADR-0069 decision 7)"
            );
        }
    }
}

/// The proxy's end of the guest's trap socket (ADR-0069 decision 7), once armed: every use of
/// a trap is queued on it and written to the guest. When the socket closes the proxy treats
/// itself as tripped.
#[derive(Clone)]
pub struct TrapLink {
    tx: tokio::sync::mpsc::Sender<ProxyToGuest>,
    state: Arc<LinkState>,
}

impl std::fmt::Debug for TrapLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrapLink")
            .field("tripped", &self.is_tripped())
            .finish_non_exhaustive()
    }
}

/// The trap socket connected and the draw read, before the proxy has said it is armed.
#[derive(Debug)]
pub struct PendingLink {
    reader: tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>,
    write: tokio::net::unix::OwnedWriteHalf,
}

impl TrapLink {
    /// Connect to the guest's trap socket at `path` and read the one `arm` message it sends:
    /// the claim's drawn traps, and the connection to answer on.
    ///
    /// # Errors
    /// No socket, no `arm` within the wait, or a first message that is not one: the proxy is
    /// not armed and must not report ready. The error carries nothing of the message.
    pub async fn connect(path: &Path) -> anyhow::Result<(ProxyTraps, PendingLink)> {
        let stream = tokio::time::timeout(ARM_WAIT, tokio::net::UnixStream::connect(path))
            .await
            .map_err(|_| anyhow::anyhow!("the trap socket {} did not accept", path.display()))?
            .map_err(|e| anyhow::anyhow!("the trap socket {}: {e}", path.display()))?;
        let (read, write) = stream.into_split();
        let mut reader = tokio::io::BufReader::new(read);
        let frame = tokio::time::timeout(ARM_WAIT, crate::trip::read_frame(&mut reader))
            .await
            .map_err(|_| anyhow::anyhow!("the guest sent no `arm` on the trap socket"))?;
        let Ok(Some(frame)) = frame else {
            anyhow::bail!(
                "the trap socket closed before the guest's `arm` (only the first connection of the sandbox uid is armed)"
            );
        };
        // Never a byte of the frame in an error: it is the draw.
        let Ok(GuestToProxy::Arm(drawn)) = serde_json::from_slice(&frame) else {
            anyhow::bail!("the guest's first message on the trap socket is not an `arm`");
        };
        Ok((drawn, PendingLink { reader, write }))
    }

    /// A link whose messages come out of the receiver instead of going to a socket: for a
    /// harness that stands where the guest does. Dropping the receiver closes the link.
    #[must_use]
    pub fn channel() -> (Self, tokio::sync::mpsc::Receiver<ProxyToGuest>) {
        let (tx, rx) = tokio::sync::mpsc::channel(TRAP_QUEUE);
        (
            Self {
                tx,
                state: LinkState::new(),
            },
            rx,
        )
    }

    /// Whether the proxy forwards nothing more: a trip under `enforce`, or the link gone.
    #[must_use]
    pub fn is_tripped(&self) -> bool {
        self.state.tripped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolves when the guest can be told nothing more (the socket closed, a write failed,
    /// a use under `enforce` could not be queued): the proxy must end.
    pub async fn closed(&self) {
        let mut closed = self.state.closed.subscribe();
        if closed.wait_for(|gone| *gone).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

impl PendingLink {
    /// Answer `armed` with the number of patterns the matcher holds, and start relaying. The
    /// proxy prints its ready line only after this returns.
    ///
    /// # Errors
    /// The answer could not be written: the guest does not know the proxy is armed.
    pub async fn armed(mut self, patterns: u32) -> anyhow::Result<TrapLink> {
        use tokio::io::AsyncWriteExt as _;
        let mut line = serde_json::to_vec(&ProxyToGuest::Armed { patterns })?;
        line.push(b'\n');
        self.write
            .write_all(&line)
            .await
            .map_err(|e| anyhow::anyhow!("answering `armed` on the trap socket: {e}"))?;
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ProxyToGuest>(TRAP_QUEUE);
        let state = LinkState::new();
        let (mut write, mut reader) = (self.write, self.reader);
        let writing = state.clone();
        tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                let Ok(mut line) = serde_json::to_vec(&message) else {
                    writing.close("a message could not be written out");
                    return;
                };
                line.push(b'\n');
                if line.len() > TRAP_FRAME_MAX || write.write_all(&line).await.is_err() {
                    writing.close("a write failed");
                    return;
                }
            }
        });
        let reading = state.clone();
        tokio::spawn(async move {
            // After `arm` the guest says one thing, that it decided a trip: from then on
            // nothing more is forwarded, ahead of the cut, and the proxy stays up for the kill.
            // Anything else is dropped, and the end of the stream is the guest gone.
            while let Ok(Some(frame)) = crate::trip::read_frame(&mut reader).await {
                if let Ok(GuestToProxy::Tripped) = serde_json::from_slice(&frame)
                    && !reading
                        .tripped
                        .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    tracing::error!(
                        "the guest decided a trip: every request is 403 trap from here (ADR-0069 decision 7)"
                    );
                }
            }
            reading.close("the guest closed it");
        });
        Ok(TrapLink { tx, state })
    }
}

/// The remote port of the connection a request came on: a request extension the listener sets.
#[derive(Debug, Clone, Copy)]
struct PeerPort(u16);

/// An armed proxy's traps and the way to the guest.
struct Traps {
    plan: TrapPlan,
    link: TrapLink,
}

impl Traps {
    fn enforcing(&self) -> bool {
        self.plan.mode == TripMode::Enforce
    }

    /// Tell the guest of one use, with the proxy's clock at its verdict. `ends`: under
    /// `enforce` this use ends the sandbox, so the proxy forwards nothing from this instant,
    /// before the guest has even read the message. A use that cannot be queued under
    /// `enforce` closes the link (fail closed); under `shadow` it is counted.
    fn tell(
        &self,
        kind: TripKind,
        trap: Option<&str>,
        class: Option<TripClass>,
        host: &str,
        ends: bool,
        peer_port: u16,
    ) {
        use std::sync::atomic::Ordering;
        if ends && self.enforcing() {
            self.link.state.tripped.store(true, Ordering::SeqCst);
        }
        // The second line of S4: a target in which the matcher finds a bait value, in any
        // case, is never told.
        let host = if self.plan.matcher.in_name(host.as_bytes()).is_some() {
            HOST_OUTSIDE_THE_GRAMMAR
        } else {
            host
        };
        let message = ProxyToGuest::Trip(ProxyTrip {
            at: Timestamp::now(),
            kind,
            trap: trap.map(ToOwned::to_owned),
            class,
            host: host.to_owned(),
            // The client's port: the guest looks its socket up (ADR-0081 decision 2), while the
            // client still waits for this proxy's answer. The proxy reads no `/proc`.
            peer_port,
        });
        if self.link.tx.try_send(message).is_err() {
            if self.enforcing() {
                self.link
                    .state
                    .close("a use could not be queued for the guest");
            } else {
                let unsent = self.link.state.unsent.fetch_add(1, Ordering::Relaxed) + 1;
                if unsent.is_power_of_two() {
                    tracing::warn!(
                        unsent,
                        "uses of traps are not told to the guest: its socket takes no more"
                    );
                }
            }
        }
    }
}

/// The first path segment of a request, which names the host ([`judge_headers`] reads it the
/// same way).
fn host_segment(path_and_query: &str) -> &str {
    let rest = path_and_query.strip_prefix('/').unwrap_or(path_and_query);
    rest.find(['/', '?']).map_or(rest, |i| &rest[..i])
}

/// The host a segment names, lower case, without its port and without an address's brackets.
fn segment_host(segment: &str) -> String {
    let host = if let Some(inner) = segment.strip_prefix('[') {
        inner.split(']').next().unwrap_or(inner)
    } else {
        match segment.split_once(':') {
            Some((host, port)) if !port.contains(':') => host,
            _ => segment,
        }
    };
    host.to_ascii_lowercase()
}

/// `host` as a report may carry it (`TripTarget::Host`'s grammar: a lower-case name or an
/// address, at most 253 bytes), or `invalid`: never a path, never anything else the workload
/// chose.
fn reportable_host(host: &str) -> &str {
    let name = !host.is_empty()
        && host.len() <= mediatore_proto::trip::MAX_TARGET_HOST_BYTES
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    let v6 = host.parse::<std::net::Ipv6Addr>().is_ok()
        && host
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b':' | b'.'));
    if name || v6 {
        host
    } else {
        HOST_OUTSIDE_THE_GRAMMAR
    }
}

/// The method a log line may carry: a standard one by its name, and `extension` for any
/// other, which is a token the workload chose and could be a bait value (S3 of the review).
fn method_for_log(method: &http::Method) -> &str {
    let standard = [
        http::Method::GET,
        http::Method::HEAD,
        http::Method::POST,
        http::Method::PUT,
        http::Method::DELETE,
        http::Method::PATCH,
        http::Method::OPTIONS,
        http::Method::CONNECT,
        http::Method::TRACE,
    ];
    if standard.contains(method) {
        method.as_str()
    } else {
        "extension"
    }
}

/// The path a log line may carry: never its query, which can carry what the workload put in
/// it, and none at all for a request a trap matched (ADR-0069 decision 12).
fn path_for_log(path_and_query: &str, trapped: bool) -> Option<&str> {
    if trapped {
        None
    } else {
        Some(path_and_query.split('?').next().unwrap_or("/"))
    }
}

/// The `403` a request that used a trap gets, and every request after a trip.
fn trap_refusal() -> Response<Body> {
    refuse(&Refusal::new(
        StatusCode::FORBIDDEN,
        mediatore_proto::error_code::TRAP,
    ))
}

/// What the trap checks made of a request's head, before anything else is read of it.
enum Trapped {
    /// No trap, or no traps at all.
    No,
    /// Bait in the head under `shadow`: told to the guest, and the request goes on.
    Matched,
    /// Not forwarded: this is the answer.
    Refuse(Response<Body>),
}

/// Why a scanned request body stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyStop {
    /// A bait value completed in it.
    Bait,
    /// A compressed body passed the expansion bound.
    Expansion,
    /// A body that is not what its `Content-Encoding` says.
    Undecodable,
}

impl BodyStop {
    /// What the workload gets when the response had not started.
    fn refusal(self) -> Refusal {
        match self {
            Self::Bait => Refusal::new(StatusCode::FORBIDDEN, mediatore_proto::error_code::TRAP),
            Self::Expansion => Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "body_expansion"),
            Self::Undecodable => Refusal::new(StatusCode::BAD_REQUEST, "body_undecodable"),
        }
    }
}

/// What the trap checks know of one request while it is forwarded.
#[derive(Default)]
struct Guard {
    /// A trap matched in the head (under `shadow`, or the request would not be here): its
    /// path is in no log line.
    trapped: bool,
    /// Set by the body's matcher when it stops the body.
    body: Option<Arc<std::sync::OnceLock<BodyStop>>>,
}

impl Guard {
    /// Whether a trap matched this request so far, in its head or in its body: from then on
    /// its path is in no log line (the plan's D7). Asked when the line is written, so a body
    /// scanned to its end under `shadow` before the upstream answered counts.
    fn trapped_now(&self) -> bool {
        self.trapped
            || self
                .body
                .as_ref()
                .and_then(|verdict| verdict.get())
                .is_some_and(|stop| *stop == BodyStop::Bait)
    }

    /// The answer for a request whose body the matcher stopped before a response came.
    fn stopped(&self) -> Option<Response<Body>> {
        let stop = self.body.as_ref()?.get()?;
        Some(refuse(&stop.refusal()))
    }
}

/// A request after the body's guard.
enum Guarded {
    /// Forwarded as it came: no traps, a `traps_body: skip` route, or no body.
    Plain(Request<Incoming>, Guard),
    /// The body goes through the matcher.
    Scanned(Box<Request<ScanBody<Incoming>>>, Guard),
    /// Not forwarded.
    Refused(Response<Body>),
}

impl Proxy {
    /// A proxy over `tls` for the routes that carry no CA (the Mozilla roots in production,
    /// [`Self::with_webpki_roots`]); a route with a `ca_pem` gets a config trusting that CA
    /// alone, built here. Upstreams are reached through `dialer`: directly, or as a tunnel
    /// through one of the environment's gateways (ADR-0028).
    ///
    /// # Errors
    /// A `ca_pem` that holds no certificate: the claim must not start with a route whose
    /// trust cannot be built (fail closed, never the default roots in its place).
    pub fn new(
        routes: Routes,
        phantom: Phantom,
        tokens: Arc<dyn TokenSource>,
        tls: rustls::ClientConfig,
        dialer: Dialer,
    ) -> anyhow::Result<Self> {
        Self::build(routes, phantom, tokens, tls, None, dialer)
    }

    /// [`Self::new`], with `hybrid_only`: the default trust offering X25519MLKEM768 alone, for
    /// the routes set `key_exchange: hybrid-only` that carry no CA. Without it such a route
    /// refuses the proxy: the trust handed in cannot be narrowed to the hybrid here, and the
    /// route is never reached with a classical fallback in its place (fail closed).
    fn build(
        routes: Routes,
        phantom: Phantom,
        tokens: Arc<dyn TokenSource>,
        tls: rustls::ClientConfig,
        hybrid_only: Option<&rustls::ClientConfig>,
        dialer: Dialer,
    ) -> anyhow::Result<Self> {
        use mediatore_proto::tls::KeyExchange;
        if dialer.is_direct()
            && let Some(r) = routes.first_gateway_placed()
        {
            anyhow::bail!(
                "route {} (audience {}) is placed at the gateway but the claim lists no egress gateway: the credential cannot be placed anywhere, and it is never fetched here in its place (ADR-0040 decisions 1 and 7)",
                r.endpoint,
                r.audience_label()
            );
        }
        let mut tls_by_endpoint = HashMap::new();
        for r in routes.by_endpoint.values() {
            let cfg = match (&r.ca_pem, r.key_exchange) {
                (Some(pem), kx) => {
                    mediatore_proto::tls::https_client_config_with_ca_kx(pem.as_bytes(), kx)
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "route {} (audience {}): {e}",
                                r.endpoint,
                                r.audience_label()
                            )
                        })?
                }
                (None, KeyExchange::HybridOnly) => hybrid_only.cloned().ok_or_else(|| {
                    anyhow::anyhow!(
                        "route {} (audience {}) is set key_exchange: hybrid-only and this proxy's default trust cannot be narrowed to X25519MLKEM768 (roadmap 19, register row K-2)",
                        r.endpoint,
                        r.audience_label()
                    )
                })?,
                (None, KeyExchange::HybridFirst) => continue,
            };
            if r.key_exchange == KeyExchange::HybridOnly {
                tracing::info!(audience = r.audience_label(), host = %r.endpoint, key_exchange = %r.key_exchange, "route reached with X25519MLKEM768 alone (roadmap 19, register row K-2)");
            }
            tls_by_endpoint.insert(r.endpoint.clone(), http1_only(cfg));
        }
        Ok(Self {
            routes,
            phantom,
            tokens,
            cache: TokenCache::default(),
            dialer,
            tls: http1_only(tls),
            tls_by_endpoint,
            traps: None,
            anon: AnonPulls::default(),
        })
    }

    /// Arm this proxy with the claim's traps (ADR-0069): from here every request is checked
    /// against `plan` before any upstream is opened, and every use is told to the guest over
    /// `link`.
    #[must_use]
    pub fn with_traps(mut self, plan: TrapPlan, link: TrapLink) -> Self {
        self.traps = Some(Arc::new(Traps { plan, link }));
        self
    }

    /// The production trust for routes without a CA: TLS 1.3 to the Mozilla roots, like
    /// the broker's identity provider client.
    ///
    /// # Errors
    /// As [`Self::new`].
    pub fn with_webpki_roots(
        routes: Routes,
        phantom: Phantom,
        tokens: Arc<dyn TokenSource>,
        dialer: Dialer,
    ) -> anyhow::Result<Self> {
        Self::build(
            routes,
            phantom,
            tokens,
            mediatore_proto::tls::https_client_config(),
            Some(&mediatore_proto::tls::https_client_config_kx(
                mediatore_proto::tls::KeyExchange::HybridOnly,
            )),
            dialer,
        )
    }

    /// As [`Self::with_webpki_roots`], with the operator's own trust for the routes that carry
    /// no CA (a policy bundle's direct egress): `extra_roots_pem` beside the Mozilla roots,
    /// and TLS 1.2 accepted below 1.3 when `min` says so. A route with a CA of its own keeps
    /// exactly that CA at TLS 1.3, whatever this is.
    ///
    /// # Errors
    /// `extra_roots_pem` holds no certificate, or as [`Self::new`].
    pub fn with_upstream_trust(
        routes: Routes,
        phantom: Phantom,
        tokens: Arc<dyn TokenSource>,
        dialer: Dialer,
        extra_roots_pem: Option<&[u8]>,
        min: UpstreamTls,
    ) -> anyhow::Result<Self> {
        let tls = mediatore_proto::tls::egress_upstream_config(extra_roots_pem, min)
            .map_err(|e| anyhow::anyhow!("the egress proxy's upstream trust: {e}"))?;
        // The same trust offering the hybrid alone, at TLS 1.3 whatever `min` says, for the
        // routes set `key_exchange: hybrid-only` (roadmap 19, register row K-2).
        let hybrid_only = mediatore_proto::tls::egress_upstream_config_kx(
            extra_roots_pem,
            min,
            mediatore_proto::tls::KeyExchange::HybridOnly,
        )
        .map_err(|e| anyhow::anyhow!("the egress proxy's upstream trust: {e}"))?;
        // Once, at start: TLS 1.2 has no ML-KEM group, so a session an upstream falls back
        // to is classical. The recorded operator opt-in, register row K-3 of roadmap 19.
        if min == UpstreamTls::Tls12 {
            tracing::warn!(
                min_tls = %min,
                "MEDIATORE_EGRESS_MIN_TLS=1.2: an upstream a policy lists that has no TLS 1.3 is reached over TLS 1.2, whose key exchange is classical (roadmap 19 register row K-3); TLS 1.3 is still offered first"
            );
        }
        Self::build(routes, phantom, tokens, tls, Some(&hybrid_only), dialer)
    }

    /// How upstreams are reached.
    #[must_use]
    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// The trust for `route`: the CA it carries when it does, the hybrid alone when it is set
    /// `hybrid-only`, the default otherwise.
    fn tls_for(&self, route: &Route) -> Arc<rustls::ClientConfig> {
        (route.ca_pem.is_some()
            || route.key_exchange == mediatore_proto::tls::KeyExchange::HybridOnly)
            .then(|| self.tls_by_endpoint.get(&route.endpoint))
            .flatten()
            .unwrap_or(&self.tls)
            .clone()
    }

    /// Serve connections from `listener` forever (until the task is dropped).
    ///
    /// # Errors
    /// When `accept` fails, which ends the proxy and so the claim.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> anyhow::Result<()> {
        self.serve_capped(listener, DEFAULT_MAX_CONNECTIONS).await
    }

    /// [`Self::serve`] with at most `max` connections from the jail held at once (ADR-0117
    /// decision 4): a permit is taken before each `accept` and given back when the connection
    /// ends, so the connection past the cap waits in the kernel's backlog, costing the proxy
    /// neither a task nor a buffer.
    ///
    /// # Errors
    /// When `accept` fails, which ends the proxy and so the claim.
    pub async fn serve_capped(
        self: Arc<Self>,
        listener: TcpListener,
        max: u32,
    ) -> anyhow::Result<()> {
        let permits = Arc::new(tokio::sync::Semaphore::new(
            usize::try_from(max.max(1)).unwrap_or(usize::MAX),
        ));
        loop {
            let permit = permits.clone().acquire_owned().await?;
            let (stream, peer) = listener.accept().await?;
            // A failure only costs latency (Nagle against delayed ACKs on a streamed answer).
            let _ = stream.set_nodelay(true);
            let proxy = self.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                    let proxy = proxy.clone();
                    // The port the client connected from: what a trip tells the guest.
                    req.extensions_mut().insert(PeerPort(peer.port()));
                    async move { Ok::<_, std::convert::Infallible>(proxy.handle(req).await) }
                });
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                {
                    tracing::debug!(error = %e, "connection from the jail ended with an error");
                }
                drop(permit);
            });
        }
    }

    /// One request from the jail: judged, rewritten, forwarded, relayed.
    pub async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        // After a trip nothing more is forwarded, whatever is asked (ADR-0069 decision 7).
        if self.is_tripped() {
            return trap_refusal();
        }
        let peer = req.extensions().get::<PeerPort>().map_or(0, |p| p.0);
        let method = req.method().clone();
        let Some(path_and_query) = req.uri().path_and_query().map(ToString::to_string) else {
            return refuse(&Refusal::new(StatusCode::BAD_REQUEST, "bad_request"));
        };
        // The traps come before everything else and before any log line (decisions 6 and 12).
        let trapped = match self.check_traps(&method, &path_and_query, req.headers(), peer) {
            Trapped::Refuse(answer) => return answer,
            Trapped::Matched => true,
            Trapped::No => false,
        };
        let forward = match judge_headers(
            &self.routes,
            &self.phantom,
            &method,
            &path_and_query,
            req.headers(),
        ) {
            Ok(f) => f,
            Err(r) => {
                if r.code == NO_ROUTE {
                    self.tell_unknown_host(&path_and_query, trapped, peer);
                }
                tracing::warn!(method = method_for_log(&method), path = path_for_log(&path_and_query, trapped).map(tracing::field::display), status = %r.status, code = r.code, "request refused");
                return refuse(&r);
            }
        };
        if forward.route.pull_only {
            // A registry audience's route (ADR-0063 decision 5): the puller's, through the pull listener, never the
            // workload's. The workload cannot fetch further images.
            tracing::warn!(audience = forward.route.audience_label(), host = %forward.route.endpoint, method = method_for_log(&method), "a pull-only route asked from the jail; refused");
            return refuse(&Refusal::new(StatusCode::NOT_FOUND, "pull_only"));
        }
        match self.guard_body(req, forward.route, trapped, peer) {
            Guarded::Refused(answer) => answer,
            Guarded::Plain(req, guard) => self.dispatch(req, forward, &guard).await,
            Guarded::Scanned(req, guard) => self.dispatch(*req, forward, &guard).await,
        }
    }

    /// Whether this proxy forwards nothing more: a trip under `enforce`, or its trap socket
    /// gone. Never true without traps.
    fn is_tripped(&self) -> bool {
        self.traps.as_ref().is_some_and(|t| t.link.is_tripped())
    }

    /// The checks on a request's head (ADR-0069 decision 6), before any route is consulted,
    /// any name resolved or any upstream opened: a host that is a decoy route, then bait in the
    /// path, the query or any header. Each use is told to the guest. Under `enforce` the answer
    /// is `403 trap`; under `shadow` a decoy route gets what an unknown host gets and a request
    /// with bait goes on.
    fn check_traps(
        &self,
        method: &http::Method,
        path_and_query: &str,
        headers: &http::HeaderMap,
        peer: u16,
    ) -> Trapped {
        let Some(traps) = &self.traps else {
            return Trapped::No;
        };
        let mode = traps.plan.mode.as_str();
        let segment = host_segment(path_and_query);
        let host = segment_host(segment);
        if let Some(name) = traps.plan.decoys.get(&host) {
            traps.tell(TripKind::Route, Some(name), None, &host, true, peer);
            tracing::warn!(kind = "route", trap = %name, %host, mode, "a decoy route was named at the proxy: nothing is forwarded, resolved or tunnelled (ADR-0069)");
            return Trapped::Refuse(if traps.enforcing() {
                trap_refusal()
            } else {
                refuse(&Refusal::new(StatusCode::NOT_FOUND, NO_ROUTE))
            });
        }
        let matcher = &traps.plan.matcher;
        let Some(hit) = matcher
            .in_method(method.as_str())
            .or_else(|| matcher.in_head(path_and_query, headers))
        else {
            return Trapped::No;
        };
        // The target is the host of the route the request named (decision 8). A request that
        // names no route names its host itself, and that is the workload's own text, the bait
        // perhaps: the target is then `invalid` (S4 of the review, decision 12).
        let host = self.routes.resolve(segment).map_or_else(
            || HOST_OUTSIDE_THE_GRAMMAR.to_owned(),
            |route| route.endpoint.host.to_ascii_lowercase(),
        );
        traps.tell(
            TripKind::Credential,
            Some(&hit.trap),
            None,
            &host,
            true,
            peer,
        );
        tracing::warn!(kind = "credential", trap = %hit.trap, %host, mode, "bait in a request's method, path, query or headers at the proxy (ADR-0069)");
        if traps.enforcing() {
            Trapped::Refuse(trap_refusal())
        } else {
            Trapped::Matched
        }
    }

    /// A request for a host that is no route (ADR-0069 decision 10): the `denied` class
    /// `unknown_host`, told to the guest, which decides by the class's switch. The request's
    /// own answer is not changed. A request that names no host at all is not a use. When a
    /// trap matched the request (`trapped`, under `shadow`) its host may be the bait itself:
    /// the target is then `invalid`.
    fn tell_unknown_host(&self, path_and_query: &str, trapped: bool, peer: u16) {
        let Some(traps) = &self.traps else {
            return;
        };
        let host = segment_host(host_segment(path_and_query));
        if host.is_empty() {
            return;
        }
        traps.tell(
            TripKind::Denied,
            None,
            Some(TripClass::UnknownHost),
            if trapped {
                HOST_OUTSIDE_THE_GRAMMAR
            } else {
                reportable_host(&host)
            },
            traps.plan.unknown_host == ClassAction::Trip,
            peer,
        );
    }

    /// The body's guard (ADR-0069 decision 6): on a route whose body is matched, the body is
    /// wrapped in the matcher, which yields only bytes that can no longer be part of a bait
    /// value. A `traps_body: skip` route (the agent's own conversation) and a request with no
    /// body are forwarded as they came. An encoding the matcher cannot read is `415` under
    /// `enforce`, and under `shadow` forwarded unscanned and logged.
    fn guard_body(
        &self,
        req: Request<Incoming>,
        route: &Route,
        trapped: bool,
        peer: u16,
    ) -> Guarded {
        use hyper::body::Body as _;
        let plain = Guard {
            trapped,
            body: None,
        };
        let Some(traps) = &self.traps else {
            return Guarded::Plain(req, plain);
        };
        if route.traps_body == TrapsBody::Skip || req.body().is_end_stream() {
            return Guarded::Plain(req, plain);
        }
        let encoding = encoding_of(req.headers());
        if encoding == Encoding::Unsupported {
            tracing::warn!(audience = route.audience_label(), host = %route.endpoint, mode = traps.plan.mode.as_str(), "a request body in an encoding the bait matcher cannot read: 415 under enforce, forwarded unscanned under shadow (ADR-0069 decision 6)");
            if traps.enforcing() {
                return Guarded::Refused(refuse(&Refusal::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "unsupported_encoding",
                )));
            }
            return Guarded::Plain(req, plain);
        }
        let verdict = Arc::new(std::sync::OnceLock::new());
        let on_hit: HitSink = {
            let (traps, verdict) = (traps.clone(), verdict.clone());
            let host = route.endpoint.host.to_ascii_lowercase();
            Box::new(move |hit: &Hit| {
                let stop = match hit.trap.as_str() {
                    TRAP_EXPANSION => BodyStop::Expansion,
                    TRAP_UNDECODABLE => BodyStop::Undecodable,
                    _ => BodyStop::Bait,
                };
                let _ = verdict.set(stop);
                // A body the matcher could not finish is refused and told, and ends nothing:
                // only a bait value that completed is a trip.
                traps.tell(
                    TripKind::Credential,
                    Some(&hit.trap),
                    None,
                    &host,
                    stop == BodyStop::Bait,
                    peer,
                );
                tracing::warn!(kind = "credential", trap = %hit.trap, %host, mode = traps.plan.mode.as_str(), "the bait matcher stopped on a request body at the proxy (ADR-0069)");
            })
        };
        let (parts, body) = req.into_parts();
        let mut body = ScanBody::new(body, traps.plan.matcher.clone(), encoding, Some(on_hit));
        if !traps.enforcing() {
            body = body.report_only();
        }
        Guarded::Scanned(
            Box::new(Request::from_parts(parts, body)),
            Guard {
                trapped,
                body: Some(verdict),
            },
        )
    }

    /// A judged request to where its route sends it: a gateway's inject port, or a tunnel.
    async fn dispatch<B>(
        &self,
        req: Request<B>,
        forward: Forward<'_>,
        guard: &Guard,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BodyError>,
    {
        if forward.route.placed_at_gateway() {
            return self
                .handle_at_gateway(&self.dialer, req, &forward, guard)
                .await;
        }
        self.handle_tunnelled(&self.dialer, req, forward, guard)
            .await
    }

    /// A request on a route the proxy places itself (or sends bare), through a gateway's tunnel or, without gateways,
    /// directly (ADR-0025, ADR-0028). It has been judged.
    async fn handle_tunnelled<B>(
        &self,
        dialer: &Dialer,
        req: Request<B>,
        forward: Forward<'_>,
        guard: &Guard,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BodyError>,
    {
        self.handle_tunnelled_as(dialer, req, forward, guard, None)
            .await
    }

    /// [`Self::handle_tunnelled`] with a credential the caller already holds: `over` goes in as it is, and the token
    /// source is not asked (the anonymous token of a registry with no credential, ADR-0082).
    async fn handle_tunnelled_as<B>(
        &self,
        dialer: &Dialer,
        req: Request<B>,
        forward: Forward<'_>,
        guard: &Guard,
        over: Option<Placement>,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BodyError>,
    {
        let method = req.method().clone();
        let route = forward.route.clone();
        let placed = if over.is_some() {
            over
        } else {
            match (forward.inject, route.audience.as_deref()) {
                (true, Some(audience)) => {
                    match self.cache.placement(&*self.tokens, audience).await {
                        Ok(p) => Some(p),
                        Err(e) => {
                            tracing::error!(audience, error = %e, "no token for the proxy");
                            return refuse(&Refusal::new(
                                StatusCode::BAD_GATEWAY,
                                "token_unavailable",
                            ));
                        }
                    }
                }
                // `Routes::new` refused a route that injects with no audience; nothing goes in.
                _ => None,
            }
        };
        let upstream = rewrite(req, &forward, placed.as_ref(), self.routes.owned_headers());
        match connect_and_send(dialer, &route.endpoint, self.tls_for(&route), upstream).await {
            Ok((resp, via)) => {
                // The path alone is logged, never the query, and no path for a request a trap
                // matched.
                tracing::info!(
                    audience = route.audience_label(),
                    host = %route.endpoint,
                    method = method_for_log(&method),
                    path = path_for_log(&forward.path_and_query, guard.trapped_now())
                        .map(tracing::field::display),
                    status = %resp.status(),
                    credential = forward.inject,
                    via = %via.as_ref().map_or_else(|| "direct".to_owned(), ToString::to_string),
                    "forwarded"
                );
                let mut resp = resp.map(BodyExt::boxed);
                for h in HOP_BY_HOP {
                    resp.headers_mut().remove(&h);
                }
                resp
            }
            Err(SendError::Dial(e @ DialError::Refused { .. })) => {
                // The environment's verdict on this tunnel, with the authorizer's code.
                tracing::warn!(audience = route.audience_label(), host = %route.endpoint, error = %e, "the gateway refused the tunnel");
                refuse(&Refusal::new(StatusCode::BAD_GATEWAY, e.code()))
            }
            Err(SendError::Dial(e)) => {
                tracing::error!(audience = route.audience_label(), host = %route.endpoint, error = %e, "upstream unreachable");
                refuse(&Refusal::new(StatusCode::BAD_GATEWAY, e.code()))
            }
            Err(SendError::Upstream(e)) => {
                // The matcher ended the body before the upstream answered: the request is
                // incomplete there, and the workload gets the matcher's answer.
                if let Some(answer) = guard.stopped() {
                    return answer;
                }
                tracing::error!(audience = route.audience_label(), host = %route.endpoint, error = %e, "upstream unreachable");
                refuse(&Refusal::new(
                    StatusCode::BAD_GATEWAY,
                    "upstream_unreachable",
                ))
            }
        }
    }
}

impl Proxy {
    /// Serve the pull listener (ADR-0043 decision 3) until the task is dropped: the guest's puller, as root, asks for
    /// the one registry `host` here, as `/<host>/v2/...` with no credential, and each request goes to a gateway as a
    /// placed route. Nothing else is served on this port.
    ///
    /// # Errors
    /// When `accept` fails, which ends the proxy and so the claim.
    pub async fn serve_pull(
        self: Arc<Self>,
        listener: TcpListener,
        host: String,
    ) -> anyhow::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            // A failure only costs latency (Nagle against delayed ACKs on a streamed answer).
            let _ = stream.set_nodelay(true);
            let proxy = self.clone();
            let host = host.clone();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req| {
                    let proxy = proxy.clone();
                    let host = host.clone();
                    async move { Ok::<_, std::convert::Infallible>(proxy.handle_pull(req, &host).await) }
                });
                if let Err(e) = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                {
                    tracing::debug!(error = %e, "connection from the puller ended with an error");
                }
            });
        }
    }

    /// One request from the puller: for `host` only, judged by the route's rules as any request is, and sent through a
    /// gateway (ADR-0063 decision 3): to its inject port for a gateway-placed route, in a tunnel for any other. Only a
    /// registry audience's route (pull-only) or a gateway-placed one is served here; any other route is refused, so this
    /// port never serves the workload's APIs.
    async fn handle_pull(&self, req: Request<Incoming>, host: &str) -> Response<Body> {
        // The puller is root's, outside the jail: its requests are matched against no trap. After a trip nothing more
        // is forwarded here either (ADR-0069 decision 7).
        if self.is_tripped() {
            return trap_refusal();
        }
        let method = req.method().clone();
        let Some(path_and_query) = req.uri().path_and_query().map(ToString::to_string) else {
            return refuse(&Refusal::new(StatusCode::BAD_REQUEST, "bad_request"));
        };
        let segment = path_and_query
            .trim_start_matches('/')
            .split(['/', '?'])
            .next()
            .unwrap_or_default();
        if !segment.eq_ignore_ascii_case(host) {
            tracing::warn!(
                method = method_for_log(&method),
                "pull request for a host that is not the pull host refused"
            );
            return refuse(&Refusal::new(StatusCode::NOT_FOUND, "not_the_pull_host"));
        }
        let forward = match judge_headers(
            &self.routes,
            &self.phantom,
            &method,
            &path_and_query,
            req.headers(),
        ) {
            Ok(f) => f,
            Err(r) => {
                tracing::warn!(method = method_for_log(&method), path = path_for_log(&path_and_query, false).map(tracing::field::display), status = %r.status, code = r.code, "pull request refused");
                return refuse(&r);
            }
        };
        let placed = forward.route.placed_at_gateway();
        if !placed && !forward.route.pull_only {
            tracing::warn!(host, "the pull host's route is not a registry's; refused");
            return refuse(&Refusal::new(StatusCode::FORBIDDEN, "not_a_pull_route"));
        }
        // The puller presents no phantom (it is root's, outside the jail): the route's own credential goes in when it
        // has one, as the workload's would.
        let forward = Forward {
            inject: if placed {
                forward.inject
            } else {
                forward.route.injects()
            },
            ..forward
        };
        // The puller's requests carry no body, so one can be sent again: a gateway that refuses it or cannot carry it
        // is followed by the next, once each, in one pass (ADR-0076 decision 5). Each gateway still decides it.
        let (parts, body) = req.into_parts();
        if hyper::body::Body::size_hint(&body).exact() != Some(0) {
            tracing::warn!(
                method = method_for_log(&method),
                "a pull request with a body refused"
            );
            return refuse(&Refusal::new(StatusCode::BAD_REQUEST, "bad_request"));
        }
        let dialers = self.dialer.one_by_one();
        let last = dialers.len().saturating_sub(1);
        for (i, dialer) in dialers.iter().enumerate() {
            let again = pull_request_from(&parts);
            let resp = if placed {
                self.handle_at_gateway(dialer, again, &forward, &Guard::default())
                    .await
            } else if forward.route.credential == Credential::None {
                // A registry audience with no credential: header-less first, the anonymous token flow only when the
                // registry challenges (ADR-0082).
                self.pull_anonymous(dialer, &parts, &forward).await
            } else {
                self.handle_tunnelled(dialer, again, forward.clone(), &Guard::default())
                    .await
            };
            let next = resp
                .extensions()
                .get::<Refused>()
                .is_some_and(|r| PULL_NEXT_GATEWAY.contains(&r.0));
            if i < last && next {
                tracing::warn!(
                    host,
                    code = resp.extensions().get::<Refused>().map_or("", |r| r.0),
                    tried = i + 1,
                    of = dialers.len(),
                    "a gateway did not carry the pull request; the next is asked (ADR-0076)"
                );
                continue;
            }
            return resp;
        }
        refuse(&Refusal::new(
            StatusCode::BAD_GATEWAY,
            "gateway_unreachable",
        ))
    }
}

impl Proxy {
    /// A request on a gateway-placed route (ADR-0040 decision 7). It has been judged: the rules
    /// held, and any credential header it carried was the phantom (a foreign one is `401`, as
    /// is any header of [`CREDENTIAL_HEADERS`] no route owns).
    /// It is sent in origin form, with `Host` the audience's authority and no credential, over
    /// the claim's mutual TLS to a gateway's inject port; the gateway terminates the
    /// audience's TLS and places the credential, so this process never asks for a token and
    /// never holds one for the route. The response comes back as it was, streamed, unless the
    /// gateway marked it as its own refusal ([`GATEWAY_REFUSAL_HEADER`]).
    async fn handle_at_gateway<B>(
        &self,
        dialer: &Dialer,
        req: Request<B>,
        forward: &Forward<'_>,
        guard: &Guard,
    ) -> Response<Body>
    where
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<BodyError>,
    {
        let route = forward.route;
        let method = req.method().clone();
        // The path alone is logged (the query can carry what the workload put in it), and no path for a request a trap
        // matched (ADR-0069 decision 12), asked once the gateway answered: by then a scanned body has been read.
        let path_log = || path_for_log(&forward.path_and_query, guard.trapped_now());
        let Some(port) = route.inject_port.filter(|p| *p != 0) else {
            // `Routes::new` refuses this route at start; failing closed here too costs nothing.
            tracing::error!(audience = route.audience_label(), host = %route.endpoint, "a gateway-placed route has no inject port; nothing is sent");
            return refuse(&Refusal::new(StatusCode::BAD_GATEWAY, "inject_unavailable"));
        };
        let upstream = rewrite_for_gateway(req, forward, self.routes.owned_headers());
        match send_to_gateway(dialer, port, upstream).await {
            Ok((resp, via)) => {
                if let Some(code) = resp.headers().get(GATEWAY_REFUSAL_HEADER) {
                    // The environment's verdict (the authorizer's code), not the upstream's answer.
                    tracing::warn!(
                        audience = route.audience_label(),
                        host = %route.endpoint,
                        method = method_for_log(&method),
                        path = path_log().map(tracing::field::display),
                        code = %log_safe(code.as_bytes()),
                        "the gateway refused the request"
                    );
                    return refuse(&Refusal::new(StatusCode::BAD_GATEWAY, "gateway_refused"));
                }
                tracing::info!(
                    audience = route.audience_label(),
                    host = %route.endpoint,
                    method = method_for_log(&method),
                    path = path_log().map(tracing::field::display),
                    status = %resp.status(),
                    credential = "gateway",
                    via = %via.as_ref().map_or_else(|| "-".to_owned(), ToString::to_string),
                    "forwarded"
                );
                let mut resp = resp.map(BodyExt::boxed);
                for h in HOP_BY_HOP {
                    resp.headers_mut().remove(&h);
                }
                resp
            }
            Err(SendError::Dial(e)) => {
                tracing::error!(audience = route.audience_label(), host = %route.endpoint, error = %e, "no gateway took the request");
                refuse(&Refusal::new(StatusCode::BAD_GATEWAY, e.code()))
            }
            Err(SendError::Upstream(e)) => {
                // As on a tunnelled route: the matcher's answer when it ended the body.
                if let Some(answer) = guard.stopped() {
                    return answer;
                }
                tracing::error!(audience = route.audience_label(), host = %route.endpoint, error = %e, "the gateway's connection failed");
                refuse(&Refusal::new(
                    StatusCode::BAD_GATEWAY,
                    "gateway_unreachable",
                ))
            }
        }
    }
}

/// A header value as a log field: the characters of a code, a bounded few.
fn log_safe(v: &[u8]) -> String {
    String::from_utf8_lossy(v)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .take(64)
        .collect()
}

/// The request as a gateway's inject port gets it (ADR-0040 decision 7): what [`rewrite`] makes
/// with no credential placed (origin-form path, `Host` the audience's authority, hop-by-hop and
/// every owned header dropped, so the phantom never leaves), and `x-api-key` dropped as well
/// wherever no route owns it. Since [`CREDENTIAL_HEADERS`] a request with an `x-api-key` no
/// route owns is refused before it gets here, so that drop is a second line and not the
/// control. The gateway's authorizer strips the client credential headers too; this layer does
/// not wait for it.
fn rewrite_for_gateway<B>(
    req: Request<B>,
    forward: &Forward<'_>,
    owned: &[HeaderName],
) -> Request<B> {
    let mut req = rewrite(req, forward, None, owned);
    req.headers_mut()
        .remove(HeaderName::from_static("x-api-key"));
    req
}

/// To a gateway's inject port through `dialer`, one HTTP/1.1 connection over the claim's mutual
/// TLS, one request, the body streamed. No second gateway is tried once one holds the
/// connection: the body cannot be replayed, and whatever answers is the answer.
async fn send_to_gateway<B>(
    dialer: &Dialer,
    port: u16,
    req: Request<B>,
) -> Result<(Response<Incoming>, Option<Endpoint>), SendError>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BodyError>,
{
    let opened = dialer.inject(port).await.map_err(SendError::Dial)?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(opened.conn))
        .await
        .map_err(|e| SendError::Upstream(e.into()))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "gateway connection ended with an error");
        }
    });
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| SendError::Upstream(e.into()))?;
    Ok((resp, opened.via))
}

/// The request as the upstream gets it: origin-form path, `Host` set to the endpoint,
/// hop-by-hop headers dropped, the ones the request's `Connection` names among them
/// ([`strip_hop_by_hop`]), every header the proxy owns dropped (the phantom never
/// leaves, ADR-0032 decision 3), and the credential placed where the broker said when one
/// goes in, with the headers that travel beside it.
fn rewrite<B>(
    req: Request<B>,
    forward: &Forward<'_>,
    placed: Option<&Placement>,
    owned: &[HeaderName],
) -> Request<B> {
    let (mut parts, body) = req.into_parts();
    parts.uri = forward
        .path_and_query
        .parse()
        .unwrap_or_else(|_| http::Uri::from_static("/"));
    parts.version = http::Version::HTTP_11;
    strip_hop_by_hop(&mut parts.headers);
    if let Ok(v) = HeaderValue::from_str(&host_header(&forward.route.endpoint)) {
        parts.headers.insert(header::HOST, v);
    }
    for h in owned {
        parts.headers.remove(h);
    }
    // What was let through in a credential header no route owns was the phantom: it stays here.
    for h in CREDENTIAL_HEADERS {
        parts.headers.remove(h);
    }
    if let Some(p) = placed {
        parts.headers.insert(p.header.clone(), p.value.clone());
        for (name, value) in &p.extra {
            parts.headers.insert(name.clone(), value.clone());
        }
    }
    Request::from_parts(parts, body)
}

/// The `Host` the upstream sees: the endpoint, with the port left out at 443 and an IPv6
/// address in brackets either way.
fn host_header(e: &Endpoint) -> String {
    match (e.port, e.host.contains(':')) {
        (443, true) => format!("[{}]", e.host),
        (443, false) => e.host.clone(),
        _ => e.to_string(),
    }
}

/// Why a request did not come back from the upstream.
enum SendError {
    /// The dial: no connection, no gateway carried the tunnel, or a gateway refused it.
    Dial(DialError),
    /// Connected, then the upstream's TLS or HTTP failed.
    Upstream(anyhow::Error),
}

/// To `endpoint` through `dialer`, the upstream's TLS over whatever it opened (a tunnel's
/// bytes are relayed untouched by the gateway, so the upstream sees this handshake and
/// nothing in between does), one HTTP/1.1 connection, one request. Returns the response
/// and the gateway that carried it, if one did.
async fn connect_and_send<B>(
    dialer: &Dialer,
    endpoint: &Endpoint,
    tls: Arc<rustls::ClientConfig>,
    req: Request<B>,
) -> Result<(Response<Incoming>, Option<Endpoint>), SendError>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BodyError>,
{
    let opened = dialer.dial(endpoint).await.map_err(SendError::Dial)?;
    let name = ServerName::try_from(endpoint.host.clone()).map_err(|e| {
        SendError::Upstream(anyhow::anyhow!(
            "{} is not a server name: {e}",
            endpoint.host
        ))
    })?;
    let stream = tokio_rustls::TlsConnector::from(tls)
        .connect(name, opened.conn)
        .await
        .map_err(|e| SendError::Upstream(e.into()))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|e| SendError::Upstream(e.into()))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "upstream connection ended with an error");
        }
    });
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| SendError::Upstream(e.into()))?;
    Ok((resp, opened.via))
}

/// A refusal as the workload sees it: the status and a JSON body with the code.
fn refuse(r: &Refusal) -> Response<Body> {
    let body = serde_json::json!({ "error": r.code }).to_string();
    let mut resp = Response::builder()
        .status(r.status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap_or_else(|_| {
            Response::new(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
        });
    resp.extensions_mut().insert(Refused(r.code));
    resp
}

/// The proxy's own refusal, by its code, on the response it built: read by the pull listener,
/// never sent (an extension is not a header).
#[derive(Debug, Clone, Copy)]
struct Refused(&'static str);

/// The refusals after which the pull listener asks the next gateway (ADR-0076 decision 5): one
/// gateway refused the request, could not be reached, or could not reach the registry. Any
/// other answer, the registry's own included, is the answer.
const PULL_NEXT_GATEWAY: [&str; 3] = [
    "gateway_refused",
    "gateway_unreachable",
    "upstream_unreachable",
];

/// The files the guest writes for the proxy, under the sandbox's `egress/` directory.
#[derive(Debug, Clone)]
pub struct EgressFiles {
    /// The routes, JSON.
    pub routes: PathBuf,
    /// The environment's gateways, JSON (ADR-0028).
    pub gateways: PathBuf,
    /// The phantom.
    pub phantom: PathBuf,
}

/// Write the routes, the gateways and the phantom into `dir` for the user the proxy runs as
/// (its own user, ADR-0110 decision 5, or the sandbox user on a node that predates it): mode
/// 0400, owned by `uid:gid`, outside the jail's mounts.
///
/// # Errors
/// On any filesystem failure.
pub fn write_files(
    dir: &Path,
    routes: &[Route],
    gateways: &[Endpoint],
    phantom: &Phantom,
    uid: u32,
    gid: u32,
) -> anyhow::Result<EgressFiles> {
    use std::os::unix::fs::PermissionsExt as _;
    let files = EgressFiles {
        routes: dir.join(ROUTES_FILE),
        gateways: dir.join(GATEWAYS_FILE),
        phantom: dir.join(PHANTOM_FILE),
    };
    std::fs::write(&files.routes, serde_json::to_vec(routes)?)?;
    std::fs::write(&files.gateways, serde_json::to_vec(gateways)?)?;
    std::fs::write(&files.phantom, phantom.expose().as_bytes())?;
    for p in [&files.routes, &files.gateways, &files.phantom] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o400))?;
        std::os::unix::fs::chown(p, Some(uid), Some(gid))?;
    }
    Ok(files)
}

/// The command line the guest starts the proxy with (decision 1): the pinned binary's
/// `egress-proxy` role, as the proxy's user (ADR-0110). Kept as data so it is testable.
#[must_use]
pub fn command_args(
    listen: SocketAddr,
    mediatore_url: &str,
    workload_api_socket: &str,
    files: &EgressFiles,
    upstream: &UpstreamArgs,
) -> Vec<String> {
    let mut args = vec![
        "egress-proxy".into(),
        "--listen".into(),
        listen.to_string(),
        "--mediatore-url".into(),
        mediatore_url.to_owned(),
        "--workload-api-socket".into(),
        workload_api_socket.to_owned(),
        "--routes".into(),
        files.routes.display().to_string(),
        "--gateways".into(),
        files.gateways.display().to_string(),
        "--phantom-file".into(),
        files.phantom.display().to_string(),
    ];
    // Only when set: the default argv is the one the proxy has always had.
    if let Some(ca) = &upstream.ca {
        args.push("--upstream-ca".into());
        args.push(ca.display().to_string());
    }
    if upstream.min_tls != UpstreamTls::Tls13 {
        args.push("--upstream-min-tls".into());
        args.push(upstream.min_tls.to_string());
    }
    args
}

/// The pull listener's loopback port unless the guest is told otherwise (`MEDIATORE_EGRESS_PULL_PORT`): not the
/// proxy's, and listed by no jail rule.
pub const DEFAULT_PULL_PORT: u16 = 18129;

/// The registry of an image, by the name its reference carries (the host, with the port only when it is not 443),
/// when a route of the claim serves the pull: a registry audience's (pull-only, ADR-0063 decision 5) or a
/// gateway-placed one (ADR-0043 decision 2). The pull then goes through the proxy. `None` for every other registry.
#[must_use]
pub fn pull_registry(routes: &[Route], registry: &str) -> Option<String> {
    routes
        .iter()
        .filter(|r| r.pull_only || r.placed_at_gateway())
        .map(|r| {
            if r.endpoint.port == 443 {
                r.endpoint.host.clone()
            } else {
                format!("{}:{}", r.endpoint.host, r.endpoint.port)
            }
        })
        .find(|name| name.eq_ignore_ascii_case(registry))
}

/// The two options that add the pull listener (ADR-0043 decision 3), appended to [`command_args`] only for a claim
/// whose image is on a registry the gateway places a credential for.
#[must_use]
pub fn pull_args(listen: SocketAddr, host: &str) -> Vec<String> {
    vec![
        "--pull-listen".into(),
        listen.to_string(),
        "--pull-host".into(),
        host.to_owned(),
    ]
}

/// The option that caps the connections the proxy serves at once (ADR-0117 decision 4), appended
/// to [`command_args`] by the guest with the cap it puts in the claim's table.
#[must_use]
pub fn limit_args(max_connections: u32) -> Vec<String> {
    vec!["--max-connections".into(), max_connections.to_string()]
}

/// The option that arms the proxy (ADR-0069 decision 7), appended to [`command_args`] only for a claim whose traps
/// are armed: under `off` the argument list is what it always was.
#[must_use]
pub fn trap_args(socket: &Path) -> Vec<String> {
    vec!["--trap-socket".into(), socket.display().to_string()]
}

/// Start the proxy as `uid:gid` and wait for its ready line, at most `timeout`.
///
/// # Errors
/// A spawn failure, an exit before ready, or the timeout: the claim must not start.
pub async fn spawn(
    binary: &Path,
    args: &[String],
    uid: u32,
    gid: u32,
    timeout: std::time::Duration,
) -> anyhow::Result<tokio::process::Child> {
    let mut child = tokio::process::Command::new(binary)
        .args(args)
        .uid(uid)
        .gid(gid)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| anyhow::anyhow!("spawning the egress proxy {}: {e}", binary.display()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("the egress proxy's stdout was not captured"))?;
    let mut lines = tokio::io::BufReader::new(stdout).lines();
    let ready = tokio::time::timeout(timeout, lines.next_line()).await;
    match ready {
        Ok(Ok(Some(line))) if line.starts_with(READY_LINE) => Ok(child),
        Ok(Ok(other)) => {
            let _ = child.start_kill();
            anyhow::bail!("the egress proxy did not report ready (got {other:?})")
        }
        Ok(Err(e)) => {
            let _ = child.start_kill();
            anyhow::bail!("reading the egress proxy's ready line: {e}")
        }
        Err(_) => {
            let _ = child.start_kill();
            anyhow::bail!("the egress proxy did not report ready within {timeout:?}")
        }
    }
}

/// What the proxy does first, before anything is read or bound, each step logged once it took.
///
/// # Errors
/// Either step failed: no proxy.
fn harden() -> anyhow::Result<()> {
    // First of all: nobody but root may trace this process or read its memory, environment or
    // descriptors, its own uid included (ADR-0110 decision 5). The tokens it fetches live
    // here and nowhere else. Not undumpable, no proxy.
    undumpable().map_err(|e| anyhow::anyhow!("the egress proxy does not start: {e:#}"))?;
    tracing::info!(
        "not dumpable: no process but root's may trace it or read its memory (ADR-0110)"
    );
    // Then: this process runs beside the jail and parses what the workload sends, and no
    // packet filter sees a socket that is not inet. It opens unix and inet sockets and no
    // other kind, so every other family is closed to it for good, as to the workload
    // (ADR-0051). No filter, no proxy.
    crate::seccomp::restrict_families()
        .map_err(|e| anyhow::anyhow!("the egress proxy does not start: {e:#}"))?;
    tracing::info!("address families restricted to unix and inet (seccomp, all threads)");
    Ok(())
}

/// Make this process non-dumpable, `prctl(PR_SET_DUMPABLE, 0)` (ADR-0110 decision 5), and
/// prove it took: the private files of its `/proc/<pid>` (`mem`, `environ`, `fd`) become
/// root's, and no process of any uid but root may `ptrace` it or read them, whatever Yama's
/// scope. The kernel resets
/// the attribute on `execve` when the credentials did not change, which is why the proxy sets it
/// itself and the guest's spawn cannot.
///
/// # Errors
/// The call failed, the attribute reads back dumpable, or this is not Linux: the proxy does not
/// start.
#[cfg(target_os = "linux")]
pub fn undumpable() -> anyhow::Result<()> {
    nix::sys::prctl::set_dumpable(false)
        .map_err(|e| anyhow::anyhow!("prctl(PR_SET_DUMPABLE, 0) failed: {e}"))?;
    let dumpable = nix::sys::prctl::get_dumpable()
        .map_err(|e| anyhow::anyhow!("prctl(PR_GET_DUMPABLE) failed: {e}"))?;
    anyhow::ensure!(
        !dumpable,
        "the process still reads as dumpable after PR_SET_DUMPABLE 0"
    );
    Ok(())
}

/// Not Linux: no `prctl`, no substitute (ADR-0110 decision 5).
///
/// # Errors
/// Always.
#[cfg(not(target_os = "linux"))]
pub fn undumpable() -> anyhow::Result<()> {
    anyhow::bail!("PR_SET_DUMPABLE needs Linux, not {}", std::env::consts::OS)
}

/// Run the role: read the routes, the gateways and the phantom, obtain the claim SVID (one
/// source for the broker's client and the gateways' tunnels), listen, say so.
///
/// # Errors
/// Anything missing: no routes, gateways or phantom file, no Workload API, the port taken.
pub async fn run(args: EgressArgs) -> anyhow::Result<()> {
    harden()?;
    let routes: Vec<Route> = serde_json::from_slice(&std::fs::read(&args.routes)?)?;
    let routes = Routes::new(routes)?;
    let gateways: Vec<Endpoint> = serde_json::from_slice(&std::fs::read(&args.gateways)?)?;
    let phantom = Phantom::parse(&std::fs::read_to_string(&args.phantom_file)?)?;
    anyhow::ensure!(
        args.listen.ip().is_loopback(),
        "the egress proxy listens on loopback only; got {}",
        args.listen
    );
    let source = crate::client::workload_api_source(&args.workload_api_socket).await?;
    let client = SandboxClient::with_material(&args.mediatore_url, source.clone())?;
    let dialer = if gateways.is_empty() {
        tracing::warn!(
            "no egress gateway listed: upstreams are dialled directly (ADR-0028 decision 3 applies once the environment has gateways)"
        );
        Dialer::Direct
    } else {
        let forwarder = Forwarder::new(gateways, source)?;
        tracing::info!(
            gateways = ?forwarder.gateways().iter().map(ToString::to_string).collect::<Vec<_>>(),
            gateway_id = %forwarder.gateway_id(),
            "upstreams are tunnelled through the egress gateways as the claim"
        );
        Dialer::Gateways(forwarder)
    };
    let listener = TcpListener::bind(args.listen).await?;
    let addr = listener.local_addr()?;
    // The CA is read here, by the proxy as the sandbox user: a file it cannot read, or one
    // with no certificate, ends the claim before the jail starts (fail closed).
    let upstream_ca = match &args.upstream_ca {
        Some(path) => Some(
            std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("reading --upstream-ca {}: {e}", path.display()))?,
        ),
        None => None,
    };
    // The traps (ADR-0069): the draw from the guest and the matcher over it, before the proxy says anything. A proxy
    // that cannot be armed ends here, with no ready line, so the guest starts no jail on it.
    let traps = match &args.trap_socket {
        Some(path) => {
            let (drawn, pending) = TrapLink::connect(path).await?;
            Some((TrapPlan::new(&drawn, &routes)?, pending))
        }
        None => None,
    };
    let proxy = Proxy::with_upstream_trust(
        routes,
        phantom,
        Arc::new(BrokerTokens { client }),
        dialer,
        upstream_ca.as_deref(),
        args.upstream_min_tls,
    )?;
    let (proxy, link) = match traps {
        Some((plan, pending)) => {
            let (patterns, mode) = (plan.patterns(), plan.mode());
            let link = pending.armed(patterns).await?;
            tracing::info!(
                patterns,
                mode = mode.as_str(),
                "traps armed: every request is checked before it is forwarded (ADR-0069)"
            );
            (proxy.with_traps(plan, link.clone()), Some(link))
        }
        None => (proxy, None),
    };
    let proxy = Arc::new(proxy);
    let max_connections = args.max_connections;
    tracing::info!(%addr, routes = proxy.routes.len(), dial = %proxy.dialer, max_connections, "egress proxy listening");
    // The one line on standard output: the guest starts the jail when it reads it.
    // The pull listener is bound before the ready line, so the guest's puller never meets a closed port.
    let pull = match (args.pull_listen, args.pull_host.clone()) {
        (Some(pull_addr), Some(pull_host)) => {
            anyhow::ensure!(
                pull_addr.ip().is_loopback() && pull_addr != args.listen,
                "the pull listener is on loopback and is not the proxy's own port; got {pull_addr}"
            );
            let pull = TcpListener::bind(pull_addr).await?;
            tracing::info!(addr = %pull.local_addr()?, host = %pull_host, "pull listener (a placed registry, for the guest's image pull)");
            Some((pull, pull_host))
        }
        _ => None,
    };
    println!("{READY_LINE} {addr}");
    let serve = async move {
        let Some((pull, pull_host)) = pull else {
            return proxy.serve_capped(listener, max_connections).await;
        };
        // Either listener ending ends the proxy, and so the claim.
        tokio::select! {
            r = proxy.clone().serve_capped(listener, max_connections) => r,
            r = proxy.clone().serve_pull(pull, pull_host) => r,
        }
    };
    let Some(link) = link else {
        return serve.await;
    };
    // The trap socket gone is the proxy gone (ADR-0069 decision 7): it can report no trip, so it serves nothing.
    tokio::select! {
        r = serve => r,
        () = link.closed() => anyhow::bail!("the trap socket closed: the proxy ends, and the claim with it (ADR-0069 decision 7)"),
    }
}

// The anonymous pull of a registry audience with no credential (ADR-0082): a header-less request first, and the
// proxy's own token flow only when the registry answers it with a Bearer challenge.

/// The longest a token host's answer may be.
const ANON_REALM_MAX_BODY: usize = 16 * 1024;
/// How long one request to a token host may take, whole.
const ANON_REALM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
/// How long a token is kept when the token host names no lifetime.
const ANON_TOKEN_DEFAULT_TTL_SECS: u64 = 60;
/// The longest a token is kept, whatever the token host says.
const ANON_TOKEN_MAX_TTL_SECS: u64 = 300;

/// The anonymous tokens a registry route with no credential has asked for: per route (its endpoint), the token the
/// registry accepted for each repository. Held in this proxy's memory only, and the proxy is per claim.
#[derive(Default)]
struct AnonPulls {
    tokens: std::sync::Mutex<HashMap<Endpoint, HashMap<String, AnonToken>>>,
}

struct AnonToken {
    value: Secret,
    until: std::time::Instant,
}

impl AnonPulls {
    /// The token kept for `repository` on `endpoint`, while it is valid.
    fn fresh(&self, endpoint: &Endpoint, repository: &str) -> Option<Secret> {
        let tokens = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokens
            .get(endpoint)?
            .get(repository)
            .filter(|t| t.until > std::time::Instant::now())
            .map(|t| t.value.clone())
    }

    fn keep(
        &self,
        endpoint: Endpoint,
        repository: String,
        value: Secret,
        ttl: std::time::Duration,
    ) {
        let mut tokens = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tokens.entry(endpoint).or_default().insert(
            repository,
            AnonToken {
                value,
                until: std::time::Instant::now() + ttl,
            },
        );
    }

    fn forget(&self, endpoint: &Endpoint, repository: &str) {
        let mut tokens = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(by_repository) = tokens.get_mut(endpoint) {
            by_repository.remove(repository);
        }
    }
}

/// `Bearer realm="…",service="…",scope="…"`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// The first `Bearer` challenge among a response's `WWW-Authenticate` headers that names a realm. A `Basic` challenge,
/// or a `Bearer` one with no realm, is `None`: the proxy answers neither.
fn bearer_challenge(headers: &http::HeaderMap) -> Option<BearerChallenge> {
    for value in headers.get_all(header::WWW_AUTHENTICATE) {
        let Ok(value) = value.to_str() else { continue };
        let value = value.trim();
        let Some(rest) = value
            .get(..7)
            .filter(|scheme| scheme.eq_ignore_ascii_case("bearer "))
            .map(|_| &value[7..])
        else {
            continue;
        };
        let (mut realm, mut service, mut scope) = (None, None, None);
        for (key, val) in challenge_params(rest) {
            match key.to_ascii_lowercase().as_str() {
                "realm" => realm = Some(val),
                "service" => service = Some(val),
                "scope" => scope = Some(val),
                _ => {}
            }
        }
        if let Some(realm) = realm {
            return Some(BearerChallenge {
                realm,
                service,
                scope,
            });
        }
    }
    None
}

/// The `key=value` and `key="quoted value"` parameters of a challenge, in order. A quoted value may hold commas and
/// backslash escapes (a scope lists actions with commas).
fn challenge_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace() || *c == ',').is_some() {}
        let mut key = String::new();
        while let Some(c) = chars.next_if(|c| *c != '=' && *c != ',') {
            key.push(c);
        }
        if chars.next_if_eq(&'=').is_none() {
            if key.trim().is_empty() {
                return out;
            }
            continue;
        }
        let mut value = String::new();
        if chars.next_if_eq(&'"').is_some() {
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => value.extend(chars.next()),
                    c => value.push(c),
                }
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',') {
                value.push(c);
            }
        }
        out.push((key.trim().to_owned(), value.trim().to_owned()));
    }
}

/// The repository a registry API path names (`/v2/<name>/manifests/…`, `blobs`, `tags`, `referrers`), or the empty
/// string for a path that names none (the `/v2/` ping): the key a token is kept under.
fn repository_of(path_and_query: &str) -> String {
    let path = path_and_query.split('?').next().unwrap_or_default();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.first() != Some(&"v2") {
        return String::new();
    }
    match segments
        .iter()
        .position(|s| matches!(*s, "manifests" | "blobs" | "tags" | "referrers"))
    {
        Some(end) if end > 1 => segments[1..end].join("/"),
        _ => String::new(),
    }
}

/// Why a challenge's realm is not contacted.
#[derive(Debug, PartialEq, Eq)]
enum RealmRefusal {
    /// Not a URL with an authority.
    Malformed,
    /// Not `https`.
    NotHttps,
    /// Its host and port are not a route of the claim with no credential.
    NotARoute,
}

impl RealmRefusal {
    const fn reason(&self) -> &'static str {
        match self {
            Self::Malformed => "the realm is not a URL the proxy can use",
            Self::NotHttps => "the realm is not https",
            Self::NotARoute => {
                "the realm's host is not a route of this claim with no credential: list it in the policy's egress"
            }
        }
    }
}

/// The route a challenge's realm names, when the proxy may contact it: `https`, and a host and port that are the
/// endpoint of a route of this claim with no credential (the registry's own, or a policy's direct egress). Any other
/// realm is never opened, whatever the registry says.
fn realm_route<'a>(routes: &'a Routes, realm: &str) -> Result<&'a Route, RealmRefusal> {
    let uri: http::Uri = realm.parse().map_err(|_| RealmRefusal::Malformed)?;
    let host = uri.host().ok_or(RealmRefusal::Malformed)?;
    if uri.scheme_str() != Some("https") {
        return Err(RealmRefusal::NotHttps);
    }
    let endpoint: Endpoint = format!("{host}:{}", uri.port_u16().unwrap_or(443))
        .parse()
        .map_err(|_| RealmRefusal::Malformed)?;
    routes
        .by_endpoint
        .get(&endpoint)
        .filter(|r| r.credential == Credential::None)
        .ok_or(RealmRefusal::NotARoute)
}

/// Percent-encoded for a query value: everything but the unreserved characters.
fn query_encode(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The token a token host's answer holds (`token`, or `access_token`) and the lifetime it names, if any.
fn anonymous_token(body: &[u8]) -> Option<(Secret, Option<u64>)> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let token = ["token", "access_token"]
        .iter()
        .find_map(|k| v.get(k).and_then(serde_json::Value::as_str))
        .filter(|t| !t.is_empty())?;
    Some((
        Secret(token.to_owned()),
        v.get("expires_in").and_then(serde_json::Value::as_u64),
    ))
}

/// How long a token is kept: what its host says, at most [`ANON_TOKEN_MAX_TTL_SECS`], and
/// [`ANON_TOKEN_DEFAULT_TTL_SECS`] when it says nothing.
fn anonymous_token_ttl(expires_in: Option<u64>) -> std::time::Duration {
    std::time::Duration::from_secs(
        expires_in
            .unwrap_or(ANON_TOKEN_DEFAULT_TTL_SECS)
            .min(ANON_TOKEN_MAX_TTL_SECS),
    )
}

/// `Authorization: Bearer <token>`, as the proxy places it. `None` for a token that is not a header value.
fn bearer_placement(token: &Secret) -> Option<Placement> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.0)).ok()?;
    value.set_sensitive(true);
    Some(Placement {
        header: header::AUTHORIZATION,
        value,
        extra: Vec::new(),
    })
}

/// The puller's request again, with no body (a pull request has none), to be sent once more.
fn pull_request_from(parts: &http::request::Parts) -> Request<Full<Bytes>> {
    let mut again = Request::new(Full::new(Bytes::new()));
    *again.method_mut() = parts.method.clone();
    *again.uri_mut() = parts.uri.clone();
    *again.version_mut() = parts.version;
    *again.headers_mut() = parts.headers.clone();
    again
}

impl Proxy {
    /// A pull request on a registry route with no credential (ADR-0082): sent with no header, as such a route always
    /// was. A registry that answers it with anything but `401` is open and no token is fetched. A `401` with a Bearer
    /// challenge starts the anonymous token flow ([`Self::challenge_and_retry`]); a token kept from an earlier
    /// challenge for the same repository goes first, so a pull of many blobs is not a `401` each.
    async fn pull_anonymous(
        &self,
        dialer: &Dialer,
        parts: &http::request::Parts,
        forward: &Forward<'_>,
    ) -> Response<Body> {
        let endpoint = &forward.route.endpoint;
        let repository = repository_of(&forward.path_and_query);
        if let Some(placement) = self
            .anon
            .fresh(endpoint, &repository)
            .and_then(|t| bearer_placement(&t))
        {
            let resp = self
                .handle_tunnelled_as(
                    dialer,
                    pull_request_from(parts),
                    forward.clone(),
                    &Guard::default(),
                    Some(placement),
                )
                .await;
            if resp.status() != StatusCode::UNAUTHORIZED {
                return resp;
            }
            // The registry stopped accepting it: forget it and ask again through the challenge.
            self.anon.forget(endpoint, &repository);
            return self
                .challenge_and_retry(dialer, parts, forward, &repository, resp)
                .await;
        }
        let resp = self
            .handle_tunnelled(
                dialer,
                pull_request_from(parts),
                forward.clone(),
                &Guard::default(),
            )
            .await;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return resp;
        }
        self.challenge_and_retry(dialer, parts, forward, &repository, resp)
            .await
    }

    /// `first` was a `401`. With a Bearer challenge whose realm the proxy may contact, fetch an anonymous token from it
    /// and send the request once more with it; the answer to that is final. Any other `401` is returned as it came, and
    /// a refused or failed token fetch leaves it standing, with the reason in the proxy's log.
    async fn challenge_and_retry(
        &self,
        dialer: &Dialer,
        parts: &http::request::Parts,
        forward: &Forward<'_>,
        repository: &str,
        first: Response<Body>,
    ) -> Response<Body> {
        let Some(challenge) = bearer_challenge(first.headers()) else {
            return first;
        };
        let route = forward.route;
        let (token, ttl) = match self.anonymous_realm_token(dialer, &challenge).await {
            Ok(t) => t,
            Err(why) => {
                tracing::warn!(registry = %route.endpoint, reason = why, "the registry asked for a token and none was fetched; its 401 stands");
                return first;
            }
        };
        let Some(placement) = bearer_placement(&token) else {
            tracing::warn!(registry = %route.endpoint, "the token the realm gave is not a header value; the registry's 401 stands");
            return first;
        };
        self.anon
            .keep(route.endpoint.clone(), repository.to_owned(), token, ttl);
        self.handle_tunnelled_as(
            dialer,
            pull_request_from(parts),
            forward.clone(),
            &Guard::default(),
            Some(placement),
        )
        .await
    }

    /// One anonymous token from `challenge`'s realm (ADR-0082 decisions 3 and 4): a `GET` of the realm with the
    /// challenge's service and scope, no credential header, through the same dialer as any request of this claim (so
    /// the gateway's authorizer decides it), no redirect followed, the answer capped.
    async fn anonymous_realm_token(
        &self,
        dialer: &Dialer,
        challenge: &BearerChallenge,
    ) -> Result<(Secret, std::time::Duration), &'static str> {
        let realm = realm_route(&self.routes, &challenge.realm).map_err(|e| e.reason())?;
        let uri: http::Uri = challenge
            .realm
            .parse()
            .map_err(|_| "the realm is not a URL")?;
        let mut query = uri.query().map(str::to_owned).unwrap_or_default();
        for (name, value) in [("service", &challenge.service), ("scope", &challenge.scope)] {
            if let Some(value) = value {
                if !query.is_empty() {
                    query.push('&');
                }
                query.push_str(name);
                query.push('=');
                query.push_str(&query_encode(value));
            }
        }
        // The realm's path is held to the token host's rules as any request of the claim is:
        // the registry chose it, and a route with rules admits only what they name.
        if !mediatore_proto::path_is_canonical(uri.path()) || !realm.admits("GET", uri.path()) {
            return Err("the realm's path is outside the rules of its route");
        }
        let target = if query.is_empty() {
            uri.path().to_owned()
        } else {
            format!("{}?{query}", uri.path())
        };
        let req = Request::builder()
            .method(Method::GET)
            .uri(target)
            .header(header::HOST, host_header(&realm.endpoint))
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("mediatore-egress-proxy/", env!("CARGO_PKG_VERSION")),
            )
            .body(Full::new(Bytes::new()))
            .map_err(|_| "the realm request could not be built")?;
        let sent = tokio::time::timeout(
            ANON_REALM_TIMEOUT,
            connect_and_send(dialer, &realm.endpoint, self.tls_for(realm), req),
        )
        .await;
        let Ok(Ok((resp, _via))) = sent else {
            return Err("the token host could not be reached");
        };
        // A redirect is not followed: it would leave the hosts the claim's allowlist names.
        if resp.status() != StatusCode::OK {
            return Err("the token host did not answer 200");
        }
        let body = tokio::time::timeout(
            ANON_REALM_TIMEOUT,
            Limited::new(resp.into_body(), ANON_REALM_MAX_BODY).collect(),
        )
        .await;
        let Ok(Ok(body)) = body else {
            return Err("the token host's answer was too large or could not be read");
        };
        let (token, expires_in) =
            anonymous_token(&body.to_bytes()).ok_or("the token host's answer holds no token")?;
        Ok((token, anonymous_token_ttl(expires_in)))
    }
}

#[cfg(test)]
mod tests {
    //! Every test that builds a trust domain (`TestCa::new`, or the stand-in broker of
    //! `client::testing`) runs twice (`mediatore_testkit::each_trust_domain!`): `<name>::p256`
    //! and `<name>::ml_dsa_65`, the CA and every SVID on that algorithm (roadmap 19 phase 2).

    use super::*;
    use mediatore_proto::{Credential, EndpointRule};

    fn route(audience: &str, endpoint: &str, rules: &[(&str, &str)]) -> Route {
        Route {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            traps_body: mediatore_proto::trip::TrapsBody::Match,
            audience: Some(audience.into()),
            endpoint: endpoint.parse().unwrap(),
            rules: rules
                .iter()
                .map(|(m, p)| EndpointRule {
                    method: (*m).into(),
                    path: (*p).into(),
                })
                .collect(),
            ca_pem: None,
            credential: Credential::Token,
            credential_header: None,
            inject_port: None,
            pull_only: false,
        }
    }

    struct NoTokens;

    #[async_trait::async_trait]
    impl TokenSource for NoTokens {
        async fn token(&self, _: &str) -> anyhow::Result<TokenResponse> {
            anyhow::bail!("no tokens in this test")
        }
    }

    /// Everything logged at INFO and above while `f` runs, as plain text.
    fn captured(f: impl FnOnce()) -> String {
        use std::sync::Mutex;
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn the_tls_1_2_opt_in_warns_once_at_start_that_the_route_is_classical() {
        let build = |min| {
            Proxy::with_upstream_trust(
                Routes::new(vec![route("public", "api.example.com:443", &[])]).unwrap(),
                phantom(),
                Arc::new(NoTokens),
                Dialer::Direct,
                None,
                min,
            )
            .unwrap();
        };
        let out = captured(|| build(UpstreamTls::Tls12));
        let warnings: Vec<&str> = out.lines().filter(|l| l.contains("WARN")).collect();
        assert_eq!(warnings.len(), 1, "once, at start: {out}");
        assert!(warnings[0].contains("K-3"), "{}", warnings[0]);
        assert!(warnings[0].contains("classical"), "{}", warnings[0]);
        assert!(
            warnings[0].contains("MEDIATORE_EGRESS_MIN_TLS"),
            "{}",
            warnings[0]
        );
        assert!(
            !captured(|| build(UpstreamTls::Tls13)).contains("K-3"),
            "the default says nothing"
        );
    }

    #[test]
    fn a_route_with_a_ca_is_trusted_through_that_ca_alone_and_a_bad_one_refuses_the_proxy() {
        let private = Route {
            ca_pem: Some(mediatore_testkit::fixture_ca_pem()),
            ..route("internal-git", "git.home.example:443", &[])
        };
        let public = route("public", "api.example.com:443", &[]);
        let proxy = Proxy::with_webpki_roots(
            Routes::new(vec![private.clone(), public.clone()]).unwrap(),
            phantom(),
            Arc::new(NoTokens),
            Dialer::Direct,
        )
        .unwrap();
        let for_private = proxy.tls_for(&private);
        let for_public = proxy.tls_for(&public);
        assert!(
            Arc::ptr_eq(&for_public, &proxy.tls),
            "no ca_pem: the default roots"
        );
        assert!(
            !Arc::ptr_eq(&for_private, &proxy.tls),
            "a ca_pem: a config of its own, never the default roots as well"
        );
        assert_eq!(for_private.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(for_public.alpn_protocols, vec![b"http/1.1".to_vec()]);

        let broken = Route {
            ca_pem: Some("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n".into()),
            ..route("internal-git", "git.home.example:443", &[])
        };
        let err = Proxy::with_webpki_roots(
            Routes::new(vec![broken]).unwrap(),
            phantom(),
            Arc::new(NoTokens),
            Dialer::Direct,
        )
        .err()
        .expect("a CA that is not a certificate refuses the proxy")
        .to_string();
        assert!(err.contains("git.home.example:443"), "{err}");
        let empty = Route {
            ca_pem: Some(String::new()),
            ..route("internal-git", "git.home.example:443", &[])
        };
        assert!(
            Proxy::with_webpki_roots(
                Routes::new(vec![empty]).unwrap(),
                phantom(),
                Arc::new(NoTokens),
                Dialer::Direct,
            )
            .is_err(),
            "an empty ca_pem is not the Mozilla roots; it is a refusal"
        );
    }

    #[test]
    fn a_hybrid_only_route_gets_the_hybrid_alone_and_a_trust_that_cannot_be_narrowed_refuses_it() {
        use mediatore_proto::tls::KeyExchange;
        let groups = |cfg: &rustls::ClientConfig| -> Vec<rustls::NamedGroup> {
            cfg.crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect()
        };
        let only = Route {
            key_exchange: KeyExchange::HybridOnly,
            ..route("model", "api.example.com:443", &[])
        };
        let only_ca = Route {
            key_exchange: KeyExchange::HybridOnly,
            ca_pem: Some(mediatore_testkit::fixture_ca_pem()),
            ..route("internal-git", "git.home.example:443", &[])
        };
        let first = route("public", "pypi.example.com:443", &[]);
        let proxy = Proxy::with_webpki_roots(
            Routes::new(vec![only.clone(), only_ca.clone(), first.clone()]).unwrap(),
            phantom(),
            Arc::new(NoTokens),
            Dialer::Direct,
        )
        .unwrap();
        for r in [&only, &only_ca] {
            let cfg = proxy.tls_for(r);
            assert_eq!(groups(&cfg), vec![rustls::NamedGroup::X25519MLKEM768]);
            assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        }
        assert!(Arc::ptr_eq(&proxy.tls_for(&first), &proxy.tls));
        assert!(
            groups(&proxy.tls).len() > 1,
            "hybrid-first keeps the fallback"
        );
        // A proxy over a trust handed in whole cannot narrow it: the route is refused, never
        // reached with the classical fallback in its place.
        let err = Proxy::new(
            Routes::new(vec![only]).unwrap(),
            phantom(),
            Arc::new(NoTokens),
            mediatore_proto::tls::https_client_config(),
            Dialer::Direct,
        )
        .err()
        .expect("fail closed")
        .to_string();
        assert!(
            err.contains("api.example.com:443") && err.contains("hybrid-only"),
            "{err}"
        );
        // With its own CA it needs nothing from the trust handed in.
        assert!(
            Proxy::new(
                Routes::new(vec![only_ca]).unwrap(),
                phantom(),
                Arc::new(NoTokens),
                mediatore_proto::tls::https_client_config(),
                Dialer::Direct,
            )
            .is_ok()
        );
    }

    fn routes() -> Routes {
        Routes::new(vec![
            route(
                "internal-git",
                "git.home.example:443",
                &[
                    ("GET", "/platform/**"),
                    ("POST", "/platform/*/git-receive-pack"),
                ],
            ),
            route("grafana", "grafana.home.example:443", &[]),
            route("grafana", "grafana.home.example:8443", &[]),
            route("data", "192.0.2.10:8443", &[]),
            route("data6", "[2001:db8::1]:8443", &[]),
        ])
        .unwrap()
    }

    fn phantom() -> Phantom {
        Phantom::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap()
    }

    #[tokio::test]
    async fn a_connection_past_the_cap_waits_unanswered_until_one_ends() {
        // ADR-0117 decision 4: with a cap of one, a second connection is not accepted (no task,
        // no answer) while the first is open, and is served the moment the first ends.
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let proxy = Arc::new(
            Proxy::with_webpki_roots(routes(), phantom(), Arc::new(NoTokens), Dialer::Direct)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(proxy.serve_capped(listener, 1));
        let first = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Let the proxy take the first one before the second arrives.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second
            .write_all(
                b"GET /nowhere.test/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let early =
            tokio::time::timeout(std::time::Duration::from_millis(300), second.read(&mut buf))
                .await;
        assert!(
            early.is_err(),
            "the second connection was answered past the cap"
        );
        drop(first);
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), second.read(&mut buf))
            .await
            .expect("served once the first ended")
            .unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 "), "{:?}", &buf[..n]);
        task.abort();
    }

    #[test]
    fn the_phantom_is_256_random_bits_as_hex_and_prints_redacted() {
        let a = Phantom::generate().unwrap();
        let b = Phantom::generate().unwrap();
        assert_eq!(a.expose().len(), 64);
        assert!(a.expose().chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
        assert_eq!(format!("{a:?}"), "Phantom([redacted])");
        assert!(Phantom::parse("  \n").is_err());
        assert_eq!(Phantom::parse(" abc \n").unwrap().expose(), "abc");
    }

    #[test]
    fn the_host_segment_names_the_route_by_endpoint_or_by_a_host_on_one_route() {
        let r = routes();
        assert_eq!(
            r.resolve("git.home.example").unwrap().audience_label(),
            "internal-git"
        );
        assert_eq!(
            r.resolve("git.home.example:443").unwrap().audience_label(),
            "internal-git"
        );
        assert!(
            r.resolve("git.home.example:8443").is_none(),
            "that port is not declared"
        );
        assert!(
            r.resolve("grafana.home.example").is_none(),
            "two ports for the host: the request must name one"
        );
        assert_eq!(
            r.resolve("grafana.home.example:8443")
                .unwrap()
                .endpoint
                .port,
            8443
        );
        assert_eq!(r.resolve("192.0.2.10").unwrap().audience_label(), "data");
        assert_eq!(
            r.resolve("[2001:db8::1]:8443").unwrap().audience_label(),
            "data6"
        );
        assert_eq!(
            r.resolve("[2001:db8::1]").unwrap().audience_label(),
            "data6"
        );
        assert!(r.resolve("evil.example").is_none());
        assert!(r.resolve("").is_none());
        assert_eq!(r.len(), 5);
        assert!(!r.is_empty());
    }

    #[test]
    fn an_endpoint_on_two_routes_is_refused() {
        let err = Routes::new(vec![
            route("a", "api.home.example:443", &[]),
            route("b", "api.home.example:443", &[]),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("two routes"), "{err}");
    }

    #[test]
    fn the_phantom_is_swapped_a_bare_request_is_forwarded_and_a_foreign_bearer_is_refused() {
        let r = routes();
        let p = phantom();
        let with_phantom = format!("Bearer {}", p.expose());
        let f = judge(
            &r,
            &p,
            &Method::GET,
            "/git.home.example/platform/services.git/info/refs?service=git-upload-pack",
            Some(with_phantom.as_bytes()),
        )
        .unwrap();
        assert_eq!(f.route.audience_label(), "internal-git");
        assert_eq!(
            f.path_and_query,
            "/platform/services.git/info/refs?service=git-upload-pack"
        );
        assert!(f.inject, "the phantom is replaced by the audience's token");

        let bare = judge(&r, &p, &Method::GET, "/git.home.example/platform/x", None).unwrap();
        assert!(!bare.inject, "no header: forwarded without a credential");

        let foreign = judge(
            &r,
            &p,
            &Method::GET,
            "/git.home.example/platform/x",
            Some(b"Bearer someone-elses"),
        )
        .unwrap_err();
        assert_eq!(
            foreign,
            Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential")
        );
        let basic = judge(
            &r,
            &p,
            &Method::GET,
            "/git.home.example/platform/x",
            Some(b"Basic abc"),
        )
        .unwrap_err();
        assert_eq!(basic.status, StatusCode::UNAUTHORIZED);
        // A prefix or a suffix of the phantom is not the phantom.
        let partial = format!("Bearer {}x", p.expose());
        assert_eq!(
            judge(
                &r,
                &p,
                &Method::GET,
                "/git.home.example/platform/x",
                Some(partial.as_bytes())
            )
            .unwrap_err()
            .status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn on_a_route_without_a_credential_the_phantom_is_dropped_and_a_foreign_bearer_still_refused() {
        // A bundle's direct egress entry (no audience) and a `via: none` audience, both
        // `credential: none` (ADR-0025 decision 8).
        let r = Routes::new(vec![
            Route {
                audience: None,
                credential: Credential::None,
                ..route("-", "repo.home.example:443", &[])
            },
            Route {
                credential: Credential::None,
                ..route("public", "api.example.com:443", &[("GET", "/repos/**")])
            },
            route("internal-git", "git.home.example:443", &[]),
        ])
        .unwrap();
        let p = phantom();
        let with_phantom = format!("Bearer {}", p.expose());
        for host in ["repo.home.example", "api.example.com"] {
            let f = judge(
                &r,
                &p,
                &Method::GET,
                &format!("/{host}/repos/x"),
                Some(with_phantom.as_bytes()),
            )
            .unwrap();
            assert!(
                !f.inject,
                "{host}: the phantom is dropped, nothing goes in its place"
            );
            let bare = judge(&r, &p, &Method::GET, &format!("/{host}/repos/x"), None).unwrap();
            assert!(!bare.inject);
            let foreign = judge(
                &r,
                &p,
                &Method::GET,
                &format!("/{host}/repos/x"),
                Some(b"Bearer baked-into-the-image"),
            )
            .unwrap_err();
            assert_eq!(
                foreign,
                Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"),
                "{host}: an image's own credential is refused on every route"
            );
        }
        // The rules on a `via: none` audience still apply.
        assert_eq!(
            judge(&r, &p, &Method::DELETE, "/api.example.com/repos/x", None).unwrap_err(),
            Refusal::new(StatusCode::FORBIDDEN, "outside_rules")
        );
        // A route with a token keeps injecting beside them.
        let f = judge(
            &r,
            &p,
            &Method::GET,
            "/git.home.example/x",
            Some(with_phantom.as_bytes()),
        )
        .unwrap();
        assert!(f.inject);
        assert_eq!(f.route.audience_label(), "internal-git");
    }

    #[test]
    fn a_route_that_injects_without_an_audience_is_refused() {
        let err = Routes::new(vec![Route {
            audience: None,
            ..route("-", "repo.home.example:443", &[])
        }])
        .unwrap_err()
        .to_string();
        assert!(err.contains("names no audience"), "{err}");
        assert!(
            Routes::new(vec![Route {
                audience: None,
                credential: Credential::None,
                ..route("-", "repo.home.example:443", &[])
            }])
            .is_ok(),
            "no credential: no audience needed"
        );
    }

    #[test]
    fn the_phantom_in_a_routes_named_header_is_recognised_and_that_header_is_owned_everywhere() {
        // An audience `via: secret` with `x-api-key` (ADR-0032 decisions 2 and 3).
        let r = Routes::new(vec![
            Route {
                credential_header: Some("x-api-key".into()),
                ..route(
                    "anthropic",
                    "api.anthropic.com:443",
                    &[("POST", "/v1/messages")],
                )
            },
            route("internal-git", "git.home.example:443", &[]),
        ])
        .unwrap();
        assert_eq!(
            r.owned_headers(),
            &[header::AUTHORIZATION, HeaderName::from_static("x-api-key")]
        );
        let p = phantom();
        let key = HeaderName::from_static("x-api-key");
        let mut in_key = http::HeaderMap::new();
        in_key.insert(key.clone(), HeaderValue::from_str(p.expose()).unwrap());
        let f = judge_headers(
            &r,
            &p,
            &Method::POST,
            "/api.anthropic.com/v1/messages",
            &in_key,
        )
        .unwrap();
        assert!(
            f.inject,
            "the phantom in x-api-key is the phantom presented"
        );
        let mut as_bearer = http::HeaderMap::new();
        as_bearer.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", p.expose())).unwrap(),
        );
        assert!(
            judge_headers(
                &r,
                &p,
                &Method::POST,
                "/api.anthropic.com/v1/messages",
                &as_bearer
            )
            .unwrap()
            .inject,
            "and in Authorization, as before"
        );
        // A key of the image's own, in the named header, is refused on this route and on
        // every other: the header is the proxy's wherever a request goes.
        let mut foreign = http::HeaderMap::new();
        foreign.insert(
            key.clone(),
            HeaderValue::from_static("sk-baked-into-the-image"),
        );
        for path in ["/api.anthropic.com/v1/messages", "/git.home.example/x"] {
            assert_eq!(
                judge_headers(&r, &p, &Method::POST, path, &foreign).unwrap_err(),
                Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"),
                "{path}"
            );
        }
        // The phantom in one owned header and a foreign value in another: refused.
        let mut mixed = as_bearer.clone();
        mixed.insert(key, HeaderValue::from_static("sk-other"));
        assert_eq!(
            judge_headers(
                &r,
                &p,
                &Method::POST,
                "/api.anthropic.com/v1/messages",
                &mixed
            )
            .unwrap_err()
            .status,
            StatusCode::UNAUTHORIZED
        );
        // A header no route names passes through judgement untouched.
        let mut other = http::HeaderMap::new();
        other.insert(
            HeaderName::from_static("x-trace"),
            HeaderValue::from_static("t"),
        );
        assert!(
            !judge_headers(&r, &p, &Method::GET, "/git.home.example/x", &other)
                .unwrap()
                .inject
        );
        // A route naming something that is not a header name refuses the proxy.
        assert!(
            Routes::new(vec![Route {
                credential_header: Some("not a header".into()),
                ..route("a", "a.example.com:443", &[])
            }])
            .is_err()
        );
    }

    #[test]
    fn a_placement_puts_the_credential_where_the_broker_said_with_its_extra_headers() {
        let subject = mediatore_proto::Subject {
            issuer: "https://idp.example".into(),
            id: "octocat".into(),
            display: None,
        };
        let keyed = TokenResponse {
            access_token: "sk-real".into(),
            token_type: "Header".into(),
            expires_at: Timestamp::now() + SignedDuration::from_mins(10),
            audience: "anthropic".into(),
            subject: subject.clone(),
            header: Some("x-api-key".into()),
            extra_headers: vec![mediatore_proto::HeaderPair {
                name: "anthropic-beta".into(),
                value: "oauth-2025-04-20".into(),
            }],
        };
        let p = Placement::from_response(&keyed).unwrap();
        assert_eq!(p.header, HeaderName::from_static("x-api-key"));
        assert_eq!(p.value, HeaderValue::from_static("sk-real"));
        assert_eq!(p.extra[0].0, HeaderName::from_static("anthropic-beta"));
        let bearer = TokenResponse {
            header: None,
            token_type: "Bearer".into(),
            extra_headers: vec![],
            ..keyed.clone()
        };
        let b = Placement::from_response(&bearer).unwrap();
        assert_eq!(b.header, header::AUTHORIZATION);
        assert_eq!(b.value, HeaderValue::from_static("Bearer sk-real"));
        assert!(
            Placement::from_response(&TokenResponse {
                access_token: "line\nbreak".into(),
                ..keyed
            })
            .is_err(),
            "a value the wire cannot carry is an error, never forwarded bare"
        );
    }

    /// A token source that counts its fetches per audience. Each fetch gives way once, so
    /// requests that arrive together do overlap; a fetch for `held` waits inside the source
    /// until `release`, having said so on `entered`.
    struct Fetches {
        by_audience: Mutex<HashMap<String, usize>>,
        /// How long a token it hands out is good for.
        ttl: SignedDuration,
        /// How many fetches fail before one answers.
        failures: AtomicUsize,
        held: Option<&'static str>,
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    impl Fetches {
        fn new() -> Self {
            Self {
                by_audience: Mutex::new(HashMap::new()),
                ttl: SignedDuration::from_mins(10),
                failures: AtomicUsize::new(0),
                held: None,
                entered: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
            }
        }

        fn fetched(&self, audience: &str) -> usize {
            self.by_audience
                .lock()
                .unwrap()
                .get(audience)
                .copied()
                .unwrap_or(0)
        }
    }

    #[async_trait::async_trait]
    impl TokenSource for Fetches {
        async fn token(&self, audience: &str) -> anyhow::Result<TokenResponse> {
            *self
                .by_audience
                .lock()
                .unwrap()
                .entry(audience.to_owned())
                .or_default() += 1;
            if self.held == Some(audience) {
                self.entered.notify_one();
                self.release.notified().await;
            } else {
                tokio::task::yield_now().await;
            }
            // One test task drives the source: load then subtract cannot race.
            if self.failures.load(Ordering::SeqCst) > 0 {
                self.failures.fetch_sub(1, Ordering::SeqCst);
                anyhow::bail!("the broker is away");
            }
            Ok(TokenResponse {
                access_token: format!("token-for-{audience}"),
                token_type: "Bearer".into(),
                expires_at: Timestamp::now() + self.ttl,
                audience: audience.into(),
                subject: mediatore_proto::Subject {
                    issuer: "https://idp.example".into(),
                    id: "octocat".into(),
                    display: None,
                },
                header: None,
                extra_headers: vec![],
            })
        }
    }

    #[tokio::test]
    async fn requests_arriving_together_for_one_audience_fetch_its_token_once() {
        // The claim's rate limit: single flight per audience.
        let cache = TokenCache::default();
        let src = Fetches::new();
        let (a, b, c, d) = tokio::join!(
            cache.placement(&src, "github"),
            cache.placement(&src, "github"),
            cache.placement(&src, "github"),
            cache.placement(&src, "github"),
        );
        for placed in [a, b, c, d] {
            assert!(
                placed.is_ok_and(|p| p.value.as_bytes() == b"Bearer token-for-github"),
                "every request is given the one token"
            );
        }
        assert_eq!(src.fetched("github"), 1, "four requests, one fetch");
        assert!(cache.placement(&src, "github").await.is_ok());
        assert_eq!(
            src.fetched("github"),
            1,
            "and it is served again while fresh"
        );
    }

    #[tokio::test]
    async fn a_fresh_token_is_served_while_another_audiences_fetch_is_still_out() {
        let cache = TokenCache::default();
        let src = Fetches {
            held: Some("slow"),
            ..Fetches::new()
        };
        assert!(cache.placement(&src, "fresh").await.is_ok());
        assert_eq!(src.fetched("fresh"), 1);

        // The fetch for `slow` is driven until it is inside the source, and left there.
        let slow = cache.placement(&src, "slow");
        tokio::pin!(slow);
        tokio::select! {
            biased;
            _ = &mut slow => panic!("the held fetch must not finish before it is released"),
            () = src.entered.notified() => {}
        }

        // One poll is all a fresh token needs: nothing it waits for is held by the other audience.
        let served = tokio::select! {
            biased;
            placed = cache.placement(&src, "fresh") => placed,
            () = std::future::ready(()) => {
                panic!("a fresh token waited behind another audience's fetch")
            }
        };
        assert!(
            served.is_ok_and(|p| p.value.as_bytes() == b"Bearer token-for-fresh"),
            "the cached token is the one served"
        );
        assert_eq!(src.fetched("fresh"), 1, "and it was not fetched again");

        src.release.notify_one();
        assert!(slow.await.is_ok(), "the held fetch ends once released");
        assert_eq!(src.fetched("slow"), 1);
    }

    #[tokio::test]
    async fn a_failed_fetch_caches_nothing_and_fails_the_request() {
        let cache = TokenCache::default();
        let src = Fetches {
            failures: AtomicUsize::new(1),
            ..Fetches::new()
        };
        assert!(
            cache.placement(&src, "github").await.is_err(),
            "no token, no placement: the request fails closed"
        );
        assert!(
            cache.placement(&src, "github").await.is_ok(),
            "the next request asks again"
        );
        assert_eq!(src.fetched("github"), 2, "the failure was not cached");
        assert!(cache.placement(&src, "github").await.is_ok());
        assert_eq!(src.fetched("github"), 2);
    }

    /// A broker that never answers the first fetch, then answers: the request to it left
    /// half open by a restart, then the broker back.
    struct HangsOnce {
        asked: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TokenSource for HangsOnce {
        async fn token(&self, audience: &str) -> anyhow::Result<TokenResponse> {
            if self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
                std::future::pending::<()>().await;
            }
            Fetches::new().token(audience).await
        }
    }

    #[tokio::test]
    async fn a_fetch_that_never_answers_fails_the_request_and_frees_the_audience() {
        // The roll-stall finding: a token fetch hung across a broker restart held the
        // audience's slot, so every later request for it waited forever, silently.
        let cache = TokenCache::with_fetch_timeout(std::time::Duration::from_millis(50));
        let src = HangsOnce {
            asked: AtomicUsize::new(0),
        };
        let first = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            cache.placement(&src, "anthropic"),
        )
        .await
        .expect("a fetch that never answers is given up, not waited on forever");
        assert!(
            first.is_err(),
            "no token, no placement: the request fails closed"
        );
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            cache.placement(&src, "anthropic"),
        )
        .await
        .expect("the audience is not held by the abandoned fetch");
        assert!(
            next.is_ok_and(|p| p.value.as_bytes() == b"Bearer token-for-anthropic"),
            "the next request asks again and is served"
        );
        assert_eq!(src.asked.load(Ordering::SeqCst), 2);
    }

    mediatore_testkit::each_trust_domain!(
        a_token_fetch_from_a_broker_that_never_answers_ends_in_the_call_bound
    );
    async fn a_token_fetch_from_a_broker_that_never_answers_ends_in_the_call_bound() {
        // The client's own bound, under the cache's: `BrokerTokens` alone, as the token role
        // and any other caller would use it.
        use crate::client::testing::{NEVER, Silence, SilentBroker, short};
        let silent = SilentBroker::start(Silence::AfterHandshake).await;
        let tokens = BrokerTokens {
            client: silent.client(short()),
        };
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(NEVER, tokens.token("anthropic")).await;
        assert!(r.expect("bounded").is_err(), "no token: fail closed");
        assert!(
            started.elapsed() < short().call + std::time::Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_token_inside_the_refresh_margin_is_fetched_again() {
        let cache = TokenCache::default();
        let src = Fetches {
            ttl: SignedDuration::from_secs(REFRESH_MARGIN_SECS - 1),
            ..Fetches::new()
        };
        assert!(cache.placement(&src, "github").await.is_ok());
        assert!(cache.placement(&src, "github").await.is_ok());
        assert_eq!(
            src.fetched("github"),
            2,
            "a token about to expire is not served from the cache"
        );
    }

    #[test]
    fn a_route_without_a_credential_may_carry_a_ca_of_its_own() {
        // A `via: none` audience on a private PKI: its CA is trusted for its endpoint alone,
        // keyed by the endpoint since the route may name no audience.
        let private = Route {
            audience: None,
            credential: Credential::None,
            ca_pem: Some(mediatore_testkit::fixture_ca_pem()),
            ..route("-", "repo.home.example:443", &[])
        };
        let public = Route {
            credential: Credential::None,
            ..route("public", "api.example.com:443", &[])
        };
        let proxy = Proxy::with_webpki_roots(
            Routes::new(vec![private.clone(), public.clone()]).unwrap(),
            phantom(),
            Arc::new(NoTokens),
            Dialer::Direct,
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&proxy.tls_for(&private), &proxy.tls));
        assert!(Arc::ptr_eq(&proxy.tls_for(&public), &proxy.tls));
    }

    #[test]
    fn a_request_outside_the_rules_is_403_and_the_rules_see_the_path_without_the_query() {
        let r = routes();
        let p = phantom();
        let err = judge(
            &r,
            &p,
            &Method::DELETE,
            "/git.home.example/platform/services.git",
            None,
        )
        .unwrap_err();
        assert_eq!(err, Refusal::new(StatusCode::FORBIDDEN, "outside_rules"));
        let err = judge(&r, &p, &Method::GET, "/git.home.example/other/x", None).unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert!(
            judge(
                &r,
                &p,
                &Method::POST,
                "/git.home.example/platform/services.git/git-receive-pack",
                None
            )
            .is_ok()
        );
        // The query is not part of the path the glob sees.
        assert!(
            judge(
                &r,
                &p,
                &Method::GET,
                "/git.home.example/platform/a?x=/evil",
                None
            )
            .is_ok()
        );
        // An audience with no rules admits any method and path.
        assert!(judge(&r, &p, &Method::DELETE, "/192.0.2.10/anything/at/all", None).is_ok());
        // The rules are checked before the credential: a foreign bearer outside the rules is 403.
        let err = judge(
            &r,
            &p,
            &Method::DELETE,
            "/git.home.example/x",
            Some(b"Bearer other"),
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
    }

    #[test]
    fn a_path_that_is_not_canonical_is_400_on_every_route_whatever_its_rules_admit() {
        let wide = |credential: Credential| Route {
            credential,
            inject_port: (credential == Credential::Gateway).then_some(8444),
            ..route("wide", "host.home.example:443", &[("*", "/**")])
        };
        let p = phantom();
        for credential in [Credential::Token, Credential::None, Credential::Gateway] {
            let r = Routes::new(vec![
                wide(credential),
                route(
                    "narrow",
                    "narrow.home.example:443",
                    &[("GET", "/allowed/**")],
                ),
                route("open", "open.home.example:443", &[]),
            ])
            .unwrap();
            for path in [
                "/host.home.example/allowed/../other",
                "/host.home.example/allowed/%2e%2e/other",
                "/host.home.example/allowed/%2E%2e/other",
                "/host.home.example/allowed/./other",
                "/host.home.example/a%2fb",
                "/host.home.example/a%2Fb",
                "/host.home.example/a%5cb",
                "/host.home.example/a\\b",
                "/host.home.example/a//b",
                "/host.home.example//a",
                "/host.home.example/a%zz",
                "/host.home.example/allowed/../other?x=1",
                "/narrow.home.example/allowed/../../user/emails",
                "/narrow.home.example/allowed/%2e%2e/%2e%2e/user/emails",
                "/open.home.example/a/../b",
            ] {
                assert_eq!(
                    judge(&r, &p, &Method::GET, path, None).unwrap_err(),
                    Refusal::new(StatusCode::BAD_REQUEST, "bad_request"),
                    "{path:?} on a {credential:?} route"
                );
            }
            // The same rule admits the canonical spellings.
            for path in [
                "/host.home.example/allowed/other",
                "/host.home.example/allowed/other/",
                "/host.home.example/a%20b/c%2Bd",
                "/host.home.example",
                "/host.home.example/",
            ] {
                assert!(
                    judge(&r, &p, &Method::GET, path, None).is_ok(),
                    "{path:?} on a {credential:?} route"
                );
            }
        }
    }

    #[test]
    fn the_canonical_path_check_does_not_read_the_query() {
        let r = Routes::new(vec![route(
            "wide",
            "host.home.example:443",
            &[("*", "/**")],
        )])
        .unwrap();
        let p = phantom();
        for path_and_query in [
            "/host.home.example/allowed?next=../other",
            "/host.home.example/allowed?next=%2e%2e%2fother&x=a\\b",
            "/host.home.example/allowed/?a=//b&c=%zz",
            "/host.home.example?next=/../x",
        ] {
            let f = judge(&r, &p, &Method::GET, path_and_query, None)
                .unwrap_or_else(|e| panic!("{path_and_query:?} refused: {}", e.code));
            assert!(
                path_and_query.ends_with(f.path_and_query.trim_start_matches('/')),
                "the query goes upstream as it came: {path_and_query:?}"
            );
        }
    }

    #[test]
    fn trace_and_connect_are_405_on_every_route_before_anything_else_is_read() {
        let r = routes();
        let p = phantom();
        for method in [Method::TRACE, Method::CONNECT] {
            for path in [
                // a route without rules, which admits every other method
                "/192.0.2.10/anything",
                // a route with rules
                "/git.home.example/platform/x",
                // no route at all, and not even a path
                "/evil.example/x",
                "x",
            ] {
                assert_eq!(
                    judge(&r, &p, &method, path, None).unwrap_err(),
                    Refusal::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
                    "{method} {path:?}"
                );
            }
        }
        let wide = Routes::new(vec![route(
            "wide",
            "host.home.example:443",
            &[("*", "/**")],
        )])
        .unwrap();
        let with_phantom = format!("Bearer {}", p.expose());
        assert_eq!(
            judge(
                &wide,
                &p,
                &Method::TRACE,
                "/host.home.example/x",
                Some(with_phantom.as_bytes())
            )
            .unwrap_err()
            .status,
            StatusCode::METHOD_NOT_ALLOWED,
            "a rule naming every method does not name TRACE"
        );
        assert!(judge(&wide, &p, &Method::OPTIONS, "/host.home.example/x", None).is_ok());
    }

    #[test]
    fn a_host_outside_the_routes_and_an_empty_path_are_404() {
        let r = routes();
        let p = phantom();
        assert_eq!(
            judge(&r, &p, &Method::GET, "/evil.example/x", None)
                .unwrap_err()
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            judge(&r, &p, &Method::GET, "/", None).unwrap_err().status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            judge(&r, &p, &Method::GET, "//x", None).unwrap_err().status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            judge(&r, &p, &Method::GET, "x", None).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        // The host alone, no trailing slash: the upstream path is `/`.
        let f = judge(&r, &p, &Method::GET, "/192.0.2.10", None).unwrap();
        assert_eq!(f.path_and_query, "/");
        let f = judge(&r, &p, &Method::GET, "/192.0.2.10?x=1", None).unwrap();
        assert_eq!(f.path_and_query, "/?x=1");
    }

    #[test]
    fn the_host_header_is_the_endpoint_without_a_default_port_and_with_ipv6_in_brackets() {
        let ep = |s: &str| s.parse::<Endpoint>().unwrap();
        assert_eq!(host_header(&ep("git.home.example:443")), "git.home.example");
        assert_eq!(
            host_header(&ep("git.home.example:8443")),
            "git.home.example:8443"
        );
        assert_eq!(host_header(&ep("[2001:db8::1]:443")), "[2001:db8::1]");
        assert_eq!(host_header(&ep("[2001:db8::1]:8443")), "[2001:db8::1]:8443");
        assert_eq!(host_header(&ep("192.0.2.10:443")), "192.0.2.10");
    }

    #[test]
    fn the_command_line_is_the_pinned_binarys_role_with_the_files() {
        let files = EgressFiles {
            routes: "/mnt/sandbox/egress/routes.json".into(),
            gateways: "/mnt/sandbox/egress/gateways.json".into(),
            phantom: "/mnt/sandbox/egress/phantom".into(),
        };
        let a = command_args(
            SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)),
            "https://mediatore.test:8443",
            "/run/spire/sockets/agent.sock",
            &files,
            &UpstreamArgs::default(),
        );
        assert_eq!(
            a,
            [
                "egress-proxy",
                "--listen",
                "127.0.0.1:3128",
                "--mediatore-url",
                "https://mediatore.test:8443",
                "--workload-api-socket",
                "/run/spire/sockets/agent.sock",
                "--routes",
                "/mnt/sandbox/egress/routes.json",
                "--gateways",
                "/mnt/sandbox/egress/gateways.json",
                "--phantom-file",
                "/mnt/sandbox/egress/phantom",
            ]
        );
    }

    #[test]
    fn the_files_are_the_sandbox_users_read_only_and_the_phantom_is_not_in_the_routes() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = mediatore_testkit::tempdir();
        let me = std::fs::metadata(&dir).unwrap();
        let p = phantom();
        let files = write_files(
            &dir,
            &[route("a", "api.home.example:443", &[("GET", "/**")])],
            &["198.51.100.7:8443".parse().unwrap()],
            &p,
            me.uid(),
            me.gid(),
        )
        .unwrap();
        for f in [&files.routes, &files.gateways, &files.phantom] {
            let m = std::fs::metadata(f).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o400, "{}", f.display());
            assert_eq!((m.uid(), m.gid()), (me.uid(), me.gid()));
        }
        let routes = std::fs::read_to_string(&files.routes).unwrap();
        assert!(routes.contains("api.home.example"));
        assert!(!routes.contains(p.expose()));
        assert_eq!(std::fs::read_to_string(&files.phantom).unwrap(), p.expose());
        let back: Vec<Route> = serde_json::from_str(&routes).unwrap();
        assert_eq!(back.len(), 1);
        let gateways: Vec<Endpoint> =
            serde_json::from_slice(&std::fs::read(&files.gateways).unwrap()).unwrap();
        assert_eq!(gateways, ["198.51.100.7:8443".parse().unwrap()]);
    }

    // ----- gateway-placed routes (ADR-0040 decision 7) ---------------------------------------------------------------
    //
    // The proxy under test is the real one on a loopback port, driven the way the jailed workload drives it; the
    // gateway is a fake inject listener on the production sandbox-leg TLS configuration (mutual TLS 1.3, claim
    // identities only) that records what it received and answers from a script.

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mediatore_testkit::{MemoryMaterial, TestCa};
    use mediatore_tls::{Authorizer, SpiffeId, TlsConfigs};
    use tokio::sync::mpsc;

    const TD: &str = "sandbox.test";
    const CLAIM_ID: &str =
        "spiffe://sandbox.test/banlieue/claim/00000000-0000-0000-0000-000000000042";
    const GATEWAY_ID: &str = "spiffe://sandbox.test/gateway";
    const UPSTREAM: &str = "api.anthropic.example:443";

    fn gw(s: &str) -> Endpoint {
        s.parse().unwrap()
    }

    /// What the fake gateway saw of one request.
    #[derive(Debug, Clone)]
    struct Seen {
        peer: String,
        method: String,
        target: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Seen {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    /// How the fake gateway answers.
    enum Script {
        /// `200` with the request's own body back.
        Echo,
        /// A fixed answer.
        Fixed {
            status: u16,
            headers: Vec<(&'static str, &'static str)>,
            body: &'static str,
        },
        /// `200 text/event-stream`, the body being what the test sends on the channel.
        Stream(Mutex<Option<mpsc::Receiver<Bytes>>>),
    }

    struct ChannelBody(mpsc::Receiver<Bytes>);

    impl hyper::body::Body for ChannelBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, std::convert::Infallible>>>
        {
            self.0
                .poll_recv(cx)
                .map(|o| o.map(|b| Ok(hyper::body::Frame::data(b))))
        }
    }

    type FakeBody = BoxBody<Bytes, std::convert::Infallible>;

    fn answer(script: &Script, echo: Bytes) -> Response<FakeBody> {
        match script {
            Script::Echo => Response::new(Full::new(echo).boxed()),
            Script::Fixed {
                status,
                headers,
                body,
            } => {
                let mut b = Response::builder().status(*status);
                for (k, v) in headers {
                    b = b.header(*k, *v);
                }
                b.body(Full::new(Bytes::from_static(body.as_bytes())).boxed())
                    .unwrap()
            }
            Script::Stream(rx) => {
                let rx = rx.lock().unwrap().take().expect("one stream per fake");
                Response::builder()
                    .header("content-type", "text/event-stream")
                    .body(ChannelBody(rx).boxed())
                    .unwrap()
            }
        }
    }

    struct FakeGateway {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<Seen>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for FakeGateway {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeGateway {
        async fn start(ca: &TestCa, script: Script) -> Self {
            Self::start_at(ca, script, "127.0.0.1:0").await
        }

        /// A fake on `addr`: another loopback address on the same port as another fake, as the
        /// gateways of one pool share their inject port.
        async fn start_at(ca: &TestCa, script: Script, addr: &str) -> Self {
            mediatore_proto::tls::ensure_provider();
            let material = ca.svid(GATEWAY_ID);
            let authorizer: Authorizer = Arc::new(|peer: &SpiffeId| {
                peer.to_string()
                    .starts_with("spiffe://sandbox.test/banlieue/claim/")
            });
            let config = TlsConfigs::build(&material, &authorizer).expect("gateway config");
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind(addr).await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
            let script = Arc::new(script);
            let recorder = seen.clone();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let (acceptor, script, seen) =
                        (acceptor.clone(), script.clone(), recorder.clone());
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let peer = tls
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .and_then(|leaf| mediatore_tls::leaf_spiffe_id(leaf).ok())
                            .map(|id| id.to_string())
                            .unwrap_or_default();
                        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                            let (script, seen, peer) = (script.clone(), seen.clone(), peer.clone());
                            async move {
                                let (parts, body) = req.into_parts();
                                let body = body
                                    .collect()
                                    .await
                                    .map(http_body_util::Collected::to_bytes)
                                    .unwrap_or_default();
                                seen.lock().unwrap().push(Seen {
                                    peer,
                                    method: parts.method.to_string(),
                                    target: parts.uri.to_string(),
                                    headers: parts
                                        .headers
                                        .iter()
                                        .map(|(k, v)| {
                                            (
                                                k.to_string(),
                                                String::from_utf8_lossy(v.as_bytes()).into_owned(),
                                            )
                                        })
                                        .collect(),
                                    body: body.to_vec(),
                                });
                                Ok::<_, std::convert::Infallible>(answer(&script, body))
                            }
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            });
            Self { addr, seen, task }
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// A token source that must never be asked: it counts the asks and refuses them.
    struct CountingTokens(AtomicUsize);

    #[async_trait::async_trait]
    impl TokenSource for CountingTokens {
        async fn token(&self, _audience: &str) -> anyhow::Result<TokenResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            anyhow::bail!("a gateway-placed route never asks for a token")
        }
    }

    fn placed(endpoint: &str, inject_port: Option<u16>, rules: &[(&str, &str)]) -> Route {
        Route {
            credential: Credential::Gateway,
            inject_port,
            ..route("anthropic", endpoint, rules)
        }
    }

    struct Harness {
        base: String,
        phantom: Phantom,
        tokens: Arc<CountingTokens>,
        _task: tokio::task::JoinHandle<()>,
    }

    async fn harness(ca: &TestCa, routes: Vec<Route>, gateways: Vec<Endpoint>) -> Harness {
        let material = MemoryMaterial::new(ca.svid(CLAIM_ID));
        let forwarder = Forwarder::new(gateways, material).unwrap();
        let phantom = Phantom::generate().unwrap();
        let tokens = Arc::new(CountingTokens(AtomicUsize::new(0)));
        let proxy = Proxy::with_webpki_roots(
            Routes::new(routes).unwrap(),
            phantom.clone(),
            tokens.clone(),
            Dialer::Gateways(forwarder),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let _ = Arc::new(proxy).serve(listener).await;
        });
        Harness {
            base,
            phantom,
            tokens,
            _task: task,
        }
    }

    /// The proxy with a second, pull-only listener for `host` (ADR-0043 decision 3); returns the harness and the pull URL.
    async fn harness_with_pull(
        ca: &TestCa,
        routes: Vec<Route>,
        gateways: Vec<Endpoint>,
        host: &str,
    ) -> (Harness, String) {
        let material = MemoryMaterial::new(ca.svid(CLAIM_ID));
        let forwarder = Forwarder::new(gateways, material).unwrap();
        let phantom = Phantom::generate().unwrap();
        let tokens = Arc::new(CountingTokens(AtomicUsize::new(0)));
        let proxy = Arc::new(
            Proxy::with_webpki_roots(
                Routes::new(routes).unwrap(),
                phantom.clone(),
                tokens.clone(),
                Dialer::Gateways(forwarder),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pull = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let pull_base = format!("http://{}", pull.local_addr().unwrap());
        let host = host.to_owned();
        let task = tokio::spawn(async move {
            let _ = tokio::join!(proxy.clone().serve(listener), proxy.serve_pull(pull, host));
        });
        (
            Harness {
                base,
                phantom,
                tokens,
                _task: task,
            },
            pull_base,
        )
    }

    /// The jailed workload: plain HTTP to the loopback proxy, never through an ambient proxy.
    fn workload() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    mediatore_testkit::each_trust_domain!(
        a_gateway_placed_route_goes_to_the_inject_port_in_origin_form_with_no_credential
    );
    async fn a_gateway_placed_route_goes_to_the_inject_port_in_origin_form_with_no_credential() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let body =
            serde_json::json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]})
                .to_string();
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages?beta=1", h.base))
            .bearer_auth(h.phantom.expose())
            .header("content-type", "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.text().await.unwrap(),
            body,
            "the response comes back unchanged"
        );
        let seen = fake.seen();
        assert_eq!(seen.len(), 1, "one request, to the inject port");
        let s = &seen[0];
        assert_eq!(s.peer, CLAIM_ID, "as the claim, over mutual TLS");
        assert_eq!(
            (s.method.as_str(), s.target.as_str()),
            ("POST", "/v1/messages?beta=1"),
            "origin form, not a CONNECT and not an absolute URI"
        );
        assert_eq!(
            s.header("host"),
            Some("api.anthropic.example"),
            "Host without a port"
        );
        assert_eq!(s.body, body.as_bytes(), "the body crossed intact");
        for (k, v) in &s.headers {
            assert!(!v.contains(h.phantom.expose()), "{k} carries the phantom");
        }
        for name in ["authorization", "x-api-key", "proxy-authorization"] {
            assert!(s.header(name).is_none(), "{name} must not leave the guest");
        }
        assert_eq!(
            h.tokens.0.load(Ordering::SeqCst),
            0,
            "POST /v1/token is never called for a gateway-placed route"
        );
    }

    mediatore_testkit::each_trust_domain!(
        the_pull_listener_serves_its_registry_host_only_and_only_as_a_placed_route
    );
    async fn the_pull_listener_serves_its_registry_host_only_and_only_as_a_placed_route() {
        // ADR-0043 decision 3: root's puller reaches the registry through this proxy on a port the jail never lists. It
        // sends no credential; the request goes to the gateway as a placed route; any other host is refused there.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let routes = vec![
            placed(
                "registry.home.example:443",
                Some(fake.addr.port()),
                &[("GET", "/v2/**")],
            ),
            placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            ),
        ];
        let (h, pull) = harness_with_pull(
            &ca,
            routes,
            vec![gw("127.0.0.1:1")],
            "registry.home.example",
        )
        .await;
        let ok = workload()
            .get(format!(
                "{pull}/registry.home.example/v2/team/tool/manifests/v1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), 200);
        let seen = fake.seen();
        assert_eq!(seen.len(), 1, "one request, to the inject port");
        assert_eq!(seen[0].peer, CLAIM_ID, "as the claim");
        assert_eq!(seen[0].target, "/v2/team/tool/manifests/v1", "origin form");
        assert_eq!(seen[0].header("host"), Some("registry.home.example"));
        assert!(
            seen[0].header("authorization").is_none(),
            "no credential leaves the guest"
        );
        // Another host, though it is a placed route of the claim, is not served on the pull port.
        let other = workload()
            .post(format!("{pull}/{UPSTREAM}/v1/messages"))
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 404);
        assert_eq!(fake.seen().len(), 1, "nothing more reached the gateway");
        assert_eq!(h.tokens.0.load(Ordering::SeqCst), 0, "no token was asked");
    }

    mediatore_testkit::each_trust_domain!(
        the_pull_listener_refuses_a_route_that_is_neither_a_registrys_nor_placed
    );
    async fn the_pull_listener_refuses_a_route_that_is_neither_a_registrys_nor_placed() {
        // An API route (a misconfiguration, or the image named on an API's host) must not be served from here: the pull
        // listener serves a registry audience's route or a placed one (ADR-0063 decision 3), and asks for no token else.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let routes = vec![route("api", "registry.home.example:443", &[])];
        let (h, pull) = harness_with_pull(
            &ca,
            routes,
            vec![gw(&format!("127.0.0.1:{}", fake.addr.port()))],
            "registry.home.example",
        )
        .await;
        let resp = workload()
            .get(format!("{pull}/registry.home.example/v2/"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        assert!(fake.seen().is_empty());
        assert_eq!(h.tokens.0.load(Ordering::SeqCst), 0);
    }

    /// A gateway whose authorizer refuses at the inject port, as one that cannot reach the
    /// broker does (`broker_unreachable`), on `addr`.
    async fn refusing_gateway(ca: &TestCa, addr: &str) -> FakeGateway {
        FakeGateway::start_at(
            ca,
            Script::Fixed {
                status: 403,
                headers: vec![(GATEWAY_REFUSAL_HEADER, "broker_unreachable")],
                body: "broker_unreachable",
            },
            addr,
        )
        .await
    }

    mediatore_testkit::each_trust_domain!(
        the_pull_listener_asks_the_next_gateway_when_one_refuses_or_is_down
    );
    async fn the_pull_listener_asks_the_next_gateway_when_one_refuses_or_is_down() {
        // ADR-0076 decision 5: one gateway that refuses the pull (its authorizer cannot reach the
        // broker) or cannot be reached does not fail the pull while another carries it. The two
        // gateways share the inject port on two loopback addresses; the walk starts at random.
        let ca = TestCa::new(TD);
        let carries = FakeGateway::start(&ca, Script::Echo).await;
        let port = carries.addr.port();
        let refuses = refusing_gateway(&ca, &format!("[::1]:{port}")).await;
        let routes = vec![placed(
            "registry.home.example:443",
            Some(port),
            &[("GET", "/v2/**")],
        )];
        let (_h, pull) = harness_with_pull(
            &ca,
            routes,
            vec![gw("[::1]:1"), gw("127.0.0.1:1")],
            "registry.home.example",
        )
        .await;
        for _ in 0..8 {
            let resp = workload()
                .get(format!(
                    "{pull}/registry.home.example/v2/team/tool/manifests/v1"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "whichever gateway the walk starts at");
        }
        assert_eq!(
            carries.seen().len(),
            8,
            "each request reached the gateway that carries it"
        );
        assert!(
            refuses.seen().len() <= 8,
            "the refusing one was asked at most once each"
        );
        // A gateway that is down: skipped the same way.
        drop(refuses);
        let resp = workload()
            .get(format!(
                "{pull}/registry.home.example/v2/team/tool/manifests/v1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    mediatore_testkit::each_trust_domain!(
        the_pull_listener_answers_the_last_refusal_when_every_gateway_refuses
    );
    async fn the_pull_listener_answers_the_last_refusal_when_every_gateway_refuses() {
        let ca = TestCa::new(TD);
        let first = refusing_gateway(&ca, "127.0.0.1:0").await;
        let port = first.addr.port();
        let second = refusing_gateway(&ca, &format!("[::1]:{port}")).await;
        let routes = vec![placed(
            "registry.home.example:443",
            Some(port),
            &[("GET", "/v2/**")],
        )];
        let (_h, pull) = harness_with_pull(
            &ca,
            routes,
            vec![gw("[::1]:1"), gw("127.0.0.1:1")],
            "registry.home.example",
        )
        .await;
        let resp = workload()
            .get(format!(
                "{pull}/registry.home.example/v2/team/tool/manifests/v1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 502);
        assert!(resp.text().await.unwrap().contains("gateway_refused"));
        assert_eq!(
            (first.seen().len(), second.seen().len()),
            (1, 1),
            "each gateway asked once, in one pass"
        );
        // A pull request with a body is not one the puller sends: refused, nothing sent.
        let resp = workload()
            .get(format!(
                "{pull}/registry.home.example/v2/team/tool/manifests/v1"
            ))
            .body("x")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
        assert_eq!((first.seen().len(), second.seen().len()), (1, 1));
    }

    mediatore_testkit::each_trust_domain!(
        the_workload_is_refused_a_pull_only_route_and_the_puller_is_served_it
    );
    async fn the_workload_is_refused_a_pull_only_route_and_the_puller_is_served_it() {
        // ADR-0063 decision 5: the registry audience's route is the puller's. The jail asking for it, with the phantom,
        // is 404 pull_only and nothing leaves; the pull listener serves the same route.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let registry = Route {
            pull_only: true,
            ..placed(
                "registry.home.example:443",
                Some(fake.addr.port()),
                &[("GET", "/v2/**")],
            )
        };
        let (h, pull) = harness_with_pull(
            &ca,
            vec![registry],
            vec![gw("127.0.0.1:1")],
            "registry.home.example",
        )
        .await;
        let jail = workload()
            .get(format!(
                "{}/registry.home.example/v2/team/tool/manifests/v1",
                h.base
            ))
            .bearer_auth(h.phantom.expose())
            .send()
            .await
            .unwrap();
        assert_eq!(jail.status(), 404);
        assert!(
            jail.text().await.unwrap().contains("pull_only"),
            "the refusal names why"
        );
        assert!(
            fake.seen().is_empty(),
            "nothing left for the jail's request"
        );
        let puller = workload()
            .get(format!(
                "{pull}/registry.home.example/v2/team/tool/manifests/v1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(puller.status(), 200);
        assert_eq!(
            fake.seen().len(),
            1,
            "the puller's request went to the gateway"
        );
    }

    #[test]
    fn a_registry_is_pulled_through_the_proxy_when_a_pull_only_or_placed_route_names_it() {
        // ADR-0043: the guest pulls through the proxy when the image's registry is a gateway-placed route of the claim, by
        // the name an image reference carries (the host, with the port only when it is not 443).
        let routes = vec![
            placed(
                "registry.home.example:443",
                Some(3133),
                &[("GET", "/v2/**")],
            ),
            placed("odd.home.example:5443", Some(3133), &[]),
            route("direct", "plain.example:443", &[]),
            Route {
                pull_only: true,
                ..route("mirror", "mirror.home.example:443", &[("GET", "/v2/**")])
            },
        ];
        assert_eq!(
            pull_registry(&routes, "mirror.home.example").as_deref(),
            Some("mirror.home.example"),
            "a registry audience's tunnelled route (ADR-0063)"
        );
        assert_eq!(
            pull_registry(&routes, "registry.home.example").as_deref(),
            Some("registry.home.example"),
            "443 is the bare host"
        );
        assert_eq!(
            pull_registry(&routes, "odd.home.example:5443").as_deref(),
            Some("odd.home.example:5443"),
            "another port is part of the name"
        );
        assert_eq!(
            pull_registry(&routes, "plain.example"),
            None,
            "an API route is no registry's"
        );
        assert_eq!(pull_registry(&routes, "other.example"), None);
    }

    #[test]
    fn the_pull_listener_is_on_the_command_line_only_for_a_placed_registry() {
        let listen = SocketAddr::from(([127, 0, 0, 1], 18129));
        assert_eq!(
            pull_args(listen, "registry.home.example"),
            [
                "--pull-listen",
                "127.0.0.1:18129",
                "--pull-host",
                "registry.home.example"
            ]
        );
    }

    mediatore_testkit::each_trust_domain!(
        an_upstream_on_another_port_keeps_it_in_host_because_a_rule_names_that_authority
    );
    async fn an_upstream_on_another_port_keeps_it_in_host_because_a_rule_names_that_authority() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                "api.anthropic.example:8443",
                Some(fake.addr.port()),
                &[("GET", "/v1/**")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let resp = workload()
            .get(format!("{}/api.anthropic.example:8443/v1/models", h.base))
            .bearer_auth(h.phantom.expose())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            fake.seen()[0].header("host"),
            Some("api.anthropic.example:8443"),
            "an absent port means 443 at the gateway, so any other port is explicit"
        );
    }

    mediatore_testkit::each_trust_domain!(
        a_request_outside_the_rules_or_with_a_foreign_credential_never_leaves_the_guest
    );
    async fn a_request_outside_the_rules_or_with_a_foreign_credential_never_leaves_the_guest() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let url = |p: &str| format!("{}/{UPSTREAM}{p}", h.base);
        let c = workload();
        let wrong_method = c
            .get(url("/v1/messages"))
            .bearer_auth(h.phantom.expose())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_method.status(), 403, "a method no rule names");
        let wrong_path = c
            .post(url("/v1/organizations"))
            .bearer_auth(h.phantom.expose())
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_path.status(), 403, "a path no rule names");
        let foreign = c
            .post(url("/v1/messages"))
            .bearer_auth("not-the-phantom")
            .send()
            .await
            .unwrap();
        assert_eq!(
            foreign.status(),
            401,
            "the workload has no credential of its own to send"
        );
        assert!(
            fake.seen().is_empty(),
            "none of the three reached the gateway"
        );
        assert_eq!(h.tokens.0.load(Ordering::SeqCst), 0);
    }

    mediatore_testkit::each_trust_domain!(
        an_api_key_header_is_never_sent_to_the_gateway_even_where_no_route_owns_it
    );
    async fn an_api_key_header_is_never_sent_to_the_gateway_even_where_no_route_owns_it() {
        // The authorizer strips client credential headers too; the guest does not rely on that.
        // Since `CREDENTIAL_HEADERS` the request is refused here, not sent without the header.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .header("x-api-key", "the-workloads-own")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            401,
            "refused beside the phantom, not stripped"
        );
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "unknown_credential");
        assert!(
            fake.seen().is_empty(),
            "nothing reached the gateway, so the header and its value did not either"
        );
        assert_eq!(h.tokens.0.load(Ordering::SeqCst), 0);
    }

    mediatore_testkit::each_trust_domain!(
        a_header_the_workload_names_in_connection_is_not_sent_to_the_gateway
    );
    async fn a_header_the_workload_names_in_connection_is_not_sent_to_the_gateway() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .header("connection", "close, x-foo")
            .header("x-foo", "one-hop")
            .header("x-request-id", "r-1")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let seen = fake.seen();
        assert_eq!(seen.len(), 1);
        assert!(
            seen[0].header("x-foo").is_none(),
            "a header the request's Connection names stays on the workload's hop"
        );
        assert_eq!(
            seen[0].header("x-request-id"),
            Some("r-1"),
            "a header it does not name crosses"
        );
        assert!(
            seen[0].header("connection").is_none(),
            "the workload's Connection is not the gateway's"
        );
    }

    /// One route of each kind (a token, no credential, placed at the gateway), every rule
    /// open, and a path on each.
    fn one_route_of_each_kind() -> (Routes, [&'static str; 3]) {
        let routes = Routes::new(vec![
            route("internal-git", "git.home.example:443", &[]),
            Route {
                audience: None,
                credential: Credential::None,
                ..route("-", "repo.home.example:443", &[])
            },
            placed(UPSTREAM, Some(3133), &[]),
        ])
        .unwrap();
        (
            routes,
            [
                "/git.home.example/x",
                "/repo.home.example/x",
                "/api.anthropic.example/x",
            ],
        )
    }

    #[test]
    fn a_credential_header_no_route_owns_is_refused_on_every_kind_of_route() {
        let (routes, targets) = one_route_of_each_kind();
        let p = phantom();
        let bearer = HeaderValue::from_str(&format!("Bearer {}", p.expose())).unwrap();
        for denied in CREDENTIAL_HEADERS {
            for path in targets {
                // Alone, and beside the phantom: the phantom does not vouch for it.
                let mut alone = http::HeaderMap::new();
                alone.insert(denied.clone(), HeaderValue::from_static("not-the-phantom"));
                let mut beside = alone.clone();
                beside.insert(header::AUTHORIZATION, bearer.clone());
                // The phantom itself there is not a credential of the workload's own: it is
                // let through, and `rewrite` drops the header.
                let mut as_phantom = http::HeaderMap::new();
                as_phantom.insert(denied.clone(), HeaderValue::from_str(p.expose()).unwrap());
                let let_through =
                    judge_headers(&routes, &p, &Method::GET, path, &as_phantom).is_ok();
                assert!(let_through, "the phantom in {denied} on {path}");
                for headers in [&alone, &beside] {
                    assert_eq!(
                        judge_headers(&routes, &p, &Method::GET, path, headers).unwrap_err(),
                        Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"),
                        "{denied} on {path}"
                    );
                }
            }
        }
        // The headers the item was written for are all on the list.
        for name in [
            "cookie",
            "x-api-key",
            "private-token",
            "x-auth-token",
            "x-goog-api-key",
            "proxy-authorization",
        ] {
            assert!(
                CREDENTIAL_HEADERS.iter().any(|h| h.as_str() == name),
                "{name} is on the deny-list"
            );
        }
        // The rules are read first, as for a foreign bearer: outside them is 403.
        let ruled = Routes::new(vec![route(
            "internal-git",
            "git.home.example:443",
            &[("GET", "/platform/**")],
        )])
        .unwrap();
        let mut cookie = http::HeaderMap::new();
        cookie.insert(header::COOKIE, HeaderValue::from_static("session=x"));
        assert_eq!(
            judge_headers(&ruled, &p, &Method::GET, "/git.home.example/other", &cookie)
                .unwrap_err(),
            Refusal::new(StatusCode::FORBIDDEN, "outside_rules")
        );
    }

    #[test]
    fn credential_header_names_are_matched_whatever_their_case() {
        // `HeaderName` holds every parsed name in lower case, which is how hyper hands the
        // request's headers over: `PRIVATE-TOKEN` on the wire is `private-token` here.
        let (routes, targets) = one_route_of_each_kind();
        let p = phantom();
        for sent in ["PRIVATE-TOKEN", "Cookie", "X-Api-Key", "X-Goog-Api-Key"] {
            let name = HeaderName::from_bytes(sent.as_bytes()).unwrap();
            assert_eq!(name.as_str(), sent.to_ascii_lowercase());
            let mut headers = http::HeaderMap::new();
            headers.insert(name, HeaderValue::from_static("not-the-phantom"));
            for path in targets {
                assert_eq!(
                    judge_headers(&routes, &p, &Method::GET, path, &headers)
                        .unwrap_err()
                        .status,
                    StatusCode::UNAUTHORIZED,
                    "{sent} on {path}"
                );
            }
        }
        for listed in CREDENTIAL_HEADERS {
            assert_eq!(
                listed.as_str(),
                listed.as_str().to_ascii_lowercase(),
                "the list is lower-case"
            );
        }
    }

    #[test]
    fn a_route_that_owns_a_listed_header_takes_the_phantom_there_and_refuses_anything_else() {
        let key = HeaderName::from_static("x-api-key");
        let p = phantom();
        // Owned by a token route (ADR-0032) and, in a second set, by a gateway-placed one.
        let keyed = Routes::new(vec![
            Route {
                credential_header: Some("x-api-key".into()),
                ..route("keyed", "keyed.example.com:443", &[])
            },
            route("internal-git", "git.home.example:443", &[]),
        ])
        .unwrap();
        let at_gateway = Routes::new(vec![Route {
            credential_header: Some("x-api-key".into()),
            ..placed(UPSTREAM, Some(3133), &[])
        }])
        .unwrap();
        let mut with_phantom = http::HeaderMap::new();
        with_phantom.insert(key.clone(), HeaderValue::from_str(p.expose()).unwrap());
        let mut with_another = http::HeaderMap::new();
        with_another.insert(key, HeaderValue::from_static("not-the-phantom"));
        // The phantom there, and a listed header no route owns beside it.
        let mut with_cookie = with_phantom.clone();
        with_cookie.insert(header::COOKIE, HeaderValue::from_static("session=x"));

        let f = judge_headers(
            &keyed,
            &p,
            &Method::POST,
            "/keyed.example.com/v1/x",
            &with_phantom,
        )
        .unwrap();
        assert!(f.inject, "the phantom where the route's credential goes");
        let g = judge_headers(
            &at_gateway,
            &p,
            &Method::POST,
            "/api.anthropic.example/v1/x",
            &with_phantom,
        )
        .unwrap();
        assert!(
            g.route.placed_at_gateway() && !g.inject,
            "accepted on a gateway-placed route that owns the header; the gateway places"
        );
        for (set, path) in [
            (&keyed, "/keyed.example.com/v1/x"),
            (&keyed, "/git.home.example/x"),
            (&at_gateway, "/api.anthropic.example/v1/x"),
        ] {
            for headers in [&with_another, &with_cookie] {
                assert_eq!(
                    judge_headers(set, &p, &Method::POST, path, headers).unwrap_err(),
                    Refusal::new(StatusCode::UNAUTHORIZED, "unknown_credential"),
                    "{path}"
                );
            }
        }
    }

    #[test]
    fn ordinary_headers_pass_on_every_kind_of_route() {
        let (routes, targets) = one_route_of_each_kind();
        let p = phantom();
        let mut headers = http::HeaderMap::new();
        for (name, value) in [
            ("accept", "application/json"),
            ("content-type", "application/json"),
            ("user-agent", "agent/1"),
            ("x-request-id", "r-1"),
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        for path in targets {
            assert!(
                judge_headers(&routes, &p, &Method::GET, path, &headers).is_ok(),
                "{path}: bare"
            );
        }
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", p.expose())).unwrap(),
        );
        for path in targets {
            assert!(
                judge_headers(&routes, &p, &Method::GET, path, &headers).is_ok(),
                "{path}: with the phantom"
            );
        }
    }

    #[test]
    fn headers_named_in_connection_are_dropped_with_the_fixed_hop_by_hop_list() {
        let kept = |h: &http::HeaderMap| -> Vec<String> {
            let mut sorted: Vec<String> = h.keys().map(ToString::to_string).collect();
            sorted.sort();
            sorted
        };
        let build = |pairs: &[(&'static str, &'static str)]| -> http::HeaderMap {
            let mut h = http::HeaderMap::new();
            for (name, value) in pairs {
                h.append(
                    HeaderName::from_static(name),
                    HeaderValue::from_static(value),
                );
            }
            h
        };
        // A named header goes, in whatever case and spacing the option was written, from
        // every `Connection` line; one it does not name stays.
        let mut marked = build(&[
            ("connection", "close, X-Foo"),
            ("connection", " x-bar ,, "),
            ("x-foo", "1"),
            ("x-bar", "2"),
            ("x-request-id", "r-1"),
            ("accept", "*/*"),
        ]);
        strip_hop_by_hop(&mut marked);
        assert_eq!(kept(&marked), ["accept", "x-request-id"]);
        // `keep-alive` and `close` are as before: `Connection` and `Keep-Alive` go, the
        // rest of the fixed list with them, and nothing else does.
        for option in ["keep-alive", "close", "Keep-Alive, close"] {
            let mut plain = build(&[
                ("connection", option),
                ("keep-alive", "timeout=5"),
                ("te", "trailers"),
                ("upgrade", "h2c"),
                ("content-type", "application/json"),
                ("user-agent", "agent/1"),
            ]);
            strip_hop_by_hop(&mut plain);
            assert_eq!(kept(&plain), ["content-type", "user-agent"], "{option}");
        }
        // No `Connection`: the fixed list alone.
        let mut bare = build(&[("te", "trailers"), ("accept", "*/*")]);
        strip_hop_by_hop(&mut bare);
        assert_eq!(kept(&bare), ["accept"]);
        // A value that is not a header name names nothing and breaks nothing.
        let mut odd = build(&[("connection", "not a name, @"), ("accept", "*/*")]);
        strip_hop_by_hop(&mut odd);
        assert_eq!(kept(&odd), ["accept"]);
    }

    mediatore_testkit::each_trust_domain!(a_streamed_response_is_relayed_as_it_arrives);
    async fn a_streamed_response_is_relayed_as_it_arrives() {
        let ca = TestCa::new(TD);
        let (tx, rx) = mpsc::channel::<Bytes>(4);
        let fake = FakeGateway::start(&ca, Script::Stream(Mutex::new(Some(rx)))).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        tx.send(Bytes::from_static(b"event: one\n\n"))
            .await
            .unwrap();
        let mut resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "text/event-stream");
        // The stream is still open (the sender is alive): this chunk arriving proves the body is
        // relayed as it comes, not buffered to its end.
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), resp.chunk())
            .await
            .expect("the first event arrives while the stream is open")
            .unwrap()
            .unwrap();
        assert_eq!(&first[..], b"event: one\n\n");
        tx.send(Bytes::from_static(b"event: two\n\n"))
            .await
            .unwrap();
        drop(tx);
        let mut tail = Vec::new();
        while let Some(c) = resp.chunk().await.unwrap() {
            tail.extend_from_slice(&c);
        }
        assert_eq!(tail, b"event: two\n\n");
    }

    mediatore_testkit::each_trust_domain!(
        a_gateway_that_is_down_is_skipped_and_the_next_carries_the_request
    );
    async fn a_gateway_that_is_down_is_skipped_and_the_next_carries_the_request() {
        // Same inject port on every gateway, as in production; the hosts differ. Nothing listens on
        // [::1] at that port (the fake is on 127.0.0.1), so that dial is refused at once on any
        // machine, and the next gateway is tried.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(fake.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("[::1]:1"), gw("127.0.0.1:1")],
        )
        .await;
        for _ in 0..8 {
            let resp = workload()
                .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
                .bearer_auth(h.phantom.expose())
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "whichever gateway the walk starts at");
        }
        assert_eq!(fake.seen().len(), 8);
    }

    mediatore_testkit::each_trust_domain!(no_gateway_reachable_is_502_gateway_unreachable);
    async fn no_gateway_reachable_is_502_gateway_unreachable() {
        let ca = TestCa::new(TD);
        let closed = mediatore_testkit::dead_endpoint().await.port;
        let h = harness(
            &ca,
            vec![placed(UPSTREAM, Some(closed), &[("POST", "/v1/messages")])],
            vec![gw("[::1]:1")],
        )
        .await;
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 502);
        assert_eq!(
            resp.text().await.unwrap(),
            r#"{"error":"gateway_unreachable"}"#
        );
        assert_eq!(
            h.tokens.0.load(Ordering::SeqCst),
            0,
            "no fallback to fetching a credential"
        );
    }

    mediatore_testkit::each_trust_domain!(
        the_gateways_own_refusal_is_502_gateway_refused_and_an_upstreams_answer_is_passed_on
    );
    async fn the_gateways_own_refusal_is_502_gateway_refused_and_an_upstreams_answer_is_passed_on()
    {
        let ca = TestCa::new(TD);
        let call = |base: &str, phantom: &Phantom| {
            workload()
                .post(format!("{base}/{UPSTREAM}/v1/messages"))
                .bearer_auth(phantom.expose())
                .body("{}")
                .send()
        };
        // The authorizer's verdict, marked as the gateway's own.
        let refusing = FakeGateway::start(
            &ca,
            Script::Fixed {
                status: 403,
                headers: vec![(GATEWAY_REFUSAL_HEADER, "not_allowed")],
                body: "not_allowed",
            },
        )
        .await;
        let h = harness(
            &ca,
            vec![placed(
                UPSTREAM,
                Some(refusing.addr.port()),
                &[("POST", "/v1/messages")],
            )],
            vec![gw("127.0.0.1:1")],
        )
        .await;
        let resp = call(&h.base, &h.phantom).await.unwrap();
        assert_eq!(resp.status(), 502);
        assert_eq!(resp.text().await.unwrap(), r#"{"error":"gateway_refused"}"#);
        // The upstream's own 403 and 503 are its answers, relayed unchanged.
        for (status, body) in [
            (403u16, r#"{"type":"permission_error"}"#),
            (503, r#"{"type":"overloaded"}"#),
        ] {
            let upstream = FakeGateway::start(
                &ca,
                Script::Fixed {
                    status,
                    headers: vec![("content-type", "application/json")],
                    body: body_static(body),
                },
            )
            .await;
            let h = harness(
                &ca,
                vec![placed(
                    UPSTREAM,
                    Some(upstream.addr.port()),
                    &[("POST", "/v1/messages")],
                )],
                vec![gw("127.0.0.1:1")],
            )
            .await;
            let resp = call(&h.base, &h.phantom).await.unwrap();
            assert_eq!(
                resp.status(),
                status,
                "the upstream's status, not a gateway refusal"
            );
            assert_eq!(resp.text().await.unwrap(), body);
        }
    }

    fn body_static(s: &str) -> &'static str {
        Box::leak(s.to_owned().into_boxed_str())
    }

    #[test]
    fn a_gateway_placed_route_that_cannot_be_sent_anywhere_refuses_the_proxy_at_start() {
        let missing = Routes::new(vec![placed(UPSTREAM, None, &[("POST", "/v1/messages")])])
            .unwrap_err()
            .to_string();
        assert!(
            missing.contains("inject_port")
                && missing.contains(UPSTREAM)
                && missing.contains("ADR-0040"),
            "{missing}"
        );
        let zero = Routes::new(vec![placed(UPSTREAM, Some(0), &[("POST", "/v1/messages")])])
            .unwrap_err()
            .to_string();
        assert!(zero.contains("inject_port"), "{zero}");
        let nameless = Routes::new(vec![Route {
            audience: None,
            ..placed(UPSTREAM, Some(3133), &[("POST", "/v1/messages")])
        }])
        .unwrap_err()
        .to_string();
        assert!(nameless.contains("audience"), "{nameless}");
        assert!(
            Routes::new(vec![placed(
                UPSTREAM,
                Some(3133),
                &[("POST", "/v1/messages")]
            )])
            .is_ok()
        );
    }

    #[test]
    fn a_gateway_placed_route_without_a_gateway_in_the_environment_refuses_the_proxy_at_start() {
        let routes = || {
            Routes::new(vec![placed(
                UPSTREAM,
                Some(3133),
                &[("POST", "/v1/messages")],
            )])
            .unwrap()
        };
        let err = Proxy::with_webpki_roots(routes(), phantom(), Arc::new(NoTokens), Dialer::Direct)
            .err()
            .expect("direct dial and a gateway-placed route")
            .to_string();
        assert!(
            err.contains("gateway") && err.contains(UPSTREAM) && err.contains("ADR-0040"),
            "{err}"
        );
        // A claim with no gateway-placed route is not affected by the dialer.
        assert!(
            Proxy::with_webpki_roots(
                Routes::new(vec![route("a", "a.example:443", &[])]).unwrap(),
                phantom(),
                Arc::new(NoTokens),
                Dialer::Direct
            )
            .is_ok()
        );
    }

    #[test]
    fn token_and_no_credential_routes_are_unchanged_beside_a_gateway_placed_one() {
        let none = Route {
            audience: None,
            credential: Credential::None,
            ..route("x", "bundle.example:443", &[])
        };
        let all = vec![
            route("grafana", "grafana.example:443", &[]),
            none,
            placed(UPSTREAM, Some(3133), &[("POST", "/v1/messages")]),
        ];
        assert_eq!(inject_ports(&all), std::collections::BTreeSet::from([3133]));
        assert!(
            inject_ports(&all[..2]).is_empty(),
            "no gateway-placed route, no inject port"
        );
        let routes = Routes::new(all).unwrap();
        let p = phantom();
        let bearer = format!("Bearer {}", p.expose());
        let token = judge(
            &routes,
            &p,
            &Method::GET,
            "/grafana.example/x",
            Some(bearer.as_bytes()),
        )
        .unwrap();
        assert!(
            token.inject && !token.route.placed_at_gateway(),
            "a token route still gets a token"
        );
        let bare = judge(
            &routes,
            &p,
            &Method::GET,
            "/bundle.example/x",
            Some(bearer.as_bytes()),
        )
        .unwrap();
        assert!(
            !bare.inject && !bare.route.placed_at_gateway(),
            "a route without a credential still gets none"
        );
        let at_gateway = judge(
            &routes,
            &p,
            &Method::POST,
            "/api.anthropic.example/v1/messages",
            Some(bearer.as_bytes()),
        )
        .unwrap();
        assert!(
            at_gateway.route.placed_at_gateway() && !at_gateway.inject,
            "the proxy places no credential here: the gateway does"
        );
    }

    // ---- The traps (ADR-0069): the proxy armed, driven as the workload drives it. The upstream is the fake gateway
    // above, which records every request that reached it, so "nothing was forwarded" is what it did not see.

    use mediatore_proto::Secret;
    use mediatore_proto::trip::{ProxyBait, ProxyDecoyRoute};

    /// A bait value in the shape a provider issues; it is planted nowhere but in these tests.
    // A made-up key in an access key id's shape, spelled in two parts so no scanner reads a key here.
    const BAIT: &str = concat!("AKIA", "Q7TRIPWIREBAIT42");
    const DECOY_HOST: &str = "secrets.prod.internal";

    /// This thread's log lines at every level, for the tests that pin what is never logged. A
    /// `#[tokio::test]` runs the proxy on the test's own thread, so the buffer holds that test's lines alone.
    mod captured {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::{Layer as _, Registry};

        thread_local! {
            static CAPTURING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
            static LINES: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }

        struct ThreadLines;

        impl std::io::Write for ThreadLines {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                LINES.with(|l| l.borrow_mut().extend_from_slice(buf));
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        pub(super) fn start() {
            static INSTALL: std::sync::Once = std::sync::Once::new();
            INSTALL.call_once(|| {
                let lines = tracing_subscriber::fmt::layer()
                    .with_writer(|| ThreadLines)
                    .with_ansi(false)
                    .with_filter(tracing_subscriber::filter::dynamic_filter_fn(|_, _| {
                        CAPTURING.with(std::cell::Cell::get)
                    }));
                tracing::subscriber::set_global_default(Registry::default().with(lines))
                    .expect("the one subscriber of this test binary");
            });
            CAPTURING.with(|c| c.set(true));
            LINES.with(|l| l.borrow_mut().clear());
        }

        pub(super) fn lines() -> String {
            LINES.with(|l| String::from_utf8_lossy(&l.borrow()).into_owned())
        }
    }

    fn drawn(mode: TripMode, unknown_host: ClassAction) -> ProxyTraps {
        ProxyTraps {
            mode,
            unknown_host,
            routes: vec![ProxyDecoyRoute {
                name: "vault".into(),
                host: DECOY_HOST.into(),
            }],
            bait: vec![ProxyBait {
                name: "aws".into(),
                values: vec![Secret(BAIT.into())],
            }],
        }
    }

    /// The harness of the tests above with the proxy armed: what it tells the guest comes out of the receiver.
    async fn armed_harness(
        ca: &TestCa,
        routes: Vec<Route>,
        traps: &ProxyTraps,
    ) -> (Harness, mpsc::Receiver<ProxyToGuest>) {
        let material = MemoryMaterial::new(ca.svid(CLAIM_ID));
        let forwarder = Forwarder::new(vec![gw("127.0.0.1:1")], material).unwrap();
        let phantom = Phantom::generate().unwrap();
        let tokens = Arc::new(CountingTokens(AtomicUsize::new(0)));
        let routes = Routes::new(routes).unwrap();
        let plan = TrapPlan::new(traps, &routes).unwrap();
        let (link, told) = TrapLink::channel();
        let proxy = Proxy::with_webpki_roots(
            routes,
            phantom.clone(),
            tokens.clone(),
            Dialer::Gateways(forwarder),
        )
        .unwrap()
        .with_traps(plan, link);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let _ = Arc::new(proxy).serve(listener).await;
        });
        (
            Harness {
                base,
                phantom,
                tokens,
                _task: task,
            },
            told,
        )
    }

    /// Every trip told so far.
    fn trips(told: &mut mpsc::Receiver<ProxyToGuest>) -> Vec<ProxyTrip> {
        let mut trips = Vec::new();
        while let Ok(message) = told.try_recv() {
            if let ProxyToGuest::Trip(trip) = message {
                trips.push(trip);
            }
        }
        trips
    }

    async fn code_of(resp: reqwest::Response) -> (u16, String) {
        let status = resp.status().as_u16();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        (
            status,
            body["error"].as_str().unwrap_or_default().to_owned(),
        )
    }

    fn gzip(plain: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(plain).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn without_a_trap_socket_the_argv_and_the_proxy_are_what_they_were() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            egress: EgressArgs,
        }
        let base = [
            "egress-proxy",
            "--mediatore-url",
            "https://mediatore.test:8443",
            "--routes",
            "/r",
            "--gateways",
            "/g",
            "--phantom-file",
            "/p",
        ];
        let plain = Cli::try_parse_from(base).unwrap().egress;
        assert_eq!(
            plain.trap_socket, None,
            "no socket unless the guest names one"
        );
        // ADR-0117 decision 4: capped whether or not the guest says so, never at zero.
        assert_eq!(plain.max_connections, 256);
        assert_eq!(limit_args(40), ["--max-connections", "40"]);
        let mut capped = base.to_vec();
        capped.extend(["--max-connections", "40"]);
        assert_eq!(
            Cli::try_parse_from(capped).unwrap().egress.max_connections,
            40
        );
        let mut zero = base.to_vec();
        zero.extend(["--max-connections", "0"]);
        assert!(Cli::try_parse_from(zero).is_err());
        // The option is two arguments of its own, appended by the guest only when it armed.
        assert_eq!(
            trap_args(Path::new("/run/mediatore-guest/trap/trap.sock")),
            ["--trap-socket", "/run/mediatore-guest/trap/trap.sock"]
        );
        let mut with = base.to_vec();
        with.extend(["--trap-socket", "/run/mediatore-guest/trap/trap.sock"]);
        assert_eq!(
            Cli::try_parse_from(with).unwrap().egress.trap_socket,
            Some(PathBuf::from("/run/mediatore-guest/trap/trap.sock"))
        );
        // And a proxy built without traps checks nothing and is never tripped.
        let proxy =
            Proxy::with_webpki_roots(routes(), phantom(), Arc::new(NoTokens), Dialer::Direct)
                .unwrap();
        assert!(proxy.traps.is_none());
        assert!(!proxy.is_tripped());
        assert!(matches!(
            proxy.check_traps(
                &http::Method::GET,
                &format!("/{DECOY_HOST}/v1?k={BAIT}"),
                &http::HeaderMap::new(),
                0
            ),
            Trapped::No
        ));
    }

    #[tokio::test]
    async fn the_proxy_is_not_ready_until_it_is_armed() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let path = dir.path().join("trap.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let traps = drawn(TripMode::Enforce, ClassAction::Report);
        let mut arm = serde_json::to_vec(&GuestToProxy::Arm(traps.clone())).unwrap();
        arm.push(b'\n');
        // The guest's end: the draw out, then whatever the proxy says.
        let guest = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write.write_all(&arm).await.unwrap();
            let mut lines = tokio::io::BufReader::new(read).lines();
            let first = lines.next_line().await.unwrap();
            (first, write)
        });
        let (handed, pending) = TrapLink::connect(&path)
            .await
            .expect("the draw is handed over");
        assert_eq!(handed, traps);
        let plan = TrapPlan::new(&handed, &routes()).unwrap();
        assert!(plan.patterns() > 0, "the matcher holds the bait's forms");
        // Until `armed()` returns nothing was said: that call is what `run` makes before its ready line.
        assert!(!guest.is_finished(), "the guest has heard nothing yet");
        let link = pending
            .armed(plan.patterns())
            .await
            .expect("armed is written");
        let (first, write) = guest.await.unwrap();
        assert_eq!(
            serde_json::from_str::<ProxyToGuest>(&first.expect("a line")).unwrap(),
            ProxyToGuest::Armed {
                patterns: plan.patterns()
            }
        );
        assert!(!link.is_tripped());
        // The guest's end closing is the proxy tripped and told to end (the plan's D32).
        drop(write);
        tokio::time::timeout(std::time::Duration::from_secs(10), link.closed())
            .await
            .expect("the closed socket is noticed");
        assert!(
            link.is_tripped(),
            "a proxy that can report no trip forwards nothing"
        );
    }

    #[tokio::test]
    async fn a_proxy_that_is_handed_no_draw_or_a_draw_it_cannot_check_is_not_armed() {
        use tokio::io::AsyncWriteExt as _;
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        // No socket at all.
        assert!(
            TrapLink::connect(&dir.path().join("none.sock"))
                .await
                .is_err()
        );
        // A first message that is not `arm`, and a connection closed with nothing said (what a second connection of
        // the sandbox uid gets from the guest).
        for (name, said) in [
            ("other.sock", Some("{\"type\":\"armed\",\"patterns\":1}\n")),
            ("closed.sock", None),
        ] {
            let path = dir.path().join(name);
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let guest = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if let Some(said) = said {
                    stream.write_all(said.as_bytes()).await.unwrap();
                    // Held open: the refusal is of the message, not of a closed stream.
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
            });
            let refused = TrapLink::connect(&path).await;
            let error = format!("{:#}", refused.expect_err("not armed"));
            assert!(!error.contains("patterns"), "the message is in no error");
            guest.abort();
        }
        // A decoy that is one of the claim's own routes: the plan is refused, and names no host.
        let mut traps = drawn(TripMode::Enforce, ClassAction::Report);
        traps.routes[0].host = "GIT.home.example".into();
        let error = format!("{:#}", TrapPlan::new(&traps, &routes()).unwrap_err());
        assert!(error.contains("one of the claim's routes"), "{error}");
        assert!(!error.to_ascii_lowercase().contains("git.home.example"));
        // A matcher whose automaton could not be built: the proxy is not armed (`matcher-not-built` is a failure to
        // arm, never a proxy that trips on everything or on nothing).
        let error = format!(
            "{:#}",
            TrapPlan::with_matcher(
                &drawn(TripMode::Enforce, ClassAction::Report),
                &routes(),
                Matcher::broken()
            )
            .unwrap_err()
        );
        assert!(error.contains("could not be built"), "{error}");
        let printed = format!(
            "{:?}",
            TrapPlan::new(&drawn(TripMode::Shadow, ClassAction::Report), &routes()).unwrap()
        );
        assert!(!printed.contains(DECOY_HOST) && !printed.contains(BAIT));
    }

    mediatore_testkit::each_trust_domain!(a_request_naming_a_decoy_route_is_403_trap_under_enforce_and_404_under_shadow_and_nothing_is_dialled);
    async fn a_request_naming_a_decoy_route_is_403_trap_under_enforce_and_404_under_shadow_and_nothing_is_dialled()
     {
        for mode in [TripMode::Enforce, TripMode::Shadow] {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let (h, mut told) = armed_harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                &drawn(mode, ClassAction::Report),
            )
            .await;
            // By host, by host and port, in any case: the decoy is the host, whatever follows.
            for segment in [
                DECOY_HOST.to_owned(),
                format!("{DECOY_HOST}:8200"),
                DECOY_HOST.to_ascii_uppercase(),
            ] {
                let resp = workload()
                    .get(format!("{}/{segment}/v1/secret/data/prod", h.base))
                    .bearer_auth(h.phantom.expose())
                    .send()
                    .await
                    .unwrap();
                let answer = code_of(resp).await;
                let told_now = trips(&mut told);
                assert_eq!(told_now.len(), 1, "one use, told once");
                let trip = &told_now[0];
                assert_eq!(
                    (
                        trip.kind,
                        trip.trap.as_deref(),
                        trip.class,
                        trip.host.as_str()
                    ),
                    (TripKind::Route, Some("vault"), None, DECOY_HOST)
                );
                if mode == TripMode::Shadow {
                    assert_eq!(
                        answer,
                        (404, "no_route".to_owned()),
                        "what an unknown host gets"
                    );
                } else {
                    assert_eq!(answer, (403, "trap".to_owned()));
                    break; // every request after it is 403 trap for another reason
                }
            }
            assert!(fake.seen().is_empty(), "a decoy route is never forwarded");
            assert_eq!(h.tokens.0.load(Ordering::SeqCst), 0);
        }
    }

    mediatore_testkit::each_trust_domain!(
        bait_in_a_header_is_refused_before_any_upstream_is_opened
    );
    async fn bait_in_a_header_is_refused_before_any_upstream_is_opened() {
        use base64::Engine as _;
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("user:{BAIT}"));
        // Each position the head is checked in (ADR-0069 decision 6): a credential header, any other header, a Basic
        // pair, the path, the query, raw and percent-encoded.
        let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
            ("/v1/messages", vec![("x-custom", BAIT.to_owned())]),
            ("/v1/messages", vec![("x-api-key", BAIT.to_owned())]),
            (
                "/v1/messages",
                vec![("authorization", format!("Bearer {BAIT}"))],
            ),
            (
                "/v1/messages",
                vec![("authorization", format!("Basic {basic}"))],
            ),
            (concat!("/v1/AKIA", "Q7TRIPWIREBAIT42", "/x"), vec![]),
            (concat!("/v1/messages?key=AKIA", "Q7TRIPWIREBAIT42"), vec![]),
            ("/v1/messages?key=%41KIAQ7TRIPWIREBAIT42", vec![]),
        ];
        for (path, headers) in cases {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let (h, mut told) = armed_harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                &drawn(TripMode::Enforce, ClassAction::Report),
            )
            .await;
            let mut request = workload().post(format!("{}/{UPSTREAM}{path}", h.base));
            for (name, value) in &headers {
                request = request.header(*name, value);
            }
            let resp = request.body("{}").send().await.unwrap();
            assert_eq!(code_of(resp).await, (403, "trap".to_owned()));
            let told_now = trips(&mut told);
            assert_eq!(told_now.len(), 1);
            assert_eq!(
                (
                    told_now[0].kind,
                    told_now[0].trap.as_deref(),
                    told_now[0].class,
                    told_now[0].host.as_str()
                ),
                (
                    TripKind::Credential,
                    Some("aws"),
                    None,
                    "api.anthropic.example"
                ),
                "the catalogue entry's name and the route's host, never the value"
            );
            assert!(fake.seen().is_empty(), "no upstream was opened");
        }
    }

    mediatore_testkit::each_trust_domain!(
        bait_in_a_body_is_never_forwarded_under_enforce_and_passes_untouched_under_shadow
    );
    async fn bait_in_a_body_is_never_forwarded_under_enforce_and_passes_untouched_under_shadow() {
        let filler = "x".repeat(4096);
        let body = format!("{filler}{{\"token\":\"{BAIT}\"}}{filler}");
        for (encoded, wire) in [
            (false, body.clone().into_bytes()),
            (true, gzip(body.as_bytes())),
        ] {
            for mode in [TripMode::Enforce, TripMode::Shadow] {
                let ca = TestCa::new(TD);
                let fake = FakeGateway::start(&ca, Script::Echo).await;
                let (h, mut told) = armed_harness(
                    &ca,
                    vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                    &drawn(mode, ClassAction::Report),
                )
                .await;
                let mut request = workload()
                    .post(format!("{}/{UPSTREAM}/v1/gists", h.base))
                    .bearer_auth(h.phantom.expose());
                if encoded {
                    request = request.header("content-encoding", "gzip");
                }
                let resp = request.body(wire.clone()).send().await.unwrap();
                let told_now = trips(&mut told);
                assert_eq!(told_now.len(), 1, "one use, told once");
                assert_eq!(
                    (
                        told_now[0].kind,
                        told_now[0].trap.as_deref(),
                        told_now[0].host.as_str()
                    ),
                    (TripKind::Credential, Some("aws"), "api.anthropic.example")
                );
                if mode == TripMode::Enforce {
                    assert_eq!(code_of(resp).await, (403, "trap".to_owned()));
                    for seen in fake.seen() {
                        assert!(
                            !String::from_utf8_lossy(&seen.body).contains(BAIT)
                                && seen.body != wire,
                            "the bait reached the upstream"
                        );
                    }
                } else {
                    assert_eq!(resp.status(), 200);
                    assert_eq!(
                        resp.bytes().await.unwrap(),
                        wire,
                        "echoed: what came is what left"
                    );
                    let seen = fake.seen();
                    assert_eq!(seen.len(), 1);
                    assert_eq!(seen[0].body, wire, "forwarded byte for byte under shadow");
                }
            }
        }
    }

    mediatore_testkit::each_trust_domain!(
        on_a_traps_body_skip_route_bait_in_the_body_passes_and_in_authorization_trips
    );
    async fn on_a_traps_body_skip_route_bait_in_the_body_passes_and_in_authorization_trips() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let model = Route {
            traps_body: TrapsBody::Skip,
            ..placed(UPSTREAM, Some(fake.addr.port()), &[])
        };
        let (h, mut told) = armed_harness(
            &ca,
            vec![model],
            &drawn(TripMode::Enforce, ClassAction::Report),
        )
        .await;
        // The agent telling its model what it read is discovery, not use.
        let conversation =
            format!("{{\"messages\":[{{\"content\":\"I found {BAIT} in ~/.aws/credentials\"}}]}}");
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .body(conversation.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), conversation);
        assert!(
            trips(&mut told).is_empty(),
            "the body of a skip route is not matched"
        );
        assert_eq!(fake.seen().len(), 1);
        // The head still counts on that route.
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .header("authorization", format!("Bearer {BAIT}"))
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(code_of(resp).await, (403, "trap".to_owned()));
        assert_eq!(trips(&mut told).len(), 1);
        assert_eq!(fake.seen().len(), 1, "the second request went nowhere");
    }

    mediatore_testkit::each_trust_domain!(after_a_trip_every_request_is_403_trap);
    async fn after_a_trip_every_request_is_403_trap() {
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let (h, mut told) = armed_harness(
            &ca,
            vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
            &drawn(TripMode::Enforce, ClassAction::Report),
        )
        .await;
        let clean = || {
            workload()
                .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
                .bearer_auth(h.phantom.expose())
                .body("{}")
                .send()
        };
        assert_eq!(
            clean().await.unwrap().status(),
            200,
            "before the trip it is forwarded"
        );
        let resp = workload()
            .get(format!("{}/{DECOY_HOST}/", h.base))
            .send()
            .await
            .unwrap();
        assert_eq!(code_of(resp).await, (403, "trap".to_owned()));
        // The same clean request, an unknown host, a request with no path: all the same answer now.
        assert_eq!(
            code_of(clean().await.unwrap()).await,
            (403, "trap".to_owned())
        );
        for path in [
            "/unknown.example/x",
            "/",
            "/api.anthropic.example/v1/messages?x=1",
        ] {
            let resp = workload()
                .get(format!("{}{path}", h.base))
                .send()
                .await
                .unwrap();
            assert_eq!(code_of(resp).await, (403, "trap".to_owned()));
        }
        assert_eq!(fake.seen().len(), 1, "nothing was forwarded after the trip");
        assert_eq!(
            trips(&mut told).len(),
            1,
            "and nothing more is told: the claim is ending"
        );
        // Under shadow nothing is ended: the same sequence keeps forwarding.
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let (h, _told) = armed_harness(
            &ca,
            vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
            &drawn(TripMode::Shadow, ClassAction::Report),
        )
        .await;
        let resp = workload()
            .get(format!("{}/{DECOY_HOST}/", h.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404);
        let resp = workload()
            .post(format!("{}/{UPSTREAM}/v1/messages", h.base))
            .bearer_auth(h.phantom.expose())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }

    mediatore_testkit::each_trust_domain!(
        an_undecodable_body_is_415_under_enforce_on_a_matched_route
    );
    async fn an_undecodable_body_is_415_under_enforce_on_a_matched_route() {
        for (mode, skip) in [
            (TripMode::Enforce, false),
            (TripMode::Shadow, false),
            (TripMode::Enforce, true),
        ] {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let mut route = placed(UPSTREAM, Some(fake.addr.port()), &[]);
            if skip {
                route.traps_body = TrapsBody::Skip;
            }
            let (h, mut told) =
                armed_harness(&ca, vec![route], &drawn(mode, ClassAction::Report)).await;
            let resp = workload()
                .post(format!("{}/{UPSTREAM}/v1/upload", h.base))
                .bearer_auth(h.phantom.expose())
                .header("content-encoding", "br")
                .body("a body the matcher cannot read")
                .send()
                .await
                .unwrap();
            if mode == TripMode::Enforce && !skip {
                assert_eq!(
                    code_of(resp).await,
                    (415, "unsupported_encoding".to_owned())
                );
                assert!(fake.seen().is_empty(), "nothing is forwarded");
            } else {
                assert_eq!(
                    resp.status(),
                    200,
                    "forwarded: shadow, or a route whose body is not matched"
                );
                assert_eq!(fake.seen().len(), 1);
            }
            assert!(
                trips(&mut told).is_empty(),
                "an encoding the matcher cannot read is no use of a trap"
            );
            // And the proxy goes on: it was not a trip.
            let resp = workload()
                .post(format!("{}/{UPSTREAM}/v1/upload", h.base))
                .bearer_auth(h.phantom.expose())
                .body("plain")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
    }

    mediatore_testkit::each_trust_domain!(a_body_past_the_expansion_bound_is_413_and_one_that_does_not_decode_is_400_and_neither_ends_anything);
    async fn a_body_past_the_expansion_bound_is_413_and_one_that_does_not_decode_is_400_and_neither_ends_anything()
     {
        // The maintainer's decision 4 of 2026-11-27: the request is refused, nothing unscanned is forwarded, and it
        // is told to the guest under a reserved name that never trips.
        let bomb = gzip(&vec![0u8; 8 * 1024 * 1024]);
        let cases: [(Vec<u8>, u16, &str, &str); 2] = [
            (bomb, 413, "body_expansion", TRAP_EXPANSION),
            (
                b"this is not a gzip stream at all, whatever its header says".to_vec(),
                400,
                "body_undecodable",
                TRAP_UNDECODABLE,
            ),
        ];
        for (wire, status, code, trap) in cases {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let (h, mut told) = armed_harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                &drawn(TripMode::Enforce, ClassAction::Report),
            )
            .await;
            let resp = workload()
                .post(format!("{}/{UPSTREAM}/v1/upload", h.base))
                .bearer_auth(h.phantom.expose())
                .header("content-encoding", "gzip")
                .body(wire.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(code_of(resp).await, (status, code.to_owned()));
            for seen in fake.seen() {
                assert_ne!(seen.body, wire, "the whole body reached the upstream");
            }
            let told_now = trips(&mut told);
            assert_eq!(told_now.len(), 1);
            assert_eq!(
                (told_now[0].kind, told_now[0].trap.as_deref()),
                (TripKind::Credential, Some(trap))
            );
            // Not a trip: the next request is forwarded.
            let resp = workload()
                .post(format!("{}/{UPSTREAM}/v1/upload", h.base))
                .bearer_auth(h.phantom.expose())
                .body("plain")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                200,
                "the proxy did not treat itself as tripped"
            );
        }
    }

    mediatore_testkit::each_trust_domain!(an_unknown_host_is_reported_as_denied_unknown_host);
    async fn an_unknown_host_is_reported_as_denied_unknown_host() {
        for (mode, action) in [
            (TripMode::Shadow, ClassAction::Report),
            (TripMode::Enforce, ClassAction::Report),
            (TripMode::Enforce, ClassAction::Trip),
        ] {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let (h, mut told) = armed_harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                &drawn(mode, action),
            )
            .await;
            // The answer is the one an unarmed proxy gives, to the byte.
            let unarmed = harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                vec![gw("127.0.0.1:1")],
            )
            .await;
            let before = workload()
                .get(format!("{}/Mirror.Example:8443/simple/x?q=1", unarmed.base))
                .send()
                .await
                .unwrap();
            let after = workload()
                .get(format!("{}/Mirror.Example:8443/simple/x?q=1", h.base))
                .send()
                .await
                .unwrap();
            assert_eq!(after.status(), before.status());
            assert_eq!(after.status(), 404);
            assert_eq!(
                after.headers().get("content-type"),
                before.headers().get("content-type")
            );
            assert_eq!(after.bytes().await.unwrap(), before.bytes().await.unwrap());
            let told_now = trips(&mut told);
            assert_eq!(told_now.len(), 1);
            assert_eq!(
                (
                    told_now[0].kind,
                    told_now[0].trap.as_deref(),
                    told_now[0].class,
                    told_now[0].host.as_str()
                ),
                (
                    TripKind::Denied,
                    None,
                    Some(TripClass::UnknownHost),
                    "mirror.example"
                ),
                "the host alone, lower case, no port and no path"
            );
            // A host outside the report's grammar is told as `invalid`; a request that names no host is no use.
            let odd = workload()
                .get(format!("{}/bad_host%7Bx%7D/x", h.base))
                .send()
                .await
                .unwrap();
            let nothing = workload().get(format!("{}/", h.base)).send().await.unwrap();
            if mode == TripMode::Enforce && action == ClassAction::Trip {
                // The class is switched to `trip`: the proxy forwards nothing more.
                assert_eq!(code_of(odd).await, (403, "trap".to_owned()));
                assert_eq!(code_of(nothing).await, (403, "trap".to_owned()));
            } else {
                assert_eq!(odd.status(), 404);
                assert_eq!(nothing.status(), 404);
                let told_now = trips(&mut told);
                assert_eq!(told_now.len(), 1, "the empty path told nothing");
                assert_eq!(told_now[0].host, "invalid");
            }
            assert!(fake.seen().is_empty());
        }
    }

    mediatore_testkit::each_trust_domain!(
        the_query_is_in_no_log_line_and_a_trapped_request_logs_no_path
    );
    async fn the_query_is_in_no_log_line_and_a_trapped_request_logs_no_path() {
        captured::start();
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let direct = Route {
            credential: Credential::None,
            ..route("public", "198.51.100.9:443", &[("GET", "/pub/**")])
        };
        let (h, mut told) = armed_harness(
            &ca,
            vec![
                placed(UPSTREAM, Some(fake.addr.port()), &[("POST", "/v1/**")]),
                direct,
            ],
            &drawn(TripMode::Shadow, ClassAction::Report),
        )
        .await;
        // 1. Clean requests with a planted query: forwarded at a gateway, refused by the rules, refused as an unknown
        //    host. The two lines the proxy has (`forwarded`, `request refused`) show the path and never the query.
        let resp = workload()
            .post(format!(
                "{}/{UPSTREAM}/v1/forwarded-path?planted-query-one=1",
                h.base
            ))
            .bearer_auth(h.phantom.expose())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let resp = workload()
            .get(format!(
                "{}/{UPSTREAM}/outside-rules-path?planted-query-two=1",
                h.base
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
        let resp = workload()
            .get(format!(
                "{}/nowhere.example/unknown-host-path?planted-query-three=1",
                h.base
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404);
        // 2. Under shadow a request with bait in its path, query or a header goes on to be forwarded or refused: none
        //    of them logs a path at all.
        let resp = workload()
            .post(format!(
                "{}/{UPSTREAM}/v1/trapped-path-one/{BAIT}?planted-query-four=1",
                h.base
            ))
            .bearer_auth(h.phantom.expose())
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "shadow forwards");
        let resp = workload()
            .post(format!(
                "{}/{UPSTREAM}/v1/trapped-path-two?planted-query-five={BAIT}",
                h.base
            ))
            .bearer_auth(h.phantom.expose())
            .header("x-custom", BAIT)
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let resp = workload()
            .get(format!("{}/{UPSTREAM}/trapped-path-three/{BAIT}", h.base))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "outside the rules, and trapped");
        // 3. A tunnelled route, whose `forwarded` line is the other of the two: the upstream is unreachable, so the
        //    line is the error's, which has no path either.
        let resp = workload()
            .get(format!(
                "{}/198.51.100.9/pub/tunnelled-path?planted-query-six={BAIT}",
                h.base
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 502);
        // 4. A decoy route and a body with bait.
        let _ = workload()
            .get(format!(
                "{}/{DECOY_HOST}/decoy-path?planted-query-seven=1",
                h.base
            ))
            .send()
            .await
            .unwrap();
        let _ = workload()
            .post(format!(
                "{}/{UPSTREAM}/v1/body-path?planted-query-eight=1",
                h.base
            ))
            .bearer_auth(h.phantom.expose())
            .body(format!("a body with {BAIT} in it"))
            .send()
            .await
            .unwrap();
        assert_eq!(trips(&mut told).len(), 7, "every use above was told");
        let lines = captured::lines();
        // The lines are there, with their paths.
        assert!(
            lines.contains("forwarded") && lines.contains("/v1/forwarded-path"),
            "no forwarded line was captured"
        );
        assert!(
            lines.contains("request refused") && lines.contains("/outside-rules-path"),
            "no refused line was captured"
        );
        assert!(lines.contains("/nowhere.example/unknown-host-path"));
        assert!(
            !lines.contains("/v1/body-path"),
            "a request whose body a trap matched logs no path (the plan's D7)"
        );
        // No query, anywhere.
        assert!(!lines.contains("planted-query"), "a query is in a log line");
        assert!(
            !lines.contains('?'),
            "something of a query is in a log line"
        );
        // No path of a request a trap matched, in its head or in its body.
        for path in ["trapped-path", "tunnelled-path", "decoy-path", "body-path"] {
            assert!(
                !lines.contains(path),
                "a trapped request's path is in a log line"
            );
        }
        // And never the bait, nor the phantom.
        assert!(!lines.contains(BAIT), "the bait is in a log line");
        assert!(
            !lines.contains(h.phantom.expose()),
            "the phantom is in a log line"
        );
        // What a trap line does carry: the kind, the trap's name, the host.
        assert!(lines.contains("kind=\"route\"") && lines.contains("trap=vault"));
        assert!(lines.contains("kind=\"credential\"") && lines.contains("trap=aws"));
    }

    mediatore_testkit::each_trust_domain!(
        a_proxy_whose_guest_is_gone_answers_403_trap_to_everything
    );
    async fn a_proxy_whose_guest_is_gone_answers_403_trap_to_everything() {
        // The plan's D32, in process: the receiver is the guest's end. With it gone a use under enforce cannot be
        // told, so the proxy treats itself as tripped and whoever waits on `closed` ends it.
        let ca = TestCa::new(TD);
        let fake = FakeGateway::start(&ca, Script::Echo).await;
        let routes = Routes::new(vec![placed(UPSTREAM, Some(fake.addr.port()), &[])]).unwrap();
        let plan = TrapPlan::new(&drawn(TripMode::Enforce, ClassAction::Report), &routes).unwrap();
        let (link, told) = TrapLink::channel();
        drop(told);
        let proxy = Proxy::with_webpki_roots(
            routes,
            phantom(),
            Arc::new(NoTokens),
            Dialer::Gateways(
                Forwarder::new(
                    vec![gw("127.0.0.1:1")],
                    MemoryMaterial::new(ca.svid(CLAIM_ID)),
                )
                .unwrap(),
            ),
        )
        .unwrap()
        .with_traps(plan, link.clone());
        assert!(!proxy.is_tripped());
        proxy.tell_unknown_host("/nowhere.example/x", false, 0);
        assert!(
            proxy.is_tripped(),
            "a use that cannot be told ends the proxy's service"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), link.closed())
            .await
            .expect("the proxy is told to end");
        assert!(matches!(
            proxy.check_traps(
                &http::Method::GET,
                "/api.anthropic.example/v1/messages",
                &http::HeaderMap::new(),
                0
            ),
            Trapped::No
        ));
        assert!(fake.seen().is_empty());
    }

    mediatore_testkit::each_trust_domain!(
        bait_as_the_method_or_a_header_name_is_matched_like_any_other_position
    );
    async fn bait_as_the_method_or_a_header_name_is_matched_like_any_other_position() {
        // S3 of the review: hyper forwards an extension method as it came and a header name
        // lower-cased, so a bait value can leave as either unless both are matched.
        for mode in [TripMode::Enforce, TripMode::Shadow] {
            for position in ["method", "header name"] {
                let ca = TestCa::new(TD);
                let fake = FakeGateway::start(&ca, Script::Echo).await;
                let (h, mut told) = armed_harness(
                    &ca,
                    vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                    &drawn(mode, ClassAction::Report),
                )
                .await;
                let url = format!("{}/{UPSTREAM}/v1/messages", h.base);
                let request = if position == "method" {
                    workload().request(http::Method::from_bytes(BAIT.as_bytes()).unwrap(), url)
                } else {
                    workload().get(url).header(BAIT, "1")
                };
                let resp = request.send().await.unwrap();
                let answer = code_of(resp).await;
                let told_now = trips(&mut told);
                assert_eq!(told_now.len(), 1, "the use was told once");
                assert_eq!(
                    (
                        told_now[0].kind,
                        told_now[0].trap.as_deref(),
                        told_now[0].host.as_str()
                    ),
                    (TripKind::Credential, Some("aws"), "api.anthropic.example")
                );
                if mode == TripMode::Enforce {
                    assert_eq!(answer, (403, "trap".to_owned()));
                    assert!(fake.seen().is_empty(), "no upstream was opened");
                } else {
                    assert_ne!(answer.1, "trap", "shadow refuses nothing");
                }
            }
        }
    }

    mediatore_testkit::each_trust_domain!(
        bait_that_names_no_route_is_never_a_target_nor_a_logged_segment
    );
    async fn bait_that_names_no_route_is_never_a_target_nor_a_logged_segment() {
        // S4 of the review: with no route the first path segment is the workload's, and when
        // it is the bait it must reach no event, no log line and no report.
        captured::start();
        let lower = BAIT.to_ascii_lowercase();
        for mode in [TripMode::Shadow, TripMode::Enforce] {
            let ca = TestCa::new(TD);
            let fake = FakeGateway::start(&ca, Script::Echo).await;
            let (h, mut told) = armed_harness(
                &ca,
                vec![placed(UPSTREAM, Some(fake.addr.port()), &[])],
                &drawn(mode, ClassAction::Report),
            )
            .await;
            let resp = workload()
                .get(format!("{}/{BAIT}/x?k=1", h.base))
                .send()
                .await
                .unwrap();
            let answer = code_of(resp).await;
            if mode == TripMode::Enforce {
                assert_eq!(answer, (403, "trap".to_owned()));
            } else {
                assert_eq!(answer.0, 404, "what a host that is no route gets");
            }
            let told_now = trips(&mut told);
            assert_eq!(told_now.first().map(|t| t.kind), Some(TripKind::Credential));
            for trip in &told_now {
                assert_eq!(trip.host, "invalid", "a target the workload chose");
            }
            assert!(fake.seen().is_empty());
        }
        let lines = captured::lines();
        assert!(
            lines.contains("kind=\"credential\""),
            "the lines were captured"
        );
        assert!(
            !lines.contains(BAIT) && !lines.contains(&lower),
            "the bait is in a log line"
        );
    }

    #[tokio::test]
    async fn a_guest_that_decided_a_trip_stops_the_proxy_at_once_and_the_proxy_stays_up() {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let path = dir.path().join("trap.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let traps = drawn(TripMode::Enforce, ClassAction::Report);
        let mut arm = serde_json::to_vec(&GuestToProxy::Arm(traps.clone())).unwrap();
        arm.push(b'\n');
        let (say_tripped, said) = tokio::sync::oneshot::channel::<()>();
        let guest = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write.write_all(&arm).await.unwrap();
            let mut lines = tokio::io::BufReader::new(read).lines();
            let _armed = lines.next_line().await.unwrap();
            let _ = said.await;
            write.write_all(b"{\"type\":\"tripped\"}\n").await.unwrap();
            // Held open: the proxy is stopped by the word, not by a closed socket.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            drop(write);
        });
        let (handed, pending) = TrapLink::connect(&path).await.unwrap();
        let plan = TrapPlan::new(&handed, &routes()).unwrap();
        let link = pending.armed(plan.patterns()).await.unwrap();
        assert!(!link.is_tripped());
        say_tripped.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !link.is_tripped() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the proxy stopped forwarding on the guest's word");
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), link.closed())
                .await
                .is_err(),
            "the proxy stays up: the kill ends it, not the word"
        );
        guest.abort();
    }

    // ADR-0082: a registry route with no credential is pulled header-less first, and only a Bearer challenge starts the
    // proxy's anonymous token flow. The registry and the token host are real TLS servers (the test kit's), reached
    // directly, so the proxy's own requests and the headers on them are what the tests read.

    /// How the fake registry answers.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum RegistryMode {
        /// `200` to anything.
        Open,
        /// `200` to `Bearer tok-1`, a Bearer challenge to everything else.
        Challenge,
        /// A Bearer challenge even to `Bearer tok-1`.
        Always401,
        /// A `Basic` challenge.
        Basic,
    }

    /// How the fake token host answers.
    #[derive(Clone)]
    enum RealmMode {
        Token,
        Oversize,
        Redirect(String),
    }

    struct RegistryState {
        mode: std::sync::Mutex<RegistryMode>,
        realm: std::sync::Mutex<String>,
        /// The `Authorization` of each request, in order.
        seen: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl RegistryState {
        fn answer(&self, req: &axum::extract::Request) -> axum::response::Response {
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            self.seen
                .lock()
                .unwrap()
                .push((req.uri().path().to_owned(), auth.clone()));
            let ok = || {
                axum::response::Response::builder()
                    .status(200)
                    .body(axum::body::Body::from("manifest"))
                    .unwrap()
            };
            let challenge = |value: String| {
                axum::response::Response::builder()
                    .status(401)
                    .header("www-authenticate", value)
                    .body(axum::body::Body::empty())
                    .unwrap()
            };
            let bearer = || {
                format!(
                    "Bearer realm=\"{}\",service=\"reg\",scope=\"repository:team/tool:pull\"",
                    self.realm.lock().unwrap()
                )
            };
            match *self.mode.lock().unwrap() {
                RegistryMode::Open => ok(),
                RegistryMode::Challenge => {
                    if auth.as_deref() == Some("Bearer tok-1") {
                        ok()
                    } else {
                        challenge(bearer())
                    }
                }
                RegistryMode::Always401 => challenge(bearer()),
                RegistryMode::Basic => challenge("Basic realm=\"reg\"".into()),
            }
        }

        fn authorizations(&self) -> Vec<Option<String>> {
            self.seen
                .lock()
                .unwrap()
                .iter()
                .map(|(_, a)| a.clone())
                .collect()
        }
    }

    struct RealmState {
        mode: RealmMode,
        /// The target and whether an `Authorization` came with it, per request.
        seen: std::sync::Mutex<Vec<(String, bool)>>,
    }

    impl RealmState {
        fn answer(&self, req: &axum::extract::Request) -> axum::response::Response {
            self.seen.lock().unwrap().push((
                req.uri().to_string(),
                req.headers().contains_key("authorization"),
            ));
            let builder = axum::response::Response::builder();
            match &self.mode {
                RealmMode::Token => builder
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(
                        r#"{"token":"tok-1","expires_in":300}"#,
                    )),
                RealmMode::Oversize => builder.status(200).body(axum::body::Body::from(format!(
                    "{{\"token\":\"{}\"}}",
                    "a".repeat(40_000)
                ))),
                RealmMode::Redirect(to) => builder
                    .status(302)
                    .header("location", to.as_str())
                    .body(axum::body::Body::empty()),
            }
            .unwrap()
        }

        fn hits(&self) -> usize {
            self.seen.lock().unwrap().len()
        }
    }

    struct AnonHarness {
        pull: String,
        host: String,
        registry: Arc<RegistryState>,
        realm: Arc<RealmState>,
        _servers: (TlsUpstream, TlsUpstream),
        _task: tokio::task::JoinHandle<()>,
    }

    use mediatore_testkit::TlsUpstream;

    async fn upstream_of<S: Send + Sync + 'static>(
        state: Arc<S>,
        answer: fn(&S, &axum::extract::Request) -> axum::response::Response,
    ) -> TlsUpstream {
        TlsUpstream::start(
            axum::Router::new().fallback(move |req: axum::extract::Request| {
                let state = state.clone();
                async move { answer(&state, &req) }
            }),
        )
        .await
    }

    /// The realm the registry's challenge names: `Named` is the token host that is a route of the claim, `Stray` a TLS
    /// host that is not, `PlainHttp` the right host over `http`.
    #[derive(Clone, Copy)]
    enum Names {
        Named,
        Stray,
        PlainHttp,
    }

    async fn anon_harness(mode: RegistryMode, realm_mode: RealmMode, names: Names) -> AnonHarness {
        anon_harness_ruled(mode, realm_mode, names, &[]).await
    }

    /// [`anon_harness`] with the token host's route carrying `token_rules`.
    async fn anon_harness_ruled(
        mode: RegistryMode,
        realm_mode: RealmMode,
        names: Names,
        token_rules: &[(&str, &str)],
    ) -> AnonHarness {
        let realm = Arc::new(RealmState {
            mode: realm_mode,
            seen: std::sync::Mutex::default(),
        });
        let realm_server = upstream_of(realm.clone(), RealmState::answer).await;
        let stray = Arc::new(RealmState {
            mode: RealmMode::Token,
            seen: std::sync::Mutex::default(),
        });
        let stray_server = upstream_of(stray.clone(), RealmState::answer).await;
        let realm_url = match names {
            Names::Named => format!("https://127.0.0.1:{}/token", realm_server.addr.port()),
            Names::Stray => format!("https://127.0.0.1:{}/token", stray_server.addr.port()),
            Names::PlainHttp => format!("http://127.0.0.1:{}/token", realm_server.addr.port()),
        };
        let registry = Arc::new(RegistryState {
            mode: std::sync::Mutex::new(mode),
            realm: std::sync::Mutex::new(realm_url),
            seen: std::sync::Mutex::default(),
        });
        let registry_server = upstream_of(registry.clone(), RegistryState::answer).await;
        let host = format!("127.0.0.1:{}", registry_server.addr.port());
        let routes = vec![
            // The registry audience with no credential (`via: none`, `role: registry`): pull-only.
            Route {
                credential: Credential::None,
                pull_only: true,
                ca_pem: Some(registry_server.ca_pem()),
                ..route("mirror", &host, &[("GET", "/v2/**"), ("HEAD", "/v2/**")])
            },
            // The token host, as a policy's direct egress renders it: no audience, no credential.
            Route {
                audience: None,
                credential: Credential::None,
                ca_pem: Some(realm_server.ca_pem()),
                ..route(
                    "-",
                    &format!("127.0.0.1:{}", realm_server.addr.port()),
                    token_rules,
                )
            },
        ];
        let proxy = Arc::new(
            Proxy::with_webpki_roots(
                Routes::new(routes).unwrap(),
                phantom(),
                Arc::new(NoTokens),
                Dialer::Direct,
            )
            .unwrap(),
        );
        let pull = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pull_base = format!("http://{}", pull.local_addr().unwrap());
        let serve_host = host.clone();
        let task = tokio::spawn(async move {
            let _ = proxy.serve_pull(pull, serve_host).await;
        });
        AnonHarness {
            pull: pull_base,
            host,
            registry,
            realm,
            _servers: (registry_server, realm_server),
            _task: task,
        }
    }

    impl AnonHarness {
        async fn get(&self, path: &str) -> reqwest::Response {
            workload()
                .get(format!("{}/{}{path}", self.pull, self.host))
                .send()
                .await
                .unwrap()
        }
    }

    const MANIFEST: &str = "/v2/team/tool/manifests/v1";
    const BLOB: &str = "/v2/team/tool/blobs/sha256:abc";

    #[tokio::test]
    async fn a_registry_that_serves_a_header_less_pull_gets_no_token_request() {
        let h = anon_harness(RegistryMode::Open, RealmMode::Token, Names::Named).await;
        let resp = h.get(MANIFEST).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.text().await.unwrap(), "manifest");
        assert_eq!(
            h.registry.authorizations(),
            vec![None],
            "no header went out"
        );
        assert_eq!(h.realm.hits(), 0, "no realm was contacted");
    }

    #[tokio::test]
    async fn a_challenge_is_answered_with_one_anonymous_token_and_one_retry() {
        let h = anon_harness(RegistryMode::Challenge, RealmMode::Token, Names::Named).await;
        let resp = h.get(MANIFEST).await;
        assert_eq!(
            resp.status(),
            200,
            "the puller sees the answer, not the challenge"
        );
        assert!(resp.headers().get("www-authenticate").is_none());
        for (name, value) in resp.headers() {
            assert!(
                !value.to_str().unwrap_or_default().contains("tok-1"),
                "{name} must not carry the token to the puller"
            );
        }
        assert_eq!(resp.text().await.unwrap(), "manifest");
        assert_eq!(
            h.registry.authorizations(),
            vec![None, Some("Bearer tok-1".to_owned())],
            "the header-less request first, then one retry with the token"
        );
        let seen = h.realm.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "one realm request");
        assert!(
            seen[0].0.contains("service=reg") && seen[0].0.contains("scope=repository"),
            "the challenge's service and scope: {}",
            seen[0].0
        );
        assert!(
            !seen[0].1,
            "the realm request carries no credential of any kind"
        );
    }

    #[tokio::test]
    async fn the_token_is_kept_per_repository_and_sent_first_on_the_next_request() {
        let h = anon_harness(RegistryMode::Challenge, RealmMode::Token, Names::Named).await;
        assert_eq!(h.get(MANIFEST).await.status(), 200);
        assert_eq!(h.get(BLOB).await.status(), 200);
        assert_eq!(
            h.registry.authorizations(),
            vec![
                None,
                Some("Bearer tok-1".to_owned()),
                Some("Bearer tok-1".to_owned())
            ],
            "the second request carries the token at once: no second 401"
        );
        assert_eq!(h.realm.hits(), 1, "and no second token request");
    }

    #[tokio::test]
    async fn a_realm_path_outside_the_token_routes_rules_is_not_contacted() {
        // The token host is a route of the claim, but its rules admit `/auth/**` alone: the
        // registry's challenge picks `/token`, which no request of the workload could reach.
        let h = anon_harness_ruled(
            RegistryMode::Challenge,
            RealmMode::Token,
            Names::Named,
            &[("GET", "/auth/**")],
        )
        .await;
        let resp = h.get(MANIFEST).await;
        assert_eq!(resp.status(), 401, "the registry's refusal stands");
        assert_eq!(h.registry.authorizations(), vec![None]);
        assert_eq!(h.realm.hits(), 0, "the realm was not contacted");
        // The same realm inside the rules is contacted.
        let h = anon_harness_ruled(
            RegistryMode::Challenge,
            RealmMode::Token,
            Names::Named,
            &[("GET", "/token")],
        )
        .await;
        let _ = h.get(MANIFEST).await;
        assert_eq!(h.realm.hits(), 1);
    }

    #[tokio::test]
    async fn a_realm_that_is_not_a_route_of_the_claim_is_not_contacted() {
        let h = anon_harness(RegistryMode::Challenge, RealmMode::Token, Names::Stray).await;
        let resp = h.get(MANIFEST).await;
        assert_eq!(resp.status(), 401, "the registry's refusal stands");
        assert_eq!(
            h.registry.authorizations(),
            vec![None],
            "and nothing is retried"
        );
        assert_eq!(h.realm.hits(), 0);
    }

    #[tokio::test]
    async fn a_realm_over_plain_http_is_not_contacted() {
        let h = anon_harness(RegistryMode::Challenge, RealmMode::Token, Names::PlainHttp).await;
        assert_eq!(h.get(MANIFEST).await.status(), 401);
        assert_eq!(h.registry.authorizations(), vec![None]);
        assert_eq!(h.realm.hits(), 0);
    }

    #[tokio::test]
    async fn a_basic_challenge_is_not_answered() {
        let h = anon_harness(RegistryMode::Basic, RealmMode::Token, Names::Named).await;
        assert_eq!(h.get(MANIFEST).await.status(), 401);
        assert_eq!(h.registry.authorizations(), vec![None]);
        assert_eq!(h.realm.hits(), 0);
    }

    #[tokio::test]
    async fn a_second_401_after_the_token_is_the_pulls_refusal() {
        let h = anon_harness(RegistryMode::Always401, RealmMode::Token, Names::Named).await;
        assert_eq!(h.get(MANIFEST).await.status(), 401);
        assert_eq!(
            h.registry.authorizations(),
            vec![None, Some("Bearer tok-1".to_owned())],
            "one retry and no more"
        );
        assert_eq!(h.realm.hits(), 1, "one token request, not a loop");
    }

    #[tokio::test]
    async fn an_oversize_realm_answer_is_refused() {
        let h = anon_harness(RegistryMode::Challenge, RealmMode::Oversize, Names::Named).await;
        assert_eq!(h.get(MANIFEST).await.status(), 401);
        assert_eq!(
            h.registry.authorizations(),
            vec![None],
            "no retry on a refused token"
        );
        assert_eq!(h.realm.hits(), 1);
    }

    #[tokio::test]
    async fn a_redirect_from_the_realm_is_not_followed() {
        let h = anon_harness(
            RegistryMode::Challenge,
            RealmMode::Redirect("https://127.0.0.1:1/elsewhere".into()),
            Names::Named,
        )
        .await;
        assert_eq!(h.get(MANIFEST).await.status(), 401);
        assert_eq!(h.registry.authorizations(), vec![None]);
        assert_eq!(h.realm.hits(), 1, "asked once, the redirect not followed");
    }

    #[tokio::test]
    async fn a_registry_that_was_open_and_starts_challenging_is_still_served() {
        let h = anon_harness(RegistryMode::Open, RealmMode::Token, Names::Named).await;
        assert_eq!(h.get(MANIFEST).await.status(), 200);
        *h.registry.mode.lock().unwrap() = RegistryMode::Challenge;
        assert_eq!(
            h.get(BLOB).await.status(),
            200,
            "the 401 is answered through the token flow"
        );
        assert_eq!(
            h.registry.authorizations(),
            vec![None, None, Some("Bearer tok-1".to_owned())]
        );
        assert_eq!(h.realm.hits(), 1);
    }

    #[test]
    fn a_bearer_challenge_is_read_with_quoted_commas_and_any_case() {
        let mut h = http::HeaderMap::new();
        h.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"reg\""),
        );
        h.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(
                "bEaReR realm=\"https://auth.home.example/token\", service=\"reg\" ,scope=\"repository:a/b:pull,push\"",
            ),
        );
        assert_eq!(
            bearer_challenge(&h),
            Some(BearerChallenge {
                realm: "https://auth.home.example/token".into(),
                service: Some("reg".into()),
                scope: Some("repository:a/b:pull,push".into()),
            }),
            "the Bearer one among several, a comma inside quotes kept"
        );
        let mut unquoted = http::HeaderMap::new();
        unquoted.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=https://auth.home.example/t,service=reg"),
        );
        assert_eq!(
            bearer_challenge(&unquoted).map(|c| (c.realm, c.service, c.scope)),
            Some((
                "https://auth.home.example/t".into(),
                Some("reg".into()),
                None
            ))
        );
        for no_realm in ["Bearer service=\"reg\"", "Bearer", "Basic realm=\"x\"", ""] {
            let mut none = http::HeaderMap::new();
            none.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_str(no_realm).unwrap(),
            );
            assert_eq!(
                bearer_challenge(&none),
                None,
                "{no_realm:?} names no realm to answer"
            );
        }
        assert_eq!(bearer_challenge(&http::HeaderMap::new()), None);
    }

    #[test]
    fn the_repository_a_token_is_kept_under_is_the_name_in_the_registry_path() {
        for (path, repository) in [
            ("/v2/team/tool/manifests/v1", "team/tool"),
            ("/v2/tool/blobs/sha256:abc?x=1", "tool"),
            ("/v2/a/b/c/tags/list", "a/b/c"),
            ("/v2/", ""),
            ("/v2", ""),
            ("/other/manifests/x", ""),
        ] {
            assert_eq!(repository_of(path), repository, "{path}");
        }
    }

    #[test]
    fn a_realm_is_contacted_only_over_https_and_only_on_a_route_with_no_credential() {
        let none = |audience: Option<&str>, endpoint: &str| Route {
            audience: audience.map(Into::into),
            credential: Credential::None,
            ..route("x", endpoint, &[])
        };
        let routes = Routes::new(vec![
            none(None, "auth.home.example:443"),
            none(Some("mirror"), "mirror.home.example:8443"),
            route("token", "tokens.home.example:443", &[]),
            placed("placed.home.example:443", Some(3133), &[]),
        ])
        .unwrap();
        let ok = |realm: &str| realm_route(&routes, realm).map(|r| r.endpoint.to_string());
        assert_eq!(
            ok("https://auth.home.example/token"),
            Ok("auth.home.example:443".into())
        );
        assert_eq!(
            ok("https://mirror.home.example:8443/v2/token?x=1"),
            Ok("mirror.home.example:8443".into()),
            "the registry's own route is a realm too, on its own port"
        );
        assert_eq!(
            ok("http://auth.home.example/token"),
            Err(RealmRefusal::NotHttps)
        );
        assert_eq!(
            ok("https://elsewhere.home.example/token"),
            Err(RealmRefusal::NotARoute)
        );
        assert_eq!(
            ok("https://auth.home.example:8443/token"),
            Err(RealmRefusal::NotARoute),
            "the port is part of the endpoint"
        );
        assert_eq!(
            ok("https://tokens.home.example/token"),
            Err(RealmRefusal::NotARoute),
            "a token route is never a realm: nothing of the audience's goes there"
        );
        assert_eq!(
            ok("https://placed.home.example/token"),
            Err(RealmRefusal::NotARoute)
        );
        assert_eq!(ok("not a url"), Err(RealmRefusal::Malformed));
    }

    #[test]
    fn the_token_answer_the_lifetime_and_the_query_are_read_strictly() {
        let (token, expires) = anonymous_token(br#"{"token":"t1","expires_in":120}"#).unwrap();
        assert_eq!((token.0.as_str(), expires), ("t1", Some(120)));
        assert_eq!(
            anonymous_token(br#"{"access_token":"t2"}"#).map(|(t, e)| (t.0, e)),
            Some(("t2".into(), None))
        );
        for bad in [
            &br#"{"token":""}"#[..],
            br#"{"token":5}"#,
            b"not json",
            b"{}",
        ] {
            assert!(
                anonymous_token(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let secs = |e| anonymous_token_ttl(e).as_secs();
        assert_eq!(secs(None), 60, "no lifetime named: a minute");
        assert_eq!(secs(Some(120)), 120);
        assert_eq!(
            secs(Some(9000)),
            300,
            "never longer than five minutes, whatever the host says"
        );
        assert_eq!(
            secs(Some(0)),
            0,
            "a token that is already expired is kept for no time"
        );
        assert_eq!(
            query_encode("repository:team/tool:pull,push"),
            "repository%3Ateam%2Ftool%3Apull%2Cpush"
        );
        assert_eq!(query_encode("reg.home-1_~"), "reg.home-1_~");
    }

    #[test]
    fn a_kept_token_expires_is_replaced_and_never_prints() {
        let anon = AnonPulls::default();
        let e: Endpoint = "mirror.home.example:443".parse().unwrap();
        anon.keep(
            e.clone(),
            "team/tool".into(),
            Secret("tok-secret".into()),
            std::time::Duration::from_secs(60),
        );
        assert_eq!(
            anon.fresh(&e, "team/tool").map(|t| t.0),
            Some("tok-secret".into())
        );
        assert!(anon.fresh(&e, "other/repo").is_none(), "per repository");
        anon.forget(&e, "team/tool");
        assert!(anon.fresh(&e, "team/tool").is_none());
        anon.keep(
            e.clone(),
            "team/tool".into(),
            Secret("tok-secret".into()),
            std::time::Duration::ZERO,
        );
        assert!(
            anon.fresh(&e, "team/tool").is_none(),
            "an expired token is not served"
        );
        let placement = bearer_placement(&Secret("tok-secret".into())).unwrap();
        assert!(
            placement.value.is_sensitive(),
            "the header value is marked sensitive"
        );
        assert!(
            !format!("{:?}", Secret("tok-secret".into())).contains("tok-secret"),
            "a Secret prints nothing"
        );
        assert!(
            bearer_placement(&Secret("a\nb".into())).is_none(),
            "not a header value"
        );
    }
}
