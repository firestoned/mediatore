// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The workload rootfs: pulled from its OCI registry by the guest, as root, and unpacked
//! onto the sandbox tmpfs before the ruleset and the jail (ADR-0021).
//!
//! The guest speaks the distribution API itself, anonymously, following one bearer
//! challenge; every blob is verified against its digest, the manifest digest is what the
//! audit records. Layers are applied in order with whiteouts, and an entry that would land
//! outside the rootfs refuses the image.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mediatore_proto::image::{ImageReference, is_sha256_digest as is_digest};
use mediatore_proto::{PullError, RegistryCredential, Secret};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// What `Accept` says on a manifest request: both families, image and index.
const ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json";

/// How much of a blob is gathered in memory before it is written to its staged file: 1 MiB, so a layer costs
/// one write per mebibyte and not one per network chunk.
const BLOB_WRITE_BUFFER: usize = 1 << 20;

/// The most a manifest or a token endpoint's answer may weigh: 4 MiB, far above any real one. Both are held in
/// memory whole, so a registry that streams without end is cut off here.
const MAX_BODY: u64 = 4 << 20;

/// The platform the guest selects from an index: `linux` and this machine's architecture
/// in the registry's spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    /// `linux`.
    pub os: String,
    /// `amd64`, `arm64`, ...
    pub architecture: String,
}

impl Platform {
    /// This machine's.
    #[must_use]
    pub fn this() -> Self {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        Self {
            os: "linux".into(),
            architecture: architecture.into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    size: u64,
    #[serde(default)]
    platform: Option<Platform>,
}

impl<'de> Deserialize<'de> for Platform {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Raw {
            os: String,
            architecture: String,
        }
        let r = Raw::deserialize(d)?;
        Ok(Self {
            os: r.os,
            architecture: r.architecture,
        })
    }
}

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    #[serde(default)]
    manifests: Vec<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

/// How a layer's bytes are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayerEncoding {
    Tar,
    Gzip,
}

fn layer_encoding(media_type: &str) -> anyhow::Result<LayerEncoding> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => Ok(LayerEncoding::Tar),
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => Ok(LayerEncoding::Gzip),
        other => {
            anyhow::bail!("layer media type {other:?} is not supported (tar and tar+gzip are)")
        }
    }
}

/// What a pull produced, for the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pulled {
    /// The manifest digest the reference resolved to: what ran.
    pub digest: String,
    /// Layers applied.
    pub layers: usize,
    /// Bytes fetched for the layers.
    pub bytes: u64,
    /// Where the pull's time went (ADR-0094).
    pub timings: PullTimings,
}

/// What a request of a pull was for (ADR-0094 decision 2). The client sends no ping: a registry's challenge
/// is a `401` on the first manifest request, then a token request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A manifest, or the index that names it.
    Manifest,
    /// A bearer token from the registry's realm.
    Token,
    /// A layer's blob.
    Blob,
}

impl RequestKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Token => "token",
            Self::Blob => "blob",
        }
    }
}

/// One request of a pull, as the guest's own registry client saw it: numbers and a kind, never a URL, a header or a
/// word the registry said (ADR-0094 decision 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestTiming {
    /// What it was for.
    pub kind: RequestKind,
    /// The hundreds digit of the answer's status: `2` for `2xx`, `4` for `4xx`.
    pub status_class: u8,
    /// When it was sent, in milliseconds from the start of the pull.
    pub at_ms: u64,
    /// From the request sent to the response's headers: the proxy, the gateway and the upstream together.
    pub ttfb_ms: u64,
    /// From the headers to the end of the body.
    pub body_ms: u64,
    /// The body's bytes.
    pub bytes: u64,
}

/// One layer of a pull: its place, its compressed size and the time each half took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LayerTiming {
    /// Its place in the manifest.
    pub index: usize,
    /// Its compressed bytes.
    pub bytes: u64,
    /// The blob's fetch.
    pub fetch_ms: u64,
    /// Its unpack into the rootfs.
    pub apply_ms: u64,
}

/// Where a pull's time went (ADR-0094 decision 2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PullTimings {
    /// The first manifest request, from the start of the pull to its answer.
    pub manifest_ms: u64,
    /// Each layer, in manifest order.
    pub layers: Vec<LayerTiming>,
    /// Every request, in the order it was sent.
    pub requests: Vec<RequestTiming>,
    /// The whole pull.
    pub total_ms: u64,
}

/// The most request lines said for one pull (ADR-0094 decision 2); the rest are counted.
pub const MAX_REQUEST_LINES: usize = 64;

/// The lines that say where `timings` of a pull from `registry` went (ADR-0094 decisions 2 to 4). The registry's
/// host is the owner's own `workload.image`; everything else is a name or a number, so nothing a registry, a
/// gateway or an image says can reach a line. At most [`MAX_REQUEST_LINES`] requests are listed.
#[must_use]
pub fn format_pull_timings(registry: &str, timings: &PullTimings) -> Vec<String> {
    let mut lines = vec![format!(
        "mediatore: pull from {registry}: manifest {} ms, layers {}, requests {}, total {} ms",
        timings.manifest_ms,
        timings.layers.len(),
        timings.requests.len(),
        timings.total_ms
    )];
    for (n, r) in timings.requests.iter().take(MAX_REQUEST_LINES).enumerate() {
        lines.push(format!(
            "mediatore: pull request {} {} at {} ms: {}xx, first byte {} ms, body {} ms, {} bytes",
            n + 1,
            r.kind.as_str(),
            r.at_ms,
            r.status_class,
            r.ttfb_ms,
            r.body_ms,
            r.bytes
        ));
    }
    if timings.requests.len() > MAX_REQUEST_LINES {
        lines.push(format!(
            "mediatore: pull {} more requests not listed",
            timings.requests.len() - MAX_REQUEST_LINES
        ));
    }
    for l in &timings.layers {
        lines.push(format!(
            "mediatore: pull layer {}: {} bytes, fetch {} ms, unpack {} ms",
            l.index, l.bytes, l.fetch_ms, l.apply_ms
        ));
    }
    lines
}

/// The requests of one pull, noted as they finish by whichever task made them, and the pull's clock (ADR-0094
/// decision 2). Shared by a pull's session and every copy of it, so the layers fetched side by side note into one.
struct Clock {
    started: std::time::Instant,
    requests: std::sync::Mutex<Vec<RequestTiming>>,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            started: std::time::Instant::now(),
            requests: std::sync::Mutex::default(),
        }
    }
}

impl Clock {
    /// Milliseconds since the pull began.
    fn now_ms(&self) -> u64 {
        millis_since(self.started)
    }

    fn note(&self, request: RequestTiming) {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(request);
    }

    /// The requests noted so far, in the order they were sent.
    fn requests(&self) -> Vec<RequestTiming> {
        let mut all = self
            .requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        all.sort_by_key(|r| r.at_ms);
        all
    }
}

/// When a request was sent and how long its headers took: what [`Puller::get`] hands back beside the response, for
/// the caller to finish with the body's time and size.
#[derive(Debug, Clone, Copy)]
struct Sent {
    at_ms: u64,
    ttfb_ms: u64,
}

impl Sent {
    /// The request, finished: its body took `body_ms` and held `bytes`.
    fn done(
        self,
        kind: RequestKind,
        status: reqwest::StatusCode,
        body_ms: u64,
        bytes: u64,
    ) -> RequestTiming {
        RequestTiming {
            kind,
            status_class: u8::try_from(status.as_u16() / 100).unwrap_or(0),
            at_ms: self.at_ms,
            ttfb_ms: self.ttfb_ms,
            body_ms,
            bytes,
        }
    }
}

/// A registry, or the claim's proxy in front of it, answered a request of the pull with a status
/// that is not success: the status, and what kind of failure it is (ADR-0076 decision 2).
#[derive(Debug, thiserror::Error)]
#[error("{what} refused: {status}")]
pub struct Answered {
    what: String,
    status: reqwest::StatusCode,
    kind: PullError,
}

/// The whole pull did not finish within its deadline (ADR-0063 decision 9).
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct DeadlinePassed(pub(crate) String);

/// The codes the claim's egress proxy answers a pull request with when no gateway carried it
/// (`egress::refuse`, a `502` with `{"error": code}`), and what kind of failure each is. Any
/// other code, or a body that is not the proxy's, is read by its status alone.
const PROXY_CODES: [(&str, PullError); 4] = [
    ("gateway_refused", PullError::Refused),
    ("gateway_unreachable", PullError::Unreachable),
    ("upstream_unreachable", PullError::Unreachable),
    ("inject_unavailable", PullError::Unreachable),
];

/// What kind of failure a status is, with the proxy's code when the pull went through it.
fn kind_of_status(status: reqwest::StatusCode, proxy_code: Option<&str>) -> PullError {
    if let Some(kind) = proxy_code.and_then(|c| {
        PROXY_CODES
            .iter()
            .find(|(code, _)| *code == c)
            .map(|(_, k)| *k)
    }) {
        return kind;
    }
    match status.as_u16() {
        404 => PullError::NotFound,
        429 | 500..=599 => PullError::Unavailable,
        _ => PullError::Refused,
    }
}

/// What kind of failure a failed pull is (ADR-0076 decision 2), from the error's chain: a status
/// the registry or the proxy answered, a bound that passed, a transport that failed, the guest's
/// own file system; anything else is what the registry served not being usable.
#[must_use]
pub fn kind_of(e: &anyhow::Error) -> PullError {
    for cause in e.chain() {
        if let Some(a) = cause.downcast_ref::<Answered>() {
            return a.kind;
        }
        if cause.downcast_ref::<DeadlinePassed>().is_some() {
            return PullError::Timeout;
        }
        if let Some(r) = cause.downcast_ref::<reqwest::Error>() {
            return if r.is_timeout() {
                PullError::Timeout
            } else {
                PullError::Unreachable
            };
        }
        if cause.downcast_ref::<std::io::Error>().is_some() {
            return PullError::Failed;
        }
    }
    PullError::Invalid
}

/// How long a pull may take (ADR-0063 decision 9): a connection that does not open, a read that brings nothing, or a
/// whole pull that does not finish fails the claim before the jail, with the registry named. The defaults are the
/// decision's; the guest takes the idle and whole-pull values from its environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PullBounds {
    /// To open each connection.
    pub connect: Duration,
    /// Between two reads of a response, its headers included (`MEDIATORE_PULL_IDLE_SECS`).
    pub idle: Duration,
    /// For the whole pull, manifests and every layer (`MEDIATORE_PULL_DEADLINE_SECS`).
    pub deadline: Duration,
}

impl Default for PullBounds {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            idle: Duration::from_mins(1),
            deadline: Duration::from_mins(15),
        }
    }
}

/// The pull client: one per guest, anonymous, HTTPS unless the registry is listed as plain.
#[derive(Debug, Clone)]
pub struct Puller {
    http: reqwest::Client,
    bounds: PullBounds,
    /// The extra roots a registry on the operator's PKI chains to (`MEDIATORE_REGISTRY_CA`).
    registry_ca: Option<Vec<u8>>,
    /// How a direct pull negotiates the TLS key exchange (`MEDIATORE_REGISTRY_KEY_EXCHANGE`,
    /// roadmap 19 register row K-2): `hybrid-first` unless the operator says `hybrid-only`.
    key_exchange: mediatore_proto::tls::KeyExchange,
    plain_http: BTreeSet<String>,
    platform: Platform,
    /// Never set outside tests: the fake registry speaks plain HTTP.
    plain_http_credentials: bool,
    /// The registry the gateway places a credential for (ADR-0043), pulled through the claim's egress proxy.
    placed: Option<Placed>,
}

/// A registry pulled through the claim's egress proxy on a loopback port that no jail rule lists (ADR-0043
/// decision 3). Requests go there as plain HTTP under `/<registry host>/`, carry no credential, answer no challenge
/// and follow no redirect: the gateway places what the registry accepts, and anything that would send the VM to
/// another host is refused.
#[derive(Debug, Clone)]
struct Placed {
    host: String,
    /// `http://<addr>/<host>`, the prefix of every URL of this registry.
    base: String,
    /// A client that follows no redirect and needs no TLS (the proxy is on loopback).
    http: reqwest::Client,
}

/// One pull's credentials: the operator's, when the claim carries one (ADR-0022), and the
/// bearer token the registry's challenge yields. Kept for the pull only.
#[derive(Default, Clone)]
struct Session {
    token: Option<String>,
    basic: Option<(String, Secret)>,
    /// The registry challenged with `Basic`: send the credential on the requests themselves.
    send_basic: bool,
    /// The pull's clock and the requests it notes (ADR-0094); shared by every copy of the session.
    clock: Arc<Clock>,
}

/// How many layers are fetched ahead of the one being applied, the one being applied included.
///
/// This is also the bound on the staged data: the scratch directory is the sandbox's tmpfs, which holds the
/// unpacked image too, so layers fetched and not yet applied must not pile up. At most this many compressed
/// layers (each at most its descriptor's `size`, which a blob over it is refused for) are staged at once, and a
/// layer is only fetched once one before it has been applied and its staged file removed.
const LAYERS_IN_FLIGHT: usize = 3;

/// Milliseconds since `since`, for the pull's log lines.
fn millis_since(since: std::time::Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A layer fetched into the scratch directory: where it is, how big, and how long the fetch took.
struct Fetched {
    staged: PathBuf,
    size: u64,
    fetch_ms: u64,
}

/// The fetches of a pull still running or waiting to be applied, in layer order. Dropped, they stop: a pull that is
/// cancelled (the deadline) or fails leaves no task fetching on.
#[derive(Default)]
struct Fetches(std::collections::VecDeque<tokio::task::JoinHandle<anyhow::Result<Fetched>>>);

impl Fetches {
    /// Stop every fetch and wait for it to stop, then remove what any of them staged under `scratch`.
    async fn cancel(&mut self, scratch: &Path) {
        for handle in &self.0 {
            handle.abort();
        }
        for handle in self.0.drain(..) {
            let _ = handle.await;
        }
        let Ok(mut dir) = tokio::fs::read_dir(scratch).await else {
            return;
        };
        while let Ok(Some(entry)) = dir.next_entry().await {
            if entry.file_name().to_string_lossy().starts_with("layer-") {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
    }
}

impl Drop for Fetches {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

impl Puller {
    /// A client for this platform; `plain_http` lists the registries (`host[:port]`)
    /// reached over HTTP instead of HTTPS.
    pub fn new(plain_http: &[String]) -> anyhow::Result<Self> {
        // TLS 1.3 over the Mozilla roots on aws-lc-rs (ADR-0007 decision 6): the registry
        // is a system we do not operate, so the far end keeps a classical fallback.
        let bounds = PullBounds::default();
        let key_exchange = mediatore_proto::tls::KeyExchange::HybridFirst;
        let http = build_client(None, key_exchange, bounds)?;
        Ok(Self {
            http,
            bounds,
            registry_ca: None,
            key_exchange,
            plain_http: plain_http.iter().cloned().collect(),
            platform: Platform::this(),
            plain_http_credentials: false,
            placed: None,
        })
    }

    /// Pull `host` through the claim's egress proxy at `proxy` (ADR-0043 decisions 2 and 3): the proxy sends each request
    /// to a gateway, which places the credential, so this client holds none, answers no challenge and follows no
    /// redirect for that registry. Every other registry is reached as before.
    ///
    /// # Errors
    /// The client cannot be built.
    pub fn with_placed_registry(
        mut self,
        host: &str,
        proxy: std::net::SocketAddr,
    ) -> anyhow::Result<Self> {
        let http = placed_client(self.bounds)?;
        self.placed = Some(Placed {
            host: host.to_owned(),
            base: format!("http://{proxy}/{host}"),
            http,
        });
        Ok(self)
    }

    /// Trust the CA certificates in `pem` beside the Mozilla roots, for a registry mirror
    /// on the operator's PKI (`MEDIATORE_REGISTRY_CA`, ADR-0029 decision 1). The client is
    /// rebuilt; an empty or unparsable PEM is an error, never the public roots alone in
    /// its place.
    ///
    /// # Errors
    /// `pem` holds no certificate, or the client cannot be built.
    pub fn with_registry_ca(mut self, pem: &[u8]) -> anyhow::Result<Self> {
        // Parsed once here so an unusable PEM is an error now, whatever order the builders run in.
        mediatore_proto::tls::https_client_config_with_extra_roots(pem)?;
        self.registry_ca = Some(pem.to_vec());
        self.http = build_client(self.registry_ca.as_deref(), self.key_exchange, self.bounds)?;
        Ok(self)
    }

    /// Negotiate a direct pull's TLS key exchange as `kx` says
    /// (`MEDIATORE_REGISTRY_KEY_EXCHANGE`, roadmap 19 register row K-2): under `hybrid-only` a
    /// registry that does not negotiate X25519MLKEM768 fails the handshake, and the pull with it.
    /// A pull through the claim's egress proxy follows the registry route's own setting instead.
    ///
    /// # Errors
    /// The client cannot be built.
    pub fn with_key_exchange(
        mut self,
        kx: mediatore_proto::tls::KeyExchange,
    ) -> anyhow::Result<Self> {
        self.key_exchange = kx;
        self.http = build_client(self.registry_ca.as_deref(), kx, self.bounds)?;
        Ok(self)
    }

    /// Bound the pull (ADR-0063 decision 9). The clients are rebuilt with the connect and idle bounds; the deadline is
    /// held over the whole of [`Self::pull`].
    ///
    /// # Errors
    /// A bound is zero, or a client cannot be built.
    pub fn with_bounds(mut self, bounds: PullBounds) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !bounds.connect.is_zero() && !bounds.idle.is_zero() && !bounds.deadline.is_zero(),
            "a pull bound of zero would refuse every pull: {bounds:?} (MEDIATORE_PULL_IDLE_SECS, MEDIATORE_PULL_DEADLINE_SECS)"
        );
        self.bounds = bounds;
        self.http = build_client(self.registry_ca.as_deref(), self.key_exchange, bounds)?;
        if let Some(p) = &mut self.placed {
            p.http = placed_client(bounds)?;
        }
        Ok(self)
    }

    /// Select another platform from an index than this machine's. Tests only.
    #[cfg(test)]
    fn with_platform(mut self, p: Platform) -> Self {
        self.platform = p;
        self
    }

    /// Let a credential cross plain HTTP, because the fake registry has no TLS. Tests
    /// only; the refusal itself has its own test.
    #[cfg(test)]
    fn credentials_over_plain_http_for_tests(mut self) -> Self {
        self.plain_http_credentials = true;
        self
    }

    /// GET `url`, following redirects as the client does. `add` decorates the request; its flag says the request is
    /// on the original scheme, host and port, which is the only place a credential goes (always, here: the client
    /// strips it from a redirect to another origin). The URL returned beside the response is the one that answered.
    async fn send_following(
        &self,
        url: &str,
        add: impl Fn(reqwest::RequestBuilder, bool) -> reqwest::RequestBuilder,
    ) -> anyhow::Result<(reqwest::Response, reqwest::Url)> {
        let resp = match add(self.http.get(url), true).send().await {
            Ok(resp) => resp,
            // Under `hybrid-only` the cause is said, the setting named when it refused the
            // handshake; the error itself stays in the chain (a timeout is told apart by it).
            Err(e) if self.key_exchange == mediatore_proto::tls::KeyExchange::HybridOnly => {
                let why = mediatore_proto::tls::connect_failure(&e, self.key_exchange);
                return Err(anyhow::Error::new(e).context(why));
            }
            Err(e) => return Err(e.into()),
        };
        let at = resp.url().clone();
        Ok((resp, at))
    }

    fn base(&self, reference: &ImageReference) -> String {
        if let Some(p) = &self.placed
            && p.host == reference.registry
        {
            return format!("{}/v2/{}", p.base, reference.repository);
        }
        let scheme = if self.plain_http.contains(&reference.registry) {
            "http"
        } else {
            "https"
        };
        format!(
            "{scheme}://{}/v2/{}",
            reference.registry, reference.repository
        )
    }

    /// GET `url`, answering one challenge: a bearer one with a token from its realm (the
    /// credential presented there, when there is one), a `Basic` one with the credential
    /// itself. `url` is on the registry of the reference, and only a 401 from that scheme,
    /// host and port is a challenge: one from wherever a redirect led is a refusal.
    async fn get(
        &self,
        session: &mut Session,
        kind: RequestKind,
        url: &str,
        accept: Option<&str>,
    ) -> anyhow::Result<(reqwest::Response, Sent)> {
        if let Some(p) = &self.placed
            && url.starts_with(&format!("{}/", p.base))
        {
            // A placed registry (ADR-0043): no credential, no challenge, no redirect. The gateway placed what the
            // registry accepts, so a 401 is its refusal and is never answered from here (a token fetched here would
            // be a credential on the VM), and a redirect would send the VM to a host with no gateway in between.
            let mut req = p.http.get(url);
            if let Some(a) = accept {
                req = req.header(reqwest::header::ACCEPT, a);
            }
            let sent = session.clock.now_ms();
            let began = std::time::Instant::now();
            let resp = req.send().await?;
            let sent = Sent {
                at_ms: sent,
                ttfb_ms: millis_since(began),
            };
            anyhow::ensure!(
                !resp.status().is_redirection(),
                "{url}: the registry redirected the request; a redirect would leave the gateway, refused (ADR-0043)"
            );
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                return Err(Answered {
                    what: format!("{url}: the credential the gateway placed"),
                    status: resp.status(),
                    kind: PullError::Refused,
                }
                .into());
            }
            return Ok((resp, sent));
        }
        let registry = reqwest::Url::parse(url)?;
        for attempt in 0..2 {
            let at_ms = session.clock.now_ms();
            let began = std::time::Instant::now();
            let (resp, at) = self
                .send_following(url, |mut req, same_host| {
                    if let Some(a) = accept {
                        req = req.header(reqwest::header::ACCEPT, a);
                    }
                    if !same_host {
                        return req;
                    }
                    if let Some(t) = &session.token {
                        req = req.bearer_auth(t);
                    } else if session.send_basic
                        && let Some((user, password)) = &session.basic
                    {
                        req = req.basic_auth(user, Some(&password.0));
                    }
                    req
                })
                .await?;
            let sent = Sent {
                at_ms,
                ttfb_ms: millis_since(began),
            };
            if resp.status() != reqwest::StatusCode::UNAUTHORIZED || attempt == 1 {
                return Ok((resp, sent));
            }
            // The challenge: a request of its own, its body never read (ADR-0094).
            session.clock.note(sent.done(kind, resp.status(), 0, 0));
            // The host a redirect led to does not get to name a realm the credential is then presented at, nor to
            // switch the credential onto the requests. Only the origin is printed: a content URL can carry a signature.
            anyhow::ensure!(
                at.origin() == registry.origin(),
                "{url}: 401 from {}, which is not the registry; its challenge is not answered",
                at.origin().ascii_serialization()
            );
            let header = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("{url}: 401 without a challenge"))?;
            match parse_challenge(&header) {
                Some(Challenge::Bearer(c)) => {
                    session.token = Some(
                        self.token(&c, session.basic.as_ref(), &registry, &session.clock)
                            .await?,
                    );
                }
                Some(Challenge::Basic) => {
                    anyhow::ensure!(
                        session.basic.is_some(),
                        "{url}: the registry wants a credential and the claim carries none"
                    );
                    session.send_basic = true;
                }
                None => anyhow::bail!("{url}: 401 with an unsupported challenge"),
            }
        }
        unreachable!("two attempts, each returns");
    }

    /// The bearer token the challenge `c` of `registry` asks for. The realm is HTTPS, or the
    /// registry itself is one listed as plain HTTP, and then no credential goes to the realm.
    async fn token(
        &self,
        c: &BearerChallenge,
        basic: Option<&(String, Secret)>,
        registry: &reqwest::Url,
        clock: &Clock,
    ) -> anyhow::Result<String> {
        #[derive(Deserialize)]
        struct TokenResponse {
            #[serde(default)]
            token: Option<String>,
            #[serde(default)]
            access_token: Option<String>,
        }
        let mut query = Vec::new();
        if let Some(s) = &c.service {
            query.push(("service", s.as_str()));
        }
        if let Some(s) = &c.scope {
            query.push(("scope", s.as_str()));
        }
        let mut realm = reqwest::Url::parse(&c.realm)?;
        let basic = match realm.scheme() {
            "https" => basic,
            // A registry listed as plain may name a plain realm, and nothing secret goes there (ADR-0022 decision 3).
            "http" if registry.scheme() == "http" => basic.filter(|_| self.plain_http_credentials),
            _ => anyhow::bail!(
                "token endpoint {}: the realm of a registry reached over HTTPS must be https; refused",
                c.realm
            ),
        };
        realm.query_pairs_mut().extend_pairs(&query);
        let at_ms = clock.now_ms();
        let began = std::time::Instant::now();
        let (resp, _) = self
            .send_following(realm.as_str(), |mut req, same_host| {
                if same_host && let Some((user, password)) = basic {
                    req = req.basic_auth(user, Some(&password.0));
                }
                req
            })
            .await?;
        anyhow::ensure!(
            resp.status().is_success(),
            "token endpoint {} refused: {}{}",
            c.realm,
            resp.status(),
            if basic.is_some() {
                " (the configured credential was presented)"
            } else {
                " (no credential configured for this registry)"
            }
        );
        let sent = Sent {
            at_ms,
            ttfb_ms: millis_since(began),
        };
        let status = resp.status();
        let reading = std::time::Instant::now();
        let body = read_capped(resp, &format!("token endpoint {}", c.realm)).await?;
        clock.note(sent.done(
            RequestKind::Token,
            status,
            millis_since(reading),
            body.len() as u64,
        ));
        // The parser's own message can quote what it read, and what it read here is a token.
        let t: TokenResponse = serde_json::from_slice(&body)
            .map_err(|_| anyhow::anyhow!("token endpoint {} did not answer with JSON", c.realm))?;
        t.token
            .or(t.access_token)
            .ok_or_else(|| anyhow::anyhow!("token endpoint {} returned no token", c.realm))
    }

    /// A response that is not success, as an [`Answered`]. Through the claim's proxy a `502`
    /// carries the proxy's code in a small JSON body, read here (at most 1 KiB) to tell a gateway
    /// that refused from none that answered; a registry's own body is never read.
    async fn answered(&self, resp: reqwest::Response, what: String) -> Answered {
        let status = resp.status();
        let through_proxy = self
            .placed
            .as_ref()
            .is_some_and(|p| resp.url().as_str().starts_with(&format!("{}/", p.base)));
        let mut code = None;
        if through_proxy && status == reqwest::StatusCode::BAD_GATEWAY {
            #[derive(Deserialize)]
            struct Refusal {
                error: String,
            }
            if let Ok(Ok(body)) = tokio::time::timeout(self.bounds.idle, resp.bytes()).await
                && body.len() <= 1024
                && let Ok(r) = serde_json::from_slice::<Refusal>(&body)
            {
                code = Some(r.error);
            }
        }
        Answered {
            kind: kind_of_status(status, code.as_deref()),
            what,
            status,
        }
    }

    async fn manifest(
        &self,
        session: &mut Session,
        reference: &ImageReference,
        by: &str,
    ) -> anyhow::Result<(String, Manifest)> {
        let url = format!("{}/manifests/{by}", self.base(reference));
        let (resp, sent) = self
            .get(session, RequestKind::Manifest, &url, Some(ACCEPT))
            .await?;
        if !resp.status().is_success() {
            return Err(self
                .answered(resp, format!("{reference}: manifest {by}"))
                .await
                .into());
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let status = resp.status();
        let reading = std::time::Instant::now();
        let body = read_capped(resp, &format!("{reference}: manifest {by}")).await?;
        session.clock.note(sent.done(
            RequestKind::Manifest,
            status,
            millis_since(reading),
            body.len() as u64,
        ));
        let digest = format!(
            "sha256:{}",
            mediatore_proto::hex::encode(Sha256::digest(&body))
        );
        if is_digest(by) {
            anyhow::ensure!(
                digest == by,
                "{reference}: manifest {by} hashes to {digest}; the registry served other bytes"
            );
        }
        let mut m: Manifest = serde_json::from_slice(&body)
            .map_err(|e| anyhow::anyhow!("{reference}: manifest {by} is not a manifest: {e}"))?;
        if m.media_type.is_empty() {
            m.media_type = content_type;
        }
        Ok((digest, m))
    }

    /// Pull `reference` into `rootfs`, staging each layer under `scratch` while it is
    /// hashed. `rootfs` and `scratch` exist and are empty. `credential`, when the claim
    /// carries one, is for this registry and goes over HTTPS only (ADR-0022 decision 3).
    ///
    /// The pull is bounded (ADR-0063 decision 9): past the idle bound with nothing read, or past the deadline, it fails
    /// and says which bound and which registry.
    pub async fn pull(
        &self,
        reference: &ImageReference,
        credential: Option<&RegistryCredential>,
        rootfs: &Path,
        scratch: &Path,
    ) -> anyhow::Result<Pulled> {
        let deadline = self.bounds.deadline;
        let pulled = tokio::time::timeout(
            deadline,
            self.pull_unbounded(reference, credential, rootfs, scratch),
        )
        .await
        .map_err(|_| {
            DeadlinePassed(format!(
                "{reference}: the pull from {} did not finish within {} s (MEDIATORE_PULL_DEADLINE_SECS); refused (ADR-0063 decision 9)",
                reference.registry,
                deadline.as_secs_f64()
            ))
        })?;
        pulled.map_err(|e| {
            if e.chain().any(|c| {
                c.downcast_ref::<reqwest::Error>()
                    .is_some_and(reqwest::Error::is_timeout)
            }) {
                // The cause stays in the chain, so that [`kind_of`] reads it.
                let message = format!(
                    "{reference}: {} sent nothing for {} s (MEDIATORE_PULL_IDLE_SECS) or could not be reached within {} s; refused (ADR-0063 decision 9): {e}",
                    reference.registry,
                    self.bounds.idle.as_secs_f64(),
                    self.bounds.connect.as_secs_f64()
                );
                e.context(message)
            } else {
                e
            }
        })
    }

    async fn pull_unbounded(
        &self,
        reference: &ImageReference,
        credential: Option<&RegistryCredential>,
        rootfs: &Path,
        scratch: &Path,
    ) -> anyhow::Result<Pulled> {
        let mut session = Session::default();
        if let Some(c) = credential {
            anyhow::ensure!(
                c.host == reference.registry,
                "{reference}: the credential is for {}, not this registry",
                c.host
            );
            anyhow::ensure!(
                self.plain_http_credentials || !self.plain_http.contains(&reference.registry),
                "{reference}: a credential never crosses plain HTTP, and {} is listed as plain",
                reference.registry
            );
            session.basic = Some((c.username.clone(), c.password.clone()));
        }
        let started = std::time::Instant::now();
        let by = reference.manifest_reference();
        let (mut digest, mut manifest) = self.manifest(&mut session, reference, by).await?;
        if matches!(
            manifest.media_type.as_str(),
            OCI_INDEX | DOCKER_MANIFEST_LIST
        ) || (!manifest.manifests.is_empty() && manifest.layers.is_empty())
        {
            let want = &self.platform;
            let entry = manifest
                .manifests
                .iter()
                .find(|d| d.platform.as_ref() == Some(want))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{reference}: the index {digest} has no manifest for {}/{}",
                        want.os,
                        want.architecture
                    )
                })?;
            let d = entry.digest.clone();
            anyhow::ensure!(
                is_digest(&d),
                "{reference}: index entry digest {d:?} is not sha256"
            );
            (digest, manifest) = self.manifest(&mut session, reference, &d).await?;
        }
        anyhow::ensure!(
            matches!(manifest.media_type.as_str(), OCI_MANIFEST | DOCKER_MANIFEST)
                || (!manifest.layers.is_empty() && manifest.manifests.is_empty()),
            "{reference}: {digest} is a {:?}, not an image manifest",
            manifest.media_type
        );
        anyhow::ensure!(
            !manifest.layers.is_empty(),
            "{reference}: {digest} has no layers"
        );
        // Refuse before any byte is fetched: an image with one layer we cannot read is not
        // an image we half-run.
        let encodings = manifest
            .layers
            .iter()
            .map(|l| layer_encoding(&l.media_type))
            .collect::<anyhow::Result<Vec<_>>>()?;

        let manifest_ms = millis_since(started);
        tracing::info!(
            image_digest = %digest,
            layers = manifest.layers.len(),
            took_ms = manifest_ms,
            "image manifest resolved"
        );
        let mut fetches = Fetches::default();
        let applied = self
            .fetch_and_apply(
                &session,
                reference,
                &manifest.layers,
                encodings,
                rootfs,
                scratch,
                &mut fetches,
            )
            .await;
        let (bytes, layer_timings) = match applied {
            Ok(done) => done,
            Err(e) => {
                // Nothing fetched for a pull that failed stays behind: the other fetches stop, and what they staged goes.
                fetches.cancel(scratch).await;
                return Err(e);
            }
        };
        Ok(Pulled {
            digest,
            layers: manifest.layers.len(),
            bytes,
            timings: PullTimings {
                manifest_ms,
                layers: layer_timings,
                requests: session.clock.requests(),
                total_ms: millis_since(started),
            },
        })
    }

    /// Fetch the layers up to [`LAYERS_IN_FLIGHT`] at a time and apply them one at a time, in manifest order: while
    /// one is unpacked the next ones are on the wire. A layer is applied as soon as it and every one before it are
    /// fetched; a fetch for layer `n + LAYERS_IN_FLIGHT` starts only once layer `n` is applied and its staged file gone,
    /// which is the bound on what is staged. Each fetch is its own task with its own copy of the session (the token the
    /// manifest's challenge yielded is in it), so one stalled blob holds up the layers after it and no other request.
    /// Returns the compressed bytes pulled. The first failure, in layer order, ends the pull; the caller cancels the rest.
    #[allow(clippy::too_many_arguments)] // the layers, their encodings, the session and the three places the pull works in
    async fn fetch_and_apply(
        &self,
        session: &Session,
        reference: &ImageReference,
        layers: &[Descriptor],
        encodings: Vec<LayerEncoding>,
        rootfs: &Path,
        scratch: &Path,
        fetches: &mut Fetches,
    ) -> anyhow::Result<(u64, Vec<LayerTiming>)> {
        let mut bytes = 0;
        let mut timings = Vec::with_capacity(layers.len());
        let mut started = 0;
        for (n, encoding) in encodings.into_iter().enumerate() {
            while started < layers.len() && started < n + LAYERS_IN_FLIGHT {
                fetches.0.push_back(tokio::spawn(self.clone().fetch_layer(
                    session.clone(),
                    reference.clone(),
                    started,
                    layers[started].clone(),
                    scratch.join(format!("layer-{started}")),
                )));
                started += 1;
            }
            let handle = fetches
                .0
                .pop_front()
                .ok_or_else(|| anyhow::anyhow!("{reference}: layer {n} has no fetch"))?;
            let staged_layer = handle.await.map_err(|e| {
                anyhow::anyhow!("{reference}: the fetch of layer {n} ended early: {e}")
            })??;
            let layer =
                Self::apply_fetched(reference, n, &layers[n], staged_layer, encoding, rootfs)
                    .await?;
            bytes += layer.bytes;
            timings.push(layer);
        }
        Ok((bytes, timings))
    }

    /// Fetch layer `n` into `staged`, verified against its descriptor; how long it took goes with it.
    async fn fetch_layer(
        self,
        mut session: Session,
        reference: ImageReference,
        n: usize,
        layer: Descriptor,
        staged: PathBuf,
    ) -> anyhow::Result<Fetched> {
        anyhow::ensure!(
            is_digest(&layer.digest),
            "{reference}: layer {n} digest {:?} is not sha256",
            layer.digest
        );
        let fetching = std::time::Instant::now();
        let size = self
            .fetch_blob(&mut session, &reference, &layer, &staged)
            .await?;
        Ok(Fetched {
            staged,
            size,
            fetch_ms: millis_since(fetching),
        })
    }

    /// Apply a fetched layer to `rootfs` and remove its staged file; one line saying how long each half took.
    async fn apply_fetched(
        reference: &ImageReference,
        n: usize,
        layer: &Descriptor,
        fetched: Fetched,
        encoding: LayerEncoding,
        rootfs: &Path,
    ) -> anyhow::Result<LayerTiming> {
        let applying = std::time::Instant::now();
        let rootfs = rootfs.to_path_buf();
        let staged = fetched.staged.clone();
        let applied =
            tokio::task::spawn_blocking(move || apply_layer(&staged, encoding, &rootfs)).await?;
        let _ = tokio::fs::remove_file(&fetched.staged).await;
        let applied = applied
            .map_err(|e| anyhow::anyhow!("{reference}: layer {n} ({}): {e}", layer.digest))?;
        let apply_ms = millis_since(applying);
        tracing::info!(
            layer = n,
            digest = %layer.digest,
            bytes = fetched.size,
            entries = applied.entries,
            skipped = applied.skipped,
            fetch_ms = fetched.fetch_ms,
            apply_ms,
            "layer applied"
        );
        Ok(LayerTiming {
            index: n,
            bytes: fetched.size,
            fetch_ms: fetched.fetch_ms,
            apply_ms,
        })
    }

    /// Stream one blob to `dest`, hashing as it goes; the digest and size must match the
    /// descriptor or the file is removed and the pull fails.
    async fn fetch_blob(
        &self,
        session: &mut Session,
        reference: &ImageReference,
        d: &Descriptor,
        dest: &Path,
    ) -> anyhow::Result<u64> {
        let url = format!("{}/blobs/{}", self.base(reference), d.digest);
        let (mut resp, sent) = self.get(session, RequestKind::Blob, &url, None).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(self
                .answered(resp, format!("{reference}: blob {}", d.digest))
                .await
                .into());
        }
        // Buffered: a network chunk is a few kibibytes, and each write to the file is a hop to the blocking pool.
        // The flush below empties the buffer into the file before the size and the digest are judged; on an
        // error the buffer is dropped with what it holds, and the file is removed.
        let mut file = tokio::io::BufWriter::with_capacity(
            BLOB_WRITE_BUFFER,
            tokio::fs::File::create(dest).await?,
        );
        let mut hasher = Sha256::new();
        let mut size = 0u64;
        let reading = std::time::Instant::now();
        let result: anyhow::Result<()> = async {
            while let Some(chunk) = resp.chunk().await? {
                size += chunk.len() as u64;
                anyhow::ensure!(
                    size <= d.size,
                    "blob {} exceeds its declared size {}",
                    d.digest,
                    d.size
                );
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
            }
            file.flush().await?;
            anyhow::ensure!(
                size == d.size,
                "blob {} is {size} bytes, declared {}",
                d.digest,
                d.size
            );
            let got = format!("sha256:{}", mediatore_proto::hex::encode(hasher.finalize()));
            anyhow::ensure!(
                got == d.digest,
                "blob {} hashes to {got}; the registry served other bytes",
                d.digest
            );
            Ok(())
        }
        .await;
        if let Err(e) = result {
            drop(file);
            let _ = tokio::fs::remove_file(dest).await;
            // The cause is kept in the chain (a read timeout is told apart by it, ADR-0063 decision 9); the message reads
            // as before.
            let message = format!("{reference}: {e}");
            return Err(e.context(message));
        }
        session
            .clock
            .note(sent.done(RequestKind::Blob, status, millis_since(reading), size));
        Ok(size)
    }
}

/// A parsed `WWW-Authenticate`: the bearer form with its realm, or `Basic`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Challenge {
    Bearer(BearerChallenge),
    Basic,
}

/// `Bearer realm="…",service="…",scope="…"`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

/// The one client the puller uses for a direct pull: TLS 1.3 over the Mozilla roots (and the operator's CA when given,
/// ADR-0029), with the pull's connect and idle bounds (ADR-0063 decision 9).
fn build_client(
    pem: Option<&[u8]>,
    kx: mediatore_proto::tls::KeyExchange,
    bounds: PullBounds,
) -> anyhow::Result<reqwest::Client> {
    let tls = match pem {
        Some(pem) => mediatore_proto::tls::https_client_config_with_extra_roots_kx(pem, kx)?,
        None => mediatore_proto::tls::https_client_config_kx(kx),
    };
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .connect_timeout(bounds.connect)
        .read_timeout(bounds.idle)
        .user_agent(concat!("mediatore-guest/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// The client for the claim's egress proxy on loopback (ADR-0043 decision 3): no TLS, no redirect, the pull's bounds,
/// and no proxy from the environment between the guest and its own loopback.
fn placed_client(bounds: PullBounds) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(bounds.connect)
        .read_timeout(bounds.idle)
        .user_agent(concat!("mediatore-guest/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// The whole body of `resp`, refused past [`MAX_BODY`]: by its declared length when it has
/// one, and as it arrives either way. `what` names it in the error.
async fn read_capped(mut resp: reqwest::Response, what: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        resp.content_length().is_none_or(|n| n <= MAX_BODY),
        "{what}: the body is larger than {MAX_BODY} bytes; refused"
    );
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        anyhow::ensure!(
            body.len() as u64 + chunk.len() as u64 <= MAX_BODY,
            "{what}: the body is larger than {MAX_BODY} bytes; refused"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn parse_challenge(header: &str) -> Option<Challenge> {
    let header = header.trim();
    if header == "Basic" || header.starts_with("Basic ") {
        return Some(Challenge::Basic);
    }
    parse_bearer_challenge(header).map(Challenge::Bearer)
}

fn parse_bearer_challenge(header: &str) -> Option<BearerChallenge> {
    let rest = header.trim().strip_prefix("Bearer ")?;
    let mut realm = None;
    let mut service = None;
    let mut scope = None;
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        let v = v.trim().trim_matches('"').to_string();
        match k.trim() {
            "realm" => realm = Some(v),
            "service" => service = Some(v),
            "scope" => scope = Some(v),
            _ => {}
        }
    }
    Some(BearerChallenge {
        realm: realm?,
        service,
        scope,
    })
}

/// What applying a layer did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Applied {
    entries: usize,
    /// Device nodes, fifos and other entry types the rootfs does not take.
    skipped: usize,
}

/// A layer entry's path relative to the rootfs: `./` dropped, nothing but plain
/// components allowed. `..`, a root or a prefix refuses the layer.
fn relative(path: &Path) -> anyhow::Result<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                anyhow::bail!("entry {} escapes the rootfs", path.display())
            }
        }
    }
    Ok(out)
}

/// The directory an entry lands in, with every symlink followed, when it exists: the only
/// place a removal for that entry may happen. `root` is the canonical rootfs; a directory
/// that resolves outside it (through a link an earlier entry or layer left) refuses the
/// layer, naming `entry`. `None` when there is no such directory, so nothing to remove.
fn resolve_inside(root: &Path, dir: &Path, entry: &Path) -> anyhow::Result<Option<PathBuf>> {
    match dir.canonicalize() {
        Ok(real) => {
            anyhow::ensure!(
                real.starts_with(root),
                "entry {} escapes the rootfs",
                entry.display()
            );
            Ok(Some(real))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(anyhow::anyhow!(
            "entry {}: its directory cannot be resolved: {e}",
            entry.display()
        )),
    }
}

/// Remove whatever is at `p`, file, link or tree. Missing is fine. The last component is
/// never followed: a link is removed, not what it points at.
fn remove_any(p: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(p),
        Ok(_) => std::fs::remove_file(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Apply one layer onto `rootfs`: whiteouts first-class, no path out of the rootfs, no
/// setuid, no device nodes, no ownership, no xattrs (ADR-0021 decision 4).
fn apply_layer(staged: &Path, encoding: LayerEncoding, rootfs: &Path) -> anyhow::Result<Applied> {
    let file = std::fs::File::open(staged)?;
    let reader: Box<dyn Read> = match encoding {
        LayerEncoding::Tar => Box::new(file),
        LayerEncoding::Gzip => Box::new(flate2::read::GzDecoder::new(file)),
    };
    let mut archive = tar::Archive::new(reader);
    // The defaults, stated: mode bits beyond 0o777 dropped, no xattrs, no uid/gid.
    archive.set_preserve_permissions(false);
    archive.set_unpack_xattrs(false);
    archive.set_preserve_ownerships(false);
    archive.set_overwrite(true);
    let mut applied = Applied::default();
    // Resolved once: what every removal below is held inside.
    let root = rootfs.canonicalize()?;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let rel = relative(&path)?;
        let Some(name) = rel.file_name().and_then(|n| n.to_str()) else {
            // `./` alone: the root itself.
            continue;
        };
        let parent = rel
            .parent()
            .map_or_else(|| rootfs.to_path_buf(), |p| rootfs.join(p));
        // The removals below run before `unpack_in` checks anything, and the kernel resolves `parent` through
        // whatever link an earlier entry or layer made of one of its components. So the directory is resolved
        // first and must be inside the rootfs; the removals then use the resolved path, and never follow the
        // last component.
        let parent = resolve_inside(&root, &parent, &path)?;
        if name == ".wh..wh..opq" {
            if let Some(dir) = &parent
                && let Ok(children) = std::fs::read_dir(dir)
            {
                for c in children {
                    remove_any(&c?.path())?;
                }
            }
            applied.entries += 1;
            continue;
        }
        if let Some(target) = name.strip_prefix(".wh.") {
            // `.wh.` and `.wh..` would name the directory itself, `.wh...` the one above it.
            anyhow::ensure!(
                !matches!(target, "" | "." | ".."),
                "entry {} is a whiteout of no name",
                path.display()
            );
            if let Some(dir) = &parent {
                remove_any(&dir.join(target))?;
            }
            applied.entries += 1;
            continue;
        }
        let kind = entry.header().entry_type();
        let is_dir = kind.is_dir();
        if !matches!(
            kind,
            tar::EntryType::Regular
                | tar::EntryType::Continuous
                | tar::EntryType::Directory
                | tar::EntryType::Symlink
                | tar::EntryType::Link
        ) {
            tracing::debug!(entry = %path.display(), ?kind, "layer entry skipped");
            applied.skipped += 1;
            continue;
        }
        // Overlay semantics: a directory replaces a file or link and a file replaces a
        // tree, instead of writing through what the lower layer left there.
        if let Some(dir) = &parent {
            let dest = dir.join(name);
            if let Ok(m) = std::fs::symlink_metadata(&dest) {
                if is_dir != m.is_dir() {
                    remove_any(&dest)?;
                } else if !is_dir {
                    std::fs::remove_file(&dest)?;
                }
            }
        }
        anyhow::ensure!(
            entry.unpack_in(rootfs)?,
            "entry {} escapes the rootfs",
            path.display()
        );
        applied.entries += 1;
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use mediatore_testkit::registry::{Compression, FakeRegistry, Image, Layer, digest};

    use super::*;

    fn r(s: &str) -> ImageReference {
        s.parse().unwrap()
    }

    /// A password minted per test: nothing a scanner can mistake for a secret in the
    /// source, and nothing two tests share.
    fn fresh_password() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn credential(reg: &FakeRegistry, user: &str, pass: &str) -> RegistryCredential {
        RegistryCredential {
            host: reg.host(),
            username: user.into(),
            password: Secret(pass.into()),
        }
    }

    #[test]
    fn the_bearer_challenge_is_parsed_and_a_non_bearer_one_is_not() {
        let c = parse_bearer_challenge(
            "Bearer realm=\"https://ghcr.io/token\",service=\"ghcr.io\",scope=\"repository:a/b:pull\"",
        )
        .unwrap();
        assert_eq!(c.realm, "https://ghcr.io/token");
        assert_eq!(c.service.as_deref(), Some("ghcr.io"));
        assert_eq!(c.scope.as_deref(), Some("repository:a/b:pull"));
        assert_eq!(parse_bearer_challenge("Basic realm=\"x\""), None);
        assert_eq!(parse_challenge("Basic realm=\"x\""), Some(Challenge::Basic));
        assert_eq!(parse_challenge("Digest realm=\"x\""), None);
        assert_eq!(
            parse_bearer_challenge("Bearer service=\"x\""),
            None,
            "no realm, no challenge"
        );
    }

    #[test]
    fn only_plain_components_are_relative_to_the_rootfs() {
        assert_eq!(
            relative(Path::new("./bin/sh")).unwrap(),
            PathBuf::from("bin/sh")
        );
        assert_eq!(
            relative(Path::new("bin/./sh")).unwrap(),
            PathBuf::from("bin/sh")
        );
        assert!(
            relative(Path::new("../x"))
                .unwrap_err()
                .to_string()
                .contains("escapes")
        );
        assert!(relative(Path::new("a/../../x")).is_err());
        assert!(relative(Path::new("/etc/passwd")).is_err());
    }

    struct Scratch {
        rootfs: PathBuf,
        scratch: PathBuf,
    }

    fn scratch() -> Scratch {
        let dir = mediatore_testkit::tempdir();
        let rootfs = dir.join("rootfs");
        let scratch = dir.join("layers");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&scratch).unwrap();
        Scratch { rootfs, scratch }
    }

    fn puller(reg: &FakeRegistry) -> Puller {
        Puller::new(&[reg.host()]).unwrap()
    }

    fn reference(reg: &FakeRegistry, rest: &str) -> ImageReference {
        r(&format!("{}/{rest}", reg.host()))
    }

    fn mode(p: &Path) -> u32 {
        std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// A one-layer image, small enough for the placed-registry tests.
    fn tiny() -> mediatore_testkit::registry::Built {
        Image::new()
            .layer(
                Layer::new().dir("bin", 0o755).file("bin/sh", 0o755, b"sh"),
                Compression::None,
            )
            .build()
    }

    fn placed_puller(proxy: &FakeRegistry) -> Puller {
        Puller::new(&[])
            .unwrap()
            .with_placed_registry("registry.home.example", proxy.host().parse().unwrap())
            .unwrap()
    }

    /// Bounds short enough for a test; the defaults are minutes.
    fn short(idle_ms: u64, deadline_ms: u64) -> PullBounds {
        PullBounds {
            connect: std::time::Duration::from_secs(10),
            idle: std::time::Duration::from_millis(idle_ms),
            deadline: std::time::Duration::from_millis(deadline_ms),
        }
    }

    #[test]
    fn the_pull_bounds_default_to_decision_9s_values_and_refuse_zero() {
        // ADR-0063 decision 9: a 10-second connect, a 60-second idle read, a 900-second whole pull.
        let d = PullBounds::default();
        assert_eq!(d.connect, std::time::Duration::from_secs(10));
        assert_eq!(d.idle, std::time::Duration::from_mins(1));
        assert_eq!(d.deadline, std::time::Duration::from_mins(15));
        for zero in [
            PullBounds {
                connect: std::time::Duration::ZERO,
                ..d
            },
            PullBounds {
                idle: std::time::Duration::ZERO,
                ..d
            },
            PullBounds {
                deadline: std::time::Duration::ZERO,
                ..d
            },
        ] {
            assert!(
                Puller::new(&[]).unwrap().with_bounds(zero).is_err(),
                "{zero:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_registry_that_stalls_mid_blob_fails_the_pull_at_the_idle_bound() {
        // Before decision 9 the puller had no timeout: a stalled registry held the claim until its TTL.
        let reg = FakeRegistry::start().await;
        reg.push("team/tool", "v1", &tiny());
        reg.stall_blobs_after(8);
        let s = scratch();
        let started = std::time::Instant::now();
        let err = puller(&reg)
            .with_bounds(short(300, 30_000))
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "it waited {:?}",
            started.elapsed()
        );
        assert!(err.contains("MEDIATORE_PULL_IDLE_SECS"), "{err}");
        assert!(err.contains(&reg.host()), "the registry is named: {err}");
    }

    #[tokio::test]
    async fn a_registry_that_never_stalls_but_never_finishes_fails_the_pull_at_the_deadline() {
        // Each byte arrives inside the idle bound; the whole pull does not arrive inside the deadline.
        let reg = FakeRegistry::start().await;
        reg.push("team/tool", "v1", &tiny());
        reg.trickle_blobs(std::time::Duration::from_millis(20));
        let s = scratch();
        let started = std::time::Instant::now();
        let err = puller(&reg)
            .with_bounds(short(2_000, 400))
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "it waited {:?}",
            started.elapsed()
        );
        assert!(err.contains("MEDIATORE_PULL_DEADLINE_SECS"), "{err}");
        assert!(err.contains(&reg.host()), "the registry is named: {err}");
    }

    #[tokio::test]
    async fn a_placed_registry_that_stalls_fails_at_the_idle_bound_too() {
        // The pull through the claim's proxy (ADR-0043, the only path under ADR-0063) has the same bounds.
        let proxy = FakeRegistry::start_under("registry.home.example").await;
        proxy.push("team/tool", "v1", &tiny());
        proxy.stall_blobs_after(8);
        let s = scratch();
        let err = placed_puller(&proxy)
            .with_bounds(short(300, 30_000))
            .unwrap()
            .pull(
                &r("registry.home.example/team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("MEDIATORE_PULL_IDLE_SECS"), "{err}");
    }

    #[tokio::test]
    async fn a_pull_inside_its_bounds_is_unchanged() {
        let reg = FakeRegistry::start().await;
        let want = reg.push("team/tool", "v1", &tiny());
        let s = scratch();
        let got = puller(&reg)
            .with_bounds(short(2_000, 10_000))
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(got.digest, want);
    }

    /// The error of a pull of `reference` with `puller`, into fresh directories.
    async fn failed(puller: &Puller, reference: &ImageReference) -> anyhow::Error {
        let s = scratch();
        puller
            .pull(reference, None, &s.rootfs, &s.scratch)
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn each_failed_pull_says_what_kind_of_failure_it_is() {
        // ADR-0076 decision 2: the kind, not the text, is what the owner and the record get.
        let reg = FakeRegistry::start().await;
        reg.push("team/tool", "v1", &tiny());
        let p = puller(&reg);
        // No such tag.
        let e = failed(&p, &reference(&reg, "team/tool:v2")).await;
        assert_eq!(kind_of(&e), PullError::NotFound, "{e:#}");
        assert!(
            e.to_string().contains("refused: 404"),
            "the text reads as before: {e}"
        );
        // Nothing listening: `a_refused_connect_is_unreachable`, on Linux only.
        // The idle bound and the deadline.
        let stalled = FakeRegistry::start().await;
        stalled.push("team/tool", "v1", &tiny());
        stalled.stall_blobs_after(8);
        let e = failed(
            &puller(&stalled).with_bounds(short(300, 30_000)).unwrap(),
            &reference(&stalled, "team/tool:v1"),
        )
        .await;
        assert_eq!(kind_of(&e), PullError::Timeout, "{e:#}");
        assert!(e.to_string().contains("MEDIATORE_PULL_IDLE_SECS"));
        let trickle = FakeRegistry::start().await;
        trickle.push("team/tool", "v1", &tiny());
        trickle.trickle_blobs(std::time::Duration::from_millis(20));
        let e = failed(
            &puller(&trickle).with_bounds(short(2_000, 400)).unwrap(),
            &reference(&trickle, "team/tool:v1"),
        )
        .await;
        assert_eq!(kind_of(&e), PullError::Timeout, "{e:#}");
        // Bytes that are not what the digest says.
        let tampered = FakeRegistry::start().await;
        let img = tiny();
        tampered.push("team/tool", "v1", &img);
        tampered.tamper(&img.layers[0].digest());
        let e = failed(&puller(&tampered), &reference(&tampered, "team/tool:v1")).await;
        assert_eq!(kind_of(&e), PullError::Invalid, "{e:#}");
        // The gateway's credential refused by the registry, through the proxy.
        let proxy = FakeRegistry::start_under("registry.home.example").await;
        proxy.push("team/tool", "v1", &tiny());
        proxy.require_token(true);
        let e = failed(
            &placed_puller(&proxy),
            &r("registry.home.example/team/tool:v1"),
        )
        .await;
        assert_eq!(kind_of(&e), PullError::Refused, "{e:#}");
    }

    /// Nothing listening is `Unreachable` (ADR-0076 decision 2). A socket bound and never
    /// listening holds the port, so no other process can take it meanwhile (a closed probe
    /// could be), and Linux, where the guest runs, refuses a connect to it at once. macOS drops
    /// the SYN instead, so there the connect times out and reads as `Timeout`: the case is
    /// Linux's, not a property of the classifier.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_refused_connect_is_unreachable() {
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = closed.local_addr().unwrap().to_string();
        let e = failed(
            &Puller::new(std::slice::from_ref(&addr)).unwrap(),
            &r(&format!("{addr}/team/tool:v1")),
        )
        .await;
        assert_eq!(kind_of(&e), PullError::Unreachable, "{e:#}");
    }

    #[test]
    fn a_status_is_a_kind_and_the_proxys_code_decides_its_502() {
        use reqwest::StatusCode as S;
        for (status, code, kind) in [
            (S::NOT_FOUND, None, PullError::NotFound),
            (S::UNAUTHORIZED, None, PullError::Refused),
            (S::FORBIDDEN, None, PullError::Refused),
            (S::TOO_MANY_REQUESTS, None, PullError::Unavailable),
            (S::SERVICE_UNAVAILABLE, None, PullError::Unavailable),
            (S::BAD_GATEWAY, None, PullError::Unavailable),
            (S::BAD_GATEWAY, Some("gateway_refused"), PullError::Refused),
            (
                S::BAD_GATEWAY,
                Some("gateway_unreachable"),
                PullError::Unreachable,
            ),
            (
                S::BAD_GATEWAY,
                Some("upstream_unreachable"),
                PullError::Unreachable,
            ),
            (
                S::BAD_GATEWAY,
                Some("inject_unavailable"),
                PullError::Unreachable,
            ),
            (
                S::BAD_GATEWAY,
                Some("anything else"),
                PullError::Unavailable,
            ),
        ] {
            assert_eq!(kind_of_status(status, code), kind, "{status} {code:?}");
        }
        // An error with no status, bound or transport in it: what was served is not usable.
        assert_eq!(kind_of(&anyhow::anyhow!("no layers")), PullError::Invalid);
        let io = anyhow::Error::from(std::io::Error::other("no space left"));
        assert_eq!(kind_of(&io.context("writing the layer")), PullError::Failed);
    }

    #[tokio::test]
    async fn a_placed_registry_is_pulled_through_the_proxy_with_no_credential_and_no_token_flow() {
        // ADR-0043 decision 2: the VM presents nothing and answers no challenge; the gateway places the credential.
        let proxy = FakeRegistry::start_under("registry.home.example").await;
        let want = proxy.push("team/tool", "v1", &tiny());
        let s = scratch();
        let got = placed_puller(&proxy)
            .pull(
                &r("registry.home.example/team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(got.digest, want);
        assert_eq!(
            std::fs::read_to_string(s.rootfs.join("bin/sh")).unwrap(),
            "sh"
        );
        assert_eq!(proxy.bearer_seen(), 0, "no bearer");
        assert_eq!(proxy.basic_on_content(), 0, "no basic");
        assert_eq!(proxy.token_requests(), 0, "no realm call");
    }

    #[tokio::test]
    async fn a_placed_registrys_401_is_an_error_and_never_a_call_to_the_realm() {
        // The gateway placed what the registry accepts; a 401 means it refused it. The puller must not "fix" that by
        // fetching a token itself, which would make the VM call the realm and hold a credential.
        let proxy = FakeRegistry::start_under("registry.home.example").await;
        proxy.push("team/tool", "v1", &tiny());
        proxy.require_token(true);
        let s = scratch();
        let err = placed_puller(&proxy)
            .pull(
                &r("registry.home.example/team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("refused") && err.contains("gateway"), "{err}");
        assert_eq!(proxy.token_requests(), 0, "the realm was never called");
    }

    #[tokio::test]
    async fn a_placed_registrys_redirect_is_refused_not_followed_off_the_vm() {
        // A layer redirected to another host would be fetched by the VM itself, with no gateway in between.
        let proxy = FakeRegistry::start_under("registry.home.example").await;
        let other = FakeRegistry::start().await;
        proxy.push("team/tool", "v1", &tiny());
        proxy.redirect_blobs_to(&format!("http://{}", other.host()));
        let s = scratch();
        let err = placed_puller(&proxy)
            .pull(
                &r("registry.home.example/team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("redirect"), "{err}");
        assert_eq!(other.requests(), 0, "the other host was never contacted");
    }

    #[tokio::test]
    async fn layers_are_applied_in_order_with_whiteouts_and_replacements() {
        let reg = FakeRegistry::start().await;
        let lower = Layer::new()
            .dir("bin", 0o755)
            .file("bin/sh", 0o755, b"lower sh")
            .dir("etc", 0o755)
            .file("etc/old", 0o644, b"gone later")
            .file("etc/keep", 0o644, b"kept")
            .dir("var", 0o755)
            .file("var/a", 0o644, b"a")
            .file("var/b", 0o644, b"b")
            .file("conf", 0o644, b"a file that becomes a dir")
            .dir("tree", 0o755)
            .file("tree/leaf", 0o644, b"a tree that becomes a file")
            .symlink("link", "bin/sh");
        let upper = Layer::new()
            .file("bin/sh", 0o755, b"upper sh")
            .whiteout("etc/old")
            .opaque("var")
            .file("var/c", 0o644, b"c")
            .dir("conf", 0o755)
            .file("conf/x", 0o644, b"x")
            .file("tree", 0o644, b"now a file")
            .link("bin/sh-hard", "bin/sh")
            .dir("link", 0o755);
        let img = Image::new()
            .layer(lower, Compression::None)
            .layer(upper, Compression::Gzip)
            .build();
        let want = reg.push("team/tool", "v1", &img);
        let s = scratch();
        let got = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(
            got.digest, want,
            "a tag resolves to the manifest digest that ran"
        );
        assert_eq!(got.layers, 2);
        assert_eq!(
            got.bytes,
            img.layers.iter().map(|l| l.bytes.len() as u64).sum::<u64>()
        );
        let read = |p: &str| std::fs::read_to_string(s.rootfs.join(p)).unwrap();
        assert_eq!(read("bin/sh"), "upper sh");
        assert_eq!(read("bin/sh-hard"), "upper sh");
        assert!(
            !s.rootfs.join("etc/old").exists(),
            "whiteout removes the lower file"
        );
        assert!(
            !s.rootfs.join("etc/.wh.old").exists(),
            "the whiteout itself is not unpacked"
        );
        assert_eq!(read("etc/keep"), "kept");
        let mut var: Vec<String> = std::fs::read_dir(s.rootfs.join("var"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        var.sort();
        assert_eq!(var, ["c"], "an opaque whiteout empties the lower directory");
        assert_eq!(read("conf/x"), "x", "a directory replaces a file");
        assert_eq!(read("tree"), "now a file", "a file replaces a tree");
        assert!(
            s.rootfs.join("link").is_dir(),
            "a directory replaces a symlink"
        );
        assert!(
            !std::fs::symlink_metadata(s.rootfs.join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(mode(&s.rootfs.join("bin/sh")), 0o755);
        assert!(
            std::fs::read_dir(&s.scratch).unwrap().next().is_none(),
            "staged layers are removed once applied"
        );
    }

    #[tokio::test]
    async fn docker_media_types_are_accepted_too() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .docker()
            .layer(
                Layer::new().file("hello", 0o644, b"hi"),
                Compression::DockerGzip,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(s.rootfs.join("hello")).unwrap(),
            "hi"
        );
    }

    #[tokio::test]
    async fn an_entry_that_escapes_by_dot_dot_refuses_the_image() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(
                Layer::new()
                    .file("ok", 0o644, b"ok")
                    .raw_file("../escape", b"outside"),
                Compression::None,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert!(!s.rootfs.parent().unwrap().join("escape").exists());
    }

    #[tokio::test]
    async fn an_entry_through_a_symlink_out_of_the_rootfs_refuses_the_image() {
        let reg = FakeRegistry::start().await;
        let outside = mediatore_testkit::tempdir();
        let img = Image::new()
            .layer(
                Layer::new()
                    .symlink("door", outside.to_str().unwrap())
                    .file("door/planted", 0o644, b"outside"),
                Compression::Gzip,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("outside") || err.contains("escapes"), "{err}");
        assert!(
            !outside.join("planted").exists(),
            "nothing landed outside the rootfs"
        );
    }

    #[tokio::test]
    async fn a_symlink_inside_the_rootfs_is_followed_and_an_absolute_one_kept_as_is() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(
                Layer::new()
                    .dir("usr/bin", 0o755)
                    .symlink("bin", "usr/bin")
                    .file("bin/sh", 0o755, b"sh")
                    .symlink("sbin", "/usr/bin"),
                Compression::None,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(s.rootfs.join("usr/bin/sh")).unwrap(),
            "sh"
        );
        assert_eq!(
            std::fs::read_link(s.rootfs.join("sbin")).unwrap(),
            PathBuf::from("/usr/bin"),
            "an absolute link means inside the chroot"
        );
    }

    #[tokio::test]
    async fn setuid_bits_are_dropped_and_device_nodes_skipped() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(
                Layer::new()
                    .file("suid", 0o4755, b"#!/bin/sh")
                    .file("sgid", 0o2755, b"#!/bin/sh")
                    .dir("sticky", 0o1777)
                    .device("dev/mem"),
                Compression::None,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(mode(&s.rootfs.join("suid")), 0o755);
        assert_eq!(mode(&s.rootfs.join("sgid")), 0o755);
        assert_eq!(mode(&s.rootfs.join("sticky")), 0o777);
        assert!(
            !s.rootfs.join("dev/mem").exists(),
            "no device nodes in the rootfs"
        );
    }

    /// Deterministic bytes that do not compress, so a gzip layer's size on the wire is about their length.
    fn noise(seed: u8, len: usize) -> Vec<u8> {
        let mut x = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect()
    }

    /// A layer holding one file of `len` bytes of noise, named for its seed.
    fn noisy(seed: u8, len: usize) -> Layer {
        Layer::new().file(&format!("l{seed}"), 0o644, &noise(seed, len))
    }

    /// How long a pull of `name:v1` from `reg` takes.
    async fn timed_pull(reg: &FakeRegistry, name: &str) -> std::time::Duration {
        let s = scratch();
        let started = std::time::Instant::now();
        puller(reg)
            .pull(
                &reference(reg, &format!("{name}:v1")),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        started.elapsed()
    }

    #[tokio::test]
    async fn layers_are_fetched_side_by_side_not_one_after_the_other() {
        // Three layers of the same size, the registry paced by bytes: a pull that fetches them one at a time takes about
        // three times what one layer takes, one that overlaps them about once. Twice is the line between them.
        let reg = FakeRegistry::start().await;
        let one = Image::new().layer(noisy(1, 400), Compression::Gzip).build();
        let three = Image::new()
            .layer(noisy(2, 400), Compression::Gzip)
            .layer(noisy(3, 400), Compression::Gzip)
            .layer(noisy(4, 400), Compression::Gzip)
            .build();
        reg.push("team/one", "v1", &one);
        reg.push("team/three", "v1", &three);
        reg.trickle_blobs(std::time::Duration::from_millis(2));
        let alone = timed_pull(&reg, "team/one").await;
        let together = timed_pull(&reg, "team/three").await;
        assert!(
            together < alone * 2,
            "one layer took {alone:?}, three took {together:?}"
        );
    }

    #[tokio::test]
    async fn layers_are_applied_in_order_whichever_finishes_fetching_first() {
        // The first layer is big and slow, the second small and fast: its whiteout of the first one's file arrives
        // first and must still run second, or the file the whiteout removes would survive.
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(
                Layer::new().dir("a", 0o755).file("a/x", 0o644, b"x").file(
                    "big",
                    0o644,
                    &noise(9, 1500),
                ),
                Compression::Gzip,
            )
            .layer(
                Layer::new().whiteout("a/x").file("a/y", 0o644, b"y"),
                Compression::Gzip,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        reg.trickle_blobs(std::time::Duration::from_millis(1));
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert!(!s.rootfs.join("a/x").exists(), "the whiteout ran second");
        assert!(s.rootfs.join("a/y").exists());
        assert!(s.rootfs.join("big").exists());
    }

    #[tokio::test]
    async fn the_pull_fetches_ahead_by_a_bound_not_all_at_once() {
        // The scratch directory is the sandbox's tmpfs, shared with the unpacked image: layers fetched and not yet
        // applied are bounded. The first of six is slow, so the window holds while it finishes.
        let reg = FakeRegistry::start().await;
        let mut img = Image::new().layer(
            Layer::new().file("big", 0o644, &noise(7, 1500)),
            Compression::Gzip,
        );
        for seed in 20..25 {
            img = img.layer(noisy(seed, 8), Compression::Gzip);
        }
        let img = img.build();
        reg.push("team/tool", "v1", &img);
        reg.trickle_blobs(std::time::Duration::from_millis(1));
        let s = scratch();
        let client = puller(&reg);
        let image = reference(&reg, "team/tool:v1");
        let pull = client.pull(&image, None, &s.rootfs, &s.scratch);
        let watch = async {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            reg.blob_requests()
        };
        let (pulled, asked_while_the_first_was_slow) = tokio::join!(pull, watch);
        pulled.unwrap();
        assert_eq!(
            asked_while_the_first_was_slow, LAYERS_IN_FLIGHT,
            "the window is {LAYERS_IN_FLIGHT} layers"
        );
        assert_eq!(reg.blob_requests(), 6, "every layer was fetched in the end");
        assert!(s.rootfs.join("l24").exists());
    }

    #[tokio::test]
    async fn a_corrupt_later_layer_fails_the_pull_and_leaves_nothing_staged() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(noisy(30, 64), Compression::Gzip)
            .layer(noisy(31, 64), Compression::Gzip)
            .layer(noisy(32, 64), Compression::Gzip)
            .layer(noisy(33, 64), Compression::Gzip)
            .build();
        reg.push("team/tool", "v1", &img);
        reg.tamper(&img.layers[2].digest());
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("the registry served other bytes"),
            "{err:#}"
        );
        let staged: Vec<_> = std::fs::read_dir(&s.scratch)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(staged.is_empty(), "left staged: {staged:?}");
    }

    #[tokio::test]
    async fn a_blob_whose_bytes_do_not_match_its_digest_is_refused() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .layer(Layer::new().file("b", 0o644, b"b"), Compression::Gzip)
            .build();
        reg.push("team/tool", "v1", &img);
        reg.tamper(&img.layers[1].digest());
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("served other bytes"), "{err}");
        assert!(
            std::fs::read_dir(&s.scratch).unwrap().next().is_none(),
            "the tampered blob is not left staged"
        );
    }

    #[tokio::test]
    async fn a_reference_pinned_by_digest_must_match_what_the_registry_serves() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        let d = reg.push("team/tool", "v1", &img);
        let other = digest(b"something else");
        // The registry answers the pinned digest with a manifest that hashes differently.
        reg.push("team/tool", &other, &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, &format!("team/tool@{other}")),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("served other bytes"), "{err}");
        assert_eq!(
            reg.blob_requests(),
            0,
            "nothing fetched after a manifest mismatch"
        );
        let ok = puller(&reg)
            .pull(
                &reference(&reg, &format!("team/tool:v1@{d}")),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(ok.digest, d);
    }

    #[tokio::test]
    async fn an_index_selects_this_platform_and_refuses_without_it() {
        let reg = FakeRegistry::start().await;
        let here = Image::new()
            .layer(Layer::new().file("arch", 0o644, b"here"), Compression::None)
            .build();
        let elsewhere = Image::new()
            .platform("s390x", "linux")
            .layer(
                Layer::new().file("arch", 0o644, b"elsewhere"),
                Compression::None,
            )
            .build();
        reg.push_index("team/tool", "multi", &[&elsewhere, &here]);
        reg.push_index("team/tool", "foreign", &[&elsewhere]);
        let s = scratch();
        let got = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:multi"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(
            got.digest,
            here.manifest.digest(),
            "the digest is the image's, not the index's"
        );
        assert_eq!(
            std::fs::read_to_string(s.rootfs.join("arch")).unwrap(),
            "here"
        );
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:foreign"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no manifest for linux/"), "{err}");
        let got = puller(&reg)
            .with_platform(Platform {
                os: "linux".into(),
                architecture: "s390x".into(),
            })
            .pull(
                &reference(&reg, "team/tool:foreign"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(got.digest, elsewhere.manifest.digest());
    }

    #[tokio::test]
    async fn an_unsupported_layer_is_refused_before_any_blob_is_fetched() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .layer(
                Layer::new().file("b", 0o644, b"b"),
                Compression::ZstdLabelled,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("tar+zstd") && err.contains("not supported"),
            "{err}"
        );
        assert_eq!(reg.blob_requests(), 0);
        assert!(!s.rootfs.join("a").exists());
    }

    #[tokio::test]
    async fn the_bearer_challenge_is_answered_once_and_the_token_reused() {
        let reg = FakeRegistry::start().await;
        reg.require_token(true);
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .layer(Layer::new().file("b", 0o644, b"b"), Compression::None)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(reg.token_requests(), 1);
        assert_eq!(std::fs::read_to_string(s.rootfs.join("b")).unwrap(), "b");
    }

    #[tokio::test]
    async fn a_mirror_on_the_operators_pki_is_pulled_with_its_ca_and_refused_without() {
        let reg = FakeRegistry::start_tls().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        let want = reg.push("team/tool", "v1", &img);
        let ca = reg.ca_pem().expect("a TLS registry has a CA");
        // Not listed as plain: HTTPS, which fails without the CA beside the Mozilla roots.
        let s = scratch();
        let err = Puller::new(&[])
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err();
        assert!(!format!("{err:#}").contains("http://"), "{err:#}");
        // With it: the pull succeeds (ADR-0029 decision 1, MEDIATORE_REGISTRY_CA).
        let s = scratch();
        let got = Puller::new(&[])
            .unwrap()
            .with_registry_ca(ca.as_bytes())
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(got.digest, want);
        assert_eq!(std::fs::read(s.rootfs.join("a")).unwrap(), b"a");
        // An empty PEM is an error, never the public roots alone in its place.
        assert!(Puller::new(&[]).unwrap().with_registry_ca(b"").is_err());
        assert!(
            Puller::new(&[])
                .unwrap()
                .with_registry_ca(
                    b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n"
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_registry_not_listed_as_plain_is_reached_over_https_only() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = Puller::new(&[])
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err();
        let chain = format!("{err:#}");
        assert!(
            !chain.contains("http://"),
            "the plain listener must not have been spoken to in the clear: {chain}"
        );
    }

    #[tokio::test]
    async fn a_credential_is_presented_at_the_token_endpoint_and_nowhere_else() {
        let reg = FakeRegistry::start().await;
        let password = fresh_password();
        reg.require_credential("octocat", &password);
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no credential configured"), "{err}");
        let cred = credential(&reg, "octocat", &password);
        puller(&reg)
            .credentials_over_plain_http_for_tests()
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&cred),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(
            reg.token_requests(),
            2,
            "one refused anonymous, one with the credential"
        );
        assert_eq!(
            reg.basic_on_content(),
            0,
            "the credential goes to the realm, not the blobs"
        );
        assert_eq!(std::fs::read_to_string(s.rootfs.join("a")).unwrap(), "a");
    }

    #[tokio::test]
    async fn a_wrong_credential_is_refused_by_the_registry_not_retried() {
        let reg = FakeRegistry::start().await;
        let password = fresh_password();
        reg.require_credential("octocat", &password);
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let wrong = fresh_password();
        let cred = credential(&reg, "octocat", &wrong);
        let err = puller(&reg)
            .credentials_over_plain_http_for_tests()
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&cred),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("credential was presented"), "{err}");
        assert!(
            !err.contains("wrong"),
            "the password is not in the error: {err}"
        );
        assert_eq!(reg.token_requests(), 1);
    }

    #[tokio::test]
    async fn a_basic_challenge_gets_the_credential_directly() {
        let reg = FakeRegistry::start().await;
        let password = fresh_password();
        reg.basic_only("octocat", &password);
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .layer(Layer::new().file("b", 0o644, b"b"), Compression::Gzip)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("carries none"), "{err}");
        let cred = credential(&reg, "octocat", &password);
        puller(&reg)
            .credentials_over_plain_http_for_tests()
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&cred),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert_eq!(reg.token_requests(), 0);
        assert_eq!(std::fs::read_to_string(s.rootfs.join("b")).unwrap(), "b");
    }

    #[tokio::test]
    async fn a_credential_never_crosses_plain_http_and_never_goes_to_another_host() {
        let reg = FakeRegistry::start().await;
        let password = fresh_password();
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build();
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let cred = credential(&reg, "octocat", &password);
        // The registry is listed as plain HTTP: the credential is refused before a request.
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&cred),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("never crosses plain HTTP"), "{err}");
        assert_eq!(reg.requests(), 0, "nothing was asked");
        // A credential for another host is a broker bug, refused the same way.
        let other = RegistryCredential {
            host: "ghcr.io".into(),
            username: "octocat".into(),
            password: Secret(password.clone()),
        };
        let err = Puller::new(&[])
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&other),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("is for ghcr.io"), "{err}");
        assert_eq!(reg.requests(), 0);
    }

    /// Pulls a real image from a real registry. Set `MEDIATORE_PULL_IMAGE` to a reference
    /// (`docker.io/library/busybox:1.37`); the test fails, never skips, without it.
    #[tokio::test]
    #[ignore = "needs the network: MEDIATORE_PULL_IMAGE=docker.io/library/busybox:1.37"]
    async fn a_real_image_pulls_from_its_registry() {
        let image = std::env::var("MEDIATORE_PULL_IMAGE").unwrap_or_else(|_| {
            panic!("set MEDIATORE_PULL_IMAGE to an image reference, e.g. docker.io/library/busybox:1.37")
        });
        let s = scratch();
        let got = Puller::new(&[])
            .unwrap()
            .pull(&r(&image), None, &s.rootfs, &s.scratch)
            .await
            .unwrap();
        assert!(is_digest(&got.digest));
        assert!(got.layers >= 1 && got.bytes > 0);
        assert!(
            std::fs::read_dir(&s.rootfs).unwrap().next().is_some(),
            "the rootfs has content"
        );
        eprintln!(
            "pulled {image} as {} ({} layers, {} bytes)",
            got.digest, got.layers, got.bytes
        );
    }

    fn one_layer_image() -> mediatore_testkit::registry::Built {
        Image::new()
            .layer(Layer::new().file("a", 0o644, b"a"), Compression::None)
            .build()
    }

    #[tokio::test]
    async fn a_registry_that_redirects_its_blobs_is_followed() {
        let reg = FakeRegistry::start().await;
        let content = FakeRegistry::start().await;
        let img = one_layer_image();
        reg.push("team/tool", "v1", &img);
        content.push("team/tool", "v1", &img);
        reg.redirect_blobs_to(&format!("http://{}", content.host()));
        let s = scratch();
        let puller = Puller::new(&[reg.host(), content.host()]).unwrap();
        puller
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        assert!(
            content.blob_requests() >= 1,
            "the redirect was followed directly"
        );
    }

    /// Apply `layer` onto the scratch rootfs directly, as the pull does once the blob is staged.
    fn apply(s: &Scratch, layer: &Layer) -> anyhow::Result<Applied> {
        let staged = s.scratch.join("layer");
        std::fs::write(&staged, layer.tar()).unwrap();
        apply_layer(&staged, LayerEncoding::Tar, &s.rootfs)
    }

    /// A directory outside any rootfs holding `victim` and `tree/leaf`.
    fn outside_with_victims() -> PathBuf {
        let outside = mediatore_testkit::tempdir();
        std::fs::write(outside.join("victim"), b"state").unwrap();
        std::fs::create_dir(outside.join("tree")).unwrap();
        std::fs::write(outside.join("tree/leaf"), b"state").unwrap();
        outside
    }

    fn assert_victims_intact(outside: &Path) {
        assert_eq!(
            std::fs::read(outside.join("victim")).unwrap(),
            b"state",
            "the file outside the rootfs is untouched"
        );
        assert_eq!(
            std::fs::read(outside.join("tree/leaf")).unwrap(),
            b"state",
            "the tree outside the rootfs is untouched"
        );
    }

    #[test]
    fn a_whiteout_through_an_absolute_link_out_of_the_rootfs_removes_nothing_and_refuses_the_layer()
    {
        let outside = outside_with_victims();
        let s = scratch();
        let layer = Layer::new()
            .symlink("x", outside.to_str().unwrap())
            .whiteout("x/victim");
        let err = apply(&s, &layer).unwrap_err().to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert!(err.contains(".wh.victim"), "the entry is named: {err}");
        assert_victims_intact(&outside);
        // The same when the link comes from a layer below.
        let s = scratch();
        apply(&s, &Layer::new().symlink("x", outside.to_str().unwrap())).unwrap();
        let err = apply(&s, &Layer::new().whiteout("x/tree"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert_victims_intact(&outside);
    }

    #[test]
    fn a_whiteout_through_a_relative_link_out_of_the_rootfs_removes_nothing_and_refuses_the_layer()
    {
        let s = scratch();
        let victim = s.rootfs.parent().unwrap().join("victim");
        std::fs::write(&victim, b"state").unwrap();
        let layer = Layer::new().symlink("up", "..").whiteout("up/victim");
        let err = apply(&s, &layer).unwrap_err().to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"state");
        // One level down, where `..` alone would stay inside.
        let s = scratch();
        let victim = s.rootfs.parent().unwrap().join("victim");
        std::fs::write(&victim, b"state").unwrap();
        let layer = Layer::new()
            .dir("a", 0o755)
            .symlink("a/up", "../..")
            .whiteout("a/up/victim");
        let err = apply(&s, &layer).unwrap_err().to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert_eq!(std::fs::read(&victim).unwrap(), b"state");
    }

    #[test]
    fn an_opaque_whiteout_through_a_link_out_of_the_rootfs_empties_nothing() {
        let outside = outside_with_victims();
        let s = scratch();
        let layer = Layer::new()
            .symlink("x", outside.to_str().unwrap())
            .opaque("x");
        let err = apply(&s, &layer).unwrap_err().to_string();
        assert!(err.contains("escapes the rootfs"), "{err}");
        assert_victims_intact(&outside);
    }

    #[test]
    fn an_entry_through_a_link_out_of_the_rootfs_removes_nothing_before_it_is_refused() {
        // The overlay rule (a file replaces what is there) runs before the unpack: a file over a file, a file
        // over a tree and a directory over a file, each through the link.
        for entry in [
            Layer::new().file("x/victim", 0o644, b"planted"),
            Layer::new().file("x/tree", 0o644, b"planted"),
            Layer::new().dir("x/victim", 0o755),
        ] {
            let outside = outside_with_victims();
            let s = scratch();
            apply(&s, &Layer::new().symlink("x", outside.to_str().unwrap())).unwrap();
            let err = apply(&s, &entry).unwrap_err().to_string();
            assert!(err.contains("escapes the rootfs"), "{err}");
            assert_victims_intact(&outside);
        }
    }

    #[test]
    fn whiteouts_inside_the_rootfs_still_remove_through_a_link_that_stays_inside() {
        let s = scratch();
        let lower = Layer::new()
            .dir("usr/bin", 0o755)
            .file("usr/bin/old", 0o755, b"old")
            .file("usr/bin/keep", 0o755, b"keep")
            .dir("var", 0o755)
            .file("var/a", 0o644, b"a")
            .symlink("bin", "usr/bin");
        apply(&s, &lower).unwrap();
        let upper = Layer::new()
            .whiteout("bin/old")
            .whiteout("usr/bin/never-there")
            .whiteout("no-such-dir/x")
            .opaque("var")
            .opaque("no-such-dir");
        let applied = apply(&s, &upper).unwrap();
        assert_eq!(applied.entries, 5);
        assert!(!s.rootfs.join("usr/bin/old").exists());
        assert!(s.rootfs.join("usr/bin/keep").exists());
        assert!(s.rootfs.join("var").is_dir());
        assert!(
            std::fs::read_dir(s.rootfs.join("var"))
                .unwrap()
                .next()
                .is_none(),
            "the opaque whiteout emptied it"
        );
        assert!(!s.rootfs.join("no-such-dir").exists());
    }

    #[test]
    fn a_whiteout_of_a_link_removes_the_link_and_not_what_it_points_at() {
        let outside = outside_with_victims();
        let s = scratch();
        let lower = Layer::new()
            .dir("data", 0o755)
            .file("data/keep", 0o644, b"kept")
            .symlink("alias", "data")
            .symlink("out", outside.to_str().unwrap())
            .dir("opq", 0o755)
            .symlink("opq/out", outside.to_str().unwrap());
        apply(&s, &lower).unwrap();
        let upper = Layer::new().whiteout("alias").whiteout("out").opaque("opq");
        apply(&s, &upper).unwrap();
        for gone in ["alias", "out", "opq/out"] {
            assert!(
                std::fs::symlink_metadata(s.rootfs.join(gone)).is_err(),
                "the link {gone} is removed"
            );
        }
        assert_eq!(
            std::fs::read(s.rootfs.join("data/keep")).unwrap(),
            b"kept",
            "what the link pointed at stays"
        );
        assert_victims_intact(&outside);
    }

    #[test]
    fn a_whiteout_of_no_name_or_of_dot_dot_is_refused() {
        for name in [".wh.", ".wh..", ".wh...", "sub/.wh..."] {
            let s = scratch();
            let beside = s.rootfs.parent().unwrap().join("beside");
            std::fs::write(&beside, b"state").unwrap();
            std::fs::create_dir(s.rootfs.join("sub")).unwrap();
            std::fs::write(s.rootfs.join("kept"), b"kept").unwrap();
            let err = apply(&s, &Layer::new().raw_file(name, b""))
                .unwrap_err()
                .to_string();
            assert!(err.contains("whiteout of no name"), "{name}: {err}");
            assert_eq!(std::fs::read(&beside).unwrap(), b"state", "{name}");
            assert_eq!(
                std::fs::read(s.rootfs.join("kept")).unwrap(),
                b"kept",
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_bearer_challenge_from_the_host_a_redirect_led_to_is_not_answered() {
        // The registry hands the blob to another host, and that host answers 401 with a realm of its own: the
        // puller must not go and ask that realm for a token (with the credential, when the claim carries one).
        let reg = FakeRegistry::start().await;
        let content = FakeRegistry::start().await;
        let img = one_layer_image();
        reg.push("team/tool", "v1", &img);
        content.push("team/tool", "v1", &img);
        content.require_token(true);
        reg.redirect_blobs_to(&format!("http://{}", content.host()));
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not the registry"), "{err}");
        assert!(
            err.contains(&content.host()),
            "the refusal names who answered: {err}"
        );
        assert_eq!(content.token_requests(), 0, "its realm was never called");
        assert_eq!(reg.token_requests(), 0);
    }

    #[test]
    fn the_same_host_on_another_port_or_scheme_is_not_the_original_origin() {
        // What decides whether a hop still gets the credential, and whether a 401 is the registry's own.
        let o = |s: &str| reqwest::Url::parse(s).unwrap().origin();
        assert_eq!(
            o("https://registry.example/v2/"),
            o("https://registry.example:443/token")
        );
        assert_ne!(
            o("https://registry.example/v2/"),
            o("https://registry.example:8443/v2/")
        );
        assert_ne!(
            o("https://registry.example/v2/"),
            o("http://registry.example/v2/")
        );
        assert_ne!(
            o("https://registry.example:5000/v2/"),
            o("http://registry.example:5000/v2/")
        );
    }

    #[tokio::test]
    async fn an_http_realm_is_refused_for_a_registry_reached_over_https() {
        // The fake registry always names its realm with `http://`; over TLS that is the downgrade to refuse.
        let reg = FakeRegistry::start_tls().await;
        reg.require_token(true);
        reg.push("team/tool", "v1", &one_layer_image());
        let ca = reg.ca_pem().expect("a TLS registry has a CA");
        let s = scratch();
        let err = Puller::new(&[])
            .unwrap()
            .with_registry_ca(ca.as_bytes())
            .unwrap()
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be https"), "{err}");
        assert_eq!(reg.token_requests(), 0, "the realm was never called");
    }

    #[tokio::test]
    async fn a_manifest_over_the_body_cap_is_refused() {
        let reg = FakeRegistry::start().await;
        let mut img = one_layer_image();
        // Valid JSON padding, so only the size can be what refuses it.
        let pad = usize::try_from(MAX_BODY).unwrap() + 1 - img.manifest.bytes.len();
        img.manifest.bytes.extend(std::iter::repeat_n(b' ', pad));
        reg.push("team/tool", "v1", &img);
        let s = scratch();
        let err = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("manifest") && err.contains("larger than"),
            "{err}"
        );
        assert_eq!(reg.blob_requests(), 0, "no layer was fetched");
        // Exactly at the cap it is read.
        let mut img = one_layer_image();
        let pad = usize::try_from(MAX_BODY).unwrap() - img.manifest.bytes.len();
        img.manifest.bytes.extend(std::iter::repeat_n(b' ', pad));
        reg.push("team/tool", "v2", &img);
        let s = scratch();
        puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v2"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
    }

    /// A pull's timings by hand, for the formatter's exact output.
    fn timings(requests: usize) -> PullTimings {
        PullTimings {
            manifest_ms: 420,
            layers: vec![
                LayerTiming {
                    index: 0,
                    bytes: 5_210_000,
                    fetch_ms: 8_200,
                    apply_ms: 1_900,
                },
                LayerTiming {
                    index: 1,
                    bytes: 312,
                    fetch_ms: 95,
                    apply_ms: 4,
                },
            ],
            requests: (0..requests)
                .map(|i| RequestTiming {
                    kind: if i == 0 {
                        RequestKind::Manifest
                    } else {
                        RequestKind::Blob
                    },
                    status_class: if i == 0 { 4 } else { 2 },
                    at_ms: 10 * i as u64,
                    ttfb_ms: 180 + i as u64,
                    body_ms: 2 * i as u64,
                    bytes: 100 * i as u64,
                })
                .collect(),
            total_ms: 41_230,
        }
    }

    #[test]
    fn a_pulls_timings_are_said_as_numbers_and_names_in_exact_lines() {
        // ADR-0094 decisions 2 to 4: the host once, then the requests in the order they were sent, then the
        // layers, every line the guest's own.
        assert_eq!(
            format_pull_timings("registry.internal:5000", &timings(3)),
            [
                "mediatore: pull from registry.internal:5000: manifest 420 ms, layers 2, requests 3, total 41230 ms",
                "mediatore: pull request 1 manifest at 0 ms: 4xx, first byte 180 ms, body 0 ms, 0 bytes",
                "mediatore: pull request 2 blob at 10 ms: 2xx, first byte 181 ms, body 2 ms, 100 bytes",
                "mediatore: pull request 3 blob at 20 ms: 2xx, first byte 182 ms, body 4 ms, 200 bytes",
                "mediatore: pull layer 0: 5210000 bytes, fetch 8200 ms, unpack 1900 ms",
                "mediatore: pull layer 1: 312 bytes, fetch 95 ms, unpack 4 ms",
            ]
        );
    }

    #[test]
    fn requests_past_the_bound_are_counted_and_not_listed() {
        let said = format_pull_timings("registry.internal:5000", &timings(MAX_REQUEST_LINES + 7));
        let listed = said.iter().filter(|l| l.contains(" request ")).count();
        assert_eq!(listed, MAX_REQUEST_LINES);
        assert!(said.contains(&"mediatore: pull 7 more requests not listed".to_owned()));
        // The header still counts them all, and the layers are still said.
        assert!(said[0].contains(&format!("requests {}", MAX_REQUEST_LINES + 7)));
        assert_eq!(said.iter().filter(|l| l.contains(" layer ")).count(), 2);
        // Exactly the bound is not "more".
        let exact = format_pull_timings("registry.internal:5000", &timings(MAX_REQUEST_LINES));
        assert!(!exact.iter().any(|l| l.contains("more requests")));
    }

    #[tokio::test]
    async fn a_pull_records_its_requests_its_layers_and_its_time() {
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(Layer::new().file("a", 0o644, b"one"), Compression::Gzip)
            .layer(Layer::new().file("b", 0o644, b"two"), Compression::Gzip)
            .layer(Layer::new().file("c", 0o644, b"three"), Compression::Gzip)
            .build();
        reg.push("team/tool", "v1", &img);
        // A registry that wants a token: the first manifest request is the challenge.
        reg.require_token(true);
        let s = scratch();
        let pulled = puller(&reg)
            .pull(
                &reference(&reg, "team/tool:v1"),
                None,
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        let t = &pulled.timings;
        let kinds = |k: RequestKind| t.requests.iter().filter(|r| r.kind == k).count();
        assert_eq!(kinds(RequestKind::Blob), 3, "one request for each layer");
        assert_eq!(kinds(RequestKind::Token), 1, "one token for the whole pull");
        assert_eq!(
            kinds(RequestKind::Manifest),
            2,
            "the challenged one and the answered one"
        );
        let challenged = t
            .requests
            .iter()
            .find(|r| r.kind == RequestKind::Manifest)
            .unwrap();
        assert_eq!(challenged.status_class, 4, "the challenge is a 4xx");
        assert!(
            t.requests
                .iter()
                .filter(|r| r.kind == RequestKind::Blob)
                .all(|r| r.status_class == 2 && r.bytes > 0)
        );
        // A layer's numbers are its own: its index, its compressed size, in layer order.
        assert_eq!(
            t.layers.iter().map(|l| l.index).collect::<Vec<_>>(),
            [0, 1, 2]
        );
        assert_eq!(
            t.layers.iter().map(|l| l.bytes).sum::<u64>(),
            pulled.bytes,
            "the layers' bytes are the pull's"
        );
        assert!(t.total_ms >= t.manifest_ms);
        assert_eq!(pulled.layers, 3);
    }

    #[tokio::test]
    async fn nothing_a_registry_or_an_image_says_reaches_a_timing_line() {
        // ADR-0094 decision 3: a hostile registry and image, full of URLs and credential-shaped strings in
        // everything the registry and the layers carry, and a credential on the claim: no line has any of it.
        let hostile = "https://evil.example/path?token=SECRETVALUE";
        let reg = FakeRegistry::start().await;
        let img = Image::new()
            .layer(
                Layer::new()
                    .dir("https:", 0o755)
                    .file("https:/evil.example", 0o644, hostile.as_bytes())
                    .symlink("link-SECRETVALUE", hostile),
                Compression::Gzip,
            )
            .build();
        reg.push("team/tool", "v1", &img);
        let password = fresh_password();
        reg.require_credential("alice", &password);
        let s = scratch();
        let pulled = puller(&reg)
            .credentials_over_plain_http_for_tests()
            .pull(
                &reference(&reg, "team/tool:v1"),
                Some(&credential(&reg, "alice", &password)),
                &s.rootfs,
                &s.scratch,
            )
            .await
            .unwrap();
        let said = format_pull_timings(&reg.host(), &pulled.timings);
        // The credentialed token request, the blobs and the layers are all among what is checked.
        for part in [" token ", " blob ", " layer 0:"] {
            assert!(said.iter().any(|l| l.contains(part)), "{part}: {said:?}");
        }
        for line in &said {
            assert!(line.starts_with("mediatore: pull "), "{line}");
            // Only the closed grammar: names, digits, and the host's own punctuation.
            assert!(
                line.chars()
                    .all(|c| c.is_ascii_alphanumeric() || " :,._-".contains(c)),
                "{line}"
            );
            for word in ["http", "evil", "SECRETVALUE", "sha256", "alice", &password] {
                assert!(!line.contains(word), "a withheld word is in {line}");
            }
        }
    }
}
