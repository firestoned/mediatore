// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The sandbox listener: rotating server configs and the accept loop.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use axum::{Extension, Router};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::server::graceful::Watcher;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::pki_types::CertificateDer;
use rustls::server::NoServerSessionStorage;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;
use x509_cert::Certificate;
use x509_cert::der::Decode;

use crate::provider::sandbox_provider;
use crate::verify::{Authorizer, SpiffeClientVerifier};
use crate::{Material, MaterialSource, TlsError};

/// How long a peer has to finish the TLS handshake. Until then it is nobody: a connection
/// that says nothing, or says it slowly, is dropped here and never holds a task for longer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Connections the listener holds at once, handshaking ones included. One more is accepted
/// and closed at once, so the accept loop never waits on a slot.
const MAX_CONNECTIONS: usize = 4096;
/// Handshakes one source address may hold at once (ADR-0100 decision 8). Relayed connections
/// arrive from a gateway's address, so this is a bound on one host that reaches the listener,
/// not on one VM: well above what a gateway relays at once, well below [`MAX_CONNECTIONS`].
const MAX_HANDSHAKES_PER_SOURCE: usize = 256;
/// Connections one verified SPIFFE ID may hold at once on one replica (ADR-0100 decision 8).
/// A node or a claim holds a handful (a held `GET /v1/me`, a batch, a token); past this one
/// more is closed after its handshake.
const MAX_CONNECTIONS_PER_PEER: usize = 256;
/// The same for a peer the caller names as shared by many hosts ([`WidePeers`]): the shared
/// gateway authorizer ID, which every gateway still on it presents and which opens a
/// connection per ask (ADR-0103). Half the listener, so the fleet's gateways cannot take the
/// places of the nodes.
const MAX_CONNECTIONS_PER_WIDE_PEER: usize = 2048;
/// How long a verified connection may go with nothing read or written before it is closed
/// (ADR-0100 decision 8). Above the longest silence a served request keeps (a held `GET
/// /v1/me` is 25 seconds) and above a client pool's idle timeout, so a client closes an idle
/// connection before the listener does. The sandbox listener carries no stream that is silent
/// longer; the follow stream of a claim's output is on the user listener, which this does not
/// bound, and sends a keepalive line every 15 seconds all the same.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Which verified SPIFFE IDs are shared by many hosts and get
/// [`MAX_CONNECTIONS_PER_WIDE_PEER`] in place of [`MAX_CONNECTIONS_PER_PEER`] (ADR-0100
/// decision 8). The broker names the gateway authorizer's.
pub type WidePeers = Arc<dyn Fn(&str) -> bool + Send + Sync>;
/// At most one warning per this long while the listener is at [`MAX_CONNECTIONS`].
const CAP_WARN_INTERVAL: Duration = Duration::from_secs(10);
/// How long the drain waits for open connections once `shutdown` resolved.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// How close to its `notAfter` the listener's own SVID may come, once the source has stopped
/// delivering updates, before [`TlsConfigs::readiness`] says the broker is not ready. A source
/// that still delivers renews long before this (the SPIRE agent at half the SVID's life).
pub const SVID_EXPIRY_MARGIN: Duration = Duration::from_secs(300);

/// Why the listener's own SVID makes the broker not ready.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SvidUnready {
    /// The SVID the listener serves has passed its `notAfter`: no peer accepts it.
    #[error("the sandbox listener's SVID has expired and no update arrived")]
    Expired,
    /// Updates ended and the SVID expires within [`SVID_EXPIRY_MARGIN`].
    #[error("the sandbox listener's SVID updates ended and it expires in {0} s")]
    Expiring(u64),
    /// Updates ended and the SVID's `notAfter` cannot be read, so nothing says it is valid.
    #[error("the sandbox listener's SVID updates ended and its expiry cannot be read")]
    Unknown,
}

/// The accept loop's bounds: [`serve`] uses the constants, a test its own.
#[derive(Debug, Clone, Copy)]
struct Limits {
    handshake_timeout: Duration,
    max_connections: usize,
    max_handshakes_per_source: usize,
    max_connections_per_peer: usize,
    max_connections_per_wide_peer: usize,
    idle_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
            max_handshakes_per_source: MAX_HANDSHAKES_PER_SOURCE,
            max_connections_per_peer: MAX_CONNECTIONS_PER_PEER,
            max_connections_per_wide_peer: MAX_CONNECTIONS_PER_WIDE_PEER,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// A count per key with a cap (ADR-0100 decision 8): the handshakes of each source address,
/// the connections of each verified peer. An entry is removed when its count returns to zero,
/// so the table is as large as what is held now, never larger than the listener's cap.
struct Caps<K> {
    cap: usize,
    held: std::sync::Mutex<std::collections::HashMap<K, usize>>,
}

impl<K: std::hash::Hash + Eq + Clone> Caps<K> {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            held: std::sync::Mutex::default(),
        })
    }

    /// One place for `key`, or `None` when `key` holds the cap.
    fn take(self: &Arc<Self>, key: K) -> Option<CapSlot<K>> {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = held.entry(key.clone()).or_default();
        if *n >= self.cap {
            if *n == 0 {
                held.remove(&key);
            }
            return None;
        }
        *n += 1;
        Some(CapSlot {
            caps: self.clone(),
            key,
        })
    }
}

/// The per-peer caps of the listener: one table for every peer, one for the [`WidePeers`].
#[derive(Clone)]
struct PeerCaps {
    each: Arc<Caps<String>>,
    wide: Arc<Caps<String>>,
    is_wide: Option<WidePeers>,
}

impl PeerCaps {
    fn new(limits: &Limits, is_wide: Option<WidePeers>) -> Self {
        Self {
            each: Caps::new(limits.max_connections_per_peer),
            wide: Caps::new(limits.max_connections_per_wide_peer),
            is_wide,
        }
    }

    /// A place for `spiffe_id` under its cap, and that cap; `None` with the cap when it holds it.
    fn take(&self, spiffe_id: &str) -> (Option<CapSlot<String>>, usize) {
        let caps = if self.is_wide.as_ref().is_some_and(|w| w(spiffe_id)) {
            &self.wide
        } else {
            &self.each
        };
        (caps.take(spiffe_id.to_owned()), caps.cap)
    }
}

/// A place in a [`Caps`], given back when dropped.
struct CapSlot<K: std::hash::Hash + Eq + Clone> {
    caps: Arc<Caps<K>>,
    key: K,
}

impl<K: std::hash::Hash + Eq + Clone> Drop for CapSlot<K> {
    fn drop(&mut self) {
        let mut held = self
            .caps
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = held.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.key);
            }
        }
    }
}

/// A stream that notes when a byte last moved through it, for the idle bound of ADR-0100
/// decision 8.
struct Activity<S> {
    inner: S,
    last: Arc<std::sync::atomic::AtomicU64>,
    epoch: Instant,
}

impl<S> Activity<S> {
    fn new(inner: S) -> (Self, IdleClock) {
        let epoch = Instant::now();
        let last = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let clock = IdleClock {
            last: last.clone(),
            epoch,
        };
        (Self { inner, last, epoch }, clock)
    }

    fn touch(&self) {
        let ms = u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(ms, std::sync::atomic::Ordering::Relaxed);
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Activity<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(polled, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.touch();
        }
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Activity<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let polled = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(polled, std::task::Poll::Ready(Ok(n)) if n > 0) {
            this.touch();
        }
        polled
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let polled = std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(polled, std::task::Poll::Ready(Ok(n)) if n > 0) {
            this.touch();
        }
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// When an [`Activity`] stream last moved a byte.
struct IdleClock {
    last: Arc<std::sync::atomic::AtomicU64>,
    epoch: Instant,
}

impl IdleClock {
    /// Resolves once `idle` has passed with nothing read or written.
    async fn idle_for(&self, idle: Duration) {
        loop {
            let last = self.epoch
                + Duration::from_millis(self.last.load(std::sync::atomic::Ordering::Relaxed));
            let due = last + idle;
            if Instant::now() >= due {
                return;
            }
            tokio::time::sleep_until(due).await;
        }
    }
}

/// The verified SPIFFE ID of the connection's client certificate, attached to every request
/// on that connection as an axum extension. Only the accept loop constructs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSpiffeId(pub String);

/// The current server config, rebuilt whenever the source rotates.
pub struct TlsConfigs {
    current: ArcSwap<ServerConfig>,
    /// The `notAfter` of the leaf the current config serves, in Unix seconds; `0` when it
    /// could not be read.
    not_after: AtomicU64,
    /// Set once the source stopped delivering updates for good.
    updates_ended: AtomicBool,
}

impl TlsConfigs {
    /// A server config from one snapshot of material on [`sandbox_provider`]: TLS 1.3
    /// only, X25519MLKEM768 only, AES-256-GCM only, client certificate required and
    /// verified by [`SpiffeClientVerifier`], no session resumption (a resumed handshake
    /// would skip the verifier, so an expired or revoked SVID could resume).
    pub fn build(material: &Material, authorizer: &Authorizer) -> Result<ServerConfig, TlsError> {
        mediatore_proto::tls::ensure_provider();
        let verifier = SpiffeClientVerifier::new(
            material.roots.clone(),
            material.trust_domain().clone(),
            authorizer.clone(),
        )?;
        let mut cfg = ServerConfig::builder_with_provider(sandbox_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| TlsError::Config(format!("protocol versions: {e}")))?
            .with_client_cert_verifier(Arc::new(verifier))
            .with_single_cert(material.chain.clone(), material.key.clone_key())
            .map_err(|e| TlsError::Config(format!("server identity: {e}")))?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg.session_storage = Arc::new(NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        Ok(cfg)
    }

    /// Build from the source's current material and keep rebuilding on each rotation (a
    /// task on the current runtime). A rotation that fails to build keeps the previous
    /// config, which expires on its own.
    pub fn spawn(
        source: Arc<dyn MaterialSource>,
        authorizer: Authorizer,
    ) -> Result<Arc<Self>, TlsError> {
        let material = source.current()?;
        let initial = Self::build(material.as_ref(), &authorizer)?;
        let configs = Arc::new(Self::over(initial, &material));
        let weak = Arc::downgrade(&configs);
        tokio::spawn(async move {
            loop {
                if let Err(e) = source.changed().await {
                    tracing::warn!(error = %e, "svid updates ended; serving the last material until it expires");
                    if let Some(configs) = weak.upgrade() {
                        configs.updates_ended.store(true, Ordering::SeqCst);
                    }
                    break;
                }
                let Some(configs) = weak.upgrade() else { break };
                match source
                    .current()
                    .and_then(|m| Self::build(m.as_ref(), &authorizer).map(|c| (m, c)))
                {
                    Ok((m, cfg)) => {
                        configs.current.store(Arc::new(cfg));
                        configs
                            .not_after
                            .store(leaf_not_after(&m), Ordering::SeqCst);
                        tracing::info!(spiffe_id = %m.spiffe_id, "sandbox listener: material rotated");
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "sandbox listener: rotation failed; keeping the previous material");
                    }
                }
            }
        });
        Ok(configs)
    }

    /// The config new handshakes use.
    pub fn current(&self) -> Arc<ServerConfig> {
        self.current.load_full()
    }

    /// Serving `config`, built from `material`, with updates still expected.
    fn over(config: ServerConfig, material: &Material) -> Self {
        Self {
            current: ArcSwap::from_pointee(config),
            not_after: AtomicU64::new(leaf_not_after(material)),
            updates_ended: AtomicBool::new(false),
        }
    }

    /// Whether the broker should say it is ready, as far as its own SVID goes, at `now`: not
    /// once the SVID it serves has expired, and not once its source has stopped delivering
    /// updates and that SVID is within [`SVID_EXPIRY_MARGIN`] of its `notAfter`. Every guest and
    /// gateway is refused at the handshake from then on; this says so before it happens.
    ///
    /// # Errors
    /// [`SvidUnready`], naming which.
    pub fn readiness(&self, now: SystemTime) -> Result<(), SvidUnready> {
        let not_after = match self.not_after.load(Ordering::SeqCst) {
            0 => None,
            secs => Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
        };
        judge_svid(not_after, self.updates_ended.load(Ordering::SeqCst), now)
    }
}

/// [`TlsConfigs::readiness`] as a pure function of the leaf's `notAfter`, whether updates
/// ended, and the time.
fn judge_svid(
    not_after: Option<SystemTime>,
    updates_ended: bool,
    now: SystemTime,
) -> Result<(), SvidUnready> {
    match (not_after, updates_ended) {
        (Some(at), _) if now >= at => Err(SvidUnready::Expired),
        (Some(at), true) => {
            let left = at.duration_since(now).unwrap_or_default();
            if left <= SVID_EXPIRY_MARGIN {
                Err(SvidUnready::Expiring(left.as_secs()))
            } else {
                Ok(())
            }
        }
        (None, true) => Err(SvidUnready::Unknown),
        (_, false) => Ok(()),
    }
}

/// The `notAfter` of `material`'s leaf in Unix seconds, `0` when there is none to read.
fn leaf_not_after(material: &Material) -> u64 {
    material
        .chain
        .first()
        .and_then(|leaf| Certificate::from_der(leaf).ok())
        .map_or(0, |cert| {
            cert.tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration()
                .as_secs()
        })
}

/// Serve `router` over SPIFFE mTLS on `listener` until `shutdown` resolves, then drain.
///
/// Each connection handshakes with the config current at accept time; the verified client
/// SPIFFE ID becomes a [`PeerSpiffeId`] extension on every request of that connection. A
/// connection that fails the handshake is logged and dropped; no HTTP is ever parsed on it.
///
/// A handshake has [`HANDSHAKE_TIMEOUT`] to finish. At most [`MAX_CONNECTIONS`] connections
/// are held at once; beyond that a new one is accepted and closed at once (the loop keeps
/// accepting and keeps hearing `shutdown`, where waiting for a slot would stall every peer
/// behind the one that is waiting).
///
/// A connection lives no longer than the certificate it was verified with: it is closed at
/// the peer leaf's `notAfter` at the latest, whatever is in flight on it. The verifier
/// judged that certificate once, at the handshake; without this bound a peer whose SVID has
/// expired, or whose entry was retracted and whose SVID was therefore never renewed, would
/// keep the identity for as long as it kept the connection open. A peer with a renewed
/// SVID connects again and is verified again.
pub async fn serve(
    listener: TcpListener,
    configs: Arc<TlsConfigs>,
    router: Router,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    serve_with(listener, configs, router, shutdown, Limits::default(), None).await
}

/// [`serve`], with the peers `wide` names held to the larger per-peer cap of connections
/// (ADR-0100 decision 8).
pub async fn serve_with_wide_peers(
    listener: TcpListener,
    configs: Arc<TlsConfigs>,
    router: Router,
    shutdown: impl Future<Output = ()>,
    wide: WidePeers,
) -> std::io::Result<()> {
    serve_with(
        listener,
        configs,
        router,
        shutdown,
        Limits::default(),
        Some(wide),
    )
    .await
}

/// [`serve`] with its bounds given.
async fn serve_with(
    listener: TcpListener,
    configs: Arc<TlsConfigs>,
    router: Router,
    shutdown: impl Future<Output = ()>,
    limits: Limits,
    wide: Option<WidePeers>,
) -> std::io::Result<()> {
    let graceful = GracefulShutdown::new();
    let mut shutdown = std::pin::pin!(shutdown);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let sources = Caps::<std::net::IpAddr>::new(limits.max_handshakes_per_source);
    let peers = PeerCaps::new(&limits, wide);
    // Handshakes refused for their source since the last warning, and when that was.
    let mut refused_source: u64 = 0;
    let mut warned_source: Option<Instant> = None;
    // Connections closed at the cap since the last warning, and when that was.
    let mut refused: u64 = 0;
    let mut warned: Option<Instant> = None;
    loop {
        let (tcp, addr) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "sandbox listener: accept failed");
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        // The slot is taken before the task exists and given back when the task ends, however
        // it ends. None free: `tcp` is dropped here, which closes it.
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refused += 1;
            let now = Instant::now();
            if warned.is_none_or(|at| now.duration_since(at) >= CAP_WARN_INTERVAL) {
                tracing::warn!(
                    peer = %addr,
                    refused,
                    max_connections = limits.max_connections,
                    "sandbox listener: at its connection cap; new connections are closed"
                );
                warned = Some(now);
                refused = 0;
            }
            continue;
        };
        // ADR-0100 decision 8: a source holding its share of handshakes has the next closed,
        // so one host cannot take every slot with handshakes it never finishes.
        let Some(handshaking) = sources.take(addr.ip()) else {
            refused_source += 1;
            let now = Instant::now();
            if warned_source.is_none_or(|at| now.duration_since(at) >= CAP_WARN_INTERVAL) {
                tracing::warn!(
                    peer = %addr,
                    refused = refused_source,
                    max_handshakes_per_source = limits.max_handshakes_per_source,
                    "sandbox listener: a source holds its share of handshakes; new connections from it are closed"
                );
                warned_source = Some(now);
                refused_source = 0;
            }
            continue;
        };
        // A failure only costs latency (Nagle against delayed ACKs on a streamed answer).
        let _ = tcp.set_nodelay(true);
        let acceptor = TlsAcceptor::from(configs.current());
        let router = router.clone();
        let watcher = graceful.watcher();
        let peers = peers.clone();
        tokio::spawn(async move {
            connection(
                tcp,
                addr,
                &acceptor,
                router,
                watcher,
                &limits,
                handshaking,
                &peers,
            )
            .await;
            // Held for the connection's life, however it ended.
            drop(slot);
        });
    }
    tracing::info!("sandbox listener: draining");
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, graceful.shutdown()).await;
    Ok(())
}

/// One accepted connection, from the handshake to its end: the handshake within
/// `handshake_timeout`, then HTTP with the verified peer attached to every request, until
/// the peer or the drain ends it, the peer certificate's `notAfter` passes, or nothing moves
/// on it for `idle_timeout`, whichever comes first. `handshaking` is the source's place among
/// the handshakes, given back once the handshake ends; a peer holding its cap of connections
/// has this one closed after its handshake.
#[allow(clippy::too_many_arguments)] // the accept loop's state, handed to one task
async fn connection(
    tcp: TcpStream,
    addr: SocketAddr,
    acceptor: &TlsAcceptor,
    router: Router,
    watcher: Watcher,
    limits: &Limits,
    handshaking: CapSlot<std::net::IpAddr>,
    peers: &PeerCaps,
) {
    let handshake_timeout = limits.handshake_timeout;
    let handshake = tokio::time::timeout(handshake_timeout, acceptor.accept(tcp));
    let handshake = async {
        let done = handshake.await;
        drop(handshaking);
        done
    };
    let tls = match handshake.await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::info!(peer = %addr, error = %e, "mtls handshake refused");
            return;
        }
        Err(_) => {
            tracing::debug!(
                peer = %addr,
                timeout_ms = handshake_timeout.as_millis(),
                "mtls handshake not finished in time; dropping"
            );
            return;
        }
    };
    let session = tls.get_ref().1;
    let verified = session
        .peer_certificates()
        .and_then(<[_]>::first)
        .and_then(|leaf| peer_of(leaf).zip(lifetime_left(leaf, SystemTime::now())));
    let Some((peer, left)) = verified else {
        tracing::error!(peer = %addr, "handshake completed without a verified client SVID; dropping");
        return;
    };
    tracing::debug!(
        peer = %addr,
        spiffe_id = %peer.0,
        kx = ?session.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name),
        suite = ?session.negotiated_cipher_suite().map(|s| s.suite()),
        max_age_secs = left.as_secs(),
        "mtls connection"
    );
    let spiffe_id = peer.0.clone();
    let (held, cap) = peers.take(&spiffe_id);
    let Some(_held) = held else {
        tracing::info!(
            peer = %addr,
            %spiffe_id,
            max_connections_per_peer = cap,
            "sandbox listener: the peer holds its cap of connections; this one is closed"
        );
        return;
    };
    let (io, clock) = Activity::new(tls);
    let service = TowerToHyperService::new(router.layer(Extension(peer)));
    let builder = auto::Builder::new(TokioExecutor::new());
    let served = watcher.watch(builder.serve_connection(TokioIo::new(io), service));
    // Dropping `served` closes the connection: nothing is answered under a certificate
    // that is no longer valid, nor kept for a peer that has gone quiet.
    tokio::select! {
        ended = tokio::time::timeout(left, served) => match ended {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::debug!(peer = %addr, error = %e, "connection ended"),
            Err(_) => {
                tracing::info!(peer = %addr, %spiffe_id, "the peer certificate's notAfter passed; connection closed");
            }
        },
        () = clock.idle_for(limits.idle_timeout) => {
            tracing::debug!(peer = %addr, %spiffe_id, idle_secs = limits.idle_timeout.as_secs(), "connection idle; closed");
        }
    }
}

/// How long a connection verified with `leaf` may still live at `now`: until the
/// certificate's `notAfter`, zero when that has passed. `None` for a certificate that does
/// not parse (or a clock before 1970), which the caller treats as no verified peer at all.
fn lifetime_left(leaf: &CertificateDer<'_>, now: SystemTime) -> Option<Duration> {
    let cert = Certificate::from_der(leaf).ok()?;
    let not_after = cert
        .tbs_certificate()
        .validity()
        .not_after
        .to_unix_duration();
    let now = now.duration_since(SystemTime::UNIX_EPOCH).ok()?;
    Some(not_after.saturating_sub(now))
}

/// The peer identity the verifier accepted: the leaf's SPIFFE ID, re-read from the
/// connection's own certificate so the request sees exactly what was verified.
fn peer_of(leaf: &CertificateDer<'_>) -> Option<PeerSpiffeId> {
    spiffe::cert::spiffe_id_from_der(leaf)
        .ok()
        .map(|id| PeerSpiffeId(id.to_string()))
}

#[cfg(test)]
mod tests {
    use rustls::RootCertStore;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use spiffe::SpiffeId;
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpStream;

    use super::*;

    const BROKER: &str = "spiffe://sandbox.test/mediatore";

    /// A server config over a self-signed SVID that is its own trust anchor. Built here and
    /// not with the test kit: the kit depends on this crate, and a unit test would get a
    /// second copy of its types. Enough for a listener; no peer in these tests gets as far
    /// as presenting a certificate.
    fn configs() -> Arc<TlsConfigs> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            BROKER.try_into().expect("an IA5 string"),
        )];
        let cert = params.self_signed(&key).expect("a certificate");
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("a trust anchor");
        let id = SpiffeId::new(BROKER).expect("a SPIFFE ID");
        let material = Material {
            spiffe_id: id.clone(),
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            roots: Arc::new(roots),
        };
        let config = TlsConfigs::build(&material, &crate::verify::exact(id)).expect("a config");
        Arc::new(TlsConfigs::over(config, &material))
    }

    /// A listener with these bounds; returns its address and its task.
    async fn listen(limits: Limits) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("an address");
        let configs = configs();
        let task = tokio::spawn(async move {
            let _ = serve_with(
                listener,
                configs,
                Router::new(),
                std::future::pending(),
                limits,
                None,
            )
            .await;
        });
        (addr, task)
    }

    /// Whether the listener closed `peer` (an end of stream, or a reset) within `wait`.
    async fn closed_within(peer: &mut TcpStream, wait: Duration) -> bool {
        let mut byte = [0u8; 1];
        match tokio::time::timeout(wait, peer.read(&mut byte)).await {
            Ok(Ok(n)) => n == 0,
            Ok(Err(_)) => true,
            Err(_) => false,
        }
    }

    /// 2030-01-01T00:00:00Z, the `notAfter` of [`leaf_until_2030`], in Unix seconds.
    const Y2030: u64 = 1_893_456_000;

    /// A leaf whose `notAfter` is the first second of 2030.
    fn leaf_until_2030() -> CertificateDer<'static> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        params
            .self_signed(&key)
            .expect("a certificate")
            .der()
            .clone()
    }

    #[test]
    fn a_connection_may_live_until_the_peer_certificates_not_after_and_no_longer() {
        let leaf = leaf_until_2030();
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        assert_eq!(
            lifetime_left(&leaf, at(Y2030 - 90)),
            Some(Duration::from_secs(90)),
            "ninety seconds before notAfter, ninety seconds are left"
        );
        assert_eq!(
            lifetime_left(&leaf, at(Y2030)),
            Some(Duration::ZERO),
            "at notAfter nothing is left"
        );
        assert_eq!(
            lifetime_left(&leaf, at(Y2030 + 3600)),
            Some(Duration::ZERO),
            "past notAfter nothing is left, never a negative or a wrapped age"
        );
        assert_eq!(
            lifetime_left(&CertificateDer::from(vec![0x30, 0x00]), at(Y2030 - 90)),
            None,
            "a certificate that does not parse bounds nothing: the connection is dropped"
        );
    }

    #[test]
    fn the_listeners_svid_is_judged_against_its_not_after_once_updates_end() {
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let not_after = Some(at(Y2030));
        let margin = SVID_EXPIRY_MARGIN.as_secs();
        // Updates still flowing: ready until the SVID expires, however close it is.
        assert_eq!(judge_svid(not_after, false, at(Y2030 - 10)), Ok(()));
        // Updates ended: ready while the SVID has more than the margin left, then not.
        assert_eq!(judge_svid(not_after, true, at(Y2030 - margin - 1)), Ok(()));
        assert_eq!(
            judge_svid(not_after, true, at(Y2030 - 60)),
            Err(SvidUnready::Expiring(60)),
            "an ended stream with an SVID near expiry is not ready"
        );
        // Expired: not ready, ended or not.
        for ended in [false, true] {
            assert_eq!(
                judge_svid(not_after, ended, at(Y2030)),
                Err(SvidUnready::Expired)
            );
        }
        // Nothing readable: not ready once updates ended, since nothing says it is valid.
        assert_eq!(judge_svid(None, false, at(Y2030)), Ok(()));
        assert_eq!(judge_svid(None, true, at(Y2030)), Err(SvidUnready::Unknown));
    }

    /// A source whose updates end at once, serving `material` until then.
    struct Ending(Arc<Material>);

    impl MaterialSource for Ending {
        fn current(&self) -> Result<Arc<Material>, TlsError> {
            Ok(self.0.clone())
        }

        fn changed(&self) -> futures::future::BoxFuture<'_, Result<(), TlsError>> {
            Box::pin(async { Err(TlsError::Config("the stream ended".into())) })
        }
    }

    #[tokio::test]
    async fn an_ended_update_stream_with_an_svid_near_expiry_reports_not_ready() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            BROKER.try_into().expect("an IA5 string"),
        )];
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2030, 1, 1);
        let cert = params.self_signed(&key).expect("a certificate");
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("a trust anchor");
        let id = SpiffeId::new(BROKER).expect("a SPIFFE ID");
        let material = Arc::new(Material {
            spiffe_id: id.clone(),
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            roots: Arc::new(roots),
        });
        let configs = TlsConfigs::spawn(Arc::new(Ending(material)), crate::verify::exact(id))
            .expect("configs");
        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        let near = at(Y2030 - 60);
        // The spawned task sees the end of the stream on its first poll.
        for _ in 0..100 {
            if configs.readiness(near).is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(configs.readiness(near), Err(SvidUnready::Expiring(60)));
        assert_eq!(
            configs.readiness(at(Y2030 - 3600)),
            Ok(()),
            "an hour left is still ready"
        );
    }

    #[test]
    fn the_bounds_serve_uses_are_the_named_ones() {
        let limits = Limits::default();
        assert_eq!(limits.handshake_timeout, Duration::from_secs(10));
        assert_eq!(limits.max_connections, 4096);
        assert_eq!(limits.max_handshakes_per_source, 256);
        assert_eq!(limits.max_connections_per_peer, 256);
        assert_eq!(limits.max_connections_per_wide_peer, 2048);
        assert!(limits.max_connections_per_wide_peer <= limits.max_connections / 2);
        assert_eq!(limits.idle_timeout, Duration::from_secs(300));
    }

    #[tokio::test]
    async fn a_source_holding_its_share_of_handshakes_has_the_next_closed_and_others_do_not() {
        // A handshake timeout far longer than the test: only the per-source cap closes here.
        let (addr, task) = listen(Limits {
            handshake_timeout: Duration::from_secs(120),
            max_connections: 64,
            max_handshakes_per_source: 2,
            ..Limits::default()
        })
        .await;
        let mut first = TcpStream::connect(addr).await.expect("connect");
        let mut second = TcpStream::connect(addr).await.expect("connect");
        let mut third = TcpStream::connect(addr).await.expect("connect");
        assert!(
            closed_within(&mut third, Duration::from_secs(10)).await,
            "a third handshake from one source was kept"
        );
        assert!(!closed_within(&mut first, Duration::from_millis(200)).await);
        assert!(!closed_within(&mut second, Duration::from_millis(200)).await);
        // A source leaving gives its place back.
        drop(first);
        let mut kept = false;
        for _ in 0..50 {
            let mut next = TcpStream::connect(addr).await.expect("connect");
            if !closed_within(&mut next, Duration::from_millis(200)).await {
                kept = true;
                break;
            }
        }
        assert!(kept, "the place of a handshake that ended never came back");
        task.abort();
    }

    #[test]
    fn a_peer_takes_its_cap_of_places_and_one_given_back_is_taken_again() {
        let caps = Caps::<String>::new(2);
        let a = caps.take("spiffe://sandbox.test/a".into()).expect("first");
        let _b = caps.take("spiffe://sandbox.test/a".into()).expect("second");
        assert!(caps.take("spiffe://sandbox.test/a".into()).is_none());
        assert!(caps.take("spiffe://sandbox.test/b".into()).is_some());
        drop(a);
        assert!(caps.take("spiffe://sandbox.test/a".into()).is_some());
        let zero = Caps::<String>::new(0);
        assert!(zero.take("x".into()).is_none());
        assert!(
            zero.held.lock().unwrap().is_empty(),
            "a refusal leaves no entry"
        );
    }

    #[test]
    fn a_wide_peer_is_held_to_its_own_larger_cap_and_every_other_peer_to_the_common_one() {
        let limits = Limits {
            max_connections_per_peer: 1,
            max_connections_per_wide_peer: 3,
            ..Limits::default()
        };
        let wide: WidePeers = Arc::new(|id: &str| id.ends_with("/gateway/authorizer"));
        let caps = PeerCaps::new(&limits, Some(wide));
        let gw = "spiffe://sandbox.test/gateway/authorizer";
        let held: Vec<_> = (0..3).filter_map(|_| caps.take(gw).0).collect();
        assert_eq!(held.len(), 3);
        assert_eq!(caps.take(gw).1, 3);
        assert!(caps.take(gw).0.is_none());
        let node = "spiffe://sandbox.test/banlieue/node/ab";
        let _one = caps.take(node).0.expect("the first");
        assert!(caps.take(node).0.is_none(), "a node keeps the common cap");
        let without = PeerCaps::new(&limits, None);
        let _first = without.take(gw).0.expect("the first");
        assert!(
            without.take(gw).0.is_none(),
            "without a predicate, no peer is wide"
        );
    }

    #[tokio::test]
    async fn an_idle_stream_is_seen_idle_after_the_timeout_and_traffic_puts_it_off() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let idle = Duration::from_millis(300);
        let (ours, mut theirs) = tokio::io::duplex(64);
        let (mut io, clock) = Activity::new(ours);
        let began = Instant::now();
        // Traffic at 200 ms puts the idle point at 500 ms.
        let talk = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            theirs.write_all(b"x").await.expect("write");
            let mut byte = [0u8; 1];
            io.read_exact(&mut byte).await.expect("read");
        };
        let ((), ()) = tokio::join!(talk, clock.idle_for(idle));
        let took = began.elapsed();
        assert!(
            took >= Duration::from_millis(480),
            "seen idle at {took:?}, before the traffic's idle point"
        );
        assert!(took < Duration::from_secs(5), "never seen idle: {took:?}");
    }

    #[tokio::test]
    async fn a_peer_that_connects_and_says_nothing_is_dropped_at_the_handshake_timeout() {
        let timeout = Duration::from_millis(300);
        let (addr, task) = listen(Limits {
            handshake_timeout: timeout,
            max_connections: 8,
            ..Limits::default()
        })
        .await;
        let mut peer = TcpStream::connect(addr).await.expect("connect");
        // Not before the timeout: a slow peer keeps its chance.
        assert!(
            !closed_within(&mut peer, timeout / 3).await,
            "dropped before the handshake timeout"
        );
        assert!(
            closed_within(&mut peer, Duration::from_secs(10)).await,
            "a silent peer was kept past the handshake timeout"
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_peer_that_sends_half_a_hello_is_dropped_at_the_handshake_timeout() {
        use tokio::io::AsyncWriteExt as _;
        let (addr, task) = listen(Limits {
            handshake_timeout: Duration::from_millis(300),
            max_connections: 8,
            ..Limits::default()
        })
        .await;
        let mut peer = TcpStream::connect(addr).await.expect("connect");
        // A TLS record header announcing a handshake message that never comes.
        peer.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
            .await
            .expect("write");
        assert!(
            closed_within(&mut peer, Duration::from_secs(10)).await,
            "a stalled handshake was kept past the timeout"
        );
        task.abort();
    }

    #[tokio::test]
    async fn a_connection_over_the_cap_is_closed_at_once_and_the_slot_comes_back() {
        // A handshake timeout far longer than the test: only the cap closes anything here.
        let (addr, task) = listen(Limits {
            handshake_timeout: Duration::from_secs(120),
            max_connections: 1,
            ..Limits::default()
        })
        .await;
        let mut first = TcpStream::connect(addr).await.expect("connect");
        assert!(
            !closed_within(&mut first, Duration::from_millis(200)).await,
            "the first connection has the slot"
        );
        let mut second = TcpStream::connect(addr).await.expect("connect");
        assert!(
            closed_within(&mut second, Duration::from_secs(10)).await,
            "a connection over the cap was kept"
        );
        // The loop is still accepting, and the first peer leaving frees its slot.
        drop(first);
        let mut kept = false;
        for _ in 0..50 {
            let mut next = TcpStream::connect(addr).await.expect("connect");
            if !closed_within(&mut next, Duration::from_millis(200)).await {
                kept = true;
                break;
            }
        }
        assert!(kept, "the slot of a connection that ended never came back");
        task.abort();
    }
}
