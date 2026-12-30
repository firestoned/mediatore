// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The HTTP client both VM-side roles use against the sandbox listener.
//!
//! Every call is bounded. A guest reaches the broker through the gateway's control relay
//! (ADR-0027), an Envoy TCP proxy whose only bound is its own upstream connect: a connection the
//! relay accepts and the broker never answers (a broker restart leaves one half open) would
//! otherwise be waited on for ever, and whatever waits behind it with it. Two classes
//! ([`CallClass`]): a control call (`/v1/nodes`, `/v1/me`, `/v1/token`, the report, the exit, a
//! trip) has a connect bound and a total bound; the log shipper's posts, sustained for the
//! claim's life, have the connect bound and an idle bound, so a slow but moving answer is not
//! cut and a silent one is. A call past its bound is a transport error, which each caller
//! already treats as the broker unreachable: retried where it was retried, failed closed where
//! it failed closed.

use std::sync::Arc;
use std::time::Duration;

use mediatore_tls::{MaterialSource, SpiffeId, WorkloadApiSource};
use reqwest::Method;
use serde::Serialize;

/// Header carrying the peer SPIFFE ID against a `dev_mode` server.
#[cfg(feature = "dev")]
const DEV_PEER_HEADER: &str = "x-mediatore-peer-spiffe-id";

/// How long a VM-side role waits for its first SVID before it fails closed. Not short: a
/// process started the moment its claim binds waits for the claim entry to reach the agent
/// through the controller manager, the server and the agent's own sync (ADR-0006), which
/// kind shows taking tens of seconds; the Workload API answers only once the entry is
/// there. Bounded all the same, so an agent that is absent or silent is an error that
/// names the cause, not a hang. The guest's readiness wait for the egress proxy outlasts
/// this (`PROXY_READY_SECS`, `guest.rs`), so that error is what the claim ends with.
pub const WORKLOAD_API_WAIT: Duration = Duration::from_secs(90);

/// How long a call may take to reach the broker's address (the relay on a gateway, ADR-0027):
/// the TCP connect and the TLS handshake. Well above a connect on the sandbox segment
/// (milliseconds), and the relay's own upstream connect bound (5 s,
/// `image/gateway/envoy/relay.yaml.in`) is inside the handshake's wait.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a control call may take from its connect to the end of its answer. A broker answers
/// in milliseconds; a call that has not ended in this long is not going to.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a log post may go without the answer moving: no answer, or no more of it, for this
/// long ends the post (reqwest's read timeout). The shipper retries the batch with its backoff.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How a call is bounded ([`Bounds`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallClass {
    /// One request, one short answer: connect and total bounds.
    Control,
    /// The log shipper's posts, sustained for the claim's life: connect and idle bounds, no
    /// total.
    Stream,
}

/// The bounds a [`SandboxClient`] applies, per [`CallClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// [`CONNECT_TIMEOUT`]: both classes.
    pub connect: Duration,
    /// [`CALL_TIMEOUT`]: a control call, whole.
    pub call: Duration,
    /// [`IDLE_TIMEOUT`]: a stream call, between two reads.
    pub idle: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            call: CALL_TIMEOUT,
            idle: IDLE_TIMEOUT,
        }
    }
}

impl Bounds {
    /// A client builder bounded for `class`.
    fn apply(self, class: CallClass, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        let builder = builder.connect_timeout(self.connect);
        match class {
            CallClass::Control => builder.timeout(self.call),
            CallClass::Stream => builder.read_timeout(self.idle),
        }
    }
}

/// HTTP client for the sandbox listener, with this process's identity as the client.
pub struct SandboxClient {
    base: String,
    transport: Transport,
    bounds: Bounds,
    /// Ask for the claim's signed policy bundle on `GET /v1/me` (ADR-0119 decision 2).
    verifies_bundles: bool,
}

enum Transport {
    /// The SVID from the Workload API as the client certificate; the broker accepted only
    /// as `spiffe://<td>/mediatore`.
    Mtls {
        source: Arc<dyn MaterialSource>,
        server: SpiffeId,
    },
    /// The peer identity as a header, for a loopback `dev_mode` server.
    #[cfg(feature = "dev")]
    DevHeader(String),
}

/// This process's identity from the Workload API at `workload_api_socket`, within
/// [`WORKLOAD_API_WAIT`]: one source, shared by every client of it (the broker's, and since
/// ADR-0028 the gateways'), so a rotation reaches them all. Fails closed: no Workload API,
/// no identity.
pub async fn workload_api_source(
    workload_api_socket: &str,
) -> anyhow::Result<Arc<WorkloadApiSource>> {
    let endpoint = mediatore_tls::endpoint(workload_api_socket);
    let source = WorkloadApiSource::connect(&endpoint, WORKLOAD_API_WAIT)
        .await
        .map_err(|e| anyhow::anyhow!("Workload API at {endpoint}: {e}"))?;
    let own = source.current()?;
    tracing::info!(spiffe_id = %own.spiffe_id, "SVID from the Workload API");
    Ok(Arc::new(source))
}

impl SandboxClient {
    /// Obtain the transport identity from the Workload API at `workload_api_socket`,
    /// within [`WORKLOAD_API_WAIT`]. Fails closed: no Workload API, no client.
    pub async fn connect(mediatore_url: &str, workload_api_socket: &str) -> anyhow::Result<Self> {
        let source = workload_api_source(workload_api_socket).await?;
        Self::with_material(mediatore_url, source)
    }

    /// A client over mTLS with whatever `source` supplies; the broker is expected to be
    /// `spiffe://<td>/mediatore` for the material's trust domain.
    ///
    /// # Errors
    /// The URL is not `https://` (the TLS configuration applies to nothing else, so a plain
    /// URL would carry the calls with no client certificate and no check of the broker), or
    /// no material to read the trust domain from.
    pub fn with_material(
        mediatore_url: &str,
        source: Arc<dyn MaterialSource>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            mediatore_url
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://")),
            "MEDIATORE_URL {mediatore_url} is not https://: the broker is reached over mTLS alone"
        );
        let own = source.current()?;
        let server = SpiffeId::new(format!("spiffe://{}/mediatore", own.trust_domain()))?;
        tracing::debug!(spiffe_id = %own.spiffe_id, broker = %server, "sandbox client");
        Ok(Self {
            base: Self::base_of(mediatore_url),
            transport: Transport::Mtls { source, server },
            bounds: Bounds::default(),
            verifies_bundles: false,
        })
    }

    /// The identity as a header, which only a loopback `dev_mode` server accepts.
    #[cfg(feature = "dev")]
    pub fn dev_header(mediatore_url: &str, spiffe_id: &str) -> Self {
        tracing::warn!(
            "dev: peer identity sent as a header; only a loopback dev_mode server accepts this"
        );
        Self {
            base: Self::base_of(mediatore_url),
            transport: Transport::DevHeader(spiffe_id.to_owned()),
            bounds: Bounds::default(),
            verifies_bundles: false,
        }
    }

    /// The same client with `bounds` in place of the defaults (tests use short ones).
    #[must_use]
    pub fn with_bounds(mut self, bounds: Bounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Ask for the claim's signed policy bundle on `GET /v1/me`, when `verifies` (ADR-0119
    /// decision 2): only a guest that verifies it asks.
    #[must_use]
    pub fn verifying_bundles(mut self, verifies: bool) -> Self {
        self.verifies_bundles = verifies;
        self
    }

    /// The bounds this client applies.
    #[must_use]
    pub fn bounds(&self) -> Bounds {
        self.bounds
    }

    fn base_of(mediatore_url: &str) -> String {
        mediatore_url.trim_end_matches('/').to_owned()
    }

    /// Send one control request with this process's identity, bounded by [`CallClass::Control`].
    /// The mTLS client is built per request from the current material, so a rotated SVID is
    /// used by the next call.
    ///
    /// # Errors
    /// No material, the broker unreachable, or no answer within the bounds.
    pub async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> anyhow::Result<reqwest::Response> {
        self.send_as(CallClass::Control, method, path, body).await
    }

    /// [`Self::send`], bounded as `class` says.
    ///
    /// # Errors
    /// No material, the broker unreachable, or no answer within the bounds.
    pub async fn send_as(
        &self,
        class: CallClass,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> anyhow::Result<reqwest::Response> {
        self.send_with_headers(class, method, path, body, &[]).await
    }

    /// [`Self::send_as`] with `headers` added to the request: the wait for a claim asks the
    /// broker to hold the call with `Prefer: wait=<seconds>` (ADR-0092).
    ///
    /// # Errors
    /// No material, the broker unreachable, or no answer within the bounds.
    pub async fn send_with_headers(
        &self,
        class: CallClass,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
        headers: &[(&str, &str)],
    ) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{path}", self.base);
        let asks_routes = method == Method::GET && path == "/v1/me";
        let req = match &self.transport {
            Transport::Mtls { source, server } => {
                let cfg = mediatore_tls::client_config(source.current()?.as_ref(), server)?;
                self.bounds
                    .apply(
                        class,
                        reqwest::Client::builder()
                            .no_proxy()
                            .tls_backend_preconfigured(cfg),
                    )
                    .build()?
                    .request(method, url)
            }
            #[cfg(feature = "dev")]
            Transport::DevHeader(id) => self
                .bounds
                .apply(class, reqwest::Client::builder().no_proxy())
                .build()?
                .request(method, url)
                .header(DEV_PEER_HEADER, id),
        };
        // ADR-0088 decision 1: the route fields this build enforces, on every `GET /v1/me`, so
        // the broker hands it the routes that depend on them (a `hybrid-only` one).
        let req = if asks_routes {
            let req = req.header(
                mediatore_proto::ROUTE_FIELDS_HEADER,
                mediatore_proto::ROUTE_FIELDS_ENFORCED,
            );
            // ADR-0119 decision 2: the signed bundle, asked for only to be verified. A second
            // line of the same header, which the broker reads as one list.
            if self.verifies_bundles {
                req.header(
                    mediatore_proto::ROUTE_FIELDS_HEADER,
                    mediatore_proto::ROUTE_FIELD_POLICY_BUNDLE,
                )
            } else {
                req
            }
        } else {
            req
        };
        let req = headers
            .iter()
            .fold(req, |req, (name, value)| req.header(*name, *value));
        let req = match body {
            Some(b) => req.json(b),
            None => req,
        };
        Ok(req.send().await?)
    }
}

/// A broker that takes the connection and never answers, for the bound tests of every caller.
#[cfg(test)]
pub(crate) mod testing {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use mediatore_testkit::{MemoryMaterial, TestCa};
    use mediatore_tls::{Authorizer, SpiffeId, TlsConfigs};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::{Bounds, SandboxClient};

    /// What the stand-in does with a connection it accepted.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Silence {
        /// The relay's case: TCP accepted, not a byte back, the TLS handshake never ends.
        Mute,
        /// The broker's case: the mutual TLS completes, the request is read, no answer.
        AfterHandshake,
        /// A slow but moving answer: `200` with a body of `chunks` bytes, one every `every`.
        Trickle { chunks: usize, every: Duration },
        /// `200` at once, the request's head as the body: what the client sent.
        Echo,
    }

    /// The stand-in broker: `spiffe://sandbox.test/mediatore` from the test kit's CA, every
    /// sandbox.test client accepted. Dropped, it stops accepting; held connections stay
    /// open until the test ends, as a half-open relay leg would.
    pub(crate) struct SilentBroker {
        pub(crate) addr: SocketAddr,
        pub(crate) ca: TestCa,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for SilentBroker {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl SilentBroker {
        pub(crate) async fn start(silence: Silence) -> Self {
            mediatore_proto::tls::ensure_provider();
            let ca = TestCa::new("sandbox.test");
            let material = ca.svid("spiffe://sandbox.test/mediatore");
            let authorizer: Authorizer = Arc::new(|_: &SpiffeId| true);
            let mut config = TlsConfigs::build(&material, &authorizer).expect("broker config");
            // The trickle writes HTTP/1.1 by hand.
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("addr");
            let task = tokio::spawn(async move {
                let mut held = Vec::new();
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    if silence == Silence::Mute {
                        held.push(tcp);
                        continue;
                    }
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        // The request's head, then nothing, or the trickle.
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        match silence {
                            Silence::Trickle { chunks, every } => {
                                let answer = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-length: {chunks}\r\nconnection: close\r\n\r\n"
                                );
                                if tls.write_all(answer.as_bytes()).await.is_err() {
                                    return;
                                }
                                for _ in 0..chunks {
                                    tokio::time::sleep(every).await;
                                    if tls.write_all(b"x").await.is_err()
                                        || tls.flush().await.is_err()
                                    {
                                        return;
                                    }
                                }
                                let _ = tls.shutdown().await;
                            }
                            Silence::Echo => {
                                let answer = format!(
                                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                    buf.len()
                                );
                                if tls.write_all(answer.as_bytes()).await.is_ok()
                                    && tls.write_all(&buf).await.is_ok()
                                {
                                    let _ = tls.shutdown().await;
                                }
                            }
                            _ => std::future::pending::<()>().await,
                        }
                    });
                }
            });
            Self { addr, ca, task }
        }

        /// A client of this broker as a claim, with `bounds`.
        pub(crate) fn client(&self, bounds: Bounds) -> SandboxClient {
            let material =
                MemoryMaterial::new(self.ca.svid(
                    "spiffe://sandbox.test/banlieue/claim/00000000-0000-4000-8000-000000000001",
                ));
            SandboxClient::with_material(&format!("https://{}", self.addr), material)
                .expect("client")
                .with_bounds(bounds)
        }
    }

    /// Short bounds, so a test proves the bound and not the default.
    pub(crate) fn short() -> Bounds {
        Bounds {
            connect: Duration::from_millis(300),
            call: Duration::from_millis(500),
            idle: Duration::from_millis(400),
        }
    }

    /// Well past every bound in [`short`]: a call still waiting then is unbounded.
    pub(crate) const NEVER: Duration = Duration::from_secs(5);
}

#[cfg(test)]
mod tests {
    //! Every test that meets the stand-in broker of `testing` (its `TestCa::new` is the trust
    //! domain) runs twice (`mediatore_testkit::each_trust_domain!`): `<name>::p256` and
    //! `<name>::ml_dsa_65`, the CA and every SVID on that algorithm (roadmap 19 phase 2).

    use std::time::Instant;

    use super::testing::{NEVER, Silence, SilentBroker, short};
    use super::*;

    /// Send `class` to `broker` and time it; a call still waiting at [`NEVER`] panics.
    async fn timed(
        client: &SandboxClient,
        class: CallClass,
    ) -> (anyhow::Result<reqwest::Response>, Duration) {
        let started = Instant::now();
        let r = tokio::time::timeout(
            NEVER,
            client.send_as(class, Method::GET, "/v1/me", None::<&()>),
        )
        .await
        .expect("the call ends within its bound, not never");
        (r, started.elapsed())
    }

    /// The head of the request `client` sent, as the echoing stand-in returns it, lowercase.
    async fn head_sent(
        client: &SandboxClient,
        class: CallClass,
        method: Method,
        path: &str,
    ) -> String {
        tokio::time::timeout(NEVER, async {
            client
                .send_as(class, method, path, None::<&()>)
                .await
                .expect("an answer")
                .text()
                .await
                .expect("the head")
        })
        .await
        .expect("bounded")
        .to_ascii_lowercase()
    }

    #[test]
    fn a_broker_url_that_is_not_https_is_refused_before_any_call() {
        let ca = mediatore_testkit::TestCa::new("sandbox.test");
        let material =
            || {
                mediatore_testkit::MemoryMaterial::new(ca.svid(
                    "spiffe://sandbox.test/banlieue/claim/00000000-0000-4000-8000-000000000001",
                ))
            };
        for url in [
            "http://198.51.100.1:3130",
            "HTTP://198.51.100.1",
            "198.51.100.1:3130",
            "",
            "ftp://198.51.100.1",
        ] {
            let Err(err) = SandboxClient::with_material(url, material()) else {
                panic!("{url}: a plain broker URL was accepted");
            };
            assert!(err.to_string().contains("not https://"), "{url}: {err}");
        }
        for url in [
            "https://198.51.100.1:3130",
            "HTTPS://mediatore.home.example/",
        ] {
            assert!(
                SandboxClient::with_material(url, material()).is_ok(),
                "{url}"
            );
        }
    }

    mediatore_testkit::each_trust_domain!(
        every_get_v1_me_declares_the_route_fields_this_guest_enforces
    );
    async fn every_get_v1_me_declares_the_route_fields_this_guest_enforces() {
        // ADR-0088 decision 1: without the header the broker withholds every hybrid-only route.
        let echo = SilentBroker::start(Silence::Echo).await;
        let client = echo.client(Bounds::default());
        let declared = format!(
            "{}: {}\r\n",
            mediatore_proto::ROUTE_FIELDS_HEADER,
            mediatore_proto::ROUTE_FIELDS_ENFORCED
        );
        assert_eq!(declared, "mediatore-route-fields: key_exchange\r\n");
        for class in [CallClass::Control, CallClass::Stream] {
            let head = head_sent(&client, class, Method::GET, "/v1/me").await;
            assert!(head.starts_with("get /v1/me "), "{head}");
            assert!(head.contains(&declared), "{class:?}: {head}");
        }
        // ADR-0119 decision 2: a guest that verifies bundles asks for one, and no other does.
        assert!(!declared.contains(mediatore_proto::ROUTE_FIELD_POLICY_BUNDLE));
        let verifying = echo.client(Bounds::default()).verifying_bundles(true);
        let head = head_sent(&verifying, CallClass::Stream, Method::GET, "/v1/me").await;
        assert!(head.contains(&declared), "{head}");
        assert!(
            head.contains("mediatore-route-fields: policy_bundle\r\n"),
            "{head}"
        );
        // Only the route that hands routes.
        for (method, path) in [(Method::POST, "/v1/me/report"), (Method::GET, "/v1/nodes")] {
            let head = head_sent(&client, CallClass::Control, method, path).await;
            assert!(!head.contains("mediatore-route-fields"), "{path}: {head}");
        }
    }

    mediatore_testkit::each_trust_domain!(a_call_carries_the_headers_it_is_given);
    async fn a_call_carries_the_headers_it_is_given() {
        // ADR-0092 decision 5: `Prefer: wait=<seconds>` rides the wait for a claim, beside the
        // route fields, and no other call of the client sends it unasked.
        let echo = SilentBroker::start(Silence::Echo).await;
        let client = echo.client(Bounds::default());
        let head = tokio::time::timeout(NEVER, async {
            client
                .send_with_headers(
                    CallClass::Stream,
                    Method::GET,
                    "/v1/me",
                    None::<&()>,
                    &[("prefer", "wait=25")],
                )
                .await
                .expect("an answer")
                .text()
                .await
                .expect("the head")
        })
        .await
        .expect("bounded")
        .to_ascii_lowercase();
        assert!(head.contains("prefer: wait=25\r\n"), "{head}");
        assert!(
            head.contains("mediatore-route-fields: key_exchange\r\n"),
            "{head}"
        );
        let plain = head_sent(&client, CallClass::Stream, Method::GET, "/v1/me").await;
        assert!(!plain.contains("prefer:"), "{plain}");
    }

    #[test]
    fn the_default_bounds_are_the_documented_ones() {
        assert_eq!(
            Bounds::default(),
            Bounds {
                connect: CONNECT_TIMEOUT,
                call: CALL_TIMEOUT,
                idle: IDLE_TIMEOUT,
            }
        );
        assert!(CONNECT_TIMEOUT < CALL_TIMEOUT, "a connect fits in a call");
    }

    mediatore_testkit::each_trust_domain!(
        a_control_call_to_a_relay_that_takes_the_connection_and_never_answers_ends_in_its_bound
    );
    async fn a_control_call_to_a_relay_that_takes_the_connection_and_never_answers_ends_in_its_bound()
     {
        // The relay's leg: TCP accepted, the handshake never answered.
        let mute = SilentBroker::start(Silence::Mute).await;
        let (r, took) = timed(&mute.client(short()), CallClass::Control).await;
        assert!(r.is_err(), "no answer is an error, never a response");
        assert!(took < short().call + Duration::from_millis(500), "{took:?}");
        // The broker's leg: the mutual TLS done, the request read, no answer.
        let silent = SilentBroker::start(Silence::AfterHandshake).await;
        let (r, took) = timed(&silent.client(short()), CallClass::Control).await;
        assert!(r.is_err());
        assert!(
            took >= short().call && took < short().call + Duration::from_millis(500),
            "ended by the call bound: {took:?}"
        );
    }

    mediatore_testkit::each_trust_domain!(
        a_stream_call_ends_when_the_answer_stops_and_not_while_it_moves
    );
    async fn a_stream_call_ends_when_the_answer_stops_and_not_while_it_moves() {
        let b = short();
        let silent = SilentBroker::start(Silence::AfterHandshake).await;
        let (r, took) = timed(&silent.client(b), CallClass::Stream).await;
        assert!(r.is_err(), "nothing moved for the idle bound");
        assert!(took < b.idle + Duration::from_millis(500), "{took:?}");
        // A byte every third of the idle bound, for three idle bounds: never idle, longer than
        // a control call may take.
        let trickle = Silence::Trickle {
            chunks: 9,
            every: b.idle / 3,
        };
        let moving = SilentBroker::start(trickle).await;
        let started = Instant::now();
        let body = tokio::time::timeout(NEVER, async {
            moving
                .client(b)
                .send_as(CallClass::Stream, Method::GET, "/v1/me", None::<&()>)
                .await?
                .bytes()
                .await
                .map_err(anyhow::Error::from)
        })
        .await
        .expect("bounded");
        assert_eq!(
            body.expect("a moving answer is not cut").len(),
            9,
            "the whole body"
        );
        assert!(started.elapsed() > b.call, "longer than a control call");
        // The same answer as a control call is cut at its total.
        let started = Instant::now();
        let control = tokio::time::timeout(NEVER, async {
            moving
                .client(b)
                .send(Method::GET, "/v1/me", None::<&()>)
                .await?
                .bytes()
                .await
                .map_err(anyhow::Error::from)
        })
        .await
        .expect("bounded");
        assert!(control.is_err(), "a control call has a total bound");
        assert!(started.elapsed() < b.call + Duration::from_millis(500));
    }
}
