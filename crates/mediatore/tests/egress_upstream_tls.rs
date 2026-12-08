// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The egress proxy's trust for a policy bundle's direct egress (ADR-0030): a host with no
//! audience, no CA on its route and no credential, reached over TLS the proxy verifies itself.
//!
//! Two things the proxy could not do before, each behind its own setting, neither on by default:
//! trust the operator's private PKI for these hosts (`MEDIATORE_EGRESS_CA`), and accept TLS 1.2
//! from a host that has no 1.3 (`MEDIATORE_EGRESS_MIN_TLS=1.2`, the proxy still offering 1.3
//! first). The upstreams here are real TLS servers, one TLS 1.2 only and one TLS 1.3 only, each
//! with a CA generated for it, so every row is a real handshake.

use std::sync::Arc;

use mediatore_guest::egress::{Phantom, Proxy, Routes, TokenSource};
use mediatore_guest::forward::Dialer;
use mediatore_proto::tls::UpstreamTls;
use mediatore_proto::{Credential, Route, TokenResponse};
use mediatore_testkit::TlsUpstream;

struct NoTokens;

#[async_trait::async_trait]
impl TokenSource for NoTokens {
    async fn token(&self, _: &str) -> anyhow::Result<TokenResponse> {
        anyhow::bail!("a direct egress route fetches no token")
    }
}

fn router() -> axum::Router {
    axum::Router::new().route("/", axum::routing::get(|| async { "up" }))
}

/// One GET through a proxy built with these settings, to `upstream`'s root: the status the
/// workload would see, `502` when the proxy could not reach the upstream.
async fn through_proxy(upstream: &TlsUpstream, ca: Option<&str>, min: UpstreamTls) -> u16 {
    mediatore_proto::tls::ensure_provider();
    let route = Route {
        key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
        traps_body: mediatore_proto::trip::TrapsBody::Match,
        audience: None,
        endpoint: upstream.endpoint(),
        rules: vec![],
        ca_pem: None,
        credential: Credential::None,
        credential_header: None,
        inject_port: None,
        pull_only: false,
    };
    let proxy = Arc::new(
        Proxy::with_upstream_trust(
            Routes::new(vec![route]).expect("routes"),
            Phantom::generate().expect("phantom"),
            Arc::new(NoTokens),
            Dialer::Direct,
            ca.map(str::as_bytes),
            min,
        )
        .expect("a proxy"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let url = format!(
        "http://{}/{}/",
        listener.local_addr().expect("addr"),
        upstream.endpoint()
    );
    let server = tokio::spawn(proxy.serve(listener));
    let status = reqwest::get(url).await.expect("the proxy answers").status();
    server.abort();
    status.as_u16()
}

#[tokio::test]
async fn a_tls12_only_host_on_a_private_ca_needs_both_settings_and_neither_is_the_default() {
    let old = TlsUpstream::start_with_versions(router(), &[&rustls::version::TLS12]).await;
    let ca = old.ca_pem();

    // The defaults: TLS 1.3 only, public roots only. The host is refused on both counts.
    assert_eq!(through_proxy(&old, None, UpstreamTls::Tls13).await, 502);
    // The CA alone: trusted, but the proxy offers nothing the host speaks (ProtocolVersion).
    assert_eq!(
        through_proxy(&old, Some(&ca), UpstreamTls::Tls13).await,
        502,
        "a CA does not buy TLS 1.2"
    );
    // TLS 1.2 alone: spoken, but the host's certificate chains to a CA the proxy does not trust.
    assert_eq!(
        through_proxy(&old, None, UpstreamTls::Tls12).await,
        502,
        "TLS 1.2 does not buy trust"
    );
    // Both: the request goes through.
    assert_eq!(
        through_proxy(&old, Some(&ca), UpstreamTls::Tls12).await,
        200
    );
}

#[tokio::test]
async fn allowing_tls12_does_not_downgrade_a_host_that_has_tls13() {
    let current = TlsUpstream::start(router()).await;
    let ca = current.ca_pem();
    // A TLS 1.3 host works at either setting: the proxy offers 1.3 first and gets it.
    assert_eq!(
        through_proxy(&current, Some(&ca), UpstreamTls::Tls13).await,
        200
    );
    assert_eq!(
        through_proxy(&current, Some(&ca), UpstreamTls::Tls12).await,
        200
    );
}

#[tokio::test]
async fn an_egress_ca_with_no_certificate_refuses_the_proxy_rather_than_doing_nothing() {
    let route = Route {
        key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
        traps_body: mediatore_proto::trip::TrapsBody::Match,
        audience: None,
        endpoint: "192.0.2.1:443".parse().unwrap(),
        rules: vec![],
        ca_pem: None,
        credential: Credential::None,
        credential_header: None,
        inject_port: None,
        pull_only: false,
    };
    let err = Proxy::with_upstream_trust(
        Routes::new(vec![route]).unwrap(),
        Phantom::generate().unwrap(),
        Arc::new(NoTokens),
        Dialer::Direct,
        Some(b"not a certificate"),
        UpstreamTls::Tls13,
    )
    .err()
    .expect("a CA setting that holds no certificate must not start a proxy");
    assert!(err.to_string().contains("no certificate"), "{err:#}");
}

#[tokio::test]
async fn the_clients_that_were_always_tls13_still_cannot_reach_a_tls12_only_host() {
    // `tls12` is a cargo feature of the whole binary now. The identity-provider and registry
    // clients pin their versions and must not have gained 1.2 by it: against a host that has
    // only 1.2 they fail the handshake, with the host's own CA trusted.
    let old = TlsUpstream::start_with_versions(router(), &[&rustls::version::TLS12]).await;
    let ca = old.ca_pem();
    let url = format!("https://{}/", old.endpoint());
    for cfg in [
        mediatore_proto::tls::https_client_config_with_ca(ca.as_bytes()).unwrap(),
        mediatore_proto::tls::https_client_config_with_extra_roots(ca.as_bytes()).unwrap(),
    ] {
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(cfg)
            .build()
            .unwrap();
        let err = client.get(&url).send().await.unwrap_err();
        assert!(
            format!("{err:?}").to_lowercase().contains("protocol"),
            "refused for its version, not for something else: {err:?}"
        );
    }
}

// ---- roadmap 19, register row K-2: an upstream set `key_exchange: hybrid-only` ------------------

/// A TLS 1.3 HTTP server on loopback whose key exchange groups are `groups` alone, with a CA
/// generated for it (returned as PEM): each connection gets `200 up` to whatever it asks, or
/// ends in the handshake. X25519 alone is an upstream with no ML-KEM.
fn upstream_with_groups(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> (mediatore_proto::Endpoint, String) {
    use std::io::{Read as _, Write as _};
    mediatore_proto::tls::ensure_provider();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf.subject_alt_names.push(rcgen::SanType::IpAddress(
        std::net::Ipv4Addr::LOCALHOST.into(),
    ));
    let leaf = leaf.signed_by(&key, &issuer).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { continue };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(cfg).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    match tls.read(&mut byte) {
                        Ok(1) => head.push(byte[0]),
                        _ => return,
                    }
                }
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nup",
                );
                let _ = tls.flush();
            });
        }
    });
    (
        mediatore_proto::Endpoint {
            host: "127.0.0.1".into(),
            port: addr.port(),
        },
        ca_cert.pem(),
    )
}

/// One GET through a proxy whose one route is `upstream`, set `key_exchange`, trusted through
/// the route's own CA (`ca_on_route`, an audience's `ca_file`) or through the operator's extra
/// roots (`MEDIATORE_EGRESS_CA`): the status the workload sees.
async fn through_proxy_kx(
    upstream: &mediatore_proto::Endpoint,
    ca: &str,
    ca_on_route: bool,
    key_exchange: mediatore_proto::tls::KeyExchange,
) -> u16 {
    let route = Route {
        key_exchange,
        traps_body: mediatore_proto::trip::TrapsBody::Match,
        audience: Some("api".into()),
        endpoint: upstream.clone(),
        rules: vec![],
        ca_pem: ca_on_route.then(|| ca.to_owned()),
        credential: Credential::None,
        credential_header: None,
        inject_port: None,
        pull_only: false,
    };
    let proxy = Arc::new(
        Proxy::with_upstream_trust(
            Routes::new(vec![route]).expect("routes"),
            Phantom::generate().expect("phantom"),
            Arc::new(NoTokens),
            Dialer::Direct,
            (!ca_on_route).then_some(ca.as_bytes()),
            UpstreamTls::Tls13,
        )
        .expect("a proxy"),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind proxy");
    let url = format!(
        "http://{}/{upstream}/",
        listener.local_addr().expect("addr")
    );
    let server = tokio::spawn(proxy.serve(listener));
    let status = reqwest::get(url).await.expect("the proxy answers").status();
    server.abort();
    status.as_u16()
}

#[tokio::test]
async fn an_upstream_set_hybrid_only_is_refused_when_it_has_no_ml_kem_and_reached_when_it_has() {
    use mediatore_proto::tls::KeyExchange;
    let (classical, classical_ca) =
        upstream_with_groups(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
    let (hybrid, hybrid_ca) =
        upstream_with_groups(rustls::crypto::aws_lc_rs::default_provider().kx_groups);
    // Both trust paths: the route's own CA, and the operator's roots for a route without one.
    for ca_on_route in [true, false] {
        assert_eq!(
            through_proxy_kx(
                &classical,
                &classical_ca,
                ca_on_route,
                KeyExchange::HybridOnly
            )
            .await,
            502,
            "fail closed: no ML-KEM, no session (CA on the route: {ca_on_route})"
        );
        assert_eq!(
            through_proxy_kx(
                &classical,
                &classical_ca,
                ca_on_route,
                KeyExchange::HybridFirst
            )
            .await,
            200,
            "the default keeps the classical fallback (CA on the route: {ca_on_route})"
        );
        assert_eq!(
            through_proxy_kx(&hybrid, &hybrid_ca, ca_on_route, KeyExchange::HybridOnly).await,
            200,
            "an upstream with the hybrid is reached (CA on the route: {ca_on_route})"
        );
    }
}

/// The guest's direct pull (a pool without gateways) from a registry set
/// `MEDIATORE_REGISTRY_KEY_EXCHANGE=hybrid-only`: a registry with no ML-KEM fails the handshake,
/// and the error names the setting; under the default the same registry gets past the key
/// exchange (to an answer that is no manifest), and so does one with the hybrid under
/// `hybrid-only`.
#[tokio::test]
async fn a_registry_set_hybrid_only_is_refused_when_it_has_no_ml_kem() {
    use mediatore_guest::image::Puller;
    use mediatore_proto::tls::KeyExchange;
    let (classical, classical_ca) =
        upstream_with_groups(vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
    let (hybrid, hybrid_ca) =
        upstream_with_groups(rustls::crypto::aws_lc_rs::default_provider().kx_groups);
    let pull = |registry: mediatore_proto::Endpoint, ca: String, kx: KeyExchange| async move {
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let rootfs = dir.path().join("rootfs");
        let scratch = dir.path().join("scratch");
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::create_dir_all(&scratch).unwrap();
        let reference = format!("{registry}/team/tool:v1").parse().unwrap();
        let err = Puller::new(&[])
            .unwrap()
            .with_registry_ca(ca.as_bytes())
            .unwrap()
            .with_key_exchange(kx)
            .unwrap()
            .pull(&reference, None, &rootfs, &scratch)
            .await
            .expect_err("no test upstream serves an image");
        format!("{err:#}")
    };
    let err = pull(
        classical.clone(),
        classical_ca.clone(),
        KeyExchange::HybridOnly,
    )
    .await;
    assert!(err.contains("HandshakeFailure"), "{err}");
    assert!(
        err.contains("key_exchange: hybrid-only: the server did not negotiate X25519MLKEM768"),
        "the error names the setting: {err}"
    );
    for (registry, ca, kx) in [
        (classical, classical_ca, KeyExchange::HybridFirst),
        (hybrid, hybrid_ca, KeyExchange::HybridOnly),
    ] {
        let err = pull(registry, ca, kx).await;
        assert!(
            !err.contains("HandshakeFailure") && !err.contains("hybrid-only"),
            "{kx}: past the key exchange: {err}"
        );
    }
}
