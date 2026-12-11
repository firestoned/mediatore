// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! How soon a source takes an SVID the agent did not have a moment ago.
//!
//! A claim's proxy asks the agent for its identity before the agent has synced the claim's
//! entry. The `spiffe` crate retries "no identity issued" with a backoff that starts at one
//! second and doubles to ten, so an SVID that appears just after an attempt can wait several
//! seconds for the next one. [`WorkloadApiSource`] caps that backoff (`material.rs`); this test
//! stands in for the agent, on a unix socket in a private directory and in this test alone, and
//! measures how long after the identity appears the source has it.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::stream::{self, Stream, StreamExt as _};
use mediatore_tls::{MaterialSource as _, WorkloadApiSource, endpoint};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use tonic::codegen::{BoxFuture, Service, http};

const SPIFFE_ID: &str = "spiffe://sandbox.test/banlieue/claim/00000000-0000-4000-8000-000000000001";

/// The Workload API's `X509SVIDRequest`: no fields.
#[derive(Clone, PartialEq, prost::Message)]
struct X509SvidRequest {}

/// One `X509SVID` of the Workload API's response (`workload.proto`, spiffe 0.19); the fields
/// `x509_svid` and `x509_svid_key` of the protocol are `chain` and `key` here, by their tags.
#[derive(Clone, PartialEq, prost::Message)]
struct X509Svid {
    #[prost(string, tag = "1")]
    spiffe_id: String,
    /// The chain, DER, the leaf first.
    #[prost(bytes = "vec", tag = "2")]
    chain: Vec<u8>,
    /// The leaf's key, PKCS#8 DER.
    #[prost(bytes = "vec", tag = "3")]
    key: Vec<u8>,
    /// The trust domain's authorities, DER.
    #[prost(bytes = "vec", tag = "4")]
    bundle: Vec<u8>,
    #[prost(string, tag = "5")]
    hint: String,
}

/// The Workload API's `X509SVIDResponse`.
#[derive(Clone, PartialEq, prost::Message)]
struct X509SvidResponse {
    #[prost(message, repeated, tag = "1")]
    svids: Vec<X509Svid>,
}

type Responses = Pin<Box<dyn Stream<Item = Result<X509SvidResponse, tonic::Status>> + Send>>;

/// `FetchX509SVID`: `PermissionDenied` "no identity issued", what SPIRE answers for a workload
/// whose entry the agent does not hold yet, until `issued` is set; then one response, and the
/// stream stays open as the agent's does.
struct FetchX509Svid {
    issued: Arc<AtomicBool>,
    response: X509SvidResponse,
}

impl tonic::server::ServerStreamingService<X509SvidRequest> for FetchX509Svid {
    type Response = X509SvidResponse;
    type ResponseStream = Responses;
    type Future = std::future::Ready<Result<tonic::Response<Responses>, tonic::Status>>;

    fn call(&mut self, _: tonic::Request<X509SvidRequest>) -> Self::Future {
        std::future::ready(if self.issued.load(Ordering::SeqCst) {
            let first = stream::once(std::future::ready(Ok(self.response.clone())));
            Ok(tonic::Response::new(
                first.chain(stream::pending()).boxed() as Responses
            ))
        } else {
            Err(tonic::Status::permission_denied("no identity issued"))
        })
    }
}

/// The one service of the stand-in agent.
#[derive(Clone)]
struct StandInAgent {
    issued: Arc<AtomicBool>,
    response: X509SvidResponse,
}

impl tonic::server::NamedService for StandInAgent {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

impl Service<http::Request<tonic::body::Body>> for StandInAgent {
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let fetch = FetchX509Svid {
            issued: self.issued.clone(),
            response: self.response.clone(),
        };
        Box::pin(async move {
            if request.uri().path() != "/SpiffeWorkloadAPI/FetchX509SVID" {
                return Ok(tonic::Status::unimplemented("not in the stand-in").into_http());
            }
            let codec = tonic_prost::ProstCodec::<X509SvidResponse, X509SvidRequest>::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(fetch, request)
                .await)
        })
    }
}

/// A root, and a leaf for [`SPIFFE_ID`] under it, as the Workload API carries them.
fn svid_response() -> X509SvidResponse {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a ca key");
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "stand-in agent test CA");
    ca.distinguished_name = dn;
    let ca_cert = ca.self_signed(&ca_key).expect("a ca cert");
    let issuer = Issuer::new(ca, ca_key);

    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a leaf key");
    let mut leaf = CertificateParams::default();
    leaf.subject_alt_names = vec![SanType::URI(SPIFFE_ID.try_into().expect("an IA5 string"))];
    leaf.is_ca = IsCa::ExplicitNoCa;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let leaf_cert = leaf.signed_by(&key, &issuer).expect("a leaf cert");
    X509SvidResponse {
        svids: vec![X509Svid {
            spiffe_id: SPIFFE_ID.to_owned(),
            chain: leaf_cert.der().to_vec(),
            key: key.serialize_der(),
            bundle: ca_cert.der().to_vec(),
            hint: String::new(),
        }],
    }
}

/// The path of [`SPIFFE_ID`], for a source asked for that one ID.
const SPIFFE_PATH: &str = "/banlieue/claim/00000000-0000-4000-8000-000000000001";

/// How long after the agent starts to hold the identity the source has it: the agent holds it
/// back for `held_back` first. `as_path` asks for one SPIFFE ID, as `connect_as` does.
async fn seconds_from_issue_to_source(held_back: Duration, as_path: Option<&str>) -> Duration {
    let dir = mediatore_testkit::tempfile::tempdir().expect("a private directory");
    let socket = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind");
    let issued = Arc::new(AtomicBool::new(false));
    let agent = StandInAgent {
        issued: issued.clone(),
        response: svid_response(),
    };
    let server = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(agent)
            .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener))
            .await
    });

    let at = endpoint(&socket.to_string_lossy());
    let path = as_path.map(str::to_owned);
    let connecting = tokio::spawn(async move {
        let wait = Duration::from_secs(60);
        match path {
            Some(path) => WorkloadApiSource::connect_as(&at, &path, wait).await,
            None => WorkloadApiSource::connect(&at, wait).await,
        }
    });
    tokio::time::sleep(held_back).await;
    assert!(!connecting.is_finished(), "no identity yet, no source");
    issued.store(true, Ordering::SeqCst);
    let flipped = Instant::now();
    let source = tokio::time::timeout(Duration::from_secs(30), connecting)
        .await
        .expect("the source comes once the agent holds the identity")
        .expect("the connect task")
        .expect("a source");
    let took = flipped.elapsed();
    assert_eq!(
        source.current().expect("an SVID").spiffe_id.to_string(),
        SPIFFE_ID
    );
    server.abort();
    took
}

/// The source takes the identity within about a second of the agent holding it, not after a
/// backoff that has grown to several. The agent holds it back for 2.5 s: past the first
/// attempts of any backoff, so a doubling one is by then asleep for seconds.
#[tokio::test]
async fn a_source_takes_an_identity_within_a_second_of_the_agent_holding_it() {
    let took = seconds_from_issue_to_source(Duration::from_millis(2500), None).await;
    eprintln!("connect: the source had the identity {took:?} after the agent held it");
    assert!(
        took < Duration::from_millis(1500),
        "{took:?} after the agent held the identity: the retry backed off too far"
    );
}

/// The same for a source that asks for one SPIFFE ID.
#[tokio::test]
async fn a_source_asked_for_one_id_takes_it_within_a_second_of_the_agent_holding_it() {
    let took = seconds_from_issue_to_source(Duration::from_millis(2500), Some(SPIFFE_PATH)).await;
    eprintln!("connect_as: the source had the identity {took:?} after the agent held it");
    assert!(
        took < Duration::from_millis(1500),
        "{took:?} after the agent held the identity: the retry backed off too far"
    );
}
