// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! Where SVIDs and bundles come from.

use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use spiffe::x509_source::SvidPicker;
use spiffe::{SpiffeId, TrustDomain, X509Source, X509Svid};

use crate::TlsError;

/// One identity's TLS material: its SVID chain and key, and the trust-domain bundle it
/// verifies peers against. The key exists only here, in memory.
pub struct Material {
    /// The SVID's SPIFFE ID (the leaf's URI SAN).
    pub spiffe_id: SpiffeId,
    /// Leaf first, then intermediates, DER.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's private key, PKCS#8 DER.
    pub key: PrivateKeyDer<'static>,
    /// The local trust domain's X.509 authorities.
    pub roots: Arc<RootCertStore>,
}

impl Material {
    /// The trust domain of the SVID.
    pub fn trust_domain(&self) -> &TrustDomain {
        self.spiffe_id.trust_domain()
    }
}

impl std::fmt::Debug for Material {
    /// Never the key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material")
            .field("spiffe_id", &self.spiffe_id.to_string())
            .field("chain_len", &self.chain.len())
            .field("roots", &self.roots.len())
            .finish_non_exhaustive()
    }
}

/// A live supply of [`Material`].
pub trait MaterialSource: Send + Sync + 'static {
    /// The current material. An error means no usable SVID right now (fail closed).
    fn current(&self) -> Result<Arc<Material>, TlsError>;

    /// Resolves once the material has changed since this call (rotation). An error means
    /// the source stopped delivering updates for good.
    fn changed(&self) -> BoxFuture<'_, Result<(), TlsError>>;
}

/// A Workload API endpoint from either a bare socket path (`/run/spire/agent.sock`) or an
/// already-formed endpoint (`unix:///run/spire/agent.sock`, `tcp://127.0.0.1:8081`).
pub fn endpoint(socket: &str) -> String {
    if socket.contains("://") {
        socket.to_owned()
    } else {
        format!("unix://{socket}")
    }
}

/// How soon a source asks the agent again after a failed attempt: the first retry after
/// [`RETRY_MIN`], then, at the longest, every [`RETRY_MAX`].
///
/// A claim's proxy starts before the agent has synced the claim's entry, and until it has
/// the agent answers "no identity issued". The `spiffe` crate's backoff for that answer
/// starts at one second and doubles to ten, so an SVID that appears just after an attempt
/// could wait seconds for the next. The cap is honoured and the minimum is not below one
/// second for that answer, so a one second cap makes the retry about flat at one second: a
/// source has the identity within about a second of the agent holding it, whatever it waited
/// before. The cost is one call a second to the agent's local socket while no identity is
/// there, which is a local call and ends with the first SVID.
const RETRY_MIN: Duration = Duration::from_millis(200);
/// See [`RETRY_MIN`].
const RETRY_MAX: Duration = Duration::from_secs(1);

/// The Workload API as a source: the `spiffe` crate's `X509Source`, which keeps the SVID
/// and its key in memory and re-fetches on rotation (ADR-0007 decision 1).
pub struct WorkloadApiSource {
    source: X509Source,
    /// Which paths this source serves, when it was asked for some ([`Self::connect_as`],
    /// [`Self::connect_ranked`]); `None` takes the agent's default SVID.
    required: Option<PathRank>,
}

/// How a source ranks the path of each SVID the agent hands it: `Some(rank)` for a path it
/// may serve, the lowest rank preferred, `None` for a path it never serves.
pub type PathRank = Arc<dyn Fn(&str) -> Option<u8> + Send + Sync>;

/// Selects the SVID whose path ranks lowest under a [`PathRank`]; none when no path ranks,
/// and none when two SVIDs share the lowest rank: two identities the source could serve
/// equally are ambiguous, and the source fails closed rather than choose.
struct Ranked(PathRank);

impl SvidPicker for Ranked {
    fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
        let ranks: Vec<Option<u8>> = svids
            .iter()
            .map(|svid| (self.0)(svid.spiffe_id().path()))
            .collect();
        let best = ranks.iter().flatten().min()?;
        let mut at = ranks
            .iter()
            .enumerate()
            .filter(|(_, r)| r.as_ref() == Some(best));
        let first = at.next().map(|(i, _)| i);
        at.next().is_none().then_some(first).flatten()
    }
}

/// Selects the SVID whose SPIFFE ID has exactly the path asked for, among however many the
/// agent hands this workload (a user with two entries is handed two, ADR-0053 decision 2).
/// The trust domain is the agent's own: a role learns it from its SVID, so the ID asked
/// for is `spiffe://<the agent's trust domain><path>`, whole, never a prefix of it.
/// None with that path selects nothing: the `spiffe` crate never falls back to another SVID.
struct ExactPath(String);

impl SvidPicker for ExactPath {
    fn pick_svid(&self, svids: &[Arc<X509Svid>]) -> Option<usize> {
        svids
            .iter()
            .position(|svid| svid.spiffe_id().path() == self.0)
    }
}

impl WorkloadApiSource {
    /// Connect to the agent at `endpoint` (`unix:///run/spire/sockets/spire-agent.sock`) and
    /// wait for the first SVID, at most `wait`. The `spiffe` crate retries a socket that is
    /// absent and waits on one that never answers, both without end; a role that cannot
    /// get its identity has to fail closed, not hang, so the wait is bounded here.
    pub async fn connect(endpoint: &str, wait: Duration) -> Result<Self, TlsError> {
        let build = X509Source::builder()
            .endpoint(endpoint)
            .reconnect_backoff(RETRY_MIN, RETRY_MAX)
            .build();
        let source = tokio::time::timeout(wait, build)
            .await
            .map_err(|_elapsed| {
                TlsError::WorkloadApi(format!(
                    "no SVID from {endpoint} within {}s",
                    wait.as_secs_f32()
                ))
            })?
            .map_err(|e| TlsError::WorkloadApi(e.to_string()))?;
        Ok(Self {
            source,
            required: None,
        })
    }

    /// [`Self::connect`] for one stated SPIFFE ID (ADR-0053 decision 2), given as its path
    /// (`/gateway/authorizer`): the SVID whose ID is exactly `spiffe://<trust domain><path>`
    /// is selected among those the agent hands this workload, at the first answer and at
    /// every rotation, and the agent's default is never taken. No SVID of that ID within
    /// `wait` is an error, whatever other SVIDs the agent offered: a role that must act
    /// under one name does not start under another.
    pub async fn connect_as(endpoint: &str, path: &str, wait: Duration) -> Result<Self, TlsError> {
        let build = X509Source::builder()
            .endpoint(endpoint)
            .reconnect_backoff(RETRY_MIN, RETRY_MAX)
            .picker(ExactPath(path.to_owned()))
            .build();
        let source = tokio::time::timeout(wait, build)
            .await
            .map_err(|_elapsed| {
                TlsError::WorkloadApi(format!(
                    "no SVID with the path {path} from {endpoint} within {}s",
                    wait.as_secs_f32()
                ))
            })?
            .map_err(|e| TlsError::WorkloadApi(e.to_string()))?;
        let exact = path.to_owned();
        Ok(Self {
            source,
            required: Some(Arc::new(move |p: &str| (p == exact).then_some(0))),
        })
    }

    /// Connect to the agent at `endpoint` and wait, at most `wait`, for an SVID whose path
    /// `rank` accepts; of several, the one it ranks lowest, and none when two share that rank
    /// ([`PathRank`]). `what` names the identities asked for in the error. Every SVID the
    /// source hands out afterwards, at each rotation, is checked against `rank` again.
    pub async fn connect_ranked(
        endpoint: &str,
        what: &str,
        rank: PathRank,
        wait: Duration,
    ) -> Result<Self, TlsError> {
        let build = X509Source::builder()
            .endpoint(endpoint)
            .reconnect_backoff(RETRY_MIN, RETRY_MAX)
            .picker(Ranked(rank.clone()))
            .build();
        let source = tokio::time::timeout(wait, build)
            .await
            .map_err(|_elapsed| {
                TlsError::WorkloadApi(format!(
                    "no single SVID of {what} from {endpoint} within {}s",
                    wait.as_secs_f32()
                ))
            })?
            .map_err(|e| TlsError::WorkloadApi(e.to_string()))?;
        Ok(Self {
            source,
            required: Some(rank),
        })
    }

    /// Stop the background stream, waiting at most the source's shutdown timeout (30 s, the
    /// spiffe default) before the stream task is aborted.
    ///
    /// # Errors
    ///
    /// [`TlsError::WorkloadApi`] when the stream did not stop within that timeout (it is
    /// aborted and has finished by the time this returns).
    pub async fn shutdown(&self) -> Result<(), TlsError> {
        self.source
            .shutdown()
            .await
            .map_err(|e| TlsError::WorkloadApi(e.to_string()))
    }
}

impl MaterialSource for WorkloadApiSource {
    fn current(&self) -> Result<Arc<Material>, TlsError> {
        let svid = self
            .source
            .svid()
            .map_err(|e| TlsError::Material(e.to_string()))?;
        let bundles = self
            .source
            .bundle_set()
            .map_err(|e| TlsError::Material(e.to_string()))?;
        // The picker already selected by ID; checked again here so that nothing this source
        // hands out can carry another name, whatever the stream delivered.
        if let Some(required) = &self.required
            && required(svid.spiffe_id().path()).is_none()
        {
            return Err(TlsError::Material(format!(
                "the selected SVID is {}, whose path this source does not serve",
                svid.spiffe_id()
            )));
        }
        let td = svid.spiffe_id().trust_domain();
        let bundle = bundles
            .get(td)
            .ok_or_else(|| TlsError::Material(format!("no X.509 bundle for trust domain {td}")))?;
        let mut roots = RootCertStore::empty();
        for ca in bundle.authorities() {
            roots
                .add(CertificateDer::from(ca.as_bytes().to_vec()))
                .map_err(|e| TlsError::Material(format!("bundle authority: {e}")))?;
        }
        let chain = svid
            .cert_chain()
            .iter()
            .map(|c| CertificateDer::from(c.as_bytes().to_vec()))
            .collect();
        let key = PrivateKeyDer::Pkcs8(svid.private_key().as_bytes().to_vec().into());
        Ok(Arc::new(Material {
            spiffe_id: svid.spiffe_id().clone(),
            chain,
            key,
            roots: Arc::new(roots),
        }))
    }

    fn changed(&self) -> BoxFuture<'_, Result<(), TlsError>> {
        let mut updates = self.source.updated();
        Box::pin(async move {
            updates
                .changed()
                .await
                .map(|_generation| ())
                .map_err(|e| TlsError::WorkloadApi(e.to_string()))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use std::sync::Arc;

    use spiffe::x509_source::SvidPicker as _;
    use spiffe::{SpiffeId, X509Svid};

    use super::{ExactPath, PathRank, Ranked, WorkloadApiSource};
    use crate::TlsError;

    /// An SVID as the Workload API would hand it: a leaf with one URI SAN and
    /// `digitalSignature`, self-signed here since the picker reads the ID alone.
    fn svid(spiffe_id: &str) -> Arc<X509Svid> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(
            spiffe_id.try_into().expect("an IA5 string"),
        )];
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let cert = params.self_signed(&key).expect("a certificate");
        Arc::new(
            X509Svid::parse_from_der(cert.der().as_ref(), &key.serialize_der()).expect("an SVID"),
        )
    }

    #[test]
    fn a_source_asked_for_one_id_returns_that_svid_among_several_and_fails_without_it() {
        // ADR-0053 decision 2. A user that holds two entries is handed two SVIDs; the
        // source's selection is by ID, exact, wherever the SVID sits in the answer, and it
        // selects nothing (which the `spiffe` crate never turns into a fallback) when the
        // ID is not among them.
        const GATEWAY: &str = "spiffe://sandbox.test/gateway";
        const AUTHORIZER: &str = "spiffe://sandbox.test/gateway/authorizer";
        let asked = SpiffeId::new(AUTHORIZER).expect("a SPIFFE ID");
        let picker = ExactPath(asked.path().to_owned());
        let listener = svid(GATEWAY);
        let authorizer = svid(AUTHORIZER);
        assert_eq!(
            picker.pick_svid(&[listener.clone(), authorizer.clone()]),
            Some(1),
            "the default (first) SVID is not taken"
        );
        assert_eq!(
            picker.pick_svid(&[authorizer.clone(), listener.clone()]),
            Some(0)
        );
        assert_eq!(picker.pick_svid(&[authorizer]), Some(0));
        let near = [
            listener,
            svid("spiffe://sandbox.test/gateway/authorizer/extra"),
            svid("spiffe://sandbox.test/gateway/authorizerx"),
            svid("spiffe://sandbox.test/authorizer"),
            svid("spiffe://sandbox.test/banlieue/node/gateway/authorizer"),
        ];
        assert_eq!(
            picker.pick_svid(&near),
            None,
            "no SVID of that ID, no selection"
        );
        assert_eq!(picker.pick_svid(&[]), None);
    }

    #[test]
    fn a_ranked_source_takes_the_lowest_rank_and_nothing_when_two_share_it() {
        // ADR-0103 decision 2: a gateway's authorizer prefers its own ID, takes the shared one
        // only when it has none, and refuses two of its own as ambiguous.
        let rank: PathRank = Arc::new(|p: &str| {
            if p == "/gateway/authorizer" {
                Some(1)
            } else {
                p.strip_prefix("/gateway/authorizer/")
                    .filter(|l| !l.is_empty() && !l.contains('/'))
                    .map(|_| 0)
            }
        });
        let picker = Ranked(rank);
        let shared = svid("spiffe://sandbox.test/gateway/authorizer");
        let own = svid("spiffe://sandbox.test/gateway/authorizer/gateway-01");
        let other = svid("spiffe://sandbox.test/gateway/authorizer/gateway-02");
        let listener = svid("spiffe://sandbox.test/gateway");
        assert_eq!(
            picker.pick_svid(&[listener.clone(), shared.clone(), own.clone()]),
            Some(2)
        );
        assert_eq!(picker.pick_svid(&[own.clone(), shared.clone()]), Some(0));
        assert_eq!(
            picker.pick_svid(&[listener.clone(), shared.clone()]),
            Some(1)
        );
        assert_eq!(
            picker.pick_svid(&[own, other, shared]),
            None,
            "two of the best rank"
        );
        assert_eq!(picker.pick_svid(&[listener]), None);
        assert_eq!(picker.pick_svid(&[]), None);
    }

    #[tokio::test]
    async fn a_source_asked_for_one_id_fails_the_connect_within_the_wait_and_names_the_id() {
        let (_dir, path) = socket_dir();
        let started = Instant::now();
        let err = WorkloadApiSource::connect_as(
            &crate::endpoint(&path.to_string_lossy()),
            "/gateway/authorizer",
            Duration::from_millis(300),
        )
        .await
        .err()
        .expect("no agent, no source");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(matches!(err, TlsError::WorkloadApi(_)), "{err}");
    }

    /// A private directory of this test's own (mode 0700, a random name, gone on drop) and
    /// the socket path inside it: never a predictable name in the shared temp directory.
    fn socket_dir() -> (mediatore_testkit::tempfile::TempDir, std::path::PathBuf) {
        let dir = mediatore_testkit::tempfile::tempdir().expect("a private directory");
        let path = dir.path().join("agent.sock");
        (dir, path)
    }

    #[tokio::test]
    async fn a_workload_api_that_never_answers_fails_the_connect_within_the_wait() {
        let (_dir, path) = socket_dir();
        // Bound, never accepted: a connect succeeds and the first SVID never comes.
        let _listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let started = Instant::now();
        let err = WorkloadApiSource::connect(
            &crate::endpoint(&path.to_string_lossy()),
            Duration::from_millis(300),
        )
        .await
        .err()
        .expect("no SVID, no source");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(
            matches!(&err, TlsError::WorkloadApi(m) if m.contains("within")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_workload_api_socket_that_does_not_exist_fails_the_connect_within_the_wait() {
        let (_dir, path) = socket_dir();
        let started = Instant::now();
        let err = WorkloadApiSource::connect(
            &crate::endpoint(&path.to_string_lossy()),
            Duration::from_millis(300),
        )
        .await
        .err()
        .expect("no socket, no source");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(matches!(err, TlsError::WorkloadApi(_)), "{err}");
    }
}
