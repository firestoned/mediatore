// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! A test CA that mints SPIFFE-shaped X.509 SVIDs, and an in-memory material source, so
//! the e2e suite drives the real mTLS verifiers with no SPIRE (ADR-0007 decision 8).
//!
//! The SVIDs have the shape SPIRE issues: not a CA, `digitalSignature` and `keyAgreement`,
//! `serverAuth` and `clientAuth`, one URI SAN. Everything is generated per process and
//! never written anywhere.
//!
//! Every certificate helper here takes its signature algorithm (roadmap 19 phase 2). A suite
//! runs under each trust-domain algorithm with [`each_trust_domain!`](crate::each_trust_domain):
//! inside [`under`], [`TestCa::new`] mints with the scope's algorithm, so a test written
//! against `TestCa::new` runs once with P-256 and once with ML-DSA-65 unchanged.

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use futures::future::BoxFuture;
use mediatore_tls::{Material, MaterialSource, SpiffeId, TlsError};
use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SignatureAlgorithm,
};
use rustls::RootCertStore;
use rustls::pki_types::PrivateKeyDer;
use time::{Duration, OffsetDateTime};

/// ECDSA P-256 with SHA-256: SPIRE's default, and [`TestCa::new`]'s outside [`under`].
pub static P256: &SignatureAlgorithm = &rcgen::PKCS_ECDSA_P256_SHA256;

/// ML-DSA-65 (FIPS 204): the post-quantum trust domain each suite also runs under.
pub static ML_DSA_65: &SignatureAlgorithm = &rcgen::PKCS_ML_DSA_65;

/// The algorithm a scope set with [`under`] gives [`TestCa::new`], and how many CAs it minted.
struct Ambient {
    alg: &'static SignatureAlgorithm,
    minted: Arc<AtomicUsize>,
}

tokio::task_local! {
    static AMBIENT: Ambient;
}

/// Run `test` with `alg` as the algorithm of every [`TestCa::new`] it calls (the CA's key and
/// every SVID it signs). What [`each_trust_domain!`](crate::each_trust_domain) wraps each run in.
///
/// The scope is the test's own task: a CA built in a task it spawns is P-256 as before.
///
/// # Panics
/// When `test` built no [`TestCa::new`] under the scope: a run that never met the algorithm
/// would report a success it did not earn (`rules/testing.md` rule 3).
pub async fn under<F: Future>(alg: &'static SignatureAlgorithm, test: F) -> F::Output {
    let minted = Arc::new(AtomicUsize::new(0));
    let out = AMBIENT
        .scope(
            Ambient {
                alg,
                minted: minted.clone(),
            },
            test,
        )
        .await;
    assert!(
        minted.load(Ordering::SeqCst) > 0,
        "the test built no TestCa::new under its trust-domain algorithm, so this run proves nothing"
    );
    out
}

/// Twin a test across the trust-domain algorithms: `each_trust_domain!(name);` above a plain
/// `async fn name()` gives `name::p256` and `name::ml_dsa_65`, each running the body under
/// [`svid::under`](crate::svid::under). Arguments after the name go to `#[tokio::test(...)]`.
///
/// ```ignore
/// mediatore_testkit::each_trust_domain!(full_loop_over_mtls);
/// async fn full_loop_over_mtls() {
///     let ca = TestCa::new("sandbox.test"); // P-256, then ML-DSA-65
/// }
/// ```
#[macro_export]
macro_rules! each_trust_domain {
    ($name:ident $(, $($runtime:tt)*)?) => {
        mod $name {
            #[::tokio::test $( ( $($runtime)* ) )?]
            async fn p256() {
                $crate::svid::under($crate::svid::P256, super::$name()).await;
            }

            #[::tokio::test $( ( $($runtime)* ) )?]
            async fn ml_dsa_65() {
                $crate::svid::under($crate::svid::ML_DSA_65, super::$name()).await;
            }
        }
    };
}

/// A trust domain's root CA for tests.
pub struct TestCa {
    trust_domain: String,
    issuer: Issuer<'static, KeyPair>,
    roots: Arc<RootCertStore>,
    alg: &'static SignatureAlgorithm,
}

impl TestCa {
    /// A fresh self-signed root for `trust_domain`: ECDSA P-256 like SPIRE's default, or the
    /// algorithm of the [`under`] scope the test runs in.
    pub fn new(trust_domain: &str) -> Self {
        let alg = AMBIENT
            .try_with(|a| {
                a.minted.fetch_add(1, Ordering::SeqCst);
                a.alg
            })
            .unwrap_or(P256);
        Self::with_algorithm(trust_domain, alg)
    }

    /// A fresh self-signed root for `trust_domain` whose key, and every SVID key, uses
    /// `alg` (for example `rcgen::PKCS_ML_DSA_65`).
    ///
    /// # Panics
    /// On key generation or signing failure, which is a broken test environment.
    pub fn with_algorithm(trust_domain: &str, alg: &'static SignatureAlgorithm) -> Self {
        mediatore_proto::tls::ensure_provider();
        let key = KeyPair::generate_for(alg).expect("ca key");
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "mediatore-testkit");
        dn.push(DnType::CommonName, format!("{trust_domain} test CA"));
        params.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        params.not_after = now + Duration::days(1);
        let cert = params.self_signed(&key).expect("ca cert");
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("root");
        Self {
            trust_domain: trust_domain.to_owned(),
            issuer: Issuer::new(params, key),
            roots: Arc::new(roots),
            alg,
        }
    }

    /// The algorithm of this CA's key and of every SVID it signs.
    pub fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }

    /// The trust domain this CA signs for.
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// The bundle: this root alone.
    pub fn roots(&self) -> Arc<RootCertStore> {
        self.roots.clone()
    }

    /// An SVID for `spiffe_id`, valid for the next hour.
    pub fn svid(&self, spiffe_id: &str) -> Material {
        let now = OffsetDateTime::now_utc();
        self.svid_valid_between(
            spiffe_id,
            now - Duration::minutes(1),
            now + Duration::hours(1),
        )
    }

    /// An SVID for `spiffe_id` that stops being valid `lifetime` from now (whole seconds,
    /// as a certificate's `notAfter` is), to see what a listener does with a connection
    /// whose peer certificate expires under it.
    ///
    /// # Panics
    /// If `lifetime` does not fit a certificate's validity, or as [`Self::svid`].
    pub fn svid_valid_for(&self, spiffe_id: &str, lifetime: std::time::Duration) -> Material {
        let now = OffsetDateTime::now_utc();
        let lifetime = Duration::try_from(lifetime).expect("a lifetime a certificate can carry");
        self.svid_valid_between(spiffe_id, now - Duration::minutes(1), now + lifetime)
    }

    /// The SVID of a gateway's two listeners, `spiffe://<td>/gateway` (ADR-0028 decision 2):
    /// the name a sandbox's forwarder verifies. Since ADR-0053 it is no peer of the broker,
    /// and a test that wants the broker to answer a gateway asks as
    /// [`Self::gateway_authorizer_svid`]; the kit hands out the two names separately so no
    /// test can pass on a gateway identity looser than the real pair.
    pub fn gateway_listener_svid(&self) -> Material {
        self.svid(&format!("spiffe://{}/gateway", self.trust_domain))
    }

    /// The SVID of the authorizer of the gateway `gateway-02`,
    /// `spiffe://<td>/gateway/authorizer/gateway-02` (ADR-0053 decision 1, ADR-0103 decision
    /// 1): a gateway identity the broker's sandbox listener and its gateway routes accept, and
    /// one no forwarder accepts as a gateway. The shared `spiffe://<td>/gateway/authorizer` is
    /// [`Self::svid`] of that name, accepted only under the broker's transition switch.
    pub fn gateway_authorizer_svid(&self) -> Material {
        self.svid(&format!(
            "spiffe://{}/gateway/authorizer/gateway-02",
            self.trust_domain
        ))
    }

    /// An SVID for `spiffe_id` whose validity ended an hour ago.
    pub fn expired_svid(&self, spiffe_id: &str) -> Material {
        let now = OffsetDateTime::now_utc();
        self.svid_valid_between(
            spiffe_id,
            now - Duration::hours(2),
            now - Duration::hours(1),
        )
    }

    /// A certificate signed by this CA that carries `spiffe_id` but is flagged as a CA
    /// with `keyCertSign`: a valid chain, the wrong shape. The verifiers must refuse it.
    ///
    /// # Panics
    /// If `spiffe_id` is not a SPIFFE ID, or on signing failure.
    pub fn ca_shaped_svid(&self, spiffe_id: &str) -> Material {
        let now = OffsetDateTime::now_utc();
        let mut m = self.svid_valid_between(
            spiffe_id,
            now - Duration::minutes(1),
            now + Duration::hours(1),
        );
        let id = SpiffeId::new(spiffe_id).expect("a SPIFFE ID");
        let key = KeyPair::generate_for(self.alg).expect("key");
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(spiffe_id).expect("ia5 uri"),
        )];
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.not_before = now - Duration::minutes(1);
        params.not_after = now + Duration::hours(1);
        let cert = params.signed_by(&key, &self.issuer).expect("cert");
        m.spiffe_id = id;
        m.chain = vec![cert.der().clone()];
        m.key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        m
    }

    /// An SVID for `spiffe_id` with an explicit validity window.
    ///
    /// # Panics
    /// If `spiffe_id` is not a SPIFFE ID, or on signing failure.
    pub fn svid_valid_between(
        &self,
        spiffe_id: &str,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Material {
        let id = SpiffeId::new(spiffe_id).expect("a SPIFFE ID");
        let key = KeyPair::generate_for(self.alg).expect("svid key");
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(spiffe_id).expect("ia5 uri"),
        )];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyAgreement,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::OrganizationName, "mediatore-testkit");
        params.distinguished_name = dn;
        params.not_before = not_before;
        params.not_after = not_after;
        let cert = params.signed_by(&key, &self.issuer).expect("svid");
        Material {
            spiffe_id: id,
            chain: vec![cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            roots: self.roots.clone(),
        }
    }
}

impl std::fmt::Debug for TestCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestCa")
            .field("trust_domain", &self.trust_domain)
            .finish_non_exhaustive()
    }
}

/// Material held in memory and swapped on demand, to test rotation.
#[derive(Debug)]
pub struct MemoryMaterial {
    current: RwLock<Arc<Material>>,
    notify: tokio::sync::Notify,
}

impl MemoryMaterial {
    /// Start with `material`.
    pub fn new(material: Material) -> Arc<Self> {
        Arc::new(Self {
            current: RwLock::new(Arc::new(material)),
            notify: tokio::sync::Notify::new(),
        })
    }

    /// Replace the material and wake whoever waits on [`MaterialSource::changed`].
    ///
    /// # Panics
    /// If the lock is poisoned.
    pub fn rotate(&self, material: Material) {
        *self.current.write().expect("material lock") = Arc::new(material);
        self.notify.notify_one();
    }
}

impl MaterialSource for MemoryMaterial {
    fn current(&self) -> Result<Arc<Material>, TlsError> {
        Ok(self.current.read().expect("material lock").clone())
    }

    fn changed(&self) -> BoxFuture<'_, Result<(), TlsError>> {
        Box::pin(async {
            self.notify.notified().await;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18), DER-encoded.
    const ML_DSA_65_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];
    /// `id-ecPublicKey` (1.2.840.10045.2.1), DER-encoded.
    const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

    /// The SVID's certificate and its private key both name `oid`.
    fn leaf_is(m: &Material, oid: &[u8]) -> bool {
        let has = |der: &[u8]| der.windows(oid.len()).any(|w| w == oid);
        has(&m.chain[0]) && has(m.key.secret_der())
    }

    #[test]
    fn new_outside_a_scope_is_p256() {
        let ca = TestCa::new("sandbox.test");
        assert_eq!(ca.algorithm(), P256);
        assert!(leaf_is(
            &ca.svid("spiffe://sandbox.test/a"),
            EC_PUBLIC_KEY_OID
        ));
    }

    #[tokio::test]
    async fn new_under_a_scope_takes_its_algorithm_for_the_ca_and_every_svid() {
        under(ML_DSA_65, async {
            let ca = TestCa::new("sandbox.test");
            assert_eq!(ca.algorithm(), ML_DSA_65);
            assert!(leaf_is(&ca.svid("spiffe://sandbox.test/a"), ML_DSA_65_OID));
            let shaped = ca.ca_shaped_svid("spiffe://sandbox.test/b");
            assert!(leaf_is(&shaped, ML_DSA_65_OID));
        })
        .await;
    }

    #[tokio::test]
    #[should_panic(expected = "proves nothing")]
    async fn a_scope_that_built_no_ca_fails() {
        under(ML_DSA_65, async {
            let _explicit = TestCa::with_algorithm("sandbox.test", P256);
        })
        .await;
    }
}
