// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The node CA of the `x509pop` attestation path (ADR-0104), for fixtures: the certificate the
//! SPIRE server's bundle holds, and the leaves `OpenBao` issues to guests on a provider's
//! request, each carrying the provider's `x509pop://<td>/provider/<name>` URI SAN. Stands in
//! for `OpenBao`'s PKI mount.

use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, SignatureAlgorithm,
};

use crate::pem::armour;

/// The trust domain of the leaves [`NodeCa::leaf_pem`] makes.
pub const TRUST_DOMAIN: &str = "sandbox.test";

/// A throwaway node CA and its key.
pub struct NodeCa {
    params: CertificateParams,
    key: KeyPair,
    pem: String,
    alg: &'static SignatureAlgorithm,
}

fn named(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    p.distinguished_name = dn;
    p
}

impl NodeCa {
    /// A node CA as the bundle check needs it: common name `cn`, `cA` true, a path length of
    /// zero.
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, which no test should see.
    #[must_use]
    pub fn new(cn: &str) -> Self {
        Self::with_constraints(cn, IsCa::Ca(BasicConstraints::Constrained(0)))
    }

    /// A self-signed certificate named `cn` with the given `basicConstraints`: the shapes a
    /// node CA must *not* have (a CA that may sign further CAs, a certificate that is none).
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, which no test should see.
    #[must_use]
    pub fn with_constraints(cn: &str, is_ca: IsCa) -> Self {
        Self::with_constraints_and_algorithm(cn, is_ca, crate::svid::P256)
    }

    /// As [`Self::new`], the CA's key and every leaf key on `alg` (for example
    /// [`crate::svid::ML_DSA_65`]).
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, which no test should see.
    #[must_use]
    pub fn with_algorithm(cn: &str, alg: &'static SignatureAlgorithm) -> Self {
        Self::with_constraints_and_algorithm(cn, IsCa::Ca(BasicConstraints::Constrained(0)), alg)
    }

    /// As [`Self::with_constraints`], on `alg`.
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, which no test should see.
    #[must_use]
    pub fn with_constraints_and_algorithm(
        cn: &str,
        is_ca: IsCa,
        alg: &'static SignatureAlgorithm,
    ) -> Self {
        mediatore_proto::tls::ensure_provider();
        let key = KeyPair::generate_for(alg).expect("a node CA key");
        let mut params = named(cn);
        params.is_ca = is_ca;
        let cert = params.self_signed(&key).expect("a self-signed node CA");
        let pem = armour("CERTIFICATE", cert.der());
        Self {
            params,
            key,
            pem,
            alg,
        }
    }

    /// The CA certificate, as PEM: what the SPIRE server's `x509pop` bundle holds.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// A leaf for a guest as `OpenBao` issues it on `provider`'s request (ADR-0104 decision 3):
    /// subject common name `subject_cn`, one URI SAN
    /// `x509pop://`[`TRUST_DOMAIN`]`/provider/<provider>`, `CA:FALSE`, `digitalSignature`,
    /// signed by this CA. As PEM. The guest's key is generated and dropped: a fixture for what
    /// reads the certificate, not for an agent that must prove possession.
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, which no test should see.
    #[must_use]
    pub fn leaf_pem(&self, provider: &str, subject_cn: &str) -> String {
        let san = mediatore_proto::x509pop::provider_san(TRUST_DOMAIN, provider);
        self.leaf_pem_with_uris(subject_cn, &[&san])
    }

    /// As [`Self::leaf_pem`], with exactly the URI SANs `uris` (none, several, other shapes):
    /// the leaves a reader must refuse.
    ///
    /// # Panics
    /// If rcgen cannot generate a key or sign, or a URI is not IA5, which no test should see.
    #[must_use]
    pub fn leaf_pem_with_uris(&self, subject_cn: &str, uris: &[&str]) -> String {
        let guest = KeyPair::generate_for(self.alg).expect("a guest key");
        let mut leaf = named(subject_cn);
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI(Ia5String::try_from(*u).expect("an IA5 URI")))
            .collect();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = leaf.signed_by(&guest, &issuer).expect("a signed leaf");
        armour("CERTIFICATE", cert.der())
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    use super::*;

    /// `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18), DER-encoded.
    const ML_DSA_65_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ];
    /// `ecdsa-with-SHA256` (1.2.840.10045.4.3.2), DER-encoded.
    const ECDSA_SHA256_OID: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

    fn carries(pem: &str, oid: &[u8]) -> bool {
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).expect("pem");
        der.windows(oid.len()).any(|w| w == oid)
    }

    #[test]
    fn the_node_ca_and_its_leaves_take_the_algorithm() {
        let p256 = NodeCa::new("host");
        assert!(carries(p256.pem(), ECDSA_SHA256_OID));
        assert!(carries(&p256.leaf_pem("host-a", "guest"), ECDSA_SHA256_OID));

        let ml_dsa = NodeCa::with_algorithm("host", crate::svid::ML_DSA_65);
        assert!(carries(ml_dsa.pem(), ML_DSA_65_OID));
        assert!(!carries(ml_dsa.pem(), ECDSA_SHA256_OID));
        assert!(carries(&ml_dsa.leaf_pem("host-a", "guest"), ML_DSA_65_OID));
    }
}
