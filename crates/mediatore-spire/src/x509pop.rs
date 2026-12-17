// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The x509pop node attestation path for a guest with no vTPM (ADR-0049), its leaf signed by
//! `OpenBao` on its provider's request (ADR-0104), as pure functions.

use mediatore_proto::x509pop::single_common_name;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::ext::pkix::BasicConstraints;

use crate::kube::ClusterStaticEntrySpec;
use crate::{
    GUEST_AGENT_PATH, Naming, SpireError, node_entry_name, validate_ek_hash, validate_node_key,
};

/// Longest common name accepted (X.509 `ub-common-name`).
pub use mediatore_proto::x509pop::MAX_COMMON_NAME_LEN;

/// How a node's agent attests, chosen explicitly by the caller, never guessed from which
/// data happens to be present (ADR-0049).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeAttestation {
    /// A guest with a vTPM: the tpm attestor, agent ID from the EK hash (ADR-0018).
    Tpm {
        /// Hex SHA-256 of the EK public key.
        ek_hash: String,
    },
    /// A guest without one: the x509pop attestor, agent ID from the provider its leaf names
    /// and the guest's common name (ADR-0104 decision 2).
    X509pop {
        /// The provider's name, as `OpenBao` put it in the leaf's URI SAN.
        provider: String,
        /// Common name of the guest certificate: the machine's UID.
        subject_cn: String,
    },
}

impl From<&mediatore_proto::Attestation> for NodeAttestation {
    /// What a node's registration says (ADR-0049 decision 8), as the attestation the watcher
    /// also builds: the two then derive the key and the agent ID with the same functions.
    /// Nothing is validated here; [`node_key`] and [`agent_id_for`] do that.
    fn from(wire: &mediatore_proto::Attestation) -> Self {
        match wire {
            mediatore_proto::Attestation::Tpm { ek_hash } => Self::Tpm {
                ek_hash: ek_hash.clone(),
            },
            mediatore_proto::Attestation::X509pop {
                provider,
                subject_cn,
            } => Self::X509pop {
                provider: provider.clone(),
                subject_cn: subject_cn.clone(),
            },
        }
    }
}

/// What the watcher knows of an x509pop guest before it boots: the name its provider logs in
/// to `OpenBao` under, which `OpenBao` puts in the leaf (ADR-0104 decision 4), and the machine's
/// `status.attestationSubject`, which the provider asks for as the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509popInput {
    /// The provider's name: its `ServiceAccount`'s, computed from the machine's placement.
    pub provider: String,
    /// The subject common name the provider asks `OpenBao` for.
    pub attestation_subject: String,
}

/// Path prefix the x509pop attestor gives its agents under the trust domain.
const X509POP_AGENT_PREFIX: &str = "spire/agent/x509pop";

/// Path prefix the tpm attestor gives its agents under the trust domain.
const TPM_AGENT_PREFIX: &str = "spire/agent/tpm";

/// Refuse a common name that is not a SPIFFE path segment: non-empty, at most
/// [`MAX_COMMON_NAME_LEN`] bytes, letters, digits, dots, dashes and underscores only, and
/// neither `.` nor `..` (SPIFFE forbids those segments). The rule itself is
/// [`mediatore_proto::x509pop::validate_common_name`], which the guest applies to its own
/// leaf, so the two sides cannot drift.
pub fn validate_common_name(cn: &str) -> Result<(), SpireError> {
    mediatore_proto::x509pop::validate_common_name(cn)
        .map_err(|e| SpireError::Invalid(e.to_string()))
}

/// `spiffe://<td>/spire/agent/x509pop/<provider>/<subject CN>`: the ID the SPIRE server's
/// `agent_path_template`
/// `/x509pop/{{ index .URISanSelectors "provider" }}/{{ .Subject.CommonName }}` gives the
/// agent (ADR-0104 decision 2). Both names are validated first.
pub fn x509pop_agent_id(td: &str, provider: &str, subject: &str) -> Result<String, SpireError> {
    if td.is_empty() {
        return Err(SpireError::Invalid("trust domain is empty".into()));
    }
    validate_common_name(provider)?;
    validate_common_name(subject)?;
    Ok(format!(
        "spiffe://{td}/{X509POP_AGENT_PREFIX}/{provider}/{subject}"
    ))
}

/// How a bundle CA is named in a message: its one common name, or its place in the file. A
/// CA's name is not an agent-ID segment any more (ADR-0104 decision 1), so it is not checked
/// against the alphabet.
fn describe(cert: &Certificate, index: usize) -> String {
    single_common_name(cert.tbs_certificate().subject()).map_or_else(
        |_| format!("certificate {}", index + 1),
        |cn| format!("{cn:?}"),
    )
}

/// Refuse a CA that may sign further CAs, or a certificate that is no CA: `basicConstraints`
/// with `cA` true and a path length of zero is required. Every node leaf's provider comes
/// from the URI SAN `OpenBao`'s role sets (ADR-0104 decision 2); a CA in the bundle that could
/// sign another CA would let that CA issue leaves under any provider's name, outside the
/// role. With a path length of zero the server's own chain validation refuses such a chain.
/// `name` is only for the message.
fn refuse_unconfined_ca(cert: &Certificate, name: &str) -> Result<(), SpireError> {
    match cert.tbs_certificate().get_extension::<BasicConstraints>() {
        Ok(Some((_, bc))) if bc.ca && bc.path_len_constraint == Some(0) => Ok(()),
        Ok(Some((_, bc))) if bc.ca => Err(SpireError::Invalid(format!(
            "CA {name} may sign further CAs; its path length constraint must be 0"
        ))),
        Ok(_) => Err(SpireError::Invalid(format!(
            "{name} is not a CA (basicConstraints with cA true is required)"
        ))),
        Err(e) => Err(SpireError::Invalid(format!(
            "{name}: basicConstraints does not parse: {e}"
        ))),
    }
}

/// A node CA's key type (roadmap 19, S-5): one the stock SPIRE server verifies an `x509pop`
/// chain with and `aws-lc-rs` verifies, ECDSA only. ML-DSA is not one: Go's `crypto/x509` in
/// SPIRE 1.15.5 does not take an ML-DSA key, so a chain under one would never attest; RSA and
/// Ed25519 are not offered. The type is read from the certificate's key, never assumed; any
/// other is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeCaKeyType {
    /// EC P-256.
    EcP256,
    /// EC P-384.
    EcP384,
}

/// `id-ecPublicKey` (RFC 5480).
const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";

/// Every accepted type, by the named-curve OID its key carries (RFC 5480).
const NODE_CA_KEY_TYPES: [(&str, NodeCaKeyType); 2] = [
    ("1.2.840.10045.3.1.7", NodeCaKeyType::EcP256),
    ("1.3.132.0.34", NodeCaKeyType::EcP384),
];

impl NodeCaKeyType {
    /// SPIRE's spelling: `ec-p256` or `ec-p384`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EcP256 => "ec-p256",
            Self::EcP384 => "ec-p384",
        }
    }

    /// The type of `cert`'s key; `name` is only for the message.
    fn of(cert: &Certificate, name: &str) -> Result<Self, SpireError> {
        let refused = || {
            SpireError::Invalid(format!(
                "CA {name}: its key type is not one accepted (ec-p256, ec-p384)"
            ))
        };
        let alg = &cert.tbs_certificate().subject_public_key_info().algorithm;
        if alg.oid.to_string() != ID_EC_PUBLIC_KEY {
            return Err(refused());
        }
        let curve: x509_cert::der::asn1::ObjectIdentifier = alg
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as().ok())
            .ok_or_else(refused)?;
        let curve = curve.to_string();
        NODE_CA_KEY_TYPES
            .iter()
            .find(|(oid, _)| *oid == curve)
            .map(|(_, t)| *t)
            .ok_or_else(refused)
    }
}

impl std::fmt::Display for NodeCaKeyType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

fn parse_certs(pem: &str) -> Result<Vec<Certificate>, SpireError> {
    let certs = Certificate::load_pem_chain(pem.as_bytes())
        .map_err(|e| SpireError::Invalid(format!("CA bundle: {e}")))?;
    if certs.is_empty() {
        return Err(SpireError::Invalid("CA bundle holds no certificate".into()));
    }
    Ok(certs)
}

/// Check the SPIRE server's `x509pop` bundle (ADR-0104 decision 1): every member a CA with a
/// path length of zero ([`refuse_unconfined_ca`]) and a key of an accepted type
/// ([`NodeCaKeyType`]). What passes is listed, in order, as each CA's name and key type. The
/// error names the certificate.
///
/// # Errors
/// [`SpireError::Invalid`]: no certificate, one that does not parse, or one that breaks a rule.
pub fn check_node_ca_bundle(pem: &str) -> Result<Vec<(String, NodeCaKeyType)>, SpireError> {
    parse_certs(pem)?
        .iter()
        .enumerate()
        .map(|(i, cert)| {
            let name = describe(cert, i);
            refuse_unconfined_ca(cert, &name)?;
            let key_type = NodeCaKeyType::of(cert, &name)?;
            Ok((name, key_type))
        })
        .collect()
}

impl X509popInput {
    /// The explicit x509pop attestation this input describes; both names are validated.
    ///
    /// # Errors
    /// Either name is not one agent-ID segment.
    pub fn attestation(&self) -> Result<NodeAttestation, SpireError> {
        validate_common_name(&self.provider)?;
        validate_common_name(&self.attestation_subject)?;
        Ok(NodeAttestation::X509pop {
            provider: self.provider.clone(),
            subject_cn: self.attestation_subject.clone(),
        })
    }
}

/// The agent ID the attestation gives the in-guest SPIRE agent: the parent of its node entry.
pub fn agent_id_for(naming: &Naming, att: &NodeAttestation) -> Result<String, SpireError> {
    match att {
        NodeAttestation::Tpm { ek_hash } => {
            validate_ek_hash(ek_hash)?;
            Ok(naming.agent_id(ek_hash))
        }
        NodeAttestation::X509pop {
            provider,
            subject_cn,
        } => x509pop_agent_id(&naming.trust_domain, provider, subject_cn),
    }
}

/// The 64 lowercase hex key the node's SPIFFE ID and entry name derive from, so the ADR-0006
/// shapes and the admission policy stay as they are. A TPM node's is its EK hash. An x509pop
/// node has no EK: its key is the hex SHA-256 of its agent ID.
///
/// ADR-0049 decision 7 records this rule, and decision 8 what rests on it: the broker's node
/// registration derives the key from the attestation the guest sends with this function and
/// requires the peer's SPIFFE ID to be `banlieue/node/<that key>`, so the names a guest sends
/// must hash to the ID SPIRE issued it under the entry the watcher declared, with this same
/// function, for exactly those names. One function on both sides; a different rule is a
/// change here and nowhere else.
pub fn node_key(naming: &Naming, att: &NodeAttestation) -> Result<String, SpireError> {
    match att {
        NodeAttestation::Tpm { ek_hash } => {
            validate_ek_hash(ek_hash)?;
            Ok(ek_hash.clone())
        }
        NodeAttestation::X509pop { .. } => {
            let id = agent_id_for(naming, att)?;
            Ok(mediatore_proto::hex::encode(Sha256::digest(id.as_bytes())))
        }
    }
}

/// A node as an entry is parented to it: its key (what names its record, its node entry and
/// its SPIFFE ID) and the agent ID SPIRE gave its agent. Built from an attestation
/// ([`Self::of`]) or from a stored record ([`Self::stored`]); the agent ID is never
/// recomputed from the key, because only a TPM node's can be (ADR-0049 decision 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentity {
    /// The node key: 64 lowercase hex. A TPM node's EK hash, an x509pop node's
    /// [`node_key`].
    pub key: String,
    /// The SPIRE agent's SPIFFE ID, the parent of every entry on the node.
    pub agent_id: String,
}

impl NodeIdentity {
    /// The identity an attestation gives, with the one pair of functions the watcher and
    /// the broker share.
    ///
    /// # Errors
    /// The attestation is invalid: nothing is derived from it.
    pub fn of(naming: &Naming, att: &NodeAttestation) -> Result<Self, SpireError> {
        Ok(Self {
            key: node_key(naming, att)?,
            agent_id: agent_id_for(naming, att)?,
        })
    }

    /// The identity a stored node record carries (`NodeRecord.ek_hash` is the key,
    /// `NodeRecord.node_id` the agent ID). Not validated here: [`Self::validate`] is, by
    /// every entry manager, before anything is declared under it.
    #[must_use]
    pub fn stored(key: &str, agent_id: &str) -> Self {
        Self {
            key: key.to_owned(),
            agent_id: agent_id.to_owned(),
        }
    }

    /// Refuse an identity an entry must not be parented to. The agent ID must be, in
    /// `trust_domain`, `spire/agent/tpm/<64 hex>` or `spire/agent/x509pop/<cn>/<cn>` and
    /// nothing else (no third segment, no other attestor, no other trust domain), and the
    /// key must be the one that agent ID gives: the hash itself for a TPM agent, the
    /// SHA-256 of the ID for an x509pop one. `trust_domain` of `None` accepts any single
    /// trust domain (the in-memory fake built without one).
    ///
    /// # Errors
    /// [`SpireError::Invalid`], naming the rule broken and never the whole identity.
    pub fn validate(&self, trust_domain: Option<&str>) -> Result<(), SpireError> {
        validate_node_key(&self.key)?;
        let invalid = |why: &str| SpireError::Invalid(format!("agent ID: {why}"));
        let rest = self
            .agent_id
            .strip_prefix("spiffe://")
            .ok_or_else(|| invalid("not a SPIFFE ID"))?;
        let (td, path) = rest
            .split_once('/')
            .ok_or_else(|| invalid("no path after the trust domain"))?;
        if td.is_empty() || trust_domain.is_some_and(|want| want != td) {
            return Err(invalid("not in this trust domain"));
        }
        if let Some(hash) = path
            .strip_prefix(TPM_AGENT_PREFIX)
            .and_then(|p| p.strip_prefix('/'))
        {
            validate_ek_hash(hash)?;
            if hash != self.key {
                return Err(invalid("a tpm agent's hash is not the node key"));
            }
            return Ok(());
        }
        let Some(names) = path
            .strip_prefix(X509POP_AGENT_PREFIX)
            .and_then(|p| p.strip_prefix('/'))
        else {
            return Err(invalid(
                "neither spire/agent/tpm/<hash> nor spire/agent/x509pop/<provider>/<subject>",
            ));
        };
        let mut segments = names.split('/');
        let (Some(provider), Some(subject), None) =
            (segments.next(), segments.next(), segments.next())
        else {
            return Err(invalid(
                "an x509pop agent ID has exactly a provider and a subject segment",
            ));
        };
        validate_common_name(provider)?;
        validate_common_name(subject)?;
        if mediatore_proto::hex::encode(Sha256::digest(self.agent_id.as_bytes())) != self.key {
            return Err(invalid(
                "the node key is not the SHA-256 of this x509pop agent ID",
            ));
        }
        Ok(())
    }
}

/// Whether a SPIFFE ID is under the x509pop attestor's agent path (in any trust domain).
/// Only the path is read: a pass that must leave every x509pop node alone asks this, and
/// errs towards leaving one alone.
#[must_use]
pub fn is_x509pop_agent_id(agent_id: &str) -> bool {
    agent_id
        .strip_prefix("spiffe://")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(_, path)| path.starts_with(&format!("{X509POP_AGENT_PREFIX}/")))
}

/// The node key of the node whose agent has this SPIFFE ID, when the ID is one of the two
/// agent shapes (in any one trust domain): the hash a tpm agent's ID ends with, or the
/// SHA-256 of an x509pop agent's whole ID. `None` for anything else. The inverse of
/// [`agent_id_for`] as far as [`node_key`] needs it: what lets a pass that holds only agent
/// IDs (a claim's `node_id`, an entry's parent) name the nodes they belong to.
#[must_use]
pub fn node_key_of_agent_id(agent_id: &str) -> Option<String> {
    let (_, path) = agent_id.strip_prefix("spiffe://")?.split_once('/')?;
    let tpm_hash = path
        .strip_prefix(TPM_AGENT_PREFIX)
        .and_then(|p| p.strip_prefix('/'));
    let key = match tpm_hash {
        Some(hash) => hash.to_owned(),
        None if path.starts_with(X509POP_AGENT_PREFIX) => {
            mediatore_proto::hex::encode(Sha256::digest(agent_id.as_bytes()))
        }
        None => return None,
    };
    NodeIdentity::stored(&key, agent_id)
        .validate(None)
        .is_ok()
        .then_some(key)
}

/// The node bootstrap entry for an attestation, in the ADR-0006 shape: its resource name and
/// spec, parented to the attestation's agent ID. Nothing is rendered for an invalid input.
pub fn node_entry_spec(
    naming: &Naming,
    att: &NodeAttestation,
    class_name: &str,
) -> Result<(String, ClusterStaticEntrySpec), SpireError> {
    let key = node_key(naming, att)?;
    let spec = ClusterStaticEntrySpec {
        spiffe_id: naming.node_id(&key),
        parent_id: agent_id_for(naming, att)?,
        selectors: vec!["unix:uid:0".into(), format!("unix:path:{GUEST_AGENT_PATH}")],
        class_name: Some(class_name.to_owned()),
        x509_svid_ttl: None,
        hint: Some("node".into()),
    };
    Ok((node_entry_name(&key), spec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};

    const TD: &str = "sandbox.test";

    /// A node CA as the bundle needs it: a CA that may sign no further CA.
    fn ca_pem(cn: &str) -> String {
        cert_pem(cn, IsCa::Ca(BasicConstraints::Constrained(0)))
    }

    /// A self-signed certificate named `cn` with the given `basicConstraints`.
    fn cert_pem(cn: &str, is_ca: IsCa) -> String {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = is_ca;
        let key = KeyPair::generate().unwrap();
        p.self_signed(&key).unwrap().pem()
    }

    /// The shapes that are not a bundle CA: one that may sign further CAs (no path length,
    /// or one above zero), and a certificate that is no CA at all (the extension saying so,
    /// or absent).
    fn not_node_cas(cn: &str) -> [String; 4] {
        [
            cert_pem(cn, IsCa::Ca(BasicConstraints::Unconstrained)),
            cert_pem(cn, IsCa::Ca(BasicConstraints::Constrained(1))),
            cert_pem(cn, IsCa::ExplicitNoCa),
            cert_pem(cn, IsCa::NoCa),
        ]
    }

    #[test]
    fn a_bundle_ca_that_may_sign_further_cas_or_is_no_ca_is_refused_and_named() {
        // A CA free to sign a CA could make one that issues leaves under any provider's
        // name, outside OpenBao's role (ADR-0104 decision 2).
        for refused in not_node_cas("node CA b") {
            let pem = format!("{}{refused}", ca_pem("node CA a"));
            let err = check_node_ca_bundle(&pem).unwrap_err().to_string();
            assert!(err.contains("node CA b"), "the refusal names the CA: {err}");
        }
    }

    #[test]
    fn a_bundle_lists_its_cas_in_order_and_their_names_need_no_alphabet() {
        // OpenBao's CA is named freely ("x509pop node CA"): it is no agent-ID segment now,
        // and two CAs may share a name (a rotation's old and new).
        let pem = format!(
            "{}{}{}",
            ca_pem_with("x509pop node CA", &rcgen::PKCS_ECDSA_P256_SHA256),
            ca_pem_with("x509pop node CA", &rcgen::PKCS_ECDSA_P256_SHA256),
            ca_pem_with("next", &rcgen::PKCS_ECDSA_P256_SHA256)
        );
        let listed = check_node_ca_bundle(&pem).unwrap();
        let names: Vec<_> = listed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["\"x509pop node CA\"", "\"x509pop node CA\"", "\"next\""]
        );
        assert!(
            listed.iter().all(|(_, t)| *t == NodeCaKeyType::EcP256),
            "{listed:?}"
        );
    }

    #[test]
    fn a_ca_with_no_common_name_is_named_by_its_place() {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        // rcgen's default subject carries a common name; an empty one is the case under test.
        p.distinguished_name = DistinguishedName::new();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let pem = format!("{}{}", ca_pem("a"), p.self_signed(&key).unwrap().pem());
        let err = check_node_ca_bundle(&pem).unwrap_err().to_string();
        assert!(err.contains("certificate 2"), "{err}");
    }

    /// A node CA with a key made for `alg`.
    fn ca_pem_with(cn: &str, alg: &'static rcgen::SignatureAlgorithm) -> String {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        p.distinguished_name = dn;
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let key = KeyPair::generate_for(alg).unwrap();
        p.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn a_node_ca_of_each_accepted_key_type_is_taken_and_reported() {
        for (alg, kt, name) in [
            (
                &rcgen::PKCS_ECDSA_P256_SHA256,
                NodeCaKeyType::EcP256,
                "ec-p256",
            ),
            (
                &rcgen::PKCS_ECDSA_P384_SHA384,
                NodeCaKeyType::EcP384,
                "ec-p384",
            ),
        ] {
            let pem = ca_pem_with("node", alg);
            assert_eq!(check_node_ca_bundle(&pem).unwrap()[0].1, kt);
            assert_eq!(kt.to_string(), name);
        }
    }

    #[test]
    fn a_node_ca_of_any_other_key_type_is_refused_and_named() {
        // Ed25519 and ML-DSA: neither is a type SPIRE 1.15.5's x509pop takes today.
        for alg in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ML_DSA_65] {
            let bundle = format!("{}{}", ca_pem("a"), ca_pem_with("node-b", alg));
            let err = check_node_ca_bundle(&bundle).unwrap_err().to_string();
            assert!(err.contains("node-b") && err.contains("key type"), "{err}");
        }
    }

    #[test]
    fn garbage_and_an_empty_bundle_are_errors() {
        for bad in [
            "not a pem",
            "",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            assert!(check_node_ca_bundle(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn agent_id_is_provider_then_subject_under_the_x509pop_prefix() {
        assert_eq!(
            x509pop_agent_id(
                TD,
                "banlieue-provider-cloud-hypervisor-host-a",
                "3f2a_b.c-1"
            )
            .unwrap(),
            "spiffe://sandbox.test/spire/agent/x509pop/banlieue-provider-cloud-hypervisor-host-a/3f2a_b.c-1"
        );
    }

    #[test]
    fn a_name_outside_the_path_segment_alphabet_is_refused() {
        for bad in [
            "", "a/b", "a b", "a:b", "a@b", "a%2fb", "a\u{e9}", "a\nb", "a?b", "a#b", ".", "..",
            "*",
        ] {
            assert!(validate_common_name(bad).is_err(), "{bad:?} accepted");
            assert!(x509pop_agent_id(TD, bad, "ok").is_err(), "provider {bad:?}");
            assert!(x509pop_agent_id(TD, "ok", bad).is_err(), "subject {bad:?}");
        }
    }

    #[test]
    fn the_length_limit_is_inclusive() {
        let at = "a".repeat(MAX_COMMON_NAME_LEN);
        let over = "a".repeat(MAX_COMMON_NAME_LEN + 1);
        assert!(validate_common_name(&at).is_ok());
        assert!(validate_common_name(&over).is_err());
    }

    #[test]
    fn an_empty_trust_domain_is_refused() {
        assert!(x509pop_agent_id("", "a", "b").is_err());
    }

    fn naming() -> Naming {
        Naming {
            trust_domain: TD.into(),
        }
    }

    const EK: &str = "72c566555391e835a15c522680b51ec3b840561ed70af5605a5ae4835f040ee8";

    fn x509() -> NodeAttestation {
        NodeAttestation::X509pop {
            provider: "host-a".into(),
            subject_cn: "uid-1".into(),
        }
    }

    #[test]
    fn input_becomes_an_x509pop_attestation() {
        let input = X509popInput {
            provider: "host-a".into(),
            attestation_subject: "uid-1".into(),
        };
        assert_eq!(input.attestation().unwrap(), x509());
        for (provider, subject) in [("host-a", "a/b"), ("host a", "uid-1"), ("", "uid-1")] {
            let bad = X509popInput {
                provider: provider.into(),
                attestation_subject: subject.into(),
            };
            assert!(bad.attestation().is_err(), "{provider:?} {subject:?}");
        }
    }

    #[test]
    fn tpm_entry_keeps_the_adr_0006_shape() {
        let (name, spec) = node_entry_spec(
            &naming(),
            &NodeAttestation::Tpm { ek_hash: EK.into() },
            "cls",
        )
        .unwrap();
        assert_eq!(name, crate::node_entry_name(EK));
        assert_eq!(spec.spiffe_id, naming().node_id(EK));
        assert_eq!(spec.parent_id, naming().agent_id(EK));
        assert_eq!(
            spec.selectors,
            [
                "unix:uid:0".to_owned(),
                format!("unix:path:{}", crate::GUEST_AGENT_PATH)
            ]
        );
        assert_eq!(spec.class_name.as_deref(), Some("cls"));
        assert_eq!(spec.hint.as_deref(), Some("node"));
        assert_eq!(spec.x509_svid_ttl, None);
    }

    #[test]
    fn x509pop_entry_is_parented_to_the_x509pop_agent() {
        let (name, spec) = node_entry_spec(&naming(), &x509(), "cls").unwrap();
        let key = node_key(&naming(), &x509()).unwrap();
        assert_eq!(
            spec.parent_id,
            "spiffe://sandbox.test/spire/agent/x509pop/host-a/uid-1"
        );
        assert_eq!(spec.spiffe_id, naming().node_id(&key));
        assert_eq!(name, crate::node_entry_name(&key));
        assert_eq!(spec.selectors.len(), 2);
        assert_eq!(spec.hint.as_deref(), Some("node"));
    }

    #[test]
    fn node_key_has_the_admission_shape_and_is_deterministic() {
        let k = node_key(&naming(), &x509()).unwrap();
        assert!(mediatore_proto::ek::is_ek_hash(&k));
        assert_eq!(k, node_key(&naming(), &x509()).unwrap());
        let other = NodeAttestation::X509pop {
            provider: "host-b".into(),
            subject_cn: "uid-1".into(),
        };
        assert_ne!(k, node_key(&naming(), &other).unwrap());
        assert_eq!(
            node_key(&naming(), &NodeAttestation::Tpm { ek_hash: EK.into() }).unwrap(),
            EK
        );
    }

    #[test]
    fn invalid_attestations_render_nothing() {
        let bad_tpm = NodeAttestation::Tpm {
            ek_hash: "3f9a".into(),
        };
        assert!(node_entry_spec(&naming(), &bad_tpm, "c").is_err());
        let bad_x = NodeAttestation::X509pop {
            provider: "a b".into(),
            subject_cn: "ok".into(),
        };
        assert!(node_entry_spec(&naming(), &bad_x, "c").is_err());
        assert!(agent_id_for(&naming(), &bad_x).is_err());
    }

    #[test]
    fn a_wire_attestation_becomes_the_same_attestation_the_watcher_builds() {
        let wire = mediatore_proto::Attestation::X509pop {
            provider: "host-a".into(),
            subject_cn: "uid-1".into(),
        };
        assert_eq!(NodeAttestation::from(&wire), x509());
        let wire = mediatore_proto::Attestation::Tpm { ek_hash: EK.into() };
        assert_eq!(
            NodeAttestation::from(&wire),
            NodeAttestation::Tpm { ek_hash: EK.into() }
        );
    }

    #[test]
    fn an_identity_from_an_attestation_validates_and_carries_both_derivations() {
        let tpm =
            NodeIdentity::of(&naming(), &NodeAttestation::Tpm { ek_hash: EK.into() }).unwrap();
        assert_eq!(tpm.key, EK);
        assert_eq!(tpm.agent_id, naming().agent_id(EK));
        assert!(!is_x509pop_agent_id(&tpm.agent_id));
        tpm.validate(Some(TD)).unwrap();
        tpm.validate(None).unwrap();
        let x = NodeIdentity::of(&naming(), &x509()).unwrap();
        assert_eq!(x.key, node_key(&naming(), &x509()).unwrap());
        assert_eq!(
            x.agent_id,
            "spiffe://sandbox.test/spire/agent/x509pop/host-a/uid-1"
        );
        assert!(is_x509pop_agent_id(&x.agent_id));
        x.validate(Some(TD)).unwrap();
        x.validate(None).unwrap();
        assert!(
            NodeIdentity::of(
                &naming(),
                &NodeAttestation::Tpm {
                    ek_hash: "3f9a".into()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn an_identity_whose_agent_id_is_not_one_of_the_two_shapes_is_refused() {
        let x = NodeIdentity::of(&naming(), &x509()).unwrap();
        let key_of = |id: &str| mediatore_proto::hex::encode(Sha256::digest(id.as_bytes()));
        let refused = |key: &str, agent_id: &str| {
            NodeIdentity::stored(key, agent_id)
                .validate(Some(TD))
                .is_err()
        };
        // Another trust domain, for both shapes.
        assert!(refused(
            EK,
            &format!("spiffe://other.test/spire/agent/tpm/{EK}")
        ));
        let foreign = "spiffe://other.test/spire/agent/x509pop/host-a/uid-1";
        assert!(refused(&key_of(foreign), foreign));
        // A tpm agent whose hash is not the key, or not a hash.
        assert!(refused(&"ab".repeat(32), &naming().agent_id(EK)));
        assert!(refused(EK, "spiffe://sandbox.test/spire/agent/tpm/3f9a"));
        // An x509pop agent with one segment, three, an empty one, a bad character.
        for path in [
            "host-a",
            "host-a/uid-1/extra",
            "host-a/",
            "/uid-1",
            "host a/uid-1",
            "host-a/uid:1",
            "../uid-1",
        ] {
            let id = format!("spiffe://sandbox.test/spire/agent/x509pop/{path}");
            assert!(
                refused(&key_of(&id), &id),
                "a malformed x509pop path was accepted"
            );
        }
        // The key is not the hash of the agent ID.
        assert!(refused(EK, &x.agent_id));
        // Another attestor, the server, a node ID, not a SPIFFE ID, and a key that is no key.
        for id in [
            "spiffe://sandbox.test/spire/agent/join_token/abc",
            "spiffe://sandbox.test/spire/server",
            "spiffe://sandbox.test/spire/agent/tpm",
            "spiffe://sandbox.test",
            "https://sandbox.test/spire/agent/x509pop/host-a/uid-1",
            "",
        ] {
            assert!(
                refused(&key_of(id), id),
                "an ID that is no agent's was accepted"
            );
            assert!(refused(EK, id), "an ID that is no agent's was accepted");
        }
        assert!(refused(&naming().node_id(EK), &naming().node_id(EK)));
        assert!(refused("ek1", &naming().agent_id("ek1")));
        // Without a trust domain to hold it to, the shape and the key still decide.
        assert!(
            NodeIdentity::stored(&key_of(foreign), foreign)
                .validate(None)
                .is_ok()
        );
        assert!(
            NodeIdentity::stored(EK, &x.agent_id)
                .validate(None)
                .is_err()
        );
        assert!(
            NodeIdentity::stored(EK, "spiffe:///spire/agent/tpm/x")
                .validate(None)
                .is_err()
        );
    }

    #[test]
    fn the_node_key_of_an_agent_id_is_the_one_its_attestation_gives() {
        for att in [NodeAttestation::Tpm { ek_hash: EK.into() }, x509()] {
            let id = NodeIdentity::of(&naming(), &att).unwrap();
            assert_eq!(node_key_of_agent_id(&id.agent_id), Some(id.key));
        }
        for not_an_agent in [
            "spiffe://sandbox.test/spire/agent/tpm/3f9a",
            "spiffe://sandbox.test/spire/agent/x509pop/host-a",
            "spiffe://sandbox.test/spire/agent/x509pop/host-a/uid-1/extra",
            "spiffe://sandbox.test/spire/agent/join_token/abc",
            "spiffe://sandbox.test/spire/server",
            "spiffe://sandbox.test/banlieue/node/abc",
            "node-a",
            "",
        ] {
            assert_eq!(node_key_of_agent_id(not_an_agent), None);
        }
    }

    #[test]
    fn only_an_id_under_the_x509pop_agent_path_is_an_x509pop_agents() {
        assert!(is_x509pop_agent_id(
            "spiffe://sandbox.test/spire/agent/x509pop/host-a/uid-1"
        ));
        for other in [
            "spiffe://sandbox.test/spire/agent/tpm/abc",
            "spiffe://sandbox.test/spire/agent/x509pop",
            "spiffe://sandbox.test/banlieue/node/x509pop/a/b",
            "spire/agent/x509pop/a/b",
            "",
        ] {
            assert!(!is_x509pop_agent_id(other));
        }
    }
}
