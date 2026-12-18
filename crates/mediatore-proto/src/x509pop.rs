// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The names an `x509pop` node attests under (ADR-0049 decision 8, ADR-0104 decision 2): the
//! provider named by the leaf's one `x509pop://<td>/provider/<name>` URI SAN, the common name
//! of its subject, and the alphabet both must stay in.
//!
//! One place for both sides. The broker's watcher computes the provider's name to declare a
//! node entry, the guest reads its own leaf's provider SAN and subject common name to say which
//! node it is, and the two must agree byte for byte or the names the guest sends do not hash to
//! the identity SPIRE issued it. `OpenBao` sets the SAN from the provider's login, never from the
//! request (ADR-0104 decision 3).

use x509_cert::Certificate;
use x509_cert::der::asn1::{PrintableStringRef, Utf8StringRef};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;

/// `id-at-commonName` (2.5.4.3).
const COMMON_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// Longest common name accepted (X.509 `ub-common-name`).
pub const MAX_COMMON_NAME_LEN: usize = 64;

/// The scheme SPIRE's `x509pop` attestor reads URI SAN selectors from
/// (`x509pop://<trust domain>/<key>/<value>`).
pub const SAN_SCHEME: &str = "x509pop://";

/// The selector key the provider's name is under: the server's `agent_path_template` reads
/// `index .URISanSelectors "provider"` (ADR-0104 decision 2).
pub const PROVIDER_SAN_KEY: &str = "provider";

/// `x509pop://<td>/provider/<provider>`: the one URI SAN `OpenBao` puts in every node leaf.
#[must_use]
pub fn provider_san(trust_domain: &str, provider: &str) -> String {
    format!("{SAN_SCHEME}{trust_domain}/{PROVIDER_SAN_KEY}/{provider}")
}

/// Why a common name, or the certificate it was read from, cannot name an `x509pop` agent.
/// No variant carries certificate bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CommonNameError {
    /// Empty, or longer than [`MAX_COMMON_NAME_LEN`].
    #[error("common name must be 1 to {MAX_COMMON_NAME_LEN} characters")]
    Length,
    /// `.` or `..`, which SPIFFE forbids as a path segment.
    #[error("common name must not be . or ..")]
    Dots,
    /// A character outside the path-segment alphabet.
    #[error("common name may hold only letters, digits, dots, dashes and underscores")]
    Alphabet,
    /// The name's common name attribute is not a UTF-8 or printable string.
    #[error("common name is not text: {0}")]
    NotText(String),
    /// Zero common names, or more than one: the server's template reads one, and a second
    /// would make the agent ID ambiguous.
    #[error("exactly one common name is required, found {0}")]
    Count(usize),
    /// The PEM holds no certificate, or does not parse.
    #[error("certificate: {0}")]
    Parse(String),
    /// The leaf carries no `x509pop://` URI SAN, more than one, or one that is not
    /// `x509pop://<td>/provider/<name>` (ADR-0104 decision 2).
    #[error("node certificate: {0}")]
    ProviderSan(&'static str),
}

/// Refuse a common name that is not a SPIFFE path segment: non-empty, at most
/// [`MAX_COMMON_NAME_LEN`] bytes, letters, digits, dots, dashes and underscores only, and
/// neither `.` nor `..` (SPIFFE forbids those segments).
///
/// # Errors
/// [`CommonNameError::Length`], [`CommonNameError::Dots`] or [`CommonNameError::Alphabet`].
pub fn validate_common_name(cn: &str) -> Result<(), CommonNameError> {
    if cn.is_empty() || cn.len() > MAX_COMMON_NAME_LEN {
        return Err(CommonNameError::Length);
    }
    if cn == "." || cn == ".." {
        return Err(CommonNameError::Dots);
    }
    let allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_');
    if !cn.bytes().all(allowed) {
        return Err(CommonNameError::Alphabet);
    }
    Ok(())
}

/// The one common name of a distinguished name; zero or several is refused. Not validated
/// against the alphabet: the caller decides what an unusable name means.
///
/// # Errors
/// [`CommonNameError::Count`] or [`CommonNameError::NotText`].
pub fn single_common_name(name: &Name) -> Result<String, CommonNameError> {
    let mut found = Vec::new();
    for atv in name.iter() {
        if atv.oid != COMMON_NAME_OID {
            continue;
        }
        let text = atv
            .value
            .decode_as::<Utf8StringRef<'_>>()
            .map(|v| v.as_str().to_owned())
            .or_else(|_| {
                atv.value
                    .decode_as::<PrintableStringRef<'_>>()
                    .map(|v| v.as_str().to_owned())
            })
            .map_err(|e| CommonNameError::NotText(e.to_string()))?;
        found.push(text);
    }
    match <[String; 1]>::try_from(found) {
        Ok([cn]) => Ok(cn),
        Err(all) => Err(CommonNameError::Count(all.len())),
    }
}

/// The names a node leaf attests under, as the SPIRE server's `agent_path_template` reads
/// them: `index .URISanSelectors "provider"` and `.Subject.CommonName` (ADR-0104 decision 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafNames {
    /// The provider named by the leaf's one `x509pop://<td>/provider/<name>` URI SAN.
    pub provider: String,
    /// Common name of the leaf's subject: the machine's UID, which the provider asked for.
    pub subject_cn: String,
}

/// The provider a certificate's URI SANs name. Exactly one SAN may use the `x509pop://`
/// scheme, it must be `x509pop://<td>/provider/<name>` with a non-empty trust domain, and the
/// name must be one agent-ID segment. Any other `x509pop://` SAN would give the server a
/// second selector, so it is refused rather than ignored; SANs of other schemes or types are
/// not read.
///
/// # Errors
/// [`CommonNameError::ProviderSan`], or the segment's own error.
pub fn provider_of(cert: &Certificate) -> Result<String, CommonNameError> {
    let sans = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|_| CommonNameError::ProviderSan("its subjectAltName does not parse"))?;
    let mut found = Vec::new();
    for name in sans.map(|(_, san)| san.0).unwrap_or_default() {
        if let GeneralName::UniformResourceIdentifier(uri) = name
            && let Some(rest) = uri.as_str().strip_prefix(SAN_SCHEME)
        {
            found.push(rest.to_owned());
        }
    }
    let [rest] = <[String; 1]>::try_from(found).map_err(|all| {
        CommonNameError::ProviderSan(if all.is_empty() {
            "no x509pop:// URI SAN names its provider"
        } else {
            "more than one x509pop:// URI SAN"
        })
    })?;
    let shape = "its x509pop:// URI SAN is not x509pop://<td>/provider/<name>";
    let (td, path) = rest
        .split_once('/')
        .ok_or(CommonNameError::ProviderSan(shape))?;
    let provider = path
        .strip_prefix(PROVIDER_SAN_KEY)
        .and_then(|p| p.strip_prefix('/'))
        .ok_or(CommonNameError::ProviderSan(shape))?;
    if td.is_empty() {
        return Err(CommonNameError::ProviderSan(shape));
    }
    validate_common_name(provider)?;
    Ok(provider.to_owned())
}

/// The names of the **first** certificate in `pem`: the file `mediatore node-cert` writes is
/// the leaf followed by its chain (ADR-0049 decision 6), and the agent attests with the
/// leaf. The provider comes from its URI SAN ([`provider_of`]); the subject carries exactly
/// one common name, inside the alphabet. The issuer is not read: one `OpenBao` CA signs every
/// node leaf (ADR-0104 decision 1).
///
/// # Errors
/// [`CommonNameError`]: no certificate, an unparsable one, or a name that cannot be a
/// segment of the agent ID.
pub fn leaf_names(pem: &[u8]) -> Result<LeafNames, CommonNameError> {
    let certs =
        Certificate::load_pem_chain(pem).map_err(|e| CommonNameError::Parse(e.to_string()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| CommonNameError::Parse("no certificate in the file".into()))?;
    let provider = provider_of(leaf)?;
    let subject_cn = single_common_name(leaf.tbs_certificate().subject())?;
    validate_common_name(&subject_cn)?;
    Ok(LeafNames {
        provider,
        subject_cn,
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
        SanType, string::Ia5String,
    };

    use super::*;

    fn named(cns: &[&str]) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut dn = DistinguishedName::new();
        for cn in cns {
            dn.push(DnType::CommonName, *cn);
        }
        p.distinguished_name = dn;
        p
    }

    /// A leaf with the subject common names `subject` and the URI SANs `uris`, signed by a CA,
    /// and that CA: both as PEM.
    fn leaf_and_ca(subject: &[&str], uris: &[&str]) -> (String, String) {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = named(&["x509pop node CA"]);
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca_pem = ca.clone().self_signed(&ca_key).unwrap().pem();
        let signer = Issuer::new(ca, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = named(subject);
        leaf.subject_alt_names = uris
            .iter()
            .map(|u| SanType::URI(Ia5String::try_from(*u).unwrap()))
            .collect();
        let leaf = leaf.signed_by(&leaf_key, &signer).unwrap().pem();
        (leaf, ca_pem)
    }

    const SAN: &str = "x509pop://sandbox.test/provider/banlieue-provider-cloud-hypervisor-host-a";

    #[test]
    fn the_provider_san_is_the_shape_the_server_reads() {
        assert_eq!(
            provider_san("sandbox.test", "banlieue-provider-cloud-hypervisor-host-a"),
            SAN
        );
    }

    #[test]
    fn the_leafs_provider_and_subject_are_read_from_the_first_certificate() {
        let (leaf, ca) = leaf_and_ca(&["3f0c2a"], &[SAN]);
        let want = LeafNames {
            provider: "banlieue-provider-cloud-hypervisor-host-a".into(),
            subject_cn: "3f0c2a".into(),
        };
        assert_eq!(leaf_names(leaf.as_bytes()).unwrap(), want);
        // The leaf followed by its chain, as node-cert writes it: the leaf is what counts.
        let bundle = format!("{leaf}{ca}");
        assert_eq!(leaf_names(bundle.as_bytes()).unwrap(), want);
        // The chain first is another certificate: the CA has no provider SAN.
        let reversed = format!("{ca}{leaf}");
        assert!(matches!(
            leaf_names(reversed.as_bytes()),
            Err(CommonNameError::ProviderSan(_))
        ));
    }

    #[test]
    fn other_sans_are_not_read_and_a_second_x509pop_san_is_refused() {
        let (leaf, _) = leaf_and_ca(&["vm-1"], &["spiffe://sandbox.test/x", SAN]);
        assert_eq!(
            leaf_names(leaf.as_bytes()).unwrap().provider,
            "banlieue-provider-cloud-hypervisor-host-a"
        );
        let (two, _) = leaf_and_ca(&["vm-1"], &[SAN, "x509pop://sandbox.test/provider/host-b"]);
        assert_eq!(
            leaf_names(two.as_bytes()),
            Err(CommonNameError::ProviderSan(
                "more than one x509pop:// URI SAN"
            ))
        );
    }

    #[test]
    fn a_leaf_without_a_provider_san_or_with_another_shape_is_refused() {
        let shape = Err(CommonNameError::ProviderSan(
            "its x509pop:// URI SAN is not x509pop://<td>/provider/<name>",
        ));
        let (none, _) = leaf_and_ca(&["vm-1"], &[]);
        assert_eq!(
            leaf_names(none.as_bytes()),
            Err(CommonNameError::ProviderSan(
                "no x509pop:// URI SAN names its provider"
            ))
        );
        for bad in [
            "x509pop://sandbox.test/host/host-a",
            "x509pop://sandbox.test/provider",
            "x509pop:///provider/host-a",
            "x509pop://sandbox.test",
        ] {
            let (leaf, _) = leaf_and_ca(&["vm-1"], &[bad]);
            assert_eq!(leaf_names(leaf.as_bytes()), shape, "{bad}");
        }
        // A name SPIRE would take whole ("a/b") is not one segment.
        let (slash, _) = leaf_and_ca(&["vm-1"], &["x509pop://sandbox.test/provider/a/b"]);
        assert_eq!(leaf_names(slash.as_bytes()), Err(CommonNameError::Alphabet));
    }

    #[test]
    fn a_leaf_with_no_common_name_is_refused_and_so_is_a_name_with_two() {
        let (none, _) = leaf_and_ca(&[], &[SAN]);
        assert_eq!(leaf_names(none.as_bytes()), Err(CommonNameError::Count(0)));
        // rcgen keeps one attribute per type, so the two-name case is a name built directly.
        let two: Name = "CN=a,CN=b".parse().unwrap();
        assert_eq!(single_common_name(&two), Err(CommonNameError::Count(2)));
        let one: Name = "O=example,CN=a".parse().unwrap();
        assert_eq!(single_common_name(&one).as_deref(), Ok("a"));
    }

    #[test]
    fn a_subject_outside_the_alphabet_is_refused() {
        let (bad_subject, _) = leaf_and_ca(&["a/b"], &[SAN]);
        assert_eq!(
            leaf_names(bad_subject.as_bytes()),
            Err(CommonNameError::Alphabet)
        );
    }

    #[test]
    fn an_empty_file_and_garbage_are_parse_errors() {
        for bad in [
            "",
            "not a pem",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            assert!(
                matches!(leaf_names(bad.as_bytes()), Err(CommonNameError::Parse(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_alphabet_the_length_and_the_dot_segments() {
        for ok in ["a", "hv-01", "host_a.ca", &"a".repeat(MAX_COMMON_NAME_LEN)] {
            assert_eq!(validate_common_name(ok), Ok(()), "{ok}");
        }
        assert_eq!(validate_common_name(""), Err(CommonNameError::Length));
        assert_eq!(
            validate_common_name(&"a".repeat(MAX_COMMON_NAME_LEN + 1)),
            Err(CommonNameError::Length)
        );
        assert_eq!(validate_common_name("."), Err(CommonNameError::Dots));
        assert_eq!(validate_common_name(".."), Err(CommonNameError::Dots));
        for bad in ["a/b", "a b", "a:b", "a\u{e9}", "a\nb", "*"] {
            assert_eq!(
                validate_common_name(bad),
                Err(CommonNameError::Alphabet),
                "{bad:?}"
            );
        }
    }
}
