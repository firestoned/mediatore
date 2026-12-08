// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The process-wide TLS provider (ADR-0007 decision 6).
//!
//! Every TLS client and server in the workspace is rustls on `aws-lc-rs`, and nothing else
//! is compiled in: `reqwest` and `kube` are built without a provider and `cargo deny` bans
//! `ring`. `reqwest` refuses to build a client until a provider is installed, so every
//! binary calls this first and every constructor that builds a client calls it too.
//!
//! Post-quantum posture: the provider is built with rustls's `prefer-post-quantum`, so
//! every key share we offer lists X25519MLKEM768 first and a peer that supports it gets
//! ML-KEM; the sandbox leg, where both ends are ours, accepts nothing else
//! (`mediatore-tls`). Outbound clients to systems we do not control (the identity provider, the
//! Kubernetes API) keep a classical fallback, since refusing them would only deny service
//! (register row K-2 of roadmap 19). Two things make that fallback visible and refusable:
//! every client config built here logs the group each TLS 1.3 connection negotiated
//! (`tls.group`, once per handshake), and an endpoint set `key_exchange: hybrid-only`
//! ([`KeyExchange`]) offers the hybrid alone, so a far end without ML-KEM fails the handshake.
//! The Kubernetes API client is kube-rs's own config and is not built here.

/// Install `aws-lc-rs` as the default provider if none is installed yet. Idempotent: a
/// second call is a no-op, and with `ring` banned from the graph the provider already in
/// place can only be this one.
pub fn ensure_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Err means another thread won the race to install the same provider.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

/// How an outbound client to a system we do not operate negotiates its key exchange
/// (register row K-2 of roadmap 19, ADR-0087 decision 2): the per-endpoint `key_exchange`
/// setting, `hybrid-first` when absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchange {
    /// X25519MLKEM768 offered first, the classical groups after it: a far end that has no
    /// ML-KEM still gets a session, and the connection's log line says it was classical.
    #[default]
    HybridFirst,
    /// X25519MLKEM768 alone: a far end that does not negotiate it fails the handshake
    /// (fail closed), so nothing sent to that endpoint is ever classical.
    HybridOnly,
}

impl KeyExchange {
    /// The setting as it is written in configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HybridFirst => "hybrid-first",
            Self::HybridOnly => "hybrid-only",
        }
    }

    /// Whether this is the default, `hybrid-first`: a wire type leaves the field out then, so
    /// a peer built before the field existed reads what it always did.
    #[must_use]
    pub fn is_hybrid_first(&self) -> bool {
        *self == Self::HybridFirst
    }

    /// The provider a client with this setting is built on: the process default (the
    /// hybrid first) or a copy of it whose only key exchange group is the hybrid.
    fn provider(self) -> std::sync::Arc<rustls::crypto::CryptoProvider> {
        ensure_provider();
        match self {
            Self::HybridFirst => rustls::crypto::CryptoProvider::get_default().map_or_else(
                || std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
                std::sync::Arc::clone,
            ),
            Self::HybridOnly => {
                let mut p = rustls::crypto::aws_lc_rs::default_provider();
                p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
                std::sync::Arc::new(p)
            }
        }
    }
}

impl std::str::FromStr for KeyExchange {
    type Err = String;

    /// The setting as a flag or an environment variable gives it.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "hybrid-first" => Ok(Self::HybridFirst),
            "hybrid-only" => Ok(Self::HybridOnly),
            other => Err(format!(
                "{other:?} is not a key exchange setting: write hybrid-first or hybrid-only"
            )),
        }
    }
}

impl std::fmt::Display for KeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The session store every outbound client config here carries: the in-memory cache rustls
/// would use anyway, plus one log line per completed TLS 1.3 handshake naming the group the
/// server chose (register row K-2). rustls tells the store the group once per handshake,
/// after the server's `Finished` is verified, whatever the client is (reqwest, hyper, a
/// bare `ClientConnection`), so no client has to reach its connection object. Nothing but
/// the group and the server name is logged: tickets and session values pass through untouched.
#[derive(Debug)]
struct GroupLog {
    inner: rustls::client::ClientSessionMemoryCache,
}

impl Default for GroupLog {
    fn default() -> Self {
        // rustls's own default size for `Resumption::default()`.
        Self {
            inner: rustls::client::ClientSessionMemoryCache::new(256),
        }
    }
}

/// The one line per connection: `tls.group` the rustls name of the negotiated group.
fn log_group(server: &rustls::pki_types::ServerName<'_>, group: rustls::NamedGroup) {
    let server = server.to_str();
    let name = format!("{group:?}");
    if group == rustls::NamedGroup::X25519MLKEM768 {
        tracing::info!(
            tls.group = %name,
            tls.server = %server,
            tls.post_quantum = true,
            "TLS key exchange negotiated"
        );
    } else {
        tracing::info!(
            tls.group = %name,
            tls.server = %server,
            tls.post_quantum = false,
            "TLS key exchange negotiated: classical, the far end has no ML-KEM (roadmap 19 register row K-2)"
        );
    }
}

impl rustls::client::ClientSessionStore for GroupLog {
    fn set_kx_hint(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        group: rustls::NamedGroup,
    ) {
        log_group(&server_name, group);
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(
        &self,
        server_name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &rustls::pki_types::ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &rustls::pki_types::ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: rustls::pki_types::ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &rustls::pki_types::ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

/// Every outbound client config here: `roots`, `versions`, the key exchange `kx` asks for,
/// and the [`GroupLog`] session store.
fn client_config(
    roots: rustls::RootCertStore,
    versions: &[&'static rustls::SupportedProtocolVersion],
    kx: KeyExchange,
) -> Result<rustls::ClientConfig, std::io::Error> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(kx.provider())
        .with_protocol_versions(versions)
        .map_err(|e| std::io::Error::other(format!("TLS client: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::store(std::sync::Arc::new(GroupLog::default()));
    Ok(cfg)
}

/// The message for an outbound call that failed before an answer: the error and every cause
/// under it (a client's top-level error rarely says the handshake failed), and, when the
/// endpoint is set `hybrid-only` and the handshake was refused, that the setting is why. What
/// an operator reads when an endpoint has no ML-KEM (register row K-2).
#[must_use]
pub fn connect_failure(err: &(dyn std::error::Error + 'static), kx: KeyExchange) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let text = e.to_string();
        // A wrapper often repeats its cause's text: say each thing once.
        if !parts.iter().any(|p| p.contains(&text)) {
            parts.push(text);
        }
        cur = e.source();
    }
    let mut msg = parts.join(": ");
    let refused = ["HandshakeFailure", "PeerIncompatible", "handshake failure"]
        .iter()
        .any(|m| msg.contains(m));
    if kx == KeyExchange::HybridOnly && refused {
        msg.push_str(
            " (key_exchange: hybrid-only: the server did not negotiate X25519MLKEM768, so the connection is refused)",
        );
    }
    msg
}

/// The Mozilla root store.
fn webpki_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// A TLS 1.3-only client config over the Mozilla root store, for HTTPS to systems we do
/// not operate (identity-provider discovery, JWKS and token endpoints). Key exchange prefers
/// X25519MLKEM768 and falls back to classical groups, because the far end is not ours.
pub fn https_client_config() -> rustls::ClientConfig {
    https_client_config_kx(KeyExchange::HybridFirst)
}

/// [`https_client_config`] with the endpoint's `key_exchange` setting.
///
/// # Panics
/// Never: the `aws-lc-rs` provider always has TLS 1.3 cipher suites.
pub fn https_client_config_kx(kx: KeyExchange) -> rustls::ClientConfig {
    client_config(webpki_roots(), &[&rustls::version::TLS13], kx)
        .expect("aws-lc-rs has TLS 1.3 cipher suites")
}

/// A TLS 1.3-only client config that trusts exactly the CA certificates in `pem` and
/// nothing else: for an identity provider on a private PKI (`issuers[].ca_file`). The
/// public roots are deliberately absent, so a certificate from any other authority is
/// refused. Fails if `pem` holds no certificate.
pub fn https_client_config_with_ca(pem: &[u8]) -> Result<rustls::ClientConfig, std::io::Error> {
    https_client_config_with_ca_kx(pem, KeyExchange::HybridFirst)
}

/// [`https_client_config_with_ca`] with the endpoint's `key_exchange` setting.
pub fn https_client_config_with_ca_kx(
    pem: &[u8],
    kx: KeyExchange,
) -> Result<rustls::ClientConfig, std::io::Error> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|e| std::io::Error::other(format!("ca_file: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| std::io::Error::other(format!("ca_file: {e}")))?;
    }
    if roots.is_empty() {
        return Err(std::io::Error::other("ca_file holds no certificate"));
    }
    client_config(roots, &[&rustls::version::TLS13], kx)
}

/// A TLS 1.3-only client config over the Mozilla root store with the CA certificates in
/// `pem` added beside them: for the pool's registry mirror on a private PKI
/// (`MEDIATORE_REGISTRY_CA`, ADR-0029 decision 1), reached by the same client as any public
/// registry. Fails if `pem` holds no certificate.
pub fn https_client_config_with_extra_roots(
    pem: &[u8],
) -> Result<rustls::ClientConfig, std::io::Error> {
    https_client_config_with_extra_roots_kx(pem, KeyExchange::HybridFirst)
}

/// [`https_client_config_with_extra_roots`] with the registry's `key_exchange` setting
/// (`MEDIATORE_REGISTRY_KEY_EXCHANGE` on the guest).
pub fn https_client_config_with_extra_roots_kx(
    pem: &[u8],
    kx: KeyExchange,
) -> Result<rustls::ClientConfig, std::io::Error> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = webpki_roots();
    let mut added = 0;
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|e| std::io::Error::other(format!("registry CA: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| std::io::Error::other(format!("registry CA: {e}")))?;
        added += 1;
    }
    if added == 0 {
        return Err(std::io::Error::other("registry CA holds no certificate"));
    }
    client_config(roots, &[&rustls::version::TLS13], kx)
}

/// The lowest TLS version the guest's egress proxy offers an upstream: a host a policy
/// bundle lists, a system we do not operate. TLS 1.3 unless the operator opts in to 1.2
/// (`MEDIATORE_EGRESS_MIN_TLS=1.2`), for an upstream that has no 1.3, such as an older
/// GitHub Enterprise Server. With 1.2 allowed the proxy still offers 1.3 first, so any
/// upstream that has it gets it; only an upstream that refuses 1.3 falls back.
///
/// It reaches nothing else: the broker, the identity provider, the registry pull and the
/// sandbox leg stay TLS 1.3 only whatever this is set to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpstreamTls {
    /// TLS 1.3 only (the default).
    #[default]
    Tls13,
    /// TLS 1.3 preferred, TLS 1.2 accepted.
    Tls12,
}

impl UpstreamTls {
    fn versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        static TLS13_ONLY: [&rustls::SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
        static TLS13_THEN_12: [&rustls::SupportedProtocolVersion; 2] =
            [&rustls::version::TLS13, &rustls::version::TLS12];
        match self {
            Self::Tls13 => &TLS13_ONLY,
            Self::Tls12 => &TLS13_THEN_12,
        }
    }

    /// The setting as it is written in the environment: `1.3` or `1.2`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tls13 => "1.3",
            Self::Tls12 => "1.2",
        }
    }
}

impl std::fmt::Display for UpstreamTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for UpstreamTls {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "1.3" => Ok(Self::Tls13),
            "1.2" => Ok(Self::Tls12),
            other => Err(format!(
                "{other:?} is not a TLS version setting: write 1.3 or 1.2"
            )),
        }
    }
}

/// The egress proxy's client config for an upstream that carries no CA of its own (a policy
/// bundle's direct egress): the Mozilla roots, plus the CA certificates in `extra_roots_pem`
/// when given (an operator's private PKI, `MEDIATORE_EGRESS_CA`), at the TLS versions `min`
/// allows. With no extra roots and [`UpstreamTls::Tls13`] it is [`https_client_config`].
///
/// # Errors
/// `extra_roots_pem` is given and holds no certificate: the proxy must not start with a CA
/// setting that did nothing.
pub fn egress_upstream_config(
    extra_roots_pem: Option<&[u8]>,
    min: UpstreamTls,
) -> Result<rustls::ClientConfig, std::io::Error> {
    egress_upstream_config_kx(extra_roots_pem, min, KeyExchange::HybridFirst)
}

/// [`egress_upstream_config`] for the routes set `key_exchange: kx`. Under
/// [`KeyExchange::HybridOnly`] it is TLS 1.3 only whatever `min` says: TLS 1.2 has no ML-KEM
/// group, so the operator's 1.2 opt-in could only ever reach such a route classically.
///
/// # Errors
/// As [`egress_upstream_config`].
pub fn egress_upstream_config_kx(
    extra_roots_pem: Option<&[u8]>,
    min: UpstreamTls,
    kx: KeyExchange,
) -> Result<rustls::ClientConfig, std::io::Error> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = webpki_roots();
    if let Some(pem) = extra_roots_pem {
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| std::io::Error::other(format!("egress CA: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| std::io::Error::other(format!("egress CA: {e}")))?;
            added += 1;
        }
        if added == 0 {
            return Err(std::io::Error::other("egress CA holds no certificate"));
        }
    }
    let versions = match kx {
        KeyExchange::HybridFirst => min.versions(),
        KeyExchange::HybridOnly => UpstreamTls::Tls13.versions(),
    };
    client_config(roots, versions, kx)
}

/// The SHA-256 fingerprints (lowercase hex, over the DER) of the CA certificates in `pem`, in
/// order: for a CA bundle read from a `ConfigMap` (ADR-0084 decision 3), logged by fingerprint and
/// never by where it was read. Every PEM block must be a certificate (a private key or anything
/// else beside them is refused, not skipped), there must be at least one, and together they must
/// build the client config [`https_client_config_with_ca`] builds.
///
/// # Errors
/// What is wrong with `pem`, as a message.
pub fn ca_bundle_fingerprints(pem: &[u8]) -> Result<Vec<String>, std::io::Error> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject as _;
    use sha2::{Digest as _, Sha256};

    let text = std::str::from_utf8(pem).map_err(|_| std::io::Error::other("not UTF-8 PEM"))?;
    let blocks = text
        .lines()
        .filter(|l| l.trim_start().starts_with("-----BEGIN "))
        .count();
    let mut fingerprints = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem) {
        let cert = cert.map_err(|e| std::io::Error::other(format!("CA bundle: {e}")))?;
        fingerprints.push(crate::hex::encode(Sha256::digest(cert.as_ref())));
    }
    if fingerprints.len() != blocks {
        return Err(std::io::Error::other(
            "CA bundle holds a PEM block that is not a certificate",
        ));
    }
    https_client_config_with_ca(pem)?;
    Ok(fingerprints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ca_bundle_is_fingerprinted_only_when_every_block_is_a_certificate() {
        use rustls::pki_types::pem::PemObject as _;
        use sha2::{Digest as _, Sha256};
        let one = ca_pem();
        let two = [ca_pem(), ca_pem()].concat();
        let fp = ca_bundle_fingerprints(&one).unwrap();
        assert_eq!(fp.len(), 1);
        assert_eq!(fp[0].len(), 64);
        let der = rustls::pki_types::CertificateDer::from_pem_slice(&one).unwrap();
        assert_eq!(fp[0], crate::hex::encode(Sha256::digest(der.as_ref())));
        assert_eq!(ca_bundle_fingerprints(&two).unwrap().len(), 2);
        let with_key = [
            one.clone(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
        ]
        .concat();
        assert!(
            ca_bundle_fingerprints(&with_key).is_err(),
            "a key beside the CA"
        );
        assert!(ca_bundle_fingerprints(b"").is_err(), "nothing");
        assert!(ca_bundle_fingerprints(b"\xff\xfe").is_err(), "not UTF-8");
        assert!(
            ca_bundle_fingerprints(
                b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"
            )
            .is_err(),
            "not a certificate"
        );
    }

    /// A self-signed CA, PEM-armoured by hand (rcgen is built without `pem`).
    fn ca_pem() -> Vec<u8> {
        use base64::Engine as _;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let body: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            body.join("\n")
        )
        .into_bytes()
    }

    #[test]
    fn a_private_ca_builds_a_config_and_an_empty_or_broken_file_does_not() {
        assert!(https_client_config_with_ca(&ca_pem()).is_ok());
        let err = https_client_config_with_ca(b"").unwrap_err();
        assert!(err.to_string().contains("no certificate"), "{err}");
        assert!(
            https_client_config_with_ca(
                b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"
            )
            .is_err()
        );
    }

    #[test]
    fn installs_aws_lc_rs_once_and_tolerates_repeats() {
        ensure_provider();
        ensure_provider();
        let p = rustls::crypto::CryptoProvider::get_default().expect("a provider");
        // aws-lc-rs is the only provider compiled in (cargo deny bans ring), and with
        // `prefer-post-quantum` its first key exchange group is the ML-KEM hybrid: that
        // is the key share every client we build sends first.
        assert_eq!(
            p.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768),
            "expected X25519MLKEM768 to be preferred"
        );
    }

    #[test]
    fn the_upstream_setting_defaults_to_tls13() {
        assert_eq!(UpstreamTls::default(), UpstreamTls::Tls13);
        assert!(egress_upstream_config(None, UpstreamTls::Tls13).is_ok());
        assert!(egress_upstream_config(None, UpstreamTls::Tls12).is_ok());
    }

    #[test]
    fn the_upstream_setting_parses_1_3_and_1_2_and_refuses_anything_else() {
        assert_eq!("1.3".parse::<UpstreamTls>(), Ok(UpstreamTls::Tls13));
        assert_eq!(" 1.2 ".parse::<UpstreamTls>(), Ok(UpstreamTls::Tls12));
        for bad in ["", "1.1", "1.0", "tls1.2", "3", "TLS12"] {
            assert!(bad.parse::<UpstreamTls>().is_err(), "{bad:?}");
        }
        assert_eq!(UpstreamTls::Tls12.to_string(), "1.2");
    }

    #[test]
    fn upstream_extra_roots_must_hold_a_certificate_and_keep_the_public_roots() {
        let err = egress_upstream_config(Some(b""), UpstreamTls::Tls13).unwrap_err();
        assert!(err.to_string().contains("no certificate"), "{err}");
        assert!(
            egress_upstream_config(
                Some(b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"),
                UpstreamTls::Tls13
            )
            .is_err()
        );
        assert!(egress_upstream_config(Some(&ca_pem()), UpstreamTls::Tls12).is_ok());
    }

    #[test]
    fn the_https_client_offers_mlkem_first() {
        let cfg = https_client_config();
        assert_eq!(
            cfg.crypto_provider().kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    // ---- K-2: the key-exchange setting and the per-connection group log ----

    /// A CA, a leaf for `localhost` it signs, and the CA as PEM: what a far end on a
    /// private PKI presents.
    struct Server {
        ca_pem: Vec<u8>,
        chain: Vec<rustls::pki_types::CertificateDer<'static>>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    fn server_material() -> Server {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        Server {
            ca_pem: ca_cert.pem().into_bytes(),
            chain: vec![leaf.der().clone()],
            key: rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        }
    }

    /// A rustls server offering exactly `groups`: a classical-only far end when that is
    /// X25519 alone, as `mediatore-tls`'s handshake test builds its classical peer.
    fn server_config(
        s: &Server,
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> rustls::ServerConfig {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(s.chain.clone(), s.key.clone_key())
            .unwrap()
    }

    /// Held by every in-memory handshake, so the logging test's handshakes are the only ones
    /// running while it captures.
    static HANDSHAKES: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Run a handshake in memory, no socket: the client's group, or the error that ended it.
    fn handshake(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<Option<rustls::NamedGroup>, rustls::Error> {
        let _one = HANDSHAKES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handshake_held(client, server)
    }

    /// [`handshake`], with [`HANDSHAKES`] already held by the caller.
    fn handshake_held(
        client: rustls::ClientConfig,
        server: rustls::ServerConfig,
    ) -> Result<Option<rustls::NamedGroup>, rustls::Error> {
        use std::sync::Arc;
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut c = rustls::ClientConnection::new(Arc::new(client), name)?;
        let mut s = rustls::ServerConnection::new(Arc::new(server))?;
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut rd = &buf[..];
                while !rd.is_empty() {
                    s.read_tls(&mut rd).unwrap();
                }
                if let Err(e) = s.process_new_packets() {
                    // Hand the server's alert to the client, so the error is the client's.
                    let mut alert = Vec::new();
                    while s.wants_write() {
                        s.write_tls(&mut alert).unwrap();
                    }
                    let mut rd = &alert[..];
                    while !rd.is_empty() {
                        c.read_tls(&mut rd).unwrap();
                    }
                    return Err(c.process_new_packets().err().unwrap_or(e));
                }
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                let mut rd = &buf[..];
                while !rd.is_empty() {
                    c.read_tls(&mut rd).unwrap();
                }
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(c
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name));
            }
        }
        panic!("the handshake did not finish");
    }

    #[test]
    fn the_key_exchange_setting_defaults_to_hybrid_first_and_parses_kebab_case() {
        #[derive(serde::Deserialize)]
        struct Endpoint {
            #[serde(default)]
            key_exchange: KeyExchange,
        }
        assert_eq!(KeyExchange::default(), KeyExchange::HybridFirst);
        let parse = |s: &str| serde_json::from_str::<Endpoint>(s).map(|e| e.key_exchange);
        assert_eq!(parse("{}").unwrap(), KeyExchange::HybridFirst);
        assert_eq!(
            parse(r#"{"key_exchange":"hybrid-first"}"#).unwrap(),
            KeyExchange::HybridFirst
        );
        assert_eq!(
            parse(r#"{"key_exchange":"hybrid-only"}"#).unwrap(),
            KeyExchange::HybridOnly
        );
        for bad in ["classical", "hybrid_only", "HybridOnly", ""] {
            assert!(
                parse(&format!(r#"{{"key_exchange":"{bad}"}}"#)).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(KeyExchange::HybridOnly.to_string(), "hybrid-only");
    }

    #[test]
    fn hybrid_first_offers_the_hybrid_first_and_keeps_a_classical_fallback() {
        let s = server_material();
        let cfg = https_client_config_with_ca_kx(&s.ca_pem, KeyExchange::HybridFirst).unwrap();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
        assert!(groups.len() > 1, "a classical fallback: {groups:?}");
        assert_eq!(
            https_client_config_kx(KeyExchange::HybridFirst)
                .crypto_provider()
                .kx_groups
                .first()
                .map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        // Against a server with the hybrid it is the hybrid; against a classical-only one,
        // the fallback (register row K-2).
        let hybrid = server_config(&s, rustls::crypto::aws_lc_rs::default_provider().kx_groups);
        assert_eq!(
            handshake(cfg.clone(), hybrid).unwrap(),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        let classical = server_config(&s, vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
        assert_eq!(
            handshake(cfg, classical).unwrap(),
            Some(rustls::NamedGroup::X25519)
        );
    }

    #[test]
    fn hybrid_only_offers_the_hybrid_alone_and_refuses_a_classical_only_server() {
        let s = server_material();
        let cfg = https_client_config_with_ca_kx(&s.ca_pem, KeyExchange::HybridOnly).unwrap();
        let groups: Vec<_> = cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups, vec![rustls::NamedGroup::X25519MLKEM768]);
        assert_eq!(
            https_client_config_kx(KeyExchange::HybridOnly)
                .crypto_provider()
                .kx_groups
                .len(),
            1
        );
        let hybrid = server_config(&s, rustls::crypto::aws_lc_rs::default_provider().kx_groups);
        assert_eq!(
            handshake(cfg.clone(), hybrid).unwrap(),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
        // Fail closed: no common group, no session.
        let classical = server_config(&s, vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
        let err = handshake(cfg, classical).expect_err("a classical-only server is refused");
        assert!(
            matches!(
                err,
                rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_refused_handshake_says_why_and_the_setting_is_named_only_when_it_is_the_cause() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("error sending request")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let refused = Outer(std::io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure,
        )));
        let only = connect_failure(&refused, KeyExchange::HybridOnly);
        assert!(only.starts_with("error sending request: "), "{only}");
        assert!(only.contains("HandshakeFailure"), "{only}");
        assert!(only.contains("hybrid-only"), "{only}");
        let first = connect_failure(&refused, KeyExchange::HybridFirst);
        assert!(!first.contains("hybrid-only"), "{first}");
        let other = Outer(std::io::Error::other("connection refused"));
        assert!(
            !connect_failure(&other, KeyExchange::HybridOnly).contains("hybrid-only"),
            "a refused socket is not the setting's doing"
        );
    }

    /// Everything logged at INFO and above while `f` runs, as plain text.
    fn captured(f: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let sink = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn every_connection_logs_its_negotiated_group_once_and_no_key_material() {
        let s = server_material();
        let cfg = https_client_config_with_ca_kx(&s.ca_pem, KeyExchange::HybridFirst).unwrap();
        let hybrid = server_config(&s, rustls::crypto::aws_lc_rs::default_provider().kx_groups);
        let classical = server_config(&s, vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
        // No other handshake runs meanwhile, and the callsites are asked again under this
        // subscriber: one first reached on another thread with no subscriber in scope there
        // is cached as never interesting, which would hide the line.
        let _one = HANDSHAKES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let out = captured(|| {
            tracing::callsite::rebuild_interest_cache();
            handshake_held(cfg.clone(), hybrid).unwrap();
            handshake_held(cfg.clone(), classical).unwrap();
        });
        let lines: Vec<&str> = out.lines().filter(|l| l.contains("tls.group")).collect();
        assert_eq!(lines.len(), 2, "one line per connection: {out}");
        assert!(
            lines[0].contains("tls.group=X25519MLKEM768"),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("tls.post_quantum=true"), "{}", lines[0]);
        assert!(lines[0].contains("tls.server=localhost"), "{}", lines[0]);
        assert!(lines[1].contains("tls.group=X25519 "), "{}", lines[1]);
        assert!(lines[1].contains("tls.post_quantum=false"), "{}", lines[1]);
        assert!(lines[1].contains("K-2"), "{}", lines[1]);
        // The builders every outbound client uses log too, not only the `_kx` ones.
        for cfg in [
            https_client_config(),
            https_client_config_with_ca(&s.ca_pem).unwrap(),
            https_client_config_with_extra_roots(&s.ca_pem).unwrap(),
            egress_upstream_config(Some(&s.ca_pem), UpstreamTls::Tls13).unwrap(),
        ] {
            assert!(
                format!("{:?}", cfg.resumption).contains("GroupLog"),
                "{:?}",
                cfg.resumption
            );
        }
    }

    #[test]
    fn the_key_exchange_setting_parses_from_a_flag_and_is_skipped_when_it_is_the_default() {
        assert_eq!(
            "hybrid-only".parse::<KeyExchange>(),
            Ok(KeyExchange::HybridOnly)
        );
        assert_eq!(
            " hybrid-first ".parse::<KeyExchange>(),
            Ok(KeyExchange::HybridFirst)
        );
        for bad in ["classical", "hybrid_only", ""] {
            let err = bad.parse::<KeyExchange>().unwrap_err();
            assert!(err.contains("hybrid-first or hybrid-only"), "{err}");
        }
        assert!(KeyExchange::HybridFirst.is_hybrid_first());
        assert!(!KeyExchange::HybridOnly.is_hybrid_first());
    }

    #[test]
    fn the_registry_and_egress_builders_take_the_setting_and_hybrid_only_refuses_a_classical_server()
     {
        let s = server_material();
        let classical = || server_config(&s, vec![rustls::crypto::aws_lc_rs::kx_group::X25519]);
        // The extra roots are beside the Mozilla roots, so the test CA verifies the server.
        let registry =
            https_client_config_with_extra_roots_kx(&s.ca_pem, KeyExchange::HybridOnly).unwrap();
        let egress =
            egress_upstream_config_kx(Some(&s.ca_pem), UpstreamTls::Tls13, KeyExchange::HybridOnly)
                .unwrap();
        for cfg in [registry, egress] {
            let groups: Vec<_> = cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, vec![rustls::NamedGroup::X25519MLKEM768]);
            handshake(cfg, classical()).expect_err("a classical-only server is refused");
        }
        // hybrid-first keeps the fallback.
        let registry =
            https_client_config_with_extra_roots_kx(&s.ca_pem, KeyExchange::HybridFirst).unwrap();
        assert_eq!(
            handshake(registry, classical()).unwrap(),
            Some(rustls::NamedGroup::X25519)
        );
        // hybrid-only is TLS 1.3 only, whatever the operator's TLS 1.2 opt-in says: TLS 1.2 has
        // no ML-KEM group, so a 1.2 fallback could only be classical.
        let cfg =
            egress_upstream_config_kx(Some(&s.ca_pem), UpstreamTls::Tls12, KeyExchange::HybridOnly)
                .unwrap();
        // rustls says which versions a config enables only in its `Debug`.
        let one_two = format!("{:?}", rustls::version::TLS12.version);
        let enables_1_2 = |cfg: &rustls::ClientConfig| format!("{cfg:?}").contains(&one_two);
        assert!(!enables_1_2(&cfg), "no TLS 1.2 under hybrid-only");
        assert!(
            enables_1_2(
                &egress_upstream_config_kx(None, UpstreamTls::Tls12, KeyExchange::HybridFirst)
                    .unwrap()
            ),
            "the opt-in stands under hybrid-first"
        );
        assert!(
            https_client_config_with_extra_roots_kx(b"", KeyExchange::HybridOnly).is_err(),
            "no certificate, no config"
        );
    }
}
