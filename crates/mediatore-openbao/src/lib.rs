// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The `OpenBao` client (ADR-0015, ADR-0016): the broker logs in at the Kubernetes auth
//! method with its projected `ServiceAccount` token, keeps the `OpenBao` token it gets with
//! its lease, exchanges it again before the lease ends or at once when `OpenBao` answers
//! 403, and makes one transit call at a time (`encrypt`, `decrypt`, `sign`). The transit
//! sealer in `mediatore-store` and the client-assertion signer in `mediatore-entra` are
//! its two callers; neither holds a key, only this leased capability to use one.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// `OpenBao` reached for KV reads alone (ADR-0055 decision 5: a platform audience's credential):
/// the connection and the login of a [`TransitConfig`], with no transit key. The KV mount and
/// path come with each read.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KvConfig {
    /// `https://openbao.example:8200`; `http` only under `dev_mode`.
    pub url: String,
    /// PEM file with the CA certificates `OpenBao`'s certificate chains to.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// The Kubernetes auth role the broker logs in as.
    pub role: String,
    /// Where the Kubernetes auth method is mounted (default `kubernetes`).
    #[serde(default = "default_auth_mount")]
    pub auth_mount: String,
    /// The projected `ServiceAccount` token presented at login.
    #[serde(default = "default_token_file")]
    pub token_file: PathBuf,
    /// The TLS key exchange (roadmap 19, register row K-2): `hybrid-first` (the default)
    /// offers X25519MLKEM768 first and accepts a classical group, `hybrid-only` refuses an
    /// `OpenBao` that does not negotiate the hybrid.
    #[serde(default)]
    pub key_exchange: mediatore_proto::tls::KeyExchange,
}

impl From<&KvConfig> for TransitConfig {
    fn from(kv: &KvConfig) -> Self {
        Self {
            url: kv.url.clone(),
            ca_file: kv.ca_file.clone(),
            mount: default_mount(),
            key: String::new(),
            role: kv.role.clone(),
            auth_mount: kv.auth_mount.clone(),
            token_file: kv.token_file.clone(),
            key_exchange: kv.key_exchange,
        }
    }
}

/// `OpenBao` transit, as configuration (`store.sealing.transit` and
/// `issuers[].entra.transit`). An unknown key stops the start: a misspelled `ca_file` would
/// otherwise trust the public roots for `OpenBao` without a word.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitConfig {
    /// `https://openbao.example:8200`; `http` only under `dev_mode`.
    pub url: String,
    /// PEM file with the CA certificates `OpenBao`'s certificate chains to; when set,
    /// nothing else is trusted for it.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// The transit engine's mount path (default `transit`).
    #[serde(default = "default_mount")]
    pub mount: String,
    /// The transit key: the derived key envelopes are sealed under, or the RSA key that
    /// signs the client assertion.
    pub key: String,
    /// The Kubernetes auth role the broker logs in as.
    pub role: String,
    /// Where the Kubernetes auth method is mounted (default `kubernetes`): the login is
    /// `POST /v1/auth/<auth_mount>/login`. A platform that mounts it per cluster names that mount.
    #[serde(default = "default_auth_mount")]
    pub auth_mount: String,
    /// The projected `ServiceAccount` token (audience `openbao`) presented at login
    /// (default `/var/run/secrets/openbao/token`). Read at every login, since it rotates.
    #[serde(default = "default_token_file")]
    pub token_file: PathBuf,
    /// The TLS key exchange (roadmap 19, register row K-2): `hybrid-first` (the default)
    /// offers X25519MLKEM768 first and accepts a classical group, `hybrid-only` refuses an
    /// `OpenBao` that does not negotiate the hybrid (fail closed).
    #[serde(default)]
    pub key_exchange: mediatore_proto::tls::KeyExchange,
}

fn default_mount() -> String {
    "transit".to_owned()
}
fn default_auth_mount() -> String {
    "kubernetes".to_owned()
}
fn default_token_file() -> PathBuf {
    PathBuf::from("/var/run/secrets/openbao/token")
}

/// What an `OpenBao` call can come back with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `OpenBao` did not answer, or answered 5xx: an outage, not a refusal.
    #[error("openbao unavailable: {0}")]
    Unavailable(String),
    /// The login was refused, or the token was refused twice: a role, policy or token
    /// problem on the broker's side.
    #[error("openbao denied: {0}")]
    Denied(String),
    /// `OpenBao` refused the operation (400): a bad context, a tampered or retired
    /// ciphertext, a missing key, a key of the wrong type. Nothing to retry.
    #[error("openbao rejected the call: {0}")]
    Rejected(String),
    /// The configuration could not be used: an unreadable CA or token file, a client
    /// that would not build.
    #[error("openbao config: {0}")]
    Config(String),
}

/// How long before its lease ends a token is exchanged again.
const TOKEN_RENEW_MARGIN: Duration = Duration::from_secs(60);

/// The longest a login's token is cached, whatever `lease_duration` `OpenBao` answers: its own
/// default maximum TTL (768 h). A longer lease is cached for this long, then the client logs
/// in again.
const MAX_TOKEN_LEASE: Duration = Duration::from_hours(768);

/// When a token leased for `lease` seconds at `now` is to be renewed: `lease` capped at
/// [`MAX_TOKEN_LEASE`], so no answer from `OpenBao` can overflow the clock.
fn lease_expiry(now: Instant, lease: u64) -> Instant {
    let lease = Duration::from_secs(lease).min(MAX_TOKEN_LEASE);
    // `now` plus 32 days fits any clock; `now` if it did not, so the token is renewed at once.
    now.checked_add(lease).unwrap_or(now)
}

/// How long a connection to `OpenBao` may take to open. One that does not open is an outage
/// ([`Error::Unavailable`]), never a call that waits for ever.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How long one call may take from the request to the last byte of the answer. Every call
/// here is one small request and one small answer (a login, a transit operation).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

struct Token {
    value: String,
    expires_at: Instant,
}

/// One `OpenBao` transit mount, reached as the broker's `ServiceAccount`.
pub struct Client {
    http: reqwest::Client,
    base: String,
    mount: String,
    role: String,
    auth_mount: String,
    token_file: PathBuf,
    key_exchange: mediatore_proto::tls::KeyExchange,
    token: tokio::sync::Mutex<Option<Token>>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base", &self.base)
            .field("mount", &self.mount)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// An `OpenBao` error body: `{"errors": ["..."]}`.
fn openbao_errors(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("errors").and_then(|e| e.as_array()).map(|e| {
                e.iter()
                    .filter_map(|m| m.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            })
        })
        .unwrap_or_else(|| body.chars().take(200).collect())
}

impl Client {
    /// Build the client over `ca_file` (or the public roots) and log in once, so a wrong
    /// URL, CA, token file or role fails here. The caller probes the key it needs.
    pub async fn connect(cfg: &TransitConfig) -> Result<Self, Error> {
        Self::connect_with_timeouts(cfg, CONNECT_TIMEOUT, REQUEST_TIMEOUT).await
    }

    /// [`Self::connect`] with the timeouts given, so a test need not wait out the real ones.
    async fn connect_with_timeouts(
        cfg: &TransitConfig,
        connect: Duration,
        request: Duration,
    ) -> Result<Self, Error> {
        mediatore_proto::tls::ensure_provider();
        let tls = match &cfg.ca_file {
            Some(path) => {
                let pem = std::fs::read(path)
                    .map_err(|e| Error::Config(format!("ca_file {}: {e}", path.display())))?;
                mediatore_proto::tls::https_client_config_with_ca_kx(&pem, cfg.key_exchange)
                    .map_err(|e| Error::Config(format!("ca_file: {e}")))?
            }
            None => mediatore_proto::tls::https_client_config_kx(cfg.key_exchange),
        };
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            // Never follow a redirect: a hop would carry `X-Vault-Token` and a login or transit
            // body to wherever it pointed, past the URL the configuration names.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(connect)
            .timeout(request)
            .build()
            .map_err(|e| Error::Config(format!("client: {e}")))?;
        let client = Self {
            http,
            base: cfg.url.trim_end_matches('/').to_owned(),
            mount: cfg.mount.trim_matches('/').to_owned(),
            role: cfg.role.clone(),
            auth_mount: cfg.auth_mount.trim_matches('/').to_owned(),
            token_file: cfg.token_file.clone(),
            key_exchange: cfg.key_exchange,
            token: tokio::sync::Mutex::new(None),
        };
        client.token(true).await?;
        Ok(client)
    }

    /// The mount this client speaks to, as configured (`transit` by default).
    #[must_use]
    pub fn mount(&self) -> &str {
        &self.mount
    }

    /// `POST auth/<auth_mount>/login` with the projected token, read now.
    async fn login(&self) -> Result<Token, Error> {
        let jwt = std::fs::read_to_string(&self.token_file)
            .map_err(|e| Error::Config(format!("token_file {}: {e}", self.token_file.display())))?;
        let resp = self
            .http
            .post(format!("{}/v1/auth/{}/login", self.base, self.auth_mount))
            .json(&serde_json::json!({ "role": self.role, "jwt": jwt.trim() }))
            .send()
            .await
            .map_err(|e| {
                Error::Unavailable(format!(
                    "login: {}",
                    mediatore_proto::tls::connect_failure(&e, self.key_exchange)
                ))
            })?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.is_server_error() {
            return Err(Error::Unavailable(format!(
                "login: {status}: {}",
                openbao_errors(&body)
            )));
        }
        if !status.is_success() {
            return Err(Error::Denied(format!(
                "login refused: {status}: {}",
                openbao_errors(&body)
            )));
        }
        let v: serde_json::Value =
            serde_json::from_str(&body).map_err(|e| Error::Unavailable(format!("login: {e}")))?;
        let auth = v
            .get("auth")
            .ok_or_else(|| Error::Denied("login: no auth in reply".into()))?;
        let value = auth
            .get("client_token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| Error::Denied("login: no client_token".into()))?
            .to_owned();
        let lease = auth
            .get("lease_duration")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        Ok(Token {
            value,
            expires_at: lease_expiry(Instant::now(), lease),
        })
    }

    /// The cached token, exchanged again when it is about to expire or `force` is set.
    async fn token(&self, force: bool) -> Result<String, Error> {
        let mut slot = self.token.lock().await;
        let stale = slot.as_ref().is_none_or(|t| {
            t.expires_at.saturating_duration_since(Instant::now()) < TOKEN_RENEW_MARGIN
        });
        if force || stale {
            *slot = Some(self.login().await?);
        }
        Ok(slot.as_ref().map(|t| t.value.clone()).unwrap_or_default())
    }

    /// One transit call, `POST /v1/<mount>/<op>/<key>`; a 403 is retried once after a
    /// fresh login, since the token may have been revoked or expired early.
    pub async fn call(
        &self,
        op: &str,
        key: &str,
        body: serde_json::Value,
    ) -> Result<serde_json::Value, Error> {
        let url = format!("{}/v1/{}/{op}/{key}", self.base, self.mount);
        self.send(op, &url, Some(&body)).await
    }

    /// The fields of the KV v2 secret at `mount`/`path` (`GET /v1/<mount>/data/<path>`, ADR-0055
    /// decision 5), the object under `data.data`. A path that holds nothing is `Rejected`, a
    /// path the broker's policy does not grant is `Denied`. The answer is never logged.
    pub async fn kv_get(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<serde_json::Map<String, serde_json::Value>, Error> {
        let url = format!(
            "{}/v1/{}/data/{}",
            self.base,
            mount.trim_matches('/'),
            path.trim_matches('/')
        );
        let mut v = self.send("kv read", &url, None).await?;
        match v.pointer_mut("/data/data").map(serde_json::Value::take) {
            Some(serde_json::Value::Object(fields)) => Ok(fields),
            _ => Err(Error::Rejected("kv read: no data in the answer".into())),
        }
    }

    /// One request with the leased token: `POST` with `body`, else `GET`; a 403 retried once
    /// after a fresh login.
    async fn send(
        &self,
        op: &str,
        url: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Error> {
        let mut force = false;
        for _ in 0..2 {
            let token = self.token(force).await?;
            let req = match body {
                Some(b) => self.http.post(url).json(b),
                None => self.http.get(url),
            };
            let resp = req
                .header("X-Vault-Token", token)
                .send()
                .await
                .map_err(|e| Error::Unavailable(format!("{op}: {e}")))?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if status == reqwest::StatusCode::FORBIDDEN && !force {
                force = true;
                continue;
            }
            if status.is_server_error() {
                return Err(Error::Unavailable(format!(
                    "{op}: {status}: {}",
                    openbao_errors(&text)
                )));
            }
            if status == reqwest::StatusCode::FORBIDDEN {
                return Err(Error::Denied(format!(
                    "{op}: permission denied: {}",
                    openbao_errors(&text)
                )));
            }
            if !status.is_success() {
                return Err(Error::Rejected(format!(
                    "{op}: {status}: {}",
                    openbao_errors(&text)
                )));
            }
            return serde_json::from_str(&text)
                .map_err(|e| Error::Unavailable(format!("{op}: {e}")));
        }
        Err(Error::Denied(format!(
            "{op}: permission denied after a fresh login"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn a_lease_of_any_length_is_capped_and_never_overflows() {
        let now = Instant::now();
        assert_eq!(lease_expiry(now, 0), now);
        assert_eq!(lease_expiry(now, 3600), now + Duration::from_secs(3600));
        for lease in [u64::MAX, u64::MAX / 2, MAX_TOKEN_LEASE.as_secs() + 1] {
            assert_eq!(lease_expiry(now, lease), now + MAX_TOKEN_LEASE, "{lease}");
        }
    }

    #[test]
    fn the_transit_config_defaults_to_the_transit_mount_and_the_projected_token() {
        let cfg: TransitConfig = serde_json::from_value(serde_json::json!({
            "url": "https://openbao.home.example:8200", "key": "mediatore", "role": "mediatore"
        }))
        .unwrap();
        assert_eq!(cfg.mount, "transit");
        assert_eq!(
            cfg.auth_mount, "kubernetes",
            "the Kubernetes auth method is mounted at `kubernetes` unless told otherwise"
        );
        assert_eq!(
            cfg.token_file,
            PathBuf::from("/var/run/secrets/openbao/token")
        );
        assert!(cfg.ca_file.is_none());
    }

    #[test]
    fn an_openbao_error_body_is_summarised() {
        assert_eq!(
            openbao_errors(r#"{"errors":["permission denied","and more"]}"#),
            "permission denied; and more"
        );
        assert_eq!(openbao_errors("not json"), "not json");
    }

    /// A listener that accepts every connection and never answers: an `OpenBao` that is up
    /// at the socket and away above it.
    async fn silent_listener() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let held = tokio::spawn(async move {
            let mut sockets = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                sockets.push(socket);
            }
        });
        (url, held)
    }

    #[tokio::test]
    async fn an_openbao_that_never_answers_is_unavailable_within_the_timeout() {
        let (url, held) = silent_listener().await;
        // A private directory, removed when dropped: never the shared temp dir.
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let token_file = dir.path().join("token.jwt");
        std::fs::write(&token_file, "not-a-real-token").unwrap();
        let cfg: TransitConfig = serde_json::from_value(serde_json::json!({
            "url": url, "key": "mediatore", "role": "mediatore", "token_file": token_file,
        }))
        .unwrap();
        let started = Instant::now();
        let out =
            Client::connect_with_timeouts(&cfg, Duration::from_secs(5), Duration::from_millis(200))
                .await;
        let waited = started.elapsed();
        held.abort();
        assert!(
            matches!(out, Err(Error::Unavailable(_))),
            "a call that timed out is an outage, not a refusal"
        );
        assert!(
            waited < Duration::from_secs(5),
            "the call ended with its timeout, it did not wait for an answer"
        );
    }

    #[test]
    fn a_misspelled_transit_key_is_refused() {
        let err = serde_json::from_value::<TransitConfig>(serde_json::json!({
            "url": "https://openbao.home.example:8200", "key": "mediatore", "role": "mediatore",
            "ca": "/etc/openbao/ca.pem",
        }))
        .unwrap_err();
        assert!(err.to_string().contains("unknown field `ca`"), "{err}");
    }

    /// A plain HTTP server on loopback answering every request with `status`, `headers` and
    /// `{}`, and counting the requests it was sent.
    async fn answering(
        status: &'static str,
        headers: String,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (counted, headers) = (counted.clone(), headers.clone());
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut chunk).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reply = format!(
                        "HTTP/1.1 {status}\r\n{headers}content-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (url, hits, task)
    }

    #[tokio::test]
    async fn a_redirect_from_openbao_is_refused_and_never_followed() {
        let (elsewhere, elsewhere_hits, elsewhere_task) = answering("200 OK", String::new()).await;
        let (url, hits, task) = answering(
            "307 Temporary Redirect",
            format!("location: {elsewhere}/v1/auth/kubernetes/login\r\n"),
        )
        .await;
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let token_file = dir.path().join("token.jwt");
        std::fs::write(&token_file, "not-a-real-token").unwrap();
        let cfg: TransitConfig = serde_json::from_value(serde_json::json!({
            "url": url, "key": "mediatore", "role": "mediatore", "token_file": token_file,
        }))
        .unwrap();
        let out = Client::connect(&cfg).await;
        task.abort();
        elsewhere_task.abort();
        assert!(
            out.is_err(),
            "a login answered with a redirect is not a login"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            elsewhere_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the login and its token never reach where the redirect pointed"
        );
    }
}
