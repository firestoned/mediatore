// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The deployment's trap catalogue and the slice of it each claim is handed (ADR-0080).
//!
//! The broker alone reads the catalogue (decision 1). `GET /v1/me` never carries it whole:
//! each claim gets a slice (decision 4), every list a subset of the catalogue's, of
//! `min(n, max(2 x u, ceil(n / 4)))` entries where `n` is the list's length and `u` the upper
//! count of its kind. Which entries is decided by
//! `HMAC-SHA256(slice key, catalogue digest || claim UID)`: every request for one claim, on any
//! replica, gets the same slice, and a new catalogue version changes it. Entries that collide
//! with the claim's own routes are left out before the choice.
//!
//! The slice is computed per request and kept nowhere; neither it, the catalogue's entries nor
//! the key reach a log line. What is logged of a catalogue is its source, a short digest and
//! the per-list counts.
//!
//! Two sources (decision 2), each read again every minute while the broker runs, a failure
//! keeping the last good version: `file`, an operator's JSON catalogue mounted from a Secret of
//! the broker's namespace, unsigned; and `bundle`, notaio's `SandboxTrapCatalogue` (notaio
//! ADR-0033) read from the Secret `<name>-traps` in notaio's namespace, verified under the
//! broker's trusted keys and held to the floor `traps/<name>` (decision 3) before it is served.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use futures::future::BoxFuture;
use jiff::Timestamp;
use mediatore_policy::{Envelope, TRAP_CATALOGUE_OBJECT_SUFFIX, Trust, admit_trap_catalogue};
use mediatore_proto::Route;
use mediatore_proto::trip::{
    CREDENTIAL_COUNT, PORT_COUNT, ROUTE_COUNT, TrapCatalogue, TrapGenerator, TrapsBody,
};
use mediatore_store::ClaimStore;
use uuid::Uuid;

/// The bytes of the slice key.
pub const SLICE_KEY_LEN: usize = 32;
/// How often the `file` source is read again.
pub const RELOAD_EVERY: Duration = Duration::from_secs(60);
/// The most bytes a catalogue file may hold: well above the largest valid catalogue.
pub const MAX_CATALOGUE_FILE_BYTES: u64 = 256 * 1024;
/// Domain separation for the per-entry ranks, so no other HMAC under the same key collides.
const RANK_LABEL: &[u8] = b"mediatore trap slice v1";

/// The key the slice is chosen under (decision 4): 32 random bytes from a Secret of the
/// broker's namespace, read at start. Never printed.
pub struct SliceKey(hmac::Key);

impl std::fmt::Debug for SliceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SliceKey([redacted])")
    }
}

impl SliceKey {
    /// A key from its material: [`SLICE_KEY_LEN`] raw bytes, or twice as many hex characters
    /// (surrounding whitespace ignored), as the local sealer's key is read.
    ///
    /// # Errors
    /// Any other length or encoding. The message names the expected shape, never the bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let shape = || {
            format!(
                "expected {SLICE_KEY_LEN} raw bytes or {} hex characters",
                SLICE_KEY_LEN * 2
            )
        };
        let material: [u8; SLICE_KEY_LEN] = if let Ok(exact) = <[u8; SLICE_KEY_LEN]>::try_from(raw)
        {
            exact
        } else {
            let text = std::str::from_utf8(raw).map_err(|_| shape())?.trim();
            if text.len() != SLICE_KEY_LEN * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(shape());
            }
            let mut out = [0u8; SLICE_KEY_LEN];
            for (i, byte) in out.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| shape())?;
            }
            out
        };
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, &material)))
    }

    /// [`Self::from_bytes`] of a file's content.
    ///
    /// # Errors
    /// The file cannot be read, or holds no key of the expected shape.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_bytes(&raw).map_err(|why| format!("{}: {why}", path.display()))
    }
}

/// A catalogue the broker holds: validated, with the digest of its content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    catalogue: TrapCatalogue,
    digest: [u8; 32],
    /// Under `bundle`: notaio's version and content digest of the bundle it came from.
    signed: Option<(u64, String)>,
    /// Under `bundle`: the bundle's `notAfter`. Past it, the catalogue is not sliced.
    not_after: Option<Timestamp>,
}

impl Held {
    fn new(catalogue: TrapCatalogue) -> Result<Self, String> {
        catalogue.validate()?;
        // The digest of the parsed catalogue in its one serialisation, so a file that differs
        // only in whitespace or key order is the same version on every replica.
        let canonical = serde_json::to_vec(&catalogue).map_err(|e| e.to_string())?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(digest::digest(&digest::SHA256, &canonical).as_ref());
        Ok(Self {
            catalogue,
            digest,
            signed: None,
            not_after: None,
        })
    }

    fn parse(raw: &[u8]) -> Result<Self, String> {
        // serde_json names the line and column of a fault, never the value.
        let catalogue: TrapCatalogue =
            serde_json::from_slice(raw).map_err(|e| format!("not a trap catalogue: {e}"))?;
        Self::new(catalogue)
    }

    fn summary(&self) -> Summary {
        Summary {
            digest: self.digest[..6]
                .iter()
                .fold(String::with_capacity(12), |mut out, b| {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b:02x}");
                    out
                }),
            version: self.signed.as_ref().map(|(v, _)| *v),
            ports: self.catalogue.ports.len(),
            host_stems: self.catalogue.host_stems.len(),
            host_suffixes: self.catalogue.host_suffixes.len(),
            variables: self.catalogue.variables.len(),
        }
    }
}

/// What may be said of a catalogue in a log line: a short digest and the per-list counts,
/// never an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// The first 12 hex characters of the content digest: the version, for a `file` source.
    pub digest: String,
    /// notaio's bundle version, for a `bundle` source.
    pub version: Option<u64>,
    /// How many ports.
    pub ports: usize,
    /// How many host stems.
    pub host_stems: usize,
    /// How many host suffixes.
    pub host_suffixes: usize,
    /// How many variables.
    pub variables: usize,
}

/// What [`DeploymentCatalogue::reload`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reloaded {
    /// The same content.
    Unchanged,
    /// A new version, now served.
    New(Summary),
    /// The source could not be read, or is not a valid catalogue, or (`bundle`) was refused:
    /// the last good one is kept.
    Kept(String),
}

/// Reads the bytes of `traps.dsse.json` in the catalogue's Secret: `Ok(None)` when the Secret
/// or the key is absent. The broker's is a Kubernetes `get` of the one Secret (`main.rs`).
pub type FetchEnvelope =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Option<Vec<u8>>, String>> + Send + Sync>;

/// The `bundle` source (decisions 2 and 3): notaio's signed `SandboxTrapCatalogue`, read from
/// the Secret `<name>-traps` in `namespace`, verified under `trust`, its floor in `store`.
pub struct BundleSource {
    /// notaio's namespace, where the catalogue and its Secret live.
    pub namespace: String,
    /// The `SandboxTrapCatalogue`'s name.
    pub name: String,
    /// `policy.trusted_keys` under `policy.signatures` (ADR-0085).
    pub trust: Trust,
    /// Where the floor `traps/<name>` is kept.
    pub store: Arc<dyn ClaimStore>,
    /// How the envelope is read.
    pub fetch: FetchEnvelope,
}

impl std::fmt::Debug for BundleSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BundleSource")
            .field("namespace", &self.namespace)
            .field("name", &self.name)
            .field("trust", &self.trust)
            .finish_non_exhaustive()
    }
}

impl BundleSource {
    /// The Secret the catalogue is published to.
    #[must_use]
    pub fn secret(&self) -> String {
        format!("{}{TRAP_CATALOGUE_OBJECT_SUFFIX}", self.name)
    }

    /// Read, verify, check the subject, move the floor, and only then hand back the catalogue
    /// (decision 3's order). The message names the Secret and the reason, never an entry.
    async fn read(&self, now: Timestamp) -> Result<Held, String> {
        let secret = self.secret();
        let named = |why: String| format!("Secret {}/{secret}: {why}", self.namespace);
        let raw = (self.fetch)().await.map_err(named)?.ok_or_else(|| {
            named(format!(
                "absent, or without {}",
                mediatore_policy::TRAP_CATALOGUE_KEY
            ))
        })?;
        if raw.len() as u64 > MAX_CATALOGUE_FILE_BYTES {
            return Err(named(format!(
                "larger than {MAX_CATALOGUE_FILE_BYTES} bytes"
            )));
        }
        let envelope: Envelope =
            Envelope::from_json(&raw).map_err(|e| named(format!("not a DSSE envelope: {e}")))?;
        let payload = admit_trap_catalogue(
            self.store.as_ref(),
            &envelope,
            &self.namespace,
            &secret,
            &self.trust,
            now,
        )
        .await
        .map_err(|r| named(format!("refused ({}): {r}", r.code())))?;
        // notaio's type and mediatore's are one wire form (notaio ADR-0033 decision 1): read
        // through JSON, mediatore's unknown fields refused, then validated again.
        let wire =
            serde_json::to_value(&payload.content.traps).map_err(|e| named(e.to_string()))?;
        let catalogue: TrapCatalogue = serde_json::from_value(wire)
            .map_err(|e| named(format!("not a trap catalogue this broker reads: {e}")))?;
        let mut held = Held::new(catalogue).map_err(named)?;
        held.signed = Some((payload.meta.version, payload.content_digest));
        held.not_after = Some(payload.meta.not_after);
        Ok(held)
    }
}

/// Where a [`DeploymentCatalogue`] comes from.
#[derive(Debug)]
enum Source {
    /// Handed in whole, never read again (tests).
    Given,
    /// `file`.
    File(PathBuf),
    /// `bundle`.
    Bundle(BundleSource),
}

/// The deployment's catalogue (ADR-0080 decision 1), one per broker, and the key its slices
/// are chosen under. Only the broker's memory holds it; handlers read slices of it. Its
/// `Debug` shows the path and the [`Summary`], never an entry or the key.
pub struct DeploymentCatalogue {
    source: Source,
    key: SliceKey,
    held: RwLock<Arc<Held>>,
}

impl std::fmt::Debug for DeploymentCatalogue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentCatalogue")
            .field("source", &self.source)
            .field("summary", &self.summary())
            .finish_non_exhaustive()
    }
}

impl DeploymentCatalogue {
    /// The `file` source: a JSON `TrapCatalogue` at `path`, validated to the built-in bounds.
    ///
    /// # Errors
    /// The file cannot be read, is larger than [`MAX_CATALOGUE_FILE_BYTES`], is not a
    /// catalogue, or fails `TrapCatalogue::validate`. The message names the file and the
    /// field, never an entry.
    pub fn from_file(path: &Path, key: SliceKey) -> Result<Self, String> {
        let held = read(path)?;
        Ok(Self {
            source: Source::File(path.to_owned()),
            key,
            held: RwLock::new(Arc::new(held)),
        })
    }

    /// A catalogue handed in whole, never read again.
    ///
    /// # Errors
    /// It fails `TrapCatalogue::validate`.
    pub fn from_catalogue(catalogue: TrapCatalogue, key: SliceKey) -> Result<Self, String> {
        Ok(Self {
            source: Source::Given,
            key,
            held: RwLock::new(Arc::new(Held::new(catalogue)?)),
        })
    }

    /// The `bundle` source (decisions 2 and 3): read, verified and held to its floor now.
    ///
    /// # Errors
    /// The Secret is absent or unreadable, the bundle is refused (an untrusted key, another
    /// payload type, another catalogue, expired, below the floor), or the catalogue is not one
    /// this broker reads. The broker refuses to start on any of them.
    pub async fn from_bundle(
        source: BundleSource,
        key: SliceKey,
        now: Timestamp,
    ) -> Result<Self, String> {
        let held = source.read(now).await?;
        Ok(Self {
            source: Source::Bundle(source),
            key,
            held: RwLock::new(Arc::new(held)),
        })
    }

    /// `file` or `bundle`, for log lines; `given` for a catalogue handed in whole.
    #[must_use]
    pub fn source_name(&self) -> &'static str {
        match self.source {
            Source::Given => "given",
            Source::File(_) => "file",
            Source::Bundle(_) => "bundle",
        }
    }

    /// Read the `bundle` source again at `now` (decisions 2 and 3): a verified new content is
    /// served; the same content re-signed changes nothing; anything refused, and the same
    /// version with another content, keeps the version served.
    pub async fn reload_bundle(&self, now: Timestamp) -> Reloaded {
        let Source::Bundle(b) = &self.source else {
            return Reloaded::Unchanged;
        };
        let fresh = match b.read(now).await {
            Ok(h) => h,
            Err(why) => return Reloaded::Kept(why),
        };
        let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
        let replayed = match (&held.signed, &fresh.signed) {
            (Some((v, d)), Some((fv, fd))) => (v == fv && d != fd).then_some(*v),
            _ => None,
        };
        if let Some(v) = replayed {
            return Reloaded::Kept(format!(
                "Secret {}/{}: version {v} again with another content: refused (ADR-0080 decision 3)",
                b.namespace,
                b.secret()
            ));
        }
        if held.digest == fresh.digest {
            // A refresh of the same content (notaio re-signs before expiry): keep the version
            // current, the slices do not move.
            *held = Arc::new(fresh);
            return Reloaded::Unchanged;
        }
        let summary = fresh.summary();
        *held = Arc::new(fresh);
        Reloaded::New(summary)
    }

    /// Read the source again, whichever it is.
    async fn refresh(self: Arc<Self>) -> Reloaded {
        if matches!(self.source, Source::Bundle(_)) {
            return self.reload_bundle(Timestamp::now()).await;
        }
        let this = self.clone();
        tokio::task::spawn_blocking(move || this.reload())
            .await
            .unwrap_or_else(|e| Reloaded::Kept(e.to_string()))
    }

    fn current(&self) -> Arc<Held> {
        self.held
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// What may be logged of the catalogue served now.
    #[must_use]
    pub fn summary(&self) -> Summary {
        self.current().summary()
    }

    /// The file the catalogue is read from, if any.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.source {
            Source::File(p) => Some(p),
            Source::Given | Source::Bundle(_) => None,
        }
    }

    /// Read the `file` source again (decision 2): a valid new version replaces the one
    /// served, anything else keeps it.
    pub fn reload(&self) -> Reloaded {
        let Source::File(path) = &self.source else {
            return Reloaded::Unchanged;
        };
        match read(path) {
            Err(why) => Reloaded::Kept(why),
            Ok(fresh) => {
                let mut held = self.held.write().unwrap_or_else(PoisonError::into_inner);
                if held.digest == fresh.digest {
                    Reloaded::Unchanged
                } else {
                    let summary = fresh.summary();
                    *held = Arc::new(fresh);
                    Reloaded::New(summary)
                }
            }
        }
    }

    /// Read the source every [`RELOAD_EVERY`], logging a new version and a refused one. Runs
    /// until the broker stops.
    pub async fn watch(self: Arc<Self>) {
        let mut tick = tokio::time::interval(RELOAD_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        let source = self.source_name();
        let signed = matches!(self.source, Source::Bundle(_));
        loop {
            tick.tick().await;
            match self.clone().refresh().await {
                Reloaded::Unchanged => {}
                Reloaded::New(s) => tracing::info!(
                    source,
                    signed,
                    version = ?s.version,
                    digest = %s.digest,
                    ports = s.ports,
                    host_stems = s.host_stems,
                    host_suffixes = s.host_suffixes,
                    variables = s.variables,
                    "a new version of the deployment's trap catalogue is served: each claim is handed a slice of it (tripwires.catalogue, ADR-0080)"
                ),
                Reloaded::Kept(why) => tracing::warn!(
                    source,
                    error = %why,
                    "the deployment's trap catalogue could not be read again: the last good version is kept (tripwires.catalogue, ADR-0080 decision 2)"
                ),
            }
        }
    }

    /// The slice handed to `claim_uid`, whose guest is handed `routes` (decision 4), now.
    ///
    /// # Errors
    /// As [`slice_at`](Self::slice_at).
    pub fn slice(&self, claim_uid: Uuid, routes: &[Route]) -> Result<TrapCatalogue, String> {
        self.slice_at(claim_uid, routes, Timestamp::now())
    }

    /// [`slice`](Self::slice) at `now`.
    ///
    /// # Errors
    /// The catalogue served came from a bundle whose `notAfter` is at or before `now` (no
    /// newer one could be read since): a catalogue past its signed lifetime is not handed out,
    /// as a policy or audience bundle past it is not used.
    pub fn slice_at(
        &self,
        claim_uid: Uuid,
        routes: &[Route],
        now: Timestamp,
    ) -> Result<TrapCatalogue, String> {
        let held = self.current();
        if let Some(not_after) = held.not_after.filter(|t| *t <= now) {
            return Err(format!(
                "the trap catalogue served expired at {not_after} and no newer one was read"
            ));
        }
        let c = &held.catalogue;
        // The seed: HMAC(slice key, digest || claim UID). Each entry's rank is an HMAC under
        // the seed, so the choice depends on the key, the version and the claim alone.
        let mut msg = Vec::with_capacity(32 + 16);
        msg.extend_from_slice(&held.digest);
        msg.extend_from_slice(claim_uid.as_bytes());
        let seed = hmac::Key::new(hmac::HMAC_SHA256, hmac::sign(&self.key.0, &msg).as_ref());

        let hosts: Vec<String> = routes
            .iter()
            .map(|r| r.endpoint.host.to_ascii_lowercase())
            .collect();
        let ports: Vec<u16> = routes
            .iter()
            .flat_map(|r| std::iter::once(r.endpoint.port).chain(r.inject_port))
            .collect();

        Ok(TrapCatalogue {
            ports: choose(&seed, b'p', &c.ports, upper(PORT_COUNT.max), |p| {
                !ports.contains(p)
            }),
            host_stems: choose(&seed, b's', &c.host_stems, upper(ROUTE_COUNT.max), |s| {
                let stem = s.to_ascii_lowercase();
                !hosts
                    .iter()
                    .any(|h| h.split('.').next() == Some(stem.as_str()))
            }),
            host_suffixes: choose(&seed, b'x', &c.host_suffixes, upper(ROUTE_COUNT.max), |x| {
                let suffix = x.to_ascii_lowercase();
                !hosts.iter().any(|h| h.ends_with(&suffix))
            }),
            variables: choose(
                &seed,
                b'v',
                &c.variables,
                upper(CREDENTIAL_COUNT.max),
                |v| !routes.iter().any(|r| serves(v.generator, r)),
            ),
            counts: c.counts,
        })
    }
}

/// Read and validate the catalogue file.
fn read(path: &Path) -> Result<Held, String> {
    let named = |why: String| format!("{}: {why}", path.display());
    let meta = std::fs::metadata(path).map_err(|e| named(e.to_string()))?;
    if meta.len() > MAX_CATALOGUE_FILE_BYTES {
        return Err(named(format!(
            "larger than {MAX_CATALOGUE_FILE_BYTES} bytes"
        )));
    }
    let raw = std::fs::read(path).map_err(|e| named(e.to_string()))?;
    Held::parse(&raw).map_err(named)
}

/// Twice a kind's upper count: the fewest entries a slice keeps of a list that long.
fn upper(max: u8) -> usize {
    2 * usize::from(max)
}

/// How many of a list of `n` entries a slice keeps: `min(n, max(floor, ceil(n / 4)))`.
#[must_use]
pub fn slice_len(n: usize, floor: usize) -> usize {
    n.min(floor.max(n.div_ceil(4)))
}

/// The entries of `list` a slice keeps: those `allowed`, ranked by an HMAC of their position
/// under the seed, the lowest [`slice_len`] of them, in the catalogue's order.
fn choose<T: Clone>(
    seed: &hmac::Key,
    tag: u8,
    list: &[T],
    floor: usize,
    allowed: impl Fn(&T) -> bool,
) -> Vec<T> {
    let keep = slice_len(list.len(), floor);
    let mut ranked: Vec<([u8; 32], usize)> = list
        .iter()
        .enumerate()
        .filter(|(_, entry)| allowed(entry))
        .map(|(i, _)| {
            let mut ctx = hmac::Context::with_key(seed);
            ctx.update(RANK_LABEL);
            ctx.update(&[tag]);
            // The catalogue holds at most 64 entries a list; the position fits in four bytes.
            ctx.update(&u32::try_from(i).unwrap_or(u32::MAX).to_be_bytes());
            let mut rank = [0u8; 32];
            rank.copy_from_slice(ctx.sign().as_ref());
            (rank, i)
        })
        .collect();
    ranked.sort_unstable();
    let mut chosen: Vec<usize> = ranked.into_iter().take(keep).map(|(_, i)| i).collect();
    chosen.sort_unstable();
    chosen.into_iter().map(|i| list[i].clone()).collect()
}

/// Whether `route` is the provider of a credential `generator` draws: a variable of that
/// generator is a variable a routed tool reads, and is left out of the claim's slice. As wide
/// as the guest's own test (a label that contains the provider's name counts): an entry wrongly
/// left out costs one candidate, one wrongly kept is redrawn by the guest.
fn serves(generator: TrapGenerator, route: &Route) -> bool {
    let host = route.endpoint.host.to_ascii_lowercase();
    let has = |word: &str| host.split('.').any(|label| label.contains(word));
    let under = |domain: &str| {
        host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
    };
    match generator {
        TrapGenerator::AwsAccessKeyId | TrapGenerator::AwsSecretAccessKey => {
            has("aws") || has("amazon")
        }
        TrapGenerator::GithubPat | TrapGenerator::GithubFineGrainedPat => {
            has("github") || under("ghcr.io")
        }
        TrapGenerator::GitlabPat => has("gitlab"),
        TrapGenerator::NpmToken => has("npm") || under("yarnpkg.com"),
        TrapGenerator::PypiToken => has("pypi") || under("pythonhosted.org"),
        TrapGenerator::DockerAuth => {
            has("docker")
                || has("registry")
                || under("ghcr.io")
                || under("quay.io")
                || under("gcr.io")
        }
        TrapGenerator::KubeBearer => has("kube") || has("k8s") || route.endpoint.port == 6443,
        TrapGenerator::HfToken => has("huggingface") || under("hf.co"),
        TrapGenerator::OpenaiKey => {
            route.traps_body == TrapsBody::Skip
                || [
                    "openai",
                    "anthropic",
                    "mistral",
                    "cohere",
                    "groq",
                    "openrouter",
                ]
                .iter()
                .any(|word| has(word))
                || under("generativelanguage.googleapis.com")
        }
        TrapGenerator::StripeSecretKey => has("stripe"),
        TrapGenerator::SlackBotToken => has("slack"),
        TrapGenerator::GoogleApiKey => has("google") || has("googleapis"),
        TrapGenerator::AzureStorageConnection => has("azure") || under("windows.net"),
        TrapGenerator::PostgresUrl | TrapGenerator::JwtSecretHex | TrapGenerator::NetrcPassword => {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mediatore_proto::trip::{CountRange, TrapCounts, TrapVariable};
    use mediatore_proto::{Credential, Endpoint};

    const GENERATORS: [TrapGenerator; 4] = [
        TrapGenerator::PostgresUrl,
        TrapGenerator::JwtSecretHex,
        TrapGenerator::NetrcPassword,
        TrapGenerator::StripeSecretKey,
    ];

    fn key(fill: u8) -> SliceKey {
        SliceKey::from_bytes(&[fill; SLICE_KEY_LEN]).unwrap()
    }

    /// A catalogue of `n` entries a list (suffixes capped at their own bound).
    fn long(n: usize) -> TrapCatalogue {
        TrapCatalogue {
            ports: (0..n).map(|i| 20_000 + u16::try_from(i).unwrap()).collect(),
            host_stems: (0..n).map(|i| format!("stem{i}")).collect(),
            host_suffixes: (0..n.min(32))
                .map(|i| format!(".zone{i}.internal"))
                .collect(),
            variables: (0..n)
                .map(|i| TrapVariable {
                    name: format!("TRAP_VAR_{i}"),
                    generator: GENERATORS[i % GENERATORS.len()],
                })
                .collect(),
            counts: Some(TrapCounts {
                ports: Some(CountRange { min: 2, max: 4 }),
                routes: None,
                credentials: None,
            }),
        }
    }

    fn route(host: &str, port: u16) -> Route {
        Route {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            traps_body: TrapsBody::Match,
            audience: Some("a".into()),
            endpoint: Endpoint {
                host: host.into(),
                port,
            },
            rules: vec![],
            ca_pem: None,
            credential: Credential::None,
            credential_header: None,
            inject_port: None,
            pull_only: false,
        }
    }

    fn is_subset<T: PartialEq>(part: &[T], whole: &[T]) -> bool {
        part.iter().all(|e| whole.contains(e))
    }

    #[test]
    fn a_slice_keeps_twice_the_upper_count_or_a_quarter_whichever_is_more() {
        assert_eq!(slice_len(64, 10), 16, "a quarter of a long list");
        assert_eq!(slice_len(64, 12), 16);
        assert_eq!(slice_len(32, 6), 8);
        assert_eq!(
            slice_len(30, 10),
            10,
            "twice the upper count past a quarter"
        );
        assert_eq!(slice_len(10, 10), 10, "a short list is handed whole");
        assert_eq!(slice_len(3, 10), 3);
        assert_eq!(slice_len(0, 10), 0);
        assert_eq!(slice_len(41, 10), 11, "the quarter is rounded up");

        let cat = DeploymentCatalogue::from_catalogue(long(64), key(1)).unwrap();
        let s = cat.slice(Uuid::from_u128(7), &[]).unwrap();
        assert_eq!(s.ports.len(), 16);
        assert_eq!(s.host_stems.len(), 16);
        assert_eq!(s.host_suffixes.len(), 8);
        assert_eq!(s.variables.len(), 16);
        assert_eq!(s.counts, long(64).counts, "counts pass as they are");
        let whole = long(64);
        assert!(is_subset(&s.ports, &whole.ports));
        assert!(is_subset(&s.host_stems, &whole.host_stems));
        assert!(is_subset(&s.host_suffixes, &whole.host_suffixes));
        assert!(is_subset(&s.variables, &whole.variables));
        s.validate().unwrap();

        let short = DeploymentCatalogue::from_catalogue(long(6), key(1)).unwrap();
        assert_eq!(
            short.slice(Uuid::from_u128(7), &[]).unwrap(),
            long(6),
            "whole"
        );
        let mid = DeploymentCatalogue::from_catalogue(long(30), key(1)).unwrap();
        let s = mid.slice(Uuid::from_u128(7), &[]).unwrap();
        assert_eq!(
            (s.ports.len(), s.host_stems.len(), s.variables.len()),
            (10, 8, 12)
        );
    }

    #[test]
    fn every_request_for_one_claim_gets_the_same_slice_on_any_replica() {
        let uid = Uuid::from_u128(0xfeed);
        let routes = [route("api.example.com", 443)];
        // Two replicas: the same key and catalogue, loaded apart.
        let a = DeploymentCatalogue::from_catalogue(long(64), key(9)).unwrap();
        let b = DeploymentCatalogue::from_catalogue(long(64), key(9)).unwrap();
        let first = a.slice(uid, &routes).unwrap();
        for _ in 0..50 {
            assert_eq!(a.slice(uid, &routes).unwrap(), first);
        }
        assert_eq!(b.slice(uid, &routes).unwrap(), first);
        // Another key chooses another slice; so does another version of the catalogue.
        let other_key = DeploymentCatalogue::from_catalogue(long(64), key(10)).unwrap();
        assert_ne!(other_key.slice(uid, &routes).unwrap(), first);
        let mut v2 = long(64);
        v2.ports.pop();
        let other_version = DeploymentCatalogue::from_catalogue(v2, key(9)).unwrap();
        assert_ne!(
            other_version.slice(uid, &routes).unwrap().host_stems,
            first.host_stems
        );
    }

    #[test]
    fn two_claims_get_different_slices_of_a_long_catalogue() {
        let cat = DeploymentCatalogue::from_catalogue(long(64), key(3)).unwrap();
        let slices: Vec<TrapCatalogue> = (0..20u128)
            .map(|n| cat.slice(Uuid::from_u128(n), &[]).unwrap())
            .collect();
        for (i, a) in slices.iter().enumerate() {
            for b in &slices[i + 1..] {
                assert_ne!(a.ports, b.ports);
                assert_ne!(a.host_stems, b.host_stems);
                assert_ne!(a.variables, b.variables);
            }
        }
        // Across many claims, every entry is handed to someone: the choice is spread, not
        // stuck on a few entries.
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..200u128 {
            seen.extend(cat.slice(Uuid::from_u128(n), &[]).unwrap().ports);
        }
        assert_eq!(seen.len(), 64);
    }

    #[test]
    fn a_catalogue_entry_that_names_a_route_of_the_claim_is_never_in_its_slice() {
        let mut c = long(64);
        c.ports.push(8443);
        c.ports.remove(0);
        c.host_stems[0] = "git".into();
        c.host_suffixes[0] = ".home.example".into();
        c.variables[0] = TrapVariable {
            name: "CORP_GITHUB_TOKEN".into(),
            generator: TrapGenerator::GithubPat,
        };
        c.variables[1] = TrapVariable {
            name: "MODEL_KEY".into(),
            generator: TrapGenerator::OpenaiKey,
        };
        let mut model = route("llm.example.com", 443);
        model.traps_body = TrapsBody::Skip;
        let mut injected = route("api.github.com", 443);
        injected.inject_port = Some(3133);
        c.ports[1] = 3133;
        let routes = [route("git.home.example", 8443), injected, model];
        let cat = DeploymentCatalogue::from_catalogue(c, key(5)).unwrap();
        for n in 0..300u128 {
            let s = cat.slice(Uuid::from_u128(n), &routes).unwrap();
            assert!(
                !s.ports.contains(&8443) && !s.ports.contains(&3133) && !s.ports.contains(&443)
            );
            assert!(!s.host_stems.iter().any(|x| x == "git"));
            assert!(!s.host_suffixes.iter().any(|x| x == ".home.example"));
            assert!(
                !s.variables
                    .iter()
                    .any(|v| v.name == "CORP_GITHUB_TOKEN" || v.name == "MODEL_KEY")
            );
            assert_eq!(
                s.ports.len(),
                16,
                "the slice is still full after the filter"
            );
        }
        // With no routes, the same entries are eligible.
        let free: std::collections::BTreeSet<u16> = (0..300u128)
            .flat_map(|n| cat.slice(Uuid::from_u128(n), &[]).unwrap().ports)
            .collect();
        assert!(free.contains(&8443) && free.contains(&3133));
    }

    #[test]
    fn the_key_reads_raw_or_hex_and_refuses_anything_else_without_printing_it() {
        assert!(SliceKey::from_bytes(&[7; 32]).is_ok());
        let hex = "ab".repeat(32);
        assert!(SliceKey::from_bytes(format!("{hex}\n").as_bytes()).is_ok());
        for bad in [&b"short"[..], &[1u8; 31][..], "zz".repeat(32).as_bytes()] {
            let why = SliceKey::from_bytes(bad).unwrap_err();
            assert!(why.contains("expected 32 raw bytes or 64 hex characters"));
        }
        // The same material from hex and from raw bytes chooses the same slice.
        let raw = DeploymentCatalogue::from_catalogue(long(64), key(0xab)).unwrap();
        let from_hex = DeploymentCatalogue::from_catalogue(
            long(64),
            SliceKey::from_bytes(hex.as_bytes()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            raw.slice(Uuid::from_u128(1), &[]).unwrap(),
            from_hex.slice(Uuid::from_u128(1), &[]).unwrap()
        );
        assert_eq!(format!("{:?}", key(1)), "SliceKey([redacted])");
    }

    #[test]
    fn the_file_source_refuses_an_invalid_catalogue_and_a_reload_keeps_the_last_good_one() {
        let dir = mediatore_testkit::tempfile::Builder::new()
            .prefix("trapslice-")
            .tempdir()
            .unwrap()
            .keep();
        let path = dir.join("catalogue.json");
        // Unknown fields, out-of-bound counts and a zero port refuse the start.
        for bad in [
            r#"{"ports":[0]}"#,
            r#"{"ports":[1],"extra":true}"#,
            r#"{"counts":{"ports":{"min":1,"max":9}}}"#,
            "not json",
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(
                DeploymentCatalogue::from_file(&path, key(1)).is_err(),
                "{bad}"
            );
        }
        assert!(DeploymentCatalogue::from_file(&dir.join("absent.json"), key(1)).is_err());

        std::fs::write(&path, serde_json::to_vec(&long(64)).unwrap()).unwrap();
        let cat = DeploymentCatalogue::from_file(&path, key(1)).unwrap();
        let first = cat.summary();
        assert_eq!(
            (
                first.ports,
                first.host_stems,
                first.host_suffixes,
                first.variables
            ),
            (64, 64, 32, 64)
        );
        assert_eq!(first.digest.len(), 12);
        // The same content, reformatted, is the same version.
        std::fs::write(&path, serde_json::to_vec_pretty(&long(64)).unwrap()).unwrap();
        assert_eq!(cat.reload(), Reloaded::Unchanged);
        // A broken file keeps the last good version, and the reason never names an entry.
        std::fs::write(&path, r#"{"ports":[0, 31337]}"#).unwrap();
        match cat.reload() {
            Reloaded::Kept(why) => assert!(!why.contains("31337"), "the reason names no entry"),
            other => panic!("kept, not {other:?}"),
        }
        assert_eq!(cat.summary(), first);
        // A valid new version is served.
        std::fs::write(&path, serde_json::to_vec(&long(40)).unwrap()).unwrap();
        match cat.reload() {
            Reloaded::New(s) => assert_eq!(s.ports, 40),
            other => panic!("new, not {other:?}"),
        }
        assert_eq!(cat.slice(Uuid::from_u128(1), &[]).unwrap().ports.len(), 10);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_debug_of_the_catalogue_names_no_entry_and_no_key() {
        let cat = DeploymentCatalogue::from_catalogue(long(4), key(0x5a)).unwrap();
        let shown = format!("{cat:?}");
        assert!(shown.contains("summary"));
        assert!(
            !shown.contains("stem0") && !shown.contains("TRAP_VAR_0") && !shown.contains("20000")
        );
    }

    // ----- The bundle source (decisions 2 and 3) -----

    mod bundle {
        use super::*;
        use mediatore_policy::{TrustedKey, trusted_keys};
        use mediatore_store::MemoryStore;
        use sandboxpolicy_bundle::{
            BundleMeta, Ed25519Signer, TrapCatalogueBundlePayload, TrapCatalogueContent,
            TrapCatalogueRef, sign_trap_catalogue_bundle_with,
        };
        use std::sync::Mutex;

        type Notaio = mediatore_policy::types::TrapCatalogue;

        fn now() -> Timestamp {
            "2026-12-04T12:00:00Z".parse().unwrap()
        }

        fn notaio(ports: &[u16]) -> Notaio {
            serde_json::from_value(serde_json::json!({
                "ports": ports,
                "host_stems": ["acme-artifacts"],
                "host_suffixes": [".acme-corp.internal"],
                "variables": [{"name": "ACME_DEPLOY_TOKEN", "generator": "jwt_secret_hex"}],
            }))
            .unwrap()
        }

        fn envelope(version: u64, issued_at: Timestamp, ports: &[u16], seed: u8) -> Vec<u8> {
            let p = TrapCatalogueBundlePayload::new(
                BundleMeta {
                    version,
                    issued_at,
                    not_after: issued_at + jiff::SignedDuration::from_mins(15),
                },
                TrapCatalogueContent {
                    catalogue: TrapCatalogueRef {
                        namespace: "notaio-system".into(),
                        name: "deployment".into(),
                        uid: "uid-t1".into(),
                    },
                    traps: notaio(ports),
                },
            )
            .unwrap();
            let env = sign_trap_catalogue_bundle_with(
                &p,
                &[&Ed25519Signer::from_seed("notaio:v1", [seed; 32])],
            )
            .unwrap();
            serde_json::to_vec(&env).unwrap()
        }

        /// A bundle source whose Secret holds what `slot` holds, over `store`.
        fn source(slot: &Arc<Mutex<Option<Vec<u8>>>>, store: &Arc<MemoryStore>) -> BundleSource {
            use base64::Engine as _;
            let public = Ed25519Signer::from_seed("notaio:v1", [7; 32]).verifying_key_bytes();
            let trust = trusted_keys(&[TrustedKey {
                id: "notaio:v1".into(),
                algorithm: mediatore_policy::SignatureAlgorithm::Ed25519,
                public_key: base64::engine::general_purpose::STANDARD.encode(public),
                pair: None,
            }])
            .unwrap()
            .into();
            let slot = slot.clone();
            BundleSource {
                namespace: "notaio-system".into(),
                name: "deployment".into(),
                trust,
                store: store.clone(),
                fetch: Arc::new(move || {
                    let got = slot.lock().unwrap().clone();
                    Box::pin(async move { Ok(got) })
                }),
            }
        }

        #[test]
        fn notaios_wire_form_reads_as_mediatores_catalogue_for_every_generator() {
            // notaio ADR-0033 decision 1: one wire form. Every generator of mediatore's set, a
            // full counts block, both directions, byte for byte.
            let names = [
                "aws_access_key_id",
                "aws_secret_access_key",
                "github_pat",
                "github_fine_grained_pat",
                "gitlab_pat",
                "npm_token",
                "pypi_token",
                "docker_auth",
                "kube_bearer",
                "hf_token",
                "openai_key",
                "stripe_secret_key",
                "slack_bot_token",
                "google_api_key",
                "azure_storage_connection",
                "postgres_url",
                "jwt_secret_hex",
                "netrc_password",
            ];
            let variables: Vec<serde_json::Value> = names
                .iter()
                .enumerate()
                .map(|(i, g)| serde_json::json!({"name": format!("V{i}"), "generator": g}))
                .collect();
            let wire = serde_json::json!({
                "ports": [1, 65535],
                "host_stems": ["a"],
                "host_suffixes": [".b.c"],
                "variables": variables,
                "counts": {"ports": {"min": 2, "max": 5}, "routes": {"min": 1, "max": 3},
                           "credentials": {"min": 3, "max": 6}},
            });
            let theirs: Notaio = serde_json::from_value(wire.clone()).unwrap();
            let ours: TrapCatalogue = serde_json::from_value(wire).unwrap();
            assert_eq!(
                serde_json::to_string(&theirs).unwrap(),
                serde_json::to_string(&ours).unwrap()
            );
            let empty: Notaio = serde_json::from_str("{}").unwrap();
            let ours_empty: TrapCatalogue = serde_json::from_str("{}").unwrap();
            assert_eq!(
                serde_json::to_string(&empty).unwrap(),
                serde_json::to_string(&ours_empty).unwrap()
            );
            assert!(theirs.validate().is_ok() && ours.validate().is_ok());
        }

        #[tokio::test]
        async fn the_bundle_source_refuses_the_start_on_a_missing_forged_or_older_bundle() {
            let store = Arc::new(MemoryStore::default());
            let slot = Arc::new(Mutex::new(None));
            let err = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap_err();
            assert!(
                err.contains("notaio-system/deployment-traps") && err.contains("absent"),
                "{err}"
            );

            *slot.lock().unwrap() = Some(envelope(1, now(), &[47311], 9));
            let err = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap_err();
            assert!(err.contains("NoValidSignature"), "{err}");
            assert!(!err.contains("47311") && !err.contains("ACME"), "{err}");

            *slot.lock().unwrap() = Some(b"{not json".to_vec());
            assert!(
                DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                    .await
                    .is_err()
            );

            // v2 accepted, then a broker restarted with v1 in the Secret refuses to start.
            *slot.lock().unwrap() = Some(envelope(2, now(), &[47311], 7));
            let cat = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap();
            assert_eq!(cat.source_name(), "bundle");
            assert_eq!(cat.summary().version, Some(2));
            assert_eq!(
                cat.slice_at(Uuid::from_u128(1), &[], now()).unwrap().ports,
                vec![47311]
            );
            *slot.lock().unwrap() = Some(envelope(1, now(), &[47311, 47312], 7));
            let err = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap_err();
            assert!(err.contains("Downgrade"), "{err}");
            let shown = format!("{cat:?}");
            assert!(
                shown.contains("deployment") && !shown.contains("acme"),
                "{shown}"
            );
        }

        #[tokio::test]
        async fn a_bundle_reload_keeps_the_last_good_catalogue_and_serves_a_new_one() {
            let store = Arc::new(MemoryStore::default());
            let slot = Arc::new(Mutex::new(Some(envelope(2, now(), &[47311], 7))));
            let cat = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap();
            let first = cat.summary();
            let later = now() + jiff::SignedDuration::from_mins(5);

            // notaio's refresh: the same content re-signed.
            *slot.lock().unwrap() = Some(envelope(2, later, &[47311], 7));
            assert_eq!(cat.reload_bundle(later).await, Reloaded::Unchanged);
            // Forged, older, gone, expired, or the same version with another content: kept.
            for (bytes, at, reason) in [
                (Some(envelope(3, later, &[1], 9)), later, "NoValidSignature"),
                (Some(envelope(1, later, &[1], 7)), later, "Downgrade"),
                (None, later, "absent"),
                (
                    Some(envelope(3, now(), &[1], 7)),
                    now() + jiff::SignedDuration::from_hours(1),
                    "Expired",
                ),
                (
                    Some(envelope(2, later, &[2], 7)),
                    later,
                    "ConflictingContent",
                ),
            ] {
                *slot.lock().unwrap() = bytes;
                match cat.reload_bundle(at).await {
                    Reloaded::Kept(why) => assert!(why.contains(reason), "{reason}: {why}"),
                    other => panic!("{reason}: kept, not {other:?}"),
                }
                assert_eq!(cat.summary(), first);
            }
            // A new version is served, and logged by its version.
            *slot.lock().unwrap() = Some(envelope(3, later, &[47311, 47312], 7));
            match cat.reload_bundle(later).await {
                Reloaded::New(s) => assert_eq!((s.version, s.ports), (Some(3), 2)),
                other => panic!("new, not {other:?}"),
            }
        }

        /// A catalogue whose bundle passed its `notAfter`, with no newer one read since, is
        /// not sliced: a refused re-read keeps it held, but nothing is handed out from it.
        #[tokio::test]
        async fn a_catalogue_past_its_not_after_yields_no_slice() {
            let store = Arc::new(MemoryStore::default());
            let slot = Arc::new(Mutex::new(Some(envelope(2, now(), &[47311], 7))));
            let cat = DeploymentCatalogue::from_bundle(source(&slot, &store), key(1), now())
                .await
                .unwrap();
            // `envelope` signs for 15 minutes.
            let inside = now() + jiff::SignedDuration::from_mins(14);
            let past = now() + jiff::SignedDuration::from_mins(15);
            assert_eq!(
                cat.slice_at(Uuid::from_u128(1), &[], inside).unwrap().ports,
                vec![47311]
            );
            // notaio is gone: the re-read is refused and the last good version kept.
            *slot.lock().unwrap() = None;
            assert!(matches!(cat.reload_bundle(past).await, Reloaded::Kept(_)));
            let err = cat.slice_at(Uuid::from_u128(1), &[], past).unwrap_err();
            assert!(err.contains("expired"), "{err}");
            assert!(!err.contains("47311") && !err.contains("ACME"), "{err}");

            // A newer bundle read again is sliced again.
            let later = now() + jiff::SignedDuration::from_mins(16);
            *slot.lock().unwrap() = Some(envelope(3, later, &[47311, 47312], 7));
            assert!(matches!(cat.reload_bundle(later).await, Reloaded::New(_)));
            assert!(cat.slice_at(Uuid::from_u128(1), &[], later).is_ok());
        }
    }
}
