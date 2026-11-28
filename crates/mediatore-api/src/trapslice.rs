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
//! Built here: the `file` source (decision 2), an operator's JSON catalogue mounted from a
//! Secret of the broker's namespace, re-read while the broker runs. The `bundle` source, signed
//! by notaio, is decided and not built: it needs a notaio kind that does not exist yet.

use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use mediatore_proto::Route;
use mediatore_proto::trip::{
    CREDENTIAL_COUNT, PORT_COUNT, ROUTE_COUNT, TrapCatalogue, TrapGenerator, TrapsBody,
};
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
}

impl Held {
    fn new(catalogue: TrapCatalogue) -> Result<Self, String> {
        catalogue.validate()?;
        // The digest of the parsed catalogue in its one serialisation, so a file that differs
        // only in whitespace or key order is the same version on every replica.
        let canonical = serde_json::to_vec(&catalogue).map_err(|e| e.to_string())?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(digest::digest(&digest::SHA256, &canonical).as_ref());
        Ok(Self { catalogue, digest })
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
    /// The file could not be read or is not a valid catalogue: the last good one is kept.
    Kept(String),
}

/// The deployment's catalogue (ADR-0080 decision 1), one per broker, and the key its slices
/// are chosen under. Only the broker's memory holds it; handlers read slices of it. Its
/// `Debug` shows the path and the [`Summary`], never an entry or the key.
pub struct DeploymentCatalogue {
    /// Where the `file` source reads from; `None` for a catalogue handed in whole (tests).
    path: Option<PathBuf>,
    key: SliceKey,
    held: RwLock<Arc<Held>>,
}

impl std::fmt::Debug for DeploymentCatalogue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentCatalogue")
            .field("path", &self.path)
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
            path: Some(path.to_owned()),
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
            path: None,
            key,
            held: RwLock::new(Arc::new(Held::new(catalogue)?)),
        })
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
        self.path.as_deref()
    }

    /// Read the `file` source again (decision 2): a valid new version replaces the one
    /// served, anything else keeps it.
    pub fn reload(&self) -> Reloaded {
        let Some(path) = &self.path else {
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

    /// Read the file every [`RELOAD_EVERY`], logging a new version and a refused one. Runs
    /// until the broker stops.
    pub async fn watch(self: Arc<Self>) {
        let mut tick = tokio::time::interval(RELOAD_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let this = self.clone();
            let found = tokio::task::spawn_blocking(move || this.reload())
                .await
                .unwrap_or_else(|e| Reloaded::Kept(e.to_string()));
            match found {
                Reloaded::Unchanged => {}
                Reloaded::New(s) => tracing::info!(
                    source = "file",
                    signed = false,
                    digest = %s.digest,
                    ports = s.ports,
                    host_stems = s.host_stems,
                    host_suffixes = s.host_suffixes,
                    variables = s.variables,
                    "a new version of the deployment's trap catalogue is served: each claim is handed a slice of it (tripwires.catalogue, ADR-0080)"
                ),
                Reloaded::Kept(why) => tracing::warn!(
                    source = "file",
                    error = %why,
                    "the deployment's trap catalogue could not be read again: the last good version is kept (tripwires.catalogue, ADR-0080 decision 2)"
                ),
            }
        }
    }

    /// The slice handed to `claim_uid`, whose guest is handed `routes` (decision 4).
    #[must_use]
    pub fn slice(&self, claim_uid: Uuid, routes: &[Route]) -> TrapCatalogue {
        let held = self.current();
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

        TrapCatalogue {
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
        }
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
        let s = cat.slice(Uuid::from_u128(7), &[]);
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
        assert_eq!(short.slice(Uuid::from_u128(7), &[]), long(6), "whole");
        let mid = DeploymentCatalogue::from_catalogue(long(30), key(1)).unwrap();
        let s = mid.slice(Uuid::from_u128(7), &[]);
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
        let first = a.slice(uid, &routes);
        for _ in 0..50 {
            assert_eq!(a.slice(uid, &routes), first);
        }
        assert_eq!(b.slice(uid, &routes), first);
        // Another key chooses another slice; so does another version of the catalogue.
        let other_key = DeploymentCatalogue::from_catalogue(long(64), key(10)).unwrap();
        assert_ne!(other_key.slice(uid, &routes), first);
        let mut v2 = long(64);
        v2.ports.pop();
        let other_version = DeploymentCatalogue::from_catalogue(v2, key(9)).unwrap();
        assert_ne!(
            other_version.slice(uid, &routes).host_stems,
            first.host_stems
        );
    }

    #[test]
    fn two_claims_get_different_slices_of_a_long_catalogue() {
        let cat = DeploymentCatalogue::from_catalogue(long(64), key(3)).unwrap();
        let slices: Vec<TrapCatalogue> = (0..20u128)
            .map(|n| cat.slice(Uuid::from_u128(n), &[]))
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
            seen.extend(cat.slice(Uuid::from_u128(n), &[]).ports);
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
            let s = cat.slice(Uuid::from_u128(n), &routes);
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
            .flat_map(|n| cat.slice(Uuid::from_u128(n), &[]).ports)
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
            raw.slice(Uuid::from_u128(1), &[]),
            from_hex.slice(Uuid::from_u128(1), &[])
        );
        assert_eq!(format!("{:?}", key(1)), "SliceKey([redacted])");
    }

    #[test]
    fn the_file_source_refuses_an_invalid_catalogue_and_a_reload_keeps_the_last_good_one() {
        let dir = tempfile::Builder::new()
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
        assert_eq!(cat.slice(Uuid::from_u128(1), &[]).ports.len(), 10);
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
}
