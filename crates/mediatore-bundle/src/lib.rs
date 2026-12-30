// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! What it takes to verify a notaio bundle, and to compare an answer with one, for both of its
//! readers: the broker (`mediatore-policy`, ADR-0026) and the guest (ADR-0119).
//!
//! The verifier is notaio's (`sandboxpolicy-bundle`), linked at a release tag and never
//! re-implemented. This crate adds the keys as an operator configures them ([`TrustedKey`]), what
//! must verify under them ([`Trust`], ADR-0085), the bounds checked before any signature is
//! ([`verify_under`]), and the two functions that say what a bundle's rules and direct egress
//! admit ([`rule_covers`], [`direct_egress`]). It is linked into a process that runs as root in
//! every pool VM, so it has no store, no Kubernetes and no async runtime,
//! and adds nothing to the guest but notaio's verifier, which is pure Rust.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use mediatore_proto::{Endpoint, EndpointRule};
use serde::Deserialize;

pub use sandboxpolicy_bundle::conformance::error_name;
pub use sandboxpolicy_bundle::{
    BundleContent, BundleError, BundlePayload, Envelope, MAX_BUNDLE_LIFETIME_SECONDS,
    MAX_ENVELOPE_BYTES, SignatureAlgorithm, SignatureRequirement, TrustedKeys, VerifyOptions,
    verify_bundle,
};

/// The most signatures an envelope may carry. notaio's hybrid is two; a key rotation that signs
/// under the old and the new pair at once is four. An envelope with more is refused before any
/// signature is checked, so the cost of one delivery is bounded whatever the object holds.
pub const MAX_SIGNATURES: usize = 4;

/// The largest payload an envelope may carry, as its base64 text. A bundle object is at most
/// about 1 MiB; a payload of half that is far above any bundle notaio writes, and one above it
/// is refused before any signature is checked.
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024;

/// One key notaio signs bundles with, as configured under `policy.trusted_keys`. An unknown
/// key stops the start: a misspelled `algorithm` would otherwise read as the default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// notaio's key id, `<transit key>:v<version>`, as the envelope's signature names it.
    pub id: String,
    /// The key's algorithm (ADR-0085 decision 1): `ed25519`, the default, so a configuration
    /// written before notaio signed hybrid reads as it did, or `ml-dsa-65`. Configured with the
    /// key, never inferred from its length or from a signature.
    #[serde(default)]
    pub algorithm: SignatureAlgorithm,
    /// The public key, standard base64: 32 bytes for Ed25519, the 1952-byte FIPS 204 encoding
    /// for ML-DSA-65.
    pub public_key: String,
    /// The hybrid pair this key belongs to, a name the operator chooses (`2026-12`). Optional;
    /// when any key names a pair, every key must, each pair holds at most one key of each
    /// algorithm, and under `signatures: hybrid` both halves of a bundle must verify under the
    /// keys of one pair. Without it, any trusted Ed25519 key and any trusted ML-DSA-65 key
    /// complete a hybrid, as before; during a rotation that lists a retired key beside the
    /// current pair, naming the pairs keeps the retired key from completing the current one.
    #[serde(default)]
    pub pair: Option<String>,
}

/// A configured key the broker refuses to start with (ADR-0026 decision 2).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    /// The key id is empty.
    #[error("a trusted key has an empty id")]
    EmptyId,
    /// The same id twice: one of them would silently win.
    #[error("trusted key {0} is listed twice")]
    Duplicate(String),
    /// Not standard base64, or not a key of its configured algorithm (a length that is not the
    /// algorithm's, an Ed25519 key that is not a valid point).
    #[error("trusted key {id}: {reason}")]
    Invalid {
        /// The key's id.
        id: String,
        /// Why it was refused.
        reason: String,
    },
    /// `signatures: hybrid` with no trusted key of one algorithm: every bundle would be refused,
    /// so the start is (ADR-0085 decision 2).
    #[error("signatures: hybrid needs a trusted key of each algorithm, and none is {0}")]
    HybridWithout(String),
    /// Some keys name a pair and this one does not: which pair it completes would be a guess.
    #[error(
        "trusted key {0} names no pair, and other trusted keys do: name a pair on every key or on none"
    )]
    Unpaired(String),
    /// A pair with two keys of one algorithm, or (under `signatures: hybrid`) without a key of
    /// one of them: it could never be the one pair both halves verify under.
    #[error("trusted key pair {pair}: {reason}")]
    Pair {
        /// The pair's name.
        pair: String,
        /// What is wrong with it.
        reason: String,
    },
}

/// The configured keys, ready for verification. Every key is checked against its configured
/// algorithm; any bad one refuses.
///
/// # Errors
/// A [`KeyError`] naming the first key that is empty, listed twice, or not a key of its
/// algorithm.
pub fn trusted_keys(configured: &[TrustedKey]) -> Result<TrustedKeys, KeyError> {
    let mut keys = TrustedKeys::new();
    let mut seen = std::collections::BTreeSet::new();
    for k in configured {
        if k.id.is_empty() {
            return Err(KeyError::EmptyId);
        }
        if !seen.insert(k.id.as_str()) {
            return Err(KeyError::Duplicate(k.id.clone()));
        }
        let invalid = |reason: String| KeyError::Invalid {
            id: k.id.clone(),
            reason,
        };
        let raw = STANDARD
            .decode(k.public_key.trim())
            .map_err(|e| invalid(format!("not standard base64: {e}")))?;
        keys.insert_key(&k.id, k.algorithm, &raw)
            .map_err(|e| invalid(e.to_string()))?;
    }
    Ok(keys)
}

/// What a bundle must carry to be admitted: the trusted keys, and which signatures must verify
/// (ADR-0085). The same for policy and audience bundles.
#[derive(Debug)]
pub struct Trust {
    /// The configured keys, each with its algorithm.
    pub keys: TrustedKeys,
    /// `Any`: one valid signature from a trusted key. `Hybrid`: a valid Ed25519 and a valid
    /// ML-DSA-65 signature, each from a trusted key, so stripping or forging either half
    /// refuses the bundle.
    pub signatures: SignatureRequirement,
    /// The keys of each named pair ([`TrustedKey::pair`]), empty when no key names one. Under
    /// `Hybrid`, a bundle verified by [`keys`](Self::keys) is admitted only if it also verifies
    /// under the keys of one pair alone.
    pub pairs: Vec<TrustedKeys>,
}

/// Keys alone are trusted under `Any`, what the broker did before ADR-0085. Not the default of
/// `policy.signatures`, which is `hybrid` since notaio v0.13.0: a downgrade written by hand.
impl From<TrustedKeys> for Trust {
    fn from(keys: TrustedKeys) -> Self {
        Self {
            keys,
            signatures: SignatureRequirement::Any,
            pairs: Vec::new(),
        }
    }
}

/// [`trusted_keys`] under `signatures` (ADR-0085 decision 2).
///
/// # Errors
/// As [`trusted_keys`], [`KeyError::HybridWithout`] for `Hybrid` with no trusted key of one
/// of the two algorithms, and [`KeyError::Unpaired`] or [`KeyError::Pair`] for pairs that are
/// named on some keys only, or that could not hold one hybrid.
pub fn trust(
    configured: &[TrustedKey],
    signatures: SignatureRequirement,
) -> Result<Trust, KeyError> {
    let keys = trusted_keys(configured)?;
    if signatures == SignatureRequirement::Hybrid {
        for algorithm in SignatureAlgorithm::HYBRID {
            if !configured.iter().any(|k| k.algorithm == algorithm) {
                return Err(KeyError::HybridWithout(algorithm.as_str().to_string()));
            }
        }
    }
    let pairs = pairs(configured, signatures)?;
    Ok(Trust {
        keys,
        signatures,
        pairs,
    })
}

/// The keys of each named pair, checked: a pair on every key or on none, at most one key of
/// each algorithm in a pair, and both algorithms in each pair under `Hybrid`.
fn pairs(
    configured: &[TrustedKey],
    signatures: SignatureRequirement,
) -> Result<Vec<TrustedKeys>, KeyError> {
    if configured.iter().all(|k| k.pair.is_none()) {
        return Ok(Vec::new());
    }
    let mut named: std::collections::BTreeMap<&str, Vec<&TrustedKey>> =
        std::collections::BTreeMap::new();
    for k in configured {
        let pair = k
            .pair
            .as_deref()
            .ok_or_else(|| KeyError::Unpaired(k.id.clone()))?;
        named.entry(pair).or_default().push(k);
    }
    let mut out = Vec::with_capacity(named.len());
    for (pair, members) in named {
        let problem = |reason: String| KeyError::Pair {
            pair: pair.to_string(),
            reason,
        };
        for algorithm in SignatureAlgorithm::HYBRID {
            let n = members.iter().filter(|k| k.algorithm == algorithm).count();
            if n > 1 {
                return Err(problem(format!("{n} keys are {}", algorithm.as_str())));
            }
            if n == 0 && signatures == SignatureRequirement::Hybrid {
                return Err(problem(format!(
                    "no key is {}, and signatures: hybrid needs one of each",
                    algorithm.as_str()
                )));
            }
        }
        let owned: Vec<TrustedKey> = members.into_iter().cloned().collect();
        out.push(trusted_keys(&owned)?);
    }
    Ok(out)
}

/// The verifier's options at `now` under `trust`'s requirement.
#[must_use]
pub fn options_at(trust: &Trust, now: Timestamp) -> VerifyOptions {
    let mut opts = VerifyOptions::at(now);
    opts.signatures = trust.signatures;
    opts
}

/// Refuse an envelope with more than [`MAX_SIGNATURES`] signatures or a payload above
/// [`MAX_PAYLOAD_BYTES`], before any signature is decoded or checked.
fn bounded(envelope: &Envelope) -> Result<(), Unverified> {
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(Unverified::TooManySignatures(envelope.signatures.len()));
    }
    if envelope.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Unverified::PayloadTooLarge(envelope.payload.len()));
    }
    Ok(())
}

/// Why [`verify_under`] refused an envelope. Nothing in it may be used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Unverified {
    /// notaio's verifier refused it.
    #[error(transparent)]
    Bundle(BundleError),
    /// More signatures than [`MAX_SIGNATURES`]: refused before any was checked.
    #[error("the envelope carries {0} signatures, more than {MAX_SIGNATURES}")]
    TooManySignatures(usize),
    /// A payload above [`MAX_PAYLOAD_BYTES`]: refused before any signature was checked.
    #[error("the envelope's payload is {0} bytes, more than {MAX_PAYLOAD_BYTES}")]
    PayloadTooLarge(usize),
    /// A complete hybrid, but not under the keys of any one configured pair.
    #[error("the two halves of the hybrid are not signed by one configured key pair")]
    Unpaired,
}

impl Unverified {
    /// A stable name for logs: notaio's error name for what its verifier refused, otherwise this
    /// crate's.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Bundle(e) => error_name(e),
            Self::TooManySignatures(_) => "TooManySignatures",
            Self::PayloadTooLarge(_) => "PayloadTooLarge",
            Self::Unpaired => "Unpaired",
        }
    }
}

/// Run `verify` (one of notaio's verifiers) on `envelope` under `trust` and `opts`: bounded
/// first, then under every trusted key, then, under `Hybrid` with named pairs, under the keys of
/// one pair. `opts` comes from [`options_at`], which carries `trust`'s requirement.
///
/// # Errors
/// An [`Unverified`] naming the first check that failed.
pub fn verify_under<T>(
    envelope: &Envelope,
    trust: &Trust,
    opts: &VerifyOptions,
    verify: impl Fn(&Envelope, &TrustedKeys, &VerifyOptions) -> Result<T, BundleError>,
) -> Result<T, Unverified> {
    bounded(envelope)?;
    let whole = verify(envelope, &trust.keys, opts).map_err(Unverified::Bundle)?;
    if trust.signatures.is_any() || trust.pairs.is_empty() {
        return Ok(whole);
    }
    trust
        .pairs
        .iter()
        .find_map(|pair| verify(envelope, pair, opts).ok())
        .ok_or(Unverified::Unpaired)
}

/// A direct `egress[]` entry the gateway cannot enforce exactly, and why (ADR-0030 decision 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotServed {
    /// The entry as the bundle spells it.
    pub endpoint: String,
    /// A stable, secret-free reason.
    pub reason: &'static str,
}

/// A bundle's direct `egress[]` sorted into what the gateway can serve and what it cannot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectEgress {
    /// Exact `host:port` entries with a DNS host, lowercased, sorted, deduplicated.
    pub served: Vec<Endpoint>,
    /// Entries refused, in bundle order.
    pub not_served: Vec<NotServed>,
    /// The served endpoints an entry signs `keyExchange: hybrid-only` (notaio ADR-0034,
    /// ADR-0089 decision 4): the proxy offers them X25519MLKEM768 alone. Of two entries for one
    /// endpoint, `hybrid-only` wins.
    pub hybrid_only: std::collections::BTreeSet<Endpoint>,
}

/// Sort `bundle`'s direct `egress[]` (ADR-0030 decision 3). The gateway matches the CONNECT
/// authority exactly and sees no path, so an entry is served only when it is a DNS
/// `host:port` with no wildcard and no `rules`; anything else is reported, never
/// reinterpreted.
#[must_use]
pub fn direct_egress(bundle: &BundlePayload) -> DirectEgress {
    let mut out = DirectEgress::default();
    for entry in &bundle.content.egress {
        let refuse = |reason| NotServed {
            endpoint: entry.endpoint.clone(),
            reason,
        };
        if !entry.rules.is_empty() {
            out.not_served.push(refuse("has_rules"));
            continue;
        }
        let Ok(mut endpoint) = entry.endpoint.parse::<Endpoint>() else {
            out.not_served.push(refuse("not_host_port"));
            continue;
        };
        if endpoint.host.contains('*') {
            out.not_served.push(refuse("wildcard"));
            continue;
        }
        if endpoint.host.parse::<std::net::IpAddr>().is_ok() {
            out.not_served.push(refuse("ip_literal"));
            continue;
        }
        endpoint.host = endpoint.host.to_ascii_lowercase();
        if entry.key_exchange.is_hybrid_only() {
            out.hybrid_only.insert(endpoint.clone());
        }
        out.served.push(endpoint);
    }
    out.served.sort();
    out.served.dedup();
    out
}

/// Whether `ceiling` admits every request `rule` admits (ADR-0053 decision 3): the ceiling of an
/// audience against a namespace's grant. A sound, not complete, test; a covering
/// it cannot prove is `false`, so a grant is refused rather than guessed at.
#[must_use]
pub fn rule_covers(ceiling: &EndpointRule, rule: &EndpointRule) -> bool {
    admits(&ceiling.method, &ceiling.path, &rule.method, &rule.path)
}

/// [`rule_covers`] on the methods and paths themselves: whether every request `r_method` and
/// `r_path` match, `c_method` and `c_path` match too.
#[must_use]
pub fn admits(c_method: &str, c_path: &str, r_method: &str, r_path: &str) -> bool {
    let method = c_method == "*" || c_method.eq_ignore_ascii_case(r_method);
    method && glob_covers(&segments(c_path), &segments(r_path))
}

/// A path split into its non-empty segments, as the proxy matches them.
fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// Whether the glob `a` matches every path the glob `b` matches, segment-wise (`*` one
/// segment, `**` zero or more). Sound, not complete: a `*` or a literal in `a` never covers
/// a `**` in `b`, and a literal never covers a `*`, because `b` then matches paths `a` does
/// not.
fn glob_covers(a: &[&str], b: &[&str]) -> bool {
    match a.split_first() {
        None => b.is_empty(),
        Some((&"**", rest)) => (0..=b.len()).any(|skip| glob_covers(rest, &b[skip..])),
        Some((&"*", rest)) => b
            .split_first()
            .is_some_and(|(head, tail)| *head != "**" && glob_covers(rest, tail)),
        Some((lit, rest)) => b
            .split_first()
            .is_some_and(|(head, tail)| head == lit && glob_covers(rest, tail)),
    }
}
