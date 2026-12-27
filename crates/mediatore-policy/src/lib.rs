// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! notaio's policy bundles as the broker reads them (ADR-0026).
//!
//! The verifier and the version floor's rule are notaio's (`sandboxpolicy-bundle`), linked at
//! a release tag and never re-implemented here (decision 1). This crate adds what is the
//! broker's: the trusted keys come from its configuration (decision 2), and the floor lives in
//! the store, moved by a compare and set so replicas cannot race it down (decisions 4 and 5).
//! [`admit`] is the one way in: verify, decide the floor, persist it, and only then hand back
//! the payload. [`admit_audience`] is the same for an audience bundle (ADR-0055), under the same
//! keys and in the same store. Each key carries its algorithm, and [`Trust`] says whether one
//! signature is enough or both halves of notaio's hybrid must verify (ADR-0085).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use mediatore_store::{ClaimStore, PolicyFloor, StoreError};
use sandboxpolicy_bundle::conformance::error_name;
use sandboxpolicy_bundle::floor::{
    FloorEntry, audience_floor_name, check_audience, check_policy, check_trap_catalogue,
    next_audience_floor, next_floor, next_trap_catalogue_floor, trap_catalogue_floor_name,
};
use sandboxpolicy_bundle::{
    BundleError, VerifyOptions, verify_audience_bundle, verify_bundle, verify_trap_catalogue_bundle,
};
use serde::Deserialize;

pub use sandboxpolicy_bundle::{
    AUDIENCE_PAYLOAD_TYPE, AudienceBundlePayload, BundleContent, BundlePayload, Envelope,
    SchemaVersion, SignatureAlgorithm, SignatureRequirement, TRAP_CATALOGUE_PAYLOAD_TYPE,
    TrapCatalogueBundlePayload, TrustedKeys, ca_sha256_problem,
};
/// The parts of a bundle's content (an audience grant, an egress rule, a lease), notaio's.
pub use sandboxpolicy_types as types;

/// How many times [`admit`] reads and decides again after losing a race for the floor.
const ATTEMPTS: usize = 3;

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
fn options(trust: &Trust, now: Timestamp) -> VerifyOptions {
    let mut opts = VerifyOptions::at(now);
    opts.signatures = trust.signatures;
    opts
}

/// Refuse an envelope with more than [`MAX_SIGNATURES`] signatures or a payload above
/// [`MAX_PAYLOAD_BYTES`], before any signature is decoded or checked.
fn bounded(envelope: &Envelope) -> Result<(), Refusal> {
    if envelope.signatures.len() > MAX_SIGNATURES {
        return Err(Refusal::TooManySignatures(envelope.signatures.len()));
    }
    if envelope.payload.len() > MAX_PAYLOAD_BYTES {
        return Err(Refusal::PayloadTooLarge(envelope.payload.len()));
    }
    Ok(())
}

/// Run `verify` (one of notaio's verifiers) on `envelope` under `trust`: bounded first, then
/// under every trusted key, then, under `Hybrid` with named pairs, under the keys of one pair.
/// The checks run where they leave the runtime's worker to its other tasks ([`off_the_worker`]).
fn verified<T>(
    envelope: &Envelope,
    trust: &Trust,
    now: Timestamp,
    verify: impl Fn(&Envelope, &TrustedKeys, &VerifyOptions) -> Result<T, BundleError>,
) -> Result<T, Refusal> {
    bounded(envelope)?;
    let opts = options(trust, now);
    off_the_worker(|| {
        let whole = verify(envelope, &trust.keys, &opts).map_err(Refusal::Bundle)?;
        if trust.signatures.is_any() || trust.pairs.is_empty() {
            return Ok(whole);
        }
        trust
            .pairs
            .iter()
            .find_map(|pair| verify(envelope, pair, &opts).ok())
            .ok_or(Refusal::Unpaired)
    })
}

/// Run `f` so that the other tasks of the worker it is called on move to another worker
/// meanwhile (`block_in_place`), on a multi-threaded runtime; inline anywhere else (a test's
/// current-thread runtime, no runtime).
fn off_the_worker<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Why a bundle was not admitted. Nothing about it was used, and the floor did not move.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// notaio's verifier or floor rule refused it.
    #[error(transparent)]
    Bundle(BundleError),
    /// The bundle names a policy in another namespace than the one it was read from: a copy,
    /// never the policy's own.
    #[error("a bundle for {bundle} found in namespace {found}")]
    Misplaced {
        /// The namespace the payload names.
        bundle: String,
        /// The namespace it was read from.
        found: String,
    },
    /// The floor could not be read or written.
    #[error("store: {0}")]
    Store(StoreError),
    /// Other replicas kept moving the floor; the next delivery of the bundle tries again.
    #[error("the floor of {0} kept moving")]
    Contended(String),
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

impl Refusal {
    /// A stable name for logs: notaio's error name (as its conformance vectors spell it) for
    /// a bundle it refused, otherwise this crate's.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Bundle(e) => error_name(e),
            Self::Misplaced { .. } => "Misplaced",
            Self::Store(_) => "Store",
            Self::Contended(_) => "Contended",
            Self::TooManySignatures(_) => "TooManySignatures",
            Self::PayloadTooLarge(_) => "PayloadTooLarge",
            Self::Unpaired => "Unpaired",
        }
    }
}

fn entry(f: &PolicyFloor) -> FloorEntry {
    FloorEntry {
        uid: f.uid.clone(),
        version: f.version,
        issued_at: f.issued_at,
    }
}

/// The object notaio writes a policy's bundle to: `<policy>-bundle`. Its name is the policy a consumer asks for.
pub const POLICY_OBJECT_SUFFIX: &str = "-bundle";

/// The object notaio writes an audience's bundle to: `<audience>-audience`.
pub const AUDIENCE_OBJECT_SUFFIX: &str = "-audience";

/// The Secret notaio writes the deployment's trap catalogue to: `<catalogue>-traps`, in notaio's
/// own namespace (notaio ADR-0033, ADR-0080 decision 2).
pub const TRAP_CATALOGUE_OBJECT_SUFFIX: &str = "-traps";

/// The key of the envelope in that Secret.
pub const TRAP_CATALOGUE_KEY: &str = "traps.dsse.json";

/// The subject a `ConfigMap` named `configmap` in `namespace` is for, by notaio's naming: the name without `suffix`.
/// An object notaio would not have written (no suffix, or nothing before it) is for no subject at all, and whatever
/// bundle it holds is refused as `WrongSubject`.
fn subject_of<'a>(namespace: &str, configmap: &'a str, suffix: &str) -> Result<&'a str, Refusal> {
    configmap
        .strip_suffix(suffix)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Refusal::Bundle(BundleError::WrongSubject {
                expected: format!("an object named <name>{suffix} in {namespace}"),
                got: format!("{namespace}/{configmap}"),
            })
        })
}

/// Verify `envelope`, read from the `ConfigMap` `configmap` in `namespace`, decide its policy's version floor
/// with notaio's rule, persist the new floor, and only then return the payload (ADR-0026
/// decision 4). A bundle that comes back is one the broker may act on and will never forget
/// having seen; anything else is a [`Refusal`] and left the floor where it was.
///
/// # Errors
/// A [`Refusal`]: forged, expired, signed to live longer than a day, a downgrade or a stale incarnation
/// (`Bundle`); without a signature `trust` requires, a stripped or forged half of a hybrid included
/// (`Bundle(HybridIncomplete)`, ADR-0085); a copy in the wrong namespace (`Misplaced`); a bundle of another policy
/// than the one its object is named for (`Bundle(WrongSubject)`, notaio's subject check, v0.8.0-rc.1); a store
/// failure (`Store`); a floor that kept moving under other replicas (`Contended`).
pub async fn admit(
    store: &dyn ClaimStore,
    envelope: &Envelope,
    namespace: &str,
    configmap: &str,
    trust: &Trust,
    now: Timestamp,
) -> Result<BundlePayload, Refusal> {
    let payload = verified(envelope, trust, now, verify_bundle)?;
    let policy = &payload.content.policy;
    placed(&policy.namespace, &policy.name, namespace)?;
    check_policy(
        &payload,
        namespace,
        subject_of(namespace, configmap, POLICY_OBJECT_SUFFIX)?,
    )
    .map_err(Refusal::Bundle)?;
    hold_floor(store, &policy.namespace, &policy.name, |held| {
        next_floor(held, &payload)
    })
    .await?;
    Ok(payload)
}

/// [`admit`] for an audience bundle (ADR-0055 decision 1): notaio's audience verifier, which
/// refuses a policy bundle by its payload type, and a floor per audience kept in the same store
/// under notaio's [`audience_floor_name`], which no policy name can take.
///
/// # Errors
/// As [`admit`].
pub async fn admit_audience(
    store: &dyn ClaimStore,
    envelope: &Envelope,
    namespace: &str,
    configmap: &str,
    trust: &Trust,
    now: Timestamp,
) -> Result<AudienceBundlePayload, Refusal> {
    let payload = verified(envelope, trust, now, verify_audience_bundle)?;
    let audience = &payload.content.audience;
    placed(&audience.namespace, &audience.name, namespace)?;
    check_audience(
        &payload,
        namespace,
        subject_of(namespace, configmap, AUDIENCE_OBJECT_SUFFIX)?,
    )
    .map_err(Refusal::Bundle)?;
    let floor_name = audience_floor_name(&audience.name);
    hold_floor(store, &audience.namespace, &floor_name, |held| {
        next_audience_floor(held, &payload)
    })
    .await?;
    Ok(payload)
}

/// [`admit`] for the deployment's trap catalogue (ADR-0080 decisions 2 and 3): notaio's
/// catalogue verifier under the broker's trusted keys and `policy.signatures` (ADR-0085, as for
/// policy and audience bundles), which refuses every other payload type (a
/// policy or audience bundle included) and a catalogue past the consumer's bounds; the subject
/// check, against the Secret `secret` in `namespace` it was read from; and the floor
/// `traps/<name>` in the same store, under notaio's rule, persisted before the payload comes
/// back.
///
/// # Errors
/// As [`admit`].
pub async fn admit_trap_catalogue(
    store: &dyn ClaimStore,
    envelope: &Envelope,
    namespace: &str,
    secret: &str,
    trust: &Trust,
    now: Timestamp,
) -> Result<TrapCatalogueBundlePayload, Refusal> {
    let payload = verified(envelope, trust, now, verify_trap_catalogue_bundle)?;
    let catalogue = &payload.content.catalogue;
    placed(&catalogue.namespace, &catalogue.name, namespace)?;
    check_trap_catalogue(
        &payload,
        namespace,
        subject_of(namespace, secret, TRAP_CATALOGUE_OBJECT_SUFFIX)?,
    )
    .map_err(Refusal::Bundle)?;
    let floor_name = trap_catalogue_floor_name(&catalogue.name);
    hold_floor(store, &catalogue.namespace, &floor_name, |held| {
        next_trap_catalogue_floor(held, &payload)
    })
    .await?;
    Ok(payload)
}

/// A bundle is its object's own only in the namespace it names.
fn placed(bundle_ns: &str, bundle_name: &str, found: &str) -> Result<(), Refusal> {
    if bundle_ns == found {
        return Ok(());
    }
    Err(Refusal::Misplaced {
        bundle: format!("{bundle_ns}/{bundle_name}"),
        found: found.to_string(),
    })
}

/// Decide the floor of `namespace`/`name` from what the store holds and persist it by compare
/// and set, deciding again after a lost race.
async fn hold_floor(
    store: &dyn ClaimStore,
    namespace: &str,
    name: &str,
    decide: impl Fn(Option<&FloorEntry>) -> Result<FloorEntry, BundleError>,
) -> Result<(), Refusal> {
    for _ in 0..ATTEMPTS {
        let held = store
            .get_policy_floor(namespace, name)
            .await
            .map_err(Refusal::Store)?;
        let decided = decide(held.as_ref().map(entry).as_ref()).map_err(Refusal::Bundle)?;
        let next = PolicyFloor {
            namespace: namespace.to_string(),
            name: name.to_string(),
            uid: decided.uid,
            version: decided.version,
            issued_at: decided.issued_at,
        };
        if held.as_ref() == Some(&next) {
            // A re-delivery that leaves the floor as it is: nothing to write.
            return Ok(());
        }
        match store.advance_policy_floor(held.as_ref(), next).await {
            Ok(()) => return Ok(()),
            Err(StoreError::Conflict(_)) => {}
            Err(e) => return Err(Refusal::Store(e)),
        }
    }
    Err(Refusal::Contended(format!("{namespace}/{name}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mediatore_store::MemoryStore;
    use sandboxpolicy_bundle::conformance::{self, AudienceSuite, Expect, Suite, Vector};

    fn suite() -> Suite {
        conformance::suite().expect("notaio's vectors parse")
    }

    fn configured(suite: &Suite) -> Vec<TrustedKey> {
        suite
            .trusted_keys
            .iter()
            .map(|k| TrustedKey {
                id: k.key_id.clone(),
                algorithm: k.algorithm,
                public_key: k.public_key.clone(),
                pair: None,
            })
            .collect()
    }

    fn floor_of(suite: &Suite, e: &FloorEntry) -> PolicyFloor {
        PolicyFloor {
            namespace: suite.policy.namespace.clone(),
            name: suite.policy.name.clone(),
            uid: e.uid.clone(),
            version: e.version,
            issued_at: e.issued_at,
        }
    }

    /// One vector through exactly the calls the broker makes: the configured keys, a store
    /// seeded with the vector's floor, [`admit`].
    async fn check(suite: &Suite, keys: &Trust, v: &Vector) -> Result<(), String> {
        let store = MemoryStore::default();
        let held = v.floor.as_ref().map(|e| floor_of(suite, e));
        if let Some(h) = &held {
            store
                .advance_policy_floor(None, h.clone())
                .await
                .map_err(|e| e.to_string())?;
        }
        let (ns, name) = (&suite.policy.namespace, &suite.policy.name);
        let outcome = admit(
            &store,
            &v.envelope,
            ns,
            &format!("{name}-bundle"),
            keys,
            v.now,
        )
        .await;
        let after = store
            .get_policy_floor(ns, name)
            .await
            .map_err(|e| e.to_string())?;
        match (&v.expect, outcome) {
            (
                Expect::Accepted {
                    version,
                    floor_after,
                },
                Ok(p),
            ) => {
                if p.meta.version != *version {
                    return Err(format!(
                        "accepted version {}, not {version}",
                        p.meta.version
                    ));
                }
                if after != Some(floor_of(suite, floor_after)) {
                    return Err(format!("floor after is {after:?}, not {floor_after:?}"));
                }
                Ok(())
            }
            (Expect::Refused { error }, Err(r)) if r.code() == error => {
                if after != held {
                    return Err("a refused bundle moved the floor".into());
                }
                Ok(())
            }
            (expect, got) => Err(format!(
                "expected {expect:?}, got {:?}",
                got.map(|p| p.meta.version).map_err(|r| r.code())
            )),
        }
    }

    /// Every vector through [`check`]: the names of those whose verdict the broker did not reach.
    async fn failures(suite: &Suite, keys: &Trust) -> Vec<String> {
        let mut failed = Vec::new();
        for v in &suite.vectors {
            if let Err(why) = check(suite, keys, v).await {
                failed.push(format!("{}: {why}", v.name));
            }
        }
        failed
    }

    // ----- ADR-0080 decisions 2 and 3: the trap catalogue bundle -----

    mod traps {
        use super::super::*;
        use mediatore_store::MemoryStore;
        use sandboxpolicy_bundle::{
            BundleMeta, Ed25519Signer, PolicyRef, ProfileRef, Subjects, TrapCatalogueContent,
            TrapCatalogueRef, sign_bundle_with, sign_trap_catalogue_bundle_with,
        };
        use sandboxpolicy_types::{TrapCatalogue, TrapGenerator, TrapVariable};

        const NS: &str = "notaio-system";
        const NAME: &str = "deployment";
        const SECRET: &str = "deployment-traps";

        fn now() -> Timestamp {
            "2026-12-04T12:00:00Z".parse().unwrap()
        }

        fn signer(seed: u8) -> Ed25519Signer {
            Ed25519Signer::from_seed("notaio:v1", [seed; 32])
        }

        fn keys() -> Trust {
            trusted_keys(&[TrustedKey {
                id: "notaio:v1".into(),
                algorithm: SignatureAlgorithm::Ed25519,
                public_key: STANDARD.encode(signer(7).verifying_key_bytes()),
                pair: None,
            }])
            .unwrap()
            .into()
        }

        fn meta(version: u64, issued_at: Timestamp) -> BundleMeta {
            BundleMeta {
                version,
                issued_at,
                not_after: issued_at + jiff::SignedDuration::from_mins(15),
            }
        }

        fn catalogue(uid: &str, ports: Vec<u16>) -> TrapCatalogueContent {
            TrapCatalogueContent {
                catalogue: TrapCatalogueRef {
                    namespace: NS.into(),
                    name: NAME.into(),
                    uid: uid.into(),
                },
                traps: TrapCatalogue {
                    ports,
                    variables: vec![TrapVariable {
                        name: "ACME_DEPLOY_TOKEN".into(),
                        generator: TrapGenerator::JwtSecretHex,
                    }],
                    ..TrapCatalogue::default()
                },
            }
        }

        fn signed(version: u64, issued_at: Timestamp, seed: u8) -> Envelope {
            let p = TrapCatalogueBundlePayload::new(
                meta(version, issued_at),
                catalogue("uid-t1", vec![47311]),
            )
            .unwrap();
            sign_trap_catalogue_bundle_with(&p, &[&signer(seed)]).unwrap()
        }

        fn policy_bundle() -> Envelope {
            let p = BundlePayload::new(
                meta(1, now()),
                BundleContent {
                    policy: PolicyRef {
                        namespace: NS.into(),
                        name: NAME.into(),
                        uid: "uid-t1".into(),
                    },
                    profile: ProfileRef {
                        name: "hardened".into(),
                        digest: "sha256:abc".into(),
                    },
                    knobs: std::collections::BTreeMap::new(),
                    audiences: vec![],
                    egress: vec![],
                    tools: vec![],
                    lease: types::Lease {
                        max_duration_seconds: 3600,
                        max_concurrent: 1,
                    },
                    budgets: types::Budgets {
                        max_tool_calls: 1,
                        max_wall_clock_seconds: 1,
                        max_egress_bytes: 1,
                    },
                    subjects: Subjects { groups: vec![] },
                    includes: vec![],
                    resources: None,
                    sources: None,
                },
            )
            .unwrap();
            sign_bundle_with(&p, &[&signer(7)]).unwrap()
        }

        async fn admitted(store: &MemoryStore, env: &Envelope) -> Result<u64, Refusal> {
            admitted_at(store, env, now()).await
        }

        async fn admitted_at(
            store: &MemoryStore,
            env: &Envelope,
            at: Timestamp,
        ) -> Result<u64, Refusal> {
            admit_trap_catalogue(store, env, NS, SECRET, &keys(), at)
                .await
                .map(|p| p.meta.version)
        }

        async fn floor(store: &MemoryStore) -> Option<PolicyFloor> {
            store
                .get_policy_floor(NS, &trap_catalogue_floor_name(NAME))
                .await
                .unwrap()
        }

        /// ADR-0085 holds for the catalogue as for policy and audience bundles: under
        /// `policy.signatures: hybrid` a catalogue with its Ed25519 half alone is refused and
        /// moves no floor; under `any` the same envelope is admitted.
        #[tokio::test]
        async fn a_catalogue_signed_ed25519_alone_is_refused_under_hybrid_and_admitted_under_any() {
            let store = MemoryStore::default();
            let hybrid = Trust {
                keys: keys().keys,
                signatures: SignatureRequirement::Hybrid,
                pairs: Vec::new(),
            };
            let err =
                admit_trap_catalogue(&store, &signed(1, now(), 7), NS, SECRET, &hybrid, now())
                    .await
                    .unwrap_err();
            assert_eq!(err.code(), "HybridIncomplete", "{err}");
            assert_eq!(floor(&store).await, None);
            assert_eq!(admitted(&store, &signed(1, now(), 7)).await.unwrap(), 1);
        }

        #[tokio::test]
        async fn a_catalogue_bundle_signed_by_an_untrusted_key_or_under_another_payload_type_is_refused()
         {
            let store = MemoryStore::default();
            // Another key under the trusted key's id.
            let err = admitted(&store, &signed(1, now(), 9)).await.unwrap_err();
            assert_eq!(err.code(), "NoValidSignature", "{err}");
            // The trusted key's catalogue relabelled as an audience bundle, and back: DSSE signs
            // the type, so neither verifies.
            let mut relabelled = signed(1, now(), 7);
            relabelled.payload_type = AUDIENCE_PAYLOAD_TYPE.to_string();
            let err = admitted(&store, &relabelled).await.unwrap_err();
            assert_eq!(err.code(), "PayloadType", "{err}");
            // A policy bundle, validly signed by the trusted key, under its own type.
            let err = admitted(&store, &policy_bundle()).await.unwrap_err();
            assert_eq!(err.code(), "PayloadType", "{err}");
            assert!(floor(&store).await.is_none(), "a refusal moved the floor");
            // The trusted key's own catalogue passes.
            assert_eq!(admitted(&store, &signed(1, now(), 7)).await.unwrap(), 1);
        }

        #[tokio::test]
        async fn a_policy_bundle_never_verifies_as_a_catalogue() {
            let store = MemoryStore::default();
            let env = policy_bundle();
            assert_eq!(env.payload_type, sandboxpolicy_bundle::PAYLOAD_TYPE_V4);
            let err = admitted(&store, &env).await.unwrap_err();
            assert_eq!(err.code(), "PayloadType", "{err}");
            // Relabelled as a catalogue, its signature no longer holds.
            let mut relabelled = policy_bundle();
            relabelled.payload_type = TRAP_CATALOGUE_PAYLOAD_TYPE.to_string();
            let err = admitted(&store, &relabelled).await.unwrap_err();
            assert_eq!(err.code(), "NoValidSignature", "{err}");
            // And the reverse: a catalogue is no policy bundle.
            let err = admit(
                &store,
                &signed(1, now(), 7),
                NS,
                "deployment-bundle",
                &keys(),
                now(),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), "PayloadType", "{err}");
            assert!(floor(&store).await.is_none());
        }

        #[tokio::test]
        async fn an_older_catalogue_version_is_refused_after_a_restart() {
            // The floor lives in the store, not in the broker's memory: a restarted broker is a
            // fresh call over the same store.
            let store = MemoryStore::default();
            assert_eq!(admitted(&store, &signed(2, now(), 7)).await.unwrap(), 2);
            let held = floor(&store).await.expect("the floor traps/deployment");
            assert_eq!((held.uid.as_str(), held.version), ("uid-t1", 2));
            assert_eq!(held.name, "traps/deployment");

            // "Restart": nothing but the store carries over.
            let err = admitted(&store, &signed(1, now(), 7)).await.unwrap_err();
            assert_eq!(err.code(), "Downgrade", "{err}");
            assert_eq!(floor(&store).await.unwrap().version, 2);
            // The same version re-signed later (notaio's refresh) is taken; a later one moves it.
            let later = now() + jiff::SignedDuration::from_mins(5);
            assert_eq!(
                admitted_at(&store, &signed(2, later, 7), later)
                    .await
                    .unwrap(),
                2
            );
            assert_eq!(
                admitted_at(&store, &signed(3, later, 7), later)
                    .await
                    .unwrap(),
                3
            );
            // A replay from an older incarnation, issued no later than the floor's.
            let old =
                TrapCatalogueBundlePayload::new(meta(9, now()), catalogue("uid-t0", vec![47311]))
                    .unwrap();
            let old = sign_trap_catalogue_bundle_with(&old, &[&signer(7)]).unwrap();
            let err = admitted_at(&store, &old, later).await.unwrap_err();
            assert_eq!(err.code(), "StaleIncarnation", "{err}");
            // A policy's floor of the same name is another entry.
            assert!(store.get_policy_floor(NS, NAME).await.unwrap().is_none());
        }

        #[tokio::test]
        async fn a_catalogue_read_from_another_secret_or_namespace_is_refused() {
            let store = MemoryStore::default();
            let env = signed(1, now(), 7);
            for (case, (ns, secret, code)) in [
                (NS, "other-traps", "WrongSubject"),
                (NS, "deployment", "WrongSubject"),
                (NS, "-traps", "WrongSubject"),
                ("mediatore-system", SECRET, "Misplaced"),
            ]
            .into_iter()
            .enumerate()
            {
                let err = admit_trap_catalogue(&store, &env, ns, secret, &keys(), now())
                    .await
                    .unwrap_err();
                assert_eq!(err.code(), code, "case {case}");
            }
            assert!(floor(&store).await.is_none());
        }
    }

    /// Since notaio v0.10.0 (its roadmap 05 phase 7) every vector is schema v4, and a v3
    /// bundle is refused before its signature is checked (`v3-refused`, `PayloadType`).
    #[tokio::test]
    async fn the_broker_reaches_notaios_verdict_on_every_conformance_vector() {
        let suite = suite();
        // Since notaio v0.13.0 the suite is signed hybrid and its verdicts are a consumer's
        // defaults, so `Hybrid`: the broker's own default (ADR-0085).
        let keys =
            trust(&configured(&suite), SignatureRequirement::Hybrid).expect("the suite's keys");
        let names: Vec<&str> = suite.vectors.iter().map(|v| v.name.as_str()).collect();
        // v0.10.0 ships 23; a tag bump that ships fewer is worth a look before it passes.
        assert!(names.len() >= 23, "{names:?}");
        for name in [
            // notaio's security review (v0.8.0-rc.1): a bundle signed to outlive a day is refused.
            "refused-lifetime-too-long",
            "v4-accepted",
            "v3-refused",
            "v4-refused-v3-under-v4-type",
            "v4-refused-without-subjects",
            "v4-refused-null-member",
            "v4-refused-unmodelled-member",
            // notaio v0.15.0 (its ADR-0034 decision 9, mediatore ADR-0089): the signed key
            // exchange of an egress entry, under bundle v5 only.
            "v5-accepted-key-exchange-hybrid-only",
            "v4-accepted-key-exchange-absent",
            "v5-refused-key-exchange-unknown",
            "v5-refused-key-exchange-hybrid-first-written",
            "v4-refused-key-exchange-under-v4",
            "v5-refused-without-key-exchange",
            "v5-refused-v5-under-v4-type",
        ] {
            assert!(names.contains(&name), "no vector {name}");
        }
        let failed = failures(&suite, &keys).await;
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The payload of every vector notaio accepts has the shape of the kit's JSON Schema for its
    /// own schema (`bundle-v4.schema.json`, or `bundle-v5.schema.json` for an egress entry signed
    /// `keyExchange`, notaio ADR-0034): the members the schema requires, `subjects` among them,
    /// nothing it does not model, and the schema string it pins. A structural check, not a
    /// validator: the verdicts above are what decide admission.
    #[test]
    fn every_accepted_vector_has_the_shape_of_its_schema() {
        use base64::Engine as _;
        use sandboxpolicy_bundle::{SCHEMA_V4, SCHEMA_V5};

        let kit_of = |json: &str| -> serde_json::Value {
            serde_json::from_str(json).expect("the kit's schema parses")
        };
        let (v4, v5) = (
            kit_of(conformance::PAYLOAD_SCHEMA_V4_JSON),
            kit_of(conformance::PAYLOAD_SCHEMA_V5_JSON),
        );
        let names = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .expect("a list of names")
                .iter()
                .map(|n| n.as_str().expect("a name").to_owned())
                .collect()
        };
        let mut seen = 0_usize;
        let mut seen_v5 = 0_usize;
        for v in &suite().vectors {
            if !matches!(v.expect, Expect::Accepted { .. }) {
                continue;
            }
            seen += 1;
            let bytes = STANDARD.decode(&v.envelope.payload).expect("base64");
            let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
            let (kit, schema) = if payload["schema"] == SCHEMA_V5 {
                seen_v5 += 1;
                (&v5, SCHEMA_V5)
            } else {
                assert_eq!(payload["schema"], SCHEMA_V4, "{}", v.name);
                (&v4, SCHEMA_V4)
            };
            if let Some(pinned) = kit["properties"]["schema"].get("const") {
                assert_eq!(pinned, schema, "{}", v.name);
            }
            for required in names(&kit["required"]) {
                assert!(payload.get(&required).is_some(), "{}: {required}", v.name);
            }
            let content = payload["content"].as_object().expect("content");
            let modelled = kit["$defs"]["BundleContent"]["properties"]
                .as_object()
                .expect("BundleContent's members");
            for member in content.keys() {
                assert!(modelled.contains_key(member), "{}: {member}", v.name);
            }
            for required in names(&kit["$defs"]["BundleContent"]["required"]) {
                assert!(content.contains_key(&required), "{}: {required}", v.name);
            }
        }
        assert!(seen >= 5, "accepted vectors: {seen}");
        assert!(
            seen_v5 >= 1,
            "an accepted bundle v5 vector (notaio v0.15.0)"
        );
        for kit in [&v4, &v5] {
            assert!(
                names(&kit["$defs"]["BundleContent"]["required"]).contains(&"subjects".to_owned())
            );
        }
    }

    #[tokio::test]
    async fn a_bundle_read_from_another_namespace_is_refused_and_moves_nothing() {
        let suite = suite();
        let keys: Trust = trusted_keys(&configured(&suite)).unwrap().into();
        let v = suite
            .vectors
            .iter()
            .find(|v| v.floor.is_none() && matches!(v.expect, Expect::Accepted { .. }))
            .expect("a first-sight vector");
        let store = MemoryStore::default();
        let r = admit(
            &store,
            &v.envelope,
            "elsewhere",
            "agent-bundle",
            &keys,
            v.now,
        )
        .await
        .unwrap_err();
        assert_eq!(r.code(), "Misplaced", "{r}");
        let (ns, name) = (&suite.policy.namespace, &suite.policy.name);
        assert_eq!(store.get_policy_floor(ns, name).await.unwrap(), None);
    }

    #[tokio::test]
    async fn the_same_bundle_twice_is_admitted_twice_and_leaves_one_floor() {
        let suite = suite();
        let keys: Trust = trusted_keys(&configured(&suite)).unwrap().into();
        let v = suite
            .vectors
            .iter()
            .find(|v| v.floor.is_none() && matches!(v.expect, Expect::Accepted { .. }))
            .unwrap();
        let store = MemoryStore::default();
        let ns = &suite.policy.namespace;
        let first = admit(&store, &v.envelope, ns, "agent-bundle", &keys, v.now)
            .await
            .unwrap();
        let again = admit(&store, &v.envelope, ns, "agent-bundle", &keys, v.now)
            .await
            .unwrap();
        assert_eq!(first.meta.version, again.meta.version);
    }

    // ADR-0055 decision 1: audience bundles, under the same keys and the same store.

    fn audience_suite() -> AudienceSuite {
        conformance::audience_suite().expect("notaio's audience vectors parse")
    }

    fn audience_keys(suite: &AudienceSuite) -> Trust {
        let configured: Vec<TrustedKey> = suite
            .trusted_keys
            .iter()
            .map(|k| TrustedKey {
                id: k.key_id.clone(),
                algorithm: k.algorithm,
                public_key: k.public_key.clone(),
                pair: None,
            })
            .collect();
        // Signed hybrid since notaio v0.13.0, its verdicts under a consumer's defaults.
        trust(&configured, SignatureRequirement::Hybrid).expect("the audience suite's keys")
    }

    fn audience_floor_of(suite: &AudienceSuite, e: &FloorEntry) -> PolicyFloor {
        PolicyFloor {
            namespace: suite.audience.namespace.clone(),
            name: audience_floor_name(&suite.audience.name),
            uid: e.uid.clone(),
            version: e.version,
            issued_at: e.issued_at,
        }
    }

    /// One audience vector through [`admit_audience`], as [`check`] does for a policy vector.
    /// `minVersion` is the verifier's option the broker never sets, so a vector that needs it
    /// is run by notaio's own runner instead (its result still has to match).
    async fn check_audience(suite: &AudienceSuite, keys: &Trust, v: &Vector) -> Result<(), String> {
        if v.min_version.is_some() {
            return conformance::run_audience(suite, v, &keys.keys);
        }
        let store = MemoryStore::default();
        let held = v.floor.as_ref().map(|e| audience_floor_of(suite, e));
        if let Some(h) = &held {
            store
                .advance_policy_floor(None, h.clone())
                .await
                .map_err(|e| e.to_string())?;
        }
        let ns = &suite.audience.namespace;
        let floor_name = audience_floor_name(&suite.audience.name);
        let cm = format!("{}-audience", suite.audience.name);
        let outcome = admit_audience(&store, &v.envelope, ns, &cm, keys, v.now).await;
        let after = store
            .get_policy_floor(ns, &floor_name)
            .await
            .map_err(|e| e.to_string())?;
        match (&v.expect, outcome) {
            (
                Expect::Accepted {
                    version,
                    floor_after,
                },
                Ok(p),
            ) => {
                if p.meta.version != *version {
                    return Err(format!(
                        "accepted version {}, not {version}",
                        p.meta.version
                    ));
                }
                if after != Some(audience_floor_of(suite, floor_after)) {
                    return Err(format!("floor after is {after:?}, not {floor_after:?}"));
                }
                Ok(())
            }
            (Expect::Refused { error }, Err(r)) if r.code() == error => {
                if after != held {
                    return Err("a refused bundle moved the floor".into());
                }
                Ok(())
            }
            (expect, got) => Err(format!(
                "expected {expect:?}, got {:?}",
                got.map(|p| p.meta.version).map_err(|r| r.code())
            )),
        }
    }

    #[tokio::test]
    async fn the_broker_reaches_notaios_verdict_on_every_audience_vector() {
        let suite = audience_suite();
        let keys = audience_keys(&suite);
        // v0.8.0-rc.1 ships 17; a tag bump that ships fewer is worth a look before it passes.
        assert!(suite.vectors.len() >= 17, "{} vectors", suite.vectors.len());
        assert!(
            suite
                .vectors
                .iter()
                .any(|v| v.name == "refused-lifetime-too-long"),
            "the lifetime bound has its vector for audiences too"
        );
        // notaio v0.9.1 (its ADR-0022 decision 3): a registry definition is accepted under
        // `audience-bundle/v2` only, and a schema that disagrees with the role is refused.
        // notaio v0.15.0 (its ADR-0034 decision 9, mediatore ADR-0089): `keyExchange:
        // hybrid-only` under `audience-bundle/v3` only, either role.
        for (name, accepted) in [
            ("accepted-registry-v2", true),
            ("refused-v1-with-role", false),
            ("refused-v2-without-role", false),
            ("accepted-key-exchange-hybrid-only-v3", true),
            ("accepted-registry-key-exchange-hybrid-only-v3", true),
            ("accepted-key-exchange-absent", true),
            ("refused-key-exchange-unknown", false),
            ("refused-key-exchange-hybrid-first-written", false),
            ("refused-v1-with-key-exchange", false),
            ("refused-v2-with-key-exchange", false),
            ("refused-v3-without-key-exchange", false),
        ] {
            let v = suite
                .vectors
                .iter()
                .find(|v| v.name == name)
                .unwrap_or_else(|| panic!("notaio ships {name}"));
            assert_eq!(
                matches!(v.expect, Expect::Accepted { .. }),
                accepted,
                "{name}"
            );
        }
        let mut failed = Vec::new();
        for v in &suite.vectors {
            if let Err(why) = check_audience(&suite, &keys, v).await {
                failed.push(format!("{}: {why}", v.name));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The object notaio writes the suite's audience to.
    fn cm_of(suite: &AudienceSuite) -> String {
        format!("{}-audience", suite.audience.name)
    }

    fn first_sight(vectors: &[Vector]) -> &Vector {
        vectors
            .iter()
            .find(|v| {
                v.floor.is_none()
                    && v.min_version.is_none()
                    && matches!(v.expect, Expect::Accepted { .. })
            })
            .expect("a first-sight vector")
    }

    #[tokio::test]
    async fn a_policy_bundle_is_never_an_audience_bundle_nor_the_reverse() {
        let (policies, audiences) = (suite(), audience_suite());
        let keys: Trust = trusted_keys(&configured(&policies)).unwrap().into();
        let store = MemoryStore::default();

        let p = first_sight(&policies.vectors);
        let r = admit_audience(
            &store,
            &p.envelope,
            &policies.policy.namespace,
            &format!("{}-audience", policies.policy.name),
            &keys,
            p.now,
        )
        .await
        .unwrap_err();
        assert_eq!(r.code(), "PayloadType", "{r}");

        let a = first_sight(&audiences.vectors);
        let r = admit(
            &store,
            &a.envelope,
            &audiences.audience.namespace,
            &format!("{}-bundle", audiences.audience.name),
            &keys,
            a.now,
        )
        .await
        .unwrap_err();
        assert_eq!(r.code(), "PayloadType", "{r}");
    }

    #[tokio::test]
    async fn an_audience_bundle_read_from_another_namespace_is_refused_and_moves_nothing() {
        let suite = audience_suite();
        let keys = audience_keys(&suite);
        let v = first_sight(&suite.vectors);
        let store = MemoryStore::default();
        let r = admit_audience(
            &store,
            &v.envelope,
            "elsewhere",
            &cm_of(&suite),
            &keys,
            v.now,
        )
        .await
        .unwrap_err();
        assert_eq!(r.code(), "Misplaced", "{r}");
        let name = audience_floor_name(&suite.audience.name);
        for ns in [suite.audience.namespace.as_str(), "elsewhere"] {
            assert_eq!(store.get_policy_floor(ns, &name).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn an_audience_floor_never_touches_a_policy_floor_of_the_same_name() {
        let suite = audience_suite();
        let keys = audience_keys(&suite);
        let v = first_sight(&suite.vectors);
        let (ns, name) = (&suite.audience.namespace, &suite.audience.name);
        let store = MemoryStore::default();
        let policy_floor = PolicyFloor {
            namespace: ns.clone(),
            name: name.clone(),
            uid: "policy-uid".into(),
            version: 99,
            issued_at: v.now,
        };
        store
            .advance_policy_floor(None, policy_floor.clone())
            .await
            .unwrap();
        admit_audience(&store, &v.envelope, ns, &cm_of(&suite), &keys, v.now)
            .await
            .expect("admitted beside a policy of the same name");
        assert_eq!(
            store.get_policy_floor(ns, name).await.unwrap(),
            Some(policy_floor)
        );
        assert!(
            store
                .get_policy_floor(ns, &audience_floor_name(name))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_misspelled_trusted_key_field_is_refused() {
        let err = serde_json::from_value::<TrustedKey>(serde_json::json!({
            "id": "notaio:v1", "algoritm": "ml-dsa-65", "public_key": "AAAA",
        }))
        .unwrap_err();
        assert!(
            err.to_string().contains("unknown field `algoritm`"),
            "{err}"
        );
        let read: TrustedKey = serde_json::from_value(serde_json::json!({
            "id": "notaio:v1", "algorithm": "ml-dsa-65", "public_key": "AAAA",
        }))
        .unwrap();
        assert_ne!(read.algorithm, SignatureAlgorithm::Ed25519);
    }

    fn key(id: &str, public_key: &str) -> TrustedKey {
        TrustedKey {
            id: id.into(),
            algorithm: SignatureAlgorithm::Ed25519,
            public_key: public_key.into(),
            pair: None,
        }
    }

    #[test]
    fn a_bad_configured_key_refuses_the_start() {
        let good = configured(&suite()).remove(0);
        assert!(trusted_keys(std::slice::from_ref(&good)).is_ok());
        // Two versions of the key side by side, as during a rotation.
        let mut rotated = good.clone();
        rotated.id = "notaio:v2".into();
        assert!(trusted_keys(&[good.clone(), rotated]).is_ok());

        assert_eq!(
            trusted_keys(&[good.clone(), good.clone()]).err(),
            Some(KeyError::Duplicate(good.id.clone()))
        );
        assert_eq!(
            trusted_keys(&[key("", &good.public_key)]).err(),
            Some(KeyError::EmptyId)
        );
        for bad in ["not base64!", "AAAA", ""] {
            assert!(
                matches!(
                    trusted_keys(&[key("notaio:v1", bad)]),
                    Err(KeyError::Invalid { .. })
                ),
                "{bad:?} was accepted"
            );
        }
    }

    // ADR-0085: an algorithm per key, and a signature requirement, through notaio's hybrid
    // vectors (ADR-0030 there).

    fn hybrid_suite() -> conformance::HybridSuite {
        conformance::hybrid_suite().expect("notaio's hybrid vectors parse")
    }

    /// The suite's keys with `ids`, as an operator would configure them: id, algorithm, key.
    fn hybrid_configured(suite: &conformance::HybridSuite, ids: &[String]) -> Vec<TrustedKey> {
        ids.iter()
            .map(|id| {
                let k = suite
                    .keys
                    .iter()
                    .find(|k| &k.key_id == id)
                    .unwrap_or_else(|| panic!("no key {id}"));
                TrustedKey {
                    id: k.key_id.clone(),
                    algorithm: k.algorithm,
                    public_key: k.public_key.clone(),
                    pair: None,
                }
            })
            .collect()
    }

    /// The namespace and name the vector's payload is for, read without verifying it: the
    /// `ConfigMap` it would sit in, so the subject and placement checks pass and the signature
    /// is what decides.
    fn subject_of_vector(v: &conformance::HybridVector) -> (String, String) {
        let raw = STANDARD.decode(&v.envelope.payload).unwrap();
        let p: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let o = &p["content"][match v.kind {
            conformance::BundleKind::Policy => "policy",
            conformance::BundleKind::Audience => "audience",
            conformance::BundleKind::TrapCatalogue => "catalogue",
        }];
        (
            o["namespace"].as_str().unwrap().to_string(),
            o["name"].as_str().unwrap().to_string(),
        )
    }

    /// One hybrid vector through the broker: the configured keys under the vector's
    /// requirement ([`trust`]), then [`admit`], [`admit_audience`] or [`admit_trap_catalogue`].
    /// A configuration [`trust`] refuses never starts, which is stricter than refusing the
    /// bundle, so it counts as the vector's refusal only when the vector is one.
    async fn check_hybrid(
        suite: &conformance::HybridSuite,
        v: &conformance::HybridVector,
    ) -> Result<(), String> {
        let trust = match trust(&hybrid_configured(suite, &v.trusted), v.signatures) {
            Ok(t) => t,
            Err(KeyError::HybridWithout(_))
                if matches!(v.expect, conformance::Verdict::Refused { .. }) =>
            {
                return Ok(());
            }
            Err(e) => return Err(format!("the configuration is refused: {e}")),
        };
        let store = MemoryStore::default();
        let (ns, name) = subject_of_vector(v);
        let outcome = match v.kind {
            conformance::BundleKind::Policy => admit(
                &store,
                &v.envelope,
                &ns,
                &format!("{name}-bundle"),
                &trust,
                v.now,
            )
            .await
            .map(|p| p.meta.version),
            conformance::BundleKind::Audience => admit_audience(
                &store,
                &v.envelope,
                &ns,
                &format!("{name}-audience"),
                &trust,
                v.now,
            )
            .await
            .map(|p| p.meta.version),
            conformance::BundleKind::TrapCatalogue => admit_trap_catalogue(
                &store,
                &v.envelope,
                &ns,
                &format!("{name}{TRAP_CATALOGUE_OBJECT_SUFFIX}"),
                &trust,
                v.now,
            )
            .await
            .map(|p| p.meta.version),
        };
        match (&v.expect, outcome) {
            (conformance::Verdict::Accepted { version }, Ok(got)) if *version == got => Ok(()),
            (conformance::Verdict::Refused { error }, Err(r)) if r.code() == error => Ok(()),
            (want, got) => Err(format!(
                "expected {want:?}, got {:?}",
                got.map_err(|r| r.code())
            )),
        }
    }

    #[tokio::test]
    async fn the_broker_reaches_notaios_verdict_on_every_hybrid_vector() {
        let suite = hybrid_suite();
        let names: Vec<&str> = suite.vectors.iter().map(|v| v.name.as_str()).collect();
        // notaio v0.14.0 ships 20, five of them trap catalogues (ADR-0080); a tag bump that
        // ships fewer is worth a look before it passes.
        assert!(names.len() >= 20, "{names:?}");
        for name in [
            "accepted-hybrid-required",
            "refused-ed25519-alone-hybrid",
            "refused-ml-dsa-stripped-hybrid",
            "refused-ml-dsa-forged-hybrid",
            "refused-ed25519-forged-hybrid",
            "refused-ml-dsa-under-ed25519-key-id",
            "accepted-audience-hybrid-required",
            "refused-audience-ed25519-alone-hybrid",
            "accepted-trap-catalogue-hybrid-required",
            "refused-trap-catalogue-ed25519-alone-hybrid",
            "refused-trap-catalogue-ml-dsa-stripped-hybrid",
            "refused-trap-catalogue-ml-dsa-forged-hybrid",
            "refused-trap-catalogue-ed25519-forged-hybrid",
        ] {
            assert!(names.contains(&name), "no vector {name}");
        }
        let mut failed = Vec::new();
        for v in &suite.vectors {
            if let Err(why) = check_hybrid(&suite, v).await {
                failed.push(format!("{}: {why}", v.name));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The downgrade the requirement exists for: a bundle with its ML-DSA-65 half stripped is
    /// admitted under `any` and refused under `hybrid`, by the same keys, and moves no floor.
    #[tokio::test]
    async fn a_stripped_ml_dsa_half_is_refused_under_hybrid_and_admitted_under_any() {
        let suite = hybrid_suite();
        let v = suite
            .vectors
            .iter()
            .find(|v| v.name == "refused-ml-dsa-stripped-hybrid")
            .unwrap();
        let configured = hybrid_configured(&suite, &v.trusted);
        let (ns, name) = subject_of_vector(v);
        let cm = format!("{name}-bundle");

        let store = MemoryStore::default();
        let hybrid = trust(&configured, SignatureRequirement::Hybrid).unwrap();
        let r = admit(&store, &v.envelope, &ns, &cm, &hybrid, v.now)
            .await
            .unwrap_err();
        assert_eq!(r.code(), "HybridIncomplete", "{r}");
        assert_eq!(store.get_policy_floor(&ns, &name).await.unwrap(), None);

        let any = trust(&configured, SignatureRequirement::Any).unwrap();
        admit(&store, &v.envelope, &ns, &cm, &any, v.now)
            .await
            .expect("one valid Ed25519 signature is enough under any");
    }

    #[test]
    fn keys_alone_are_trusted_under_any() {
        let t: Trust = TrustedKeys::new().into();
        assert_eq!(t.signatures, SignatureRequirement::Any);
    }

    #[test]
    fn each_key_is_read_as_its_configured_algorithm() {
        let suite = hybrid_suite();
        let ids: Vec<String> = suite.keys.iter().map(|k| k.key_id.clone()).collect();
        let both = hybrid_configured(&suite, &ids);
        let (ed, ml) = (&both[0], &both[1]);
        assert_eq!(ed.algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(ml.algorithm, SignatureAlgorithm::MlDsa65);
        let keys = trusted_keys(&both).unwrap();
        assert_eq!(keys.algorithm(&ed.id), Some(SignatureAlgorithm::Ed25519));
        assert_eq!(keys.algorithm(&ml.id), Some(SignatureAlgorithm::MlDsa65));

        // The algorithm is the configuration's, never the length's: each key under the
        // other's algorithm refuses the start.
        for (k, wrong) in [
            (ed, SignatureAlgorithm::MlDsa65),
            (ml, SignatureAlgorithm::Ed25519),
        ] {
            let mut mislabelled = k.clone();
            mislabelled.algorithm = wrong;
            assert!(
                matches!(trusted_keys(&[mislabelled]), Err(KeyError::Invalid { .. })),
                "{} read as {wrong:?}",
                k.id
            );
        }
    }

    #[test]
    fn hybrid_without_a_key_of_each_algorithm_refuses_the_start() {
        let suite = hybrid_suite();
        let ids: Vec<String> = suite.keys.iter().map(|k| k.key_id.clone()).collect();
        let both = hybrid_configured(&suite, &ids);
        assert!(trust(&both, SignatureRequirement::Hybrid).is_ok());
        assert_eq!(
            trust(&both[..1], SignatureRequirement::Hybrid).err(),
            Some(KeyError::HybridWithout("ml-dsa-65".into()))
        );
        assert_eq!(
            trust(&both[1..], SignatureRequirement::Hybrid).err(),
            Some(KeyError::HybridWithout("ed25519".into()))
        );
        // Under any, one algorithm is enough, as before ADR-0085.
        assert!(trust(&both[..1], SignatureRequirement::Any).is_ok());
        assert!(trust(&both[1..], SignatureRequirement::Any).is_ok());
    }

    #[test]
    fn a_key_without_an_algorithm_is_ed25519_and_an_unknown_one_is_refused() {
        let k: TrustedKey =
            serde_json::from_str(r#"{"id":"notaio:v1","public_key":"AAAA"}"#).unwrap();
        assert_eq!(k.algorithm, SignatureAlgorithm::Ed25519);
        let k: TrustedKey = serde_json::from_str(
            r#"{"id":"notaio-mldsa:v1","algorithm":"ml-dsa-65","public_key":"AAAA"}"#,
        )
        .unwrap();
        assert_eq!(k.algorithm, SignatureAlgorithm::MlDsa65);
        for bad in ["ML-DSA-65", "mldsa65", "ml-dsa-44", "ecdsa-p256", ""] {
            let r: Result<TrustedKey, _> = serde_json::from_str(&format!(
                r#"{{"id":"x","algorithm":"{bad}","public_key":"AAAA"}}"#
            ));
            assert!(r.is_err(), "{bad:?} was read as an algorithm");
        }
    }

    /// The bounds on an envelope, and hybrid halves bound to one configured pair.
    mod bounds_and_pairs {
        use super::super::*;
        use mediatore_store::MemoryStore;
        use sandboxpolicy_bundle::{
            BundleMeta, Ed25519Signer, MlDsa65Signer, PolicyRef, ProfileRef, Signer, Subjects,
            sign_bundle_with,
        };

        const NS: &str = "team-a";
        const NAME: &str = "agents";
        const CM: &str = "agents-bundle";

        fn now() -> Timestamp {
            "2026-12-10T12:00:00Z".parse().unwrap()
        }

        fn ed(id: &str, seed: u8) -> Ed25519Signer {
            Ed25519Signer::from_seed(id, [seed; 32])
        }

        fn pq(id: &str, seed: u8) -> MlDsa65Signer {
            MlDsa65Signer::from_seed(id, [seed; 32])
        }

        fn key_ed(id: &str, seed: u8, pair: Option<&str>) -> TrustedKey {
            TrustedKey {
                id: id.into(),
                algorithm: SignatureAlgorithm::Ed25519,
                public_key: STANDARD.encode(ed(id, seed).verifying_key_bytes()),
                pair: pair.map(Into::into),
            }
        }

        fn key_pq(id: &str, seed: u8, pair: Option<&str>) -> TrustedKey {
            TrustedKey {
                id: id.into(),
                algorithm: SignatureAlgorithm::MlDsa65,
                public_key: STANDARD.encode(pq(id, seed).verifying_key_bytes()),
                pair: pair.map(Into::into),
            }
        }

        fn hybrid() -> Trust {
            trust(
                &[key_ed("ed:v1", 1, None), key_pq("pq:v1", 2, None)],
                SignatureRequirement::Hybrid,
            )
            .unwrap()
        }

        fn payload(version: u64) -> BundlePayload {
            BundlePayload::new(
                BundleMeta {
                    version,
                    issued_at: now(),
                    not_after: now() + jiff::SignedDuration::from_hours(1),
                },
                BundleContent {
                    policy: PolicyRef {
                        namespace: NS.into(),
                        name: NAME.into(),
                        uid: "uid-1".into(),
                    },
                    profile: ProfileRef {
                        name: "hardened".into(),
                        digest: "sha256:abc".into(),
                    },
                    knobs: std::collections::BTreeMap::new(),
                    audiences: vec![],
                    egress: vec![],
                    tools: vec![],
                    lease: types::Lease {
                        max_duration_seconds: 600,
                        max_concurrent: 1,
                    },
                    budgets: types::Budgets {
                        max_tool_calls: 1,
                        max_wall_clock_seconds: 1,
                        max_egress_bytes: 1,
                    },
                    subjects: Subjects { groups: vec![] },
                    includes: vec![],
                    resources: None,
                    sources: None,
                },
            )
            .unwrap()
        }

        fn signed(p: &BundlePayload, signers: &[&dyn Signer]) -> Envelope {
            sign_bundle_with(p, signers).unwrap()
        }

        fn both(p: &BundlePayload) -> Envelope {
            signed(p, &[&ed("ed:v1", 1), &pq("pq:v1", 2)])
        }

        async fn floor(store: &MemoryStore) -> Option<PolicyFloor> {
            store.get_policy_floor(NS, NAME).await.unwrap()
        }

        /// A valid hybrid followed by three more signatures under a trusted key id is refused
        /// for its count, before any signature is checked: the valid pair would otherwise
        /// admit it.
        #[tokio::test]
        async fn an_envelope_with_more_than_four_signatures_is_refused_unchecked() {
            let store = MemoryStore::default();
            let mut env = both(&payload(1));
            let extra = env.signatures[0].clone();
            env.signatures
                .extend(std::iter::repeat_n(extra, MAX_SIGNATURES - 1));
            assert_eq!(env.signatures.len(), MAX_SIGNATURES + 1);
            let err = admit(&store, &env, NS, CM, &hybrid(), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "TooManySignatures", "{err}");
            assert_eq!(floor(&store).await, None);

            // At the bound, the same envelope verifies as before.
            env.signatures.truncate(MAX_SIGNATURES);
            admit(&store, &env, NS, CM, &hybrid(), now())
                .await
                .expect("four signatures, a valid hybrid among them");
        }

        /// A payload above the bound is refused before any signature is checked, whatever
        /// its signatures.
        #[tokio::test]
        async fn a_payload_above_the_bound_is_refused_unchecked() {
            let store = MemoryStore::default();
            let mut env = both(&payload(1));
            env.payload = "A".repeat(MAX_PAYLOAD_BYTES + 4);
            let err = admit(&store, &env, NS, CM, &hybrid(), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "PayloadTooLarge", "{err}");
            assert_eq!(floor(&store).await, None);
            // The same bounds hold for an audience bundle and the trap catalogue.
            let err = admit_audience(&store, &env, NS, "x-audience", &hybrid(), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "PayloadTooLarge", "{err}");
            let err = admit_trap_catalogue(&store, &env, NS, "x-traps", &hybrid(), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "PayloadTooLarge", "{err}");
        }

        /// The verification leaves its worker on a multi-threaded runtime, as the broker runs.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_bundle_is_admitted_on_a_multi_threaded_runtime() {
            let store = MemoryStore::default();
            let got = admit(&store, &both(&payload(1)), NS, CM, &hybrid(), now())
                .await
                .unwrap();
            assert_eq!(got.meta.version, 1);
        }

        /// A rotation: the retired Ed25519 key is still listed beside the current pair.
        fn rotation(named: bool) -> Trust {
            let (old, new) = if named {
                (Some("2026-11"), Some("2026-12"))
            } else {
                (None, None)
            };
            trust(
                &[
                    key_ed("ed:v1", 1, old),
                    key_pq("pq:v1", 2, old),
                    key_ed("ed:v2", 3, new),
                    key_pq("pq:v2", 4, new),
                ],
                SignatureRequirement::Hybrid,
            )
            .unwrap()
        }

        #[tokio::test]
        async fn hybrid_halves_from_two_pairs_are_refused_when_pairs_are_named() {
            let mixed = signed(&payload(1), &[&ed("ed:v1", 1), &pq("pq:v2", 4)]);

            // Without pairs, any trusted key of each algorithm completes the hybrid.
            let store = MemoryStore::default();
            admit(&store, &mixed, NS, CM, &rotation(false), now())
                .await
                .expect("unpaired keys: one of each algorithm is enough");

            let store = MemoryStore::default();
            let err = admit(&store, &mixed, NS, CM, &rotation(true), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "Unpaired", "{err}");
            assert_eq!(floor(&store).await, None);

            // Each pair on its own, and both pairs at once (the rotation), are admitted.
            for (n, env) in [
                signed(&payload(1), &[&ed("ed:v1", 1), &pq("pq:v1", 2)]),
                signed(&payload(2), &[&ed("ed:v2", 3), &pq("pq:v2", 4)]),
                signed(
                    &payload(3),
                    &[
                        &ed("ed:v1", 1),
                        &pq("pq:v1", 2),
                        &ed("ed:v2", 3),
                        &pq("pq:v2", 4),
                    ],
                ),
            ]
            .iter()
            .enumerate()
            {
                admit(&store, env, NS, CM, &rotation(true), now())
                    .await
                    .unwrap_or_else(|e| panic!("envelope {n}: {e}"));
            }

            // A stripped half is still the verifier's refusal, not the pairing's.
            let ed_only = signed(&payload(4), &[&ed("ed:v2", 3)]);
            let err = admit(&store, &ed_only, NS, CM, &rotation(true), now())
                .await
                .unwrap_err();
            assert_eq!(err.code(), "HybridIncomplete", "{err}");
        }

        #[test]
        fn pairs_named_on_some_keys_or_incomplete_refuse_the_start() {
            let err = trust(
                &[key_ed("ed:v1", 1, Some("a")), key_pq("pq:v1", 2, None)],
                SignatureRequirement::Hybrid,
            )
            .err();
            assert_eq!(err, Some(KeyError::Unpaired("pq:v1".into())));

            let err = trust(
                &[
                    key_ed("ed:v1", 1, Some("a")),
                    key_ed("ed:v2", 3, Some("a")),
                    key_pq("pq:v1", 2, Some("a")),
                ],
                SignatureRequirement::Hybrid,
            )
            .err();
            assert!(matches!(err, Some(KeyError::Pair { .. })), "{err:?}");

            let err = trust(
                &[
                    key_ed("ed:v1", 1, Some("a")),
                    key_pq("pq:v1", 2, Some("a")),
                    key_ed("ed:v2", 3, Some("b")),
                ],
                SignatureRequirement::Hybrid,
            )
            .err();
            assert!(matches!(err, Some(KeyError::Pair { .. })), "{err:?}");
            // Under any, a pair of one key is a valid configuration.
            assert!(
                trust(
                    &[key_ed("ed:v1", 1, Some("a")), key_ed("ed:v2", 3, Some("b"))],
                    SignatureRequirement::Any,
                )
                .is_ok()
            );
        }

        #[test]
        fn a_pair_is_read_from_configuration() {
            let k: TrustedKey =
                serde_json::from_str(r#"{"id":"ed:v1","public_key":"AAAA","pair":"2026-12"}"#)
                    .unwrap();
            assert_eq!(k.pair.as_deref(), Some("2026-12"));
            let k: TrustedKey =
                serde_json::from_str(r#"{"id":"ed:v1","public_key":"AAAA"}"#).unwrap();
            assert_eq!(k.pair, None);
        }
    }
}
