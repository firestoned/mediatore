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
//! keys and in the same store.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use mediatore_store::{ClaimStore, PolicyFloor, StoreError};
use sandboxpolicy_bundle::conformance::error_name;
use sandboxpolicy_bundle::floor::{
    FloorEntry, audience_floor_name, check_audience, check_policy, next_audience_floor, next_floor,
};
use sandboxpolicy_bundle::{BundleError, VerifyOptions, verify_audience_bundle, verify_bundle};
use serde::Deserialize;

pub use sandboxpolicy_bundle::{
    AUDIENCE_PAYLOAD_TYPE, AudienceBundlePayload, BundleContent, BundlePayload, Envelope,
    SchemaVersion, TrustedKeys,
};
/// The parts of a bundle's content (an audience grant, an egress rule, a lease), notaio's.
pub use sandboxpolicy_types as types;

/// How many times [`admit`] reads and decides again after losing a race for the floor.
const ATTEMPTS: usize = 3;

/// One key notaio signs bundles with, as configured under `policy.trusted_keys`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TrustedKey {
    /// notaio's key id, `<transit key>:v<version>`, as the envelope's signature names it.
    pub id: String,
    /// The Ed25519 public key, standard base64 of its 32 bytes.
    pub public_key: String,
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
    /// Not 32 bytes of standard base64, or not a valid Ed25519 point.
    #[error("trusted key {id}: {reason}")]
    Invalid {
        /// The key's id.
        id: String,
        /// Why it was refused.
        reason: String,
    },
}

/// The configured keys, ready for verification. Every key is checked; any bad one refuses.
///
/// # Errors
/// A [`KeyError`] naming the first key that is empty, listed twice, or not an Ed25519 key.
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
        let public: [u8; 32] = raw
            .try_into()
            .map_err(|raw: Vec<u8>| invalid(format!("{} bytes, not 32", raw.len())))?;
        keys.insert(&k.id, public)
            .map_err(|e| invalid(e.to_string()))?;
    }
    Ok(keys)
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
/// (`Bundle`); a copy in the wrong namespace (`Misplaced`); a bundle of another policy than the one its object is
/// named for (`Bundle(WrongSubject)`, notaio's subject check, v0.8.0-rc.1); a store failure (`Store`); a floor that
/// kept moving under other replicas (`Contended`).
pub async fn admit(
    store: &dyn ClaimStore,
    envelope: &Envelope,
    namespace: &str,
    configmap: &str,
    keys: &TrustedKeys,
    now: Timestamp,
) -> Result<BundlePayload, Refusal> {
    let payload =
        verify_bundle(envelope, keys, &VerifyOptions::at(now)).map_err(Refusal::Bundle)?;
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
    keys: &TrustedKeys,
    now: Timestamp,
) -> Result<AudienceBundlePayload, Refusal> {
    let payload =
        verify_audience_bundle(envelope, keys, &VerifyOptions::at(now)).map_err(Refusal::Bundle)?;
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
                public_key: k.public_key.clone(),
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
    async fn check(suite: &Suite, keys: &TrustedKeys, v: &Vector) -> Result<(), String> {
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

    /// notaio names its schema v4 vectors `v4-...` (its ADR-0026 decision 8); every other
    /// vector is schema v3.
    fn is_v4(v: &Vector) -> bool {
        v.name.starts_with("v4-")
    }

    /// Every vector of one schema through [`check`]: the names of those whose verdict the broker
    /// did not reach.
    async fn failures(suite: &Suite, keys: &TrustedKeys, v4: bool) -> Vec<String> {
        let mut failed = Vec::new();
        for v in suite.vectors.iter().filter(|v| is_v4(v) == v4) {
            if let Err(why) = check(suite, keys, v).await {
                failed.push(format!("{}: {why}", v.name));
            }
        }
        failed
    }

    #[tokio::test]
    async fn the_broker_reaches_notaios_verdict_on_every_conformance_vector() {
        let suite = suite();
        let keys = trusted_keys(&configured(&suite)).expect("the suite's keys");
        // v0.9.0 ships 17 v3 vectors; a tag bump that ships fewer is worth a look before it passes.
        let v3 = suite.vectors.iter().filter(|v| !is_v4(v)).count();
        assert!(v3 >= 17, "{v3} v3 vectors");
        // notaio's security review (v0.8.0-rc.1): a bundle signed to outlive a day is refused, whatever it says.
        assert!(
            suite
                .vectors
                .iter()
                .any(|v| v.name == "refused-lifetime-too-long"),
            "the lifetime bound has its vector"
        );
        let failed = failures(&suite, &keys, false).await;
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// notaio v0.9.0 (its ADR-0026): the broker admits a schema v4 bundle as it admits a v3 one,
    /// and refuses every v4 vector notaio refuses, with notaio's reason. `min_schema` stays v3,
    /// so neither schema is required.
    #[tokio::test]
    async fn the_broker_reaches_notaios_verdict_on_every_v4_conformance_vector() {
        let suite = suite();
        let keys = trusted_keys(&configured(&suite)).expect("the suite's keys");
        let names: Vec<&str> = suite
            .vectors
            .iter()
            .filter(|v| is_v4(v))
            .map(|v| v.name.as_str())
            .collect();
        // v0.9.0 ships 7: one accepted, six refused.
        assert!(names.len() >= 7, "{names:?}");
        for name in [
            "v4-accepted",
            "v4-refused-under-v3-type",
            "v4-refused-v3-under-v4-type",
            "v4-refused-v3-with-v4-member",
            "v4-refused-without-subjects",
            "v4-refused-null-member",
            "v4-refused-unmodelled-member",
        ] {
            assert!(names.contains(&name), "no vector {name}");
        }
        let failed = failures(&suite, &keys, true).await;
        assert!(failed.is_empty(), "{failed:#?}");
    }

    /// The payload of every vector notaio accepts has the shape of its schema's JSON Schema in
    /// the kit (`bundle-v3.schema.json`, `bundle-v4.schema.json`): the members the schema
    /// requires, nothing it does not model, and the schema string it pins. A structural check,
    /// not a validator: the verdicts above are what decide admission.
    #[test]
    fn every_accepted_vector_has_the_shape_of_its_schema() {
        use base64::Engine as _;
        use sandboxpolicy_bundle::{SCHEMA_V3, SCHEMA_V4};

        let schema = |text: &str| -> serde_json::Value {
            serde_json::from_str(text).expect("the kit's schema parses")
        };
        let (v3, v4) = (
            schema(conformance::PAYLOAD_SCHEMA_JSON),
            schema(conformance::PAYLOAD_SCHEMA_V4_JSON),
        );
        let names = |v: &serde_json::Value| -> Vec<String> {
            v.as_array()
                .expect("a list of names")
                .iter()
                .map(|n| n.as_str().expect("a name").to_owned())
                .collect()
        };
        let mut seen = [0_usize; 2];
        for v in &suite().vectors {
            if !matches!(v.expect, Expect::Accepted { .. }) {
                continue;
            }
            let (kit, schema, i) = if is_v4(v) {
                (&v4, SCHEMA_V4, 1)
            } else {
                (&v3, SCHEMA_V3, 0)
            };
            seen[i] += 1;
            let bytes = STANDARD.decode(&v.envelope.payload).expect("base64");
            let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
            assert_eq!(payload["schema"], schema, "{}", v.name);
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
        assert!(seen[0] >= 4 && seen[1] >= 1, "accepted v3, v4: {seen:?}");
        // v3 knows nothing of subjects; v4 requires them.
        assert!(
            !v3["$defs"]["BundleContent"]["properties"]
                .as_object()
                .unwrap()
                .contains_key("subjects")
        );
        assert!(names(&v4["$defs"]["BundleContent"]["required"]).contains(&"subjects".to_owned()));
    }

    #[tokio::test]
    async fn a_bundle_read_from_another_namespace_is_refused_and_moves_nothing() {
        let suite = suite();
        let keys = trusted_keys(&configured(&suite)).unwrap();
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
        let keys = trusted_keys(&configured(&suite)).unwrap();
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

    fn audience_keys(suite: &AudienceSuite) -> TrustedKeys {
        let configured: Vec<TrustedKey> = suite
            .trusted_keys
            .iter()
            .map(|k| TrustedKey {
                id: k.key_id.clone(),
                public_key: k.public_key.clone(),
            })
            .collect();
        trusted_keys(&configured).expect("the audience suite's keys")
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
    async fn check_audience(
        suite: &AudienceSuite,
        keys: &TrustedKeys,
        v: &Vector,
    ) -> Result<(), String> {
        if v.min_version.is_some() {
            return conformance::run_audience(suite, v, keys);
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
        for (name, accepted) in [
            ("accepted-registry-v2", true),
            ("refused-v1-with-role", false),
            ("refused-v2-without-role", false),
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
        let keys = trusted_keys(&configured(&policies)).unwrap();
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

    fn key(id: &str, public_key: &str) -> TrustedKey {
        TrustedKey {
            id: id.into(),
            public_key: public_key.into(),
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
}
