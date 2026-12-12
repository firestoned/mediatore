// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! mediatore as a Security Token Service.
//!
//! Used when the upstream `IdP` cannot delegate (Dex + GitHub in a homelab), and optionally at
//! work for internal services that validate JWTs against a JWKS. Tokens carry an RFC 8693
//! `act` claim naming the sandbox (its claim SVID) as the actor and the person as `sub`.
//!
//! The broker can trust several upstream issuers, and a subject id is unique only inside the
//! issuer that gave it. [`SubjectPrefixes`] is what keeps two people with the same id at two
//! issuers from getting the same `sub` (ADR-0071): each issuer's short prefix goes in front
//! of the id, and a set of issuers that could yield one `sub` for two people is refused
//! before anything is minted.

use std::borrow::Cow;
use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::jwk::{Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mediatore_proto::Subject;
use serde::Serialize;
use uuid::Uuid;

/// Errors from minting.
#[derive(Debug, thiserror::Error)]
pub enum StsError {
    /// The signing key is not one of [`SIGNING_KEY_TYPES`], or does not parse as one: the STS
    /// refuses it at load rather than sign under an algorithm the key does not name
    /// (ADR-0087 decision 5).
    #[error(
        "signing key: not a PKCS#8 PEM key of a supported type (EC P-256, EC P-384, Ed25519, RSA of 2048 bits or more); refused (ADR-0087)"
    )]
    UnsupportedKey,
    /// The public JWK could not be derived from the signing key.
    #[error("jwk derivation: {0}")]
    Jwk(String),
    /// Encoding failed.
    #[error("encode: {0}")]
    Encode(jsonwebtoken::errors::Error),
    /// Requested TTL exceeds the configured maximum.
    #[error("ttl {requested}s exceeds max {max}s")]
    TtlTooLong {
        /// What was asked for.
        requested: i64,
        /// What is allowed.
        max: i64,
    },
    /// The subject's issuer has no `subject_prefix` while others do (ADR-0071 decision 4):
    /// its bare id could be another issuer's qualified one, so nothing is minted.
    #[error("issuer {issuer} has no subject_prefix and this STS qualifies `sub` (ADR-0071)")]
    NoSubjectPrefix {
        /// The issuer the subject logged in at.
        issuer: String,
    },
    /// A previous key to publish is not a public signing key this STS can stand behind: no
    /// JWKS, a key without a `kid` or with the current one, a `kid` twice, a symmetric key,
    /// private members, or a key that does not parse.
    #[error("previous key: {0}")]
    PreviousKey(String),
}

/// JWK members that only a private or symmetric key carries (RFC 7518 section 6). A previous
/// key carrying any of them is refused: it would be published.
const PRIVATE_JWK_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The longest `issuers[].subject_prefix`, delimiter included.
pub const SUBJECT_PREFIX_MAX_LEN: usize = 32;

/// What every `issuers[].subject_prefix` ends with, and never holds before its end: the
/// prefix of a `sub` is everything up to and including the first one.
pub const SUBJECT_PREFIX_DELIMITER: char = ':';

/// Why a set of issuers cannot be given unambiguous `sub` values (ADR-0071 decisions 1 and
/// 3). Each message names the configuration key and the issuer by its `url`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubjectPrefixError {
    /// Not the form decision 1 allows.
    #[error(
        "issuers[{issuer}].subject_prefix {prefix:?} must be 1 to 31 of a-z, 0-9, '.', '_' and '-', the first a letter or a digit, followed by one ':' (ADR-0071 decision 1)"
    )]
    Form {
        /// The issuer's `url`.
        issuer: String,
        /// The value as written.
        prefix: String,
    },
    /// Several issuers and this one has no prefix.
    #[error(
        "issuers[{issuer}].subject_prefix is not set: with {count} issuers every one needs a subject_prefix, or two people with the same subject id at two issuers would be minted the same `sub` (ADR-0071 decision 3)"
    )]
    Missing {
        /// The issuer's `url`.
        issuer: String,
        /// How many issuers are configured.
        count: usize,
    },
    /// Two issuers whose prefixes are equal, or one the start of the other.
    #[error(
        "issuers[{issuer}].subject_prefix {prefix:?} and issuers[{other}].subject_prefix {other_prefix:?} overlap: the two issuers could be minted the same `sub` (ADR-0071 decision 3)"
    )]
    Overlap {
        /// The later issuer's `url`.
        issuer: String,
        /// Its prefix.
        prefix: String,
        /// The earlier issuer's `url`.
        other: String,
        /// Its prefix.
        other_prefix: String,
    },
}

/// Whether `prefix` has the form of ADR-0071 decision 1: a letter or digit, then letters,
/// digits, `.`, `_` or `-` (lower case only, so a verifier that folds case cannot merge
/// two), then exactly one [`SUBJECT_PREFIX_DELIMITER`], at most
/// [`SUBJECT_PREFIX_MAX_LEN`] bytes in all.
#[must_use]
pub fn subject_prefix_is_well_formed(prefix: &str) -> bool {
    let Some(body) = prefix.strip_suffix(SUBJECT_PREFIX_DELIMITER) else {
        return false;
    };
    prefix.len() <= SUBJECT_PREFIX_MAX_LEN
        && body
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && body.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The `sub` prefix of each trusted issuer, checked as a set (ADR-0071), which qualifies each
/// of a token's `groups` too (ADR-0073).
///
/// Built only by [`SubjectPrefixes::new`], so a value of this type is always one under which
/// two different issuers cannot be minted the same `sub`: either there is one issuer at
/// most and no prefix (the bare id, as before ADR-0071), or every issuer that is known here
/// has a prefix and no prefix is the start of another.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectPrefixes {
    by_issuer: BTreeMap<String, String>,
}

impl SubjectPrefixes {
    /// Check the issuers as `(url, subject_prefix)` pairs, in configuration order.
    ///
    /// # Errors
    /// [`SubjectPrefixError::Form`] for a prefix outside decision 1's form, whatever the
    /// number of issuers; [`SubjectPrefixError::Missing`] when there are two or more
    /// issuers and one has none; [`SubjectPrefixError::Overlap`] when two are equal or one
    /// starts with the other.
    pub fn new<'a>(
        issuers: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
    ) -> Result<Self, SubjectPrefixError> {
        let issuers: Vec<_> = issuers.into_iter().collect();
        let count = issuers.len();
        let mut seen: Vec<(&str, &str)> = Vec::with_capacity(count);
        for (issuer, prefix) in issuers {
            let Some(prefix) = prefix else {
                if count > 1 {
                    return Err(SubjectPrefixError::Missing {
                        issuer: issuer.to_owned(),
                        count,
                    });
                }
                continue;
            };
            if !subject_prefix_is_well_formed(prefix) {
                return Err(SubjectPrefixError::Form {
                    issuer: issuer.to_owned(),
                    prefix: prefix.to_owned(),
                });
            }
            // The form already makes "starts with" mean "equals" (the delimiter is last and
            // nowhere else); the wider test is kept so the property does not rest on it.
            if let Some((other, other_prefix)) = seen
                .iter()
                .find(|(_, p)| p.starts_with(prefix) || prefix.starts_with(p))
            {
                return Err(SubjectPrefixError::Overlap {
                    issuer: issuer.to_owned(),
                    prefix: prefix.to_owned(),
                    other: (*other).to_owned(),
                    other_prefix: (*other_prefix).to_owned(),
                });
            }
            seen.push((issuer, prefix));
        }
        Ok(Self {
            by_issuer: seen
                .into_iter()
                .map(|(issuer, prefix)| (issuer.to_owned(), prefix.to_owned()))
                .collect(),
        })
    }

    /// True when no issuer has a prefix: `sub` is the bare subject id.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_issuer.is_empty()
    }

    /// The prefix of the issuer with this `url`, when it has one.
    #[must_use]
    pub fn get(&self, issuer: &str) -> Option<&str> {
        self.by_issuer.get(issuer).map(String::as_str)
    }

    /// The prefix this set gives `subject`'s issuer: `None` when no issuer has one.
    ///
    /// # Errors
    /// [`StsError::NoSubjectPrefix`] when some issuer has a prefix and this subject's does
    /// not (an issuer this set was not built with).
    fn prefix_for(&self, subject: &Subject) -> Result<Option<&str>, StsError> {
        match self.by_issuer.get(&subject.issuer) {
            Some(prefix) => Ok(Some(prefix.as_str())),
            None if self.by_issuer.is_empty() => Ok(None),
            None => Err(StsError::NoSubjectPrefix {
                issuer: subject.issuer.clone(),
            }),
        }
    }

    /// The `sub` for `subject`: its issuer's prefix and then its id, or the bare id when no
    /// issuer has a prefix.
    ///
    /// # Errors
    /// [`StsError::NoSubjectPrefix`] when some issuer has a prefix and this subject's does
    /// not (an issuer this set was not built with): fail closed, its bare id is not minted
    /// beside qualified ones.
    pub fn sub<'a>(&self, subject: &'a Subject) -> Result<Cow<'a, str>, StsError> {
        Ok(qualified(self.prefix_for(subject)?, &subject.id))
    }

    /// The `groups` for a token of `subject` (ADR-0073): its issuer's prefix in front of each
    /// of the upstream's groups, in the upstream's order and spelling, or the groups as they
    /// are when no issuer has a prefix. The same lookup as [`Self::sub`], so a token never
    /// carries one qualified and the other bare.
    ///
    /// # Errors
    /// [`StsError::NoSubjectPrefix`], exactly when [`Self::sub`] fails for `subject`.
    pub fn groups(&self, subject: &Subject, groups: &[String]) -> Result<Vec<String>, StsError> {
        let prefix = self.prefix_for(subject)?;
        Ok(groups
            .iter()
            .map(|group| qualified(prefix, group).into_owned())
            .collect())
    }
}

/// `value` behind `prefix`, or `value` itself when there is none.
fn qualified<'a>(prefix: Option<&str>, value: &'a str) -> Cow<'a, str> {
    match prefix {
        Some(prefix) => Cow::Owned(format!("{prefix}{value}")),
        None => Cow::Borrowed(value),
    }
}

/// RFC 8693 actor claim.
#[derive(Debug, Serialize)]
struct Actor<'a> {
    sub: &'a str,
}

#[derive(Debug, Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
    nbf: i64,
    jti: String,
    act: Actor<'a>,
    claim_uid: Uuid,
    upstream_iss: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    groups: Vec<String>,
}

/// What to mint.
#[derive(Debug)]
pub struct MintRequest<'a> {
    /// The person.
    pub subject: &'a Subject,
    /// The sandbox acting for them: its claim SPIFFE ID.
    pub actor_spiffe_id: &'a str,
    /// Kubernetes UID of the claim.
    pub claim_uid: Uuid,
    /// Exactly one downstream audience.
    pub audience: &'a str,
    /// Group memberships carried through from the upstream token, as the upstream spells
    /// them: the STS qualifies them by issuer itself ([`SubjectPrefixes::groups`], ADR-0073).
    pub groups: Vec<String>,
    /// Requested lifetime; capped by [`Sts::max_ttl_for`] the audience.
    pub ttl: SignedDuration,
}

/// A minted token.
#[derive(Debug)]
pub struct Minted {
    /// Compact JWS.
    pub token: String,
    /// Absolute expiry.
    pub expires_at: Timestamp,
}

/// One type of signing key the STS accepts, and the JWS algorithm it signs under.
#[derive(Debug, Clone, Copy)]
pub struct SigningKeyType {
    /// What the key is, as an operator would name it.
    pub name: &'static str,
    /// Parses a PKCS#8 (or, for RSA, PKCS#1) PEM key of this family; fails on any other.
    parse: fn(&[u8]) -> jsonwebtoken::errors::Result<EncodingKey>,
    /// The algorithm. For an EC key it also names the curve: deriving the public JWK under
    /// ES256 fails on a P-384 key, and the other way round.
    pub alg: Algorithm,
}

/// Every key type the STS signs with, in the order a key is tried against them (ADR-0087
/// decision 5: the algorithm comes from the key, never from a constant at the call site).
/// A key that matches no row is refused at load ([`StsError::UnsupportedKey`]). RSA signs
/// PSS, never PKCS#1 v1.5. No row is ML-DSA: jsonwebtoken 12.0.0 has no ML-DSA algorithm,
/// so the STS is a classical signer until it does (roadmap 19, row S-1).
pub const SIGNING_KEY_TYPES: &[SigningKeyType] = &[
    SigningKeyType {
        name: "EC P-256",
        parse: EncodingKey::from_ec_pem,
        alg: Algorithm::ES256,
    },
    SigningKeyType {
        name: "EC P-384",
        parse: EncodingKey::from_ec_pem,
        alg: Algorithm::ES384,
    },
    SigningKeyType {
        name: "Ed25519",
        parse: EncodingKey::from_ed_pem,
        alg: Algorithm::EdDSA,
    },
    SigningKeyType {
        name: "RSA",
        parse: EncodingKey::from_rsa_pem,
        alg: Algorithm::PS256,
    },
];

/// The signing key, its algorithm and its public JWK, from a PEM private key: the first row
/// of [`SIGNING_KEY_TYPES`] whose parser accepts the key, whose public JWK can be derived
/// under its algorithm, and under which the key signs a probe. The public JWK is derived
/// from the key itself, so the JWKS cannot drift from what is signed.
fn load_signing_key(
    private_key_pem: &[u8],
    kid: &str,
) -> Result<(EncodingKey, Algorithm, Jwk), StsError> {
    for row in SIGNING_KEY_TYPES {
        let Ok(key) = (row.parse)(private_key_pem) else {
            continue;
        };
        let Ok(mut jwk) = Jwk::from_encoding_key(&key, row.alg) else {
            continue;
        };
        // The signer is built here, not at the first mint: a key the provider refuses
        // (an RSA modulus below 2048 bits) fails the start.
        if jsonwebtoken::crypto::sign(b"mediatore-sts key probe", &key, row.alg).is_err() {
            continue;
        }
        jwk.common.key_id = Some(kid.to_owned());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        return Ok((key, row.alg, jwk));
    }
    Err(StsError::UnsupportedKey)
}

/// Token issuer, signing under the algorithm its key names ([`SIGNING_KEY_TYPES`]).
pub struct Sts {
    issuer: String,
    kid: String,
    key: EncodingKey,
    alg: Algorithm,
    max_ttl: SignedDuration,
    /// Per audience, a maximum of its own below `max_ttl` ([`Sts::with_audience_max_ttl`]).
    audience_max_ttl: BTreeMap<String, SignedDuration>,
    /// Per upstream issuer, what goes in front of the subject id in `sub`
    /// ([`Sts::with_subject_prefixes`]); empty is the bare id.
    subject_prefixes: SubjectPrefixes,
    jwks: serde_json::Value,
}

impl std::fmt::Debug for Sts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sts")
            .field("issuer", &self.issuer)
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl Sts {
    /// Build an issuer from a private key in PKCS#8 PEM form (RSA may also be PKCS#1): EC
    /// P-256 signs ES256, EC P-384 ES384, Ed25519 `EdDSA`, RSA of 2048 bits or more PS256
    /// ([`SIGNING_KEY_TYPES`]).
    ///
    /// The public JWKS served at `/.well-known/jwks.json` is derived from the key, so the
    /// two can never drift, and it names what the key is (`kty`, `crv`, `alg`). A signer
    /// whose key lives outside the process (`OpenBao` transit) will be a separate
    /// constructor.
    ///
    /// # Errors
    /// [`StsError::UnsupportedKey`] for any other key, or one that does not parse: fail
    /// closed, nothing is signed under a guessed algorithm.
    pub fn new(
        issuer: impl Into<String>,
        kid: impl Into<String>,
        private_key_pem: &[u8],
        max_ttl: SignedDuration,
    ) -> Result<Self, StsError> {
        let kid: String = kid.into();
        let (key, alg, jwk) = load_signing_key(private_key_pem, &kid)?;
        let jwk = serde_json::to_value(jwk).map_err(|e| StsError::Jwk(e.to_string()))?;
        let jwks = serde_json::json!({ "keys": [jwk] });
        Ok(Self {
            issuer: issuer.into(),
            kid,
            key,
            alg,
            max_ttl,
            audience_max_ttl: BTreeMap::new(),
            subject_prefixes: SubjectPrefixes::default(),
            jwks,
        })
    }

    /// The JWS algorithm every token is signed under: the one the signing key names.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// Bound tokens for `audience` to `max_ttl` (the audience's own `max_ttl` from the
    /// configuration), whatever the other audiences allow. A value above the issuer's
    /// maximum changes nothing: the lower of the two applies.
    #[must_use]
    pub fn with_audience_max_ttl(
        mut self,
        audience: impl Into<String>,
        max_ttl: SignedDuration,
    ) -> Self {
        self.audience_max_ttl.insert(audience.into(), max_ttl);
        self
    }

    /// Qualify `sub` by upstream issuer (ADR-0071): a subject of an issuer with a prefix is
    /// minted `<prefix><id>`. The set was checked when it was built, so two issuers cannot
    /// be minted the same `sub`. Without this call, or with an empty set, `sub` is the bare
    /// id: right for one issuer, and what every token was before ADR-0071.
    #[must_use]
    pub fn with_subject_prefixes(mut self, prefixes: SubjectPrefixes) -> Self {
        self.subject_prefixes = prefixes;
        self
    }

    /// Maximum lifetime of a token for `audience`: its own maximum when it has one, never
    /// above [`Self::max_ttl`].
    #[must_use]
    pub fn max_ttl_for(&self, audience: &str) -> SignedDuration {
        self.audience_max_ttl
            .get(audience)
            .map_or(self.max_ttl, |own| (*own).min(self.max_ttl))
    }

    /// Issuer URL as written into `iss`.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Maximum lifetime this issuer will grant.
    #[must_use]
    pub fn max_ttl(&self) -> SignedDuration {
        self.max_ttl
    }

    /// The public JWKS document.
    #[must_use]
    pub fn jwks(&self) -> &serde_json::Value {
        &self.jwks
    }

    /// Publish, after the current key, the public keys of earlier signing keys, read from a
    /// JWKS document (what `/.well-known/jwks.json` served before a rotation). Nothing is
    /// signed with them: they are there so a token minted under the previous key verifies
    /// until it expires, and so replicas that roll one at a time publish a set that covers
    /// both keys. A key may be listed in `jwks` beside its successor; the current `kid` is
    /// left out, since this STS publishes its own.
    ///
    /// # Errors
    /// [`StsError::PreviousKey`] when the document is no JWKS, or a key in it has no `kid`,
    /// repeats one, carries private members or is symmetric, or does not parse as a public
    /// key.
    pub fn with_previous_keys(mut self, jwks: &[u8]) -> Result<Self, StsError> {
        let bad = |why: String| StsError::PreviousKey(why);
        let doc: serde_json::Value =
            serde_json::from_slice(jwks).map_err(|e| bad(format!("not JSON: {e}")))?;
        let listed = doc
            .get("keys")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| bad("not a JWKS: no `keys` array".into()))?;
        let mut seen: Vec<String> = vec![self.kid.clone()];
        let mut published = Vec::new();
        for raw in listed {
            let members = raw
                .as_object()
                .ok_or_else(|| bad("a key that is not a JSON object".into()))?;
            if let Some(m) = PRIVATE_JWK_MEMBERS
                .iter()
                .find(|m| members.contains_key(**m))
            {
                return Err(bad(format!(
                    "a key carries the private or symmetric member `{m}`: list public keys only"
                )));
            }
            let jwk: jsonwebtoken::jwk::Jwk =
                serde_json::from_value(raw.clone()).map_err(|e| bad(format!("not a JWK: {e}")))?;
            let kid = jwk
                .common
                .key_id
                .clone()
                .ok_or_else(|| bad("a key without a kid".into()))?;
            if kid == self.kid {
                // The current key, as the document served before the rotation listed it.
                continue;
            }
            if seen.contains(&kid) {
                return Err(bad(format!("kid {kid} is listed twice")));
            }
            if matches!(
                jwk.algorithm,
                jsonwebtoken::jwk::AlgorithmParameters::OctetKey(_)
            ) {
                return Err(bad(format!("kid {kid} is a symmetric key")));
            }
            jsonwebtoken::DecodingKey::from_jwk(&jwk)
                .map_err(|e| bad(format!("kid {kid}: {e}")))?;
            seen.push(kid);
            published.push(serde_json::to_value(&jwk).map_err(|e| bad(e.to_string()))?);
        }
        if let Some(keys) = self.jwks["keys"].as_array_mut() {
            keys.extend(published);
        }
        Ok(self)
    }

    /// Mint a token that expires `req.ttl` after `now`. `now` is the caller's when it has
    /// already measured the lifetime against a deadline of its own (a claim's), and
    /// injectable for tests.
    ///
    /// # Errors
    /// [`StsError::TtlTooLong`] when `req.ttl` is above [`Self::max_ttl_for`] the audience;
    /// [`StsError::NoSubjectPrefix`] when `sub` is qualified and the subject's issuer has no
    /// prefix; [`StsError::Encode`] when signing fails.
    pub fn mint_at(&self, req: &MintRequest<'_>, now: Timestamp) -> Result<Minted, StsError> {
        let max = self.max_ttl_for(req.audience);
        if req.ttl > max {
            return Err(StsError::TtlTooLong {
                requested: req.ttl.as_secs(),
                max: max.as_secs(),
            });
        }
        let expires_at = now + req.ttl;
        // One lookup for both claims (ADR-0073 decision 3): both qualified, or both bare, or
        // nothing signed.
        let prefix = self.subject_prefixes.prefix_for(req.subject)?;
        let sub = qualified(prefix, &req.subject.id);
        let groups = req
            .groups
            .iter()
            .map(|group| qualified(prefix, group).into_owned())
            .collect();
        let claims = Claims {
            iss: &self.issuer,
            sub: &sub,
            aud: req.audience,
            exp: expires_at.as_second(),
            iat: now.as_second(),
            nbf: now.as_second() - 30,
            jti: Uuid::new_v4().to_string(),
            act: Actor {
                sub: req.actor_spiffe_id,
            },
            claim_uid: req.claim_uid,
            upstream_iss: &req.subject.issuer,
            groups,
        };
        let header = Header {
            alg: self.alg,
            kid: Some(self.kid.clone()),
            ..Default::default()
        };
        let token = jsonwebtoken::encode(&header, &claims, &self.key).map_err(StsError::Encode)?;
        Ok(Minted { token, expires_at })
    }

    /// Mint a token as of now.
    pub fn mint(&self, req: &MintRequest<'_>) -> Result<Minted, StsError> {
        self.mint_at(req, Timestamp::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway P-256 key for tests only.
    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFApsEtOoq/zU2AMl
NjczQzdEb8+EC12wyP1hNepqJkuhRANCAATOWnqq6rNaA6njNwPcprZBfF0+PImq
MUX5AKaxsGDNBXbbUOvRmJfjaSyiqtitNnd5Zd7UoxcUu0EiVY9OuHW2
-----END PRIVATE KEY-----
";

    fn test_sts() -> Sts {
        Sts::new(
            "https://mediatore.test",
            "k1",
            TEST_KEY.as_bytes(),
            SignedDuration::from_mins(15),
        )
        .unwrap()
    }

    #[test]
    fn rejects_ttl_over_max() {
        let sts = test_sts();
        let subject = Subject {
            issuer: "https://dex.test".into(),
            id: "octocat".into(),
            display: None,
        };
        let req = MintRequest {
            subject: &subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience: "grafana",
            groups: vec![],
            ttl: SignedDuration::from_hours(2),
        };
        assert!(matches!(sts.mint(&req), Err(StsError::TtlTooLong { .. })));
    }

    #[test]
    fn an_audience_with_a_maximum_of_its_own_is_held_to_it_and_the_others_are_not() {
        let sts = test_sts()
            .with_audience_max_ttl("short", SignedDuration::from_mins(2))
            .with_audience_max_ttl("generous", SignedDuration::from_hours(2));
        assert_eq!(sts.max_ttl_for("short"), SignedDuration::from_mins(2));
        assert_eq!(sts.max_ttl_for("grafana"), SignedDuration::from_mins(15));
        assert_eq!(
            sts.max_ttl_for("generous"),
            SignedDuration::from_mins(15),
            "never above the issuer's maximum"
        );
        let subject = Subject {
            issuer: "https://dex.test".into(),
            id: "octocat".into(),
            display: None,
        };
        let request = |audience: &'static str, ttl: SignedDuration| MintRequest {
            subject: &subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience,
            groups: vec![],
            ttl,
        };
        let five = SignedDuration::from_mins(5);
        assert!(matches!(
            sts.mint(&request("short", five)),
            Err(StsError::TtlTooLong { max: 120, .. })
        ));
        assert!(sts.mint(&request("grafana", five)).is_ok());
        assert!(
            sts.mint(&request("short", SignedDuration::from_mins(2)))
                .is_ok()
        );
    }

    #[test]
    fn a_token_expires_ttl_after_the_instant_it_is_minted_at() {
        let sts = test_sts();
        let subject = Subject {
            issuer: "https://dex.test".into(),
            id: "octocat".into(),
            display: None,
        };
        let req = MintRequest {
            subject: &subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience: "grafana",
            groups: vec![],
            ttl: SignedDuration::from_secs(60),
        };
        let now = Timestamp::now();
        let m = sts.mint_at(&req, now).unwrap();
        assert_eq!(m.expires_at, now + SignedDuration::from_secs(60));

        let jwk = &sts.jwks()["keys"][0];
        let key = jsonwebtoken::DecodingKey::from_ec_components(
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap(),
        )
        .unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES256);
        validation.set_audience(&["grafana"]);
        let data = jsonwebtoken::decode::<serde_json::Value>(&m.token, &key, &validation).unwrap();
        assert_eq!(data.claims["exp"], m.expires_at.as_second());
    }

    #[test]
    fn mints_three_part_jws() {
        let sts = test_sts();
        let subject = Subject {
            issuer: "https://dex.test".into(),
            id: "octocat".into(),
            display: None,
        };
        let req = MintRequest {
            subject: &subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience: "grafana",
            groups: vec!["firestoned:sandbox-users".into()],
            ttl: SignedDuration::from_mins(5),
        };
        let m = sts.mint(&req).unwrap();
        assert_eq!(m.token.split('.').count(), 3);
    }

    #[test]
    fn jwks_is_derived_from_the_signing_key() {
        let sts = test_sts();
        let keys = sts.jwks()["keys"].as_array().unwrap();
        assert_eq!(keys.len(), 1);
        let jwk = &keys[0];
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["kid"], "k1");
        assert!(jwk["x"].as_str().is_some_and(|x| !x.is_empty()));
        assert!(jwk["y"].as_str().is_some_and(|y| !y.is_empty()));
    }

    #[test]
    fn minted_token_verifies_against_the_derived_jwk() {
        let sts = test_sts();
        let subject = Subject {
            issuer: "https://dex.test".into(),
            id: "octocat".into(),
            display: Some("octocat@example.com".into()),
        };
        let claim_uid = Uuid::new_v4();
        let req = MintRequest {
            subject: &subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid,
            audience: "grafana",
            groups: vec![],
            ttl: SignedDuration::from_mins(5),
        };
        let m = sts.mint(&req).unwrap();

        let jwk = &sts.jwks()["keys"][0];
        let key = jsonwebtoken::DecodingKey::from_ec_components(
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap(),
        )
        .unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES256);
        validation.set_audience(&["grafana"]);
        validation.set_issuer(&["https://mediatore.test"]);
        let data = jsonwebtoken::decode::<serde_json::Value>(&m.token, &key, &validation).unwrap();
        assert_eq!(data.claims["sub"], "octocat");
        assert_eq!(data.claims["act"]["sub"], "spiffe://td/banlieue/claim/x");
        assert_eq!(data.claims["claim_uid"], claim_uid.to_string());
        assert_eq!(data.claims["upstream_iss"], "https://dex.test");
    }

    // ----- ADR-0071: `sub` qualified by upstream issuer ---------------------------------------------

    const DEX: &str = "https://dex.test";
    const OTHER: &str = "https://login.example.com";

    fn subject_at(issuer: &str) -> Subject {
        Subject {
            issuer: issuer.into(),
            id: "octocat".into(),
            display: None,
        }
    }

    /// The `sub` and `upstream_iss` of a token minted for `subject`, read after verification.
    fn minted_sub(sts: &Sts, subject: &Subject) -> Result<(String, String), StsError> {
        let m = sts.mint(&MintRequest {
            subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience: "grafana",
            groups: vec![],
            ttl: SignedDuration::from_mins(5),
        })?;
        let jwk = &sts.jwks()["keys"][0];
        let key = jsonwebtoken::DecodingKey::from_ec_components(
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap(),
        )
        .unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES256);
        validation.set_audience(&["grafana"]);
        let claims = jsonwebtoken::decode::<serde_json::Value>(&m.token, &key, &validation)
            .unwrap()
            .claims;
        Ok((
            claims["sub"].as_str().unwrap().to_owned(),
            claims["upstream_iss"].as_str().unwrap().to_owned(),
        ))
    }

    #[test]
    fn one_issuer_without_a_prefix_keeps_the_bare_sub() {
        let prefixes = SubjectPrefixes::new([(DEX, None)]).unwrap();
        assert!(prefixes.is_empty());
        let sts = test_sts().with_subject_prefixes(prefixes);
        assert_eq!(
            minted_sub(&sts, &subject_at(DEX)).unwrap(),
            ("octocat".to_owned(), DEX.to_owned())
        );
        // No issuer at all (a broker that only places secrets) is the same empty set.
        assert!(SubjectPrefixes::new([]).unwrap().is_empty());
    }

    #[test]
    fn a_prefixed_issuers_sub_is_the_prefix_then_the_subject_id() {
        let prefixes = SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap();
        assert_eq!(prefixes.get(DEX), Some("dex:"));
        let sts = test_sts().with_subject_prefixes(prefixes);
        assert_eq!(
            minted_sub(&sts, &subject_at(DEX)).unwrap(),
            ("dex:octocat".to_owned(), DEX.to_owned()),
            "the prefix, then the id; upstream_iss stays"
        );
    }

    #[test]
    fn the_same_subject_id_at_two_issuers_mints_two_different_subs() {
        let sts = test_sts().with_subject_prefixes(
            SubjectPrefixes::new([(DEX, Some("dex:")), (OTHER, Some("corp:"))]).unwrap(),
        );
        let (dex, _) = minted_sub(&sts, &subject_at(DEX)).unwrap();
        let (other, _) = minted_sub(&sts, &subject_at(OTHER)).unwrap();
        assert_eq!(dex, "dex:octocat");
        assert_eq!(other, "corp:octocat");
        assert_ne!(dex, other);
    }

    #[test]
    fn two_issuers_without_prefixes_are_refused_naming_the_key() {
        let err = SubjectPrefixes::new([(DEX, None), (OTHER, None)]).unwrap_err();
        assert_eq!(
            err,
            SubjectPrefixError::Missing {
                issuer: DEX.into(),
                count: 2
            }
        );
        let text = err.to_string();
        assert!(
            text.contains(&format!("issuers[{DEX}].subject_prefix")),
            "{text}"
        );
    }

    #[test]
    fn two_issuers_with_one_prefix_missing_are_refused() {
        for issuers in [
            [(DEX, Some("dex:")), (OTHER, None)],
            [(OTHER, None), (DEX, Some("dex:"))],
        ] {
            assert_eq!(
                SubjectPrefixes::new(issuers).unwrap_err(),
                SubjectPrefixError::Missing {
                    issuer: OTHER.into(),
                    count: 2
                }
            );
        }
    }

    #[test]
    fn two_issuers_with_the_same_prefix_are_refused() {
        let err = SubjectPrefixes::new([(DEX, Some("idp:")), (OTHER, Some("idp:"))]).unwrap_err();
        assert!(
            matches!(&err, SubjectPrefixError::Overlap { issuer, other, .. } if issuer == OTHER && other == DEX),
            "{err}"
        );
        let text = err.to_string();
        assert!(text.contains("subject_prefix"), "{text}");
    }

    #[test]
    fn a_prefix_outside_the_charset_or_without_the_delimiter_is_refused() {
        for good in ["dex:", "a:", "corp-2.eu_west:", "0:"] {
            assert!(subject_prefix_is_well_formed(good), "{good}");
        }
        let long = format!("{}:", "a".repeat(SUBJECT_PREFIX_MAX_LEN));
        for bad in [
            "",
            ":",
            "dex",
            "dex/",
            "Dex:",
            "dex :",
            "-dex:",
            ".dex:",
            "dex::",
            "a:b:",
            "d\u{e9}x:",
            "dex:|",
            " dex:",
            &long,
        ] {
            assert!(!subject_prefix_is_well_formed(bad), "{bad:?}");
            // One issuer or several, a malformed prefix is refused, with the key named.
            let err = SubjectPrefixes::new([(DEX, Some(bad))]).unwrap_err();
            assert_eq!(
                err,
                SubjectPrefixError::Form {
                    issuer: DEX.into(),
                    prefix: bad.into()
                }
            );
        }
        let longest = format!("{}:", "a".repeat(SUBJECT_PREFIX_MAX_LEN - 1));
        assert!(subject_prefix_is_well_formed(&longest));
    }

    #[test]
    fn no_prefix_can_be_the_start_of_another() {
        // `a:` inside `a:b:` would let (`a:`, id `b:x`) and (`a:b:`, id `x`) be one `sub`.
        // The form refuses the second, and the set check would refuse the pair by itself.
        assert_eq!(
            SubjectPrefixes::new([(DEX, Some("a:")), (OTHER, Some("a:b:"))]).unwrap_err(),
            SubjectPrefixError::Form {
                issuer: OTHER.into(),
                prefix: "a:b:".into()
            }
        );
        // A subject id may itself hold the delimiter: the prefix is up to the first one.
        let sts = test_sts().with_subject_prefixes(
            SubjectPrefixes::new([(DEX, Some("a:")), (OTHER, Some("ab:"))]).unwrap(),
        );
        let odd = Subject {
            issuer: DEX.into(),
            id: "b:octocat".into(),
            display: None,
        };
        assert_eq!(minted_sub(&sts, &odd).unwrap().0, "a:b:octocat");
        assert_eq!(
            minted_sub(&sts, &subject_at(OTHER)).unwrap().0,
            "ab:octocat"
        );
    }

    #[test]
    fn an_issuer_without_an_entry_is_refused_at_mint_once_any_prefix_is_configured() {
        let sts =
            test_sts().with_subject_prefixes(SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap());
        let err = minted_sub(&sts, &subject_at(OTHER)).unwrap_err();
        assert!(
            matches!(&err, StsError::NoSubjectPrefix { issuer } if issuer == OTHER),
            "{err}"
        );
    }

    // ----- ADR-0073: `groups` qualified by the same prefix -------------------------------------------

    /// The `sub` and `groups` of a token minted for `subject` with `groups`, read after
    /// verification. `None` for `groups` when the claim is absent.
    fn minted_sub_and_groups(
        sts: &Sts,
        subject: &Subject,
        groups: &[&str],
    ) -> Result<(String, Option<Vec<String>>), StsError> {
        let m = sts.mint(&MintRequest {
            subject,
            actor_spiffe_id: "spiffe://td/banlieue/claim/x",
            claim_uid: Uuid::new_v4(),
            audience: "grafana",
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            ttl: SignedDuration::from_mins(5),
        })?;
        let jwk = &sts.jwks()["keys"][0];
        let key = jsonwebtoken::DecodingKey::from_ec_components(
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap(),
        )
        .unwrap();
        let mut validation = jsonwebtoken::Validation::new(Algorithm::ES256);
        validation.set_audience(&["grafana"]);
        let claims = jsonwebtoken::decode::<serde_json::Value>(&m.token, &key, &validation)
            .unwrap()
            .claims;
        let groups = claims.get("groups").map(|g| {
            g.as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        });
        Ok((claims["sub"].as_str().unwrap().to_owned(), groups))
    }

    fn owned(groups: &[&str]) -> Vec<String> {
        groups.iter().map(|g| (*g).to_owned()).collect()
    }

    #[test]
    fn a_prefixed_issuers_groups_are_the_prefix_then_each_group() {
        let sts =
            test_sts().with_subject_prefixes(SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap());
        let (sub, groups) =
            minted_sub_and_groups(&sts, &subject_at(DEX), &["platform-admins", "readers"]).unwrap();
        assert_eq!(sub, "dex:octocat");
        assert_eq!(
            groups,
            Some(owned(&["dex:platform-admins", "dex:readers"])),
            "every element qualified, in the upstream's order"
        );
    }

    #[test]
    fn the_upstreams_order_and_spelling_are_kept() {
        let sts =
            test_sts().with_subject_prefixes(SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap());
        let upstream = ["zeta", "Alpha", " padded ", "mid"];
        let (_, groups) = minted_sub_and_groups(&sts, &subject_at(DEX), &upstream).unwrap();
        assert_eq!(
            groups,
            Some(owned(&["dex:zeta", "dex:Alpha", "dex: padded ", "dex:mid"])),
            "nothing folded, trimmed, sorted or split"
        );
    }

    #[test]
    fn one_issuer_without_a_prefix_keeps_the_bare_groups() {
        let sts = test_sts().with_subject_prefixes(SubjectPrefixes::new([(DEX, None)]).unwrap());
        let (sub, groups) =
            minted_sub_and_groups(&sts, &subject_at(DEX), &["platform-admins"]).unwrap();
        assert_eq!(sub, "octocat");
        assert_eq!(groups, Some(owned(&["platform-admins"])));
    }

    #[test]
    fn the_same_group_at_two_issuers_mints_two_different_groups() {
        let sts = test_sts().with_subject_prefixes(
            SubjectPrefixes::new([(DEX, Some("dex:")), (OTHER, Some("corp:"))]).unwrap(),
        );
        let (_, at_dex) =
            minted_sub_and_groups(&sts, &subject_at(DEX), &["platform-admins"]).unwrap();
        let (_, at_other) =
            minted_sub_and_groups(&sts, &subject_at(OTHER), &["platform-admins"]).unwrap();
        assert_eq!(at_dex, Some(owned(&["dex:platform-admins"])));
        assert_eq!(at_other, Some(owned(&["corp:platform-admins"])));
        assert_ne!(at_dex, at_other);
    }

    #[test]
    fn a_group_holding_the_delimiter_is_still_its_own_issuers() {
        let sts = test_sts().with_subject_prefixes(
            SubjectPrefixes::new([(DEX, Some("dex:")), (OTHER, Some("corp:"))]).unwrap(),
        );
        // A group at Dex spelled like the other issuer's prefix stays Dex's: the prefix of a
        // qualified value is everything up to its first `:`.
        let (_, groups) = minted_sub_and_groups(
            &sts,
            &subject_at(DEX),
            &["corp:admins", "example-org:admins"],
        )
        .unwrap();
        let groups = groups.unwrap();
        assert_eq!(
            groups,
            owned(&["dex:corp:admins", "dex:example-org:admins"])
        );
        for group in &groups {
            assert_eq!(group.split_once(':').map(|(p, _)| p), Some("dex"));
        }
    }

    #[test]
    fn a_token_never_carries_a_qualified_sub_beside_bare_groups() {
        let prefixes = SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap();
        // The helper is refused for an issuer outside the set, as `sub` is.
        assert!(matches!(
            prefixes.groups(&subject_at(OTHER), &owned(&["admins"])),
            Err(StsError::NoSubjectPrefix { issuer }) if issuer == OTHER
        ));
        // And at mint nothing is signed: the refusal comes before the token.
        let sts = test_sts().with_subject_prefixes(prefixes);
        let err = minted_sub_and_groups(&sts, &subject_at(OTHER), &["admins"]).unwrap_err();
        assert!(
            matches!(&err, StsError::NoSubjectPrefix { issuer } if issuer == OTHER),
            "{err}"
        );
    }

    // ----- ADR-0087 decision 5: the algorithm comes from the signing key ---------------------

    // Throwaway keys for tests only, one per accepted type (PKCS#8 PEM, from `openssl genpkey`).
    const P384_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAcxgnYlVY/nyd9zMSA
zYO1rD1DGH9DRw/n1CydcPIZ9//O8T8++QJxSbwrsqsAdYahZANiAATN1fFTTstp
Myvy/DjPWHOzA7/3yniuwRLPbQLr7Uw5yPB5St/xEAvApaa10a4aV4KtBupoUrym
pXD8Y62V+Fbey98wvL9QShbl2dz/4CBj8UP2BaE+jEs8SAqHDBVqlsY=
-----END PRIVATE KEY-----
";
    const ED25519_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHB/mHXo0XbbcuuwmU4eiYcIR4SZH40LOgdU5BH94f9G
-----END PRIVATE KEY-----
";
    const RSA_2048_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEugIBADANBgkqhkiG9w0BAQEFAASCBKQwggSgAgEAAoIBAQCt/dVihhYRWOKG
89QbYXAV3KfKQ1q1PEnL75fUDblFKX0nq2rzESpx7UOyXU/bDRxISY2XoGuQHagZ
8DjdD3LRRzWl926aadAQmUgTjvDPfIGZWTH2/XilCnozfNPC/GboxF6rI6CoPzpY
vTz1RndwMiWsxClnbIyjxIwE5nlgtxFsXGbT40I2BOjETHkZFegGpJwmxJIN1SmT
ZrWDiNxTA8vBR8/VpCrQLQq8YNur+pc9X0XSYHdJOSWq75Xe27MFC0WCzJaLz+TD
5O3s7O7ACInJ5/grw/80CB54BT05L8bYl4M90tfAhs2hQeWhWe+QMHP361vuTomg
9I5+4mQbAgMBAAECgf91GoXUo2AT3KaTRncus+e5Dj3nO/pIXAVBNisWHdJVW7NJ
4Ea8lK4KrwwAwVJHkEVAth2E5XA2KXKRb1xKBwM5L1ymLYeGLf6nQmBLAb/Ilb3f
9oOqfXQ3i4UPFEx9C+lsGFV8HKimHU3XPnU1a3OuR+8Tf1ykvbQbzvHiRWbR2ksQ
Z4R2dwQuDjlzrHJIs4zSIo5209ED4wWAV8SVxEvs8zMFR+4U15On8WrBL7GvAirb
VMxSNLXA8oVBiscIp6IRBT6UNq0B4LTUUVRxxKNzWwxb9RGj/urKBUEYGIJrmRkH
ry2roA2X1kIWzbNOHPCawZq4aTR23T2A0U6AHDECgYEA6NgREedjMmXF4UOnuf0s
VxRs/sCDktdZb1IIHgtxFJaCPA8Jl6s0jWL+HHIxrntRmt5Qwf1qJd8Z6Z7alVuT
Gvq35Cjpj0q27l4W7o2r+06aPBkB6JjP0XTFpUwb6g5CgapMTwkm2sJ1y1RClSjc
Ig5N5HL5P9ZpZS9nnf11YE8CgYEAv0tz0zVEoa6Tyf6y3B0ttdf7ZknxPnWm8Ywy
AVnOlWRwTLJ3OFb2ATruz+d4rRkv8amPk8al5dkRBxy4GhNKP7xWw9gbdHx6rNmE
NIqkqMTDxw1aoz4BjnAopFUtFClXqLXIJYiNqoDGIJ1SBBuNRf1Ewj5B4eLLCn9D
kIQ0oHUCgYAVZ+/BzpzvAC499GNSFPVjmAwhK3+tG0Esm8UFRhYCR4f3j4ZZPDMb
oHMuGE169fldnHyeKPb+PlF6idEclAulGlGXly9Jrhu9NEc1bS7XbrV9OutS/+Fz
JyIYfTO/w8nXc9mKFpRM3j3IEJoCbnw2YUxF6VACz2pnFAGZo7iLvwKBgHeapYCY
/aBZlu3k4c/eLoZT1EvQT5XN2eOM1Hcjv5aIhe5uZzxCou2B+27iOwF/jgp7CdpL
ic58OblIq5MiHHpdN6KbrA7ZBZqtJYv0Y59h50a9gr4uNqroVYDqAJVqg/RoNAvD
pU/F1BrwQidvUpVAFY2df3PMaUbW61egUYdBAoGAMmwowOHjUCPZHLV+b4s4MOgZ
kDAOskSwpZC0H2H8Han8cvX6kQZWVPGaAemuu6c5vhBtn8JExXuj+kOTgx67jmu3
JcK09rRRJwQ36zbhG13FJLMjx0MM3HCGoDv8VTlLkAs6XZEHDakDeOoqYfNHEI/Y
MPv+YF++tJQezSPCbpg=
-----END PRIVATE KEY-----
";
    // Keys of types the STS does not sign with: each is refused at load.
    const P521_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAaMu9qDgI3wXEQadL
uXB38Cle9MJq1Yji96EJMDH6M2aPHoBVRjpMxs4L7nnPrZuOoma0CWZs90cl2YWT
xZBtWJahgYkDgYYABAFXuB6Mr4BuV8471QdbSSX1vY/O21Ae6TVUpWW5Q+NLhfnu
DfhAa7GurFYBopJbpmxVDqfTOBeuLKUq+GA9ewJZFwDxFpjuPU2MiKOtWqGXaILo
1KZZ+hHmhM/Uf3hGVwooib6rH4dFi0fWE8OgH+qIz6C0dEDySv+R3UteUOGK4j/h
7w==
-----END PRIVATE KEY-----
";
    const ED448_KEY: &str = "-----BEGIN PRIVATE KEY-----
MEcCAQAwBQYDK2VxBDsEOXeDKwoyKNfqDK/lm2dMXnUWjXEr1R1RNW3C4If+YlP3
Ohn0icpdK8HOTpn+evEvPH1a2noVMaiNPw==
-----END PRIVATE KEY-----
";
    const RSA_1024_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAO6iXb24nzcoyuzN
OJmZXU9JvwIO/AK4TfGT5dV1BcNNz5J6dzvBo5WOTvS8PdQNBSENxncMEFZscn7S
Rm6Ee3e0DzZtiAz3gTrsj9GzZIdWdmukvv91XOquxQb44Jv+vy9Lo9PawXlr7ZZ+
FZPAU+dvp4qBky8kS4QuPJTEHofPAgMBAAECgYAV1S0WaonGlijauXvwMaPj2S9s
lMphxVL8QzfH68j3MWtIT4QRJ4o76KU4pvBRMk/B0mzR/3yPK6TeDYb8HYreH5Ff
SVO3xYVbqufhZmAuodhBRjcGdpZP5evAQ5+cdsXwd2ldL4OfAfZTR1v4W9IS1r3w
QE8ZvsqF4pocC7SMYQJBAP2BXSoN0oFjGs73MXz+sq/hEYC6kSXFeRjvRzkkt4AS
MtKsCGXshkzeULRx0UH+W3AK24F8c58hwUX6ltL1g2MCQQDw+4nn+0qh9cU/xYcu
pSWvVznB+fv9ab07KlzkzHRcasF+3fs8yAiSc0wI3EzVq4G3gm0nZV/mqtexx23l
hZOlAkEApy8qlvJ4spX+dyH1BD8g7vcayO/Bi8x4+aXMLfZ2AkN+OwvzmexsAcPY
K7ioTcKG4RR4ASRnSDpFsXX7A/OgiwJAduppfwROK+Xv1CxRLP9pvUC5y7LkWoTX
UF7zQCR0NzanDUfVNoUvVbV3i9fKQpZDiJ7f5lTsIhOkJKJY5K4p0QJBAKWzKNYf
8UF0yRp4JZCg67F36XsKCavJ7nMhhUboVtX1I5VOFBq8NcuJpHH9FxjB4awrfCR+
rpFA7wLgKGYPDmg=
-----END PRIVATE KEY-----
";
    // An ML-DSA-65 key (seed-only PKCS#8): jsonwebtoken 12.0.0 has no ML-DSA algorithm, so
    // the STS cannot sign with one yet and must say so rather than sign with something else.
    const ML_DSA_65_KEY: &str = "-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIKI77p5jh9zMCTEewsua7V5NGYVavp1/ZC8d
j10la8XR
-----END PRIVATE KEY-----
";

    fn sts_with(key: &str) -> Result<Sts, StsError> {
        Sts::new(
            "https://mediatore.test",
            "k1",
            key.as_bytes(),
            SignedDuration::from_mins(15),
        )
    }

    /// Mint one token, then verify it the way a relying party does: the key is found in the
    /// published JWKS by the header's `kid`, and the algorithm is the one the JWK names.
    /// Returns the header's `alg` and the published JWK.
    fn mint_and_verify_through_jwks(sts: &Sts) -> (Algorithm, serde_json::Value) {
        let subject = subject_at(DEX);
        let m = sts
            .mint(&MintRequest {
                subject: &subject,
                actor_spiffe_id: "spiffe://td/banlieue/claim/x",
                claim_uid: Uuid::new_v4(),
                audience: "grafana",
                groups: vec![],
                ttl: SignedDuration::from_mins(5),
            })
            .unwrap();
        let header = jsonwebtoken::decode_header(&m.token).unwrap();
        let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_value(sts.jwks().clone()).unwrap();
        let jwk = jwks.find(header.kid.as_deref().unwrap()).unwrap();
        let published = sts.jwks()["keys"][0].clone();
        let alg: Algorithm = published["alg"].as_str().unwrap().parse().unwrap();
        assert_eq!(header.alg, alg, "the header and the JWK name one algorithm");
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).unwrap();
        let mut validation = jsonwebtoken::Validation::new(alg);
        validation.set_audience(&["grafana"]);
        validation.set_issuer(&["https://mediatore.test"]);
        let data = jsonwebtoken::decode::<serde_json::Value>(&m.token, &key, &validation).unwrap();
        assert_eq!(data.claims["sub"], "octocat");
        (header.alg, published)
    }

    #[test]
    fn a_p256_key_signs_es256_and_publishes_an_ec_p256_jwk() {
        let sts = test_sts();
        assert_eq!(sts.algorithm(), Algorithm::ES256);
        let (alg, jwk) = mint_and_verify_through_jwks(&sts);
        assert_eq!(alg, Algorithm::ES256);
        assert_eq!(
            (&jwk["kty"], &jwk["crv"], &jwk["alg"], &jwk["use"]),
            (
                &"EC".into(),
                &"P-256".into(),
                &"ES256".into(),
                &"sig".into()
            )
        );
    }

    #[test]
    fn a_p384_key_signs_es384_and_publishes_an_ec_p384_jwk() {
        let sts = sts_with(P384_KEY).unwrap();
        assert_eq!(sts.algorithm(), Algorithm::ES384);
        let (alg, jwk) = mint_and_verify_through_jwks(&sts);
        assert_eq!(alg, Algorithm::ES384);
        assert_eq!(
            (&jwk["kty"], &jwk["crv"], &jwk["alg"], &jwk["kid"]),
            (&"EC".into(), &"P-384".into(), &"ES384".into(), &"k1".into())
        );
    }

    #[test]
    fn an_ed25519_key_signs_eddsa_and_publishes_an_okp_jwk() {
        let sts = sts_with(ED25519_KEY).unwrap();
        assert_eq!(sts.algorithm(), Algorithm::EdDSA);
        let (alg, jwk) = mint_and_verify_through_jwks(&sts);
        assert_eq!(alg, Algorithm::EdDSA);
        assert_eq!(
            (&jwk["kty"], &jwk["crv"], &jwk["alg"]),
            (&"OKP".into(), &"Ed25519".into(), &"EdDSA".into())
        );
        assert!(jwk.get("d").is_none(), "never the private part");
    }

    #[test]
    fn an_rsa_key_signs_ps256_and_publishes_an_rsa_jwk() {
        let sts = sts_with(RSA_2048_KEY).unwrap();
        assert_eq!(sts.algorithm(), Algorithm::PS256);
        let (alg, jwk) = mint_and_verify_through_jwks(&sts);
        assert_eq!(alg, Algorithm::PS256, "PSS, never PKCS#1 v1.5");
        assert_eq!((&jwk["kty"], &jwk["alg"]), (&"RSA".into(), &"PS256".into()));
        assert!(jwk["n"].as_str().is_some_and(|n| !n.is_empty()));
        assert!(jwk.get("d").is_none(), "never the private part");
    }

    #[test]
    fn a_key_of_any_other_type_is_refused_at_load() {
        for (name, key) in [
            ("P-521", P521_KEY),
            ("Ed448", ED448_KEY),
            ("RSA 1024", RSA_1024_KEY),
            ("ML-DSA-65", ML_DSA_65_KEY),
            (
                "not a key",
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            ),
            ("empty", ""),
        ] {
            let err = sts_with(key).expect_err(name);
            assert!(matches!(err, StsError::UnsupportedKey), "{name}: {err}");
            assert!(err.to_string().starts_with("signing key"), "{name}: {err}");
        }
    }

    #[test]
    fn no_groups_mints_no_groups_claim_with_or_without_a_prefix() {
        for prefixes in [
            SubjectPrefixes::default(),
            SubjectPrefixes::new([(DEX, Some("dex:"))]).unwrap(),
        ] {
            let sts = test_sts().with_subject_prefixes(prefixes);
            let (_, groups) = minted_sub_and_groups(&sts, &subject_at(DEX), &[]).unwrap();
            assert_eq!(groups, None, "no groups claim at all");
        }
    }

    /// A rotation: the new STS publishes the old key beside its own, so a token minted under
    /// the old key verifies through the new JWKS until it expires.
    #[test]
    fn previous_keys_are_published_after_the_current_one_and_old_tokens_verify() {
        let old = test_sts();
        let subject = subject_at(DEX);
        let minted = old
            .mint(&MintRequest {
                subject: &subject,
                actor_spiffe_id: "spiffe://td/banlieue/claim/x",
                claim_uid: Uuid::new_v4(),
                audience: "grafana",
                groups: vec![],
                ttl: SignedDuration::from_mins(5),
            })
            .unwrap();
        let served_before = serde_json::to_vec(old.jwks()).unwrap();
        let new = Sts::new(
            "https://mediatore.test",
            "k2",
            P384_KEY.as_bytes(),
            SignedDuration::from_mins(15),
        )
        .unwrap()
        .with_previous_keys(&served_before)
        .unwrap();
        let kids: Vec<&str> = new.jwks()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap())
            .collect();
        assert_eq!(
            kids,
            ["k2", "k1"],
            "the current key first, then the previous"
        );

        let jwks: jsonwebtoken::jwk::JwkSet = serde_json::from_value(new.jwks().clone()).unwrap();
        let header = jsonwebtoken::decode_header(&minted.token).unwrap();
        let jwk = jwks.find(header.kid.as_deref().unwrap()).unwrap();
        let key = jsonwebtoken::DecodingKey::from_jwk(jwk).unwrap();
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.set_audience(&["grafana"]);
        validation.set_issuer(&["https://mediatore.test"]);
        jsonwebtoken::decode::<serde_json::Value>(&minted.token, &key, &validation)
            .expect("a token of the previous key verifies through the new JWKS");

        // The new STS still signs under its own key alone.
        let (alg, _) = mint_and_verify_through_jwks(&new);
        assert_eq!(alg, Algorithm::ES384);

        // The document a replica of the new key serves lists both: re-reading it as the
        // previous keys of the same STS adds nothing twice.
        let again = Sts::new(
            "https://mediatore.test",
            "k2",
            P384_KEY.as_bytes(),
            SignedDuration::from_mins(15),
        )
        .unwrap()
        .with_previous_keys(&serde_json::to_vec(new.jwks()).unwrap())
        .unwrap();
        assert_eq!(again.jwks(), new.jwks());
    }

    #[test]
    fn a_previous_key_that_is_private_symmetric_unnamed_repeated_or_malformed_is_refused() {
        let public = test_sts().jwks()["keys"][0].clone();
        let new = || {
            Sts::new(
                "https://mediatore.test",
                "k2",
                P384_KEY.as_bytes(),
                SignedDuration::from_mins(15),
            )
            .unwrap()
        };
        let refused = |doc: serde_json::Value| {
            matches!(
                new().with_previous_keys(&serde_json::to_vec(&doc).unwrap()),
                Err(StsError::PreviousKey(_))
            )
        };
        let mut private = public.clone();
        private["d"] = "AAAA".into();
        assert!(refused(serde_json::json!({ "keys": [private] })));
        assert!(refused(
            serde_json::json!({ "keys": [{ "kty": "oct", "kid": "s", "k": "AAAA" }] })
        ));
        let mut unnamed = public.clone();
        unnamed.as_object_mut().unwrap().remove("kid");
        assert!(refused(serde_json::json!({ "keys": [unnamed] })));
        assert!(refused(serde_json::json!({ "keys": [public, public] })));
        let mut broken = public.clone();
        broken["x"] = "!!!".into();
        assert!(refused(serde_json::json!({ "keys": [broken] })));
        assert!(refused(serde_json::json!({ "not": "a jwks" })));
        assert!(matches!(
            new().with_previous_keys(b"{"),
            Err(StsError::PreviousKey(_))
        ));
    }
}
