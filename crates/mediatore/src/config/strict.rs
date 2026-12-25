// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The configuration's reading of shared wire types. [`EndpointRule`] and [`HeaderPair`] admit
//! unknown fields on the wire, so a peer from another release still reads what it knows; in
//! `mediatore.yaml` an unknown field is a typo, and these readers refuse it by name, as every
//! section of the file does.

use mediatore_proto::{EndpointRule, HeaderPair};
use serde::{Deserialize, Deserializer};

/// An [`EndpointRule`] as `mediatore.yaml` writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    method: String,
    path: String,
}

/// A [`HeaderPair`] as `mediatore.yaml` writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    name: String,
    value: String,
}

/// `rules` (an audience's, a namespace's): a list of `{ method, path }`, nothing else.
pub(super) fn rules<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<EndpointRule>, D::Error> {
    Ok(Vec::<Rule>::deserialize(d)?
        .into_iter()
        .map(|r| EndpointRule {
            method: r.method,
            path: r.path,
        })
        .collect())
}

/// `secret_extra_headers`, `extra_headers`: a list of `{ name, value }`, nothing else.
pub(super) fn headers<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<HeaderPair>, D::Error> {
    Ok(Vec::<Header>::deserialize(d)?
        .into_iter()
        .map(|h| HeaderPair {
            name: h.name,
            value: h.value,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::super::{AudienceConfig, NamespaceRules};

    const AUDIENCE: &str = "name: api.example.com\nvia: secret\n";

    fn audience(extra: &str) -> Result<AudienceConfig, String> {
        serde_saphyr::from_str::<AudienceConfig>(&format!("{AUDIENCE}{extra}"))
            .map_err(|e| e.to_string())
    }

    fn refused(r: Result<impl std::fmt::Debug, String>, key: &str) {
        let err = r.expect_err("an unknown key must refuse the load");
        assert!(
            err.contains("unknown field") && err.contains(key),
            "the error names the key: {err}"
        );
    }

    #[test]
    fn an_audience_rule_with_an_unknown_key_is_refused_by_name() {
        let ok = audience("rules:\n  - { method: GET, path: \"/v1/**\" }\n").expect("spelled");
        assert_eq!(ok.rules.len(), 1);
        assert_eq!(ok.rules[0].method, "GET");
        assert_eq!(ok.rules[0].path, "/v1/**");
        refused(
            audience("rules:\n  - { method: GET, path: \"/v1/**\", host: other.example.com }\n"),
            "host",
        );
    }

    #[test]
    fn a_namespace_rule_with_an_unknown_key_is_refused_by_name() {
        let ok =
            serde_saphyr::from_str::<NamespaceRules>("rules:\n  - { method: GET, path: /a }\n")
                .expect("spelled");
        assert_eq!(ok.rules.len(), 1);
        refused(
            serde_saphyr::from_str::<NamespaceRules>(
                "rules:\n  - { method: GET, path: /a, metod: POST }\n",
            )
            .map_err(|e| e.to_string()),
            "metod",
        );
    }

    #[test]
    fn a_header_with_an_unknown_key_is_refused_by_name() {
        let ok = audience(
            "secret_extra_headers:\n  - { name: anthropic-beta, value: x }\nextra_headers:\n  - { name: a, value: b }\n",
        )
        .expect("spelled");
        assert_eq!(ok.secret_extra_headers[0].name, "anthropic-beta");
        assert_eq!(ok.extra_headers[0].value, "b");
        refused(
            audience("secret_extra_headers:\n  - { name: anthropic-beta, valu: x }\n"),
            "valu",
        );
        refused(
            audience("extra_headers:\n  - { name: a, value: b, vaule: c }\n"),
            "vaule",
        );
    }
}
