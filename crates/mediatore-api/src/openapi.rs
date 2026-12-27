//! The `OpenAPI` document of the user API (ADR-0083), generated from the types and the handlers.
//!
//! The document is committed as `docs/api/openapi.json` and is never served by the broker: a
//! test fails when the file differs from [`openapi`], and `make openapi` rewrites it.

use mediatore_proto::{ClaimRequest, ClaimResponse, ErrorBody, LogLine};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

/// Adds the bearer scheme the user routes name.
struct Bearer;

impl Modify for Bearer {
    fn modify(&self, doc: &mut utoipa::openapi::OpenApi) {
        let components = doc.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "An access token from the issuer the broker is configured to trust (for example Entra or Dex).",
                    ))
                    .build(),
            ),
        );
    }
}

/// The user API: the routes a person, a script or the CLI calls with a bearer token.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "mediatore user API",
        description = "Request, read and release a sandbox. The sandbox and gateway APIs (SPIFFE mTLS) are not part of this document.",
        license(name = "Apache-2.0", identifier = "Apache-2.0"),
    ),
    paths(
        crate::healthz,
        crate::jwks,
        crate::create_claim,
        crate::get_claim,
        crate::delete_claim,
        crate::read_logs,
    ),
    components(schemas(ClaimRequest, ClaimResponse, ErrorBody, LogLine)),
    tags(
        (name = "claims", description = "A sandbox request and its lifecycle."),
        (name = "probes", description = "Liveness and the STS's public keys."),
    ),
    modifiers(&Bearer),
)]
struct ApiDoc;

/// The document, generated.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// The document as JSON, as it is published: its descriptions come from the types' doc comments,
/// which cite decision records, so each is passed through [`scrub`]. Every object's keys are
/// sorted, so the document is the same whether or not the build unified `serde_json`'s
/// `preserve_order` (a Linux build does, through the guest's sandbox library; a macOS one does not).
#[must_use]
pub fn openapi_value() -> serde_json::Value {
    let mut value = serde_json::to_value(openapi()).unwrap_or_default();
    scrub_descriptions(&mut value);
    value.sort_all_objects();
    value
}

fn scrub_descriptions(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                match child {
                    serde_json::Value::String(text) if key == "description" || key == "summary" => {
                        *text = scrub(text);
                    }
                    _ => scrub_descriptions(child),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(scrub_descriptions),
        _ => {}
    }
}

/// Removes `ADR-NNNN` citations from a description: a whole parenthetical that holds one, or the
/// bare citation with the separator before it. The wire types cite their decisions in doc
/// comments for a reader of the code; a reader of the API gets the prose alone.
fn scrub(text: &str) -> String {
    use std::sync::LazyLock;
    static PAREN: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\s*\([^()]*?\bADR-\d{4}[^()]*\)").expect("a valid pattern")
    });
    static BARE: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?:,\s*|\s+)?(?:(?:banlieue|notaio)\s+)?ADR-\d{4}(?:\s+decisions?\s+\d+(?:(?:,|\s+and|\s+to)\s*\d+)*)?(?:,?\s*amended(?:\s+\d{4}-\d\d-\d\d)?)?",
        )
        .expect("a valid pattern")
    });
    // A rustdoc link, [`Name`], is plain code in a document that has no rustdoc to resolve it.
    static LINK: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\[(`[^`\]]+`)\]").expect("a valid pattern"));
    let plain = LINK.replace_all(text, "$1");
    BARE.replace_all(&PAREN.replace_all(&plain, ""), "")
        .into_owned()
}

/// The document as the committed file holds it: pretty JSON and a final newline.
#[must_use]
pub fn openapi_json() -> String {
    let mut text = serde_json::to_string_pretty(&openapi_value()).unwrap_or_default();
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn doc() -> Value {
        openapi_value()
    }

    #[test]
    fn it_describes_exactly_the_user_routes() {
        let doc = doc();
        let paths = doc["paths"].as_object().expect("paths");
        let mut names: Vec<&str> = paths.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "/.well-known/jwks.json",
                "/healthz",
                "/v1/claims",
                "/v1/claims/{name}",
                "/v1/claims/{name}/logs"
            ],
            "the sandbox and gateway APIs are not part of this document"
        );
        assert!(paths["/v1/claims"]["post"].is_object());
        assert!(paths["/v1/claims/{name}"]["get"].is_object());
        assert!(paths["/v1/claims/{name}"]["delete"].is_object());
        assert!(paths["/v1/claims/{name}/logs"]["get"].is_object());
    }

    #[test]
    fn creating_a_claim_takes_a_claim_request_and_answers_201_or_an_error_body() {
        let doc = doc();
        let post = &doc["paths"]["/v1/claims"]["post"];
        assert_eq!(
            post["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ClaimRequest"
        );
        assert_eq!(
            post["responses"]["201"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/ClaimResponse"
        );
        for status in ["400", "401", "403", "404", "422", "501"] {
            assert_eq!(
                post["responses"][status]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/ErrorBody",
                "POST /v1/claims documents {status}"
            );
        }
    }

    #[test]
    fn reading_deleting_and_the_output_of_a_named_sandbox_document_no_403() {
        // Another subject's sandbox is answered as no such sandbox (ADR-0116), so these routes
        // have no `403` to document.
        let doc = doc();
        for (path, method) in [
            ("/v1/claims/{name}", "get"),
            ("/v1/claims/{name}", "delete"),
            ("/v1/claims/{name}/logs", "get"),
        ] {
            let responses = &doc["paths"][path][method]["responses"];
            assert!(
                responses.get("403").is_none(),
                "{method} {path} documents 403"
            );
            assert_eq!(
                responses["404"]["content"]["application/json"]["schema"]["$ref"],
                "#/components/schemas/ErrorBody",
                "{method} {path} documents 404"
            );
        }
    }

    #[test]
    fn every_route_but_the_probes_asks_for_a_bearer_token() {
        let doc = doc();
        assert_eq!(
            doc["components"]["securitySchemes"]["bearer"]["scheme"],
            "bearer"
        );
        for (path, method) in [
            ("/v1/claims", "post"),
            ("/v1/claims/{name}", "get"),
            ("/v1/claims/{name}", "delete"),
            ("/v1/claims/{name}/logs", "get"),
        ] {
            assert_eq!(
                doc["paths"][path][method]["security"][0]["bearer"],
                serde_json::json!([]),
                "{method} {path} requires the bearer scheme"
            );
        }
        assert!(doc["paths"]["/healthz"]["get"].get("security").is_none());
    }

    #[test]
    fn a_secret_is_a_write_only_password_string() {
        let doc = doc();
        let secret = &doc["components"]["schemas"]["Secret"];
        assert_eq!(secret["type"], "string");
        assert_eq!(secret["format"], "password");
        assert_eq!(secret["writeOnly"], true);
    }

    #[test]
    fn the_document_carries_no_example_that_looks_like_a_credential() {
        let text = openapi_json();
        for needle in ["eyJ", "Bearer ey", "-----BEGIN"] {
            assert!(!text.contains(needle), "an example holds {needle}");
        }
    }

    #[test]
    fn a_decision_record_citation_is_left_out_of_a_description() {
        for (before, after) in [
            (
                "exactly one of `a` or `b` (ADR-0044 decision 2).",
                "exactly one of `a` or `b`.",
            ),
            (
                "a policy (ADR-0026 decisions 3 and 5, amended 2026-11-20): kept",
                "a policy: kept",
            ),
            (
                "sealed per audience, ADR-0035: never returned",
                "sealed per audience: never returned",
            ),
            (
                "when the workload exits before the deadline (ADR-0033\ndecision 1); `always`",
                "when the workload exits before the deadline; `always`",
            ),
            (
                "a trip (ADR-0069 decision 9, ADR-0070 decision 6); a",
                "a trip; a",
            ),
            ("a [`LogHeader`] line", "a `LogHeader` line"),
            ("Deadline, once bound.", "Deadline, once bound."),
        ] {
            assert_eq!(scrub(before), after, "{before}");
        }
    }

    #[test]
    fn the_document_names_no_decision_record() {
        assert!(
            !openapi_json().contains("ADR-"),
            "a description cites a decision record"
        );
    }

    /// The object keys of `v`, at every level, in the order the text gave them.
    fn keys_in_order(v: &Value, out: &mut Vec<Vec<String>>) {
        match v {
            Value::Object(map) => {
                out.push(map.keys().cloned().collect());
                map.values().for_each(|c| keys_in_order(c, out));
            }
            Value::Array(items) => items.iter().for_each(|c| keys_in_order(c, out)),
            _ => {}
        }
    }

    // serde_json's `preserve_order` is unified across the workspace: a Linux build pulls it in
    // (through the guest's sandbox library) and a macOS one does not, so without a sort the
    // document's key order depended on the host that generated it. Read back with
    // `preserve_order` on, the text's own order shows; without it, this holds trivially.
    #[test]
    fn the_document_is_key_sorted_whatever_features_are_unified() {
        let read: Value = serde_json::from_str(&openapi_json()).expect("the document is JSON");
        let mut objects = Vec::new();
        keys_in_order(&read, &mut objects);
        for keys in objects {
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "an object's keys are not sorted");
        }
    }

    #[test]
    fn the_committed_file_is_the_generated_document() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
        let generated = openapi_json();
        if std::env::var_os("UPDATE_OPENAPI").is_some() {
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("docs/api");
            std::fs::write(&path, &generated).expect("write the document");
            return;
        }
        let committed = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}; run `make openapi`", path.display()));
        assert!(
            committed == generated,
            "docs/api/openapi.json is out of date: run `make openapi` and commit the file"
        );
    }
}
