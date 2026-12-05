// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The request spans and RED metrics of both APIs (ADR-0086 decision 13, roadmap 15 phase 2).
//!
//! One root span and one duration point per request, labelled with the API, the method, the
//! matched route's template and the status class. The template is looked up in the routers' own
//! list and handed over as a `&'static str`, so a request's path can never become a label; a
//! path no route matched is `(unknown)`. Nothing here reads a header (`traceparent` included,
//! roadmap 15 I-6), the query or the body. Disabled, the layer is not added at all and both
//! routers are what they were.

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use mediatore_telemetry::{Api, Method, Telemetry};

/// The user router's route templates.
pub(crate) const USER_ROUTES: [&str; 5] = [
    "/healthz",
    "/.well-known/jwks.json",
    "/v1/claims",
    "/v1/claims/{name}",
    "/v1/claims/{name}/logs",
];

/// The template of a request no route matched.
pub(crate) const UNKNOWN: &str = "(unknown)";

/// Every template either router serves, each once.
pub(crate) fn templates() -> Vec<&'static str> {
    let mut all: Vec<&'static str> = USER_ROUTES.to_vec();
    for served in crate::sandbox_routes() {
        if !all.contains(&served.path()) {
            all.push(served.path());
        }
    }
    all
}

/// The `&'static str` of a matched template, or [`UNKNOWN`].
fn template_of(matched: Option<&str>) -> &'static str {
    static ALL: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(templates);
    matched
        .and_then(|m| ALL.iter().copied().find(|t| *t == m))
        .unwrap_or(UNKNOWN)
}

async fn observe(
    State((telemetry, api)): State<(Telemetry, Api)>,
    req: Request,
    next: Next,
) -> Response {
    let route = template_of(
        req.extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str),
    );
    let span = telemetry.request(api, Method::of_http(req.method()), route);
    let resp = next.run(req).await;
    span.finish(resp.status().as_u16());
    resp
}

/// `router` with the request span and duration of `api` when `telemetry` is on; `router`
/// unchanged when it is off (I-11).
pub(crate) fn observed<S>(router: Router<S>, telemetry: &Telemetry, api: Api) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    if !telemetry.is_enabled() {
        return router;
    }
    router.layer(axum::middleware::from_fn_with_state(
        (telemetry.clone(), api),
        observe,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_route_either_router_serves_has_its_template_and_the_series_stay_bounded() {
        // I-14: the route label's domain is this list plus `(unknown)`, known before the
        // process starts.
        let all = templates();
        for served in crate::sandbox_routes() {
            assert!(all.contains(&served.path()), "{}", served.route);
        }
        assert_eq!(template_of(Some("/v1/claims/{name}")), "/v1/claims/{name}");
        assert_eq!(
            template_of(Some("/v1/claims/abc")),
            UNKNOWN,
            "a path is never a template"
        );
        assert_eq!(template_of(None), UNKNOWN);
        let series = mediatore_telemetry::series_count(all.len());
        assert!(series <= 2_000, "{series} series");
    }
}
