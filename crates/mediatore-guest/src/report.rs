// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! The guest's report (ADR-0029 decision 5): once the image is pulled and the tables are
//! loaded, and before the workload starts, the guest tells the broker what it found, over
//! the node SVID: the manifest digest, the hash of the sandbox uid's ruleset as loaded,
//! and the host table as `nft` lists it, hashed, or its absence. The record then says which
//! bytes and which rules ran, and a later `nft list table` can be compared. One attempt,
//! bounded: the report is the record's, not the jail's gate, so a broker that cannot be
//! reached at that moment is said at `warn` and the claim goes on; its record shows no
//! report, which the subject sees.

use std::time::Duration;

use mediatore_proto::trip::TripReport;
use mediatore_proto::{GuestExit, GuestReport, HostTable};
use reqwest::Method;
use sha2::{Digest, Sha256};

use crate::client::SandboxClient;
use crate::trip::PostOutcome;

/// The host table's name (`image/host-table`).
pub const HOST_TABLE: &str = "mediatore_host";
/// How long the report may take.
const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// The host table as loaded: `nft -s list table inet mediatore_host` hashed (`-s` leaves
/// out the counters, so the hash is of the rules), `Missing` when `nft` finds none and the
/// environment has gateways (`expected`), `NotLoaded` when none is expected either.
pub async fn host_table(expected: bool) -> HostTable {
    let out = tokio::process::Command::new(crate::net::NFT)
        .args(["-s", "list", "table", "inet", HOST_TABLE])
        .output()
        .await;
    classify(out.map(|o| (o.status.success(), o.stdout)), expected)
}

/// [`host_table`] without the process: what `nft` said, to what is reported.
#[must_use]
pub fn classify(nft: std::io::Result<(bool, Vec<u8>)>, expected: bool) -> HostTable {
    match nft {
        Ok((true, stdout)) if !stdout.is_empty() => HostTable::Loaded {
            sha256: mediatore_proto::hex::encode(Sha256::digest(&stdout)),
        },
        _ if expected => HostTable::Missing,
        _ => HostTable::NotLoaded,
    }
}

/// `POST /v1/me/report`, once.
///
/// # Errors
/// The broker unreachable within the bound, or refusing the report.
pub async fn send(client: &SandboxClient, report: &GuestReport) -> anyhow::Result<()> {
    let resp = tokio::time::timeout(
        SEND_TIMEOUT,
        client.send(Method::POST, "/v1/me/report", Some(report)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("no answer within {}s", SEND_TIMEOUT.as_secs()))??;
    anyhow::ensure!(
        resp.status().is_success(),
        "the broker refused the report: {} {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    Ok(())
}

/// `POST /v1/me/exit` (ADR-0033 decision 2), once: the workload exited and its restart
/// policy ends the claim. The broker releases the claim; the guest tears down either way.
///
/// # Errors
/// The broker unreachable within the bound, or refusing.
pub async fn send_exit(client: &SandboxClient, exit: &GuestExit) -> anyhow::Result<()> {
    let resp = tokio::time::timeout(
        SEND_TIMEOUT,
        client.send(Method::POST, "/v1/me/exit", Some(exit)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("no answer within {}s", SEND_TIMEOUT.as_secs()))??;
    anyhow::ensure!(
        resp.status().is_success(),
        "the broker refused the exit: {} {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    Ok(())
}

/// What the broker's answer to a trip report means for the sender (ADR-0069 decision 8):
/// `204` (any `2xx`) is recorded; `429` and a `5xx` but `501` are tried again, after
/// `Retry-After` when it is a number of seconds; anything else (`400 invalid_trip`, `403`,
/// `501` under `off`) would be answered the same way again.
#[must_use]
pub fn trip_outcome(status: u16, retry_after: Option<&str>) -> PostOutcome {
    match status {
        200..=299 => PostOutcome::Acknowledged,
        // `not_implemented`: the broker's mode is `off`, and stays so however often asked.
        501 => PostOutcome::Refused,
        429 | 500..=599 => PostOutcome::Retry {
            after: retry_after
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs),
        },
        _ => PostOutcome::Refused,
    }
}

/// `POST /v1/me/trip` (ADR-0069 decision 8), once, over the node SVID. The answer's body is
/// not read: the status says everything the sender acts on.
///
/// # Errors
/// The broker unreachable within the bound, which the caller retries.
pub async fn send_trip(client: &SandboxClient, report: &TripReport) -> anyhow::Result<PostOutcome> {
    let resp = tokio::time::timeout(
        SEND_TIMEOUT,
        client.send(Method::POST, "/v1/me/trip", Some(report)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("no answer within {}s", SEND_TIMEOUT.as_secs()))??;
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok());
    Ok(trip_outcome(resp.status().as_u16(), retry_after))
}

#[cfg(test)]
mod tests {
    //! Every test that meets the stand-in broker of `client::testing` (its `TestCa::new` is the trust
    //! domain) runs twice (`mediatore_testkit::each_trust_domain!`): `<name>::p256` and
    //! `<name>::ml_dsa_65`, the CA and every SVID on that algorithm (roadmap 19 phase 2).

    use super::*;
    use crate::client::testing::{NEVER, Silence, SilentBroker, short};

    mediatore_testkit::each_trust_domain!(
        the_report_the_exit_and_a_trip_to_a_broker_that_never_answers_end_in_the_bound
    );
    async fn the_report_the_exit_and_a_trip_to_a_broker_that_never_answers_end_in_the_bound() {
        // Each is an error the caller already handles: the report and the exit said at
        // `warn`, a trip retried with its backoff.
        let silent = SilentBroker::start(Silence::AfterHandshake).await;
        let client = silent.client(short());
        let within = short().call + Duration::from_millis(500);
        let report = GuestReport {
            image_digest: format!("sha256:{}", "ab".repeat(32)),
            sandbox_ruleset_sha256: "cd".repeat(32),
            host_table: HostTable::NotLoaded,
            stages: vec![],
        };
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(NEVER, send(&client, &report)).await;
        assert!(r.expect("bounded").is_err());
        assert!(started.elapsed() < within, "{:?}", started.elapsed());
        let exit = GuestExit {
            code: Some(0),
            signal: None,
            restarts: 0,
            reason: None,
        };
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(NEVER, send_exit(&client, &exit)).await;
        assert!(r.expect("bounded").is_err());
        assert!(started.elapsed() < within, "{:?}", started.elapsed());
        let trip = TripReport {
            mode: mediatore_proto::trip::TripMode::Shadow,
            events: Vec::new(),
        };
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(NEVER, send_trip(&client, &trip)).await;
        assert!(r.expect("bounded").is_err(), "a transport error: retried");
        assert!(started.elapsed() < within, "{:?}", started.elapsed());
    }

    #[test]
    fn the_host_table_is_hashed_when_listed_and_its_absence_named_by_what_was_expected() {
        let text = b"table inet mediatore_host {\n  chain input {\n    type filter hook input priority filter; policy drop;\n  }\n}\n".to_vec();
        let want = mediatore_proto::hex::encode(Sha256::digest(&text));
        assert_eq!(
            classify(Ok((true, text.clone())), true),
            HostTable::Loaded {
                sha256: want.clone()
            }
        );
        assert_eq!(
            classify(Ok((true, text)), false),
            HostTable::Loaded { sha256: want },
            "a table loaded where none was expected is still reported as loaded"
        );
        // nft exits non-zero when the table does not exist, and says nothing on stdout.
        assert_eq!(classify(Ok((false, Vec::new())), true), HostTable::Missing);
        assert_eq!(
            classify(Ok((false, Vec::new())), false),
            HostTable::NotLoaded
        );
        assert_eq!(
            classify(Ok((true, Vec::new())), true),
            HostTable::Missing,
            "an empty listing is no table"
        );
        let no_nft = Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(
            classify(no_nft, true),
            HostTable::Missing,
            "no nft at all is a missing table where one was expected"
        );
    }

    /// A report with stages round-trips, an older guest's report (no `stages`) still reads, and a
    /// stage name outside the fixed alphabet is refused.
    #[test]
    fn a_report_carries_its_setup_stages_and_an_older_one_without_them_reads() {
        let mut r = GuestReport {
            image_digest: format!("sha256:{}", "ab".repeat(32)),
            sandbox_ruleset_sha256: "cd".repeat(32),
            host_table: HostTable::NotLoaded,
            stages: vec![mediatore_proto::SetupStage {
                stage: "proxy_ready".into(),
                ended_at: "2026-11-27T10:00:00.123Z".parse().unwrap(),
                took_ms: 1200,
            }],
        };
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<GuestReport>(&json).unwrap(), r);
        r.stages.clear();
        let old = serde_json::to_string(&r).unwrap();
        assert!(!old.contains("stages"));
        assert_eq!(serde_json::from_str::<GuestReport>(&old).unwrap(), r);
        r.stages.push(mediatore_proto::SetupStage {
            stage: "Bad Name".into(),
            ended_at: "2026-11-27T10:00:00Z".parse().unwrap(),
            took_ms: 1,
        });
        assert!(r.validate().is_err());
    }

    #[test]
    fn a_report_of_a_loaded_table_validates_and_a_bad_hash_does_not() {
        let good = GuestReport {
            image_digest: format!("sha256:{}", "ab".repeat(32)),
            sandbox_ruleset_sha256: "cd".repeat(32),
            host_table: HostTable::Loaded {
                sha256: "ef".repeat(32),
            },
            stages: vec![],
        };
        assert_eq!(good.validate(), Ok(()));
        let mut bad = good.clone();
        bad.image_digest = "ab".repeat(32);
        assert!(bad.validate().is_err(), "no sha256: prefix");
        let mut bad = good.clone();
        bad.host_table = HostTable::Loaded {
            sha256: "EF".repeat(32),
        };
        assert!(bad.validate().is_err(), "upper-case hex");
        let mut bad = good;
        bad.sandbox_ruleset_sha256 = "cd".repeat(31);
        assert!(bad.validate().is_err(), "too short");
    }

    #[test]
    fn the_brokers_answer_to_a_trip_report_is_recorded_retried_or_final() {
        assert_eq!(trip_outcome(204, None), PostOutcome::Acknowledged);
        assert_eq!(trip_outcome(200, None), PostOutcome::Acknowledged);
        assert_eq!(
            trip_outcome(429, Some("1")),
            PostOutcome::Retry {
                after: Some(Duration::from_secs(1))
            }
        );
        assert_eq!(
            trip_outcome(429, Some(" 7 ")),
            PostOutcome::Retry {
                after: Some(Duration::from_secs(7))
            }
        );
        // A date, or nothing: the sender's own backoff.
        for header in [None, Some("Wed, 21 Oct 2026 07:28:00 GMT"), Some("-1")] {
            assert_eq!(
                trip_outcome(503, header),
                PostOutcome::Retry { after: None }
            );
        }
        assert_eq!(trip_outcome(500, None), PostOutcome::Retry { after: None });
        // `400 invalid_trip`, `403`, `404` (an older broker has no such route), `501` under
        // `off`: the same answer every time, so it is not asked again.
        for status in [400, 401, 403, 404, 415, 501, 301] {
            assert_eq!(trip_outcome(status, Some("1")), PostOutcome::Refused);
        }
    }
}
