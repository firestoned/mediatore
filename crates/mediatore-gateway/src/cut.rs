// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! A released claim's established tunnels, ended at the gateway (ADR-0102 decision 1).
//!
//! Envoy asks the authorizer once per tunnel, when it opens. A tunnel is one TCP connection to
//! the data port, so the authorizer keeps the source address and port of each it admitted,
//! under the claim's UID, for as long as a tunnel can live (the tunnel cap). When the broker
//! says the claim is gone, those flows are handed to the host table through two processes
//! that share two files, as the probes are (`crate::probes`), the other way round:
//!
//! - **The authorizer's side**, [`Outbox`]. It writes every flow still to be cut, atomically,
//!   as [`REQUEST`] in its own directory ([`CUT_DIR`], `2750`, the helper's group may read
//!   it), and reads the helper's confirmations from the helper's directory, which it may read
//!   and cannot write. A claim confirmed is reported to the broker once, on the next batch of
//!   decisions (`cut`, [`crate::report`]). It holds no capability.
//! - **The helper**, `mediatore gateway-cut` ([`run`]), a oneshot started by a path unit when
//!   the request changes and by a timer as a backstop, as the probes reader's user
//!   (`CAP_NET_ADMIN` alone, netlink alone, no listener). It reads the request without
//!   following a link, checks every flow, adds them all to the set `released_flows` in one
//!   `nft -f -` (one transaction: all of them or none), and writes the claims it cut as
//!   [`DONE`] in its own directory. Running it twice on one request changes nothing.
//!
//! The input chain drops a member's packets to the data port ahead of its established
//! accept, and the output chain the data port's packets to a member, so the tunnel stops in
//! both directions; each element expires with the cap. Keyed on the flow, a new connection
//! from the same address is never touched.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;

use crate::probes::{self, Stamp};

/// The authorizer's directory, where it leaves the request.
pub const CUT_DIR: &str = "/run/mediatore-gateway/cut";

/// The request's name in [`CUT_DIR`].
pub const REQUEST: &str = "request.json";

/// The helper's confirmations' name, in its own directory (the probes reader's,
/// [`probes::PROBES_DIR`]).
pub const DONE: &str = "cut.json";

/// The most flows waiting to be cut. Past it the oldest are left to the tunnel cap, with a
/// `warn`.
pub const MAX_PENDING_FLOWS: usize = 16_384;

/// The most bytes of a request the helper reads: [`MAX_PENDING_FLOWS`] at about 110 bytes.
pub const MAX_REQUEST_BYTES: u64 = 2 * 1024 * 1024;

/// The most bytes of a confirmation the authorizer reads.
pub const MAX_DONE_BYTES: u64 = 1024 * 1024;

/// The longest an element is kept: a flow whose end is further ahead is not one the
/// authorizer wrote (its cap is at most this), and is refused.
pub const MAX_CUT_SECS: u64 = 86_400;

/// The set the input and output chains drop on.
const SET: &str = "released_flows";

/// One tunnel to end: the claim it belongs to, its source address and port on the sandbox
/// segment, and when the tunnel cap ends it anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flow {
    /// The claim the tunnel was admitted for.
    pub claim_uid: Uuid,
    /// The tunnel's source address.
    pub address: Ipv4Addr,
    /// The tunnel's source port.
    pub port: u16,
    /// When the tunnel cap ends it: the element's timeout runs to here.
    pub until: Timestamp,
}

/// What the authorizer hands the helper: every flow still to be cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// The authorizer's clock at the write.
    pub at: Timestamp,
    /// At most [`MAX_PENDING_FLOWS`].
    pub flows: Vec<Flow>,
}

/// What the helper hands back: the claims whose every flow of the request it read is in the
/// set, or past its end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Done {
    /// The helper's clock at the write.
    pub at: Timestamp,
    /// Each claim once.
    pub claims: Vec<Uuid>,
}

/// The authorizer's side: the flows waiting, the claims confirmed and not yet reported, and
/// the confirmation file last read.
#[derive(Debug)]
pub struct Outbox {
    dir: PathBuf,
    done: PathBuf,
    state: std::sync::Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    pending: VecDeque<Flow>,
    seen: Option<Stamp>,
    confirmed: VecDeque<Uuid>,
}

impl Outbox {
    /// The outbox writing to `dir` and reading confirmations from `done_dir`; `None` when
    /// `dir` is not a directory (off the gateway image: the tunnel cap is then the bound). A
    /// confirmation already there is taken as read: it answered a request of the authorizer
    /// that ran before this one.
    #[must_use]
    pub fn open(dir: &Path, done_dir: &Path) -> Option<Self> {
        if !dir.is_dir() {
            return None;
        }
        let done = done_dir.join(DONE);
        Some(Self {
            dir: dir.to_owned(),
            state: std::sync::Mutex::new(State {
                seen: Stamp::of(&done),
                ..State::default()
            }),
            done,
        })
    }

    /// Hand `flows` to the helper: added to what waits, flows past their end dropped, the
    /// oldest dropped past [`MAX_PENDING_FLOWS`], and the request written. A write that fails
    /// is a `warn` and leaves the flows to the cap and the next write.
    pub fn cut(&self, flows: impl IntoIterator<Item = Flow>, now: Timestamp) {
        let mut state = lock(&self.state);
        state.pending.extend(flows);
        state.pending.retain(|f| f.until > now);
        let over = state.pending.len().saturating_sub(MAX_PENDING_FLOWS);
        if over > 0 {
            state.pending.drain(..over);
            tracing::warn!(
                lost = over,
                "more tunnels waiting to be cut than the request holds; the oldest end at the tunnel cap (ADR-0102)"
            );
        }
        self.write(&state, now);
    }

    fn write(&self, state: &State, now: Timestamp) {
        let request = Request {
            at: now,
            flows: state.pending.iter().copied().collect(),
        };
        if let Err(why) = probes::write_json(&self.dir, REQUEST, &request) {
            tracing::warn!(error = %why, "the tunnel cut request could not be written; released tunnels end at the cap (ADR-0102)");
        }
    }

    /// At most `max` claims the helper confirmed cut since the last call, each once: a new
    /// confirmation file is read first, and each claim it names that had flows waiting is
    /// moved from waiting to confirmed (the request is written again without it). A file that
    /// does not read is a `warn` and confirms nothing.
    pub fn take_confirmed(&self, max: usize, now: Timestamp) -> Vec<Uuid> {
        let mut state = lock(&self.state);
        if let Some(stamp) = Stamp::of(&self.done)
            && state.seen != Some(stamp)
        {
            state.seen = Some(stamp);
            match probes::read_json::<Done>(&self.done, MAX_DONE_BYTES) {
                Ok(done) => {
                    let before = state.pending.len();
                    for uid in done.claims {
                        if state.pending.iter().any(|f| f.claim_uid == uid)
                            && !state.confirmed.contains(&uid)
                        {
                            state.pending.retain(|f| f.claim_uid != uid);
                            state.confirmed.push_back(uid);
                        }
                    }
                    if state.pending.len() != before {
                        state.pending.retain(|f| f.until > now);
                        self.write(&state, now);
                    }
                }
                Err(why) => {
                    tracing::warn!(error = %why, "the tunnel cut confirmation does not read; nothing is confirmed from it (ADR-0102)");
                }
            }
        }
        let n = state.confirmed.len().min(max);
        state.confirmed.drain(..n).collect()
    }

    /// Put back confirmations a batch did not deliver, ahead of the others.
    pub fn requeue(&self, claims: Vec<Uuid>) {
        let mut state = lock(&self.state);
        for uid in claims.into_iter().rev() {
            if !state.confirmed.contains(&uid) {
                state.confirmed.push_front(uid);
            }
        }
    }

    /// How many flows wait to be cut.
    #[must_use]
    pub fn pending(&self) -> usize {
        lock(&self.state).pending.len()
    }
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `mediatore gateway-cut`'s arguments.
#[derive(Debug, clap::Args)]
pub struct CutArgs {
    /// The authorizer's directory, where the request is read from
    #[arg(long, value_name = "DIR", default_value = CUT_DIR)]
    pub request_dir: PathBuf,
    /// This user's directory, where the confirmation is written, atomically, for the
    /// authorizer to read
    #[arg(long, value_name = "DIR", default_value = probes::PROBES_DIR)]
    pub dir: PathBuf,
}

/// The elements to add and the claims they cut, from a request read at `now`: a flow past
/// its end is left out and does not keep its claim from being confirmed; a flow that is not
/// one the authorizer writes (port 0, an address that is no host's, an end past
/// [`MAX_CUT_SECS`]) is left out and its claim is not confirmed.
fn plan(request: &Request, now: Timestamp) -> (Vec<(Ipv4Addr, u16, u64)>, Vec<Uuid>) {
    let mut elements = Vec::new();
    let mut claims: Vec<Uuid> = Vec::new();
    let mut refused: Vec<Uuid> = Vec::new();
    for f in &request.flows {
        let left = now.duration_until(f.until).as_secs();
        let host = !(f.address.is_unspecified()
            || f.address.is_broadcast()
            || f.address.is_multicast()
            || f.address.is_loopback());
        if f.port == 0 || !host || left > i64::try_from(MAX_CUT_SECS).unwrap_or(i64::MAX) {
            if !refused.contains(&f.claim_uid) {
                refused.push(f.claim_uid);
            }
            continue;
        }
        if !claims.contains(&f.claim_uid) {
            claims.push(f.claim_uid);
        }
        if left >= 1 {
            elements.push((f.address, f.port, left.unsigned_abs()));
        }
    }
    claims.retain(|c| !refused.contains(c));
    if !refused.is_empty() {
        tracing::warn!(
            claims = refused.len(),
            "the cut request names a flow the authorizer does not write; those claims are not confirmed (ADR-0102)"
        );
    }
    (elements, claims)
}

/// The one `nft` script that adds every element, or nothing when there is none.
fn script(elements: &[(Ipv4Addr, u16, u64)]) -> Option<String> {
    if elements.is_empty() {
        return None;
    }
    let list = elements
        .iter()
        .map(|(a, p, secs)| format!("{a} . {p} timeout {secs}s"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!(
        "add element inet {} {SET} {{ {list} }}\n",
        probes::TABLE
    ))
}

/// Run `nft -f -` on `script`, within [`probes::NFT_TIMEOUT`]. One file is one transaction:
/// every element lands, or none.
async fn apply(nft: &Path, script: &str) -> anyhow::Result<()> {
    let mut child = tokio::process::Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("spawning {}", nft.display()))?;
    let mut stdin = child.stdin.take().context("nft has no standard input")?;
    let run = async {
        stdin.write_all(script.as_bytes()).await?;
        drop(stdin);
        let status = child.wait().await?;
        anyhow::ensure!(status.success(), "nft -f - failed ({status})");
        Ok(())
    };
    tokio::time::timeout(probes::NFT_TIMEOUT, run)
        .await
        .context("nft -f - did not end in time")?
}

/// One run with `nft` at `nft_path`: read the request, add its flows, confirm its claims. No
/// request, or nothing in it, writes nothing.
async fn cut_once(nft_path: &Path, args: &CutArgs, now: Timestamp) -> anyhow::Result<usize> {
    let path = args.request_dir.join(REQUEST);
    if std::fs::symlink_metadata(&path).is_err() {
        return Ok(0);
    }
    let request: Request = probes::read_json(&path, MAX_REQUEST_BYTES)
        .with_context(|| format!("the cut request {}", path.display()))?;
    let (elements, claims) = plan(&request, now);
    if claims.is_empty() {
        return Ok(0);
    }
    if let Some(script) = script(&elements) {
        apply(nft_path, &script).await?;
    }
    tracing::info!(
        flows = elements.len(),
        claims = claims.len(),
        "released claims' established tunnels cut at the host table (ADR-0102)"
    );
    let n = claims.len();
    probes::write_json(&args.dir, DONE, &Done { at: now, claims })?;
    Ok(n)
}

/// The oneshot role: the request's flows into `released_flows`, then the confirmation.
///
/// # Errors
/// The request present and unreadable, `nft` failing (no table, no capability), or the
/// confirmation not written: the authorizer then confirms nothing and the cap ends the
/// tunnels.
pub async fn run(args: CutArgs) -> anyhow::Result<()> {
    cut_once(Path::new(probes::NFT), &args, Timestamp::now())
        .await
        .map(|_| ())
}

/// How long [`run`] may take, for the unit's `TimeoutStartSec`.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn now() -> Timestamp {
        "2026-12-12T10:00:00Z".parse().unwrap()
    }

    fn flow(uid: Uuid, last: u8, port: u16, secs: i64) -> Flow {
        Flow {
            claim_uid: uid,
            address: Ipv4Addr::new(192, 0, 2, last),
            port,
            until: now() + jiff::SignedDuration::from_secs(secs),
        }
    }

    #[test]
    fn the_plan_adds_each_flow_for_what_is_left_of_it_and_confirms_its_claims() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let request = Request {
            at: now(),
            flows: vec![
                flow(a, 5, 40_000, 900),
                flow(a, 5, 40_001, 30),
                flow(b, 6, 50_000, -5),
            ],
        };
        let (elements, claims) = plan(&request, now());
        assert_eq!(
            elements,
            vec![
                (Ipv4Addr::new(192, 0, 2, 5), 40_000, 900),
                (Ipv4Addr::new(192, 0, 2, 5), 40_001, 30)
            ]
        );
        // A flow past its end is already over: its claim is confirmed with nothing to add.
        assert_eq!(claims, vec![a, b]);
        assert_eq!(
            script(&elements).unwrap(),
            "add element inet mediatore_gateway released_flows { 192.0.2.5 . 40000 timeout 900s, 192.0.2.5 . 40001 timeout 30s }\n"
        );
        assert_eq!(script(&[]), None);
    }

    #[test]
    fn a_flow_the_authorizer_never_writes_keeps_its_claim_unconfirmed() {
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let mut zero = flow(a, 5, 0, 900);
        zero.port = 0;
        let mut far = flow(b, 6, 1, 0);
        far.until = now() + jiff::SignedDuration::from_secs(86_401);
        let mut local = flow(b, 7, 2, 900);
        local.address = Ipv4Addr::LOCALHOST;
        let ok = flow(b, 8, 3, 900);
        let (elements, claims) = plan(
            &Request {
                at: now(),
                flows: vec![zero, far, local, ok],
            },
            now(),
        );
        assert!(claims.is_empty(), "{claims:?}");
        assert_eq!(elements, vec![(Ipv4Addr::new(192, 0, 2, 8), 3, 900)]);
    }

    #[test]
    fn a_request_is_written_atomically_and_reads_back_whole() {
        let cut_dir = mediatore_testkit::tempdir();
        let done_dir = mediatore_testkit::tempdir();
        let outbox = Outbox::open(&cut_dir, &done_dir).expect("a directory");
        let uid = Uuid::new_v4();
        outbox.cut([flow(uid, 5, 40_000, 900), flow(uid, 5, 1, -1)], now());
        let path = cut_dir.join(REQUEST);
        let read: Request = probes::read_json(&path, MAX_REQUEST_BYTES).unwrap();
        assert_eq!(
            read.flows,
            vec![flow(uid, 5, 40_000, 900)],
            "past its end: dropped"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(Outbox::open(&cut_dir.join("absent"), &done_dir).is_none());
    }

    #[test]
    fn a_confirmation_moves_its_claims_from_waiting_to_reported_once() {
        let cut_dir = mediatore_testkit::tempdir();
        let done_dir = mediatore_testkit::tempdir();
        // A confirmation left by the authorizer before this one is taken as read.
        let stale = Uuid::new_v4();
        probes::write_json(
            &done_dir,
            DONE,
            &Done {
                at: now(),
                claims: vec![stale],
            },
        )
        .unwrap();
        let outbox = Outbox::open(&cut_dir, &done_dir).unwrap();
        assert_eq!(outbox.take_confirmed(64, now()), Vec::<Uuid>::new());
        let (a, b, never) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        outbox.cut([flow(a, 5, 1, 900), flow(b, 6, 2, 900)], now());
        probes::write_json(
            &done_dir,
            DONE,
            &Done {
                at: now(),
                claims: vec![a, never],
            },
        )
        .unwrap();
        // Only a claim that had flows waiting is confirmed; the request is rewritten without it.
        assert_eq!(outbox.take_confirmed(64, now()), vec![a]);
        assert_eq!(outbox.take_confirmed(64, now()), Vec::<Uuid>::new(), "once");
        let read: Request = probes::read_json(&cut_dir.join(REQUEST), MAX_REQUEST_BYTES).unwrap();
        assert_eq!(read.flows, vec![flow(b, 6, 2, 900)]);
        // A batch that did not go puts its confirmations back.
        outbox.requeue(vec![a]);
        assert_eq!(outbox.take_confirmed(64, now()), vec![a]);
    }

    #[test]
    fn a_confirmation_that_does_not_read_confirms_nothing() {
        let cut_dir = mediatore_testkit::tempdir();
        let done_dir = mediatore_testkit::tempdir();
        let outbox = Outbox::open(&cut_dir, &done_dir).unwrap();
        let a = Uuid::new_v4();
        outbox.cut([flow(a, 5, 1, 900)], now());
        std::fs::write(done_dir.join(DONE), b"not json").unwrap();
        assert_eq!(outbox.take_confirmed(64, now()), Vec::<Uuid>::new());
        std::os::unix::fs::symlink(cut_dir.join(REQUEST), done_dir.join("l")).unwrap();
        std::fs::remove_file(done_dir.join(DONE)).unwrap();
        std::fs::rename(done_dir.join("l"), done_dir.join(DONE)).unwrap();
        assert_eq!(
            outbox.take_confirmed(64, now()),
            Vec::<Uuid>::new(),
            "a link is not followed"
        );
        assert_eq!(outbox.pending(), 1);
    }

    #[test]
    fn waiting_flows_are_bounded_and_the_oldest_go_first() {
        let cut_dir = mediatore_testkit::tempdir();
        let done_dir = mediatore_testkit::tempdir();
        let outbox = Outbox::open(&cut_dir, &done_dir).unwrap();
        let first = Uuid::new_v4();
        outbox.cut([flow(first, 1, 1, 900)], now());
        let rest = Uuid::new_v4();
        outbox.cut(
            (0..MAX_PENDING_FLOWS)
                .map(|i| flow(rest, 2, u16::try_from(i % 60_000 + 1).unwrap(), 900)),
            now(),
        );
        assert_eq!(outbox.pending(), MAX_PENDING_FLOWS);
        let read: Request = probes::read_json(&cut_dir.join(REQUEST), MAX_REQUEST_BYTES).unwrap();
        assert!(read.flows.iter().all(|f| f.claim_uid == rest));
    }

    /// A stand-in for `nft`: writes what it was given on standard input to a file.
    fn fake_nft(dir: &Path, fail: bool) -> PathBuf {
        let path = dir.join("nft");
        let body = if fail {
            "#!/bin/sh\ncat > /dev/null\nexit 1\n".to_owned()
        } else {
            format!(
                "#!/bin/sh\n[ \"$1 $2\" = \"-f -\" ] || exit 2\ncat > {}/script\n",
                dir.display()
            )
        };
        // Written by a child, never held open for writing here: a test that forks meanwhile
        // would otherwise make the exec fail with `ETXTBSY` ("Text file busy").
        mediatore_testkit::exec::write_executable(&path, body.as_bytes(), 0o755);
        path
    }

    #[tokio::test]
    async fn a_run_adds_the_flows_in_one_transaction_then_confirms_and_a_failure_confirms_nothing()
    {
        let cut_dir = mediatore_testkit::tempdir();
        let done_dir = mediatore_testkit::tempdir();
        let bin = mediatore_testkit::tempdir();
        let args = CutArgs {
            request_dir: cut_dir.clone(),
            dir: done_dir.clone(),
        };
        // No request: nothing.
        assert_eq!(
            cut_once(&fake_nft(&bin, false), &args, now())
                .await
                .unwrap(),
            0
        );
        let uid = Uuid::new_v4();
        let outbox = Outbox::open(&cut_dir, &done_dir).unwrap();
        outbox.cut([flow(uid, 5, 40_000, 900)], now());
        let failing = mediatore_testkit::tempdir();
        assert!(
            cut_once(&fake_nft(&failing, true), &args, now())
                .await
                .is_err()
        );
        assert!(
            !done_dir.join(DONE).exists(),
            "no confirmation without the set"
        );
        assert_eq!(
            cut_once(&fake_nft(&bin, false), &args, now())
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            std::fs::read_to_string(bin.join("script")).unwrap(),
            "add element inet mediatore_gateway released_flows { 192.0.2.5 . 40000 timeout 900s }\n"
        );
        assert_eq!(outbox.take_confirmed(64, now()), vec![uid]);
    }
}
