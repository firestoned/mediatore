// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore revoke` (ADR-0099 decision 4): a responder's cuts, through the Kubernetes API with
//! the responder's own kubeconfig. No broker route is called and the broker grants nothing:
//! RBAC decides (the `mediatore-responder` grants in `deploy/responder`). Blocks are written,
//! listed and lifted through the store abstraction ([`ClaimStore`]) the broker reads them with.
//!
//! The flag form the stub took (`--claim <name>`, `--ban-node`) and `--subject <id>` are hidden
//! aliases of the subcommands until [`OLD_FORM_REMOVED_IN`], each printing a deprecation line on
//! stderr.

use std::fmt::Write as _;
use std::sync::Arc;

use clap::Subcommand;
use jiff::{SignedDuration, Timestamp};
use kube::api::{DeleteParams, ListParams};
use kube::{Api, ResourceExt};
use mediatore_claims::kubestore::KubeStore;
use mediatore_claims::sandbox::AgentSandbox;
use mediatore_store::{ClaimStore, NodeRecord, StoreError, SubjectBlock};

/// The longest block `revoke subject` writes.
const MAX_BLOCK: SignedDuration = SignedDuration::from_hours(90 * 24);
/// The shortest.
const MIN_BLOCK: SignedDuration = SignedDuration::from_mins(1);
/// What `revoke subject` writes without `--for`: seven days, the `7d` default of the flag.
const DEFAULT_BLOCK: SignedDuration = SignedDuration::from_hours(7 * 24);
/// The release that removes the old flag form (ADR-0099 decision 4). The subcommands ship in
/// v0.6.0; the aliases stay for that one release.
pub const OLD_FORM_REMOVED_IN: &str = "v0.6.1";

/// `mediatore revoke`: a subcommand, or (until [`OLD_FORM_REMOVED_IN`]) one of the old flags.
#[derive(clap::Args, Debug)]
// Not `args_conflicts_with_subcommands` (it would refuse the global `--namespace` before a
// subcommand) and no required group (its usage line would show the hidden flags): `cut`
// refuses an old flag beside a subcommand, and `revoke` with no cut at all.
#[command(arg_required_else_help = true)]
pub struct RevokeArgs {
    /// The store's namespace (`store.namespace`, ADR-0096), where blocks and nodes are kept
    #[arg(long, global = true, default_value = "mediatore-store")]
    pub namespace: String,
    /// What to cut.
    #[command(subcommand)]
    pub cmd: Option<RevokeCmd>,
    /// The old flag form, hidden.
    #[command(flatten)]
    pub old: OldForm,
}

/// The flags `mediatore revoke` took before the subcommands, hidden from the help and kept as
/// aliases until [`OLD_FORM_REMOVED_IN`] (ADR-0099 decision 4).
#[derive(clap::Args, Debug, Default)]
pub struct OldForm {
    /// Deprecated, use `revoke claim <namespace>/<name>`: the sandbox, by `<namespace>/<name>` or by a name only one namespace has
    #[arg(long, hide = true, value_name = "NAME", conflicts_with = "subject")]
    pub claim: Option<String>,
    /// Deprecated, use `revoke node <node key>`: also ban the node the claim is bound to
    #[arg(long, hide = true, requires = "claim")]
    pub ban_node: bool,
    /// Deprecated, use `revoke subject <issuer> <id>`: the subject id
    #[arg(long, hide = true, value_name = "ID", requires = "issuer")]
    pub subject: Option<String>,
    /// Deprecated: the issuer of `--subject`
    #[arg(long, hide = true, requires = "subject")]
    pub issuer: Option<String>,
    /// Deprecated: how long the `--subject` block lasts, as `revoke subject --for`
    #[arg(long = "for", hide = true, requires = "subject", value_parser = parse_block_duration)]
    pub old_duration: Option<SignedDuration>,
    /// Deprecated: what the `--subject` block is for, as `revoke subject --reason`
    #[arg(long = "reason", hide = true, requires = "subject")]
    pub old_reason: Option<String>,
}

/// What one `mediatore revoke` does, once the old flags are mapped onto the subcommands.
#[derive(Debug)]
pub enum Cut {
    /// A subcommand's cut.
    Now(RevokeCmd),
    /// `--claim` with a bare name, or with `--ban-node`: what the subcommands do in more than
    /// one step (look the sandbox up, ban its node, delete it).
    OldClaim {
        /// `<namespace>/<name>`, or a name only one namespace has.
        name: String,
        /// Also ban the node the claim is bound to.
        ban_node: bool,
    },
}

impl RevokeArgs {
    /// The cut, and for the old flag form the deprecation line to print on stderr first.
    ///
    /// # Errors
    /// An old flag beside a subcommand, or (never on parsed arguments) neither.
    pub fn cut(self) -> anyhow::Result<(Cut, Option<String>)> {
        let old = self.old;
        if let Some(cmd) = self.cmd {
            anyhow::ensure!(
                old.claim.is_none() && old.subject.is_none(),
                "a subcommand or the deprecated --claim/--subject, not both"
            );
            return Ok((Cut::Now(cmd), None));
        }
        if let Some(name) = old.claim {
            let mut line = format!(
                "warning: `mediatore revoke --claim` is deprecated and is removed in {OLD_FORM_REMOVED_IN}; use `mediatore revoke claim <namespace>/<name>`"
            );
            if old.ban_node {
                line.push_str(" and `mediatore revoke node <node key>`");
            }
            let cut = if old.ban_node || split_target(&name).is_err() {
                Cut::OldClaim {
                    name,
                    ban_node: old.ban_node,
                }
            } else {
                Cut::Now(RevokeCmd::Claim { target: name })
            };
            return Ok((cut, Some(line)));
        }
        let (Some(id), Some(issuer)) = (old.subject, old.issuer) else {
            anyhow::bail!("name a cut: claim, node, subject, blocks or lift");
        };
        let line = format!(
            "warning: `mediatore revoke --subject` is deprecated and is removed in {OLD_FORM_REMOVED_IN}; use `mediatore revoke subject <issuer> <id>`"
        );
        Ok((
            Cut::Now(RevokeCmd::Subject {
                issuer,
                id,
                duration: old.old_duration.unwrap_or(DEFAULT_BLOCK),
                reason: old.old_reason,
            }),
            Some(line),
        ))
    }
}

/// The cuts.
#[derive(Subcommand, Debug)]
pub enum RevokeCmd {
    /// End one claim now: delete its `AgentSandbox` (`<namespace>/<name>`); its finalizer releases the claim.
    Claim {
        /// `<namespace>/<name>` of the `AgentSandbox`
        target: String,
    },
    /// Ban a node (its EK hash, or the node key of an x509pop node): it is never bound again, and the claim bound to it is released.
    Node {
        /// The node key: the `SandboxNode`'s name
        node: String,
    },
    /// Ban every x509pop node a provider's guests attested under (ADR-0104 decision 5): lists them, and bans them only with `--yes`; then prints the SPIRE evictions for the operator to run.
    Provider {
        /// The provider's identity, as the agent IDs carry it: its `ServiceAccount`'s name (`banlieue-provider-<class>-<Provider>`)
        provider: String,
        /// Ban the nodes listed; without it nothing is changed
        #[arg(long)]
        yes: bool,
    },
    /// End every claim of a subject and block its next claims until the block expires.
    Subject {
        /// The issuer the subject logged in at, as its claims record it (`spec.subject.issuer`)
        issuer: String,
        /// The subject id at that issuer, as its claims record it (`spec.subject.id`)
        id: String,
        /// How long the block lasts: a number and a unit, `m`, `h` or `d` (at most 90d)
        #[arg(long = "for", default_value = "7d", value_parser = parse_block_duration)]
        duration: SignedDuration,
        /// What the block is for, printed by `revoke blocks` (never a credential)
        #[arg(long)]
        reason: Option<String>,
    },
    /// List the subject blocks, expired ones marked.
    Blocks,
    /// Lift a subject's block.
    Lift {
        /// The issuer, as the block names it
        issuer: String,
        /// The subject id, as the block names it
        id: String,
    },
}

/// `7d`, `12h`, `30m`: a whole number and a unit, between a minute and 90 days.
///
/// # Errors
/// Any other shape, or a value outside the bounds.
pub fn parse_block_duration(s: &str) -> Result<SignedDuration, String> {
    let (number, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = number
        .parse()
        .map_err(|_| format!("{s:?}: a whole number and a unit (m, h or d), as 7d"))?;
    let d = match unit {
        "m" => SignedDuration::from_mins(n),
        "h" => SignedDuration::from_hours(n),
        "d" => SignedDuration::from_hours(n.saturating_mul(24)),
        _ => return Err(format!("{s:?}: the unit is m, h or d")),
    };
    if d < MIN_BLOCK || d > MAX_BLOCK {
        return Err(format!("{s:?}: a block lasts from 1m to 90d"));
    }
    Ok(d)
}

/// The block `revoke subject` writes at `now`.
#[must_use]
pub fn block_for(
    issuer: &str,
    id: &str,
    duration: SignedDuration,
    reason: Option<String>,
    now: Timestamp,
) -> SubjectBlock {
    SubjectBlock {
        issuer: issuer.to_owned(),
        subject: id.to_owned(),
        blocked_at: now,
        expires_at: now + duration,
        reason,
    }
}

/// `(namespace, name)` of every sandbox of `issuer`/`id`, in the order given.
#[must_use]
pub fn sandboxes_of(sandboxes: &[AgentSandbox], issuer: &str, id: &str) -> Vec<(String, String)> {
    sandboxes
        .iter()
        .filter(|sb| sb.spec.subject.issuer == issuer && sb.spec.subject.id == id)
        .map(|sb| (sb.namespace().unwrap_or_default(), sb.name_any()))
        .collect()
}

/// What `revoke blocks` prints: one line per block, expired ones marked, then a count.
#[must_use]
pub fn render_blocks(blocks: &[SubjectBlock], now: Timestamp) -> String {
    let mut out = String::new();
    for b in blocks {
        let state = if b.is_active(now) {
            "active "
        } else {
            "expired"
        };
        let _ = writeln!(
            out,
            "{state}  until {}  {}  {}  {}",
            b.expires_at,
            b.issuer,
            b.subject,
            b.reason.as_deref().unwrap_or("-")
        );
    }
    let active = blocks.iter().filter(|b| b.is_active(now)).count();
    let _ = writeln!(out, "{} block(s), {active} active", blocks.len());
    out
}

/// `(namespace, name)` of the one sandbox named `name`: the old `--claim` took a bare name.
///
/// # Errors
/// No sandbox of that name, or one in more than one namespace (never a guess).
pub fn locate(sandboxes: &[AgentSandbox], name: &str) -> anyhow::Result<(String, String)> {
    let found: Vec<String> = sandboxes
        .iter()
        .filter(|sb| sb.name_any() == name)
        .map(|sb| sb.namespace().unwrap_or_default())
        .collect();
    match found.as_slice() {
        [namespace] => Ok((namespace.clone(), name.to_owned())),
        [] => {
            anyhow::bail!("no AgentSandbox named {name} in any namespace the kubeconfig can list")
        }
        many => anyhow::bail!(
            "AgentSandbox {name} is in {}: name it as <namespace>/<name>",
            many.join(", ")
        ),
    }
}

/// The node key of the node whose SPIRE agent ID is `agent_id`: a claim records the agent ID,
/// a ban names the `SandboxNode`.
#[must_use]
pub fn node_key_of<'a>(nodes: &'a [NodeRecord], agent_id: &str) -> Option<&'a str> {
    nodes
        .iter()
        .find(|n| n.node_id == agent_id)
        .map(|n| n.ek_hash.as_str())
}

/// The x509pop nodes attested under `provider` (ADR-0104 decision 2): those whose agent ID is
/// `spiffe://<td>/spire/agent/x509pop/<provider>/<subject>`, in the order given. A provider
/// name that is not one agent-ID segment is refused, so a prefix can never match more than
/// one provider's nodes.
///
/// # Errors
/// `provider` is not one agent-ID segment.
pub fn nodes_of_provider<'a>(
    nodes: &'a [NodeRecord],
    provider: &str,
) -> anyhow::Result<Vec<&'a NodeRecord>> {
    mediatore_spire::x509pop::validate_common_name(provider)
        .map_err(|e| anyhow::anyhow!("provider {provider:?}: {e}"))?;
    let under = |agent_id: &str| {
        agent_id
            .strip_prefix("spiffe://")
            .and_then(|rest| rest.split_once('/'))
            .and_then(|(_, path)| path.strip_prefix("spire/agent/x509pop/"))
            .and_then(|path| path.split_once('/'))
            .is_some_and(|(p, subject)| {
                p == provider && !subject.is_empty() && !subject.contains('/')
            })
    };
    Ok(nodes.iter().filter(|n| under(&n.node_id)).collect())
}

/// What `revoke provider` prints for the SPIRE side, which it does not do itself: one
/// eviction per agent, for an operator with access to the SPIRE server (the broker and this
/// command hold none).
#[must_use]
pub fn spire_evictions(nodes: &[&NodeRecord]) -> String {
    let mut out = String::new();
    for n in nodes {
        let _ = writeln!(
            out,
            "  kubectl -n spire-server exec spire-server-0 -c spire-server -- spire-server agent evict -spiffeID {}",
            n.node_id
        );
    }
    out
}

/// `<namespace>/<name>`, both parts present.
fn split_target(target: &str) -> anyhow::Result<(&str, &str)> {
    target
        .split_once('/')
        .filter(|(ns, name)| !ns.is_empty() && !name.is_empty() && !name.contains('/'))
        .ok_or_else(|| anyhow::anyhow!("{target:?}: name the sandbox as <namespace>/<name>"))
}

/// The responder's client: their kubeconfig (or the pod's), its namespace set to the broker's,
/// where the blocks and the nodes live. The CLI's TLS provider offers X25519MLKEM768 first.
async fn client(namespace: &str) -> anyhow::Result<kube::Client> {
    let mut config = kube::Config::infer().await?;
    namespace.clone_into(&mut config.default_namespace);
    Ok(kube::Client::try_from(config)?)
}

/// Run one `mediatore revoke` command.
///
/// # Errors
/// What the Kubernetes API refused (RBAC included), a malformed argument, or a block or node
/// that does not exist.
pub async fn run(args: RevokeArgs) -> anyhow::Result<()> {
    let namespace = args.namespace.clone();
    let (cut, deprecation) = args.cut()?;
    if let Some(line) = deprecation {
        eprintln!("{line}");
    }
    let client = client(&namespace).await?;
    let store: Arc<dyn ClaimStore> = Arc::new(KubeStore::new(client.clone()));
    let cmd = match cut {
        Cut::Now(cmd) => cmd,
        Cut::OldClaim { name, ban_node } => {
            return old_claim(&client, store.as_ref(), &namespace, &name, ban_node).await;
        }
    };
    match cmd {
        RevokeCmd::Claim { target } => {
            let (namespace, name) = split_target(&target)?;
            delete_sandbox(&client, namespace, name).await?;
            println!(
                "deleted AgentSandbox {namespace}/{name}: its claim is released by its finalizer"
            );
        }
        RevokeCmd::Node { node } => {
            store.ban_node(&node).await.map_err(|e| match e {
                StoreError::NotFound(_) => {
                    anyhow::anyhow!("no SandboxNode {node} in {namespace}")
                }
                other => anyhow::anyhow!("ban of node {node}: {other}"),
            })?;
            println!(
                "banned node {node}: it is never bound again, and the claim bound to it is released by the watcher"
            );
        }
        RevokeCmd::Provider { provider, yes } => {
            revoke_provider(store.as_ref(), &namespace, &provider, yes).await?;
        }
        RevokeCmd::Subject {
            issuer,
            id,
            duration,
            reason,
        } => {
            let block = block_for(&issuer, &id, duration, reason, Timestamp::now());
            let until = block.expires_at;
            // The block first, so no new claim of the subject slips in between the two steps.
            store
                .put_subject_block(block)
                .await
                .map_err(|e| anyhow::anyhow!("block of {id} at {issuer}: {e}"))?;
            tracing::warn!(%issuer, subject = %id, %until, "revoke: subject blocked");
            println!("blocked {id} at {issuer} until {until}");
            let all: Api<AgentSandbox> = Api::all(client.clone());
            let listed = all.list(&ListParams::default()).await?;
            let mine = sandboxes_of(&listed.items, &issuer, &id);
            let mut failed = 0usize;
            for (namespace, name) in &mine {
                match delete_sandbox(&client, namespace, name).await {
                    Ok(()) => println!("deleted AgentSandbox {namespace}/{name}"),
                    Err(e) => {
                        failed += 1;
                        eprintln!("could not delete AgentSandbox {namespace}/{name}: {e}");
                    }
                }
            }
            println!(
                "{} sandbox(es) of the subject, {} deleted; every issue of a running claim of the subject is refused from now",
                mine.len(),
                mine.len() - failed
            );
            anyhow::ensure!(
                failed == 0,
                "{failed} sandbox(es) not deleted; the block holds and refuses their issues"
            );
        }
        RevokeCmd::Blocks => {
            let blocks = store.list_subject_blocks().await?;
            print!("{}", render_blocks(&blocks, Timestamp::now()));
        }
        RevokeCmd::Lift { issuer, id } => {
            store
                .lift_subject_block(&issuer, &id)
                .await
                .map_err(|e| match e {
                    StoreError::NotFound(_) => anyhow::anyhow!("no block of {id} at {issuer}"),
                    other => anyhow::anyhow!("lift of {id} at {issuer}: {other}"),
                })?;
            tracing::warn!(%issuer, subject = %id, "revoke: subject block lifted");
            println!("lifted the block of {id} at {issuer}");
        }
    }
    Ok(())
}

/// The old `--claim <name> [--ban-node]`: find the sandbox, ban the node its claim is bound to
/// when asked, then delete the sandbox. The delete runs even when the ban fails, and the ban's
/// failure is still the command's.
async fn old_claim(
    client: &kube::Client,
    store: &dyn ClaimStore,
    broker_namespace: &str,
    name: &str,
    ban_node: bool,
) -> anyhow::Result<()> {
    let (namespace, name) = if let Ok((namespace, name)) = split_target(name) {
        (namespace.to_owned(), name.to_owned())
    } else {
        let all: Api<AgentSandbox> = Api::all(client.clone());
        locate(&all.list(&ListParams::default()).await?.items, name)?
    };
    let ban = if ban_node {
        Some(ban_bound_node(client, store, broker_namespace, &namespace, &name).await)
    } else {
        None
    };
    delete_sandbox(client, &namespace, &name).await?;
    println!("deleted AgentSandbox {namespace}/{name}: its claim is released by its finalizer");
    match ban {
        Some(Ok(node)) => {
            println!("banned node {node}: it is never bound again");
            Ok(())
        }
        Some(Err(e)) => Err(e),
        None => Ok(()),
    }
}

/// `revoke provider` (ADR-0104 decision 5): list the provider's x509pop nodes, ban them with
/// `yes`, then print the SPIRE evictions the operator runs.
///
/// # Errors
/// The provider name is not one agent-ID segment, or the store refused a list or a ban.
async fn revoke_provider(
    store: &dyn ClaimStore,
    namespace: &str,
    provider: &str,
    yes: bool,
) -> anyhow::Result<()> {
    let all = store.list_nodes().await?;
    let nodes = nodes_of_provider(&all, provider)?;
    if nodes.is_empty() {
        println!(
            "no SandboxNode in {namespace} attested under provider {provider}: nothing to ban"
        );
        return Ok(());
    }
    for n in &nodes {
        let state = if n.banned { " (already banned)" } else { "" };
        println!("node {} agent {}{state}", n.ek_hash, n.node_id);
    }
    if !yes {
        println!(
            "dry run: {} node(s) of provider {provider} would be banned; run again with --yes",
            nodes.len()
        );
        return Ok(());
    }
    for n in nodes.iter().filter(|n| !n.banned) {
        store
            .ban_node(&n.ek_hash)
            .await
            .map_err(|e| anyhow::anyhow!("ban of node {}: {e}", n.ek_hash))?;
    }
    println!(
        "banned {} node(s) of provider {provider}: never bound again, their claims released by the watcher",
        nodes.len()
    );
    println!(
        "an attested agent keeps renewing its own SVID: evict each from SPIRE, after disabling the provider in OpenBao (ADR-0104 decision 5):\n{}",
        spire_evictions(&nodes).trim_end()
    );
    Ok(())
}

/// Ban the node the claim of `<namespace>/<name>` is bound to; the node key banned.
async fn ban_bound_node(
    client: &kube::Client,
    store: &dyn ClaimStore,
    broker_namespace: &str,
    namespace: &str,
    name: &str,
) -> anyhow::Result<String> {
    let api: Api<AgentSandbox> = Api::namespaced(client.clone(), namespace);
    let sandbox = api.get(name).await?;
    let agent_id = sandbox
        .status
        .and_then(|s| s.record)
        .and_then(|r| r.node_id)
        .ok_or_else(|| {
            anyhow::anyhow!("AgentSandbox {namespace}/{name} is bound to no node: nothing banned")
        })?;
    let nodes = store.list_nodes().await?;
    let node = node_key_of(&nodes, &agent_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no SandboxNode in {broker_namespace} has agent ID {agent_id}: nothing banned"
            )
        })?
        .to_owned();
    store
        .ban_node(&node)
        .await
        .map_err(|e| anyhow::anyhow!("ban of node {node}: {e}"))?;
    Ok(node)
}

/// Delete one `AgentSandbox`; one already gone is not an error.
async fn delete_sandbox(client: &kube::Client, namespace: &str, name: &str) -> anyhow::Result<()> {
    let api: Api<AgentSandbox> = Api::namespaced(client.clone(), namespace);
    match api.delete(name, &DeleteParams::default()).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 404 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mediatore_claims::sandbox::AgentSandboxSpec;

    fn at(secs: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + secs).unwrap()
    }

    #[test]
    fn a_block_lasts_from_a_minute_to_ninety_days_in_whole_units() {
        assert_eq!(
            parse_block_duration("7d"),
            Ok(SignedDuration::from_hours(168))
        );
        assert_eq!(
            parse_block_duration("12h"),
            Ok(SignedDuration::from_hours(12))
        );
        assert_eq!(parse_block_duration("1m"), Ok(SignedDuration::from_mins(1)));
        assert_eq!(parse_block_duration("90d"), Ok(MAX_BLOCK));
        for bad in ["", "d", "7", "7w", "-1d", "0m", "91d", "1.5h", "7 d"] {
            assert!(parse_block_duration(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_block_names_the_subject_and_ends_after_its_duration() {
        let b = block_for(
            "https://issuer.example.com",
            "octocat",
            SignedDuration::from_hours(1),
            Some("incident 42".into()),
            at(0),
        );
        assert_eq!(b.expires_at, at(3600));
        assert!(b.check().is_ok());
        assert!(b.is_active(at(3599)) && !b.is_active(at(3600)));
    }

    fn sandbox(namespace: &str, name: &str, issuer: &str, id: &str) -> AgentSandbox {
        let spec: AgentSandboxSpec = serde_json::from_value(serde_json::json!({
            "subject": {"issuer": issuer, "id": id},
            "poolRef": {"name": "pool-a"},
            "ttlSeconds": 600,
            "workload": {"image": "registry.internal:5000/sandbox/x:1"},
        }))
        .expect("a sandbox spec");
        let mut sb = AgentSandbox::new(name, spec);
        sb.metadata.namespace = Some(namespace.into());
        sb
    }

    #[test]
    fn the_subjects_sandboxes_are_those_naming_both_its_issuer_and_its_id() {
        let issuer = "https://issuer.example.com";
        let all = [
            sandbox("team-a", "sb-1", issuer, "octocat"),
            sandbox("team-b", "sb-2", issuer, "octocat"),
            sandbox("team-a", "sb-3", issuer, "hexley"),
            sandbox("team-a", "sb-4", "https://other.example.com", "octocat"),
        ];
        assert_eq!(
            sandboxes_of(&all, issuer, "octocat"),
            [
                ("team-a".to_owned(), "sb-1".to_owned()),
                ("team-b".to_owned(), "sb-2".to_owned())
            ]
        );
    }

    #[test]
    fn the_list_marks_expired_blocks_and_counts_the_active_ones() {
        let issuer = "https://issuer.example.com";
        let blocks = [
            block_for(
                issuer,
                "octocat",
                SignedDuration::from_hours(1),
                None,
                at(0),
            ),
            block_for(
                issuer,
                "hexley",
                SignedDuration::from_mins(1),
                Some("incident 42".into()),
                at(0),
            ),
        ];
        let out = render_blocks(&blocks, at(120));
        let lines: Vec<&str> = out.lines().collect();
        assert!(
            lines[0].starts_with("active") && lines[0].contains("octocat"),
            "{out}"
        );
        assert!(
            lines[1].starts_with("expired") && lines[1].contains("incident 42"),
            "{out}"
        );
        assert_eq!(lines[2], "2 block(s), 1 active");
    }

    fn args(argv: &[&str]) -> RevokeArgs {
        #[derive(clap::Parser)]
        struct Top {
            #[command(subcommand)]
            cmd: Top2,
        }
        #[derive(clap::Subcommand)]
        enum Top2 {
            Revoke(RevokeArgs),
        }
        let full: Vec<&str> = ["mediatore", "revoke"]
            .iter()
            .chain(argv)
            .copied()
            .collect();
        let Top2::Revoke(a) = <Top as clap::Parser>::try_parse_from(full)
            .expect("parses")
            .cmd;
        a
    }

    #[test]
    fn the_old_subject_flag_is_the_subject_cut_with_a_deprecation_line() {
        let (cut, line) = args(&[
            "--subject",
            "octocat",
            "--issuer",
            "https://issuer.example.com",
        ])
        .cut()
        .expect("a cut");
        assert!(matches!(
            cut,
            Cut::Now(RevokeCmd::Subject { ref issuer, ref id, duration, reason: None })
                if issuer == "https://issuer.example.com" && id == "octocat" && duration == DEFAULT_BLOCK
        ));
        let line = line.expect("a deprecation line");
        assert!(
            line.contains("`mediatore revoke --subject` is deprecated"),
            "{line}"
        );
        assert!(line.contains(OLD_FORM_REMOVED_IN), "{line}");
        assert!(
            line.contains("mediatore revoke subject <issuer> <id>"),
            "{line}"
        );

        let (cut, _) = args(&[
            "--subject",
            "octocat",
            "--issuer",
            "https://issuer.example.com",
            "--for",
            "1h",
            "--reason",
            "incident 42",
        ])
        .cut()
        .expect("a cut");
        assert!(matches!(
            cut,
            Cut::Now(RevokeCmd::Subject { duration, reason: Some(ref r), .. })
                if duration == SignedDuration::from_hours(1) && r == "incident 42"
        ));
    }

    #[test]
    fn the_old_claim_flag_is_the_claim_cut_with_a_deprecation_line() {
        let (cut, line) = args(&["--claim", "team-a/sb-1"]).cut().expect("a cut");
        assert!(
            matches!(cut, Cut::Now(RevokeCmd::Claim { ref target }) if target == "team-a/sb-1")
        );
        let line = line.expect("a deprecation line");
        assert!(
            line.contains("`mediatore revoke --claim` is deprecated"),
            "{line}"
        );
        assert!(line.contains(OLD_FORM_REMOVED_IN), "{line}");
        assert!(
            line.contains("mediatore revoke claim <namespace>/<name>"),
            "{line}"
        );
        assert!(!line.contains("revoke node"), "{line}");

        // A bare name, as the stub took it, is looked up; `--ban-node` bans the bound node too.
        let (cut, line) = args(&["--claim", "sb-1", "--ban-node"])
            .cut()
            .expect("a cut");
        assert!(matches!(cut, Cut::OldClaim { ref name, ban_node: true } if name == "sb-1"));
        assert!(
            line.expect("a deprecation line")
                .contains("mediatore revoke node <node key>")
        );
        let (cut, _) = args(&["--claim", "sb-1"]).cut().expect("a cut");
        assert!(matches!(
            cut,
            Cut::OldClaim {
                ban_node: false,
                ..
            }
        ));
    }

    #[test]
    fn the_subcommands_print_no_deprecation_line() {
        for argv in [
            &["claim", "team-a/sb-1"][..],
            &["node", "ab12"],
            &["subject", "https://issuer.example.com", "octocat"],
            &["blocks"],
            &["lift", "https://issuer.example.com", "octocat"],
        ] {
            let (cut, line) = args(argv).cut().expect("a cut");
            assert!(matches!(cut, Cut::Now(_)), "{argv:?}");
            assert_eq!(line, None, "{argv:?}");
        }
    }

    #[test]
    fn an_old_flag_beside_a_subcommand_is_refused() {
        for argv in [
            &["--claim", "team-a/sb-1", "claim", "team-a/sb-1"][..],
            &[
                "--subject",
                "octocat",
                "--issuer",
                "https://issuer.example.com",
                "blocks",
            ],
        ] {
            assert!(args(argv).cut().is_err(), "{argv:?}");
        }
    }

    #[test]
    fn a_namespace_and_no_cut_is_refused() {
        let err = args(&["--namespace", "broker"])
            .cut()
            .unwrap_err()
            .to_string();
        assert!(err.contains("name a cut"), "{err}");
        assert!(
            !err.contains("--claim") && !err.contains("--subject"),
            "{err}"
        );
    }

    #[test]
    fn a_bare_claim_name_is_the_one_sandbox_of_that_name() {
        let issuer = "https://issuer.example.com";
        let all = [
            sandbox("team-a", "sb-1", issuer, "octocat"),
            sandbox("team-a", "sb-2", issuer, "octocat"),
            sandbox("team-b", "sb-2", issuer, "hexley"),
        ];
        assert_eq!(
            locate(&all, "sb-1").unwrap(),
            ("team-a".to_owned(), "sb-1".to_owned())
        );
        let none = locate(&all, "sb-9").unwrap_err().to_string();
        assert!(none.contains("no AgentSandbox named sb-9"), "{none}");
        let two = locate(&all, "sb-2").unwrap_err().to_string();
        assert!(two.contains("team-a") && two.contains("team-b"), "{two}");
    }

    fn node(ek: &str, agent: &str) -> NodeRecord {
        NodeRecord {
            ek_hash: ek.into(),
            node_id: agent.into(),
            dmi_uuid: uuid::Uuid::nil(),
            hostname: "vm".into(),
            provider: None,
            banned: false,
            registered_at: at(0),
            username_hash_len: None,
            proxy_user: false,
        }
    }

    #[test]
    fn a_providers_nodes_are_those_under_its_name_and_no_others() {
        let p = "banlieue-provider-cloud-hypervisor-host-a";
        let nodes = [
            node(
                "a1",
                &format!("spiffe://sandbox.test/spire/agent/x509pop/{p}/uid-1"),
            ),
            node(
                "b1",
                "spiffe://sandbox.test/spire/agent/x509pop/banlieue-provider-cloud-hypervisor-host-ab/uid-2",
            ),
            node("t1", "spiffe://sandbox.test/spire/agent/tpm/aa"),
            node(
                "a2",
                &format!("spiffe://other.test/spire/agent/x509pop/{p}/uid-3"),
            ),
            node(
                "x1",
                &format!("spiffe://sandbox.test/spire/agent/x509pop/{p}/uid-4/extra"),
            ),
            node(
                "x2",
                &format!("spiffe://sandbox.test/spire/agent/x509pop/{p}/"),
            ),
        ];
        let keys: Vec<_> = nodes_of_provider(&nodes, p)
            .unwrap()
            .iter()
            .map(|n| n.ek_hash.as_str())
            .collect();
        assert_eq!(
            keys,
            ["a1", "a2"],
            "a longer name sharing the prefix is another provider"
        );
        for bad in ["", "a/b", "*", "..", "host a"] {
            assert!(nodes_of_provider(&nodes, bad).is_err(), "{bad:?}");
        }
        let evictions = spire_evictions(&nodes_of_provider(&nodes, p).unwrap());
        assert_eq!(evictions.lines().count(), 2);
        assert!(evictions.contains(&format!(
            "agent evict -spiffeID spiffe://sandbox.test/spire/agent/x509pop/{p}/uid-1"
        )));
    }

    #[test]
    fn revoke_provider_is_dry_unless_told_yes() {
        let parsed = |argv: &[&str]| {
            use clap::Parser as _;
            #[derive(clap::Parser)]
            struct Cli {
                #[command(subcommand)]
                cmd: RevokeCmd,
            }
            Cli::try_parse_from(argv).map(|c| c.cmd)
        };
        assert!(matches!(
            parsed(&["r", "provider", "host-a"]),
            Ok(RevokeCmd::Provider { ref provider, yes: false }) if provider == "host-a"
        ));
        assert!(matches!(
            parsed(&["r", "provider", "host-a", "--yes"]),
            Ok(RevokeCmd::Provider { yes: true, .. })
        ));
        assert!(parsed(&["r", "provider"]).is_err());
    }

    #[test]
    fn the_bound_node_is_found_by_its_agent_id() {
        let nodes = [
            node("aa", "spiffe://sandbox.test/spire/agent/tpm/aa"),
            node("bb", "spiffe://sandbox.test/spire/agent/tpm/bb"),
        ];
        assert_eq!(
            node_key_of(&nodes, "spiffe://sandbox.test/spire/agent/tpm/bb"),
            Some("bb")
        );
        assert_eq!(
            node_key_of(&nodes, "spiffe://sandbox.test/spire/agent/tpm/cc"),
            None
        );
    }

    #[test]
    fn a_claim_is_named_namespace_slash_name() {
        assert_eq!(split_target("team-a/sb-1").unwrap(), ("team-a", "sb-1"));
        for bad in ["sb-1", "/sb-1", "team-a/", "a/b/c"] {
            assert!(split_target(bad).is_err(), "{bad:?}");
        }
    }
}
