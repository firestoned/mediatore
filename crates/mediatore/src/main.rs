// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! mediatore: identity broker for banlieue sandbox VMs. One binary, every role a subcommand
//! (ADR-0014): `serve` is the broker, `guest`, `egress-proxy`, `jail-exec` and `token` are
//! the VM side, `login`, `sandbox` and `session` are the user's tools, `revoke` the responder's cuts (ADR-0099).

mod config;
mod gateway_entries;
mod revoke;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use mediatore_api::{AppState, Limiter, Namespaces};
use mediatore_claims::Reconciler;
use mediatore_claims::audience::AudienceReflector;
use mediatore_claims::credential::{CredentialCache, CredentialReader, Readers};
use mediatore_claims::kubestore::KubeStore;
use mediatore_claims::lease::{LeaseConfig, LeaseObserved};
use mediatore_claims::nodeindex::NodeIndex;
use mediatore_claims::policy::{BundleCache, BundleReflector};
use mediatore_claims::sandbox::{KubeSandboxes, SandboxFrontDoor};
use mediatore_claims::shadow::Audience;
use mediatore_claims::subjectindex::SubjectIndex;
use mediatore_claims::teams::LiveTeams;
use mediatore_claims::watch::{KubeClaimsApi, Watcher, WatcherConfig};
use mediatore_entra::{Backend, ClientAssertion, Validator};
use mediatore_spire::{EntryManager, KubeEntryManager, MemoryEntries, Naming};
use mediatore_store::seal::{LocalKeySealer, Sealer, TransitSealer};
use mediatore_store::{ClaimStore, MemoryStore};
use mediatore_sts::Sts;
use mediatore_telemetry::LayerSlot;
use mediatore_tls::MaterialSource;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::config::Config;

#[derive(Parser)]
#[command(
    name = "mediatore",
    version,
    about = "Identity broker for banlieue sandbox VMs"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Run the broker.
    Serve {
        /// Path to mediatore.yaml
        #[arg(long, env = "MEDIATORE_CONFIG", default_value = "mediatore.yaml")]
        config: PathBuf,
    },
    /// The in-guest agent on a pool member: register the node, fetch the subject, jail the workload.
    Guest(mediatore_guest::guest::GuestArgs),
    /// On a guest with no vTPM: the x509pop certificate from the host, `fetch` before the SPIRE agent, `renew` beside it (ADR-0049).
    NodeCert(mediatore_guest::nodecert::NodeCertArgs),
    /// For the operator, before `OpenBao`'s node CA goes into the SPIRE server's x509pop bundle: `check` refuses a bundle in which a CA may sign further CAs or has a key SPIRE cannot verify (ADR-0104 decision 1).
    X509popBundle {
        /// What to do.
        #[command(subcommand)]
        mode: X509popBundleCmd,
    },
    /// Inside the jail: trade the claim SVID for one audience-scoped token.
    Token(mediatore_guest::token::TokenArgs),
    /// Inside the jail, before the workload: apply Landlock to this process, then exec the argv (ADR-0024).
    JailExec(mediatore_guest::confine::JailExecArgs),
    /// Beside the jail, as the sandbox user: the reverse proxy that swaps the jail's phantom token for the audience's real one (ADR-0025).
    EgressProxy(mediatore_guest::egress::EgressArgs),
    /// On an egress gateway VM: Envoy's authorizer, answering each tunnel from what the broker says the claim may reach (ADR-0028).
    Gateway(mediatore_gateway::serve::GatewayArgs),
    /// On an egress gateway VM, a oneshot under a timer: read the host table's drop counters for the authorizer's next batch (ADR-0070).
    GatewayProbes(mediatore_gateway::probes::ProbeArgs),
    /// On an egress gateway VM, a oneshot started when the authorizer hands it a released claim's tunnels: add them to the host table's released set (ADR-0102).
    GatewayCut(mediatore_gateway::cut::CutArgs),
    /// The user's tools: `login`, `sandbox create|get|delete`, `session`.
    #[command(flatten)]
    User(mediatore_client::cli::UserCmd),
    /// For a responder, with their own kubeconfig: end a claim, ban a node, end a subject's claims and block its next ones, list and lift blocks (ADR-0099).
    Revoke(revoke::RevokeArgs),
    /// For the platform team, with their own kubeconfig: print a gateway's three registration entries, parented to the x509pop agent its VM will attest as, before it boots (ADR-0105).
    GatewayEntries(gateway_entries::GatewayEntriesArgs),
}

/// `mediatore x509pop-bundle`.
#[derive(Subcommand, Debug)]
enum X509popBundleCmd {
    /// Read the PEM files as one bundle, the way the server's init container joins them, and exit non-zero unless every certificate is a CA with a path length of zero and an EC P-256 or P-384 key.
    Check {
        /// The node CA certificates: `OpenBao`'s issuing CA, and its successor during a rotation
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

/// The CAs in `files`, read as one x509pop bundle, in order, each named with its key type
/// (ADR-0104 decision 1): what `mediatore x509pop-bundle check` prints. Every member must be
/// a CA with a path length of zero, so no CA in the bundle can make another that issues
/// leaves under any provider's name, outside `OpenBao`'s role.
///
/// # Errors
/// A file cannot be read, holds no certificate, or the bundle is refused; the message names
/// the file or the certificate's common name, never a certificate body.
fn check_x509pop_bundle(files: &[PathBuf]) -> anyhow::Result<Vec<String>> {
    use anyhow::Context as _;
    use mediatore_spire::x509pop::check_node_ca_bundle;
    let mut listed = Vec::new();
    for file in files {
        let pem = std::fs::read_to_string(file)
            .with_context(|| format!("x509pop bundle: cannot read {}", file.display()))?;
        let cas = check_node_ca_bundle(&pem)
            .map_err(|e| anyhow::anyhow!("x509pop bundle refused: {}: {e}", file.display()))?;
        listed.extend(cas.into_iter().map(|(name, kt)| format!("{name} ({kt})")));
    }
    Ok(listed)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    mediatore_proto::tls::ensure_provider();
    // The allowlist layer of ADR-0086 decision 8 sits beside the `fmt` layer and does nothing
    // until `serve` installs a tracer in its slot, which only a `telemetry` section does. No
    // other role ever installs one: the CLI, the guest and the gateway export nothing.
    let (allowlist, slot) = mediatore_telemetry::AllowlistLayer::new();
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .with(
            tracing_subscriber::fmt::layer()
                // Logs on stderr for every role, so stdout is the role's result alone (`token`
                // prints a token, `sandbox create --json` a document). Colour only on a
                // terminal: pod logs are read by programs.
                .with_writer(std::io::stderr)
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr())),
        )
        .with(allowlist)
        .init();

    match Cli::parse().cmd {
        Cmd::Serve { config } => Box::pin(serve(&config, &slot)).await,
        Cmd::Guest(args) => mediatore_guest::guest::run(args).await,
        Cmd::NodeCert(args) => Ok(mediatore_guest::nodecert::run(args).await?),
        Cmd::X509popBundle {
            mode: X509popBundleCmd::Check { files },
        } => {
            let names = check_x509pop_bundle(&files)?;
            println!(
                "ok: {} node CA(s), each a CA with a path length of zero and an accepted key: {}",
                names.len(),
                names.join(", ")
            );
            Ok(())
        }
        Cmd::Token(args) => mediatore_guest::token::run(args).await,
        Cmd::EgressProxy(args) => mediatore_guest::egress::run(args).await,
        Cmd::Gateway(args) => mediatore_gateway::serve::run(args).await,
        Cmd::GatewayProbes(args) => mediatore_gateway::probes::run(args).await,
        Cmd::GatewayCut(args) => mediatore_gateway::cut::run(args).await,
        Cmd::JailExec(args) => {
            // Returns only when the workload did not run; on success this process is the workload.
            let err = mediatore_guest::confine::run(&args);
            tracing::error!(error = %err, "jail-exec: the workload did not run");
            std::process::exit(err.exit_code());
        }
        Cmd::User(cmd) => mediatore_client::cli::run(cmd).await,
        Cmd::Revoke(args) => revoke::run(args).await,
        Cmd::GatewayEntries(args) => gateway_entries::run(args).await,
    }
}

/// The Kubernetes front door of the user API, and the ADR-0046 start checks and log that depend
/// on it: a namespace map this build cannot honour is refused, and what was resolved is logged.
///
/// With a cluster, also the index of each subject's live sandboxes the front door counts from
/// (ADR-0100 decision 9), for the caller to run beside the listeners on every replica.
fn sandbox_front(
    cfg: &Config,
    client: Option<&kube::Client>,
    lease: &Arc<LeaseObserved>,
) -> anyhow::Result<FrontAndIndex> {
    let (front, index) = match client {
        Some(c) => {
            let index = Arc::new(SubjectIndex::new());
            let front = KubeSandboxes::new(c.clone()).with_subject_index(index.clone());
            // ADR-0099 decision 3: new claims are refused once the watcher's Lease has gone
            // unrenewed past the threshold; never readiness.
            let front = match cfg.watcher.stale_lease_refusal() {
                Some(after) => front.with_stale_lease_refusal(lease.clone(), after),
                None => front,
            };
            (
                Some(Arc::new(front) as Arc<dyn SandboxFrontDoor>),
                Some(index),
            )
        }
        None => (None, None),
    };
    cfg.check_front(front.is_some())?;
    cfg.log_startup();
    Ok((front, index))
}

/// What [`sandbox_front`] returns: the front door, and the subject index it counts from.
type FrontAndIndex = (Option<Arc<dyn SandboxFrontDoor>>, Option<Arc<SubjectIndex>>);

#[allow(clippy::too_many_lines)] // the broker's start, every step in the order it runs
async fn serve(path: &std::path::Path, slot: &LayerSlot) -> anyhow::Result<()> {
    let cfg = Config::load(path)?;
    // ADR-0086: the SVID fetched early only with a `telemetry` section; else as before.
    let (telemetry, early_identity) = telemetry(&cfg, slot).await?;
    // ADR-0100, amending ADR-0086: the posture gauge, the same pairs the start logged.
    telemetry.posture(&cfg.posture());
    let naming = Naming {
        trust_domain: cfg.trust_domain.clone(),
    };
    let client = kube_client(&cfg).await?;
    let spire = proven_entries(&cfg, naming.clone(), client.as_ref()).await?;
    let sealer = sealer(&cfg).await?;
    let (store, node_index) = store(&cfg, client.as_ref(), sealer.clone())?;
    // What this replica reads of the watcher's Lease (ADR-0099 decision 3): the stale-Lease
    // refusal of new claims and the two Lease gauges read it, the Lease loop writes it.
    let lease = Arc::new(LeaseObserved::new(jiff::Timestamp::now()));
    if client.is_some() {
        let seen = lease.clone();
        telemetry.observe_lease(Arc::new(move || {
            (seen.held(), seen.renewal_age(jiff::Timestamp::now()))
        }));
    }
    let teams = live_teams(&cfg, client.as_ref());
    let (sandboxes, subject_index) = sandbox_front(&cfg, client.as_ref(), &lease)?;
    prove_front_door(&cfg, client.as_ref()).await?;
    prove_issuer_prefixes(&cfg, client.as_ref()).await?;

    // The reflector needs the store the state is about to own, and the state needs the
    // reflector's cache (ADR-0030): built first.
    let reflector = bundle_reflector(&cfg, &store, client.is_some(), teams.as_ref())?;
    let audiences = audience_definitions(&cfg, &store, client.as_ref(), teams.as_ref()).await?;
    let audience_catalog = serving_catalog(&cfg, audiences.as_ref());
    let policy_egress = policy_egress(&cfg, reflector.as_deref(), teams.as_ref());

    let state = Arc::new(AppState {
        key_exchanges: cfg.audience_key_exchanges(),
        // Tripwires (ADR-0069, ADR-0070): `policy.traps`, the denied switches and the `tripwires` section.
        tripwires: tripwires(&cfg, &store, client.as_ref(), teams.as_ref()).await?,
        // Telemetry export (ADR-0086): off without a `telemetry` section.
        telemetry: telemetry.clone(),
        // Gateway-placed audiences (ADR-0040): the exact routes the broker hands the gateway's authorizer, and the port of the
        // gateway's inject listener the guests dial. Empty and `None` unless an audience says `inject: gateway`.
        inject: cfg
            .gateway_placed()
            .into_iter()
            .map(|a| (a.name.clone(), a.inject_routes()))
            .collect(),
        inject_port: cfg.gateway_inject_port,
        audience_catalog: audience_catalog.clone(),
        // A workload's output (ADR-0045 decision 11): the ring's cap when `logs.enabled`, else
        // `None` and both routes fail closed with `501`.
        logs: cfg.log_limits(),
        log_limiter: mediatore_api::Limiter::per_second(2),
        log_budget: mediatore_api::LogBudget::new(cfg.logs.max_total_bytes),
        log_wakes: mediatore_api::LogWakes::default(),
        // ADR-0100: the per-subject caps, which the API answers at the request in every mode.
        load: mediatore_api::Load::with_subject_caps(mediatore_claims::limits::SubjectCaps {
            teams: teams.clone(),
            ..cfg.sandboxes.subject_caps()
        }),
        // The transition switch of ADR-0103 decision 1: off unless the config says otherwise.
        accept_shared_gateway_authorizer: cfg.accept_shared_gateway_authorizer,
        store,
        spire,
        naming: naming.clone(),
        validator: validator(&cfg).await?,
        sts: sts(&cfg)?,
        audiences: cfg.audiences.iter().map(|a| a.name.clone()).collect(),
        obo_audiences: obo_audiences(&cfg),
        egress: per_audience(&cfg, |a| a.egress.clone()),
        rules: per_audience(&cfg, |a| a.rules.clone()),
        scopes: audience_scopes(&cfg),
        cas: audience_cas(&cfg)?,
        no_credential: no_credential_audiences(&cfg),
        secrets: audience_secrets(&cfg)?,
        delegated: delegated_audiences(&cfg),
        registries: registries(&cfg)?,
        sandboxes,
        namespaces: match &teams {
            Some(teams) => mediatore_api::Namespaces::Live(teams.clone()),
            None => cfg.namespaces(),
        },
        max_ttl_seconds: cfg.sandboxes.max_ttl_seconds,
        sealer,
        limiter: Limiter::new(cfg.token.rate_per_minute),
        dev_mode: cfg.dev_mode,
        gateways: cfg.gateways.clone(),
        registry_audiences: cfg.granted_registries(),
        policy_egress,
    });

    // The classified refusals of ADR-0070, written as audit lines once a minute.
    mediatore_api::spawn_flush(state.clone(), mediatore_api::tripwires::FOLD_FLUSH_EVERY);
    // ADR-0100 decision 7: the weakening switches, said at start, said again every hour.
    repeat_weakened(cfg.weakened());
    // The deployment's trap catalogue (ADR-0080), read again while the broker runs.
    state.tripwires.watch_catalogue();
    let user = tokio::net::TcpListener::bind(&cfg.listen.user).await?;
    let sandbox = tokio::net::TcpListener::bind(&cfg.listen.sandbox).await?;
    tracing::info!(user = %cfg.listen.user, sandbox = %cfg.listen.sandbox, "listening");

    // At most `USER_MAX_CONNECTIONS` at once, as the sandbox listener bounds its own.
    let user =
        mediatore_api::front::CappedListener::new(user, mediatore_api::front::USER_MAX_CONNECTIONS);
    let sandbox_router = mediatore_api::sandbox_router(state.clone());
    if let (Some(spire), Some(client)) = (
        (!cfg.dev_mode).then_some(cfg.spire.as_ref()).flatten(),
        client,
    ) {
        let configs = broker_identity(&spire.workload_api_socket, &state, early_identity).await?;
        // The probe follows the broker's own SVID: not ready once its updates ended and it is
        // about to expire, before every guest and gateway is refused at the handshake.
        let svid = configs.clone();
        let user_router = mediatore_api::with_readiness(
            mediatore_api::user_router(state.clone()),
            Arc::new(move || {
                svid.readiness(std::time::SystemTime::now())
                    .map_err(|e| e.to_string())
            }),
        );
        let u = axum::serve(user, user_router)
            .with_graceful_shutdown(close_follows_at_shutdown(state.clone()));
        // ADR-0100 decision 8, ADR-0103: the shared authorizer ID, while it is accepted, is
        // every gateway still on it, so it is held to the larger per-peer cap of connections.
        // A gateway's own authorizer ID is one host, held to the common cap.
        let wide_naming = state.naming.clone();
        let wide: mediatore_tls::WidePeers =
            Arc::new(move |id: &str| wide_naming.is_shared_gateway_authorizer(id));
        let s = mediatore_tls::serve_with_wide_peers(
            sandbox,
            configs,
            sandbox_router,
            shutdown(),
            wide,
        );
        // One cache: the reflector fills it on this replica, the watcher reads it when it
        // creates a record (ADR-0026 decision 6). Empty, and never filled, without a
        // `policy` section.
        let bundles = reflector.as_ref().map(|r| r.cache());
        let policy_client = client.clone();
        let audience_client = client.clone();
        // The reflectors run as their own tasks, not inside the join below with the accept
        // loops: verifying a delivery never holds up accepting a connection.
        let p = own_task(policy_reflector(policy_client, reflector));
        let aud = own_task(run_audience_definitions(audience_client, audiences));
        let team = own_task(team_watch(client.clone(), teams.clone()));
        let index_client = client.clone();
        let ni = async {
            match node_index {
                Some(index) => mediatore_claims::nodeindex::run(index_client, index)
                    .await
                    .map_err(std::io::Error::other),
                None => std::future::pending().await,
            }
        };
        let subjects_client = client.clone();
        let si = async {
            match subject_index {
                Some(index) => mediatore_claims::subjectindex::run(subjects_client, index)
                    .await
                    .map_err(std::io::Error::other),
                None => std::future::pending().await,
            }
        };
        let machines_client = client.clone();
        let w = async {
            claim_watcher(&cfg, client, &state, bundles, lease, teams)
                .await
                .map_err(std::io::Error::other)
        };
        let cache = machine_cache(machines_client, state.tripwires.machines.clone());
        Box::pin(until_drained(async {
            tokio::try_join!(u, s, w, p, aud, cache, ni, si, team)
        }))
        .await?;
        // The last batches, sent before the process ends (ADR-0086); a no-op when disabled.
        tokio::task::spawn_blocking(move || telemetry.shutdown()).await?;
    } else {
        // No cluster to watch (ADR-0078 decision 1): the cache lists nothing at once, so only the
        // declared segment hosts are named.
        state.tripwires.machines.replace_machines(&[]);
        state.tripwires.machines.replace_claims(&[]);
        if cfg.policy.is_some() {
            tracing::warn!("policy configured but no cluster client (dev_mode): no bundle is read");
        }
        let u = axum::serve(user, mediatore_api::user_router(state.clone()))
            .with_graceful_shutdown(close_follows_at_shutdown(state.clone()));
        let s = axum::serve(sandbox, sandbox_router).with_graceful_shutdown(shutdown());
        until_drained(async { tokio::try_join!(u, s) }).await?;
    }
    Ok(())
}

/// Run `work` as a task of its own and wait for it, its error (or its panic) as an I/O error
/// for the join it is part of.
async fn own_task(
    work: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
) -> std::io::Result<()> {
    tokio::spawn(work)
        .await
        .map_err(std::io::Error::other)?
        .map_err(std::io::Error::other)
}

/// What the broker serves a policy's direct egress from (ADR-0030): the reflector's cache
/// and the `policy.egress` switch. `None` without a reflector, so under `dev_mode`, where
/// no bundle is read, nothing is served from one.
fn policy_egress(
    cfg: &Config,
    reflector: Option<&BundleReflector>,
    teams: Option<&Arc<LiveTeams>>,
) -> Option<mediatore_api::PolicyEgress> {
    let (reflector, policy) = reflector.zip(cfg.policy.as_ref())?;
    // Named at start so an operator reads the mode off the log (the homelab rollout of
    // 2026-11-08 had to infer it from the start succeeding).
    tracing::info!(mode = %policy.egress, namespaces = ?policy.namespaces, "policy.egress: a bundle's direct egress is served under enforce, logged under shadow (ADR-0030)");
    tracing::info!(mode = %policy.audiences, "policy.audiences: a claim must be under a verified bundle that grants what it asks for under enforce, each refusal logged under shadow (ADR-0053)");
    tracing::info!(mode = %policy.follow, enforced = policy.follow == mediatore_claims::policy::EgressMode::Enforce && policy.audiences == mediatore_claims::policy::EgressMode::Enforce, "policy.follow: a running claim follows a newer bundle only while it is still inside it, refused under enforce, recorded under shadow (ADR-0061)");
    tracing::info!(mode = %policy.eligibility, "policy.eligibility: whether a claim's requester holds one of the groups of the policy's signed v4 bundle, recorded under shadow and acted on nowhere; enforce is not built (ADR-0066)");
    Some(mediatore_api::PolicyEgress {
        bundles: reflector.cache(),
        mode: policy.egress,
        audiences: policy.audiences,
        follow: policy.follow,
        eligibility: policy.eligibility,
        // Which policy namespaces a record's namespace draws from (ADR-0054): the same
        // mapping the watcher resolves with, checked again when a bundle is served.
        sources: policy_sources(cfg, teams),
    })
}

/// The teams as objects (ADR-0121), under `sandboxes.source: objects`; `None` when this file
/// defines them. The broker's home and its store are never a team's.
fn live_teams(cfg: &Config, client: Option<&kube::Client>) -> Option<Arc<LiveTeams>> {
    let client = client.filter(|_| cfg.teams_are_objects())?;
    let reserved =
        std::iter::once(client.default_namespace().to_owned()).chain(cfg.store.namespace.clone());
    Some(Arc::new(LiveTeams::new(cfg.issuer_urls(), reserved)))
}

/// Where each namespace draws its policies from: its team's object, or `policy.sources`.
fn policy_sources(
    cfg: &Config,
    teams: Option<&Arc<LiveTeams>>,
) -> mediatore_claims::policy::PolicySources {
    teams.map_or_else(
        || cfg.policy_sources(),
        |t| mediatore_claims::policy::PolicySources::live(t.clone()),
    )
}

/// The watch on the teams, on every replica, until shutdown; nothing to do without them. A
/// watch that ends is an error, so the pod restarts with the cause in its log.
async fn team_watch(client: kube::Client, teams: Option<Arc<LiveTeams>>) -> anyhow::Result<()> {
    let Some(teams) = teams else {
        return Ok(());
    };
    tokio::select! {
        r = mediatore_claims::teams::run(client, teams) => r,
        () = shutdown() => Ok(()),
    }
}

/// Each team's `Ready` condition, written by the leader; pending forever without teams.
async fn team_report(
    client: kube::Client,
    teams: Option<Arc<LiveTeams>>,
    readers: mediatore_claims::teams::Readers,
) {
    match teams {
        Some(teams) => mediatore_claims::teams::report(client, teams, readers).await,
        None => std::future::pending().await,
    }
}

/// notaio's bundle reflector (ADR-0026 decision 3) over the configured keys and namespaces;
/// `None` without a `policy` section.
fn bundle_reflector(
    cfg: &Config,
    store: &Arc<dyn ClaimStore>,
    has_cluster: bool,
    teams: Option<&Arc<LiveTeams>>,
) -> anyhow::Result<Option<Arc<BundleReflector>>> {
    let Some(policy) = cfg.policy.as_ref().filter(|_| has_cluster) else {
        return Ok(None);
    };
    let trust = mediatore_policy::trust(&policy.trusted_keys, policy.signatures)?;
    tracing::info!(
        keys = ?policy
            .trusted_keys
            .iter()
            .map(|k| format!("{} ({})", k.id, k.algorithm.as_str()))
            .collect::<Vec<_>>(),
        signatures = ?trust.signatures,
        "policy.trusted_keys (ADR-0026, ADR-0085)"
    );
    Ok(Some(Arc::new(
        BundleReflector::new(store.clone(), trust, policy.namespaces.clone())
            .with_teams(teams.cloned()),
    )))
}

/// What ADR-0055 runs beside the file: the reflector that fills the audience catalog and the
/// cache its audiences' credentials are read into, with the readers.
struct AudienceDefinitions {
    reflector: Arc<AudienceReflector>,
    credentials: Arc<CredentialCache>,
    reader: Arc<Readers>,
}

/// The audience reflector and the credential reads (ADR-0055 decisions 1 and 5). Under `shadow`
/// notaio's audience bundles are read beside the file, each comparison logged, each credential
/// read and the outcome logged; the file still serves. Under `bundles` the same catalog and
/// credentials serve (the caller hands them to the API and the watcher). `None` under `config`,
/// and without a cluster. With `openbao` configured the login happens here, so a wrong URL, CA or
/// role stops the start.
async fn audience_definitions(
    cfg: &Config,
    store: &Arc<dyn ClaimStore>,
    client: Option<&kube::Client>,
    teams: Option<&Arc<LiveTeams>>,
) -> anyhow::Result<Option<AudienceDefinitions>> {
    let mode = cfg.audience_mode();
    let (Some(policy), Some(client)) = (cfg.policy.as_ref(), client) else {
        return Ok(None);
    };
    let Some(defs) = policy.audience_definitions.as_ref() else {
        return Ok(None);
    };
    let namespaces = cfg.audience_namespaces();
    tracing::info!(
        mode = %mode,
        platform_namespace = %defs.platform_namespace,
        namespaces = ?namespaces,
        "policy.audience_definitions (ADR-0055)"
    );
    if mode == config::AudienceMode::Config {
        return Ok(None);
    }
    let trust = mediatore_policy::trust(&policy.trusted_keys, policy.signatures)?;
    if defs.team_internal_endpoints {
        tracing::warn!(
            "policy.audience_definitions.team_internal_endpoints: a team audience may name a cluster-internal host"
        );
    }
    let reflector = AudienceReflector::new(
        store.clone(),
        trust,
        defs.platform_namespace.clone(),
        namespaces,
    )
    .with_teams(teams.cloned())
    .with_team_internal_endpoints(defs.team_internal_endpoints);
    let reflector = if mode == config::AudienceMode::Shadow {
        reflector.with_shadow(file_shapes(cfg)?)
    } else {
        reflector
    };
    let openbao: Option<Box<dyn CredentialReader>> = match &defs.openbao {
        Some(o) => Some(Box::new(
            mediatore_claims::credential::OpenBaoKv::connect(o).await?,
        )),
        None => None,
    };
    let refresh = jiff::SignedDuration::from_secs(
        i64::try_from(defs.credential_refresh_secs)
            .map_err(|_| anyhow::anyhow!("credential_refresh_secs is too large"))?,
    );
    Ok(Some(AudienceDefinitions {
        reflector: Arc::new(reflector),
        credentials: Arc::new(CredentialCache::new(refresh)),
        reader: Arc::new(Readers {
            kube: Some(Box::new(mediatore_claims::credential::KubeSecrets::new(
                client.clone(),
            ))),
            openbao,
            cas: Some(Box::new(mediatore_claims::credential::KubeConfigMaps::new(
                client.clone(),
            ))),
        }),
    }))
}

/// What the API holds for tripwires: the configuration's, with the deployment's trap catalogue from
/// notaio's bundle once the store exists (ADR-0080).
async fn tripwires(
    cfg: &Config,
    store: &Arc<dyn ClaimStore>,
    client: Option<&kube::Client>,
    teams: Option<&Arc<LiveTeams>>,
) -> anyhow::Result<mediatore_api::tripwires::Tripwires> {
    let mut wired = cfg.tripwires()?;
    if let Some(teams) = teams {
        let cache = Arc::into_inner(wired.machines)
            .ok_or_else(|| anyhow::anyhow!("the machine cache is already shared"))?;
        wired.machines = Arc::new(cache.with_teams(Some(teams.clone())));
    }
    if let Some(catalogue) = trap_catalogue_bundle(cfg, store, client).await? {
        wired.catalogue = Some(catalogue);
    }
    Ok(wired)
}

/// ADR-0080 decisions 2 and 3: under `tripwires.catalogue.source: bundle`, notaio's signed
/// `SandboxTrapCatalogue` read from the Secret `<name>-traps` in notaio's namespace, verified
/// under `policy.trusted_keys`, its floor `traps/<name>` moved in the store, and only then served.
/// Any refusal stops the start; the reason names the Secret, never an entry. `None` without the
/// bundle source.
async fn trap_catalogue_bundle(
    cfg: &Config,
    store: &Arc<dyn ClaimStore>,
    client: Option<&kube::Client>,
) -> anyhow::Result<Option<Arc<mediatore_api::trapslice::DeploymentCatalogue>>> {
    use mediatore_api::trapslice::{BundleSource, DeploymentCatalogue};
    let Some((namespace, name, key, trust)) = cfg.trap_catalogue_bundle()? else {
        return Ok(None);
    };
    let Some(client) = client else {
        anyhow::bail!(
            "tripwires.catalogue.source: bundle reads notaio's Secret through the Kubernetes API, and this broker has no cluster client (dev_mode): use source: file (ADR-0080 decision 2)"
        );
    };
    let secret = format!("{name}{}", mediatore_policy::TRAP_CATALOGUE_OBJECT_SUFFIX);
    let fetch = mediatore_claims::credential::secret_key_reader(
        client.clone(),
        &namespace,
        &secret,
        mediatore_policy::TRAP_CATALOGUE_KEY,
    );
    let source = BundleSource {
        namespace,
        name,
        trust,
        store: store.clone(),
        fetch,
    };
    let catalogue = DeploymentCatalogue::from_bundle(source, key, jiff::Timestamp::now())
        .await
        .map_err(|why| {
            anyhow::anyhow!("tripwires.catalogue: {why} (ADR-0080 decisions 2 and 3)")
        })?;
    let s = catalogue.summary();
    tracing::info!(
        source = "bundle",
        signed = true,
        version = ?s.version,
        digest = %s.digest,
        ports = s.ports,
        host_stems = s.host_stems,
        host_suffixes = s.host_suffixes,
        variables = s.variables,
        "the deployment's trap catalogue is read by the broker alone: each claim is handed a slice of it in GET /v1/me, never the whole (tripwires.catalogue, ADR-0080)"
    );
    if cfg.traps_mode() == mediatore_proto::trip::TrapsMode::Off {
        tracing::warn!(
            "tripwires.catalogue is set but policy.traps is off: no guest is handed a slice until traps are armed (ADR-0080)"
        );
    }
    Ok(Some(Arc::new(catalogue)))
}

/// ADR-0055 decision 8: under `bundles` the catalog and its credentials serve, in the API and the
/// watcher; under `config` and `shadow` they do not.
fn serving_catalog(
    cfg: &Config,
    audiences: Option<&AudienceDefinitions>,
) -> Option<mediatore_api::AudienceCatalogSource> {
    audiences
        .filter(|_| cfg.audience_mode() == config::AudienceMode::Bundles)
        .map(|a| mediatore_api::AudienceCatalogSource {
            live: a.reflector.live(),
            credentials: a.credentials.clone(),
            sessionless: cfg.bundle_sessionless(),
        })
}

/// The audience reflector and the credential refresh on every replica, until shutdown; nothing
/// without them. A watch that ends is an error, so the pod restarts with the cause in its log.
async fn run_audience_definitions(
    client: kube::Client,
    audiences: Option<AudienceDefinitions>,
) -> anyhow::Result<()> {
    let Some(a) = audiences else {
        return Ok(());
    };
    let live = a.reflector.live();
    tokio::select! {
        r = mediatore_claims::audience::run(client, a.reflector) => r,
        r = mediatore_claims::credential::run(live, a.credentials, a.reader) => r,
        () = shutdown() => Ok(()),
    }
}

/// The reflector on every replica, outside the Lease: each replica needs the cache it will
/// compare with (decision 4). Until shutdown; nothing to do without a reflector. A watch
/// that ends is an error, so the pod restarts with the cause in its log instead of
/// comparing against a cache going stale.
async fn policy_reflector(
    client: kube::Client,
    reflector: Option<Arc<BundleReflector>>,
) -> anyhow::Result<()> {
    let Some(reflector) = reflector else {
        return Ok(());
    };
    tokio::select! {
        r = mediatore_claims::policy::run(client, reflector) => r,
        () = shutdown() => Ok(()),
    }
}

/// The machine cache's watches (ADR-0078 decision 1) on every replica, outside the Lease: the
/// routes of every replica name a probe's source from it. Until shutdown. A watch that ends is
/// an error, so the pod restarts with the cause in its log.
async fn machine_cache(
    client: kube::Client,
    cache: Arc<mediatore_claims::machines::MachineCache>,
) -> std::io::Result<()> {
    tokio::select! {
        r = mediatore_claims::machines::run(client, cache) => r.map_err(std::io::Error::other),
        () = shutdown() => Ok(()),
    }
}

/// The claim watcher on the replica holding the Lease (ADR-0011), until shutdown, reading
/// the reflector's `bundles` when it creates a record.
async fn claim_watcher(
    cfg: &Config,
    client: kube::Client,
    state: &Arc<AppState>,
    bundles: Option<Arc<BundleCache>>,
    observed: Arc<LeaseObserved>,
    teams: Option<Arc<LiveTeams>>,
) -> anyhow::Result<()> {
    let reconciler = Reconciler {
        store: state.store.clone(),
        spire: state.spire.clone(),
        naming: state.naming.clone(),
    };
    let mut watcher = Watcher::new(
        reconciler,
        Arc::new(KubeClaimsApi::new(client.clone())),
        WatcherConfig {
            resync: std::time::Duration::from_secs(cfg.watcher.resync_secs),
            resolve_timeout: std::time::Duration::from_secs(cfg.watcher.resolve_timeout_secs),
            node_grace: std::time::Duration::from_secs(cfg.store.node_grace_secs),
            audiences: cfg
                .audiences
                .iter()
                .map(|a| Audience {
                    name: a.name.clone(),
                    max_ttl: a.max_ttl,
                    egress: a.egress.clone(),
                    rules: a.rules.clone(),
                })
                .collect(),
            scopes: audience_scopes(cfg),
            issuers: cfg.issuer_urls(),
            // ADR-0072 decision 4: what a sandbox created by hand may name, resolved.
            declarative_issuers: cfg.declarative_issuers(),
            max_ttl_seconds: cfg.sandboxes.max_ttl_seconds,
            registry_audiences: cfg.granted_registries(),
            placed_registries: cfg.placed_registries(),
            retention: std::time::Duration::from_secs(cfg.store.retention_secs),
            logs_enabled: cfg.logs.enabled,
            logs_retention: cfg.log_retention(),
            egress_mode: cfg.policy.as_ref().map(|p| p.egress).unwrap_or_default(),
            audiences_mode: cfg.policy.as_ref().map(|p| p.audiences).unwrap_or_default(),
            // ADR-0066 in shadow: a hand-created sandbox recorded as not judged.
            eligibility_mode: cfg
                .policy
                .as_ref()
                .map(|p| p.eligibility)
                .unwrap_or_default(),
            policy_sources: policy_sources(cfg, teams.as_ref()),
            delegated_audiences: cfg
                .audiences
                .iter()
                .filter(|a| a.via == mediatore_entra::Backend::Delegated)
                .map(|a| a.name.clone())
                .collect(),
            // ADR-0055: under `bundles`, the catalog the API reads, answering for the watcher too.
            catalog: state.audience_catalog.as_ref().map(|c| c.live.clone()),
            // ADR-0049 decisions 9 and 10: which pools attest with x509pop, and where a
            // shared Provider lives.
            x509pop_pools: cfg.watcher.x509pop_pool_set(),
            teams: teams.clone(),
            provider_namespace: cfg.watcher.provider_namespace.clone(),
            // ADR-0079: how long a VM that contained its own trip is held, and how many at once.
            quarantine: cfg.tripwires.quarantine.watcher(),
            // ADR-0100: what one subject may hold, and how long a claim may wait for a VM.
            subject_caps: mediatore_claims::limits::SubjectCaps {
                teams: teams.clone(),
                ..cfg.sandboxes.subject_caps()
            },
            pending: mediatore_claims::limits::PendingTimeouts {
                teams: teams.clone(),
                ..cfg.sandboxes.pending_timeouts()
            },
            // ADR-0102 decision 2: with gateways, a hold waits for one to confirm the cut.
            require_gateway_cut: !cfg.gateways.is_empty(),
            ..WatcherConfig::default()
        },
    );
    let readers = mediatore_claims::teams::Readers {
        bundles: bundles.clone(),
        audiences: state.audience_catalog.as_ref().map(|c| c.live.clone()),
    };
    if let Some(bundles) = bundles {
        watcher = watcher.with_bundles(bundles);
    }
    let watcher = Arc::new(watcher);
    if !cfg.watcher.x509pop_pools.is_empty() {
        tracing::info!(
            pools = ?cfg.watcher.x509pop_pools,
            provider_namespace = cfg.watcher.provider_namespace.as_deref().unwrap_or("(none)"),
            "watcher: these pools' machines attest with x509pop, never with a TPM (ADR-0049)"
        );
    }
    let lease = LeaseConfig {
        namespace: client.default_namespace().to_owned(),
        name: "mediatore-watcher".into(),
        // The pod name in a Deployment; anything unique will do elsewhere.
        holder: std::env::var("HOSTNAME").unwrap_or_else(|_| uuid::Uuid::new_v4().to_string()),
        duration: std::time::Duration::from_secs(cfg.watcher.lease_duration_secs),
    };
    let work_client = client.clone();
    let leader = mediatore_claims::lease::run_as_leader(client, lease, observed, move || {
        let work = mediatore_claims::watch::run(work_client.clone(), watcher.clone());
        let report = team_report(work_client.clone(), teams.clone(), readers.clone());
        async move {
            tokio::select! {
                r = work => r,
                () = report => Ok(()),
            }
        }
    });
    tokio::select! {
        r = leader => r,
        () = shutdown() => Ok(()),
    }
}

/// How long the broker waits for its own SVID at start. Longer than a VM-side role's: the
/// agent beside it in the pod may still be attesting; and bounded, so a pod with no
/// Workload API restarts with the cause in its log instead of hanging as Running.
const BROKER_WORKLOAD_API_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// The broker's own SVID from the Workload API, and the sandbox listener's rotating TLS
/// config over it (ADR-0007 decisions 1 and 2). Fails closed: no socket, no SVID, or an
/// SVID that is not `spiffe://<td>/mediatore` (a wrong `ClusterSPIFFEID`) and the process
/// does not start. The listener admits nodes, claims and the gateways' authorizer, and never
/// the gateways' listener identity (ADR-0053 decisions 3 and 7). A handshake it refuses under a valid SVID of the trust domain is
/// counted on the state's fold as `identity_shape` (ADR-0070 decision 3).
async fn broker_identity(
    workload_api_socket: &str,
    state: &AppState,
    early: Option<Arc<dyn MaterialSource>>,
) -> anyhow::Result<Arc<mediatore_tls::TlsConfigs>> {
    let naming = &state.naming;
    let source = match early {
        Some(source) => source,
        None => broker_source(workload_api_socket, &state.naming).await?,
    };
    let configs = mediatore_tls::TlsConfigs::spawn(
        source,
        mediatore_api::sandbox_authorizer_classified(
            naming.clone(),
            mediatore_api::GatewaySwitches {
                shared: state.accept_shared_gateway_authorizer,
            },
            state.tripwires.fold.clone(),
        ),
    )?;
    Ok(configs)
}

/// The broker's SVID from the Workload API, refused unless it is `spiffe://<td>/mediatore`.
async fn broker_source(
    workload_api_socket: &str,
    naming: &Naming,
) -> anyhow::Result<Arc<dyn MaterialSource>> {
    let source =
        mediatore_tls::WorkloadApiSource::connect(workload_api_socket, BROKER_WORKLOAD_API_WAIT)
            .await?;
    let own = source.current()?;
    anyhow::ensure!(
        own.spiffe_id.to_string() == naming.broker_id(),
        "the Workload API issued {} but the broker identity is {}: check the ClusterSPIFFEID",
        own.spiffe_id,
        naming.broker_id()
    );
    tracing::info!(spiffe_id = %own.spiffe_id, "broker identity from the Workload API");
    Ok(Arc::new(source))
}

/// Telemetry export (ADR-0086): disabled without a `telemetry` section, and then nothing is
/// fetched or started. With one (never under `dev_mode`, which `Config::parse` refuses), the
/// broker's SVID is fetched, the exporter started on it, and the allowlist layer's tracer
/// installed; the SVID source is handed back for the sandbox listener, so the broker holds one.
async fn telemetry(
    cfg: &Config,
    slot: &mediatore_telemetry::LayerSlot,
) -> anyhow::Result<(mediatore_api::Telemetry, Option<Arc<dyn MaterialSource>>)> {
    let Some(settings) = cfg.telemetry_settings()? else {
        return Ok((mediatore_api::Telemetry::disabled(), None));
    };
    let spire = cfg
        .spire
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("telemetry needs the broker's SVID (`spire`)"))?;
    let naming = Naming {
        trust_domain: cfg.trust_domain.clone(),
    };
    let source = broker_source(&spire.workload_api_socket, &naming).await?;
    let telemetry = mediatore_telemetry::Telemetry::start(&settings, &source)?;
    slot.install(&telemetry);
    tracing::info!(
        endpoint = %settings.endpoint,
        collector = %settings.collector,
        sampling_ratio = settings.sampling_ratio,
        include_subject = settings.include_subject,
        "telemetry: exporting traces and metrics over OTLP/HTTP on the broker's SVID (ADR-0086)"
    );
    Ok((telemetry, Some(source)))
}

/// How often the weakening switches are said again while the broker runs (ADR-0100 decision 7).
const WEAKENED_REPEAT: std::time::Duration = std::time::Duration::from_secs(3600);

/// Say `weakened` again every [`WEAKENED_REPEAT`], so a log kept for less than the broker's
/// uptime still holds the posture it runs under. Nothing when nothing is weakened.
fn repeat_weakened(weakened: Vec<config::Weakening>) {
    if weakened.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut every = tokio::time::interval(WEAKENED_REPEAT);
        // The first tick is now, and the start has just said them.
        every.tick().await;
        loop {
            every.tick().await;
            config::log_weakened(&weakened);
        }
    });
}

/// What [`store`] returns: the store, and the node index it reads through when it has one.
type StoreAndIndex = (Arc<dyn ClaimStore>, Option<Arc<NodeIndex>>);

/// The claim store: the Kubernetes API with a cluster client (ADR-0034: the `AgentSandbox`
/// the record, wherever the sandbox lives; the Secrets, `SandboxNode`, `PolicyFloor` and
/// `SubjectBlock` in `store.namespace`, ADR-0096); in memory under `dev_mode`, where there is
/// no cluster and nothing survives a restart.
///
/// With a cluster, also the node index the store finds a node's sandboxes through (ADR-0100
/// decision 1), for the caller to run beside the listeners.
fn store(
    cfg: &Config,
    client: Option<&kube::Client>,
    sealer: Option<Arc<dyn Sealer>>,
) -> anyhow::Result<StoreAndIndex> {
    if let Some(client) = client {
        let home = client.default_namespace().to_owned();
        let index = Arc::new(NodeIndex::new());
        // `store.namespace` (ADR-0096): the store's objects in a namespace of their own, so
        // the Secret grant that follows them covers none of the keys mounted at home.
        // `Config::parse` refuses a config without it outside `dev_mode`; never the home by
        // default.
        let namespace = cfg.store.namespace.clone().ok_or_else(|| {
            anyhow::anyhow!("store.namespace is required with a cluster client (ADR-0096)")
        })?;
        let mut store = KubeStore::new(client.clone())
            .with_node_index(index.clone())
            .in_namespace(namespace);
        // A workload's stored output is sealed per batch with the same sealer as the sessions
        // (ADR-0052); without one the store refuses to keep any.
        if let Some(sealer) = sealer {
            store = store.with_log_sealer(sealer);
        }
        tracing::info!(
            namespace = store.namespace(),
            home = %home,
            retention_secs = cfg.store.retention_secs,
            "store: the Kubernetes API (ADR-0034)"
        );
        warn_store_beside_keys(&home, store.namespace(), &cfg.mounted_secret_files());
        return Ok((Arc::new(store), Some(index)));
    }
    anyhow::ensure!(
        cfg.dev_mode,
        "no cluster client outside dev_mode: the store is the Kubernetes API (ADR-0034)"
    );
    tracing::warn!("store: in-memory (dev_mode); nothing survives a restart");
    Ok((MemoryStore::shared(), None))
}

/// One value per audience, by name.
/// The audiences served by Entra On-Behalf-Of (ADR-0016).
fn obo_audiences(cfg: &Config) -> Vec<String> {
    cfg.audiences
        .iter()
        .filter(|a| a.via == Backend::EntraObo)
        .map(|a| a.name.clone())
        .collect()
}

/// ADR-0053: the rules of each scoped audience per namespace; an unscoped audience is absent.
fn audience_scopes(
    cfg: &Config,
) -> std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<String, Vec<mediatore_proto::EndpointRule>>,
> {
    cfg.audiences
        .iter()
        .filter_map(|a| a.scoped_rules().map(|m| (a.name.clone(), m)))
        .collect()
}

fn per_audience<T>(
    cfg: &Config,
    f: impl Fn(&config::AudienceConfig) -> T,
) -> std::collections::BTreeMap<String, T> {
    cfg.audiences
        .iter()
        .map(|a| (a.name.clone(), f(a)))
        .collect()
}

/// The audiences declared `via: secret` (ADR-0032 decision 1): each credential read once
/// from its mounted Secret, one trailing newline trimmed; a missing or empty file refuses
/// the start. The value is never logged; the audience, the header and the path are.
fn audience_secrets(
    cfg: &Config,
) -> anyhow::Result<std::collections::BTreeMap<String, mediatore_api::AudienceSecret>> {
    let mut out = std::collections::BTreeMap::new();
    for a in cfg.audiences.iter().filter(|a| a.via == Backend::Secret) {
        let Some(path) = a.secret_file.as_ref() else {
            anyhow::bail!("audience {}: via: secret without secret_file", a.name);
        };
        let raw = std::fs::read_to_string(path).map_err(|e| {
            anyhow::anyhow!(
                "audience {}: reading secret_file {}: {e}",
                a.name,
                path.display()
            )
        })?;
        let value = raw.strip_suffix('\n').unwrap_or(&raw);
        anyhow::ensure!(
            !value.trim().is_empty(),
            "audience {}: secret_file {} is empty (ADR-0032 decision 1: fail closed)",
            a.name,
            path.display()
        );
        tracing::info!(audience = %a.name, header = %a.secret_header, file = %path.display(), "audience served from an operator-held credential (ADR-0032)");
        out.insert(
            a.name.clone(),
            mediatore_api::AudienceSecret {
                value: mediatore_proto::Secret(value.to_owned()),
                header: a.secret_header.clone(),
                extra_headers: a.secret_extra_headers.clone(),
                ttl: jiff::SignedDuration::from_secs(a.max_ttl),
                // Stated wherever an issuer is session-less (`Config::check_sessionless`); with
                // none it is never asked.
                sessionless: a.sessionless.unwrap_or(mediatore_api::Sessionless::Refuse),
            },
        );
    }
    Ok(out)
}

/// The audiences served from the caller's own credential (`via: delegated`, ADR-0035): the
/// header it goes in, what travels beside it, and how long a proxy keeps its copy.
fn delegated_audiences(
    cfg: &Config,
) -> std::collections::BTreeMap<String, mediatore_api::DelegatedAudience> {
    cfg.audiences
        .iter()
        .filter(|a| a.via == Backend::Delegated)
        .map(|a| {
            tracing::info!(audience = %a.name, header = %a.header, refresh = a.refresh.is_some(), "audience served from the caller's delegated credential (ADR-0035)");
            (
                a.name.clone(),
                mediatore_api::DelegatedAudience {
                    header: a.header.clone(),
                    extra_headers: a.extra_headers.clone(),
                    ttl: jiff::SignedDuration::from_secs(a.max_ttl),
                    basic: a.credential == config::Credential::Basic,
                },
            )
        })
        .collect()
}

/// The audiences declared `via: none` (ADR-0025 decision 8): a route without a credential,
/// and no token from `POST /v1/token`.
fn no_credential_audiences(cfg: &Config) -> std::collections::BTreeSet<String> {
    cfg.audiences
        .iter()
        .filter(|a| a.via == Backend::None)
        .map(|a| a.name.clone())
        .collect()
}

/// The file's audiences as the shadow comparison reads them (ADR-0055 decision 8), each pinned
/// to the SHA-256 of its `ca_file`'s exact bytes, compared with a bundle's signed `caSha256`
/// (ADR-0084 decision 7).
fn file_shapes(
    cfg: &Config,
) -> anyhow::Result<std::collections::BTreeMap<String, mediatore_claims::audience::Shape>> {
    let cas = audience_cas(cfg)?;
    Ok(cfg
        .audience_shapes()
        .into_iter()
        .map(|(name, shape)| {
            let ca = cas
                .get(&name)
                .map(|pem| mediatore_claims::credential::sha256_hex(pem.as_bytes()));
            (name, shape.with_ca(ca))
        })
        .collect())
}

/// The CA bundles the egress proxy trusts per audience (`audiences[].ca_file`, ADR-0025
/// amended): each file read at start and refused unless it builds a client config, so a
/// missing or empty file stops the broker rather than a claim.
fn audience_cas(cfg: &Config) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    for a in &cfg.audiences {
        if let Some(path) = &a.ca_file {
            let pem = std::fs::read(path).map_err(|e| {
                anyhow::anyhow!("audience {} ca_file {}: {e}", a.name, path.display())
            })?;
            mediatore_proto::tls::https_client_config_with_ca(&pem).map_err(|e| {
                anyhow::anyhow!("audience {} ca_file {}: {e}", a.name, path.display())
            })?;
            let pem = String::from_utf8(pem).map_err(|e| {
                anyhow::anyhow!(
                    "audience {} ca_file {}: not UTF-8 PEM: {e}",
                    a.name,
                    path.display()
                )
            })?;
            tracing::info!(audience = %a.name, ca_file = %path.display(), "audience pinned to a private CA for the egress proxy");
            out.insert(a.name.clone(), pem);
        }
    }
    Ok(out)
}

/// The upstream validator, with each issuer that names a `ca_file` pinned to that CA. The
/// file is read now so a missing or empty one fails the start, not the first login.
async fn validator(cfg: &Config) -> anyhow::Result<Validator> {
    let mut v = Validator::new(cfg.issuers.clone());
    for issuer in &cfg.issuers {
        if let Some(path) = &issuer.ca_file {
            let pem = std::fs::read(path).map_err(|e| {
                anyhow::anyhow!("issuer {} ca_file {}: {e}", issuer.url, path.display())
            })?;
            v = v.with_issuer_ca(&issuer.url, &pem)?;
            tracing::info!(issuer = %issuer.url, ca_file = %path.display(), "issuer pinned to a private CA");
        }
        // ADR-0017: the secret an issuer's token endpoint wants from the public client
        // (Google), read now.
        if let Some(path) = issuer
            .session
            .as_ref()
            .and_then(|s| s.client_secret_file.as_ref())
        {
            let secret = std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!(
                    "issuer {} client_secret_file {}: {e}",
                    issuer.url,
                    path.display()
                )
            })?;
            v = v.with_session_secret(
                &issuer.url,
                mediatore_proto::Secret(secret.trim().to_owned()),
            );
            tracing::info!(issuer = %issuer.url, "session: the client secret is sent on refreshes");
        }
        // ADR-0016 decision 4: the credential is read and exercised now, so a key that is
        // not the certificate's, a wrong transit role or key or an unreadable token file
        // fails the start, not the first claim.
        if let Some(entra) = &issuer.entra {
            let assertion = ClientAssertion::build(entra)
                .await
                .map_err(|e| anyhow::anyhow!("issuer {}: {e}", issuer.url))?;
            tracing::info!(issuer = %issuer.url, client_id = %issuer.client_id, credential = ?assertion, "entra: client assertion ready");
            v = v.with_client_assertion(&issuer.url, assertion);
        }
    }
    Ok(v)
}

/// The refresh-material sealer (ADR-0012 decision 3): the local key file, or `OpenBao`
/// transit (ADR-0015). Either is read and probed now, so a bad Secret, role, policy or
/// key fails the start, not the first claim. `Config::parse` guarantees exactly one is set.
/// The STS when one is configured (ADR-0003): no token outlives the longest `max_ttl`,
/// each audience is held to its own, and `sub` is qualified by issuer (ADR-0071).
fn sts(cfg: &Config) -> anyhow::Result<Option<Sts>> {
    let Some(s) = &cfg.sts else {
        return Ok(None);
    };
    let pem = std::fs::read(&s.signing_key_file)?;
    let max = cfg.audiences.iter().map(|a| a.max_ttl).max().unwrap_or(900);
    let sts = Sts::new(
        &s.issuer,
        &s.kid,
        &pem,
        jiff::SignedDuration::from_secs(max),
    )?;
    // ADR-0071: `sub` carries each issuer's `subject_prefix`. The set `Config::parse` accepted
    // is checked again here, so an STS is never built over issuers that could share a `sub`.
    let sts = sts.with_subject_prefixes(cfg.subject_prefixes()?);
    // A rotation: the keys signed with before stay published until their tokens expire.
    let sts = match &s.previous_jwks_file {
        Some(path) => {
            let sts = sts.with_previous_keys(&std::fs::read(path)?)?;
            tracing::info!(published = ?sts.jwks()["keys"].as_array().map(|k| k.iter().map(|k| k["kid"].clone()).collect::<Vec<_>>()), "sts: previous keys published beside the current one, never signed with");
            sts
        }
        None => sts,
    };
    Ok(Some(cfg.audiences.iter().fold(sts, |sts, a| {
        sts.with_audience_max_ttl(&a.name, jiff::SignedDuration::from_secs(a.max_ttl))
    })))
}

async fn sealer(cfg: &Config) -> anyhow::Result<Option<Arc<dyn Sealer>>> {
    let Some(sealing) = &cfg.store.sealing else {
        tracing::info!("sealing: no key configured; refresh material cannot be persisted");
        return Ok(None);
    };
    if let Some(transit) = &sealing.transit {
        let sealer = TransitSealer::connect(transit).await?;
        tracing::info!(
            key_id = sealer.key_id(),
            url = %transit.url,
            role = %transit.role,
            "sealing: OpenBao transit probed; the key stays there"
        );
        return Ok(Some(Arc::new(sealer)));
    }
    let Some(key_file) = &sealing.key_file else {
        anyhow::bail!("store.sealing needs key_file or transit");
    };
    let previous = sealing
        .previous_key_files
        .iter()
        .map(|p| LocalKeySealer::from_file(p))
        .collect::<Result<Vec<_>, _>>()?;
    let sealer = LocalKeySealer::from_file(key_file)?.with_previous(previous)?;
    tracing::info!(
        key_id = sealer.key_id(),
        previous = ?sealer.previous_key_ids(),
        "sealing: local key loaded; the previous keys open what they sealed and seal nothing"
    );
    Ok(Some(Arc::new(sealer)))
}

/// The Kubernetes client outside `dev_mode`: the cluster `spire.entries.kubeconfig` names,
/// in-cluster when unset. `None` under `dev_mode`, which needs no cluster. Its default
/// namespace is the broker's home, checked here ([`check_home_namespace`]).
async fn kube_client(cfg: &Config) -> anyhow::Result<Option<kube::Client>> {
    let Some(spire) = (!cfg.dev_mode).then_some(cfg.spire.as_ref()).flatten() else {
        return Ok(None);
    };
    let client = match &spire.entries.kubeconfig {
        Some(path) => {
            let kc = kube::config::Kubeconfig::read_from(path)?;
            let opts = kube::config::KubeConfigOptions::default();
            kube::Client::try_from(kube::Config::from_custom_kubeconfig(kc, &opts).await?)?
        }
        None => kube::Client::try_default().await?,
    };
    // Before anything is read or served: the home is the pod's own namespace (ADR-0056).
    check_home_namespace(client.default_namespace(), &cfg.namespaces())?;
    Ok(Some(client))
}

/// In `dev_mode` entries live in memory; otherwise they are `ClusterStaticEntry` resources
/// through `client` (ADR-0006).
fn entry_manager(
    cfg: &Config,
    naming: Naming,
    client: Option<&kube::Client>,
) -> Arc<dyn EntryManager> {
    let (Some(spire), Some(client)) = (
        (!cfg.dev_mode).then_some(cfg.spire.as_ref()).flatten(),
        client,
    ) else {
        return Arc::new(MemoryEntries::in_trust_domain(&naming.trust_domain));
    };
    tracing::info!(
        class_name = %spire.entries.class_name,
        workload_api_socket = %spire.workload_api_socket,
        "entries: ClusterStaticEntry via the Kubernetes API"
    );
    Arc::new(KubeEntryManager::new(
        client.clone(),
        naming,
        (&spire.entries)
            .try_into()
            .expect("the config checked spire.entries.claim_svid_ttl at parse"),
    ))
}

/// The entry manager, once it has proven that the entries admission policy binds the
/// identity it declares under (ADR-0056 decision 5). Called before anything is served and
/// before the watcher asks for the Lease, so a broker the policy does not bind never binds
/// a claim.
async fn proven_entries(
    cfg: &Config,
    naming: Naming,
    client: Option<&kube::Client>,
) -> anyhow::Result<Arc<dyn EntryManager>> {
    // Behind the gate: a later self-check that fails (the watcher repeats it at each resync)
    // stops this manager declaring, for the watcher and the API alike, until one passes.
    let spire: Arc<dyn EntryManager> = Arc::new(mediatore_spire::Gated::new(entry_manager(
        cfg, naming, client,
    )));
    prove_entries_admission(spire.as_ref()).await?;
    if cfg.dev_mode {
        tracing::warn!("dev_mode: peer identity from header, in-memory entries, no mTLS");
    }
    Ok(spire)
}

/// The broker's home namespace is the pod's own, never configuration (ADR-0056 decision 6):
/// the store's Secrets, `SandboxNode`s and `PolicyFloor`s and the watcher's Lease are read
/// and written there. Outside `dev_mode`, two things are checked before anything is served.
/// `default` is refused: it is what a client outside a pod falls back to when its
/// kubeconfig names no namespace, and a broker that kept its keys' neighbours there would
/// be reading Secrets its `Role` was never meant for. A claimable namespace equal to the
/// home is warned about, one line each, and not refused (open question 6): sandboxes there
/// put tenants' objects back beside the broker's keys.
///
/// # Errors
/// When the home namespace is `default`.
fn check_home_namespace(home: &str, claimable: &Namespaces) -> anyhow::Result<()> {
    anyhow::ensure!(
        home != "default",
        "the broker does not start: its home namespace is `default` (ADR-0056 decision 6). The home is the namespace of the broker's own ServiceAccount, where the session Secrets, the store's resources and the watcher's Lease live; `default` is what a client outside a pod falls back to. Run the broker in its own namespace (deploy/base: mediatore-system), or, outside a cluster, name that namespace in the context of the kubeconfig `spire.entries.kubeconfig` points at"
    );
    for namespace in claimable_at_home(home, claimable) {
        tracing::warn!(
            %namespace,
            "a claimable namespace is the broker's home: sandboxes there put tenants' objects beside the broker's keys and session Secrets; move the pool and its sandboxes to a namespace of their own (ADR-0056 decision 6)"
        );
    }
    Ok(())
}

/// ADR-0096: when the store's namespace is the broker's home and the configuration mounts a
/// Secret there (a pod mounts only Secrets of its own namespace), the store's Role, which
/// cannot be bounded by name, also reaches those keys through the API. This release warns, once
/// per start, naming the configuration keys (never a file's content); the next one refuses.
/// Returns the keys warned about.
fn warn_store_beside_keys(
    home: &str,
    store: &str,
    mounted: &[(String, std::path::PathBuf)],
) -> Vec<String> {
    if store != home || mounted.is_empty() {
        return Vec::new();
    }
    let keys: Vec<String> = mounted.iter().map(|(key, _)| key.clone()).collect();
    tracing::warn!(
        namespace = %home,
        keys = ?keys,
        "the store's Secrets share the broker's home with the Secrets it mounts, so the store's Role reaches those keys through the API; set store.namespace to a namespace of its own (deploy/base: mediatore-store) and move the store (docs/guides/deploying.md). The next release refuses to start in this shape (ADR-0096)"
    );
    keys
}

/// The namespaces sandboxes may be claimed in (`sandboxes.namespace`, or the keys of
/// `sandboxes.namespaces`) that are the broker's home.
fn claimable_at_home(home: &str, claimable: &Namespaces) -> Vec<String> {
    match claimable {
        Namespaces::Single(namespace) => vec![namespace.clone()],
        Namespaces::Live(_) => vec![],
        Namespaces::Map(map) => map.keys().cloned().collect(),
    }
    .into_iter()
    .filter(|namespace| namespace == home)
    .collect()
}

/// ADR-0072 decision 5, ADR-0095 decisions 1 and 2: before it serves, the broker proves the
/// two admission policies on `AgentSandbox` are in force, each by a dry run in its home
/// namespace the policy must refuse. The subject policy reserves the front-door mark and holds
/// the broker's finalizer and labels; the status policy holds the status the reconciler reads
/// back as its record. Both are relied on whatever the issuers, so both are proven whether or
/// not the front-door rule decides anything. Admitted, refused by anything else or
/// unanswered, the broker does not serve. `dev_mode` has no API server to ask.
async fn prove_front_door(cfg: &Config, client: Option<&kube::Client>) -> anyhow::Result<()> {
    let Some(client) = client else {
        return Ok(());
    };
    KubeSandboxes::new(client.clone())
        .prove_admission(client.default_namespace())
        .await
        .map_err(|e| {
            anyhow::Error::new(e).context(
                "the broker does not start: the sandbox admission self-check failed (ADR-0072 decision 5, ADR-0095 decision 1)",
            )
        })?;
    tracing::info!(
        front_door_rule = cfg.front_door_rule_in_force(),
        "sandboxes: the subject and status admission policies are in force (ADR-0095 decision 2)"
    );
    Ok(())
}

/// ADR-0113: with two or more declarative issuers, the subject policy's `issuerPrefixes`
/// must give each its own prefix before the broker serves, or a hand-created sandbox would be
/// checked against one prefix whatever issuer it names. Read from the policy's parameter in
/// the home namespace; unreadable, empty or ambiguous, the broker does not start. `dev_mode`
/// has no API server and no declarative path.
async fn prove_issuer_prefixes(cfg: &Config, client: Option<&kube::Client>) -> anyhow::Result<()> {
    let Some(client) = client else {
        return Ok(());
    };
    mediatore_claims::sandbox::prove_issuer_prefixes(
        client,
        client.default_namespace(),
        &cfg.declarative_issuers(),
    )
    .await
    .map_err(|e| {
        anyhow::Error::new(e).context(
            "the broker does not start: two or more declarative issuers need issuerPrefixes to tell them apart (ADR-0113)",
        )
    })
}

/// Fail closed on the manager's self-check: an admitted forbidden entry, a refusal that is
/// not the policy's and an API server that does not answer are each a start error. The
/// in-memory manager of `dev_mode` answers as a server that enforces the policy does.
async fn prove_entries_admission(spire: &dyn EntryManager) -> anyhow::Result<()> {
    spire.self_check().await.map_err(|e| {
        anyhow::Error::new(e).context(
            "the broker does not start: the entries admission self-check failed (ADR-0056 decision 5)",
        )
    })
}

/// How long the broker gives its listeners and tasks to finish once the signal came. The follow
/// streams end at once ([`mediatore_api::LogWakes::close`]) and every other answer is short, so
/// this is only reached by a connection that does not go: the broker then exits anyway, well
/// inside a pod's grace period, instead of being killed at its end
/// (`deploy/base/deployment.yaml`, `terminationGracePeriodSeconds`).
const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The user listener's shutdown: at the signal the follow streams are told to end (ADR-0045
/// decision 9, amended 2026-12-04), so the graceful shutdown is not held by readers that never
/// leave.
async fn close_follows_at_shutdown(state: Arc<AppState>) {
    shutdown().await;
    state.log_wakes.close();
}

/// The broker's listeners and tasks, to their end or to [`DRAIN_TIMEOUT`] after the signal.
async fn until_drained<T, E>(work: impl Future<Output = Result<T, E>>) -> Result<(), E> {
    match Box::pin(drained(work, shutdown(), DRAIN_TIMEOUT)).await {
        Some(r) => r.map(|_| ()),
        None => Ok(()),
    }
}

/// Run `work` to its end; once `signal` fires, give it `grace` more and no longer. `None` when
/// the grace ran out first (said at `warn`): the caller exits with what is left unfinished.
async fn drained<T>(
    work: impl Future<Output = T>,
    signal: impl Future<Output = ()>,
    grace: std::time::Duration,
) -> Option<T> {
    tokio::pin!(work);
    tokio::select! {
        r = &mut work => return Some(r),
        () = signal => {}
    }
    let r = tokio::time::timeout(grace, work).await.ok();
    if r.is_none() {
        tracing::warn!(
            grace_secs = grace.as_secs(),
            "connections still open after the drain bound: exiting without them"
        );
    }
    r
}

/// SIGINT or SIGTERM: the latter is what a rollout sends, and without it every restart
/// waited for the kill.
async fn shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("a SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
    tracing::info!("shutting down");
}

/// The pull credentials (ADR-0022): each password file read once, at start, like the STS
/// key; keyed by the registry host as the API reaches it. The host and login are logged,
/// the password never.
fn registries(
    cfg: &Config,
) -> anyhow::Result<std::collections::BTreeMap<String, mediatore_proto::RegistryCredential>> {
    let mut out = std::collections::BTreeMap::new();
    for r in &cfg.registries {
        let host = mediatore_proto::image::canonical_registry(&r.host);
        let Some((username, password_file)) = r.credential() else {
            // An anonymous registry, declared for its reach alone (ADR-0029 decision 2).
            tracing::info!(registry = %host, reach = ?r.reach, "registry declared without a credential");
            continue;
        };
        let password = std::fs::read_to_string(password_file).map_err(|e| {
            anyhow::anyhow!(
                "registries[{}].password_file {}: {e}",
                r.host,
                password_file.display()
            )
        })?;
        let password = password.trim();
        anyhow::ensure!(
            !password.is_empty(),
            "registries[{}].password_file {} is empty",
            r.host,
            password_file.display()
        );
        tracing::info!(registry = %host, username, reach = ?r.reach, "registry credential loaded");
        out.insert(
            host.clone(),
            mediatore_proto::RegistryCredential {
                host,
                username: username.to_owned(),
                password: mediatore_proto::Secret(password.to_string()),
            },
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn the_drain_ends_with_the_work_or_at_its_bound_after_the_signal() {
        let quick = std::time::Duration::from_millis(100);
        // Work that ends on its own: its result, signal or not.
        let done = super::drained(async { 7 }, std::future::pending(), quick).await;
        assert_eq!(done, Some(7));
        // Work that never ends: the signal, then the bound, then out.
        let started = std::time::Instant::now();
        let stuck = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::drained(std::future::pending::<()>(), async {}, quick),
        )
        .await
        .expect("the drain is bounded");
        assert_eq!(stuck, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        // Work that ends inside the bound after the signal: its result.
        let late = super::drained(
            async {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                3
            },
            async {},
            quick,
        )
        .await;
        assert_eq!(late, Some(3));
    }

    use clap::CommandFactory;

    use super::*;

    fn parse(argv: &[&str]) -> Result<Cmd, clap::Error> {
        Cli::try_parse_from(argv).map(|c| c.cmd)
    }

    #[test]
    fn the_command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_x509pop_bundle_check_takes_its_files_and_refuses_none() {
        let parsed = parse(&["mediatore", "x509pop-bundle", "check", "a.pem", "b.pem"]);
        assert!(
            matches!(
                parsed,
                Ok(Cmd::X509popBundle { mode: X509popBundleCmd::Check { ref files } }) if files.len() == 2
            ),
            "two files"
        );
        assert!(parse(&["mediatore", "x509pop-bundle", "check"]).is_err());
        assert!(parse(&["mediatore", "x509pop-bundle"]).is_err());
    }

    #[test]
    fn a_bundle_of_node_cas_passes_and_lists_them_in_order() {
        use mediatore_testkit::x509pop::NodeCa;
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let write = |name: &str, pem: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).unwrap();
            path
        };
        // OpenBao's CA and its successor during a rotation, of one name: no longer refused.
        let a = write("current.pem", NodeCa::new("x509pop node CA").pem());
        let b = write("next.pem", NodeCa::new("x509pop node CA").pem());
        assert_eq!(
            check_x509pop_bundle(&[a.clone(), b]).unwrap(),
            [
                "\"x509pop node CA\" (ec-p256)",
                "\"x509pop node CA\" (ec-p256)"
            ]
        );
        let joined = write(
            "both.pem",
            &format!(
                "{}{}",
                NodeCa::new("c").pem(),
                NodeCa::new("d").pem().trim_end()
            ),
        );
        assert_eq!(
            check_x509pop_bundle(&[joined, a]).unwrap(),
            [
                "\"c\" (ec-p256)",
                "\"d\" (ec-p256)",
                "\"x509pop node CA\" (ec-p256)"
            ]
        );
    }

    #[test]
    fn a_bundle_with_a_loose_ca_or_an_unreadable_file_is_refused_by_name() {
        use mediatore_testkit::x509pop::NodeCa;
        use rcgen::{BasicConstraints, IsCa};
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let write = |name: &str, pem: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, pem).unwrap();
            path
        };
        let refused = |files: &[PathBuf]| check_x509pop_bundle(files).unwrap_err().to_string();
        let good = write("ca.pem", NodeCa::new("x509pop node CA").pem());
        // A CA with no path length of zero, and a certificate that is no CA.
        let loose = NodeCa::with_constraints("loose", IsCa::Ca(BasicConstraints::Unconstrained));
        let err = refused(&[good.clone(), write("loose.pem", loose.pem())]);
        assert!(err.contains("loose") && err.contains("path length constraint must be 0"));
        let leaf = NodeCa::with_constraints("not-a-ca", IsCa::ExplicitNoCa);
        let err = refused(&[write("leaf.pem", leaf.pem())]);
        assert!(err.contains("not-a-ca") && err.contains("is not a CA"));
        // A file that is missing, empty, or no PEM: named, and never skipped.
        let missing = dir.path().join("missing.pem");
        let err = refused(&[good.clone(), missing]);
        assert!(err.contains("cannot read") && err.contains("missing.pem"));
        for (name, body) in [("empty.pem", ""), ("garbage.pem", "not a certificate")] {
            let err = refused(&[good.clone(), write(name, body)]);
            assert!(err.contains(name), "the refusal names the file");
        }
    }

    #[test]
    fn every_role_is_a_subcommand_of_the_one_binary() {
        assert!(matches!(
            parse(&["mediatore", "serve", "--config", "x.yaml"]),
            Ok(Cmd::Serve { .. })
        ));
        let guest = parse(&[
            "mediatore",
            "guest",
            "--mediatore-url",
            "https://mediatore-sandbox.mediatore-system.svc",
            "--dev-ek-hash",
            "ec00000000000000000000000000000000000000000000000000000000000007",
            "--dev-dmi-uuid",
            "1d2c3b4a-5f6e-4d7c-8b9a-0f1e2d3c4b5a",
            "--dev-skip-setup",
            "--provider",
            "libvirt",
        ]);
        assert!(
            matches!(guest, Ok(Cmd::Guest(ref a)) if a.dev_skip_setup),
            "{guest:?}"
        );
        let token = parse(&[
            "mediatore",
            "token",
            "--audience",
            "e2e",
            "--mediatore-url",
            "https://mediatore-sandbox.mediatore-system.svc",
        ]);
        assert!(
            matches!(token, Ok(Cmd::Token(ref a)) if a.audience == "e2e"),
            "{token:?}"
        );
        assert!(matches!(
            parse(&["mediatore", "login", "--issuer", "https://dex.home.example"]),
            Ok(Cmd::User(mediatore_client::cli::UserCmd::Login(_)))
        ));
        let create = parse(&[
            "mediatore",
            "sandbox",
            "create",
            "--mediatore",
            "https://mediatore.sandbox.example",
            "--pool",
            "pool-a",
            "--audience",
            "api://trading-data",
            "--image",
            "registry.internal:5000/sandbox:latest",
            "--arg",
            "/bin/sh",
        ]);
        assert!(
            matches!(
                create,
                Ok(Cmd::User(mediatore_client::cli::UserCmd::Sandbox(
                    mediatore_client::cli::SandboxCmd::Create(ref a)
                ))) if a.pool.as_deref() == Some("pool-a") && a.args == ["/bin/sh"]
            ),
            "{create:?}"
        );
        assert!(matches!(
            parse(&[
                "mediatore",
                "sandbox",
                "get",
                "--mediatore",
                "https://mediatore.sandbox.example",
                "sandbox-3f9a1c2e"
            ]),
            Ok(Cmd::User(mediatore_client::cli::UserCmd::Sandbox(
                mediatore_client::cli::SandboxCmd::Get { ref name, .. }
            ))) if name == "sandbox-3f9a1c2e"
        ));
        assert!(matches!(
            parse(&["mediatore", "session"]),
            Ok(Cmd::User(mediatore_client::cli::UserCmd::Session(_)))
        ));
    }

    /// ADR-0099 decision 4: the responder's cuts, each its own subcommand, in the store's
    /// namespace unless told otherwise.
    #[test]
    fn the_revoke_cuts_are_subcommands() {
        assert!(matches!(
            parse(&["mediatore", "revoke", "claim", "sandboxes/sandbox-3f9a1c2e"]),
            Ok(Cmd::Revoke(revoke::RevokeArgs { cmd: revoke::RevokeCmd::Claim { ref target }, .. }))
                if target == "sandboxes/sandbox-3f9a1c2e"
        ));
        assert!(matches!(
            parse(&["mediatore", "revoke", "subject", "https://dex.example.com", "octocat", "--for", "3d"]),
            Ok(Cmd::Revoke(revoke::RevokeArgs { cmd: revoke::RevokeCmd::Subject { duration, .. }, .. }))
                if duration == jiff::SignedDuration::from_hours(72)
        ));
        assert!(matches!(
            parse(&["mediatore", "revoke", "blocks", "--namespace", "broker"]),
            Ok(Cmd::Revoke(revoke::RevokeArgs { cmd: revoke::RevokeCmd::Blocks, ref namespace, .. }))
                if namespace == "broker"
        ));
        assert!(matches!(
            parse(&["mediatore", "revoke", "lift", "https://dex.example.com", "octocat"]),
            Ok(Cmd::Revoke(revoke::RevokeArgs { cmd: revoke::RevokeCmd::Lift { .. }, ref namespace, .. }))
                if namespace == "mediatore-store"
        ));
        assert!(
            parse(&[
                "mediatore",
                "revoke",
                "subject",
                "https://dex.example.com",
                "octocat",
                "--for",
                "91d"
            ])
            .is_err(),
            "a block lasts 90 days at most"
        );
    }

    /// ADR-0099 decision 4: the flag form of the stub (`--claim <name>`, `--ban-node`) and
    /// `--subject <id>` were hidden aliases for v0.6.0 only and are gone: the parser refuses
    /// each of them, alone or beside a subcommand, and the help names none of them. `revoke`
    /// alone, or `--namespace` with no cut, is refused too.
    #[test]
    fn the_old_revoke_flags_are_refused() {
        for bad in [
            &["mediatore", "revoke"][..],
            &["mediatore", "revoke", "--namespace", "broker"],
            &["mediatore", "revoke", "--claim", "sandbox-3f9a1c2e"],
            &[
                "mediatore",
                "revoke",
                "--claim",
                "sandboxes/sandbox-3f9a1c2e",
                "--ban-node",
            ],
            &["mediatore", "revoke", "--ban-node"],
            &[
                "mediatore",
                "revoke",
                "--subject",
                "octocat",
                "--issuer",
                "https://dex.example.com",
                "--for",
                "3d",
                "--reason",
                "ticket 1234",
            ],
            &["mediatore", "revoke", "--issuer", "https://dex.example.com"],
            &["mediatore", "revoke", "--claim", "a/b", "claim", "a/b"],
            &["mediatore", "revoke", "claim", "a/b", "--claim", "a/b"],
            &["mediatore", "revoke", "--subject", "octocat", "blocks"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // `--namespace` still goes before the subcommand.
        assert!(matches!(
            parse(&["mediatore", "revoke", "--namespace", "broker", "blocks"]),
            Ok(Cmd::Revoke(revoke::RevokeArgs { cmd: revoke::RevokeCmd::Blocks, ref namespace }))
                if namespace == "broker"
        ));
        let help = Cli::command()
            .find_subcommand_mut("revoke")
            .expect("revoke")
            .render_long_help()
            .to_string();
        for gone in ["--claim", "--ban-node", "--subject", "--issuer"] {
            assert!(!help.contains(gone), "{gone} is gone: {help}");
        }
    }

    /// ADR-0044 decision 3: `--pool` names one pool, `--pool-selector` selects among them,
    /// neither is every pool in the namespace, and both together is a usage error.
    #[test]
    fn the_pool_flags_are_a_name_a_selector_or_neither_never_both() {
        let selected = parse(&[
            "mediatore",
            "sandbox",
            "create",
            "--mediatore",
            "https://mediatore.sandbox.example",
            "--pool-selector",
            "sandbox.example.com/image=agent",
            "--pool-selector",
            "zone=a",
            "--image",
            "registry.internal:5000/sandbox:latest",
        ]);
        assert!(
            matches!(
                selected,
                Ok(Cmd::User(mediatore_client::cli::UserCmd::Sandbox(
                    mediatore_client::cli::SandboxCmd::Create(ref a)
                ))) if a.pool.is_none() && a.pool_selector == ["sandbox.example.com/image=agent", "zone=a"]
            ),
            "{selected:?}"
        );
        let any = parse(&[
            "mediatore",
            "sandbox",
            "create",
            "--mediatore",
            "https://mediatore.sandbox.example",
            "--image",
            "registry.internal:5000/sandbox:latest",
        ]);
        assert!(
            matches!(
                any,
                Ok(Cmd::User(mediatore_client::cli::UserCmd::Sandbox(
                    mediatore_client::cli::SandboxCmd::Create(ref a)
                ))) if a.pool.is_none() && a.pool_selector.is_empty()
            ),
            "neither flag parses; the CLI sends the empty selector: {any:?}"
        );
        assert!(
            parse(&[
                "mediatore",
                "sandbox",
                "create",
                "--mediatore",
                "https://mediatore.sandbox.example",
                "--pool",
                "pool-a",
                "--pool-selector",
                "zone=a",
                "--image",
                "registry.internal:5000/sandbox:latest",
            ])
            .is_err(),
            "--pool and --pool-selector conflict"
        );
    }

    /// ADR-0047 decision 4: `--strategy` takes banlieue's three strategies in kebab case, is
    /// absent by default, and refuses a value banlieue does not have.
    #[test]
    fn the_strategy_flag_is_one_of_three_or_absent() {
        use mediatore_client::cli::{SandboxCmd, StrategyArg, UserCmd};
        let base = [
            "mediatore",
            "sandbox",
            "create",
            "--mediatore",
            "https://mediatore.sandbox.example",
            "--image",
            "registry.internal:5000/sandbox:latest",
        ];
        let with = |extra: &[&str]| parse(&[&base[..], extra].concat());
        let none = with(&[]);
        assert!(
            matches!(
                none,
                Ok(Cmd::User(UserCmd::Sandbox(SandboxCmd::Create(ref a)))) if a.strategy.is_none()
            ),
            "{none:?}"
        );
        for (flag, want) in [
            ("longest-ready", StrategyArg::LongestReady),
            ("most-available", StrategyArg::MostAvailable),
            ("spread", StrategyArg::Spread),
        ] {
            let parsed = with(&["--strategy", flag]);
            assert!(
                matches!(
                    parsed,
                    Ok(Cmd::User(UserCmd::Sandbox(SandboxCmd::Create(ref a)))) if a.strategy == Some(want)
                ),
                "{flag}: {parsed:?}"
            );
        }
        assert!(
            with(&["--strategy", "pack"]).is_err(),
            "pack is not a strategy banlieue has"
        );
    }

    /// The jail mounts the path the node entry selects (ADR-0014 decision 5), so the two
    /// constants are one.
    #[test]
    fn jail_exec_is_a_subcommand_with_its_writable_dirs_ports_and_argv() {
        let jail_exec = parse(&[
            "mediatore",
            "jail-exec",
            "--writable",
            "/work",
            "--writable",
            "/tmp",
            "--connect-port",
            "443",
            "--",
            "/bin/sh",
            "-c",
            "id",
        ]);
        assert!(
            matches!(
                jail_exec,
                Ok(Cmd::JailExec(ref a))
                    if a.connect_ports == [443]
                        && a.writable.len() == 2
                        && a.argv == ["/bin/sh", "-c", "id"]
            ),
            "{jail_exec:?}"
        );
        // ADR-0024 decision 4 at the parser: the argv is required.
        assert!(parse(&["mediatore", "jail-exec", "--connect-port", "443"]).is_err());
    }

    #[test]
    fn egress_proxy_is_a_subcommand_with_its_files_and_a_loopback_default() {
        let proxy = parse(&[
            "mediatore",
            "egress-proxy",
            "--mediatore-url",
            "https://mediatore.test:8443",
            "--routes",
            "/mnt/sandbox/egress/routes.json",
            "--gateways",
            "/mnt/sandbox/egress/gateways.json",
            "--phantom-file",
            "/mnt/sandbox/egress/phantom",
        ]);
        let Ok(Cmd::EgressProxy(args)) = proxy else {
            panic!("{proxy:?}");
        };
        assert_eq!(args.listen.to_string(), "127.0.0.1:3128");
        assert_eq!(
            args.workload_api_socket, "/run/spire/sockets/agent.sock",
            "the host's socket path: the proxy runs outside the jail"
        );
        assert_eq!(
            args.routes.to_str(),
            Some("/mnt/sandbox/egress/routes.json")
        );
        // The guest's command line for it is what the parser accepts.
        let files = mediatore_guest::egress::EgressFiles {
            routes: "/r".into(),
            gateways: "/g".into(),
            phantom: "/p".into(),
        };
        let mut line = vec!["mediatore".to_owned()];
        line.extend(mediatore_guest::egress::command_args(
            "127.0.0.1:3128".parse().unwrap(),
            "https://b",
            "/run/spire/sockets/agent.sock",
            &files,
            &mediatore_guest::egress::UpstreamArgs::default(),
        ));
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        assert!(matches!(parse(&line), Ok(Cmd::EgressProxy(_))), "{line:?}");
        // With the operator's upstream trust set, the line the guest builds is still one the
        // parser accepts, and carries both settings through.
        let mut wide = vec!["mediatore".to_owned()];
        wide.extend(mediatore_guest::egress::command_args(
            "127.0.0.1:3128".parse().unwrap(),
            "https://b",
            "/run/spire/sockets/agent.sock",
            &files,
            &mediatore_guest::egress::UpstreamArgs {
                ca: Some("/etc/ssl/certs/example-ca-bundle.crt".into()),
                min_tls: mediatore_proto::tls::UpstreamTls::Tls12,
            },
        ));
        let wide: Vec<&str> = wide.iter().map(String::as_str).collect();
        match parse(&wide) {
            Ok(Cmd::EgressProxy(a)) => {
                assert_eq!(
                    a.upstream_ca.as_deref(),
                    Some(std::path::Path::new("/etc/ssl/certs/example-ca-bundle.crt"))
                );
                assert_eq!(a.upstream_min_tls, mediatore_proto::tls::UpstreamTls::Tls12);
            }
            other => panic!("{wide:?}: {other:?}"),
        }
        // The routes, the gateways and the phantom are required.
        assert!(parse(&["mediatore", "egress-proxy", "--mediatore-url", "https://b"]).is_err());
        assert!(
            parse(&[
                "mediatore",
                "egress-proxy",
                "--mediatore-url",
                "https://b",
                "--routes",
                "/r",
                "--phantom-file",
                "/p"
            ])
            .is_err(),
            "ADR-0028: the gateways file is not optional, an empty list is explicit"
        );
    }

    /// Entries whose self-check answers what a test tells it to, and counts the asking.
    /// Test-only: the shipped fake, `MemoryEntries`, cannot be told to admit.
    struct ToldEntries {
        answer: Result<(), mediatore_spire::SelfCheckError>,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl ToldEntries {
        fn answering(answer: Result<(), mediatore_spire::SelfCheckError>) -> Self {
            Self {
                answer,
                asked: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    #[async_trait::async_trait]
    impl EntryManager for ToldEntries {
        async fn ensure_node_entry(
            &self,
            _attestation: &mediatore_spire::NodeAttestation,
        ) -> Result<String, mediatore_spire::SpireError> {
            Err(mediatore_spire::SpireError::NotImplemented(
                "ensure_node_entry",
            ))
        }

        async fn create_claim_entry(
            &self,
            _node: &mediatore_spire::NodeIdentity,
            _claim_uid: uuid::Uuid,
            _unix_user: &str,
            _claim_ttl: std::time::Duration,
        ) -> Result<String, mediatore_spire::SpireError> {
            Err(mediatore_spire::SpireError::NotImplemented(
                "create_claim_entry",
            ))
        }

        async fn delete_entry(&self, _name: &str) -> Result<(), mediatore_spire::SpireError> {
            Err(mediatore_spire::SpireError::NotImplemented("delete_entry"))
        }

        async fn list_entries(
            &self,
        ) -> Result<Vec<mediatore_spire::EntryRef>, mediatore_spire::SpireError> {
            Err(mediatore_spire::SpireError::NotImplemented("list_entries"))
        }

        async fn self_check(&self) -> Result<(), mediatore_spire::SelfCheckError> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.answer.clone()
        }
    }

    /// ADR-0056 decision 6: `default` is where a client with no namespace of its own lands,
    /// never a home; the broker's own namespace, and any other, starts.
    #[test]
    fn a_home_namespace_of_default_refuses_to_start() {
        let elsewhere = Namespaces::Single("sandboxes".into());
        let err = check_home_namespace("default", &elsewhere).unwrap_err();
        let said = format!("{err:#}");
        assert!(said.contains("the broker does not start"), "{said}");
        assert!(said.contains("home namespace is `default`"), "{said}");
        assert!(said.contains("mediatore-system"), "{said}");
        check_home_namespace("mediatore-system", &elsewhere).unwrap();
        check_home_namespace("banlieue-system", &elsewhere).unwrap();
    }

    /// ADR-0096: the store at home beside a mounted Secret is warned about, naming the
    /// configuration keys, and does not stop the start; the store apart, or nothing mounted,
    /// is not.
    #[test]
    fn a_store_at_home_beside_a_mounted_secret_is_warned() {
        let home = "mediatore-system";
        let mounted = vec![
            (
                "sts.signing_key_file".to_owned(),
                std::path::PathBuf::from("/etc/mediatore-sts/sts.pem"),
            ),
            (
                "store.sealing.key_file".to_owned(),
                std::path::PathBuf::from("/etc/mediatore-sealing/key"),
            ),
        ];
        assert_eq!(
            warn_store_beside_keys(home, home, &mounted),
            ["sts.signing_key_file", "store.sealing.key_file"]
        );
        assert_eq!(
            warn_store_beside_keys(home, "mediatore-store", &mounted),
            Vec::<String>::new()
        );
        assert_eq!(
            warn_store_beside_keys(home, home, &[]),
            Vec::<String>::new()
        );
    }

    /// ADR-0056 decision 6 and open question 6: sandboxes claimed in the broker's home are
    /// warned about, in both configuration forms, and do not stop the start.
    #[test]
    fn a_claimable_namespace_equal_to_home_is_warned() {
        let home = "mediatore-system";
        let single = Namespaces::Single(home.into());
        assert_eq!(claimable_at_home(home, &single), vec![home.to_owned()]);
        check_home_namespace(home, &single).expect("warned, not refused");

        let grant = |group: &str| mediatore_api::NamespaceGrant {
            groups: vec![group.to_owned()],
            issuers: vec!["https://dex.example.com".to_owned()],
        };
        let map = Namespaces::Map(
            [
                ("team-a".to_owned(), grant("a")),
                (home.to_owned(), grant("platform")),
            ]
            .into_iter()
            .collect(),
        );
        assert_eq!(claimable_at_home(home, &map), vec![home.to_owned()]);
        check_home_namespace(home, &map).expect("warned, not refused");

        for apart in [
            Namespaces::Single("sandboxes".into()),
            Namespaces::Map([("team-a".to_owned(), grant("a"))].into_iter().collect()),
        ] {
            assert_eq!(claimable_at_home(home, &apart), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn the_start_goes_on_when_admission_refuses_the_forbidden_entry() {
        let entries = ToldEntries::answering(Ok(()));
        prove_entries_admission(&entries).await.unwrap();
        assert_eq!(
            entries.asked.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "asked once, before anything is served"
        );
        // dev_mode: the in-memory manager answers as a server that enforces the policy.
        prove_entries_admission(&MemoryEntries::default())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_broker_refuses_to_start_when_the_forbidden_entry_is_admitted() {
        use mediatore_spire::SelfCheckError;
        let entries = ToldEntries::answering(Err(SelfCheckError::Admitted(
            "mediatore-selfcheck-0".into(),
        )));
        let err = prove_entries_admission(&entries).await.unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<SelfCheckError>(),
                Some(SelfCheckError::Admitted(_))
            ),
            "{err:#}"
        );
        let said = format!("{err:#}");
        assert!(said.contains("the broker does not start"), "{said}");
        assert!(
            said.contains("the entries admission policy is not in force for this identity"),
            "{said}"
        );
    }

    #[tokio::test]
    async fn every_other_self_check_fault_stops_the_start_under_its_own_name() {
        use mediatore_spire::SelfCheckError;
        for (fault, names) in [
            (
                SelfCheckError::Rbac("cannot create resource".into()),
                "RBAC",
            ),
            (
                SelfCheckError::Unreachable("connection refused".into()),
                "did not answer",
            ),
            (
                SelfCheckError::NotTheBroker("denied".into()),
                "does not name this identity",
            ),
            (
                SelfCheckError::Refused {
                    code: 422,
                    message: "schema".into(),
                },
                "not by the entries admission policy",
            ),
            (
                SelfCheckError::Parameter("no params found".into()),
                "cannot be evaluated",
            ),
            (SelfCheckError::Unsupported, "cannot prove"),
        ] {
            let entries = ToldEntries::answering(Err(fault.clone()));
            let err = prove_entries_admission(&entries).await.unwrap_err();
            assert_eq!(err.downcast_ref::<SelfCheckError>(), Some(&fault));
            let said = format!("{err:#}");
            assert!(said.contains(names), "{said}");
            assert!(
                !said.contains("not in force for this identity"),
                "only an admitted entry says the policy is not in force: {said}"
            );
        }
    }

    #[test]
    fn the_guest_mounts_the_path_the_node_entry_pins() {
        let guest = parse(&["mediatore", "guest", "--mediatore-url", "https://b"]);
        let Ok(Cmd::Guest(args)) = guest else {
            panic!("{guest:?}");
        };
        assert_eq!(
            args.agent_binary.to_str(),
            Some(mediatore_spire::GUEST_AGENT_PATH)
        );
        assert_eq!(
            mediatore_guest::jail::JAIL_BINARY,
            mediatore_spire::GUEST_AGENT_PATH
        );
    }

    #[test]
    fn the_guest_reads_the_pools_gateway_list_at_its_fixed_path_unless_told_otherwise() {
        let Ok(Cmd::Guest(args)) = parse(&["mediatore", "guest", "--mediatore-url", "https://b"])
        else {
            panic!("guest did not parse");
        };
        assert_eq!(
            args.gateways_file.to_str(),
            Some("/etc/mediatore/gateways"),
            "ADR-0027 decision 4: the pool's cloud-config writes it there"
        );
        let Ok(Cmd::Guest(args)) = parse(&[
            "mediatore",
            "guest",
            "--mediatore-url",
            "https://b",
            "--gateways-file",
            "/tmp/g",
        ]) else {
            panic!("guest did not parse");
        };
        assert_eq!(args.gateways_file.to_str(), Some("/tmp/g"));
        assert_eq!(
            args.registry_ca, None,
            "the Mozilla roots alone unless a mirror's CA is given"
        );
        let Ok(Cmd::Guest(args)) = parse(&[
            "mediatore",
            "guest",
            "--mediatore-url",
            "https://b",
            "--registry-ca",
            "/etc/mediatore/registry-ca.pem",
        ]) else {
            panic!("guest did not parse");
        };
        assert_eq!(
            args.registry_ca.as_deref().and_then(|p| p.to_str()),
            Some("/etc/mediatore/registry-ca.pem")
        );
    }

    #[test]
    fn the_old_binary_names_are_not_subcommands() {
        for old in ["mediatore-guest", "sandbox-token", "mediatore-cli", "claim"] {
            assert!(parse(&["mediatore", old]).is_err(), "{old} parsed");
        }
    }

    /// The header path exists only in a `dev` build (ADR-0007 decision 5).
    #[test]
    fn an_audiences_ca_file_is_read_at_start_and_an_empty_or_missing_one_stops_the_broker() {
        let dir = mediatore_testkit::tempdir();
        let good = dir.join("home.pem");
        std::fs::write(&good, mediatore_testkit::fixture_ca_pem()).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let base = |ca: &str| {
            format!(
                "trust_domain: sandbox.test\nissuers: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\nsts: {{ issuer: https://mediatore.test, kid: k, signing_key_file: /k }}\naudiences:\n  - {{ name: internal-git, via: sts, egress: [\"git.home.example:443\"], ca_file: {ca} }}\n  - {{ name: public, via: sts, egress: [\"api.example.com:443\"] }}\n"
            )
        };
        let cfg = Config::parse(&base(good.to_str().unwrap())).unwrap();
        let cas = audience_cas(&cfg).unwrap();
        assert_eq!(cas.len(), 1, "only the audience that named a file");
        assert!(cas["internal-git"].starts_with("-----BEGIN CERTIFICATE-----"));
        let err = audience_cas(&Config::parse(&base(empty.to_str().unwrap())).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no certificate"), "{err}");
        let err =
            audience_cas(&Config::parse(&base(dir.join("absent.pem").to_str().unwrap())).unwrap())
                .unwrap_err()
                .to_string();
        assert!(err.contains("absent.pem"), "{err}");
    }

    #[test]
    fn the_shadow_compares_a_file_ca_by_the_digest_of_its_exact_bytes() {
        // ADR-0084 decision 7: the same digest a bundle signs as `caSha256`.
        let dir = mediatore_testkit::tempdir();
        let pem = mediatore_testkit::fixture_ca_pem();
        let path = dir.join("home.pem");
        std::fs::write(&path, &pem).unwrap();
        let cfg = Config::parse(&format!(
            "trust_domain: sandbox.test\nissuers: []\nlisten: {{ user: 127.0.0.1:8080, sandbox: 127.0.0.1:8443 }}\ndev_mode: true\nsts: {{ issuer: https://mediatore.test, kid: k, signing_key_file: /k }}\naudiences:\n  - {{ name: internal-git, via: sts, egress: [\"git.home.example:443\"], ca_file: {} }}\n  - {{ name: public, via: sts, egress: [\"api.example.com:443\"] }}\n",
            path.display()
        ))
        .unwrap();
        let shapes = file_shapes(&cfg).unwrap();
        assert_eq!(
            shapes["internal-git"].ca.as_deref(),
            Some(mediatore_claims::credential::sha256_hex(pem.as_bytes()).as_str())
        );
        assert_eq!(shapes["public"].ca, None, "the Mozilla roots");
    }

    #[test]
    fn the_dev_header_flag_follows_the_dev_feature() {
        let argv = [
            "mediatore",
            "token",
            "--audience",
            "e2e",
            "--mediatore-url",
            "http://127.0.0.1:8443",
            "--dev-spiffe-id",
            "spiffe://sandbox.test/banlieue/claim/1d2c3b4a-5f6e-4d7c-8b9a-0f1e2d3c4b5a",
        ];
        assert_eq!(parse(&argv).is_ok(), cfg!(feature = "dev"));
    }
}
