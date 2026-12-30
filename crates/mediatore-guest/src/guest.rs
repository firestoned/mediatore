// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore guest`: turns a bound banlieue claim into a jailed, identity-bearing workload.
//!
//! State machine (runbook Part 6.1):
//! boot → node registered → `GuestReady` announced → subject fetched → user created →
//! tmpfs mounted → image pulled → ruleset loaded → egress proxy up → jail running → torn down.
//!
//! The gateways the ruleset and the proxy use come from `GET /v1/me`, or from the pool's
//! bootstrap file when the broker lists none (ADR-0027 decision 4); with none at all the
//! proxy dials its upstreams directly (ADR-0028's implementation notes).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mediatore_proto::{Attestation, Me, NodeRegistered, NodeRegistration, Provider};
use reqwest::Method;
use uuid::Uuid;

use crate::client::{CallClass, SandboxClient};
use crate::{
    arm, bundle, egress, identity, image, jail, logs, net, pull, ready, report, sandboxfs, segment,
    supervise, trip, user,
};

/// Seconds between registration retries while mediatore is unreachable.
const REGISTER_RETRY_SECS: u64 = 5;
/// Seconds between `GET /v1/me` calls while no claim is bound, for a broker that does not hold the
/// call (ADR-0092).
const ME_POLL_SECS: u64 = 5;
/// Seconds the guest asks the broker to hold `GET /v1/me` for, while no claim is bound (ADR-0092
/// decision 5): below the stream call's 30 second idle bound, and the broker's own limit.
const ME_HOLD_SECS: u64 = 25;
/// The most bytes of a `GET /v1/me` answer the guest reads (ADR-0119): the largest envelope notaio's
/// verifier takes is 1 MiB, and the CA of every route and the claim's traps ride beside it.
const ME_MAX_BYTES: usize = 16 * 1024 * 1024;
/// How long the egress proxy gets to report ready before the claim fails. Longer than the
/// proxy's own wait for the claim SVID (`client::WORKLOAD_API_WAIT`), so that a claim
/// whose entry never reaches the agent ends with the proxy's error, which names it.
const PROXY_READY_SECS: u64 = 120;

/// The wall time of each stage of a claim's setup, so that a slow claim says where the time went.
/// A lap runs from the one before it; the log line carries the claim's UID and the stage's name,
/// never anything the claim holds.
struct Lap {
    claim_uid: Uuid,
    last: std::time::Instant,
    /// The stages done so far and how long each took, in the order they ran (ADR-0094).
    stages: Vec<(&'static str, u64, jiff::Timestamp)>,
}

impl Lap {
    fn new(claim_uid: Uuid) -> Self {
        Self {
            claim_uid,
            last: std::time::Instant::now(),
            stages: Vec::new(),
        }
    }

    /// The time since the previous lap, which starts the next one.
    fn take(&mut self) -> std::time::Duration {
        let now = std::time::Instant::now();
        now.duration_since(std::mem::replace(&mut self.last, now))
    }

    /// End a stage: say how long it took.
    fn done(&mut self, stage: &'static str) {
        let took = u64::try_from(self.take().as_millis()).unwrap_or(u64::MAX);
        tracing::info!(
            claim_uid = %self.claim_uid,
            stage,
            took_ms = took,
            "claim setup stage done"
        );
        self.stages.push((stage, took, jiff::Timestamp::now()));
    }

    /// The stages done so far, as the report carries them to the claim's record: the broker and the
    /// run's summary then show when each ended, not only how long it took.
    fn report_stages(&self) -> Vec<mediatore_proto::SetupStage> {
        self.stages
            .iter()
            .map(|(stage, took_ms, ended_at)| mediatore_proto::SetupStage {
                stage: (*stage).to_owned(),
                ended_at: *ended_at,
                took_ms: *took_ms,
            })
            .collect()
    }

    /// One line for each stage done, in the order they ran (ADR-0094 decision 1): the stage's name, from the
    /// guest's own fixed set, and its milliseconds.
    fn lines(&self) -> Vec<String> {
        self.stages
            .iter()
            .map(|(stage, ms, _)| format!("mediatore: setup {stage} {ms} ms"))
            .collect()
    }
}

/// Say where the claim's setup time went on its own output stream, before the workload's first line (ADR-0094).
/// `lines` exists only for a claim that asked for output (ADR-0045 decision 1); without it nothing is said.
fn say_setup(
    lines: &mut Option<logs::GuestLines>,
    lap: &Lap,
    registry: &str,
    timings: &image::PullTimings,
) {
    let Some(lines) = lines.as_mut() else {
        return;
    };
    for line in lap
        .lines()
        .into_iter()
        .chain(image::format_pull_timings(registry, timings))
    {
        lines.say(&line);
    }
}

/// Arguments of the `guest` role.
#[derive(Debug, clap::Args)]
pub struct GuestArgs {
    /// mediatore sandbox-facing base URL
    #[arg(long, env = "MEDIATORE_URL")]
    pub mediatore_url: String,
    /// SPIRE Workload API socket
    #[arg(
        long,
        env = "SPIFFE_ENDPOINT_SOCKET",
        default_value = "/run/spire/sockets/agent.sock"
    )]
    pub workload_api_socket: PathBuf,
    /// TPM device; read only under `--node-attestation tpm`
    #[arg(long, default_value = "/dev/tpmrm0")]
    pub tpm: PathBuf,
    /// How this node's SPIRE agent attested (ADR-0049 decision 8): `tpm` on a guest with a
    /// vTPM, `x509pop` on one without, whose names are read from the certificate
    /// `mediatore node-cert` wrote. Any other value is refused
    #[arg(
        long,
        env = "MEDIATORE_NODE_ATTESTATION",
        value_enum,
        default_value_t = NodeAttestationArg::Tpm
    )]
    pub node_attestation: NodeAttestationArg,
    /// The directory `mediatore node-cert` keeps the node certificate in; read only under
    /// `--node-attestation x509pop`
    #[arg(long, env = "MEDIATORE_NODE_CERT_DIR", default_value = crate::nodecert::DEFAULT_DIR)]
    pub node_cert_dir: PathBuf,
    /// Hypervisor hint for audit; read from the firmware vendor when absent
    #[arg(long, value_enum)]
    pub provider: Option<ProviderArg>,
    /// Sandbox root: a tmpfs mounted per claim (ADR-0021)
    #[arg(long, default_value = jail::SANDBOX_ROOT)]
    pub sandbox_root: PathBuf,
    /// Size of that tmpfs, in the kernel's syntax: bytes with k, m or g, or a percentage of RAM
    #[arg(
        long,
        env = "MEDIATORE_SANDBOX_SIZE",
        default_value = sandboxfs::DEFAULT_SIZE,
        value_parser = tmpfs_size
    )]
    pub sandbox_size: String,
    /// A registry (host[:port]) reached over plain HTTP instead of HTTPS; repeatable, or
    /// comma-separated in the environment
    #[arg(
        long = "plain-http-registry",
        env = "MEDIATORE_PLAIN_HTTP_REGISTRIES",
        value_name = "HOST[:PORT]",
        value_delimiter = ','
    )]
    pub plain_http_registries: Vec<String>,
    /// Refused when set (ADR-0063 decision 4): the gateway's registry leg of ADR-0038 is gone. Read only so that an
    /// old env file fails the boot instead of being ignored
    #[arg(
        long = "relay-registry",
        env = "MEDIATORE_RELAY_REGISTRIES",
        value_name = "HOST=PORT",
        value_delimiter = ','
    )]
    pub relay_registries: Vec<String>,
    /// A PEM of CA certificates trusted beside the Mozilla roots for the pull: the
    /// registry mirror on the segment, on the operator's PKI (ADR-0029 decision 1)
    #[arg(long, env = "MEDIATORE_REGISTRY_CA", value_name = "PEM")]
    pub registry_ca: Option<PathBuf>,
    /// How the direct pull negotiates the registry's TLS key exchange (roadmap 19, register row
    /// K-2): `hybrid-first` (the default) offers X25519MLKEM768 first and accepts a classical
    /// group, `hybrid-only` refuses a registry that does not negotiate the hybrid. A pull
    /// through the claim's egress proxy follows the registry audience's `key_exchange` instead
    #[arg(
        long,
        env = "MEDIATORE_REGISTRY_KEY_EXCHANGE",
        default_value_t = mediatore_proto::tls::KeyExchange::HybridFirst
    )]
    pub registry_key_exchange: mediatore_proto::tls::KeyExchange,
    /// A PEM of CA certificates the egress proxy trusts beside the Mozilla roots for the hosts a
    /// policy bundle lists (direct egress): an operator's private CA bundle (the public image
    /// carries none). Without it only publicly trusted hosts verify
    #[arg(long, env = "MEDIATORE_EGRESS_CA", value_name = "PEM")]
    pub egress_ca: Option<PathBuf>,
    /// The lowest TLS version the egress proxy offers those hosts: `1.3` (the default) or
    /// `1.2`, which still offers 1.3 first and falls back only for a host that has no 1.3.
    /// It reaches nothing else: the broker, the registry pull and the identity provider
    /// stay TLS 1.3 only
    #[arg(
        long,
        env = "MEDIATORE_EGRESS_MIN_TLS",
        default_value_t = mediatore_proto::tls::UpstreamTls::Tls13
    )]
    pub egress_min_tls: mediatore_proto::tls::UpstreamTls,
    /// The mediatore binary to mount read-only into the jail and to start the egress proxy
    /// from: the path the node entry pins, never the path this process happens to run from
    #[arg(long, default_value = mediatore_proto::AGENT_BINARY_PATH)]
    pub agent_binary: PathBuf,
    /// The egress proxy's loopback port (ADR-0025): the one TCP port the jail may connect to
    #[arg(
        long,
        env = "MEDIATORE_EGRESS_PROXY_PORT",
        default_value_t = egress::DEFAULT_PORT
    )]
    pub egress_proxy_port: u16,
    /// The loopback port of the proxy's pull listener (ADR-0043 decision 3), used only for a claim whose image is on a
    /// registry the gateway places a credential for: root's puller reaches the registry through it. A port no jail
    /// rule lists.
    #[arg(
        long,
        env = "MEDIATORE_EGRESS_PULL_PORT",
        default_value_t = egress::DEFAULT_PULL_PORT
    )]
    pub egress_pull_port: u16,
    /// The most connections the workload may hold open to the egress proxy (ADR-0117 decisions 3 and 5): the claim's
    /// table refuses the next, and the proxy accepts no more at once. The proxy's own dials are capped at this and 64
    #[arg(
        long,
        env = "MEDIATORE_EGRESS_MAX_CONNECTIONS",
        default_value_t = net::DEFAULT_MAX_CONNECTIONS,
        value_parser = clap::value_parser!(u32).range(1..=16_384)
    )]
    pub egress_max_connections: u32,
    /// New connections per second the workload may open to the egress proxy once a burst of the open cap is spent
    /// (ADR-0117 decisions 3 and 5); the proxy's own dials may open twice as many
    #[arg(
        long,
        env = "MEDIATORE_EGRESS_CONNECTION_RATE",
        default_value_t = net::DEFAULT_CONNECTION_RATE,
        value_parser = clap::value_parser!(u32).range(1..=10_000)
    )]
    pub egress_connection_rate: u32,
    /// How long the pull may go with nothing read, in seconds (ADR-0063 decision 9): a registry, proxy or gateway that
    /// stalls fails the claim before the jail, with the registry named
    #[arg(long, env = "MEDIATORE_PULL_IDLE_SECS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    pub pull_idle_secs: u64,
    /// How long the whole pull may take, in seconds (ADR-0063 decision 9), and never past the claim's own deadline
    #[arg(long, env = "MEDIATORE_PULL_DEADLINE_SECS", default_value_t = 900, value_parser = clap::value_parser!(u64).range(1..))]
    pub pull_deadline_secs: u64,
    /// The pool's bootstrap list of egress gateways (ADR-0027 decision 4), one host:port
    /// per line, used when the broker lists none; absent on a pool with no gateway
    #[arg(long, env = "MEDIATORE_GATEWAYS_FILE", default_value = net::GATEWAYS_FILE)]
    pub gateways_file: PathBuf,
    /// The operator's trust file for signed policy bundles (ADR-0119): notaio's public keys and what must verify under
    /// them. Set, the file must exist. Unset, /etc/mediatore/bundle-trust.json is used when it is there, and without it
    /// no bundle is verified, which the guest warns about at every start
    #[arg(long, env = "MEDIATORE_BUNDLE_TRUST", value_name = "JSON")]
    pub bundle_trust: Option<PathBuf>,
    /// Where the installed-guest marker goes once the node is registered (banlieue
    /// ADR-0043, read by libvirt's provider through the guest agent; ADR-0019)
    #[arg(long, default_value = ready::PHASE_FILE)]
    pub phase_file: PathBuf,
    /// Dev only: send this SPIFFE ID as a header instead of doing mTLS
    #[cfg(feature = "dev")]
    #[arg(long, env = "MEDIATORE_DEV_SPIFFE_ID", hide = true)]
    pub dev_spiffe_id: Option<String>,
    /// Dev only: use this EK hash instead of reading the TPM (`--node-attestation tpm` only)
    #[arg(long, hide = true)]
    pub dev_ek_hash: Option<String>,
    /// Dev only: use this DMI UUID instead of reading sysfs
    #[arg(long, hide = true)]
    pub dev_dmi_uuid: Option<Uuid>,
    /// Dev only: stop after fetching the subject; no user, no jail
    #[arg(long, hide = true)]
    pub dev_skip_setup: bool,
}

/// The pull client for this guest: plain-HTTP registries and the operator's CA (a direct pool, ADR-0029). A pool with
/// gateways pulls through the claim's proxy (ADR-0063), which [`image::Puller::with_placed_registry`] adds per claim.
fn puller(
    plain_http: &[String],
    registry_ca: Option<&std::path::Path>,
    key_exchange: mediatore_proto::tls::KeyExchange,
) -> anyhow::Result<image::Puller> {
    let mut client = image::Puller::new(plain_http)?.with_key_exchange(key_exchange)?;
    if let Some(ca) = registry_ca {
        let pem =
            std::fs::read(ca).map_err(|e| anyhow::anyhow!("registry CA {}: {e}", ca.display()))?;
        client = client
            .with_registry_ca(&pem)
            .map_err(|e| anyhow::anyhow!("registry CA {}: {e}", ca.display()))?;
    }
    Ok(client)
}

/// The pull's bounds for one claim (ADR-0063 decision 9): the configured idle and whole-pull values, the whole pull cut
/// to what is left of the claim. A claim already past its deadline is not pulled at all.
fn pull_bounds(
    idle_secs: u64,
    deadline_secs: u64,
    claim_expires_at: jiff::Timestamp,
    now: jiff::Timestamp,
) -> anyhow::Result<image::PullBounds> {
    let left = claim_expires_at.duration_since(now);
    anyhow::ensure!(
        left.is_positive(),
        "the claim's deadline {claim_expires_at} has passed; nothing is pulled"
    );
    let left = std::time::Duration::try_from(left)?;
    Ok(image::PullBounds {
        idle: std::time::Duration::from_secs(idle_secs),
        deadline: std::time::Duration::from_secs(deadline_secs).min(left),
        ..image::PullBounds::default()
    })
}

/// Which registry, if any, the claim's image is pulled from through its egress proxy (ADR-0063 decision 1): with
/// gateways, always, by the claim's route for it, and a claim with no such route is refused (the broker refuses it
/// first, `registry_not_granted`); without gateways, only a registry a route serves (ADR-0043), `None` otherwise.
fn through_the_proxy(
    routes: &[mediatore_proto::Route],
    registry: &str,
    with_gateways: bool,
) -> anyhow::Result<Option<String>> {
    let host = egress::pull_registry(routes, registry);
    anyhow::ensure!(
        host.is_some() || !with_gateways,
        "the image's registry {registry} has no route on this claim: with gateways every pull goes through the claim's egress proxy and a gateway, never around them (ADR-0063 decision 1)"
    );
    Ok(host)
}

/// The pull settings that would reach a registry around the gateway, refused on a pool that names gateways (ADR-0063
/// decision 4): the relay's registry leg and plain HTTP to a registry on the segment.
fn refuse_bypasses(args: &GuestArgs, with_gateways: bool) -> anyhow::Result<()> {
    // The relay's registry leg is gone from every gateway, so the variable names nothing anywhere.
    anyhow::ensure!(
        args.relay_registries.is_empty(),
        "MEDIATORE_RELAY_REGISTRIES is set: the relay has no registry leg any more; the pull goes through the claim's egress proxy and a gateway; remove it (ADR-0063 decision 4)"
    );
    anyhow::ensure!(
        !with_gateways || args.plain_http_registries.is_empty(),
        "MEDIATORE_PLAIN_HTTP_REGISTRIES is set on a pool with gateways: the pull goes through the claim's egress proxy and a gateway, never around them; remove it (ADR-0063 decision 4)"
    );
    Ok(())
}

/// Refuse to start on a platform with no network segment outside the VM (ADR-0111 decision 5): there nothing
/// bounds guest root once it flushes the tables (R-13), so the guest never registers and the member is never
/// handed out. The firmware vendor decides, not `--provider`, which is an audit hint. The vendor is handed back for
/// the registration's provider hint. A guest that sets nothing up (`--dev-skip-setup`) builds no jail and runs no
/// workload, so there is nothing for a segment to bound: it is let through with a warning, which keeps the kind
/// tiers' node pods, which read their host's vendor, running on an EC2 host.
fn refuse_platform_without_segment(
    sys_vendor: String,
    chassis_asset_tag: &str,
    dev_skip_setup: bool,
) -> anyhow::Result<String> {
    if let Some(platform) = ready::platform_without_segment(&sys_vendor, chassis_asset_tag) {
        if dev_skip_setup {
            tracing::warn!(
                platform,
                "dev: the firmware names a platform with no network segment outside the VM; started only because no jail is set up (ADR-0111, ADR-0112)"
            );
            return Ok(sys_vendor);
        }
        anyhow::bail!(
            "the firmware names {platform}, a platform with no network segment outside the VM that mediatore has checked: guest root would be bounded by nothing mediatore can see, so this guest does not register there (ADR-0111, ADR-0112)"
        );
    }
    Ok(sys_vendor)
}

fn tmpfs_size(s: &str) -> Result<String, String> {
    if sandboxfs::size_is_valid(s) {
        Ok(s.to_string())
    } else {
        Err(format!(
            "{s:?} is not a tmpfs size (a number with k, m, g or %)"
        ))
    }
}

/// The hypervisor, as the command line names it.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum ProviderArg {
    /// `vSphere`.
    #[value(help = "VMware vSphere")]
    Vsphere,
    /// Cloud Hypervisor
    CloudHypervisor,
    /// libvirt (KVM)
    Libvirt,
}

impl From<ProviderArg> for Provider {
    fn from(p: ProviderArg) -> Self {
        match p {
            ProviderArg::Vsphere => Provider::Vsphere,
            ProviderArg::CloudHypervisor => Provider::CloudHypervisor,
            ProviderArg::Libvirt => Provider::Libvirt,
        }
    }
}

/// The node attestor, as the command line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum NodeAttestationArg {
    /// The TPM attestor: the node is its endorsement key's hash
    Tpm,
    /// The x509pop attestor: the node is its certificate's provider SAN and subject common name
    X509pop,
}

/// What this node tells the broker about how it attested: the top-level EK hash and no
/// attestation for a TPM node (byte for byte what every guest up to v0.4.0 sent, so an older
/// broker takes it), or the `x509pop` attestation and no EK hash (ADR-0049 decision 8).
///
/// Under `x509pop` the TPM is never opened and `--dev-ek-hash` is refused: the names come
/// from the node certificate or the guest does not start.
async fn node_attestation(args: &GuestArgs) -> anyhow::Result<(String, Option<Attestation>)> {
    match args.node_attestation {
        NodeAttestationArg::Tpm => {
            let ek_hash = if let Some(h) = &args.dev_ek_hash {
                h.clone()
            } else {
                std::fs::create_dir_all("/run/mediatore-guest")?;
                identity::ek_hash(&args.tpm).await?
            };
            Ok((ek_hash, None))
        }
        NodeAttestationArg::X509pop => {
            anyhow::ensure!(
                args.dev_ek_hash.is_none(),
                "--dev-ek-hash is for --node-attestation tpm; an x509pop node has no EK hash"
            );
            let names = identity::x509pop_names(&args.node_cert_dir)?;
            Ok((
                String::new(),
                Some(Attestation::X509pop {
                    provider: names.provider,
                    subject_cn: names.subject_cn,
                }),
            ))
        }
    }
}

/// Obtain the transport identity for this node. Fails closed: no Workload API, no client.
async fn connect(args: &GuestArgs) -> anyhow::Result<SandboxClient> {
    #[cfg(feature = "dev")]
    if let Some(id) = &args.dev_spiffe_id {
        return Ok(SandboxClient::dev_header(&args.mediatore_url, id));
    }
    SandboxClient::connect(
        &args.mediatore_url,
        &args.workload_api_socket.to_string_lossy(),
    )
    .await
}

/// Bring an `x509pop` node's registration up to the certificate as it is on disk now.
/// `mediatore node-cert renew` replaces the file beside a running guest, and a provider whose
/// identity changed (moved to another class) is issued a leaf under its new name: the agent
/// then attests under the new names, and a registration that kept sending the old ones would
/// be refused for as long as it retried. A TPM node's registration never changes.
///
/// # Errors
/// The certificate cannot be read or has no usable names: the same reason not to start.
fn refresh_attestation(args: &GuestArgs, reg: &mut NodeRegistration) -> anyhow::Result<()> {
    if args.node_attestation != NodeAttestationArg::X509pop {
        return Ok(());
    }
    let names = identity::x509pop_names(&args.node_cert_dir)?;
    let now = Some(Attestation::X509pop {
        provider: names.provider,
        subject_cn: names.subject_cn,
    });
    if reg.attestation != now {
        tracing::info!("the node certificate's names changed; registering under the new ones");
        reg.attestation = now;
    }
    Ok(())
}

/// Register this node until mediatore accepts it, each attempt with the node certificate's
/// names as they then are ([`refresh_attestation`]). A 409 is fatal: this node key (the EK,
/// or the x509pop identity) is already known under another VM, which is exactly the
/// cloned-TPM case, or under another agent ID.
async fn register(
    client: &SandboxClient,
    args: &GuestArgs,
    mut reg: NodeRegistration,
) -> anyhow::Result<NodeRegistered> {
    loop {
        refresh_attestation(args, &mut reg)?;
        match client.send(Method::POST, "/v1/nodes", Some(&reg)).await {
            Ok(r) if r.status().is_success() => return Ok(r.json().await?),
            Ok(r) if r.status() == reqwest::StatusCode::CONFLICT => {
                anyhow::bail!(
                    "node identity (EK or x509pop names) already registered for another VM, or under another agent ID: {}",
                    r.text().await.unwrap_or_default()
                );
            }
            Ok(r) => {
                tracing::warn!(status = %r.status(), "registration refused; retrying");
            }
            Err(e) => {
                tracing::warn!(error = %e, "mediatore unreachable; retrying");
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(REGISTER_RETRY_SECS)).await;
    }
}

/// Whether the broker says it held the call (`Preference-Applied: wait=<n>`, ADR-0092).
fn was_held(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get_all("preference-applied")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| {
            token
                .split_once('=')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("wait"))
        })
}

/// How long to wait before asking again after a `404 no_claim` that took `took` (ADR-0092
/// decision 5): not at all after a hold the broker says it kept and that lasted, the poll interval
/// after any other answer. A broker that says it held and answered in a blink is not trusted to
/// have: the guest never asks a broker in a loop with no pause.
fn pause_after_no_claim(held: bool, took: std::time::Duration) -> std::time::Duration {
    if held && took >= std::time::Duration::from_millis(900) {
        std::time::Duration::ZERO
    } else {
        std::time::Duration::from_secs(ME_POLL_SECS)
    }
}

/// The body of `response`, refused as soon as it passes `max` bytes.
async fn bounded(mut response: reqwest::Response, max: usize) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            body.len() + chunk.len() <= max,
            "the broker's answer is over {max} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The claim bound to this node: with a `verifier` only one that passed it, `None` when it was
/// refused and ended (ADR-0119); without, whatever the broker answers.
async fn subject(
    client: &SandboxClient,
    verifier: Option<&bundle::Verifier>,
) -> anyhow::Result<Option<Me>> {
    match verifier {
        Some(verifier) => verified_subject(client, verifier).await,
        None => wait_for_subject(client).await.map(Some),
    }
}

/// The claim bound to this node, once `verifier` has passed it (ADR-0119). `None` when it was
/// refused and the broker has the exit that ends it: nothing was built, and nothing is left to do.
///
/// # Errors
/// As [`wait_for_subject`], and a refusal the broker did not take: the claim then ends at its
/// deadline, refused each time the guest is started for it.
async fn verified_subject(
    client: &SandboxClient,
    verifier: &bundle::Verifier,
) -> anyhow::Result<Option<Me>> {
    let (me, refused) =
        match bundle::vetted(verifier, bundle::RETRY_PAUSE, || wait_for_subject(client)).await? {
            Ok(me) => return Ok(Some(me)),
            Err(refused) => refused,
        };
    let exit = mediatore_proto::GuestExit {
        code: None,
        signal: None,
        restarts: 0,
        reason: Some(mediatore_proto::ExitReason::PolicyRefused {
            error: refused.kind,
        }),
    };
    report::send_exit(client, &exit).await.map_err(|e| {
        anyhow::anyhow!("claim {} refused ({refused}), and the broker did not take the exit: it ends at its deadline: {e:#}", me.claim_uid)
    })?;
    tracing::error!(claim_uid = %me.claim_uid, kind = %refused.kind, detail = %refused.detail, "the claim was refused against its signed policy bundle and ended (ADR-0119)");
    Ok(None)
}

/// Wait until a claim is bound to this node: one call the broker holds until then (ADR-0092), asked
/// again as it ends; against a broker that does not hold, a poll every [`ME_POLL_SECS`].
async fn wait_for_subject(client: &SandboxClient) -> anyhow::Result<Me> {
    let prefer = format!("wait={ME_HOLD_SECS}");
    loop {
        let began = std::time::Instant::now();
        let pause = match client
            .send_with_headers(
                CallClass::Stream,
                Method::GET,
                "/v1/me",
                None::<&()>,
                &[("prefer", prefer.as_str())],
            )
            .await
        {
            Ok(r) if r.status().is_success() => {
                return Ok(serde_json::from_slice(&bounded(r, ME_MAX_BYTES).await?)?);
            }
            Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => {
                tracing::debug!("no claim bound yet");
                pause_after_no_claim(was_held(r.headers()), began.elapsed())
            }
            Ok(r) => {
                anyhow::bail!(
                    "/v1/me refused: {} {}",
                    r.status(),
                    r.text().await.unwrap_or_default()
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "mediatore unreachable; retrying");
                std::time::Duration::from_secs(ME_POLL_SECS)
            }
        };
        tokio::time::sleep(pause).await;
    }
}

/// The teardown after the claim's run. After a trip the claim's table is the cut and stays
/// (ADR-0069 decision 7); with the hold on (`traps.quarantine`, ADR-0079 decision 2) the claim's
/// files stay too, frozen read-only and noexec, and the guest says so once.
async fn tear_down(sandbox_root: &std::path::Path, me: &Me, users: &[&str], tripped: bool) {
    let quarantine = me.traps.as_ref().is_some_and(|t| t.quarantine);
    supervise::teardown_held(sandbox_root, users, tripped, quarantine).await;
    if tripped && quarantine {
        tracing::warn!(
            claim_uid = %me.claim_uid,
            "the VM may be held for the operator after this trip: the sandbox uid is cut and dead, its files kept read-only and noexec; the guest starts nothing more, and the VM's destruction takes the files (ADR-0079)"
        );
    }
}

/// The claim's users and their ids (ADR-0110): the sandbox user the jail runs as, and the user
/// the egress proxy runs as (its own, or the sandbox user on a broker that names none).
#[derive(Debug, Clone)]
struct ClaimIds {
    /// The sandbox user's name.
    sandbox: String,
    /// Its uid.
    uid: u32,
    /// Its gid.
    gid: u32,
    /// The proxy's user's name: [`Self::sandbox`] when the claim entry selects the sandbox user.
    proxy: String,
    /// Its uid.
    puid: u32,
    /// Its gid.
    pgid: u32,
}

impl ClaimIds {
    /// Both names, the sandbox user's first: what the teardown kills and removes.
    fn users(&self) -> [&str; 2] {
        [self.sandbox.as_str(), self.proxy.as_str()]
    }

    /// Whether the proxy runs as a user of its own.
    fn split(&self) -> bool {
        self.puid != self.uid
    }
}

/// The user the egress proxy runs as: the one the entry selects when the broker names it,
/// checked to be the subject's (ADR-0110 decision 3); the sandbox user when the broker names
/// none, since the entry then selects the sandbox user and no other user could fetch the SVID.
///
/// # Errors
/// A proxy user that is not the subject's: the claim is refused.
fn proxy_user_of(me: &Me, username: &str) -> anyhow::Result<String> {
    if let Some(proxy) = me.proxy_username().map_err(anyhow::Error::msg)? {
        return Ok(proxy);
    }
    tracing::warn!(
        claim_uid = %me.claim_uid,
        "the broker names no proxy user: the claim entry selects the sandbox user, so the egress proxy runs as the workload's uid until the broker and the node record carry it (ADR-0110)"
    );
    Ok(username.to_owned())
}

/// The claim's users, created if they are not there, with their ids (ADR-0110 decision 1): one
/// user when the proxy runs as the sandbox user.
async fn claim_ids(me: &Me, username: &str, proxy_username: &str) -> anyhow::Result<ClaimIds> {
    let (uid, gid) = sandbox_user(me, username).await?;
    let proxy_ids = if proxy_username == username {
        (uid, gid)
    } else {
        sandbox_user(me, proxy_username).await?
    };
    Ok(ClaimIds {
        sandbox: username.to_owned(),
        uid,
        gid,
        proxy: proxy_username.to_owned(),
        puid: proxy_ids.0,
        pgid: proxy_ids.1,
    })
}

/// A user of the claim's subject: created if it is not there, and its uid and gid.
async fn sandbox_user(me: &Me, username: &str) -> anyhow::Result<(u32, u32)> {
    user::ensure(&me.subject, username).await?;
    Ok((user::uid(username).await?, user::gid(username).await?))
}

/// Log which identity the node registers.
fn say_identity(reg: &NodeRegistration) {
    match &reg.attestation {
        Some(Attestation::X509pop {
            provider,
            subject_cn,
        }) => {
            tracing::info!(attestation = "x509pop", %provider, %subject_cn, dmi = %reg.dmi_uuid, "node identity read from the node certificate");
        }
        _ => {
            tracing::info!(attestation = "tpm", ek_hash = %reg.ek_hash, dmi = %reg.dmi_uuid, "node identity computed");
        }
    }
}

/// What this guest registers: how its agent attested, the VM's DMI UUID, the hostname and
/// the hypervisor, the width of the sandbox usernames it creates (ADR-0101 decision 3), and
/// that it runs the egress proxy as a user of its own (ADR-0110 decision 3), so the broker
/// selects that user on the node's claim entries.
fn registration(
    ek_hash: String,
    attestation: Option<Attestation>,
    dmi_uuid: Uuid,
    hostname: String,
    provider: Option<mediatore_proto::Provider>,
) -> NodeRegistration {
    NodeRegistration {
        ek_hash,
        attestation,
        dmi_uuid,
        hostname,
        provider,
        username_hash_len: Some(mediatore_proto::USERNAME_HASH_LEN_DECLARED),
        proxy_user: true,
    }
}

/// Run the guest role: register, wait for a claim, set up the user and the jail, supervise
/// until the deadline, tear down.
pub async fn run(args: GuestArgs) -> anyhow::Result<()> {
    // 0. Before anything registers: a platform with no segment outside the VM is refused (ADR-0111, ADR-0112), and so is, on a
    //    pool with gateways, an env file that still names a way to a registry around the claim's proxy (ADR-0063).
    let sys_vendor = refuse_platform_without_segment(
        ready::sys_vendor(),
        &ready::chassis_asset_tag(),
        args.dev_skip_setup,
    )?;
    refuse_bypasses(
        &args,
        !net::bootstrap_gateways(&args.gateways_file)?.is_empty(),
    )?;
    // The keys this VM verifies policy bundles with, before it is a member anyone can be handed (ADR-0119 decision 4).
    let verifier = bundle::load(args.bundle_trust.as_deref())?;
    // 1. Who am I, as a node.
    let (ek_hash, attestation) = node_attestation(&args).await?;
    let dmi_uuid = match args.dev_dmi_uuid {
        Some(u) => u,
        None => identity::dmi_uuid()?,
    };
    let reg = registration(
        ek_hash,
        attestation,
        dmi_uuid,
        identity::hostname().unwrap_or_else(|_| "unknown".into()),
        args.provider
            .map(Into::into)
            .or_else(|| ready::provider_of(&sys_vendor)),
    );
    say_identity(&reg);

    // 2. Talk to mediatore. Fail closed without a transport identity.
    let client = Arc::new(connect(&args).await?.verifying_bundles(verifier.is_some()));
    let registered = register(&client, &args, reg).await?;
    tracing::info!(node_id = %registered.node_id, "node registered");
    // The pool VM's segment reader (ADR-0070 decision 4): for the guest's life, a no-op where no host table is loaded.
    let _segment = segment::spawn(
        Arc::new(trip::BrokerTripSink::new(client.clone())),
        std::time::Duration::from_secs(60),
    );
    // Only now is this member ready for a claim (ADR-0019): attested (the SVID came from
    // the agent) and known to mediatore as a node. Tell the pool, on whatever channel the
    // hypervisor reads. Not fatal: a member that cannot say so is never handed out.
    ready::announce(&ready::Channels::detect(args.phase_file.clone()))
        .await
        .log();

    // 3. Wait for a claim, then learn who the sandbox is for.
    let Some(me) = subject(&client, verifier.as_ref()).await? else {
        return Ok(());
    };
    // The name the claim entry selects, as the broker names it (ADR-0101 decision 3), once
    // it is checked to be the subject's.
    let username = me.sandbox_username().map_err(anyhow::Error::msg)?;
    let proxy_username = proxy_user_of(&me, &username)?;
    tracing::info!(
        claim_uid = %me.claim_uid,
        subject = %me.subject.id,
        user = %username,
        proxy_user = %proxy_username,
        expires_at = %me.expires_at,
        egress = me.egress.len(),
        routes = me.routes.len(),
        gateways = me.gateways.len(),
        registry_credential = me.registry_credential.as_ref().map(|c| c.host.as_str()),
        "subject fetched"
    );
    if args.dev_skip_setup {
        tracing::warn!("dev: skipping user creation and jail; done");
        return Ok(());
    }

    // 4. What the claim asks for, checked before anything is built.
    anyhow::ensure!(
        !me.workload.args.is_empty(),
        "claim has no workload command to run"
    );
    let reference: mediatore_proto::image::ImageReference = me
        .workload
        .image
        .parse()
        .map_err(|e| anyhow::anyhow!("claim workload image: {e}"))?;
    // The pinned path (ADR-0014 decision 5), not `current_exe`: what the node entry selects
    // is what the workload gets, and a guest started from elsewhere mounts nothing else.
    anyhow::ensure!(
        args.agent_binary.is_file(),
        "agent binary {} is not a file; the jail needs the pinned binary",
        args.agent_binary.display()
    );
    let mut lap = Lap::new(me.claim_uid);
    let ids = claim_ids(&me, &username, &proxy_username).await?;
    lap.done("user");

    // 5. Build and run the sandbox, then tear down. Also tear down on an error: no
    //    partial-trust mode.
    let mut tripped = false;
    let result = serve_claim(&args, &client, &me, &ids, &reference, lap, &mut tripped).await;
    tear_down(&args.sandbox_root, &me, &ids.users(), tripped).await;
    match result {
        // The pull failed and the broker has the exit that ends the claim (ADR-0076 decision 4):
        // the guest stops without a failure, so systemd does not start it again to pull for a
        // claim that is being released.
        Err(e)
            if e.downcast_ref::<PullEnded>()
                .is_some_and(|p| p.acknowledged) =>
        {
            tracing::error!(error = %format!("{e:#}"), "the claim's image could not be pulled; the claim was ended (ADR-0076)");
            Ok(())
        }
        other => other,
    }
}

/// The pull failed for good and the guest ended the claim for it (ADR-0076 decision 4), on top
/// of the last pull error. `acknowledged`: the broker has the exit.
#[derive(Debug, thiserror::Error)]
#[error(
    "the claim's image could not be pulled after {attempts} attempts ({error}); {}",
    if *acknowledged { "the claim was ended with that reason" } else { "the broker was not told, the claim ends at its deadline" }
)]
pub struct PullEnded {
    /// Attempts made.
    pub attempts: u32,
    /// The last one's kind.
    pub error: mediatore_proto::PullError,
    /// Whether `POST /v1/me/exit` was taken.
    pub acknowledged: bool,
}

/// The pull's attempts (ADR-0076 decision 1): `rootfs` and the staging directory emptied before
/// each attempt after the first, and each failure said on the claim's output stream when the
/// claim ships it (`lines`).
#[allow(clippy::too_many_arguments)] // the pull's own inputs and the plan; a struct would only rename them
async fn pull_attempts(
    client: &image::Puller,
    credential: Option<&mediatore_proto::RegistryCredential>,
    me: &Me,
    reference: &mediatore_proto::image::ImageReference,
    layout: &sandboxfs::Layout,
    plan: &pull::Plan,
    lines: &mut Option<logs::GuestLines>,
) -> Result<image::Pulled, pull::Failure> {
    let mut say = |line: &str| {
        if let Some(lines) = lines.as_mut() {
            lines.say(line);
        }
    };
    pull::attempts(plan, &reference.registry, &mut say, |n| async move {
        if n > 1 {
            pull::empty_dir(&layout.rootfs)?;
            pull::empty_dir(&layout.layers)?;
        }
        pull_image(client, credential, me, reference, layout).await
    })
    .await
}

/// End the claim for a pull that failed for good (ADR-0076 decision 4): what was said of it on
/// the output stream goes first (bounded), then `POST /v1/me/exit` with the reason. Always an
/// error, [`PullEnded`] over the last pull error, so that the teardown runs and `run` decides
/// how the guest stops.
async fn end_for_pull(
    client: &SandboxClient,
    me: &Me,
    failure: pull::Failure,
    shipping: Option<(Arc<logs::Queue>, logs::Shipping)>,
) -> anyhow::Result<()> {
    if let Some((_, shipping)) = shipping {
        let flushed = shipping.flush(logs::FLUSH_TIMEOUT).await;
        tracing::info!(claim_uid = %me.claim_uid, flushed, "the pull's lines flushed");
    }
    let exit = mediatore_proto::GuestExit {
        code: None,
        signal: None,
        restarts: 0,
        reason: Some(failure.reason()),
    };
    let acknowledged = match report::send_exit(client, &exit).await {
        Ok(()) => {
            tracing::warn!(claim_uid = %me.claim_uid, attempts = failure.attempts, error = failure.error.as_str(), "the image could not be pulled: the broker has the exit and releases the claim (ADR-0076)");
            true
        }
        Err(e) => {
            tracing::warn!(claim_uid = %me.claim_uid, error = %e, "the pull's exit did not reach the broker; the claim ends at its deadline");
            false
        }
    };
    Err(failure.last.context(PullEnded {
        attempts: failure.attempts,
        error: failure.error,
        acknowledged,
    }))
}

/// Pull the claim's image and say so. `credential` is the operator's pull credential (ADR-0022), `None` for a
/// registry the gateway places a credential for (ADR-0043): the VM presents nothing there.
async fn pull_image(
    client: &image::Puller,
    credential: Option<&mediatore_proto::RegistryCredential>,
    me: &Me,
    reference: &mediatore_proto::image::ImageReference,
    layout: &sandboxfs::Layout,
) -> anyhow::Result<image::Pulled> {
    let pulled = client
        .pull(reference, credential, &layout.rootfs, &layout.layers)
        .await?;
    tracing::info!(
        claim_uid = %me.claim_uid,
        image = %reference,
        image_digest = %pulled.digest,
        layers = pulled.layers,
        bytes = pulled.bytes,
        "workload image pulled"
    );
    Ok(pulled)
}

/// Tmpfs, rootfs, ruleset, egress proxy, jail (ADR-0021 decision 5, ADR-0025), then
/// supervise until the deadline. No jail without the ruleset (ADR-0020 decision 5) or
/// without the proxy (ADR-0025 decision 1), no ruleset without the rootfs.
///
/// With `traps` in `GET /v1/me` under `shadow` or `enforce` the claim's tripwire is armed
/// before the proxy and the jail ([`arm`], ADR-0069): under `enforce` a failure to arm is
/// returned before any jail starts; under `shadow` the claim runs unarmed. `tripped` is set
/// once a trip has cut the sandbox uid off: the caller's teardown must then keep the table.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // one straight line of steps, each logged; splitting it would hide the order
async fn serve_claim(
    args: &GuestArgs,
    client: &Arc<SandboxClient>,
    me: &Me,
    ids: &ClaimIds,
    reference: &mediatore_proto::image::ImageReference,
    mut lap: Lap,
    tripped: &mut bool,
) -> anyhow::Result<()> {
    let (username, uid, gid) = (ids.sandbox.as_str(), ids.uid, ids.gid);
    let tmpfs = sandboxfs::Tmpfs {
        root: args.sandbox_root.clone(),
        size: args.sandbox_size.clone(),
    };
    tmpfs.mount().await?;
    // The proxy's files are its user's, out of the sandbox user's reach (ADR-0110 decision 5).
    let layout = sandboxfs::prepare_split(&args.sandbox_root, (uid, gid), (ids.puid, ids.pgid))?;
    // The proxy's files on a tmpfs of their own, bounded, out of the workload's space (ADR-0117 decision 1).
    sandboxfs::EgressTmpfs {
        dir: layout.egress.clone(),
        owner: (ids.puid, ids.pgid),
    }
    .mount()
    .await?;
    lap.done("tmpfs");
    let bounds = pull_bounds(
        args.pull_idle_secs,
        args.pull_deadline_secs,
        me.expires_at,
        jiff::Timestamp::now(),
    )?;
    let registry_client = puller(
        &args.plain_http_registries,
        args.registry_ca.as_deref(),
        args.registry_key_exchange,
    )?
    .with_bounds(bounds)?;
    // Every attempt at the pull shares its deadline (ADR-0076 decision 1).
    let plan = pull::Plan::new(bounds.deadline);
    // The claim's output, when it asked for it (ADR-0045 decision 1), is shipped from before the
    // pull: what the pull did is the owner's first lines (ADR-0076 decision 2).
    let shipping = me.workload.logs.then(|| {
        let queue = Arc::new(logs::Queue::default());
        let sink: Arc<dyn logs::LogSink> =
            Arc::new(logs::BrokerSink::new(client.clone(), me.claim_uid));
        let shipping = logs::Shipping::start(queue.clone(), sink, logs::ShipperConfig::default());
        (queue, shipping)
    });
    let mut lines = shipping
        .as_ref()
        .map(|(queue, _)| logs::GuestLines::new(queue.clone()));
    // The gateways (ADR-0028 decision 6, ADR-0027 decision 4): the broker's list, or the
    // pool's bootstrap file when the broker has none, or neither and the proxy dials
    // directly. Which one decides the ruleset's shape and the proxy's dialer alike.
    let bootstrap = net::bootstrap_gateways(&args.gateways_file)?;
    let (gateways, source) = net::choose_gateways(&me.gateways, &bootstrap);
    match source {
        net::GatewaySource::Broker if !bootstrap.is_empty() && bootstrap != gateways => {
            tracing::info!(
                claim_uid = %me.claim_uid,
                broker = gateways.len(),
                bootstrap = bootstrap.len(),
                "the broker's gateways replace the pool's bootstrap list (ADR-0027 decision 4)"
            );
        }
        net::GatewaySource::Broker => {}
        net::GatewaySource::Bootstrap => tracing::info!(
            claim_uid = %me.claim_uid,
            file = %args.gateways_file.display(),
            gateways = gateways.len(),
            "the broker lists no gateway: the pool's bootstrap list is used (ADR-0027 decision 4)"
        ),
        net::GatewaySource::None => tracing::warn!(
            claim_uid = %me.claim_uid,
            "the environment lists no egress gateway: the proxy dials its upstreams directly and the ruleset admits the audiences' endpoints and DNS"
        ),
    }
    // With gateways every pull goes through the claim's own egress proxy and a gateway, decided there like any egress
    // (ADR-0063 decision 1): it waits for the proxy. Without gateways, a registry the gateway places a credential for
    // (ADR-0043) is pulled the same way, and every other registry here, as it always was.
    let pull_host = through_the_proxy(
        &me.routes,
        &reference.registry,
        source != net::GatewaySource::None,
    )?;
    let early = if pull_host.is_none() {
        match pull_attempts(
            &registry_client,
            me.registry_credential.as_ref(),
            me,
            reference,
            &layout,
            &plan,
            &mut lines,
        )
        .await
        {
            Ok(pulled) => {
                lap.done("pull_direct");
                Some(pulled)
            }
            Err(failure) => return end_for_pull(client, me, failure, shipping).await,
        }
    } else {
        None
    };
    let ruleset = net::Ruleset::resolve(
        uid,
        &args.mediatore_url,
        &me.egress,
        &gateways,
        Path::new(net::RESOLV_CONF),
        args.egress_proxy_port,
    )
    .await?;
    lap.done("ruleset_resolve");
    // A gateway-placed route's request goes from the proxy to `gateway:INJECT_PORT` (ADR-0040
    // decision 7): the proxy's table names that port at each gateway for a claim that has such
    // a route, and for no other.
    let inject_ports = egress::inject_ports(&me.routes);
    let ruleset = ruleset.with_inject_ports(&gateways, &inject_ports)?;
    // The proxy on a uid of its own (ADR-0110 decision 4): the workload's uid keeps the proxy's
    // port, and what the proxy dials is the proxy's uid's.
    let ruleset = if ids.split() {
        ruleset.with_proxy_uid(ids.puid)?
    } else {
        ruleset
    };
    // Each uid's connections counted and rated in the table (ADR-0117 decision 3).
    let limits = net::ConnLimits::new(args.egress_max_connections, args.egress_connection_rate)?;
    let ruleset = ruleset.with_limits(limits);
    if !inject_ports.is_empty() {
        tracing::info!(
            claim_uid = %me.claim_uid,
            ports = ?inject_ports,
            gateways = gateways.len(),
            "gateway-placed routes: the proxy may reach each gateway's inject port (ADR-0040 decision 7)"
        );
    }
    // The proxy's inputs (ADR-0025, ADR-0028): the routes, the gateways and a fresh
    // phantom, in files of the proxy's user outside the jail (ADR-0110 decision 5); the
    // phantom also goes to the jail through nsjail's environment.
    let phantom = egress::Phantom::generate()?;
    let routes = egress::Routes::new(me.routes.clone())?;
    if routes.is_empty() {
        tracing::warn!(claim_uid = %me.claim_uid, "the claim has no routes: the jail reaches nowhere");
    }
    let files = egress::write_files(
        &layout.egress,
        &me.routes,
        &gateways,
        &phantom,
        ids.puid,
        ids.pgid,
    )?;
    let listen = std::net::SocketAddr::from(([127, 0, 0, 1], args.egress_proxy_port));
    let proxy_args = egress::command_args(
        listen,
        &args.mediatore_url,
        &args.workload_api_socket.to_string_lossy(),
        &files,
        &egress::UpstreamArgs {
            ca: args.egress_ca.clone(),
            min_tls: args.egress_min_tls,
        },
    );
    let pull_addr = std::net::SocketAddr::from(([127, 0, 0, 1], args.egress_pull_port));
    let mut proxy_args = proxy_args;
    // The proxy holds no more at once than the table admits (ADR-0117 decision 4).
    proxy_args.extend(egress::limit_args(limits.concurrent));
    if let Some(host) = &pull_host {
        // The pull port must be one no jail rule lists: not the proxy's, and not a port of any destination the
        // sandbox uid's table names (Landlock admits a listed port at any address; the table is what pins the address).
        anyhow::ensure!(
            args.egress_pull_port != args.egress_proxy_port
                && !ruleset
                    .allow
                    .iter()
                    .any(|(_, p)| *p == args.egress_pull_port),
            "the pull port {} is the proxy's or a destination's: choose another (MEDIATORE_EGRESS_PULL_PORT)",
            args.egress_pull_port
        );
        proxy_args.extend(egress::pull_args(pull_addr, host));
        tracing::info!(
            claim_uid = %me.claim_uid,
            registry = %host,
            %pull_addr,
            "the image is pulled through the claim's egress proxy and a gateway, no credential on this VM (ADR-0043, ADR-0063)"
        );
    }
    if args.egress_min_tls != mediatore_proto::tls::UpstreamTls::Tls13 {
        tracing::warn!(
            min_tls = %args.egress_min_tls,
            "the egress proxy accepts TLS {} from the hosts a policy lists: a weaker upstream than the default 1.3",
            args.egress_min_tls
        );
    }
    // The claim's traps (ADR-0069), when the broker asks for them: the draw, the decoy ports in the ruleset, the planted
    // home, the listeners and the trap socket, in `arm`'s order. With none asked, the ruleset is loaded as ever.
    let arming = arm::requested(me.traps.as_ref()).map(|(mode, policy)| arm::Arming {
        policy,
        mode,
        uid,
        gid,
        proxy_uid: ids.puid,
        routes: &me.routes,
        proxy_port: args.egress_proxy_port,
        pull_port: args.egress_pull_port,
        sandbox_root: &args.sandbox_root,
        socket_dir: Path::new(mediatore_proto::trip::TRAP_SOCKET_DIR),
        sink: Arc::new(trip::BrokerTripSink::new(client.clone())),
    });
    // What the log line below says of the ruleset is the claim's own: never how many decoys were drawn.
    let destinations = ruleset.allow.len();
    let mut loaded = arm::load(arming.as_ref(), ruleset).await?;
    lap.done("ruleset_load");
    let (ruleset, sha256) = (loaded.ruleset.clone(), loaded.sha256.clone());
    if let Some(mode) = loaded.mode() {
        tracing::info!(claim_uid = %me.claim_uid, mode = mode.as_str(), "the claim's traps are armed (ADR-0069)");
    }
    tracing::info!(
        claim_uid = %me.claim_uid,
        user = username,
        uid,
        proxy_uid = ids.puid,
        shape = %ruleset.shape,
        destinations,
        resolvers = ruleset.dns.len(),
        proxy_port = ruleset.proxy_port,
        max_connections = limits.concurrent,
        connection_rate = limits.per_second,
        ruleset_sha256 = %sha256,
        "sandbox ruleset loaded"
    );
    // The proxy before the jail: the workload's only route out must exist when its first
    // instruction runs (ADR-0025 decision 1). For a gateway-placed registry it is also the pull's route, so it starts
    // before the pull (ADR-0043 decision 3).
    let mut proxy = loaded
        .start_proxy(arm::ProxyStart {
            binary: &args.agent_binary,
            args: &proxy_args,
            uid: ids.puid,
            gid: ids.pgid,
            ready: std::time::Duration::from_secs(PROXY_READY_SECS),
        })
        .await?;
    // The proxy reports ready once it holds the claim's SVID: this stage includes the wait for the SPIRE entry to reach the agent.
    lap.done("proxy_ready");
    tracing::info!(
        claim_uid = %me.claim_uid,
        pid = proxy.id(),
        user = %ids.proxy,
        %listen,
        routes = routes.len(),
        gateways = gateways.len(),
        gateways_from = ?source,
        "egress proxy ready"
    );
    let pulled = if let Some(pulled) = early {
        pulled
    } else {
        let host = pull_host.as_deref().unwrap_or_default();
        let placed = match registry_client
            .clone()
            .with_placed_registry(host, pull_addr)
        {
            Ok(placed) => placed,
            Err(e) => {
                let _ = proxy.start_kill();
                let _ = proxy.wait().await;
                return Err(e);
            }
        };
        // No credential: the gateway places it. A pull that fails for good ends the claim, with the proxy.
        match pull_attempts(&placed, None, me, reference, &layout, &plan, &mut lines).await {
            Ok(p) => {
                lap.done("pull_via_proxy");
                p
            }
            Err(failure) => {
                let _ = proxy.start_kill();
                let _ = proxy.wait().await;
                *tripped = loaded.cause().is_some();
                if *tripped {
                    // A trip ended the claim during the pull: its report ends it, and no exit is sent (ADR-0069).
                    return Err(failure.last);
                }
                return end_for_pull(client, me, failure, shipping).await;
            }
        }
    };
    // What ran, to the record (ADR-0029 decision 5): the image's digest, the sandbox
    // table's hash, the host table as nft lists it. The record's, not the jail's gate.
    let guest_report = mediatore_proto::GuestReport {
        image_digest: pulled.digest.clone(),
        sandbox_ruleset_sha256: sha256.clone(),
        host_table: report::host_table(ruleset.shape == net::Shape::Gateways).await,
        stages: lap.report_stages(),
    };
    let reported = report::send(client, &guest_report).await;
    lap.done("report");
    // The owner's own output opens with where the setup went, before the workload's first line (ADR-0094).
    say_setup(&mut lines, &lap, &reference.registry, &pulled.timings);
    match reported {
        Ok(()) => tracing::info!(
            claim_uid = %me.claim_uid,
            image_digest = %guest_report.image_digest,
            host_table = ?guest_report.host_table,
            "report recorded at the broker"
        ),
        Err(e) => tracing::warn!(
            claim_uid = %me.claim_uid,
            error = %e,
            "the report did not reach the broker; the record will show none"
        ),
    }
    // The jail's uid and gid named in the workload's own /etc, so a program that looks up its
    // user finds one (ADR-0118). A refusal leaves the claim as it ran before: no entry.
    match crate::passwd::name_jail_user(&layout.rootfs, uid, gid, jail::JAIL_HOME) {
        Ok(named) => tracing::info!(
            claim_uid = %me.claim_uid,
            uid,
            gid,
            passwd = ?named.passwd,
            group = ?named.group,
            "the jail user is named in the rootfs"
        ),
        Err(e) => tracing::warn!(
            claim_uid = %me.claim_uid,
            uid,
            gid,
            error = %e,
            "the jail user is not named in the rootfs; lookups of it will fail"
        ),
    }
    let spec = jail::JailSpec {
        user: username.to_string(),
        rootfs: layout.rootfs,
        work: layout.work,
        tmp: layout.tmp,
        home: loaded.jail_home(&args.sandbox_root, uid, gid)?,
        shm: layout.shm,
        agent_binary: args.agent_binary.clone(),
        argv: me.workload.args.clone(),
        rlimit_as_mib: jail::DEFAULT_RLIMIT_AS_MIB,
        proxy_port: args.egress_proxy_port,
        phantom,
        traps: loaded.jail_traps(),
    };
    // The workload's output, when the claim asked for it (ADR-0045 decision 1): tee'd,
    // redacted (the phantom and every other credential the jail was given, decision 2) and
    // shipped over the node SVID; without the opt-in the jail inherits the console as before.
    // The guest's own lines (the pull's) took the first `seq`s; the workload's continue after them.
    let after = lines.as_ref().map_or(0, logs::GuestLines::last_seq);
    let shipping = shipping.map(|(queue, shipping)| {
        let capture =
            Arc::new(logs::Capture::new(spec.secret_values(), queue).continuing_after(after));
        tracing::info!(claim_uid = %me.claim_uid, logs = true, "workload output captured, redacted and shipped to the broker (ADR-0045)");
        (capture, shipping)
    });
    let result = supervise::run(
        &spec,
        &ids.proxy,
        me.expires_at,
        &mut proxy,
        me.workload.restart,
        shipping.as_ref().map(|(c, _)| c),
        loaded.tripped(),
    )
    .await;
    // From a trip on, the claim's table is the cut (ADR-0069 decision 7): the teardown keeps it. A trip is what ended
    // the run whatever the supervision returned in the same instant (the deadline, the workload's own exit, the proxy):
    // before anything is reported or torn down, a use still on its way and a cut still in `nft` are waited for
    // (bounded), so a workload that takes a trap and exits at once is the tripped run (decision 12 of 2026-11-27).
    let cause = loaded.settle().await;
    *tripped = cause.is_some();
    let ended_by_trip = cause.is_some();
    if ended_by_trip && !matches!(result, Ok(supervise::Outcome::Tripped)) {
        tracing::warn!(claim_uid = %me.claim_uid, "the run ended as a trap was used: it is the tripped run, no exit is reported (ADR-0069 decision 7)");
    }
    // What is still queued goes before the exit is reported, bounded: the exit releases
    // the claim and the broker drops a batch after it (ADR-0045 decision 8). After a trip the last line names the
    // trap (its kind and name, never a target or a value) and the flush has two seconds (ADR-0069 decision 7 step 4).
    if let Some((capture, shipping)) = shipping {
        let mut within = logs::FLUSH_TIMEOUT;
        if let Some(cause) = &cause {
            capture.notice(&cause.final_line());
            within = trip::FINAL_FLUSH;
        }
        let flushed = shipping.flush(within).await;
        tracing::info!(claim_uid = %me.claim_uid, flushed, "workload output flushed");
    }
    // The proxy ends with the claim, whichever way it ended.
    if let Err(e) = proxy.start_kill() {
        tracing::debug!(error = %e, "egress proxy already gone");
    }
    let _ = proxy.wait().await;
    if ended_by_trip {
        // No exit is reported for a tripped run: the trip report ends the claim (ADR-0069 decision 9). It is retried
        // until the broker has it or refuses it for good, for at most `REPORT_WAIT`; the cut and the kill are done and
        // wait on nothing, and the teardown keeps the cut and the user either way.
        if loaded.reported_within(trip::REPORT_WAIT).await {
            tracing::warn!(claim_uid = %me.claim_uid, "the run was ended by a tripwire and the broker was told (ADR-0069)");
        } else {
            tracing::error!(
                claim_uid = %me.claim_uid,
                waited_secs = trip::REPORT_WAIT.as_secs(),
                "the run was ended by a tripwire and the broker did not acknowledge the report in time: the teardown goes ahead, the cut and the user stay, and the claim ends at its deadline if the report never arrives"
            );
        }
    } else if loaded.is_armed() {
        // Uses that ended nothing (`would_trip`, `reported`) are not lost with the claim.
        let flushed = loaded.flush().await;
        tracing::info!(claim_uid = %me.claim_uid, flushed, "pending tripwire events flushed");
    }
    // A workload done by its restart policy: the broker ends the claim (ADR-0033
    // decision 2). Said once, bounded; the deadline still bounds the claim if unheard.
    if let (false, Ok(supervise::Outcome::WorkloadDone { status, restarts })) =
        (ended_by_trip, &result)
    {
        use std::os::unix::process::ExitStatusExt as _;
        let exit = mediatore_proto::GuestExit {
            code: status.code(),
            signal: status.signal(),
            restarts: *restarts,
            reason: None,
        };
        match report::send_exit(client, &exit).await {
            Ok(()) => {
                tracing::info!(claim_uid = %me.claim_uid, code = ?exit.code, signal = ?exit.signal, restarts = exit.restarts, "workload exit recorded at the broker; the claim is released");
            }
            Err(e) => {
                tracing::warn!(claim_uid = %me.claim_uid, error = %e, "the exit did not reach the broker; the claim ends at its deadline");
            }
        }
    }
    result.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    /// ADR-0092 decision 5: a `404` the broker held for the whole of its hold is asked again at
    /// once; one it answered at once (an older broker, a broker at its limit, or one that says it
    /// held and did not) waits the poll interval first, so the guest never spins on the broker.
    #[test]
    fn a_no_claim_is_asked_again_at_once_only_after_a_real_hold() {
        let poll = Duration::from_secs(super::ME_POLL_SECS);
        assert_eq!(
            super::pause_after_no_claim(true, Duration::from_secs(25)),
            Duration::ZERO
        );
        assert_eq!(
            super::pause_after_no_claim(true, Duration::from_secs(1)),
            Duration::ZERO
        );
        assert_eq!(
            super::pause_after_no_claim(true, Duration::from_millis(40)),
            poll
        );
        assert_eq!(
            super::pause_after_no_claim(false, Duration::from_secs(25)),
            poll
        );
        assert_eq!(super::pause_after_no_claim(false, Duration::ZERO), poll);
    }

    /// The answer says it held the call when it carries `Preference-Applied: wait=<n>`.
    #[test]
    fn a_held_answer_is_one_that_carries_preference_applied() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert!(!super::was_held(&headers));
        headers.insert("preference-applied", "return=minimal".parse().unwrap());
        assert!(
            !super::was_held(&headers),
            "another preference is not a hold"
        );
        headers.insert("preference-applied", "wait=25".parse().unwrap());
        assert!(super::was_held(&headers));
        headers.insert(
            "preference-applied",
            "respond-async, wait=3".parse().unwrap(),
        );
        assert!(super::was_held(&headers));
    }

    /// ADR-0094 decisions 1 and 4: a claim that asked for output is told each stage of its setup, in the
    /// order they ran, then its pull, as the guest's own lines under the first sequence numbers; a claim
    /// that did not is told nothing.
    #[test]
    fn a_claim_that_asked_for_output_is_told_its_setup_and_one_that_did_not_is_not() {
        let mut lap = super::Lap::new(uuid::Uuid::nil());
        let stages = ["user", "tmpfs", "proxy_ready", "pull_via_proxy", "report"];
        for stage in stages {
            lap.done(stage);
        }
        let timings = crate::image::PullTimings::default();

        let queue = std::sync::Arc::new(crate::logs::Queue::default());
        let mut lines = Some(crate::logs::GuestLines::new(queue.clone()));
        super::say_setup(&mut lines, &lap, "registry.internal:5000", &timings);
        let records = queue.take_batch(usize::MAX).records;
        let said: Vec<&str> = records.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(said.len(), stages.len() + 1, "{said:?}");
        for (line, stage) in said.iter().zip(stages) {
            assert!(
                line.starts_with(&format!("mediatore: setup {stage} ")) && line.ends_with(" ms"),
                "{line}"
            );
        }
        assert!(
            said[stages.len()].starts_with("mediatore: pull from registry.internal:5000: "),
            "{said:?}"
        );
        let seqs: Vec<u64> = records.iter().map(|r| r.seq).collect();
        assert_eq!(seqs, (1..=said.len() as u64).collect::<Vec<_>>());
        assert_eq!(
            lines.as_ref().map(crate::logs::GuestLines::last_seq),
            Some(6)
        );

        // No opt-in, no stream of the claim's own to say them on (`serve_claim` makes `GuestLines` only for
        // `workload.logs`): `say_setup` has nothing to write to and does nothing.
        let mut none: Option<crate::logs::GuestLines> = None;
        super::say_setup(&mut none, &lap, "registry.internal:5000", &timings);
        assert!(none.is_none());
    }

    /// Each lap is the time since the one before it, not since the start, so the laps of a
    /// claim's setup add up to its whole and none counts a stage twice.
    #[test]
    fn a_lap_measures_from_the_previous_lap() {
        let mut lap = super::Lap::new(uuid::Uuid::nil());
        std::thread::sleep(std::time::Duration::from_millis(40));
        let first = lap.take();
        let second = lap.take();
        assert!(first >= std::time::Duration::from_millis(40), "{first:?}");
        assert!(second < first, "{second:?} counted the first lap again");
    }

    /// The guest role's arguments, parsed as the binary parses them.
    fn guest_args(extra: &[&str]) -> Result<super::GuestArgs, clap::Error> {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            guest: super::GuestArgs,
        }
        let mut v = vec!["guest", "--mediatore-url", "https://192.0.2.1:3130"];
        v.extend_from_slice(extra);
        Cli::try_parse_from(v).map(|c| c.guest)
    }

    const EK: &str = "ec00000000000000000000000000000000000000000000000000000000000007";

    #[test]
    fn the_registry_key_exchange_is_hybrid_first_unless_set_and_anything_else_is_refused() {
        use mediatore_proto::tls::KeyExchange;
        // Roadmap 19, register row K-2: the direct pull's setting.
        assert_eq!(
            guest_args(&[]).unwrap().registry_key_exchange,
            KeyExchange::HybridFirst
        );
        assert_eq!(
            guest_args(&["--registry-key-exchange", "hybrid-only"])
                .unwrap()
                .registry_key_exchange,
            KeyExchange::HybridOnly
        );
        for bad in ["classical", "hybrid_only", ""] {
            assert!(
                guest_args(&["--registry-key-exchange", bad]).is_err(),
                "{bad:?}"
            );
        }
        // It reaches the puller: built with it, whatever else is set.
        assert!(
            super::puller(&[], None, KeyExchange::HybridOnly).is_ok(),
            "a puller set hybrid-only"
        );
    }

    #[test]
    fn the_node_attestation_is_tpm_by_default_and_any_other_word_is_refused_at_start() {
        use super::NodeAttestationArg;
        assert_eq!(
            guest_args(&[]).unwrap().node_attestation,
            NodeAttestationArg::Tpm
        );
        assert_eq!(
            guest_args(&["--node-attestation", "tpm"])
                .unwrap()
                .node_attestation,
            NodeAttestationArg::Tpm
        );
        let x509pop = guest_args(&["--node-attestation", "x509pop"]).unwrap();
        assert_eq!(x509pop.node_attestation, NodeAttestationArg::X509pop);
        assert_eq!(
            x509pop.node_cert_dir,
            std::path::Path::new(crate::nodecert::DEFAULT_DIR),
            "where node-cert writes by default"
        );
        for refused in ["join_token", "X509POP", "x509", "", "tpm,x509pop"] {
            assert!(
                guest_args(&["--node-attestation", refused]).is_err(),
                "{refused:?} was accepted"
            );
        }
    }

    #[tokio::test]
    async fn a_tpm_node_sends_its_ek_hash_at_the_top_level_and_no_attestation() {
        let args = guest_args(&["--dev-ek-hash", EK]).unwrap();
        assert_eq!(
            super::node_attestation(&args).await.unwrap(),
            (EK.to_owned(), None),
            "what a v0.4.0 guest sent, so an older broker registers it"
        );
    }

    #[tokio::test]
    async fn an_x509pop_node_sends_its_leafs_names_and_never_opens_the_tpm() {
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let ca = mediatore_testkit::x509pop::NodeCa::new("x509pop node CA");
        std::fs::write(
            dir.path().join(crate::nodecert::CERT_FILE),
            format!("{}{}", ca.leaf_pem("host-a", "vm-uid-1"), ca.pem()),
        )
        .unwrap();
        // A TPM device that does not exist: reading it would fail the call.
        let no_tpm = dir.path().join("no-such-tpm");
        let args = guest_args(&[
            "--node-attestation",
            "x509pop",
            "--node-cert-dir",
            dir.path().to_str().unwrap(),
            "--tpm",
            no_tpm.to_str().unwrap(),
        ])
        .unwrap();
        let (ek_hash, attestation) = super::node_attestation(&args).await.unwrap();
        assert_eq!(ek_hash, "", "no EK hash beside an x509pop attestation");
        assert_eq!(
            attestation,
            Some(mediatore_proto::Attestation::X509pop {
                provider: "host-a".into(),
                subject_cn: "vm-uid-1".into()
            })
        );
    }

    #[tokio::test]
    async fn an_x509pop_node_without_a_usable_certificate_does_not_start() {
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let dir_arg = dir.path().to_str().unwrap();
        let args = |extra: &[&str]| {
            let mut v = vec!["--node-attestation", "x509pop", "--node-cert-dir", dir_arg];
            v.extend_from_slice(extra);
            guest_args(&v).unwrap()
        };
        // No certificate file: no fallback to the TPM, no registration.
        let err = super::node_attestation(&args(&[])).await.unwrap_err();
        assert!(err.to_string().contains("cannot read the node certificate"));
        // A leaf whose subject is not one path segment.
        let cert = dir.path().join(crate::nodecert::CERT_FILE);
        std::fs::write(
            &cert,
            mediatore_testkit::x509pop::NodeCa::new("ca").leaf_pem("host-a", "a/b"),
        )
        .unwrap();
        let err = super::node_attestation(&args(&[])).await.unwrap_err();
        assert!(err.to_string().contains("unusable"));
        // The dev EK hash is the TPM kind's: beside x509pop it is refused, even with a
        // good certificate on disk.
        std::fs::write(
            &cert,
            mediatore_testkit::x509pop::NodeCa::new("ca").leaf_pem("host-a", "vm-uid-1"),
        )
        .unwrap();
        let err = super::node_attestation(&args(&["--dev-ek-hash", EK]))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--dev-ek-hash"));
    }

    #[tokio::test]
    async fn each_registration_attempt_carries_the_names_of_the_certificate_as_it_is_then() {
        use mediatore_proto::{Attestation, NodeRegistration};
        use mediatore_testkit::x509pop::NodeCa;
        let dir = mediatore_testkit::tempfile::tempdir().unwrap();
        let cert = dir.path().join(crate::nodecert::CERT_FILE);
        let ca = NodeCa::new("x509pop node CA");
        std::fs::write(&cert, ca.leaf_pem("host-a", "vm-uid-1")).unwrap();
        let args = guest_args(&[
            "--node-attestation",
            "x509pop",
            "--node-cert-dir",
            dir.path().to_str().unwrap(),
        ])
        .unwrap();
        let (ek_hash, attestation) = super::node_attestation(&args).await.unwrap();
        let mut reg = super::registration(
            ek_hash,
            attestation,
            uuid::Uuid::nil(),
            "member".into(),
            None,
        );
        let names = |reg: &NodeRegistration| match &reg.attestation {
            Some(Attestation::X509pop {
                provider,
                subject_cn,
            }) => (provider.clone(), subject_cn.clone()),
            _ => panic!("not an x509pop registration"),
        };
        super::refresh_attestation(&args, &mut reg).unwrap();
        assert_eq!(names(&reg), ("host-a".to_owned(), "vm-uid-1".to_owned()));
        // The provider moved to another class (another ServiceAccount), and node-cert renewed.
        std::fs::write(&cert, ca.leaf_pem("host-a-2", "vm-uid-1")).unwrap();
        super::refresh_attestation(&args, &mut reg).unwrap();
        assert_eq!(names(&reg), ("host-a-2".to_owned(), "vm-uid-1".to_owned()));
        assert_eq!(reg.ek_hash, "", "still no EK hash beside it");
        // The certificate gone or unusable: no attempt is made with stale names.
        std::fs::remove_file(&cert).unwrap();
        assert!(super::refresh_attestation(&args, &mut reg).is_err());
        // A TPM node's registration is left as it is, with no file read at all.
        let tpm = guest_args(&["--dev-ek-hash", EK]).unwrap();
        let mut reg = NodeRegistration::tpm(EK.into(), uuid::Uuid::nil(), "member".into());
        super::refresh_attestation(&tpm, &mut reg).unwrap();
        assert_eq!((reg.ek_hash.as_str(), &reg.attestation), (EK, &None));
    }

    #[test]
    fn the_guest_registers_declaring_the_wide_sandbox_username() {
        // ADR-0101 decision 3: the broker selects the name a guest says it creates.
        let reg = super::registration(EK.into(), None, uuid::Uuid::nil(), "member".into(), None);
        assert_eq!(
            reg.username_hash_len,
            Some(mediatore_proto::USERNAME_HASH_LEN_DECLARED)
        );
        let json = serde_json::to_value(&reg).unwrap();
        assert_eq!(json["username_hash_len"], 24);
    }

    #[test]
    fn the_guest_registers_declaring_the_proxy_user() {
        // ADR-0110 decision 3: the broker selects the proxy's own user on this node's entries.
        let reg = super::registration(EK.into(), None, uuid::Uuid::nil(), "member".into(), None);
        assert!(reg.proxy_user);
        assert_eq!(serde_json::to_value(&reg).unwrap()["proxy_user"], true);
    }

    #[test]
    fn the_connection_caps_default_to_256_open_and_50_a_second_and_refuse_zero() {
        // ADR-0117 decision 5: capped by default, and no setting removes a cap.
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            guest: super::GuestArgs,
        }
        let parse = |extra: &[&str]| {
            let mut v = vec!["guest", "--mediatore-url", "https://192.0.2.1:3130"];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v).map(|c| c.guest)
        };
        let plain = parse(&[]).unwrap();
        assert_eq!(
            (plain.egress_max_connections, plain.egress_connection_rate),
            (256, 50)
        );
        let set = parse(&[
            "--egress-max-connections=1024",
            "--egress-connection-rate=200",
        ])
        .unwrap();
        assert_eq!(
            (set.egress_max_connections, set.egress_connection_rate),
            (1024, 200)
        );
        for bad in [
            "--egress-max-connections=0",
            "--egress-connection-rate=0",
            "--egress-max-connections=16385",
        ] {
            assert!(parse(&[bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_pool_with_gateways_refuses_the_settings_that_reach_a_registry_around_them() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            guest: super::GuestArgs,
        }
        let args = |extra: &[&str]| {
            let mut v = vec!["guest", "--mediatore-url", "https://192.0.2.1:3130"];
            v.extend_from_slice(extra);
            Cli::try_parse_from(v).unwrap().guest
        };
        let plain = args(&["--plain-http-registry=registry.internal:5000"]);
        let err = super::refuse_bypasses(&plain, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("MEDIATORE_PLAIN_HTTP_REGISTRIES") && err.contains("ADR-0063"),
            "{err}"
        );
        assert!(
            super::refuse_bypasses(&plain, false).is_ok(),
            "a direct pool keeps it"
        );
        // The relay leg is gone everywhere: refused with or without gateways.
        let relay = args(&["--relay-registry=registry.example=3132"]);
        for with_gateways in [true, false] {
            let err = super::refuse_bypasses(&relay, with_gateways)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("MEDIATORE_RELAY_REGISTRIES") && err.contains("ADR-0063"),
                "{err}"
            );
        }
        assert!(super::refuse_bypasses(&args(&[]), true).is_ok());
    }

    #[test]
    fn a_guest_on_a_platform_with_no_segment_outside_the_vm_refuses_to_start() {
        // ADR-0111 decision 5: on EC2 nothing outside the VM bounds guest root once it flushes the tables, so the
        // guest never registers there, with or without gateways and whatever `--provider` says.
        let err = super::refuse_platform_without_segment("Amazon EC2\n".into(), "", false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("Amazon EC2") && err.contains("ADR-0111"),
            "{err}"
        );
        // ADR-0112: Azure takes the same bar, read from the chassis asset tag as ADR-0068 reads it.
        let err = super::refuse_platform_without_segment(
            "Microsoft Corporation\n".into(),
            "7783-7084-3265-9085-8269-3286-77\n",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("Azure") && err.contains("ADR-0112"), "{err}");
        // The platforms with a segment, Hyper-V off Azure (the same vendor, no Azure tag), a vendor this guest does
        // not know and no DMI at all start as before: the gate names the platforms known to lack one.
        for vendor in [
            "VMware, Inc.\n",
            "QEMU\n",
            "Cloud Hypervisor\n",
            "Microsoft Corporation\n",
            "",
        ] {
            assert!(
                super::refuse_platform_without_segment(vendor.into(), "", false).is_ok(),
                "{vendor:?}"
            );
        }
        // A guest told to set nothing up (`--dev-skip-setup`, every kind tier's node pod) builds no jail and runs no
        // workload, so there is nothing for a segment to bound: it starts on EC2 and on Azure, where the pods read
        // the host's firmware (GitHub's hosted runners are on both), and the vendor still goes to the provider hint.
        assert_eq!(
            super::refuse_platform_without_segment("Amazon EC2\n".into(), "", true).unwrap(),
            "Amazon EC2\n"
        );
        assert_eq!(
            super::refuse_platform_without_segment(
                "Microsoft Corporation\n".into(),
                "7783-7084-3265-9085-8269-3286-77",
                true
            )
            .unwrap(),
            "Microsoft Corporation\n"
        );
    }

    #[test]
    fn with_gateways_every_pull_goes_through_the_proxy_and_one_with_no_route_is_refused() {
        // ADR-0063 decision 1: there is no path around the gateway, the pull included.
        let mirror = mediatore_proto::Route {
            key_exchange: mediatore_proto::tls::KeyExchange::HybridFirst,
            traps_body: mediatore_proto::trip::TrapsBody::Match,
            audience: Some("mirror".into()),
            endpoint: "mirror.home.example:443".parse().unwrap(),
            rules: vec![],
            ca_pem: None,
            credential: mediatore_proto::Credential::None,
            credential_header: None,
            inject_port: None,
            pull_only: true,
        };
        let routes = vec![mirror];
        assert_eq!(
            super::through_the_proxy(&routes, "mirror.home.example", true)
                .unwrap()
                .as_deref(),
            Some("mirror.home.example")
        );
        let err = super::through_the_proxy(&routes, "ghcr.io", true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ghcr.io") && err.contains("ADR-0063"), "{err}");
        // Without gateways, a registry no route serves is pulled directly, as before.
        assert_eq!(
            super::through_the_proxy(&routes, "ghcr.io", false).unwrap(),
            None
        );
    }

    #[test]
    fn the_pull_is_bounded_by_the_configuration_and_never_past_the_claim() {
        let now: jiff::Timestamp = "2026-11-22T12:00:00Z".parse().unwrap();
        let far = now + jiff::SignedDuration::from_hours(4);
        let b = super::pull_bounds(60, 900, far, now).unwrap();
        assert_eq!(b.idle, std::time::Duration::from_mins(1));
        assert_eq!(b.deadline, std::time::Duration::from_mins(15));
        assert_eq!(b.connect, crate::image::PullBounds::default().connect);
        // A claim with five minutes left gets five minutes, not fifteen.
        let near = now + jiff::SignedDuration::from_mins(5);
        assert_eq!(
            super::pull_bounds(60, 900, near, now).unwrap().deadline,
            std::time::Duration::from_mins(5)
        );
        let err = super::pull_bounds(60, 900, now, now)
            .unwrap_err()
            .to_string();
        assert!(err.contains("has passed"), "{err}");
    }

    #[test]
    fn a_pull_bound_of_zero_is_refused_at_start() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Cli {
            #[command(flatten)]
            guest: super::GuestArgs,
        }
        for (flag, env) in [
            ("--pull-idle-secs", "MEDIATORE_PULL_IDLE_SECS"),
            ("--pull-deadline-secs", "MEDIATORE_PULL_DEADLINE_SECS"),
        ] {
            let err = Cli::try_parse_from([
                "guest",
                "--mediatore-url",
                "https://192.0.2.1:3130",
                flag,
                "0",
            ])
            .map(|c| drop(c.guest))
            .unwrap_err()
            .to_string();
            assert!(err.contains(flag), "{env}: {err}");
        }
    }

    #[test]
    fn the_proxys_readiness_wait_outlasts_its_wait_for_the_claim_svid() {
        assert!(
            super::PROXY_READY_SECS > crate::client::WORKLOAD_API_WAIT.as_secs(),
            "a proxy still waiting for its SVID would be killed before it could say why"
        );
    }
}
