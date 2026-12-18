// Copyright (c) 2026 Erick Bourgeois, mediatore
// SPDX-License-Identifier: Apache-2.0

//! `mediatore gateway-entries` (ADR-0105 decision 2): a gateway's three registration
//! entries, parented to the `x509pop` agent its VM will attest as, printed before it boots
//! for the platform team to apply. The agent ID is ADR-0104's, from control-plane facts
//! alone: the Provider the VM is placed on (its class and name give the provider's identity,
//! by banlieue's own function) and the VM's published `attestationSubject`. Read with the
//! operator's own kubeconfig; nothing is written: the entries stay the platform team's to
//! apply, never the broker's (`deploy/gateway/clusterstaticentries.yaml`).

use std::fmt::Write as _;

use banlieue_api::banlieue::{Provider, VirtualMachine};
use clap::Args;
use kube::api::ListParams;
use kube::{Api, ResourceExt};
use mediatore_claims::watch::{provider_identity, provider_of};

/// `mediatore gateway-entries`.
#[derive(Args, Debug)]
pub struct GatewayEntriesArgs {
    /// The gateway's name, an RFC 1123 label: its authorizer's ID is
    /// `spiffe://<td>/gateway/authorizer/<name>` and the entries are named `<name>-envoy`,
    /// `<name>-authorizer` and `<name>-envoy-inject` (ADR-0103)
    #[arg(long)]
    pub name: String,
    /// The gateway's `VirtualMachine`, as `<namespace>/<name>`
    #[arg(long)]
    pub vm: String,
    /// The SPIFFE trust domain
    #[arg(long)]
    pub trust_domain: String,
    /// The SPIRE controller manager's class the entries are for
    #[arg(long, default_value = "spire-server-spire")]
    pub class_name: String,
    /// The namespace holding the Provider when the VM's own namespace holds none, as the
    /// broker's `watcher.provider_namespace` (banlieue ADR-0133 decision 1)
    #[arg(long)]
    pub provider_namespace: Option<String>,
}

/// An RFC 1123 label, as the gateway entry policy requires of a gateway's name.
fn is_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// The three entries of gateway `name`, parented to `agent_id`, as one YAML stream. The
/// shape `deploy/gateway/clusterstaticentries.yaml` documents and the gateway entry policy
/// admits: the listeners' ID for Envoy and the inject Envoy, the gateway's own authorizer ID
/// for the authorizer, each with its own user's selector.
///
/// # Errors
/// A gateway name that is not an RFC 1123 label, or an empty trust domain or class.
pub fn render(td: &str, name: &str, agent_id: &str, class_name: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        is_label(name),
        "gateway name {name:?} is not an RFC 1123 label"
    );
    anyhow::ensure!(
        !td.is_empty() && !td.contains('/'),
        "trust domain {td:?} is not one"
    );
    anyhow::ensure!(is_label(class_name), "class {class_name:?} is not a name");
    let entries = [
        (
            "envoy",
            format!("spiffe://{td}/gateway"),
            "envoy",
            "gateway",
            "the data plane",
        ),
        (
            "authorizer",
            format!("spiffe://{td}/gateway/authorizer/{name}"),
            "mediatore-gateway",
            "gateway-authorizer",
            "the authorizer",
        ),
        (
            "envoy-inject",
            format!("spiffe://{td}/gateway"),
            "envoy-inject",
            "gateway",
            "the inject listener (ADR-0040; off until the deployment enables it)",
        ),
    ];
    let mut out = String::new();
    for (suffix, id, user, hint, what) in entries {
        let _ = write!(
            out,
            "---\n\
             apiVersion: spire.spiffe.io/v1alpha1\n\
             kind: ClusterStaticEntry\n\
             metadata:\n  \
               name: {name}-{suffix}\n  \
               labels: {{ mediatore.io/role: gateway }}\n\
             spec:\n  \
               # {what} on {name}, under the x509pop agent its VM attests as (ADR-0105).\n  \
               className: {class_name}\n  \
               spiffeID: {id}\n  \
               parentID: {agent_id}\n  \
               selectors:\n    \
                 - unix:user:{user}\n  \
               x509SVIDTTL: 1h\n  \
               hint: {hint}\n"
        );
    }
    Ok(out)
}

/// `<namespace>/<name>`, both parts present.
fn split(target: &str) -> anyhow::Result<(&str, &str)> {
    target
        .split_once('/')
        .filter(|(ns, n)| !ns.is_empty() && !n.is_empty() && !n.contains('/'))
        .ok_or_else(|| anyhow::anyhow!("{target:?}: name the VirtualMachine as <namespace>/<name>"))
}

/// Read the VM and its Provider and print the entries.
///
/// # Errors
/// What the Kubernetes API refused, a VM not placed yet or publishing no subject, its
/// Provider not found, or names outside the agent-ID alphabet.
pub async fn run(args: GatewayEntriesArgs) -> anyhow::Result<()> {
    let (namespace, vm_name) = split(&args.vm)?;
    let client = kube::Client::try_default().await?;
    let vm = Api::<VirtualMachine>::namespaced(client.clone(), namespace)
        .get(vm_name)
        .await?;
    let status = vm.status.as_ref();
    let subject = status
        .and_then(|s| s.attestation_subject.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "VirtualMachine {namespace}/{vm_name} publishes no attestationSubject: its host is not opted in to x509pop signing, or the VM is not placed yet"
            )
        })?;
    let provider_name = status
        .and_then(|s| s.scheduled.as_ref())
        .map(|p| p.provider_name.clone())
        .ok_or_else(|| {
            anyhow::anyhow!("VirtualMachine {namespace}/{vm_name} is not placed on a Provider yet")
        })?;
    let all = Api::<Provider>::all(client)
        .list(&ListParams::default())
        .await?
        .items;
    let (_, provider) = provider_of(
        &all,
        namespace,
        args.provider_namespace.as_deref(),
        &provider_name,
    )
    .ok_or_else(|| {
        anyhow::anyhow!("Provider {provider_name} of {namespace}/{vm_name} was not found")
    })?;
    let agent_id = mediatore_spire::x509pop::x509pop_agent_id(
        &args.trust_domain,
        &provider_identity(provider),
        &subject,
    )?;
    eprintln!(
        "gateway {} on {namespace}/{vm_name}: agent {agent_id} (Provider {}, subject {subject})",
        args.name,
        provider.name_any()
    );
    print!(
        "{}",
        render(&args.trust_domain, &args.name, &agent_id, &args.class_name)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str =
        "spiffe://sandbox.test/spire/agent/x509pop/banlieue-provider-cloud-hypervisor-host-a/uid-1";

    #[test]
    fn three_entries_each_its_users_id_under_the_x509pop_agent() {
        let y = render("sandbox.test", "gateway-01", AGENT, "spire-server-spire").unwrap();
        assert_eq!(y.matches("kind: ClusterStaticEntry").count(), 3);
        assert_eq!(y.matches(&format!("parentID: {AGENT}\n")).count(), 3);
        for (name, id, user) in [
            (
                "gateway-01-envoy",
                "spiffe://sandbox.test/gateway\n",
                "envoy\n",
            ),
            (
                "gateway-01-authorizer",
                "spiffe://sandbox.test/gateway/authorizer/gateway-01\n",
                "mediatore-gateway\n",
            ),
            (
                "gateway-01-envoy-inject",
                "spiffe://sandbox.test/gateway\n",
                "envoy-inject\n",
            ),
        ] {
            let doc = y
                .split("---\n")
                .find(|d| d.contains(&format!("name: {name}\n")))
                .unwrap_or_else(|| panic!("{name} missing"));
            assert!(doc.contains(&format!("spiffeID: {id}")), "{name}");
            assert!(doc.contains(&format!("- unix:user:{user}")), "{name}");
            assert!(
                doc.contains("labels: { mediatore.io/role: gateway }"),
                "{name}"
            );
        }
        // The authorizer's ID is never a listener's, nor the reverse (ADR-0103).
        assert_eq!(
            y.matches("spiffeID: spiffe://sandbox.test/gateway\n")
                .count(),
            2
        );
    }

    #[test]
    fn a_name_outside_the_label_alphabet_or_an_empty_trust_domain_is_refused() {
        for bad in ["", "Gateway", "gw_1", "-gw", "gw-", "a/b", &"g".repeat(64)] {
            assert!(
                render("sandbox.test", bad, AGENT, "spire-server-spire").is_err(),
                "{bad:?}"
            );
        }
        assert!(render("", "gateway-01", AGENT, "spire-server-spire").is_err());
        assert!(render("a/b", "gateway-01", AGENT, "spire-server-spire").is_err());
        assert!(render("sandbox.test", "gateway-01", AGENT, "Bad Class").is_err());
    }

    #[test]
    fn the_vm_is_named_with_its_namespace() {
        assert_eq!(split("gw/gateway-01").unwrap(), ("gw", "gateway-01"));
        for bad in ["gateway-01", "/x", "x/", "a/b/c"] {
            assert!(split(bad).is_err(), "{bad:?}");
        }
    }
}
