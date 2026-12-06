# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The in-cluster SPIRE agents (the DaemonSet on the nodes, k8s_psat) dial the server over
# ML-KEM or not at all (ADR-0087, roadmap 19 register row K-4). The block agent.conf gains,
# inside `agent { ... }`; server.conf.fragment.hcl beside it is the server's half and says
# why this directory is fragments only (no kustomization.yaml). The operator merges it into
# the agent's ConfigMap, as for the server's fragments.
#
# What it does: from SPIRE 1.15.3, pkg/agent/client/dial.go applies pkg/common/tlspolicy to
# every connection the agent dials to the server: the ClientHello offers the ML-KEM groups
# only (X25519MLKEM768 first, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.3, and a server
# that cannot negotiate one fails the handshake, so the agent never attests to it. The
# server must therefore negotiate ML-KEM (SPIRE built with Go 1.24 or later, without
# GODEBUG=tlsmlkem=0; 1.15.3 is built with Go 1.26). The guest image's agent carries the
# same block (image/spire/agent.conf, image/spire/agent-x509pop.conf).
#
# The rendered agent.conf is JSON when it comes from SPIRE's chart; the same block in JSON
# (merged into the "agent" object, beside any "experimental" keys already there) is:
#
#   "agent": {"experimental": {"require_pq_kem": true}}
#
# With the chart's values instead: spire-agent.experimental.enabled: true and
# spire-agent.experimental.requirePQKEM: true (dev/kind/spire/values.yaml does this).
#
# scripts/spire-pq-check.sh (`make spire-pq-check`) fails when this value and what the kind
# tiers and the guest images run disagree.
agent {
  experimental {
    require_pq_kem = true
  }
}
