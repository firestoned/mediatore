# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The in-cluster SPIRE server negotiates ML-KEM or nothing (ADR-0087, roadmap 19 register
# row K-4). The block server.conf gains, inside `server { ... }`; agent.conf.fragment.hcl
# beside it is the in-cluster agents' half. Both are the operator's to merge, as for
# deploy/spire-tpm: the server's configuration is one key of one ConfigMap, whose shape
# depends on how the operator rendered SPIRE, so there is nothing here a kustomize patch
# could apply to safely. That is why this directory has no kustomization.yaml: a Component
# with nothing in it would only look like it did something.
#
# What it does: SPIRE's pkg/common/tlspolicy narrows the TLS configuration to the ML-KEM
# groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), TLS 1.3 only. On the
# server that reaches the agent and server API listener (8081 by default) from SPIRE 1.15.4
# (spiffe/spire#7167): a client offering only classical groups is refused with
# handshake_failure. SPIRE 1.15.3 reads the key and does not pass it to that listener, so
# there the block is inert, not harmful. It never reaches the server's own clients (the
# vault upstream authority's connection to OpenBao, the datastore): those are rows of their
# own in the register.
#
# Every agent that talks to this server must then offer an ML-KEM group: the guest image's
# agent already offers nothing else (image/spire/agent.conf), and a SPIRE agent built with
# Go 1.24 or later offers X25519MLKEM768 by default unless GODEBUG=tlsmlkem=0.
#
# The rendered server.conf is JSON when it comes from SPIRE's chart; the same block in JSON
# (merged into the "server" object, beside any "experimental" keys already there) is:
#
#   "server": {"experimental": {"require_pq_kem": true}}
#
# With the chart's values instead: spire-server.experimental.enabled: true and
# spire-server.experimental.requirePQKEM: true (dev/kind/spire/values.yaml does this).
#
# scripts/spire-pq-check.sh (`make spire-pq-check`) fails when this value and what the kind
# tiers and the guest images run disagree.
server {
  experimental {
    require_pq_kem = true
  }
}
