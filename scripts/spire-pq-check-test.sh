#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make spire-pq-check` (scripts/spire-pq-check.sh): it passes the tree, and in a
# scratch copy of the files it reads it refuses each kind of drift: a source set to false,
# a source with the key removed or only commented out, a key set twice, the chart's
# experimental block disabled, a rendered agent.conf without the key, and a missing source.
#
# Usage: spire-pq-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(git rev-parse --show-toplevel)
check="$root/scripts/spire-pq-check.sh"

fail() { echo "spire-pq-check-test: $*"; exit 1; }

"$check" --root "$root" >/dev/null || fail "the tree itself was refused (run make spire-pq-check)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/src"
srcs=(
    deploy/spire-pq/server.conf.fragment.hcl
    deploy/spire-pq/agent.conf.fragment.hcl
    dev/kind/spire/values.yaml
    dev/kind/spire/server-conf-patch.yaml
    dev/kind/spire/spire.yaml
)
for f in "$root"/image/spire/*.conf "$root"/image/cloud-config-deployment*.example.yaml "$root"/image/*/cloud-config-deployment*.example.yaml; do
    srcs+=("${f#"$root"/}")
done
for f in "${srcs[@]}"; do
    mkdir -p "$tmp/src/$(dirname "$f")"
    cp "$root/$f" "$tmp/src/$f"
done

# A fresh copy of the sources, then <sed expression> applied to <file> in it.
work="$tmp/work"
reset() { rm -rf "$work"; cp -R "$tmp/src" "$work"; }
edit() { # <file> <sed expression>
    sed -E "$2" "$work/$1" >"$work/$1.new"
    cmp -s "$work/$1" "$work/$1.new" && fail "the edit '$2' changed nothing in $1 (the test is stale)"
    mv "$work/$1.new" "$work/$1"
}
run() { "$check" --root "$work" >"$tmp/out" 2>&1; }
refused() { # <label> <file named in the refusal>
    if run; then fail "$1 passed"; fi
    grep -qF "$2" "$tmp/out" || { cat "$tmp/out"; fail "the refusal of '$1' did not name $2"; }
}

reset
run || { cat "$tmp/out"; fail "an unchanged copy was refused"; }

reset; edit deploy/spire-pq/server.conf.fragment.hcl 's/require_pq_kem = true/require_pq_kem = false/'
refused "the server fragment set to false" deploy/spire-pq/server.conf.fragment.hcl

reset; edit deploy/spire-pq/agent.conf.fragment.hcl '/^[[:space:]]*require_pq_kem/d'
refused "the agent fragment without the key" deploy/spire-pq/agent.conf.fragment.hcl

reset; edit image/spire/agent.conf 's/^([[:space:]]*)require_pq_kem/\1# require_pq_kem/'
refused "a guest agent.conf with the key commented out" image/spire/agent.conf

reset; edit image/spire/agent-x509pop.conf 's/^([[:space:]]*)require_pq_kem = true/&\
\1require_pq_kem = false/'
refused "a guest agent.conf setting the key twice" image/spire/agent-x509pop.conf

reset; edit image/cloud-config-deployment.example.yaml 's/require_pq_kem = true/require_pq_kem = false/'
refused "a cloud-config example set to false" image/cloud-config-deployment.example.yaml

# The gateway VM's agent is written by its own example (image/gateway/), and is read too.
reset; edit image/gateway/cloud-config-deployment.example.yaml '/^[[:space:]]*require_pq_kem/d'
refused "the gateway's cloud-config example without the key" image/gateway/cloud-config-deployment.example.yaml

reset; edit dev/kind/spire/server-conf-patch.yaml 's/"require_pq_kem": true/"require_pq_kem": false/'
refused "kind's server.conf set to false" dev/kind/spire/server-conf-patch.yaml

reset; edit dev/kind/spire/spire.yaml '/"require_pq_kem": true,/d'
refused "kind's rendered agent.conf without the key" "dev/kind/spire/spire.yaml (agent.conf)"

reset; edit dev/kind/spire/values.yaml 's/^([[:space:]]*)requirePQKEM: true/\1requirePQKEM: false/'
refused "the chart values set to false" "dev/kind/spire/values.yaml (spire-server)"

# Only the agent's experimental block: the second `enabled: true` at that depth.
reset; edit dev/kind/spire/values.yaml '/^spire-agent:/,/^[^[:space:]]/s/^    enabled: true/    enabled: false/'
refused "the agent's experimental block disabled in the chart values" "dev/kind/spire/values.yaml (spire-agent)"
grep -qF "values.yaml (spire-server)" "$tmp/out" && fail "disabling the agent's block was blamed on the server"

reset; rm "$work/deploy/spire-pq/server.conf.fragment.hcl"
refused "a missing server fragment" deploy/spire-pq/server.conf.fragment.hcl

echo "spire-pq-check-test: ok"
