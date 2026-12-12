#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse drift in SPIRE's `require_pq_kem` (`make spire-pq-check`, ADR-0087, roadmap 19
# register row K-4). deploy/spire-pq's two fragments are what an operator merges into the
# production SPIRE server and in-cluster agents; this script fails unless every other place
# the repository sets the key says the same, and that is `true`:
#
#   deploy/spire-pq/server.conf.fragment.hcl     server { experimental { require_pq_kem } }
#   deploy/spire-pq/agent.conf.fragment.hcl      agent { experimental { require_pq_kem } }
#   dev/kind/spire/values.yaml                   spire-server and spire-agent:
#                                                  experimental.enabled and .requirePQKEM
#   dev/kind/spire/server-conf-patch.yaml        the server.conf the kind tiers run
#   dev/kind/spire/spire.yaml                    the rendered agent.conf and server.conf
#   image/spire/*.conf                           the guest image's agent configurations
#   image/cloud-config-deployment*.example.yaml  the agent.conf the deployment layer writes
#   image/*/cloud-config-deployment*.example.yaml  the same for another image (the gateway VM)
#
# A source that does not set the key, sets it more than once, sets it in a commented-out
# line only, or is missing altogether is an error: fail closed.
#
# Usage: spire-pq-check.sh [--root DIR]   (default: the repo root)

set -euo pipefail
export LC_ALL=C

root=""
while [ $# -gt 0 ]; do
    case "$1" in
        --root) root="$2"; shift 2 ;;
        *) echo "spire-pq-check: unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$root" ] || root=$(git rev-parse --show-toplevel)
cd "$root"

status=0
report=()
err() { echo "spire-pq-check: $*"; status=1; }

# Exactly one value from a list of candidate values, one per line; empty when there is not.
one() {
    local vals n
    vals=$(grep -v '^$' || true)
    n=$(printf '%s' "$vals" | grep -c . || true)
    [ "$n" -eq 1 ] && printf '%s\n' "$vals"
    return 0
}

# HCL (a fragment, an agent .conf, or the same block inside a cloud-config example):
# the uncommented `require_pq_kem = <bool>` lines, and an uncommented `experimental {`.
hcl_value() { # <file>
    [ -f "$1" ] || { echo "missing"; return 0; }
    grep -Eq '^[[:space:]]*experimental[[:space:]]*\{' "$1" || { echo "no-experimental-block"; return 0; }
    local v
    v=$(sed -n -E 's/^[[:space:]]*require_pq_kem[[:space:]]*=[[:space:]]*([A-Za-z]+)[[:space:]]*(#.*)?$/\1/p' "$1" | one)
    echo "${v:-unset-or-repeated}"
}

# JSON rendered into a ConfigMap (`"require_pq_kem": <bool>`), for the YAML document whose
# data holds <key> (agent.conf or server.conf). Documents are split on `---` lines.
json_value() { # <file> <key>
    [ -f "$1" ] || { echo "missing"; return 0; }
    local v
    v=$(awk -v key="$2" '
        function flush() { if (has) for (i = 1; i <= nv; i++) print vals[i]; has = 0; nv = 0 }
        /^---/ { flush(); next }
        $0 ~ "^[[:space:]]*" key ":[[:space:]]*\\|" { has = 1 }
        /"require_pq_kem"[[:space:]]*:/ {
            s = $0; sub(/.*"require_pq_kem"[[:space:]]*:[[:space:]]*/, "", s); sub(/[^A-Za-z].*/, "", s)
            vals[++nv] = s
        }
        END { flush() }' "$1" | one)
    echo "${v:-unset-or-repeated}"
}

# The chart values: in top-level section <section>, the `experimental:` map's `enabled`
# and `requirePQKEM`. The chart writes the experimental block only when enabled is true.
values_value() { # <file> <section>
    [ -f "$1" ] || { echo "missing"; return 0; }
    awk -v section="$2" '
        /^[^[:space:]#][^:]*:/ { cur = $0; sub(/:.*/, "", cur); exp_ = 0; next }
        cur != section { next }
        /^[[:space:]]*#/ { next }
        /^  [^[:space:]]/ { exp_ = ($0 ~ /^  experimental:[[:space:]]*$/); next }
        exp_ && /^    enabled:/ { s = $0; sub(/^    enabled:[[:space:]]*/, "", s); sub(/[[:space:]#].*/, "", s); en = en s ";" }
        exp_ && /^    requirePQKEM:/ { s = $0; sub(/^    requirePQKEM:[[:space:]]*/, "", s); sub(/[[:space:]#].*/, "", s); pq = pq s ";" }
        END {
            if (en == "" && pq == "") { print "unset-or-repeated"; exit }
            if (en != "true;") { print "experimental-not-enabled(" en ")"; exit }
            if (pq !~ /^[A-Za-z]+;$/) { print "unset-or-repeated"; exit }
            sub(/;$/, "", pq); print pq
        }' "$1"
}

add() { report+=("$1|$2"); }

add "deploy/spire-pq/server.conf.fragment.hcl" "$(hcl_value deploy/spire-pq/server.conf.fragment.hcl)"
add "deploy/spire-pq/agent.conf.fragment.hcl" "$(hcl_value deploy/spire-pq/agent.conf.fragment.hcl)"
add "dev/kind/spire/values.yaml (spire-server)" "$(values_value dev/kind/spire/values.yaml spire-server)"
add "dev/kind/spire/values.yaml (spire-agent)" "$(values_value dev/kind/spire/values.yaml spire-agent)"
add "dev/kind/spire/server-conf-patch.yaml (server.conf)" "$(json_value dev/kind/spire/server-conf-patch.yaml server.conf)"
add "dev/kind/spire/spire.yaml (server.conf)" "$(json_value dev/kind/spire/spire.yaml server.conf)"
add "dev/kind/spire/spire.yaml (agent.conf)" "$(json_value dev/kind/spire/spire.yaml agent.conf)"

found=0
for f in image/spire/*.conf; do
    [ -f "$f" ] || continue
    found=1
    add "$f" "$(hcl_value "$f")"
done
[ $found -eq 1 ] || add "image/spire/*.conf" "missing"
found=0
for f in image/cloud-config-deployment*.example.yaml; do
    [ -f "$f" ] || continue
    found=1
    add "$f" "$(hcl_value "$f")"
done
[ $found -eq 1 ] || add "image/cloud-config-deployment*.example.yaml" "missing"
# The other images' deployment examples (the gateway VM's agent talks to the server directly).
found=0
for f in image/*/cloud-config-deployment*.example.yaml; do
    [ -f "$f" ] || continue
    found=1
    add "$f" "$(hcl_value "$f")"
done
[ $found -eq 1 ] || add "image/*/cloud-config-deployment*.example.yaml" "missing"

# The fragment is the reference, and the reference is the hybrid.
want=true
for r in "${report[@]}"; do
    src=${r%%|*}
    got=${r#*|}
    [ "$got" = "$want" ] || err "$src: require_pq_kem is '$got', deploy/spire-pq says '$want' (roadmap 19, K-4)"
done

[ $status -eq 0 ] && echo "spire-pq-check: ok (require_pq_kem = true in ${#report[@]} places)"
exit $status
