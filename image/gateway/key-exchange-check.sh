#!/bin/sh
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The gateway's TLS key exchange and floors, pinned (roadmap 19, K-1 and K-3; ADR-0087).
# Run by `make gateway-render-check`. It renders every Envoy bootstrap the gateway image
# carries (with the example env files, inject on) and reads the kind tier's committed
# envoy.yaml, then checks each TLS context:
#
# - A listener (DownstreamTlsContext) offers X25519MLKEM768 and nothing else. Every client of
#   the two gateway listeners is built here: the egress proxy's forwarder (mediatore-guest,
#   forward.rs `tls_to`, for the data port's CONNECT and the inject port's HTTP) and the test
#   kit's gateway-probe, both on mediatore_tls::client_config, whose provider offers the
#   hybrid alone. A listener that must admit a client not built here is a row in roadmap 19's
#   register first, and an exception named in this script second.
# - An origination (UpstreamTlsContext) reaches a far end that is not ours: TLS 1.3 at least
#   and the hybrid offered first (the classical fallback after it is register row K-2).
# - Every context states its floor and its groups: a context that leaves either to Envoy's
#   default is refused, since the default is what this check exists to keep out.
# - An origination also states its ceiling, TLSv1_3: Envoy caps a client context at TLS 1.2
#   when none is stated, so a TLS 1.3 floor alone enables no version and every handshake fails
#   with NO_SUPPORTED_VERSIONS_ENABLED (found on a live gateway, 2026-12-22).
#
# Comment lines are ignored. The check proves it bites: a listener with a classical group
# appended, an origination on a TLS 1.2 floor, a listener with no ecdh_curves and an
# origination with no ceiling are each refused before the real files are read.
#
#   key-exchange-check.sh            (from the repository root)
set -eu
g=image/gateway
envs="$g/env.inject.example $g/env.example $g/vm.env.example"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT

# check <file> <label>: prints one line per breach, exits 1 when there is one.
check() {
  awk -v label="$2" '
    function indent(s) { match(s, /^ */); return RLENGTH }
    function close_ctx() {
      if (kind == "") return
      if (floor == "") { print label ": the " kind " context at line " start " states no tls_minimum_protocol_version"; bad = 1 }
      else if (floor != "TLSv1_3") { print label ": the " kind " context at line " start " has the floor " floor ", not TLSv1_3"; bad = 1 }
      if (kind == "origination" && ceil != "TLSv1_3") {
        print label ": the origination context at line " start " states no tls_maximum_protocol_version: TLSv1_3 (Envoy caps a client context at TLS 1.2 when none is stated, below the floor, so no version is enabled and every handshake fails with NO_SUPPORTED_VERSIONS_ENABLED)"; bad = 1
      }
      if (curves == "") { print label ": the " kind " context at line " start " states no ecdh_curves"; bad = 1 }
      else if (kind == "listener" && curves != "\"X25519MLKEM768\"") {
        print label ": the listener context at line " start " offers [" curves "]: every client is ours, so X25519MLKEM768 alone"; bad = 1
      } else if (kind == "origination" && curves !~ /^"X25519MLKEM768"(,|$)/) {
        print label ": the origination context at line " start " offers [" curves "]: X25519MLKEM768 first"; bad = 1
      }
      kind = ""
    }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*$/ { next }
    {
      if (kind != "" && indent($0) < depth) close_ctx()
      if ($0 ~ /DownstreamTlsContext/ || $0 ~ /UpstreamTlsContext/) {
        close_ctx()
        kind = ($0 ~ /Downstream/) ? "listener" : "origination"
        depth = indent($0); start = NR; floor = ""; ceil = ""; curves = ""
        n++
        next
      }
      if (kind == "") next
      if (match($0, /tls_minimum_protocol_version: *[A-Za-z0-9_]+/)) {
        v = substr($0, RSTART, RLENGTH); sub(/.*: */, "", v); floor = v
      }
      if (match($0, /tls_maximum_protocol_version: *[A-Za-z0-9_]+/)) {
        v = substr($0, RSTART, RLENGTH); sub(/.*: */, "", v); ceil = v
      }
      if (match($0, /ecdh_curves: *\[[^]]*\]/)) {
        v = substr($0, RSTART, RLENGTH); sub(/^[^[]*\[/, "", v); sub(/\]$/, "", v); gsub(/ /, "", v); curves = v
      }
    }
    END { close_ctx(); if (n == 0) { print label ": no TLS context found"; bad = 1 } exit bad }
  ' "$1"
}

# The check bites: three breaches, each refused on its own.
"$g/render" "$g/envoy/gateway.yaml.in" "$d/gateway.yaml" $envs
"$g/render" "$g/envoy/inject.yaml.in" "$d/inject.yaml" $envs
sed 's/ecdh_curves: \["X25519MLKEM768"\]/ecdh_curves: ["X25519MLKEM768", "X25519"]/' "$d/gateway.yaml" > "$d/classical.yaml"
sed '/UpstreamTlsContext/,$ s/tls_minimum_protocol_version: TLSv1_3/tls_minimum_protocol_version: TLSv1_2/' "$d/inject.yaml" > "$d/floor.yaml"
grep -v 'ecdh_curves:' "$d/gateway.yaml" > "$d/default.yaml"
# an origination with a floor and no ceiling: Envoy then caps a client context at TLS 1.2, below the floor
sed '/UpstreamTlsContext/,$ { /tls_maximum_protocol_version/d; }' "$d/inject.yaml" > "$d/ceiling.yaml"
for bite in classical floor default ceiling; do
  if cmp -s "$d/$bite.yaml" "$d/gateway.yaml" || cmp -s "$d/$bite.yaml" "$d/inject.yaml"; then
    echo "key-exchange-check: the $bite self-test changed nothing: the templates moved, update this script"; exit 1
  fi
  if check "$d/$bite.yaml" "$bite" > /dev/null; then
    echo "key-exchange-check: the $bite self-test was accepted: the check does not bite"; exit 1
  fi
done

# The real files.
fail=0
for t in gateway inject relay; do
  "$g/render" "$g/envoy/$t.yaml.in" "$d/$t.yaml" $envs
done
check "$d/gateway.yaml" "$g/envoy/gateway.yaml.in" || fail=1
check "$d/inject.yaml" "$g/envoy/inject.yaml.in" || fail=1
check dev/kind/gateway/envoy.yaml dev/kind/gateway/envoy.yaml || fail=1
# The relay terminates no TLS (ADR-0027): it carries the agent's, the node's and the bundle
# fetch's end to end, so a TLS context appearing there is a change of design, not of groups.
if grep -v '^[[:space:]]*#' "$d/relay.yaml" | grep -q 'TlsContext'; then
  echo "$g/envoy/relay.yaml.in: the relay holds a TLS context; it carries TLS end to end and terminates none (ADR-0027)"; fail=1
fi
[ "$fail" = 0 ] || { echo "key-exchange-check: refused (roadmap 19, K-1 and K-3)"; exit 1; }
echo "key-exchange-check: every gateway listener offers X25519MLKEM768 alone, every origination TLS 1.3 with the hybrid first, the relay no TLS"
