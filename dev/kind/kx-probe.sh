# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
#
# Key exchange probes for the kind tiers (roadmap 19, register rows K-2 and K-4), sourced
# by a tier script that defines `fail`. openssl on the runner speaks TLS to a far end
# through a port-forward or a published port and reports which key exchange groups it
# takes; nothing is sent after the handshake.
#
#   kx_refuses_classical <host> <port> <server name> <label>
#     a ClientHello offering only classical groups (X25519, P-256, P-384) is refused with
#     handshake_failure before any certificate: the far end is pinned to the hybrid. Any
#     openssl 3 can make this probe.
#   kx_accepts_hybrid <host> <port> <server name> <label>
#     a ClientHello offering X25519MLKEM768 alone completes the key exchange (the server's
#     certificate is read, which TLS 1.3 sends only once the shared key is agreed). Needs an
#     openssl with ML-KEM (3.5 and later). An openssl without it fails the tier, unless
#     MEDIATORE_KIND_OPENSSL_NO_MLKEM=1 says the runner cannot make the probe (CI's
#     ubuntu-latest has OpenSSL 3.0): then the probe prints NOT PROVEN and returns 1, and
#     the caller says what is left unproven. A skip never reports success.

KX_CLASSICAL_GROUPS=X25519:P-256:P-384

# openssl s_client against <host>:<port>, TLS 1.3 only, offering <groups>; its whole output.
kx_handshake() { # <host> <port> <server name> <groups>
  if command -v timeout >/dev/null; then
    timeout 20 openssl s_client -connect "$1:$2" -tls1_3 -groups "$4" -servername "$3" </dev/null 2>&1 || true
  else
    openssl s_client -connect "$1:$2" -tls1_3 -groups "$4" -servername "$3" </dev/null 2>&1 || true
  fi
}

# The lines of a handshake's output worth quoting in a failure.
kx_summary() { grep -E 'alert|error|Negotiated|CONNECTED|Protocol' | head -4 | tr '\n' ' '; }

# Whether this openssl can offer X25519MLKEM768.
kx_openssl_has_hybrid() {
  openssl s_client -help 2>&1 | grep -q -- '-groups' \
    && openssl list -kem-algorithms 2>/dev/null | grep -qi 'MLKEM768'
}

kx_refuses_classical() { # <host> <port> <server name> <label>
  command -v openssl >/dev/null || fail "openssl is required for the key exchange probe of $4"
  local out
  out=$(kx_handshake "$1" "$2" "$3" "$KX_CLASSICAL_GROUPS")
  printf '%s\n' "$out" | grep -qE 'alert handshake failure|alert number 40' \
    || fail "$4: a client offering only classical groups was not refused with handshake_failure: $(printf '%s\n' "$out" | kx_summary)"
  printf '%s\n' "$out" | grep -q 'BEGIN CERTIFICATE' && fail "$4: a classical-only client was shown the certificate"
  echo "$4: classical-only ($KX_CLASSICAL_GROUPS) refused with handshake_failure, no certificate shown"
}

kx_accepts_hybrid() { # <host> <port> <server name> <label>
  command -v openssl >/dev/null || fail "openssl is required for the key exchange probe of $4"
  if ! kx_openssl_has_hybrid; then
    [ "${MEDIATORE_KIND_OPENSSL_NO_MLKEM:-}" = 1 ] \
      || fail "$4: this openssl ($(openssl version)) has no X25519MLKEM768, so the probe cannot run; use OpenSSL 3.5 or later, or set MEDIATORE_KIND_OPENSSL_NO_MLKEM=1 to run the tier with this left unproven"
    echo "NOT PROVEN: $4 accepting X25519MLKEM768 (MEDIATORE_KIND_OPENSSL_NO_MLKEM=1: $(openssl version) has no ML-KEM)"
    return 1
  fi
  local out
  out=$(kx_handshake "$1" "$2" "$3" X25519MLKEM768)
  printf '%s\n' "$out" | grep -q 'BEGIN CERTIFICATE' \
    || fail "$4: a client offering X25519MLKEM768 alone did not complete the key exchange: $(printf '%s\n' "$out" | kx_summary)"
  if printf '%s\n' "$out" | grep -q 'Negotiated TLS1.3 group:'; then
    printf '%s\n' "$out" | grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' \
      || fail "$4: negotiated $(printf '%s\n' "$out" | grep 'Negotiated TLS1.3 group:'), not X25519MLKEM768"
  fi
  echo "$4: X25519MLKEM768 offered alone, the key exchange completes"
}

# The broker's one line per outbound TLS 1.3 handshake (mediatore-proto's tls.rs, register
# row K-2): with <server> as tls.server, at least one, and every one X25519MLKEM768. Reads
# the log on stdin.
kx_broker_negotiated() { # <server> <label> < broker log
  local lines
  lines=$(grep -F "TLS key exchange negotiated" | grep -F "tls.server=$1 " || true)
  [ -n "$lines" ] || fail "$2: no 'TLS key exchange negotiated' line for tls.server=$1 in the broker log"
  printf '%s\n' "$lines" | grep -vF "tls.group=X25519MLKEM768 " | grep -q . \
    && fail "$2: the broker negotiated a group other than X25519MLKEM768 with $1: $(printf '%s\n' "$lines" | grep -vF 'tls.group=X25519MLKEM768 ' | head -1 | cut -c1-240)"
  printf '%s\n' "$lines" | grep -qF "tls.post_quantum=false" && fail "$2: a broker connection to $1 was classical"
  echo "$2: the broker negotiated X25519MLKEM768 with $1 on each of its $(printf '%s\n' "$lines" | wc -l | tr -d ' ') handshake(s)"
}

# A background port-forward to <namespace> <service> <port>; sets KX_PF_PID and KX_PF_PORT.
# The caller stops it with kx_forward_stop.
KX_PF_PID=""
KX_PF_PORT=""
kx_forward() { # <kubeconfig> <namespace> <service> <port> <log file>
  local i
  kubectl --kubeconfig "$1" -n "$2" port-forward "svc/$3" "0:$4" > "$5" 2>&1 &
  KX_PF_PID=$!
  KX_PF_PORT=""
  for ((i = 0; i < 30; i++)); do
    KX_PF_PORT=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) .*/\1/p' "$5" | head -1)
    [ -n "$KX_PF_PORT" ] && return 0
    sleep 1
  done
  fail "no port-forward to svc/$3 in $2 within 30s: $(cat "$5")"
}
kx_forward_stop() {
  [ -n "$KX_PF_PID" ] || return 0
  kill "$KX_PF_PID" 2>/dev/null || true
  wait "$KX_PF_PID" 2>/dev/null || true
  KX_PF_PID=""
}
