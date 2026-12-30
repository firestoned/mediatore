#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# ADR-0028 against a real Envoy and a real SPIRE (`make kind-e2e-gateway`): the gateway
# pod from dev/kind/gateway (Envoy on the gateway SVID over SDS, mediatore gateway beside
# it under its own identity, spiffe://<td>/gateway/authorizer, ADR-0053: the two containers
# are told apart by name in two ClusterSPIFFEIDs), the broker from deploy/base, and claim-side pods shaped like a sandbox VM: the real
# `mediatore egress-proxy` as a sidecar with a claim SVID the real agent issued, its
# forwarder tunnelling every upstream through the gateway (ADR-0028 decision 3, ADR-0027
# decision 8), and a workload beside it with no socket and no route of its own, driving the
# proxy as the jail does (the testkit's probe in its via-proxy mode). A sandbox is created
# and bound as in the sandbox tier, so the broker has a live claim whose allowlist is one
# destination, a TLS server on the fixture CA `make kind-gateway` minted.
#
#   gateway-e2e.sh <admin kubeconfig> <broker SA kubeconfig> <trust domain> <ek pem> <ek hash file> <destination ca pem> [<state dir>]
#
# With a state dir (`make kind-e2e-gateway-policy`, ADR-0030), the same run goes under a
# policy: notaio publishes a bundle for the claim's policy whose direct `egress[]` names the
# destination's second port and an entry with rules; the broker, trusting notaio's key, runs
# in `policy.egress: shadow` first, so the second port stays refused at the gateway while the
# broker logs what it would have added and the sandbox reports P006; then in `enforce`, so a
# tunnel to the second port opens and the destination answers through it, the entry with
# rules is still refused (P007) and the audience endpoints stand. The rest of the run is the
# same in both modes, which is what "shadow serves today's answer" means.
#
# With `audiences` as well (`make kind-e2e-gateway-audience`, ADR-0055), after those stages:
# notaio's platform audience namespace is set; a team SandboxAudience defines e2e-egress in the
# claim's namespace (a `secret` backend, a Secret there, the broker's `resourceNames` Role) and
# a platform one in the platform namespace reads OpenBao KV; the broker is restarted once into
# `policy.audience_definitions.mode: bundles` with `audiences[]` removed. The claim's tunnel then
# carries the team Secret (the destination logs its fingerprint, never the value), the Secret is
# rotated and the next tunnel carries the new one with the same broker pod, and a sandbox in
# another namespace naming the team audience is refused as one not configured.
#
# Then ADR-0061, on the same claim: its record holds what the node pod's first `GET /v1/me`
# handed it (the bundle version it was bound under, e2e-egress to the destination with no
# rules). The broker moves to `policy.audiences: enforce` with `policy.follow: shadow`, and
# notaio publishes a version narrowing e2e-egress to `GET /narrow/**`: the next mint is served,
# the broker logs `rendered_wider` and the sandbox reads `PolicyFollowed False WouldRefuse`.
# Under `policy.follow: enforce` the mint is `403 policy_changed` (the workload sees `502
# token_unavailable`) and the gateway's answer is a released claim's 404 (`claim_gone`), the
# claim itself kept. A version back inside is still refused while enforce stands; under shadow
# again the claim is served and the verdict cleared.
#
# What it proves: the workload's request reaches its one destination through the proxy's
# tunnel, with the STS token swapped in, and the destination answers; a second host and a
# second port are refused by the authorizer and the workload sees 502 gateway_refused with
# the code in the proxy's log; a proxy holding a node SVID is refused by Envoy's validator
# before any check and the workload sees 502 gateway_unreachable; with the broker gone the
# cached allowlist stands in until the stale bound and then the outage is a refusal; a
# released claim is cut off once its answer is stale; a client holding the listeners'
# identity is refused by the broker at the handshake and the gateway entry admission policy
# admits its two shapes and nothing wider (ADR-0053 decisions 3 and 4, server-side dry
# runs); the logs (Envoy's access log, the
# authorizer's decisions, the proxy's forwards, the destination's requests) agree on who
# reached what.
set -euo pipefail
cd "$(dirname "$0")/../.."

ADMIN_KUBECONFIG=${1:?admin kubeconfig}
SA_KUBECONFIG=${2:?broker ServiceAccount kubeconfig}
TD=${3:?trust domain}
EK_PEM=${4:?ek pem}
EK_HASH=$(tr -d '\n' < "${5:?ek hash file}")
DEST_CA_PEM=${6:?destination ca pem}
# Set: the ADR-0030 stages, with notaio's keys in <state dir>/notaio/public-key.txt and mldsa-public-key.txt.
POLICY_STATE=${7:-}
# `audiences`: the ADR-0055 stage after them (needs the state dir).
AUDIENCES=${8:-}
K=(kubectl --kubeconfig "$ADMIN_KUBECONFIG")
KSA=(kubectl --kubeconfig "$SA_KUBECONFIG")
BROKER_NS=mediatore-system
NS=mediatore-e2e-gateway
ISSUER=https://issuer.example.com
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-180}
ENTRY_SELECTOR=app.kubernetes.io/managed-by=mediatore
GATEWAY=gateway.$NS.svc.cluster.local:8443
DEST_HOST=destination.$NS.svc.cluster.local
DESTINATION=$DEST_HOST:8443
# ADR-0030: the destination's second port, a policy's direct egress entry the gateway can
# enforce exactly; and one it cannot (rules), never served.
DIRECT=$DEST_HOST:8081
# ADR-0054 decision 6: a second sandbox namespace beside $NS, holding a sandbox that names
# $NS's policy; mapped to draw from $NS, then unmapped, so the two claims are judged side by
# side. Only the AgentSandbox and its claim live there; the probe pods stay in $NS.
NSB=mediatore-e2e-gateway-b
RULED=only-some.$NS.svc.cluster.local:443
POLICY=e2e-gateway
BUNDLE_CM=$POLICY-bundle
VERSION_ANN='sandbox\.firestoned\.io/bundle-version'
PROXY=http://127.0.0.1:3128
# The phantom the workload presents (ADR-0025 decision 3); a fixture, never a secret.
PHANTOM=e2e-phantom-0123456789abcdef0123456789abcdef
# What the authorizer in dev/kind/gateway/gateway.yaml runs with.
FRESH_SECS=5
STALE_SECS=120
# The gateway's name in its authorizer's identity (dev/kind/gateway/gateway.yaml, ADR-0103).
GATEWAY_NAME=e2e-gateway

command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required (the classical-client refusal, roadmap 19 K-1)" >&2; exit 1; }
[ -z "$POLICY_STATE" ] || [ -f "$POLICY_STATE/notaio/mldsa-public-key.txt" ] || { echo "no $POLICY_STATE/notaio/mldsa-public-key.txt: run make kind-notaio first" >&2; exit 1; }
[ -z "$POLICY_STATE" ] || [ -f "$POLICY_STATE/notaio/public-key.txt" ] || { echo "no $POLICY_STATE/notaio/public-key.txt: run make kind-notaio first" >&2; exit 1; }

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*"; dump; exit 1; }
plain() { sed "s/$(printf '\033')\[[0-9;]*m//g"; }

broker_pod()  { "${K[@]}" -n "$BROKER_NS" get pods -l app.kubernetes.io/name=mediatore -o json 2>/dev/null | jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")] | sort_by(.metadata.creationTimestamp) | last | select(. != null) | "pod/" + .metadata.name'; }
BROKER_POD=""
broker_logs() { [ -n "$BROKER_POD" ] && "${K[@]}" -n "$BROKER_NS" logs "$BROKER_POD" 2>/dev/null | plain || true; }
envoy_logs()  { "${K[@]}" -n "$NS" logs deploy/gateway -c envoy 2>/dev/null || true; }
# The authorizer's and the proxy's string fields print quoted (tracing's Debug form);
# the quotes are dropped so a field can be matched as key=value.
authz_logs()  { "${K[@]}" -n "$NS" logs deploy/gateway -c authorizer 2>/dev/null | plain | tr -d '"' || true; }
dest_logs()   { "${K[@]}" -n "$NS" logs deploy/destination -c destination 2>/dev/null || true; }
direct_logs() { "${K[@]}" -n "$NS" logs deploy/destination -c direct 2>/dev/null || true; }
pod_logs()    { "${K[@]}" -n "$NS" logs "pod/$1" -c workload 2>/dev/null | plain || true; }
proxy_logs()  { "${K[@]}" -n "$NS" logs "pod/$1" -c proxy 2>/dev/null | plain | tr -d '"' || true; }
node_logs()   { "${K[@]}" -n "$NS" logs pod/node 2>/dev/null | plain || true; }
pod_phase()   { "${K[@]}" -n "$NS" get pod "$1" -o jsonpath='{.status.phase}' 2>/dev/null || true; }
entries()     { "${K[@]}" get clusterstaticentries -l "$ENTRY_SELECTOR" -o jsonpath='{range .items[*]}{.metadata.name} {.spec.spiffeID}{"\n"}{end}' 2>/dev/null || true; }
sandbox()     { "${K[@]}" -n "$NS" get agentsandbox "$1" -o json 2>/dev/null || true; }
field()       { sandbox "$1" | jq -r "$2 // empty"; }
verdict()     { sandbox "$1" | jq -r '.status.conditions[]? | select(.type == "PolicyConformant") | "\(.status) \(.reason) \(.message)"'; }
verdict_has() { verdict sb-gw | grep -F "$1" | grep -qF "${2:-}"; }
bundle_version() { "${K[@]}" -n "$NS" get configmap "$BUNDLE_CM" -o jsonpath="{.metadata.annotations.$VERSION_ANN}" 2>/dev/null || true; }

PROBES=(probe-claim probe-node probe-enforce probe-b-mapped probe-b-unmapped probe-a-kept probe-aud-1 probe-aud-2 probe-follow-1 probe-follow-2 probe-follow-3 probe-follow-4 probe-follow-5 probe-follow-6 probe-warm probe-outage-1 probe-outage-2 probe-released)

dump() {
  # A watch retried every second on a namespace this tier never grants drowns the tail otherwise.
  printf '\n--- broker (last 40 lines, the watch-list 403 retries left out)\n'; broker_logs | grep -vF "is forbidden" | tail -40
  printf '\n--- envoy (last 40 lines)\n'; envoy_logs | tail -40
  printf '\n--- authorizer (last 40 lines)\n'; authz_logs | tail -40
  printf '\n--- destination (last 20 lines)\n'; dest_logs | tail -20
  if [ -n "$POLICY_STATE" ]; then
    printf '\n--- destination, direct port (last 10 lines)\n'; direct_logs | tail -10
    printf '\n--- sb-gw verdict: %s\n' "$(verdict sb-gw)"
    printf '\n--- sb-gw PolicyFollowed (ADR-0061): %s\n' "$(sandbox sb-gw | jq -c '[.status.conditions[]? | select(.type == "PolicyFollowed")], .status.record.follow')"
    printf '\n--- broker, ADR-0061 lines\n'; broker_logs | grep -F "ADR-0061" | tail -10
    printf '\n--- notaio (last 20 lines)\n'; "${K[@]}" -n notaio-system logs deploy/notaio --tail=20 2>/dev/null | plain || true
  fi
  printf '\n--- %s pods\n' "$NS"; "${K[@]}" -n "$NS" get pods -o wide 2>/dev/null || true
  for p in "${PROBES[@]}"; do
    printf '\n--- %s (workload)\n' "$p"; pod_logs "$p" | tail -12
    printf '\n--- %s (proxy)\n' "$p"; proxy_logs "$p" | tail -12
  done
}

FILES=$(mktemp -d)
PF_PID=
cleanup() {
  [ -z "$PF_PID" ] || kill "$PF_PID" 2>/dev/null || true
  rm -rf "$FILES"
  "${K[@]}" -n "$NS" delete agentsandbox --all --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$NSB" delete agentsandbox --all --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$NS" delete pod node probe-listener "${PROBES[@]}" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$NS" delete configmap forward-files --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" delete clusterspiffeid mediatore-e2e-gateway-node mediatore-e2e-gateway-claim mediatore-e2e-gateway-claim-b mediatore-e2e-gateway-listener-probe --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" delete clusterstaticentries -l "$ENTRY_SELECTOR" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$BROKER_NS" scale deploy/mediatore --replicas=1 >/dev/null 2>&1 || true
}
# At the end only (cleanup also runs mid-script, for a clean slate): the policy fixtures
# removed and the broker's configuration as the overlay ships it, for the tiers after this one.
policy_teardown() {
  [ -n "$POLICY_STATE" ] || return 0
  "${K[@]}" -n "$NS" delete sandboxpolicy "$POLICY" exposureceiling "$POLICY" configmap "$BUNDLE_CM" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" delete namespace "$NSB" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" apply -k dev/kind/broker >/dev/null 2>&1 || true
  "${K[@]}" -n "$BROKER_NS" rollout restart deploy/mediatore >/dev/null 2>&1 || true
  "${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null 2>&1 || true
}
# ADR-0055's fixtures removed and notaio's audience switch off again, before the broker is restored.
NSPLAT=mediatore-e2e-platform
audience_teardown() {
  [ -n "$AUDIENCES" ] || return 0
  "${K[@]}" -n "$NS" delete sandboxaudience e2e-egress --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$NS" delete secret e2e-egress-token --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" -n "$NS" delete role,rolebinding mediatore-audience-credentials --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" -n notaio-system set env deployment/notaio NOTAIO_AUDIENCE_PLATFORM_NAMESPACE- >/dev/null 2>&1 || true
  "${K[@]}" delete namespace "$NSPLAT" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap 'cleanup; audience_teardown; policy_teardown' EXIT

wait_for() { # <seconds> <description> <command...>
  local secs=$1 what=$2 i; shift 2
  for ((i = 0; i < secs; i++)); do "$@" && return 0; sleep 1; done
  fail "$what not seen within ${secs}s"
}
log_has() { broker_logs | grep -F "$1" | grep -qF "${2:-}"; }
# A line of a log carrying every fragment given. Used through wait_for: Envoy writes a
# tunnel's access-log line when the stream ends and kubectl shows it a moment later, which
# a one-shot grep lost on a slow runner (CI, 2026-11-04).
envoy_has() { envoy_logs | grep -F "$1" | grep -F "${2:-}" | grep -qF "${3:-}"; }
authz_has() { authz_logs | grep -F "$1" | grep -F "${2:-}" | grep -qF "${3:-}"; }
dest_has()  { dest_logs | grep -F "$1" | grep -qF "${2:-}"; }
direct_has() { direct_logs | grep -F "$1" | grep -qF "${2:-}"; }
proxy_has() { proxy_logs "$1" | grep -F "$2" | grep -qF "${3:-}"; }
LOG_WAIT=30
wait_for_end() {
  local pod=$1 i
  for ((i = 0; i < TIMEOUT; i++)); do
    case "$(pod_phase "$pod")" in Succeeded|Failed) return 0 ;; esac
    sleep 1
  done
  fail "$pod: still running after ${TIMEOUT}s"
}
# A sandbox-shaped pod with role label <role> (`claim`, `claim-b` or `node`; the part before
# the dash is the SVID kind it must start on): the real egress proxy as a sidecar (the
# claim SVID through the CSI volume, the routes, the gateways and the phantom from the
# ConfigMap, its forwarder dialling the gateway) and the workload beside it with no socket,
# driving the proxy through the checks given. <credential> is `phantom` to present the
# phantom on every request or `bare` to send none. Waits for the pod to end and shows the
# workload's lines.
probe() { # <name> <role label> <credential> <check>...
  local name=$1 role=$2 credential=$3; shift 3
  local args="" phantom_arg=""
  for c in "$@"; do args="$args
        - --check
        - \"$c\""
  done
  [ "$credential" = phantom ] && phantom_arg="
        - --phantom-file
        - /etc/forward/phantom"
  "${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: $NS
  labels: { mediatore.dev/e2e-role: $role }
  annotations: { kubectl.kubernetes.io/default-container: workload }
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: { type: RuntimeDefault }
  initContainers:
    # The egress proxy as a native sidecar: up before the workload, ended with the pod.
    - name: proxy
      image: ghcr.io/firestoned/mediatore:kind
      imagePullPolicy: Never
      restartPolicy: Always
      command:
        - /usr/bin/mediatore
        - egress-proxy
        - --listen
        - 127.0.0.1:3128
        - --mediatore-url
        - https://mediatore-sandbox.mediatore-system.svc
        - --routes
        - /etc/forward/routes.json
        - --gateways
        - /etc/forward/gateways.json
        - --phantom-file
        - /etc/forward/phantom
      env:
        - { name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///run/spire/sockets/spire-agent.sock" }
        - { name: RUST_LOG, value: "info" }
      volumeMounts:
        - { name: spire-agent-socket, mountPath: /run/spire/sockets, readOnly: true }
        - { name: forward-files, mountPath: /etc/forward, readOnly: true }
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
  containers:
    # The workload: no Workload API socket, no broker, the proxy on loopback and the phantom.
    - name: workload
      image: localhost/mediatore-e2e:kind
      imagePullPolicy: Never
      command:
        - /usr/bin/gateway-probe
        - via-proxy
        - --proxy
        - "$PROXY"$phantom_arg$args
      volumeMounts:
        - { name: forward-files, mountPath: /etc/forward, readOnly: true }
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
  volumes:
    - name: spire-agent-socket
      csi: { driver: csi.spiffe.io, readOnly: true }
    - name: forward-files
      configMap: { name: forward-files }
YAML
  wait_for_end "$name"
  pod_logs "$name" | grep -F "probe " || true
  # The identity first: a proxy on the wrong SVID fails every check for a reason that is
  # not the one under test (dev/kind/spire/fallback-patch.yaml).
  proxy_logs "$name" | grep -F "SVID from the Workload API" | grep -qF "spiffe_id=spiffe://$TD/banlieue/${role%%-*}/" \
    || fail "$name: the proxy did not start on a ${role%%-*} SVID ($(proxy_logs "$name" | grep -F "SVID from the Workload API" | grep -o 'spiffe_id=[^ ]*' || echo 'none logged'))"
  # The proxy runs beside the jail: it makes itself non-dumpable before anything else
  # (ADR-0110 decision 5, egress::undumpable, which reads the attribute back), then starts only
  # behind its address-family filter (crates/mediatore-guest/src/seccomp.rs, restrict_families,
  # which proves the filter by asking for a socket it must refuse), and says so.
  proxy_logs "$name" | grep -qF "not dumpable: no process but root's may trace it" \
    || fail "$name: the proxy did not report itself non-dumpable"
  proxy_logs "$name" | grep -qF "address families restricted to unix and inet" \
    || fail "$name: the proxy did not report its address-family filter"
  [ "$(pod_phase "$name")" = Succeeded ] || fail "$name did not end as expected"
}

# ADR-0030: the broker's configuration with a `policy` section trusting notaio's key, the
# bundles read from this namespace, the switch as given; applied and the broker restarted.
broker_policy_config() { # <shadow|enforce> [watched namespaces] [further lines of the section]
  local key_id public_key ml_key_id ml_public_key
  read -r key_id public_key < "$POLICY_STATE/notaio/public-key.txt"
  # notaio signs hybrid; the broker requires both halves by default (ADR-0085).
  read -r ml_key_id ml_public_key < "$POLICY_STATE/notaio/mldsa-public-key.txt"
  {
    if [ -n "${BUNDLES_MODE:-}" ]; then
      # ADR-0055 decision 8: under `bundles` the file lists no audience.
      awk '/^audiences:/ { skip = 1; next } skip && /^[^ #-]/ { skip = 0 } !skip' dev/kind/broker/mediatore.yaml
    else
      cat dev/kind/broker/mediatore.yaml
    fi
    printf 'policy:\n  trusted_keys:\n    - { id: "%s", public_key: "%s" }\n    - { id: "%s", algorithm: ml-dsa-65, public_key: "%s" }\n  namespaces: [%s]\n  egress: %s\n' "$key_id" "$public_key" "$ml_key_id" "$ml_public_key" "${2:-$NS}" "$1"
    [ -n "${3:-}" ] && printf '%s\n' "$3"
  } > "$FILES/mediatore.yaml"
  "${K[@]}" -n "$BROKER_NS" create configmap mediatore-config --from-file=mediatore.yaml="$FILES/mediatore.yaml" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  "${K[@]}" -n "$BROKER_NS" rollout restart deploy/mediatore >/dev/null
  # A start check that refuses the config leaves the new pod crash-looping: its own log says
  # why, and the teardown restores the broker before any dump could read it.
  if ! "${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null; then
    local newest
    newest=$("${K[@]}" -n "$BROKER_NS" get pods -l app.kubernetes.io/name=mediatore --sort-by=.metadata.creationTimestamp -o name 2>/dev/null | tail -1)
    printf '\n--- %s (the restart that did not come up)\n' "$newest"
    "${K[@]}" -n "$BROKER_NS" logs "$newest" --tail=20 2>/dev/null | plain || true
    "${K[@]}" -n "$BROKER_NS" logs "$newest" --previous --tail=20 2>/dev/null | plain || true
    fail "the broker did not come up on the $1 config"
  fi
  BROKER_POD=$(broker_pod)
  [ -n "$BROKER_POD" ] || fail "no Running broker pod in $BROKER_NS"
  wait_for "$TIMEOUT" "'policy bundle reflector running' in the broker log" log_has "policy bundle reflector running"
  # The mode is read off the log, never inferred from the start succeeding.
  wait_for "$TIMEOUT" "'policy.egress' mode=$1 in the broker log" log_has "policy.egress" "mode=$1"
}

if [ -n "$POLICY_STATE" ]; then
  say "policy (ADR-0030): notaio's bundle Role and the broker's read Role in $NS; the broker in policy.egress: shadow"
  "${K[@]}" -n "$NS" delete sandboxpolicy "$POLICY" exposureceiling "$POLICY" configmap "$BUNDLE_CM" --ignore-not-found --wait=true >/dev/null
  "${K[@]}" -n "$NS" apply -f dev/kind/notaio/notaio-bundles.yaml >/dev/null
  mkdir -p "$POLICY_STATE/policy-bundles"
  printf 'namespace: %s\nresources:\n  - ../../deploy/policy-bundles\n' "$NS" > "$POLICY_STATE/policy-bundles/kustomization.yaml"
  "${K[@]}" apply -k "$POLICY_STATE/policy-bundles" >/dev/null
  broker_policy_config shadow
  echo "reflector running on ${BROKER_POD#pod/}, switch shadow"

  say "policy (ADR-0030): the claim's policy, its audience exactly the broker's, two direct egress entries ($DIRECT; $RULED with rules)"
  "${K[@]}" -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: sandbox.firestoned.io/v1alpha2
kind: ExposureCeiling
metadata:
  name: $POLICY
spec:
  audiences:
    - name: e2e-egress
      access: Read
      maxTtlSeconds: 900
      endpoints: ["$DESTINATION"]
      # The policy is on the 'lab' profile: its audiences must be classified LabOnly (notaio L020). No backticks: an unquoted heredoc runs them.
      dataScope: LabOnly
  egressHosts: ["$DIRECT", "$RULED"]
  tools: []
  # Since notaio v0.17.0 a LabOnly profile publishes only when the ceiling names it (L046).
  profiles: ["lab"]
  maxLeaseSeconds: 3600
  approvals:
    - role: Security
      reference: https://github.com/firestoned/mediatore/pull/1
---
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxPolicy
metadata:
  name: $POLICY
spec:
  # lab: the one profile that admits rules on a direct egress entry (K4.1 R2), which the
  # gateway cannot enforce and the broker never serves (decision 3, P007).
  profileRef: lab
  subjects:
    groups: ["00000000-0000-0000-0000-000000000000"]
  audiences:
    - name: e2e-egress
      access: Read
      scopes: ["e2e:read"]
      ttlSeconds: 900
      endpoints: ["$DESTINATION"]
      # The widest Read notaio accepts: since v0.17.0 a Read audience lists GET or HEAD rules (L044).
      rules:
        - { method: GET, path: "/**" }
        - { method: HEAD, path: "/**" }
  egress:
    - { endpoint: "$DIRECT", rules: [] }
    - endpoint: "$RULED"
      rules:
        - { method: GET, path: "/only/**" }
  tools: []
  lease:
    maxDurationSeconds: 3600
    maxConcurrent: 1
YAML
  published() { [ -n "$(bundle_version)" ]; }
  wait_for "$TIMEOUT" "ConfigMap $BUNDLE_CM with a bundle version" published
  BUNDLE_V=$(bundle_version)
  wait_for "$TIMEOUT" "'policy bundle admitted' version=$BUNDLE_V in the broker log" log_has "policy bundle admitted" "version=$BUNDLE_V"
  echo "bundle v$BUNDLE_V of $NS/$POLICY published by notaio and admitted by the broker"
fi

say "broker: the watcher Lease is held by the running pod"
"${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=60s >/dev/null
BROKER_POD=$(broker_pod)
[ -n "$BROKER_POD" ] || fail "no Running broker pod in $BROKER_NS"
holder_is_pod() { [ "$("${K[@]}" -n "$BROKER_NS" get lease mediatore-watcher -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)" = "${BROKER_POD#pod/}" ]; }
wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
wait_for "$TIMEOUT" "'claim watcher running' in the broker log" log_has "claim watcher running"
echo "held by ${BROKER_POD#pod/}; controllers running"

say "gateway: Envoy on the gateway SVID over SDS, the authorizer beside it on its own, the TLS destination behind it"
"${K[@]}" -n "$NS" rollout status deploy/gateway --timeout=120s >/dev/null
"${K[@]}" -n "$NS" rollout status deploy/destination --timeout=120s >/dev/null
authz_up() { authz_logs | grep -qF "gateway authorizer listening"; }
wait_for "$TIMEOUT" "'gateway authorizer listening' in the authorizer log" authz_up
# ADR-0053 decisions 1 and 2, ADR-0103 decision 1: the authorizer's container holds its
# gateway's own ID, exactly (the line ends there: nothing under it), selected by ID from the
# Workload API, and reports under the name in it. The Envoy container holds
# spiffe://<td>/gateway, which is what the forwarder verifies further down (gateway_id=) and
# what the next stage shows the broker refusing.
authz_logs | grep -F "the authorizer's SVID from the Workload API" | grep -qE "spiffe_id=spiffe://$TD/gateway/authorizer/$GATEWAY_NAME( |\$)" || fail "the authorizer did not get spiffe://$TD/gateway/authorizer/$GATEWAY_NAME"
authz_logs | grep -F "under the name in this authorizer's identity" | grep -qE "gateway=$GATEWAY_NAME( |\$)" || fail "the authorizer does not report under its identity's name, $GATEWAY_NAME"
envoy_ready() { envoy_logs | grep -qE "all dependencies initialized|starting main dispatch loop"; }
wait_for "$TIMEOUT" "Envoy's main dispatch loop" envoy_ready
dest_logs | grep -F "destination listening" | grep -qF "tls=true" || fail "the destination is not serving TLS"
echo "authorizer as spiffe://$TD/gateway/authorizer/$GATEWAY_NAME; Envoy on spiffe://$TD/gateway, up on its bootstrap; the destination on the fixture CA"

say "the data port offers X25519MLKEM768 alone (roadmap 19, K-1): a client offering only classical groups is refused in the handshake"
# Every client of the listener is built here and offers the hybrid alone, so a classical-only
# ClientHello has no group in common with Envoy, which answers with a handshake_failure alert
# (40) before any certificate. The alert is what is asserted: a port-forward that never reached
# Envoy fails differently. openssl on the runner, with no client certificate: the group is
# decided first, and a client that gets past it is refused for its missing certificate later
# (alert 116), which the hybrid control below shows when this openssl knows the hybrid (3.5 and
# later). Every tunnel further down is the forwarder negotiating it.
"${K[@]}" -n "$NS" port-forward svc/gateway 0:8443 > "$FILES/port-forward.log" 2>&1 &
PF_PID=$!
pf_port() { sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) .*/\1/p' "$FILES/port-forward.log" | head -1; }
pf_up() { [ -n "$(pf_port)" ]; }
wait_for 30 "the port-forward to the gateway's data port" pf_up
PF=$(pf_port)
classical=$(openssl s_client -connect "127.0.0.1:$PF" -tls1_3 -groups X25519:P-256:P-384 -servername gateway </dev/null 2>&1 || true)
printf '%s\n' "$classical" | grep -qE 'alert handshake failure|alert number 40' \
  || fail "a classical-only client was not refused with handshake_failure: $(printf '%s\n' "$classical" | grep -E 'alert|error|Negotiated|CONNECTED' | head -3)"
printf '%s\n' "$classical" | grep -q 'BEGIN CERTIFICATE' && fail "a classical-only client was shown the gateway's certificate"
if openssl s_client -help 2>&1 | grep -q -- '-groups' && openssl list -kem-algorithms 2>/dev/null | grep -qi 'MLKEM768'; then
  hybrid=$(openssl s_client -connect "127.0.0.1:$PF" -tls1_3 -groups X25519MLKEM768 -servername gateway </dev/null 2>&1 || true)
  printf '%s\n' "$hybrid" | grep -q 'BEGIN CERTIFICATE' \
    || fail "a client offering X25519MLKEM768 did not reach the gateway's certificate: $(printf '%s\n' "$hybrid" | grep -E 'alert|error|Negotiated' | head -3)"
  echo "X25519MLKEM768 offered: the handshake reaches the gateway's certificate"
else
  echo "this openssl ($(openssl version)) has no X25519MLKEM768: the hybrid side is the forwarder's tunnels below"
fi
kill "$PF_PID" 2>/dev/null || true; wait "$PF_PID" 2>/dev/null || true; PF_PID=
echo "classical-only (X25519, P-256, P-384): refused with handshake_failure, no certificate shown"

say "the listeners' identity is no peer of the broker (ADR-0053 decision 3): a client holding spiffe://$TD/gateway is refused in the handshake"
# The identity the Envoy container holds, issued by the same agent to a pod of its own, and
# the shipped token client asking the broker with it. Before ADR-0053 this name completed
# the handshake and was answered on the gateway route; now it is a stranger to the listener.
"${K[@]}" -n "$NS" delete pod probe-listener --ignore-not-found --wait=true >/dev/null 2>&1 || true
"${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: mediatore-e2e-gateway-listener-probe
spec:
  className: spire-server-spire
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/gateway"
  podSelector:
    matchLabels: { mediatore.dev/e2e-role: listener-probe }
  namespaceSelector:
    matchLabels: { kubernetes.io/metadata.name: $NS }
  ttl: 1h
---
apiVersion: v1
kind: Pod
metadata:
  name: probe-listener
  namespace: $NS
  labels: { mediatore.dev/e2e-role: listener-probe }
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: workload
      image: ghcr.io/firestoned/mediatore:kind
      imagePullPolicy: Never
      command: ["/usr/bin/mediatore", "token", "--audience", "e2e-egress"]
      env:
        - { name: MEDIATORE_URL, value: "https://mediatore-sandbox.mediatore-system.svc" }
        - { name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///run/spire/sockets/spire-agent.sock" }
      volumeMounts:
        - { name: spire-agent-socket, mountPath: /run/spire/sockets, readOnly: true }
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
  volumes:
    - name: spire-agent-socket
      csi: { driver: csi.spiffe.io, readOnly: true }
YAML
wait_for_end probe-listener
pod_logs probe-listener | grep -qF "mediatore: " && fail "a client holding the listeners' identity received an HTTP answer from the broker"
# The broker's own words for it, on exactly that ID (the pattern ends at the ID, so the
# authorizer's longer one never satisfies it).
listener_refused() { broker_logs | grep -F "peer authenticated but not authorized here" | grep -qE "spiffe_id=spiffe://$TD/gateway( |\$)"; }
wait_for "$LOG_WAIT" "the broker refusing spiffe://$TD/gateway at the handshake" listener_refused
broker_logs | grep -F "mtls connection" | grep -qE "spiffe_id=spiffe://$TD/gateway( |\$)" && fail "spiffe://$TD/gateway completed a handshake with the broker"
"${K[@]}" -n "$NS" delete pod probe-listener --ignore-not-found --wait=false >/dev/null 2>&1 || true
"${K[@]}" delete clusterspiffeid mediatore-e2e-gateway-listener-probe --ignore-not-found --wait=false >/dev/null 2>&1 || true
echo "no HTTP answer; the broker: authenticated, not authorized"

say "gateway entries (ADR-0053 decision 4): the admission policy admits the two shapes and nothing wider, for any principal; the broker's own policy still refuses it both IDs"
# Server-side dry runs: admission judges each, nothing is ever created. The admin identity
# is not the broker's, which is the point: this policy binds whoever applies a gateway entry.
ZEROS=0000000000000000000000000000000000000000000000000000000000000000
dry_entry() { # <admin|broker> <name> <path after the trust domain> <selectors, a YAML flow list> [<one more spec line>] [<x509SVIDTTL>]
  local who=$1 name=$2 path=$3 selectors=$4 extra=${5:-} ttl=${6:-1h}
  local -a kc=("${K[@]}")
  [ "$who" = broker ] && kc=("${KSA[@]}")
  "${kc[@]}" create --dry-run=server -o name -f - 2>&1 <<YAML || true
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterStaticEntry
metadata:
  name: $name
spec:
  className: spire-server-spire
  spiffeID: spiffe://$TD$path
  parentID: spiffe://$TD/spire/agent/tpm/$ZEROS
  selectors: $selectors
  x509SVIDTTL: $ttl
  $extra
YAML
}
entry_admitted() { # <dry_entry arguments>
  local out; out=$(dry_entry "$@")
  grep -qF "clusterstaticentry.spire.spiffe.io/$2" <<<"$out" || fail "the gateway entry $2 ($3, $4) was not admitted: $out"
}
entry_refused() { # <the refusal must carry this> <dry_entry arguments>
  local why=$1 out; shift; out=$(dry_entry "$@")
  grep -qF "clusterstaticentry.spire.spiffe.io/$2" <<<"$out" && fail "the entry $2 ($3, $4 ${5:-} ${6:-}) was admitted"
  grep -qF -- "$why" <<<"$out" || fail "the entry $2 ($3, $4 ${5:-} ${6:-}) was refused, but not for '$why': $out"
}
# `kubectl apply` returned when the policy was stored; the API server enforces it a moment later.
gateway_policy_settled() { dry_entry admin gw-probe-settle /gateway/other '["unix:user:envoy"]' | grep -qF "nothing else lives under /gateway"; }
wait_for 60 "the gateway entry admission policy enforced" gateway_policy_settled
entry_admitted admin gw-probe-envoy /gateway '["unix:user:envoy"]'
entry_admitted admin gw-probe-inject /gateway '["unix:user:envoy-inject"]'
entry_admitted admin gw-probe-authorizer /gateway/authorizer/gw-probe '["unix:user:mediatore-gateway"]'
entry_refused "its selector is unix:user:mediatore-gateway" admin gw-pa-authorizer /gateway/authorizer/gw-pa '["unix:user:envoy"]'
entry_refused "its selector is unix:user:mediatore-gateway" admin gw-pb-authorizer /gateway/authorizer/gw-pb '["unix:user:envoy-inject"]'
entry_refused "its selector is unix:user:envoy or unix:user:envoy-inject" admin gw-probe-c /gateway '["unix:user:mediatore-gateway"]'
entry_refused "exactly one selector" admin gw-probe-d /gateway '["unix:user:envoy", "unix:user:envoy-inject"]'
entry_refused "exactly one selector" admin gw-pe-authorizer /gateway/authorizer/gw-pe '["unix:user:mediatore-gateway", "unix:uid:0"]'
entry_refused "its selector is unix:user:envoy or unix:user:envoy-inject" admin gw-probe-f /gateway '["unix:uid:0"]'
entry_refused "nothing else lives under /gateway" admin gw-probe-g /gateway/gateway-01 '["unix:user:envoy"]'
entry_refused "nothing else lives under /gateway" admin gw-probe-h /gateway/authorizer/gw/1 '["unix:user:mediatore-gateway"]'
entry_refused "never admin" admin gw-pi-authorizer /gateway/authorizer/gw-pi '["unix:user:mediatore-gateway"]' 'admin: true'
# ADR-0103: the shared authorizer ID is no longer admitted, and an authorizer's entry carries
# its gateway's name in its own object name, so no two entries can hold one gateway's name.
entry_refused "nothing else lives under /gateway" admin gw-probe-shared /gateway/authorizer '["unix:user:mediatore-gateway"]'
entry_refused "one entry per gateway name" admin gw-pn-authorizer /gateway/authorizer/gw-other '["unix:user:mediatore-gateway"]'
entry_refused "at most 4h" admin gw-probe-j /gateway '["unix:user:envoy"]' '' 5h
entry_refused "no DNS names" admin gw-probe-k /gateway '["unix:user:envoy"]' 'dnsNames: ["gateway.home.example"]'
# The broker's ServiceAccount, under a name its own policy allows: refused by that policy's
# spiffeID rule, for both IDs, as before ADR-0053 and still.
entry_refused "spiffeID must be spiffe://<td>/banlieue/node/" broker mediatore-gw-probe-l /gateway '["unix:user:envoy"]'
entry_refused "spiffeID must be spiffe://<td>/banlieue/node/" broker mediatore-gw-m-authorizer /gateway/authorizer/mediatore-gw-m '["unix:user:mediatore-gateway"]'
echo "admitted: the listeners' two entries and one gateway's authorizer; refused: swapped selectors, two selectors, other paths, the shared authorizer ID, an authorizer entry named for another gateway, admin, a long TTL, DNS names; the broker's ServiceAccount: neither ID"

say "the broker's entries (ADR-0056 decision 4): the entries policy claims an entry by its name, its label or its path whoever sends it, and admits one only from the broker's ServiceAccount"
# Server-side dry runs again. The administrator stands for any principal that is not the
# broker: before ADR-0056 decision 4 the policy did not match what it sent at all.
ENTRIES_POLICY_DENIAL="ValidatingAdmissionPolicy 'mediatore-clusterstaticentry' with binding 'mediatore-clusterstaticentry' denied request"
NOT_THE_BROKER="is the broker's alone to declare"
dry_own() { # <admin|broker> <name> <labels, a YAML flow map> <path after the trust domain> <parent path after the trust domain> <selectors, a YAML flow list> [<className>] [<x509SVIDTTL, or none>]
  local who=$1 name=$2 labels=$3 path=$4 parent=$5 selectors=$6 class=${7:-spire-server-spire} ttl=${8:-}
  local -a kc=("${K[@]}")
  [ "$who" = broker ] && kc=("${KSA[@]}")
  # A claim entry carries its own bound, as the broker's always do (ADR-0095 decision 4).
  if [ -z "$ttl" ]; then case $path in /banlieue/claim/*) ttl=15m ;; *) ttl=none ;; esac; fi
  local ttl_line=""
  [ "$ttl" != none ] && ttl_line="x509SVIDTTL: $ttl"
  "${kc[@]}" create --dry-run=server -o name -f - 2>&1 <<YAML || true
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterStaticEntry
metadata:
  name: $name
  labels: $labels
spec:
  className: $class
  spiffeID: spiffe://$TD$path
  parentID: spiffe://$TD$parent
  selectors: $selectors
  $ttl_line
YAML
}
own_admitted() { # <dry_own arguments>
  local out; out=$(dry_own "$@")
  grep -qF "clusterstaticentry.spire.spiffe.io/$2" <<<"$out" || fail "the entry $2 ($4, sent by the $1) was not admitted: $out"
}
own_refused() { # <the refusal must carry this> <dry_own arguments>
  local why=$1 out; shift; out=$(dry_own "$@")
  grep -qF "clusterstaticentry.spire.spiffe.io/$2" <<<"$out" && fail "the entry $2 ($4, sent by the $1) was admitted"
  grep -qF -- "$ENTRIES_POLICY_DENIAL" <<<"$out" || fail "the entry $2 ($4, sent by the $1) was refused, but not by the entries policy: $out"
  grep -qF -- "$why" <<<"$out" || fail "the entry $2 ($4, sent by the $1) was refused by the entries policy, but not for '$why': $out"
}
OWN='{ app.kubernetes.io/managed-by: mediatore }'
AGENT=/spire/agent/tpm/$ZEROS
CLAIM_ID=/banlieue/claim/00000000-0000-4000-8000-000000000000
CLAIM_SELECTORS='["unix:user:sb-000000000000000000000000"]'
NODE_SELECTORS='["unix:uid:0", "unix:path:/usr/bin/mediatore"]'
# The policy has been stored since the cluster was made; the wait covers an API server
# that was restarted into it a moment ago.
entries_policy_settled() { dry_own admin mediatore-own-probe-settle '{}' "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS" | grep -qF "$NOT_THE_BROKER"; }
wait_for 60 "the entries admission policy claiming an entry by its name" entries_policy_settled
# Not the broker, each sign alone: the name, the label, the path. A permitted shape every
# time, so the sender is the one thing wrong and the one thing said.
own_refused "$NOT_THE_BROKER" admin mediatore-own-probe-a '{}' "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS"
own_refused "$NOT_THE_BROKER" admin mediatore-own-probe-b '{}' /elsewhere/thing "$AGENT" '["unix:uid:0"]'
own_refused "$NOT_THE_BROKER" admin own-probe-c "$OWN" /elsewhere/thing "$AGENT" '["unix:uid:0"]'
own_refused "$NOT_THE_BROKER" admin own-probe-d '{}' "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS"
own_refused "$NOT_THE_BROKER" admin own-probe-e '{}' "/banlieue/node/$ZEROS" "$AGENT" "$NODE_SELECTORS"
own_refused "$NOT_THE_BROKER" admin own-probe-f '{}' /banlieue/other "$AGENT" '["unix:uid:0"]'
# A gateway ID under one of the broker's signs is claimed by both policies and admitted by neither.
own_refused "$NOT_THE_BROKER" admin mediatore-own-probe-g '{}' /gateway "$AGENT" '["unix:user:envoy"]'
own_refused "$NOT_THE_BROKER" admin own-probe-h-authorizer "$OWN" /gateway/authorizer/own-probe-h "$AGENT" '["unix:user:mediatore-gateway"]'
# The broker's ServiceAccount: its two shapes are admitted as before, and what it must not
# declare is refused by the validation that always refused it.
own_admitted broker mediatore-own-probe-claim "$OWN" "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS"
own_admitted broker mediatore-own-probe-node "$OWN" "/banlieue/node/$ZEROS" "$AGENT" "$NODE_SELECTORS"
own_refused "named mediatore-*" broker own-probe-i "$OWN" "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS"
own_refused "parentID must be a tpm agent ID" broker mediatore-own-probe-j "$OWN" "$CLAIM_ID" /spire/server "$CLAIM_SELECTORS"
# ADR-0095 decision 4: a claim entry without its own X.509 bound is refused, and no entry
# carries the broker's own identity, /mediatore, from anyone (it comes from the broker's
# ClusterSPIFFEID, never from an entry).
own_refused "a claim entry must carry x509SVIDTTL" broker mediatore-own-probe-nottl "$OWN" "$CLAIM_ID" "$AGENT" "$CLAIM_SELECTORS" spire-server-spire none
own_refused "$NOT_THE_BROKER" admin own-probe-broker-id '{}' /mediatore "$AGENT" '["unix:uid:0"]'
own_refused "$NOT_THE_BROKER" admin own-probe-broker-sub '{}' /mediatore/other "$AGENT" '["unix:uid:0"]'
own_refused "spiffeID must be spiffe://<td>/banlieue/node/" broker mediatore-own-probe-broker-id "$OWN" /mediatore "$AGENT" '["unix:uid:0"]'
# ADR-0049 decision 11: a second parent shape, the x509pop agent of a guest with no vTPM,
# exactly spire/agent/x509pop/<issuer CN>/<subject CN>. A node entry under one is admitted
# whatever its 64 hex key (CEL has no hash to hold it to its parent with), and so is a claim
# entry; a third segment, a character outside the alphabet and a dot segment are refused.
# Under a tpm parent the node's key must still be its parent's.
X509POP_AGENT=/spire/agent/x509pop/hv-01/3f0c2a1e-7b1d-4e0a-9c55-0a1b2c3d4e5f
ONES=1111111111111111111111111111111111111111111111111111111111111111
PARENT_RULE="parentID must be a tpm agent ID, spiffe://<td>/spire/agent/tpm/<ek-hash>, or an x509pop agent ID"
own_admitted broker mediatore-own-probe-x509pop-node "$OWN" "/banlieue/node/$ONES" "$X509POP_AGENT" "$NODE_SELECTORS"
own_admitted broker mediatore-own-probe-x509pop-claim "$OWN" "$CLAIM_ID" "$X509POP_AGENT" "$CLAIM_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-k "$OWN" "/banlieue/node/$ONES" "$X509POP_AGENT/extra" "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-l "$OWN" "/banlieue/node/$ONES" "/spire/agent/x509pop/hv-01/vm:1" "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-m "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop/hv-01 "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-n "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop/../hv-01 "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-o "$OWN" "$CLAIM_ID" /spire/agent/join_token/abc "$CLAIM_SELECTORS"
own_refused "a node entry's EK hash must equal its parent agent's EK hash" broker mediatore-own-probe-p "$OWN" "/banlieue/node/$ONES" "$AGENT" "$NODE_SELECTORS"
own_refused "$NOT_THE_BROKER" admin own-probe-q '{}' "/banlieue/node/$ONES" "$X509POP_AGENT" "$NODE_SELECTORS"
# The edges of the segment rule: a dot segment last, a segment of 65 characters (64 is the
# most a common name holds), an empty segment, and a parent of another trust domain than
# the entry's own.
SEG64=$(printf 'a%.0s' $(seq 1 64))
own_admitted broker mediatore-own-probe-x509pop-64 "$OWN" "/banlieue/node/$ONES" "/spire/agent/x509pop/hv-01/$SEG64" "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-r "$OWN" "/banlieue/node/$ONES" "/spire/agent/x509pop/hv-01/${SEG64}a" "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-s "$OWN" "/banlieue/node/$ONES" "/spire/agent/x509pop/${SEG64}a/vm-1" "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-t "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop/hv-01/.. "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-u "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop/hv-01/. "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-v "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop//vm-1 "$NODE_SELECTORS"
own_refused "$PARENT_RULE" broker mediatore-own-probe-w "$OWN" "/banlieue/node/$ONES" /spire/agent/x509pop/hv-01/ "$NODE_SELECTORS"
# dry_own writes both IDs under the tier's trust domain; this one names its parent in another trust domain.
other_td=$("${KSA[@]}" create --dry-run=server -o name -f - 2>&1 <<YAML || true
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterStaticEntry
metadata:
  name: mediatore-own-probe-x
  labels: $OWN
spec:
  className: spire-server-spire
  spiffeID: spiffe://$TD/banlieue/node/$ONES
  parentID: spiffe://other.test$X509POP_AGENT
  selectors: $NODE_SELECTORS
YAML
)
grep -qF "clusterstaticentry.spire.spiffe.io/mediatore-own-probe-x" <<<"$other_td" && fail "an x509pop parent of another trust domain than the entry's was admitted"
grep -qF -- "$ENTRIES_POLICY_DENIAL: spiffeID and parentID must be in the same trust domain" <<<"$other_td" || fail "an x509pop parent of another trust domain was refused, but not by the trust-domain rule: $other_td"
# The broker's start self-check, word for word (crates/mediatore-spire/src/kube.rs,
# self_check_probe): the answer it requires is this denial, Forbidden, naming the policy.
selfcheck=$(dry_own broker mediatore-selfcheck-e2e "$OWN" /banlieue/selfcheck/refused /spire/server '["unix:user:mediatore-selfcheck"]' mediatore-selfcheck-never-rendered)
grep -qF "(Forbidden)" <<<"$selfcheck" || fail "the self-check's entry was not refused as Forbidden: $selfcheck"
grep -qF -- "$ENTRIES_POLICY_DENIAL: spiffeID must be spiffe://<td>/banlieue/node/" <<<"$selfcheck" || fail "the self-check's entry was not refused by the entries policy's spiffeID rule: $selfcheck"
# An update that leaves spec as it was is not a declaration, but one that changes the
# labels is the broker's alone (ADR-0095 decision 4): the label is what the broker lists
# its entries by, so a relabel could hide one from it. A real object for once (an update
# needs one), of a class no controller manager renders, labelled into the policy's reach
# in a dry run by a principal that is not the broker, and refused for its sender.
"${K[@]}" delete clusterstaticentry own-probe-update --ignore-not-found --wait=true >/dev/null
"${K[@]}" create -f - >/dev/null <<YAML
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterStaticEntry
metadata:
  name: own-probe-update
spec:
  className: mediatore-e2e-never-rendered
  spiffeID: spiffe://$TD/elsewhere/thing
  parentID: spiffe://$TD$AGENT
  selectors: ["unix:uid:0"]
YAML
relabel=$("${K[@]}" label clusterstaticentry own-probe-update app.kubernetes.io/managed-by=mediatore --dry-run=server 2>&1 || true)
"${K[@]}" delete clusterstaticentry own-probe-update --ignore-not-found --wait=false >/dev/null 2>&1 || true
{ grep -qF -- "$ENTRIES_POLICY_DENIAL" <<<"$relabel" && grep -qF -- "$NOT_THE_BROKER" <<<"$relabel"; } || fail "a relabel by a principal that is not the broker should be refused by the sender validation: $relabel"
echo "refused from an administrator: an entry that is the broker's by its name, its label or its path, in a permitted shape or not, a gateway ID among them; admitted from the broker's ServiceAccount: its claim and node shapes, under a tpm agent and under an x509pop one; refused from it: another name, a parent that is neither (the server, another attestor, an x509pop ID with one segment, three, a bad character, a dot segment in either place, an empty segment or one of 65 characters; an x509pop parent of another trust domain), a tpm node entry whose key is not its parent's, a claim entry without x509SVIDTTL, the self-check's entry (Forbidden, the policy named); an entry for /mediatore from anyone; a relabel from anyone but the broker"

say "fixtures: a clean slate, then the node pod registering the fixture EK, a sandbox bound to it"
cleanup
FILES=$(mktemp -d)
"${K[@]}" delete clusterstaticentries -l "$ENTRY_SELECTOR" --ignore-not-found --wait=true >/dev/null

say "the proxy's files: the routes (the destination on the fixture CA, two more the gateway will refuse), the gateway list, the phantom"
# What the guest writes for the proxy from GET /v1/me (ADR-0025, ADR-0028): here by hand,
# since the proxy runs in a pod with the claim's SVID and not on the node that fetched
# the subject. The two extra routes exist so the proxy admits the requests and the
# gateway, not the proxy, is what refuses them.
# The second port is the bundle's direct egress entry: its route is the shape the broker
# renders for one under ADR-0030's enforce (ADR-0025 decision 8: no audience, no rules,
# credential none, the phantom dropped), with the fixture CA kept so the proxy reaches the
# destination's TLS. The ruled host is a route the gateway refuses in every mode.
jq -n --arg ca "$(cat "$DEST_CA_PEM")" --arg host "$DEST_HOST" --arg ruled "${RULED%:*}" '[
  { audience: "e2e-egress", endpoint: { host: $host, port: 8443 }, rules: [], ca_pem: $ca },
  { audience: "e2e-egress", endpoint: { host: "elsewhere.example.com", port: 443 }, rules: [] },
  { endpoint: { host: $host, port: 8081 }, rules: [], ca_pem: $ca, credential: "none" },
  { audience: "e2e-egress", endpoint: { host: $ruled, port: 443 }, rules: [] }
]' > "$FILES/routes.json"
jq -n --arg host "gateway.$NS.svc.cluster.local" '[ { host: $host, port: 8443 } ]' > "$FILES/gateways.json"
printf '%s' "$PHANTOM" > "$FILES/phantom"
"${K[@]}" -n "$NS" create configmap forward-files --from-file="$FILES/routes.json" --from-file="$FILES/gateways.json" --from-file="$FILES/phantom" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
echo "routes: 4 (the destination's two ports with the CA), gateways: 1 ($GATEWAY)"

"${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: mediatore-e2e-gateway-node
spec:
  className: spire-server-spire
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/banlieue/node/$EK_HASH"
  podSelector:
    matchLabels: { mediatore.dev/e2e-role: node }
  namespaceSelector:
    matchLabels: { kubernetes.io/metadata.name: $NS }
  ttl: 1h
---
apiVersion: v1
kind: Pod
metadata:
  name: node
  namespace: $NS
  labels: { mediatore.dev/e2e-role: node }
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: guest
      image: ghcr.io/firestoned/mediatore:kind
      imagePullPolicy: Never
      command:
        - /usr/bin/mediatore
        - guest
        - --dev-ek-hash
        - "$EK_HASH"
        - --dev-dmi-uuid
        - 1d2c3b4a-5f6e-4d7c-8b9a-0f1e2d3c4b5a
        - --dev-skip-setup
      env:
        - { name: MEDIATORE_URL, value: "https://mediatore-sandbox.mediatore-system.svc" }
        - { name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///run/spire/sockets/spire-agent.sock" }
      volumeMounts:
        - { name: spire-agent-socket, mountPath: /run/spire/sockets, readOnly: true }
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
  volumes:
    - name: spire-agent-socket
      csi: { driver: csi.spiffe.io, readOnly: true }
YAML
node_registered() { node_logs | grep -qF "node registered"; }
wait_for "$TIMEOUT" "'node registered' in the node pod log" node_registered
"${KSA[@]}" create -f - >/dev/null <<YAML
apiVersion: mediatore.io/v1beta1
kind: AgentSandbox
metadata:
  name: sb-gw
  namespace: $NS
spec:
  subject: { issuer: "$ISSUER", id: "octocat" }
  poolRef: { name: e2e }
  # 30 minutes: the tier reaches the broker outage (its last step on this claim) about 15
  # minutes after the bind on a loaded host, and a claim past its deadline is dropped from the
  # gateway's cache, so a 900 s claim turned the stale window into broker_unreachable.
  ttlSeconds: 1800
  audiences: ["e2e-egress"]
  workload: { image: "registry.internal:5000/sandbox:e2e", args: ["sh"] }
$( [ -n "$POLICY_STATE" ] && printf '  policyRef: { name: %s }\n' "$POLICY" )
YAML
has_claim() { "${K[@]}" -n "$NS" get virtualmachineclaim sb-gw >/dev/null 2>&1; }
wait_for "$TIMEOUT" "claim sb-gw" has_claim
CLAIM_UID=$("${K[@]}" -n "$NS" get virtualmachineclaim sb-gw -o jsonpath='{.metadata.uid}')
wait_for "$TIMEOUT" "'record created' in the broker log" log_has "record created" "$CLAIM_UID"
jq -Rs '{status: {phase: "Bound", virtualMachineRef: {name: "member-1"}, tpmEndorsementCertificates: [.], boundAt: "2026-11-04T10:00:00Z", expiresAt: "2026-11-04T10:15:00Z"}}' < "$EK_PEM" \
  | "${K[@]}" -n "$NS" patch virtualmachineclaim sb-gw --subresource=status --type=merge --patch-file=/dev/stdin >/dev/null
ready() { [ "$(field sb-gw '.status.ready')" = "true" ] && [ "$(field sb-gw '.status.phase')" = "Bound" ]; }
wait_for "$TIMEOUT" "sb-gw Ready" ready
echo "claim $CLAIM_UID bound; its allowlist is $DESTINATION (audience e2e-egress)"
if [ -n "$POLICY_STATE" ]; then
  wait_for "$TIMEOUT" "sb-gw's PolicyConformant with P006 under shadow" verdict_has "False Gaps" "P006 the bundle holds 2 direct egress entries"
  verdict sb-gw | grep -F "P00" | grep -vF "P006" | grep -q . && fail "a gap other than P006 under shadow: $(verdict sb-gw)"
  echo "under shadow: $(verdict sb-gw)"
fi

say "claim SVID: a fixture entry for spiffe://$TD/banlieue/claim/$CLAIM_UID (on a VM, the broker's entry)"
"${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: mediatore-e2e-gateway-claim
spec:
  className: spire-server-spire
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/banlieue/claim/$CLAIM_UID"
  podSelector:
    matchLabels: { mediatore.dev/e2e-role: claim }
  namespaceSelector:
    matchLabels: { kubernetes.io/metadata.name: $NS }
  ttl: 1h
YAML

say "the claim: its destination answers through the tunnel with the token swapped in; another host and another port are refused by the gateway"
probe probe-claim claim phantom \
  "$DESTINATION=200" \
  "elsewhere.example.com:443=502:gateway_refused" \
  "$DEST_HOST:8081=502:gateway_refused" \
  "$DESTINATION=200"
pod_logs probe-claim | grep -F "status=200" | grep -qF "destination reached: host=$DESTINATION" || fail "the destination did not answer through the tunnel"
wait_for "$LOG_WAIT" "the proxy taking the gateway list" proxy_has probe-claim "upstreams are tunnelled through the egress gateways" "gateway_id=spiffe://$TD/gateway"
wait_for "$LOG_WAIT" "a forward through the gateway with the credential in the proxy's log" proxy_has probe-claim "forwarded" "via=$GATEWAY"
proxy_logs probe-claim | grep -F "forwarded" | grep -F "via=$GATEWAY" | grep -qF "credential=true" || fail "the forward through the gateway did not carry the credential"
wait_for "$LOG_WAIT" "the gateway's not_allowed in the proxy's log" proxy_has probe-claim "the gateway refused the tunnel" "403 not_allowed"
wait_for "$LOG_WAIT" "the token fetched over the claim SVID in the proxy's log" proxy_has probe-claim "token fetched for the proxy" "e2e-egress"
echo "two tunnels to $DESTINATION with the token swapped in; the other two refused with not_allowed, 502 gateway_refused at the workload"

say "the logs agree: Envoy's access log, the authorizer's decisions, the destination's requests"
wait_for "$LOG_WAIT" "Envoy's access-log line for the opened tunnel" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_UID" "authority=$DESTINATION" "status=200"
wait_for "$LOG_WAIT" "Envoy's access-log line for the refused tunnel" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_UID" "authority=elsewhere.example.com:443" "status=403"
wait_for "$LOG_WAIT" "the authorizer's first allow, served by the broker" authz_has "claim_uid=$CLAIM_UID" "verdict=allow" "served=broker"
wait_for "$LOG_WAIT" "the authorizer's second allow, served by the cache" authz_has "claim_uid=$CLAIM_UID" "verdict=allow" "served=cache"
wait_for "$LOG_WAIT" "the authorizer's refusal" authz_has "claim_uid=$CLAIM_UID" "verdict=deny" "reason=not_allowed"
wait_for "$LOG_WAIT" "the destination's request line" dest_has "destination request" "host=$DESTINATION"
broker_logs | grep -F "claim egress answered to the gateway" | grep -qF "claim_uid=$CLAIM_UID" || true
echo "Envoy: 200 and 403 keyed by the claim SVID; authorizer: broker then cache, one deny; destination: the requests"
if [ -n "$POLICY_STATE" ]; then
  say "shadow (ADR-0030 decision 4): the second port refused as today, the broker logging what enforce would add"
  wait_for "$LOG_WAIT" "the broker's shadow line for the claim" log_has "policy.egress is shadow: direct egress not served" "claim_uid=$CLAIM_UID"
  broker_logs | grep -F "policy.egress is shadow" | grep -F "claim_uid=$CLAIM_UID" | grep -qF "would_add=$DIRECT" || fail "the shadow line does not name $DIRECT alone"
  wait_for "$LOG_WAIT" "Envoy's 403 for the second port" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_UID" "authority=$DIRECT" "status=403"
  wait_for "$LOG_WAIT" "the authorizer's not_allowed for the second port" authz_has "authority=$DIRECT" "verdict=deny" "reason=not_allowed"
  echo "shadow: $DIRECT refused at the gateway; would_add=$DIRECT logged; $RULED named nowhere"
fi

say "a node SVID: the proxy's handshake refused by Envoy's validator, no check made, 502 gateway_unreachable at the workload"
probe probe-node node bare "$DESTINATION=502:gateway_unreachable"
# TLS 1.3: the validator's refusal reaches the client as a fatal alert on its first read.
wait_for "$LOG_WAIT" "the validator's alert in the proxy's log" proxy_has probe-node "gateway could not carry the tunnel; trying the next" "fatal alert"
authz_logs | grep -F "peer=spiffe://$TD/banlieue/node/$EK_HASH" && fail "the node reached the authorizer"
echo "handshake refused before any check; no gateway carried the tunnel"

if [ -n "$POLICY_STATE" ]; then
  say "enforce (ADR-0030 decisions 1, 3, 6): the switch flipped, the second port opens, the ruled entry never served"
  # $NSB is mapped to draw from itself and $NS from here on, for the ADR-0054 step below;
  # nothing in $NS changes by it ($NS draws from itself, the default). Every source must be
  # watched (a start check), so $NSB is watched too, with the broker's read Role in it; it
  # holds no bundle.
  "${K[@]}" create namespace "$NSB" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  mkdir -p "$POLICY_STATE/policy-bundles-$NSB"
  printf 'namespace: %s\nresources:\n  - ../../deploy/policy-bundles\n' "$NSB" > "$POLICY_STATE/policy-bundles-$NSB/kustomization.yaml"
  "${K[@]}" apply -k "$POLICY_STATE/policy-bundles-$NSB" >/dev/null
  broker_policy_config enforce "$NS, $NSB" "$(printf '  sources:\n    %s:\n      namespaces: [%s, %s]' "$NSB" "$NSB" "$NS")"
  wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
  wait_for "$TIMEOUT" "'claim watcher running' in the new broker log" log_has "claim watcher running"
  wait_for "$TIMEOUT" "'policy bundle admitted' version=$BUNDLE_V in the new broker log" log_has "policy bundle admitted" "version=$BUNDLE_V"
  wait_for "$TIMEOUT" "sb-gw's PolicyConformant with P007 under enforce" verdict_has "False Gaps" "P007 direct egress $RULED is not served by the broker: has_rules"
  verdict sb-gw | grep -qF "P006" && fail "P006 still reported under enforce: $(verdict sb-gw)"
  echo "under enforce: $(verdict sb-gw)"
  probe probe-enforce claim phantom \
    "$DIRECT=200" \
    "$RULED=502:gateway_refused" \
    "elsewhere.example.com:443=502:gateway_refused" \
    "$DESTINATION=200"
  pod_logs probe-enforce | grep -F "status=200" | grep -qF "destination reached: host=$DIRECT" || fail "the second port did not answer through the tunnel"
  wait_for "$LOG_WAIT" "the forward to the second port in the proxy's log" proxy_has probe-enforce "forwarded" "host=$DIRECT"
  proxy_logs probe-enforce | grep -F "forwarded" | grep -F "host=$DIRECT" | grep -qF "credential=false" || fail "the forward to the direct entry carried a credential (ADR-0025 decision 8: the phantom is dropped, nothing goes in its place)"
  wait_for "$LOG_WAIT" "Envoy's 200 for the second port" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_UID" "authority=$DIRECT" "status=200"
  wait_for "$LOG_WAIT" "the authorizer's allow for the second port, served by the broker" authz_has "authority=$DIRECT" "verdict=allow" "served=broker"
  wait_for "$LOG_WAIT" "the authorizer's not_allowed for the ruled entry" authz_has "authority=$RULED" "verdict=deny" "reason=not_allowed"
  wait_for "$LOG_WAIT" "the second port's request line" direct_has "destination request" "host=$DIRECT"
  echo "enforce: a tunnel to $DIRECT opened and answered, bare, on the credential-less route; $RULED and the other host refused; $DESTINATION as before"

  say "ADR-0054 decision 6: a second sandbox in $NSB naming $NS's policy, admitted while $NSB draws from $NS, its second port open"
  wait_for "$TIMEOUT" "'policy sources' with $NSB drawing from $NSB and $NS in the broker log" log_has "policy sources:" "namespace=$NSB sources=$NSB, $NS"
  "${KSA[@]}" create -f - >/dev/null <<YAML
apiVersion: mediatore.io/v1beta1
kind: AgentSandbox
metadata:
  name: sb-b
  namespace: $NSB
spec:
  subject: { issuer: "$ISSUER", id: "octocat" }
  poolRef: { name: e2e }
  ttlSeconds: 900
  audiences: ["e2e-egress"]
  workload: { image: "registry.internal:5000/sandbox:e2e", args: ["sh"] }
  policyRef: { name: $POLICY }
YAML
  has_claim_b() { "${K[@]}" -n "$NSB" get virtualmachineclaim sb-b >/dev/null 2>&1; }
  wait_for "$TIMEOUT" "claim sb-b in $NSB" has_claim_b
  CLAIM_B=$("${K[@]}" -n "$NSB" get virtualmachineclaim sb-b -o jsonpath='{.metadata.uid}')
  wait_for "$TIMEOUT" "'record created' for sb-b in the broker log" log_has "record created" "$CLAIM_B"
  jq -Rs '{status: {phase: "Bound", virtualMachineRef: {name: "member-2"}, tpmEndorsementCertificates: [.], boundAt: "2026-11-04T10:00:00Z", expiresAt: "2026-11-04T10:15:00Z"}}' < "$EK_PEM" \
    | "${K[@]}" -n "$NSB" patch virtualmachineclaim sb-b --subresource=status --type=merge --patch-file=/dev/stdin >/dev/null
  ready_b() { [ "$("${K[@]}" -n "$NSB" get agentsandbox sb-b -o jsonpath='{.status.ready}' 2>/dev/null)" = "true" ]; }
  wait_for "$TIMEOUT" "sb-b Ready" ready_b
  "${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: mediatore-e2e-gateway-claim-b
spec:
  className: spire-server-spire
  spiffeIDTemplate: "spiffe://{{ .TrustDomain }}/banlieue/claim/$CLAIM_B"
  podSelector:
    matchLabels: { mediatore.dev/e2e-role: claim-b }
  namespaceSelector:
    matchLabels: { kubernetes.io/metadata.name: $NS }
  ttl: 1h
YAML
  probe probe-b-mapped claim-b phantom \
    "$DIRECT=200" \
    "$DESTINATION=200"
  wait_for "$LOG_WAIT" "Envoy's 200 for sb-b's second port" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_B" "authority=$DIRECT" "status=200"
  echo "claim $CLAIM_B in $NSB bound; $DIRECT open for it through the mapping"

  say "ADR-0054 decision 6, side by side: $NSB unmapped; on the next ask sb-b's $DIRECT is withdrawn, sb-gw's in $NS stays open"
  broker_policy_config enforce "$NS, $NSB" "$(printf '  sources:\n    %s:\n      namespaces: [%s]' "$NSB" "$NSB")"
  wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
  wait_for "$TIMEOUT" "'claim watcher running' in the new broker log" log_has "claim watcher running"
  wait_for "$TIMEOUT" "'policy sources' with $NSB drawing from itself alone in the new broker log" log_has "policy sources:" "namespace=$NSB sources=$NSB"
  broker_logs | grep -F "policy sources:" | grep -qF "namespace=$NSB sources=$NSB, " && fail "$NSB still draws from more than itself"
  # The authorizer's fresh answers from before the restart must age out, so the next tunnels ask.
  sleep $((FRESH_SECS + 1))
  probe probe-b-unmapped claim-b phantom \
    "$DIRECT=502:gateway_refused" \
    "$DESTINATION=200"
  probe probe-a-kept claim phantom \
    "$DIRECT=200" \
    "$DESTINATION=200"
  wait_for "$LOG_WAIT" "the broker's warn line for sb-b's bundle outside its sources" log_has "outside its namespace's policy sources" "claim_uid=$CLAIM_B"
  broker_logs | grep -F "outside its namespace's policy sources" | grep -qF "claim_uid=$CLAIM_UID" && fail "sb-gw, whose namespace draws from the policy's, was judged outside its sources"
  wait_for "$LOG_WAIT" "Envoy's 403 for sb-b's second port after the unmapping" envoy_has "tunnel peer=spiffe://$TD/banlieue/claim/$CLAIM_B" "authority=$DIRECT" "status=403"
  wait_for "$LOG_WAIT" "the authorizer's not_allowed for sb-b's second port" authz_has "claim_uid=$CLAIM_B" "authority=$DIRECT" "reason=not_allowed"
  pod_logs probe-a-kept | grep -F "status=200" | grep -qF "destination reached: host=$DIRECT" || fail "sb-gw's second port did not answer after $NSB was unmapped"
  echo "side by side: $DIRECT refused at the real Envoy for sb-b ($NSB) with the broker's decision-6 line, still open for sb-gw ($NS); $DESTINATION served to both"
  "${K[@]}" -n "$NSB" delete agentsandbox sb-b --wait=false >/dev/null
  "${K[@]}" delete clusterspiffeid mediatore-e2e-gateway-claim-b --ignore-not-found --wait=false >/dev/null
fi

if [ -n "$AUDIENCES" ]; then
  fingerprint() { printf '%s' "$1" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -c1-16; }
  ROOT=$(jq -r .root_token "$POLICY_STATE/openbao/init.json")
  bao_root() { "${K[@]}" -n "$BROKER_NS" exec deploy/mediatore-openbao -- env BAO_TOKEN="$ROOT" bao "$@"; }

  say "ADR-0055: a team SandboxAudience for e2e-egress in $NS, its Secret and the broker's resourceNames Role; a platform one in $NSPLAT from OpenBao KV"
  "${K[@]}" create namespace "$NSPLAT" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  "${K[@]}" -n "$NSPLAT" apply -f dev/kind/notaio/notaio-bundles.yaml >/dev/null
  for ns in "$NSPLAT" mediatore-e2e-sandbox; do
    "${K[@]}" get namespace "$ns" >/dev/null 2>&1 || continue
    mkdir -p "$POLICY_STATE/policy-bundles-$ns"
    printf 'namespace: %s\nresources:\n  - ../../deploy/policy-bundles\n' "$ns" > "$POLICY_STATE/policy-bundles-$ns/kustomization.yaml"
    "${K[@]}" apply -k "$POLICY_STATE/policy-bundles-$ns" >/dev/null
  done
  TEAM_V1=e2e-team-token-v1
  TEAM_V2=e2e-team-token-v2
  "${K[@]}" -n "$NS" create secret generic e2e-egress-token --from-literal=token="$TEAM_V1" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  mkdir -p "$POLICY_STATE/audience-credentials"
  cat > "$POLICY_STATE/audience-credentials/kustomization.yaml" <<YAML
namespace: $NS
resources:
  - ../../deploy/audience-credentials
patches:
  - target: { kind: Role, name: mediatore-audience-credentials }
    patch: |-
      - op: replace
        path: /rules/0/resourceNames
        value: [e2e-egress-token]
YAML
  "${K[@]}" apply -k "$POLICY_STATE/audience-credentials" >/dev/null
  bao_root kv put audiences/platform/e2e token=e2e-platform-token >/dev/null
  "${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata:
  name: e2e-egress
  namespace: $NS
spec:
  credential:
    backend: secret
    placement: proxy
    format: bearer
    source:
      secretRef: { name: e2e-egress-token, tokenKey: token }
  endpoints: ["$DESTINATION"]
  # The policy's rules (L044 since notaio v0.17.0), so the definition and the grant agree.
  rules:
    - { method: GET, path: "/**" }
    - { method: HEAD, path: "/**" }
  maxTtlSeconds: 900
---
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata:
  name: e2e-platform
  namespace: $NSPLAT
spec:
  credential:
    backend: secret
    placement: gateway
    format: bearer
    source:
      openbao: { mount: audiences, path: platform/e2e, key: token }
  endpoints: ["platform.$NS.svc.cluster.local:443"]
  rules:
    - { method: GET, path: "/**" }
  maxTtlSeconds: 300
---
# notaio ADR-0022 (v0.9.1): a registry, marked by role and signed as audience-bundle/v2. No
# policy grants it, so it needs no ceiling (L014 is a policy's); L037 holds it to reading.
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata:
  name: e2e-registry
  namespace: $NS
spec:
  role: registry
  credential:
    backend: none
    placement: proxy
  endpoints: ["registry.internal:5000"]
  rules:
    - { method: GET, path: "/v2/**" }
    - { method: HEAD, path: "/v2/**" }
  maxTtlSeconds: 300
---
# notaio ADR-0034 (v0.15.0), mediatore ADR-0089: an upstream reached post-quantum only, signed
# under audience-bundle/v3. Through the proxy it is admitted; at the gateway it is not taken.
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata:
  name: e2e-pq
  namespace: $NS
spec:
  credential:
    backend: none
    placement: proxy
  endpoints: ["pq.$NS.svc.cluster.local:443"]
  rules: []
  maxTtlSeconds: 300
  keyExchange: hybrid-only
---
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxAudience
metadata:
  name: e2e-pq-gateway
  namespace: $NS
spec:
  credential:
    backend: secret
    placement: gateway
    format: bearer
    source:
      secretRef: { name: e2e-egress-token, tokenKey: token }
  endpoints: ["pq-gateway.$NS.svc.cluster.local:443"]
  rules:
    - { method: GET, path: "/**" }
  maxTtlSeconds: 300
  keyExchange: hybrid-only
YAML
  # Only now the switch: a policy granting e2e-egress needs its definition visible (notaio L027).
  "${K[@]}" -n notaio-system set env deployment/notaio NOTAIO_AUDIENCE_PLATFORM_NAMESPACE="$NSPLAT" >/dev/null
  "${K[@]}" -n notaio-system rollout status deployment/notaio --timeout=180s >/dev/null
  audience_published() { "${K[@]}" -n "$1" get configmap "$2-audience" -o jsonpath='{.data.audience\.dsse\.json}' 2>/dev/null | grep -q payload; }
  wait_for "$TIMEOUT" "notaio's $NS/e2e-egress-audience" audience_published "$NS" e2e-egress
  wait_for "$TIMEOUT" "notaio's $NSPLAT/e2e-platform-audience" audience_published "$NSPLAT" e2e-platform
  wait_for "$TIMEOUT" "notaio's $NS/e2e-registry-audience" audience_published "$NS" e2e-registry
  wait_for "$TIMEOUT" "notaio's $NS/e2e-pq-audience" audience_published "$NS" e2e-pq
  wait_for "$TIMEOUT" "notaio's $NS/e2e-pq-gateway-audience" audience_published "$NS" e2e-pq-gateway
  audience_schema() { "${K[@]}" -n "$1" get configmap "$2-audience" -o jsonpath='{.data.audience\.dsse\.json}' | jq -r .payload | base64 -d | jq -r .schema; }
  [ "$(audience_schema "$NS" e2e-registry)" = "sandbox.firestoned.io/audience-bundle/v2" ] \
    || fail "the registry audience was not signed under audience-bundle/v2: $(audience_schema "$NS" e2e-registry)"
  [ "$(audience_schema "$NS" e2e-egress)" = "sandbox.firestoned.io/audience-bundle/v1" ] \
    || fail "the API audience did not stay audience-bundle/v1: $(audience_schema "$NS" e2e-egress)"
  for pq in e2e-pq e2e-pq-gateway; do
    [ "$(audience_schema "$NS" "$pq")" = "sandbox.firestoned.io/audience-bundle/v3" ] \
      || fail "$pq (keyExchange: hybrid-only) was not signed under audience-bundle/v3: $(audience_schema "$NS" "$pq")"
  done
  echo "notaio published the five audience bundles (e2e-registry under audience-bundle/v2, the API ones under v1, the two keyExchange: hybrid-only ones under v3); platform audience namespace $NSPLAT"

  say "ADR-0055: the broker restarted once into policy.audience_definitions.mode: bundles, audiences[] removed"
  AUD_CFG=$(cat <<CFG
  audience_definitions:
    mode: bundles
    # The placeholder issuer has no session, so bundle-defined via: secret audiences need an
    # explicit choice (ADR-0099 decision 2); allow keeps the claims this tier makes served.
    sessionless: allow
    platform_namespace: $NSPLAT
    credential_refresh_secs: 5
    # The tier's destination is a Service, and its team audience names it.
    team_internal_endpoints: true
    openbao:
      url: https://mediatore-openbao.$BROKER_NS.svc:8200
      ca_file: /etc/mediatore-openbao/ca.pem
      role: mediatore
CFG
)
  BUNDLES_MODE=1 broker_policy_config enforce "$NS" "$AUD_CFG"
  wait_for "$TIMEOUT" "'policy.audience_definitions' mode=bundles in the broker log" log_has "policy.audience_definitions (ADR-0055)" "mode=bundles"
  wait_for "$TIMEOUT" "the team definition admitted" log_has "audience definition admitted" "audience=e2e-egress"
  broker_logs | grep -F "audience definition admitted" | grep -F "audience=e2e-egress" | grep -qF "kind=team" || fail "e2e-egress was not admitted as a team audience"
  wait_for "$TIMEOUT" "the platform definition admitted" log_has "audience definition admitted" "audience=e2e-platform"
  # notaio ADR-0022: the role is read from the signed definition, never guessed from the rules.
  wait_for "$TIMEOUT" "the registry definition admitted" log_has "audience definition admitted" "audience=e2e-registry"
  broker_logs | grep -F "audience definition admitted" | grep -F "audience=e2e-registry" | grep -qF "role=registry" || fail "e2e-registry was not admitted as a registry"
  broker_logs | grep -F "audience definition admitted" | grep -F "audience=e2e-egress" | grep -qF "role=api" || fail "e2e-egress was not admitted as an API audience"
  # ADR-0089 decisions 2 and 3: the signed key exchange is read, and refused where the gateway's
  # Envoy would originate the upstream TLS.
  wait_for "$TIMEOUT" "the hybrid-only definition admitted" log_has "audience definition admitted" "audience=e2e-pq "
  broker_logs | grep -F "audience definition admitted" | grep -F "audience=e2e-pq " | grep -qF "key_exchange=hybrid-only" || fail "e2e-pq was not admitted as hybrid-only"
  broker_logs | grep -F "audience definition admitted" | grep -F "audience=e2e-egress" | grep -qF "key_exchange=hybrid-first" || fail "e2e-egress was not admitted as hybrid-first"
  wait_for "$TIMEOUT" "the hybrid-only gateway definition not taken" log_has "audience definition not taken" "audience=e2e-pq-gateway"
  broker_logs | grep -F "audience definition not taken" | grep -F "audience=e2e-pq-gateway" | grep -qF "NotBuilt" || fail "e2e-pq-gateway was not refused as NotBuilt"
  broker_logs | grep -F "audience definition admitted" | grep -qF "audience=e2e-pq-gateway" && fail "e2e-pq-gateway was admitted"
  echo "the broker admitted e2e-pq as hybrid-only and refused e2e-pq-gateway (NotBuilt), ADR-0089"
  wait_for "$TIMEOUT" "the team Secret read" log_has "audience credential read (ADR-0055)" "audience=e2e-egress"
  wait_for "$TIMEOUT" "the platform credential read from OpenBao KV" log_has "audience credential read (ADR-0055)" "audience=e2e-platform"
  broker_logs | grep -qF "$TEAM_V1" && fail "the broker logged the team credential"
  broker_logs | grep -qF "e2e-platform-token" && fail "the broker logged the platform credential"
  wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
  AUD_POD=$BROKER_POD
  AUD_RESTARTS=$("${K[@]}" -n "$BROKER_NS" get "$AUD_POD" -o jsonpath='{.status.containerStatuses[0].restartCount}')
  echo "bundles on ${AUD_POD#pod/}: e2e-egress (team, $NS) and e2e-platform (platform, $NSPLAT, OpenBao KV) admitted and their credentials read"

  say "ADR-0055: the claim's tunnel carries the team Secret; rotated, the next one carries the new value, the broker untouched"
  sleep $((FRESH_SECS + 1))
  probe probe-aud-1 claim phantom "$DESTINATION=200"
  FP1=$(fingerprint "Bearer $TEAM_V1")
  wait_for "$LOG_WAIT" "the destination seeing the team credential ($FP1)" dest_has "destination request" "credential_sha256=$FP1"
  "${K[@]}" -n "$NS" create secret generic e2e-egress-token --from-literal=token="$TEAM_V2" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
  # Two refresh periods: the next read has certainly happened.
  sleep 11
  probe probe-aud-2 claim phantom "$DESTINATION=200"
  FP2=$(fingerprint "Bearer $TEAM_V2")
  wait_for "$LOG_WAIT" "the destination seeing the rotated credential ($FP2)" dest_has "destination request" "credential_sha256=$FP2"
  [ "$(broker_pod)" = "$AUD_POD" ] || fail "the broker pod changed during the rotation"
  [ "$("${K[@]}" -n "$BROKER_NS" get "$AUD_POD" -o jsonpath='{.status.containerStatuses[0].restartCount}')" = "$AUD_RESTARTS" ] \
    || fail "the broker restarted during the rotation"
  echo "the destination saw $FP1, then $FP2 after the rotation, on ${AUD_POD#pod/} with no restart"

  say "ADR-0055 decision 3: a sandbox in $NSB naming the team audience of $NS is refused as one not configured"
  "${KSA[@]}" create -f - >/dev/null <<YAML
apiVersion: mediatore.io/v1beta1
kind: AgentSandbox
metadata:
  name: sb-c
  namespace: $NSB
spec:
  subject: { issuer: "$ISSUER", id: "octocat" }
  poolRef: { name: e2e }
  ttlSeconds: 900
  audiences: ["e2e-egress"]
  workload: { image: "registry.internal:5000/sandbox:e2e", args: ["sh"] }
YAML
  refused_c() { [ "$("${K[@]}" -n "$NSB" get agentsandbox sb-c -o jsonpath='{.status.phase}' 2>/dev/null)" = "Failed" ]; }
  wait_for "$TIMEOUT" "sb-c Failed" refused_c
  reason_c=$("${K[@]}" -n "$NSB" get agentsandbox sb-c -o jsonpath='{.status.reason}')
  [ "$reason_c" = "audience e2e-egress is not configured" ] || fail "sb-c refused for another reason: $reason_c"
  "${K[@]}" -n "$NSB" get virtualmachineclaim sb-c >/dev/null 2>&1 && fail "sb-c got a claim"
  "${K[@]}" -n "$NSB" delete agentsandbox sb-c --wait=false >/dev/null
  echo "sb-c in $NSB: Failed, \"$reason_c\", no claim"

  # ADR-0061: sb-gw's record holds what the node pod's first GET /v1/me handed it, at bind
  # time. The broker moves to `policy.audiences: enforce` (the routes come from the bundle,
  # so the rendered leg can fire) with `policy.follow: shadow`, then `enforce`.
  follow_config() { # <shadow|enforce>
    BUNDLES_MODE=1 broker_policy_config enforce "$NS" "$AUD_CFG
  audiences: enforce
  follow: $1"
    local enforced=false
    [ "$1" = enforce ] && enforced=true
    wait_for "$TIMEOUT" "'policy.follow' mode=$1 enforced=$enforced in the broker log" log_has "policy.follow" "mode=$1 enforced=$enforced"
    wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
    wait_for "$TIMEOUT" "'claim watcher running' in the new broker log" log_has "claim watcher running"
    # The authorizer's fresh answers from before the restart age out, so the next tunnel asks.
    sleep $((FRESH_SECS + 1))
  }
  followed() { sandbox sb-gw | jq -r '.status.conditions[]? | select(.type == "PolicyFollowed") | "\(.status) \(.reason) \(.message)"'; }
  followed_is() { followed | grep -qF "$1"; }
  follow_line() { broker_logs | grep -F "not inside its policy's current bundle (ADR-0061)" | grep -F "claim_uid=$CLAIM_UID" | grep -F "reason=$1" | grep -qF "enforced=$2"; }
  # A new SandboxPolicy spec for e2e-egress's rules; waits for notaio's next version and the
  # broker admitting it, left in $REPUBLISHED (not printed: a fail in a subshell loses its dump).
  REPUBLISHED=""
  republish() { # <rules as JSON>
    local before rules=$1
    before=$(bundle_version)
    "${K[@]}" -n "$NS" get sandboxpolicy "$POLICY" -o json \
      | jq --argjson r "$rules" '.spec.audiences[0].rules = $r' \
      | "${K[@]}" replace -f - >/dev/null
    newer() { local v; v=$(bundle_version); [ -n "$v" ] && [ "$v" -gt "$before" ]; }
    wait_for "$TIMEOUT" "a bundle version after v$before" newer
    REPUBLISHED=$(bundle_version)
    wait_for "$TIMEOUT" "'policy bundle admitted' version=$REPUBLISHED in the broker log" log_has "policy bundle admitted" "version=$REPUBLISHED"
  }

  say "ADR-0061 decision 2: the first answer recorded what the guest was handed; the broker in policy.audiences: enforce, policy.follow: shadow"
  RENDERED_V=$(field sb-gw '.status.record.rendered.bundle_version')
  [ -n "$RENDERED_V" ] || fail "sb-gw's record holds no rendered (the node pod's first GET /v1/me writes it)"
  [ "$RENDERED_V" = "$BUNDLE_V" ] || fail "sb-gw rendered under v$RENDERED_V, not v$BUNDLE_V, the version it was bound under"
  sandbox sb-gw | jq -e --arg h "$DEST_HOST" '[.status.record.rendered.routes[] | select(.audience == "e2e-egress" and .endpoint.host == $h and .endpoint.port == 8443 and ([.rules[] | "\(.method) \(.path)"] | sort) == ["GET /**", "HEAD /**"])] | length == 1' >/dev/null \
    || fail "sb-gw's rendered routes are not e2e-egress to $DESTINATION with GET and HEAD /**: $(sandbox sb-gw | jq -c '.status.record.rendered.routes')"
  [ -z "$(field sb-gw '.status.record.follow')" ] || fail "sb-gw holds a follow verdict before any newer version: $(field sb-gw '.status.record.follow')"
  follow_config shadow
  probe probe-follow-1 claim phantom "$DESTINATION=200"
  wait_for "$TIMEOUT" "sb-gw's PolicyFollowed True Inside" followed_is "True Inside inside its policy's current bundle (rendered under v$RENDERED_V)"
  echo "rendered under v$RENDERED_V: e2e-egress to $DESTINATION, every path; PolicyFollowed: $(followed)"

  say "ADR-0061 under shadow: a version narrowing e2e-egress to GET /narrow/**, which the guest rendered wider; recorded and logged, nothing refused"
  republish '[{"method": "GET", "path": "/narrow/**"}]'
  NARROW_V=$REPUBLISHED
  probe probe-follow-2 claim phantom "$DESTINATION=200"
  wait_for "$LOG_WAIT" "the broker's rendered_wider line for sb-gw, enforced=false" follow_line rendered_wider false
  wait_for "$TIMEOUT" "sb-gw's PolicyFollowed False WouldRefuse" followed_is "False WouldRefuse rendered_wider: rendered under bundle v$RENDERED_V, current v$NARROW_V"
  # Not `field`: its `// empty` reads a `false` as absent.
  [ "$(sandbox sb-gw | jq -r '.status.record.follow.enforced')" = false ] || fail "the shadow verdict was not recorded as unenforced: $(sandbox sb-gw | jq -c '.status.record.follow')"
  echo "v$NARROW_V: the token minted and the tunnel opened; PolicyFollowed: $(followed)"

  say "ADR-0061 under enforce (decisions 4 and 5): the mint refused with policy_changed, the gateway's answer the 404 of a released claim"
  follow_config enforce
  probe probe-follow-3 claim phantom "$DESTINATION=502:token_unavailable"
  wait_for "$LOG_WAIT" "the mint's policy_changed in the proxy's log" proxy_has probe-follow-3 "mediatore refused a token for e2e-egress" "policy_changed"
  wait_for "$LOG_WAIT" "the broker's rendered_wider line for sb-gw, enforced=true" follow_line rendered_wider true
  probe probe-follow-4 claim bare "$DESTINATION=502:gateway_refused"
  wait_for "$LOG_WAIT" "the gateway's claim_gone in the proxy's log" proxy_has probe-follow-4 "the gateway refused the tunnel" "claim_gone"
  wait_for "$TIMEOUT" "sb-gw's PolicyFollowed False Refused" followed_is "False Refused rendered_wider"
  "${K[@]}" -n "$NS" get virtualmachineclaim sb-gw >/dev/null 2>&1 || fail "the refusal released sb-gw's claim; ADR-0061 refuses answers, it does not release"
  echo "403 policy_changed at the mint (502 token_unavailable at the workload); claim_gone at the gateway; PolicyFollowed: $(followed)"

  say "ADR-0061 decision 4: final while enforce stands; a version back inside still refused, then served again under shadow"
  republish '[{"method": "GET", "path": "/**"}, {"method": "HEAD", "path": "/**"}]'
  WIDE_V=$REPUBLISHED
  sleep $((FRESH_SECS + 1))
  probe probe-follow-5 claim bare "$DESTINATION=502:gateway_refused"
  wait_for "$LOG_WAIT" "the gateway's claim_gone in the proxy's log at v$WIDE_V" proxy_has probe-follow-5 "the gateway refused the tunnel" "claim_gone"
  follow_config shadow
  probe probe-follow-6 claim phantom "$DESTINATION=200"
  wait_for "$TIMEOUT" "sb-gw's PolicyFollowed True Inside again" followed_is "True Inside"
  [ -z "$(field sb-gw '.status.record.follow')" ] || fail "the verdict was not cleared with sb-gw back inside: $(field sb-gw '.status.record.follow')"
  echo "v$WIDE_V under enforce: still refused; under shadow: served, the verdict cleared; PolicyFollowed: $(followed)"
fi

say "the broker gone: the cached allowlist stands in, then the outage is a refusal"
# A fresh answer in the cache right before the broker goes, so the stale window the next
# probe must start inside begins now and not at the claim probe's last tunnel.
probe probe-warm claim bare "$DESTINATION=200"
"${K[@]}" -n "$BROKER_NS" scale deploy/mediatore --replicas=0 >/dev/null
broker_gone() { [ "$("${K[@]}" -n "$BROKER_NS" get pods -l app.kubernetes.io/name=mediatore -o jsonpath='{.items[*].metadata.name}' 2>/dev/null)" = "" ]; }
wait_for "$TIMEOUT" "no broker pod" broker_gone
sleep $((FRESH_SECS + 1))
probe probe-outage-1 claim bare "$DESTINATION=200"
wait_for "$LOG_WAIT" "the stale allowlist served during the outage" authz_has "claim_uid=$CLAIM_UID" "verdict=allow" "served=stale"
sleep $((STALE_SECS + 2))
probe probe-outage-2 claim bare "$DESTINATION=502:gateway_refused"
wait_for "$LOG_WAIT" "the gateway's broker_unreachable in the proxy's log" proxy_has probe-outage-2 "the gateway refused the tunnel" "broker_unreachable"
echo "stale served for ${STALE_SECS}s past fresh, then broker_unreachable, 502 gateway_refused at the workload"
"${K[@]}" -n "$BROKER_NS" scale deploy/mediatore --replicas=1 >/dev/null
"${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null
BROKER_POD=$(broker_pod)
wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
wait_for "$TIMEOUT" "'claim watcher running' in the new broker log" log_has "claim watcher running"

say "released: the sandbox is deleted; once stale, the claim is cut off with claim_gone"
# The ADR-0061 stage already drew claim_gone for this claim: only a line after this one counts.
gone_count() { authz_logs | grep -F "claim_uid=$CLAIM_UID" | grep -F "verdict=deny" | grep -cF "reason=claim_gone" || true; }
GONE_BEFORE=$(gone_count)
gone_since() { [ "$(gone_count)" -gt "$GONE_BEFORE" ]; }
"${K[@]}" -n "$NS" delete agentsandbox sb-gw --wait=false >/dev/null
claim_gone() { ! "${K[@]}" -n "$NS" get virtualmachineclaim sb-gw >/dev/null 2>&1; }
wait_for "$TIMEOUT" "claim sb-gw gone" claim_gone
sleep $((FRESH_SECS + 1))
probe probe-released claim bare "$DESTINATION=502:gateway_refused"
wait_for "$LOG_WAIT" "the authorizer's claim_gone" gone_since
wait_for "$LOG_WAIT" "the gateway's claim_gone in the proxy's log" proxy_has probe-released "the gateway refused the tunnel" "claim_gone"
echo "cut off: the broker's 404 dropped the cache; the workload sees 502 gateway_refused"

[ -z "$AUDIENCES" ] || say "PASS: ADR-0061 holds against a real Envoy: the first answer recorded what the guest was handed; a newer version the guest rendered wider is recorded and logged under shadow with nothing refused, refused at the mint (policy_changed) and at the gateway (claim_gone) under enforce, still refused when a later version is back inside, and served again with the verdict cleared under shadow"
[ -z "$AUDIENCES" ] || say "PASS: ADR-0055 holds against a real Envoy: notaio's signed audience bundles serve under bundles mode, a team SandboxAudience's Secret reaches the claim's destination and its rotation is served with no broker restart, a platform audience is read from OpenBao KV, the team audience is refused from another namespace, a registry audience is signed under audience-bundle/v2 and admitted as role=registry (notaio ADR-0022), and no credential is logged"
[ -z "$POLICY_STATE" ] || say "PASS: ADR-0030 holds against a real Envoy: under shadow the gateway's answer is today's and the broker logs what it would add; under enforce the bundle's exact entry opens at the gateway and the destination answers through it, an entry with rules is never served (P007), the audience endpoints stand; and ADR-0054 decision 6: two sandboxes in two namespaces naming one policy, the second port withdrawn for the one whose namespace no longer draws from the policy's and open for the other"
say "PASS: ADR-0028 decisions 2 to 5, 7 and 8 hold against a real Envoy through the real forwarder (SDS identity, the validator, the proxy's tunnel through the authorizer with the token swapped in, the cache bounds, the outage, the release)"
