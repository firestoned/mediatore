#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# ADR-0049 and ADR-0104 against a real SPIRE, a real OpenBao and the real broker
# (`make kind-e2e-x509pop`): the path a pool guest with no vTPM takes, from the leaf OpenBao
# signs on its provider's request to the node registered at the broker. A pod runs the SPIRE
# agent on the image's own configuration for such a pool (image/spire/agent-x509pop.conf, the
# two placeholders replaced, the trust bundle the OpenBao PKI root, ADR-0031) and beside it
# the guest with --node-attestation x509pop.
#
# What stands in for the host: a pod has no vsock, so the provider's vsock relay is not in
# this tier (banlieue's half, proven in banlieue). Here the script is the provider: it holds a
# ServiceAccount named as banlieue names a provider's (banlieue-system/banlieue-provider-
# <class>-<Provider>), asks the API server for a token of audience openbao for it, logs in to
# the kind OpenBao's Kubernetes auth (role x509pop-provider, dev/kind/openbao-setup.sh) and
# has the guest's CSR signed on the x509pop mount, which puts the provider's name in the
# leaf's one URI SAN (ADR-0104 decisions 2 to 4). No host CA exists. The guest's key and
# any throwaway CA live in the tier's state directory and are deleted when it ends; a leaf
# and its key go into a Secret of the tier's namespace, the pod's stand-in for the files
# node-cert writes under /run/spire/x509pop. Nothing prints a key, a token or a
# certificate body.
#
# In order: OpenBao refuses a ServiceAccount outside banlieue-system, one not named as a
# provider's, a token of another audience, another provider's name, a second signing on one
# login and a request with no SAN. The server refuses an agent while its bundle lacks the
# node CA, an agent whose leaf was signed by another CA with the right SAN, and one whose leaf
# carries no provider SAN; with OpenBao's CA in the bundle it attests as
# spiffe://<td>/spire/agent/x509pop/<provider>/<subject>, the ID the script computed before
# the pod existed. A Provider and a VirtualMachine of a pool listed in watcher.x509pop_pools
# get the node entry under that agent, named by the SHA-256 of the agent ID (ADR-0049 decision
# 7); a listed machine with an EK and no subject gets nothing. The bundle the server was given
# passes `mediatore x509pop-bundle check`, and a CA free to sign further CAs is refused by
# it. The guest registers the node over the SVID the agent issues and only then announces
# GuestReady (ADR-0019). The pod is replaced: the same agent ID, registered again. Last, a
# machine of a pool that is not listed, with the same subject and an EK certificate, gets the
# tpm entry it always got and no x509pop one (ADR-0049 decision 9), and a sandbox's claim,
# Bound to the listed machine, is bound under the x509pop node.
#
# The broker runs with the overlay's configuration plus watcher.x509pop_pools for the run;
# the overlay's is restored after. No banlieue controller runs: the statuses are patched.
#
#   x509pop-e2e.sh <admin kubeconfig> <trust domain> <state dir> <ek pem> <ek hash file>   (UPSTREAM_ROOT set)
set -euo pipefail
cd "$(dirname "$0")/../.."

KUBECONFIG_PATH=${1:?admin kubeconfig}
TD=${2:?trust domain}
STATE=${3:?state dir}
EK_PEM=${4:?ek pem}
EK_HASH=$(tr -d '\n' < "${5:?ek hash file}")
# The root the server's CA chains to, as `make kind-openbao` read it from the PKI mount (ADR-0031).
UPSTREAM_ROOT=${UPSTREAM_ROOT:?UPSTREAM_ROOT}
K=(kubectl --kubeconfig "$KUBECONFIG_PATH")
BROKER_NS=mediatore-system
BROKER_SA=system:serviceaccount:$BROKER_NS:mediatore
SPIRE_NS=spire-server
SERVER_POD=spire-server-0
NS=mediatore-e2e-x509pop
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-120}
ENTRY_SELECTOR=app.kubernetes.io/managed-by=mediatore
# The pool the broker is told attests with x509pop, and one it is not told about.
POOL=x509pop
OTHER_POOL=e2e
# The Provider the member is placed on, its class, and the name OpenBao signs its guests
# under: its ServiceAccount's, as banlieue's workload_name gives it (ADR-0104 decision 4).
PROVIDER=kind-host
CLASS=cloud-hypervisor
PROVIDER_ID=banlieue-provider-$CLASS-$PROVIDER
PROVIDER_NS=banlieue-system
# The OpenBao state `make kind-openbao` left beside the upstream root: the node CA and the
# root token (a throwaway cluster's, used only to show OpenBao's role alone would sign a
# leaf with no SAN, which the policy refuses a provider).
OPENBAO_STATE=$(dirname "$UPSTREAM_ROOT")
NODE_CA=$OPENBAO_STATE/x509pop-node-ca.pem
# A DMI UUID of its own: the node's record is keyed by the node key, not by this.
DMI=5c2e9b1a-7d3f-4e6a-9b8c-0a1f2e3d4c5b
AGENT_IMAGE=$(sed -n 's/.*image: "\(ghcr.io\/spiffe\/spire-agent:[^"]*\)".*/\1/p' dev/kind/spire/spire.yaml | head -1)

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*"; dump; exit 1; }
plain() { sed "s/$(printf '\033')\[[0-9;]*m//g"; }

command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
[ -r "$UPSTREAM_ROOT" ] || { echo "$UPSTREAM_ROOT missing: run make kind-openbao" >&2; exit 1; }
[ -r "$NODE_CA" ] || { echo "$NODE_CA missing: run make kind-openbao (dev/kind/openbao-setup.sh makes the x509pop mount)" >&2; exit 1; }
[ -r "$EK_PEM" ] || { echo "$EK_PEM missing: run make kind-banlieue-crds" >&2; exit 1; }
[ -n "$AGENT_IMAGE" ] || { echo "no spire-agent image in dev/kind/spire/spire.yaml" >&2; exit 1; }

# The machine's UID, what banlieue publishes as status.attestationSubject and the provider
# asks OpenBao for as the leaf's common name. New at every run, so a second run in the same
# cluster never finds its agent already attested by the first.
SUBJECT=$(openssl rand -hex 16 | sed -E 's/^(.{8})(.{4})(.{4})(.{4})(.{12})$/\1-\2-\3-\4-\5/')
AGENT_ID="spiffe://$TD/spire/agent/x509pop/$PROVIDER_ID/$SUBJECT"
# Decision 7: the node key is the lowercase hex SHA-256 of the agent ID, computed here as
# `node_key` computes it in crates/mediatore-spire/src/x509pop.rs, from nothing the cluster said.
NODE_KEY=$(printf '%s' "$AGENT_ID" | openssl dgst -sha256 -r | cut -d' ' -f1)
NODE_ID="spiffe://$TD/banlieue/node/$NODE_KEY"
TPM_AGENT_ID="spiffe://$TD/spire/agent/tpm/$EK_HASH"

broker_pod()  { "${K[@]}" -n "$BROKER_NS" get pods -l app.kubernetes.io/name=mediatore -o json 2>/dev/null | jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")] | sort_by(.metadata.creationTimestamp) | last | select(. != null) | "pod/" + .metadata.name'; }
BROKER_POD=""
broker_logs() { [ -n "$BROKER_POD" ] && "${K[@]}" -n "$BROKER_NS" logs "$BROKER_POD" 2>/dev/null | plain || true; }
member_pod()  { "${K[@]}" -n "$NS" get pods -l "mediatore.dev/e2e-role=$1" -o json 2>/dev/null | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)] | sort_by(.metadata.creationTimestamp) | last | select(. != null) | .metadata.name'; }
agent_logs()  { local p; p=$(member_pod "$1"); [ -n "$p" ] && "${K[@]}" -n "$NS" logs "pod/$p" -c spire-agent 2>/dev/null || true; }
guest_logs()  { local p; p=$(member_pod "$1"); [ -n "$p" ] && "${K[@]}" -n "$NS" logs "pod/$p" -c guest 2>/dev/null | plain || true; }
server_logs() { "${K[@]}" -n "$SPIRE_NS" logs "pod/$SERVER_POD" -c spire-server 2>/dev/null || true; }
agents()      { "${K[@]}" -n "$SPIRE_NS" exec "$SERVER_POD" -c spire-server -- spire-server agent list -output json 2>/dev/null || echo '{"agents":[]}'; }
x509pop_agents() { agents | jq -r '.agents[] | select(.attestation_type == "x509pop") | "spiffe://" + .id.trust_domain + .id.path'; }
agent_serial() { agents | jq -r --arg id "$AGENT_ID" '.agents[] | select(("spiffe://" + .id.trust_domain + .id.path) == $id) | .x509svid_serial_number'; }
entries()     { "${K[@]}" get clusterstaticentries -l "$ENTRY_SELECTOR" -o jsonpath='{range .items[*]}{.metadata.name} {.spec.spiffeID} {.spec.parentID}{"\n"}{end}' 2>/dev/null || true; }

dump() {
  printf '\n--- spire-server agents (x509pop)\n'; x509pop_agents
  printf '\n--- spire-server (last 30 lines)\n'; server_logs | tail -30
  printf '\n--- agent, refused pod (last 20 lines)\n'; agent_logs refused | tail -20
  printf '\n--- agent, impostor pod (last 20 lines)\n'; agent_logs impostor | tail -20
  printf '\n--- agent, nosan pod (last 20 lines)\n'; agent_logs nosan | tail -20
  printf '\n--- agent, member pod (last 30 lines)\n'; agent_logs member | tail -30
  printf '\n--- guest (last 20 lines)\n'; guest_logs member | tail -20
  printf '\n--- broker (last 40 lines)\n'; broker_logs | tail -40
  printf '\n--- entries\n'; entries
  printf '\n--- %s\n' "$NS"; "${K[@]}" -n "$NS" get pods,virtualmachines,providers -o wide 2>/dev/null || true
}

# The CA keys by name, never the directory with a wildcard: the state directory is the
# Makefile's .kind/x509pop and holds nothing else, but a path given by hand might.
KEYS=(stranger-ca.key loose-ca.key member.key member-again.key impostor.key nosan.key)
cleanup() {
  local k
  for k in "${KEYS[@]}"; do rm -f "$STATE/$k"; done
  "${K[@]}" -n "$SPIRE_NS" delete pod x509pop-bundle-check --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" delete namespace "$NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  "${K[@]}" -n "$PROVIDER_NS" delete serviceaccount "$PROVIDER_ID" banlieue-provider-$CLASS-other-host --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" -n kube-system delete serviceaccount "$PROVIDER_ID" --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" -n "$PROVIDER_NS" delete serviceaccount not-a-provider --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" delete clusterstaticentries -l "$ENTRY_SELECTOR" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  # The broker's configuration as the overlay ships it, for the tiers after this one.
  "${K[@]}" apply -k dev/kind/broker >/dev/null 2>&1 || true
  "${K[@]}" -n "$BROKER_NS" rollout restart deploy/mediatore >/dev/null 2>&1 || true
  "${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() { # <seconds> <description> <command...>
  local secs=$1 what=$2 i; shift 2
  for ((i = 0; i < secs; i++)); do "$@" && return 0; sleep 1; done
  fail "$what not seen within ${secs}s"
}
log_has() { broker_logs | grep -F "$1" | grep -qF "${2:-}"; }

# openssl's extensions, from a file of the tier's own: the distribution's openssl.cnf adds
# a basicConstraints of its own to a self-signed certificate, and what a bundle CA carries
# is the point here. Only the throwaway CAs that must be refused are made with openssl.
umask 077
mkdir -p "$STATE"
# The leaf section's SAN: openssl resolves ${ENV::...} whenever it parses the file, for every
# command, so the variable is set for the whole script.
export LEAF_SAN="x509pop://$TD/provider/$PROVIDER_ID"
cat > "$STATE/openssl.cnf" <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = replaced-by-subj
[node_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign
subjectKeyIdentifier = hash
[loose_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
subjectKeyIdentifier = hash
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
subjectAltName = URI:${ENV::LEAF_SAN}
CNF
make_ca() { # <file stem> <common name> <extensions section>
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=$2" \
    -config "$STATE/openssl.cnf" -extensions "$3" -keyout "$STATE/$1.key" -out "$STATE/$1.pem" >/dev/null 2>&1 \
    || { echo "openssl could not make the CA $2" >&2; exit 1; }
}
# A leaf from a CA outside the bundle, with the right provider SAN: what a signer that is not
# OpenBao would have to present.
make_leaf() { # <file stem> <CA file stem> <subject common name>
  if ! { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$3" \
      -config "$STATE/openssl.cnf" -keyout "$STATE/$1.key" -out "$STATE/$1.csr" \
    && openssl x509 -req -in "$STATE/$1.csr" -CA "$STATE/$2.pem" \
      -CAkey "$STATE/$2.key" -CAcreateserial -days 1 -extfile "$STATE/openssl.cnf" -extensions leaf -out "$STATE/$1.pem"; } >/dev/null 2>&1; then
    echo "openssl could not make the leaf $1" >&2; exit 1
  fi
  rm -f "$STATE/$1.csr"
}
# What the provider does with a guest's request (ADR-0104 decision 3): a token of audience
# openbao for its own ServiceAccount, one login, one signing. The CSR goes into the OpenBao
# pod as a file and the token on stdin, never on a command line; the leaf comes back into
# <stem>.pem, and OpenBao's refusal, if any, into <stem>.err (its first line only is shown).
# The CSR asks for a subject and a SAN of its own, which OpenBao must ignore.
OB=("${K[@]}" -n mediatore-system exec -i deploy/mediatore-openbao --)
sa_token() { # <namespace> <service account> [audience]
  "${K[@]}" -n "$1" create token "$2" --audience "${3:-openbao}" --duration 10m
}
bao_login() { # <namespace> <service account> [audience]: the client token on stdout, or nothing
  sa_token "$@" | "${OB[@]}" sh -c 'read -r jwt; bao write -field=token auth/kubernetes/login role=x509pop-provider jwt="$jwt"' 2>/dev/null || true
}
csr() { # <stem>: a fresh EC P-256 key and its CSR, put in the OpenBao pod as /tmp/<stem>.csr
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=asked-by-the-guest" \
    -addext "subjectAltName=URI:x509pop://$TD/provider/someone-else" \
    -keyout "$STATE/$1.key" -out "$STATE/$1.csr" >/dev/null 2>&1 || { echo "openssl could not make a CSR" >&2; exit 1; }
  "${OB[@]}" sh -c "cat > /tmp/$1.csr" < "$STATE/$1.csr"
  rm -f "$STATE/$1.csr"
}
bao_sign() { # <token> <stem> <subject> [uri san]: 0 and <stem>.pem when OpenBao signed
  local san=""; [ -n "${4:-}" ] && san="uri_sans=$4"
  # A refusal writes no leaf, so one left from an earlier call or run must not read as signed.
  rm -f "$STATE/$2.pem" "$STATE/$2.err"
  printf '%s\n' "$1" | "${OB[@]}" sh -c "read -r t; BAO_TOKEN=\$t bao write -format=json x509pop/sign/node csr=@/tmp/$2.csr common_name='$3' exclude_cn_from_sans=true ttl=24h $san" \
    > "$STATE/$2.json" 2> "$STATE/$2.err" || return 1
  jq -r .data.certificate "$STATE/$2.json" > "$STATE/$2.pem"; rm -f "$STATE/$2.json"
  grep -q 'BEGIN CERTIFICATE' "$STATE/$2.pem"
}
refusal() { grep -m1 -oE '\* .*' "$STATE/$1.err" | cut -c1-160; }
sans() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' '; }
describe() { # <certificate>: its subject, issuer, constraints and SAN on one line, never its body
  openssl x509 -in "$1" -noout -subject -issuer -ext basicConstraints,keyUsage,subjectAltName 2>/dev/null | tr -s ' \n' ' '
}

# The x509pop bundle on the server: ConfigMap spire-x509pop-node-ca replaced whole, then
# the server restarted, since the init container joins the files and the attestor loads
# the result when the server starts (deploy/spire-x509pop).
node_ca() { # <key> <pem>
  "${K[@]}" -n "$SPIRE_NS" create configmap spire-x509pop-node-ca --from-file="$1=$2" --dry-run=client -o yaml \
    | "${K[@]}" apply -f - >/dev/null
  "${K[@]}" -n "$SPIRE_NS" rollout restart statefulset/spire-server >/dev/null
  "${K[@]}" -n "$SPIRE_NS" rollout status statefulset/spire-server --timeout=300s >/dev/null
  plugin_loaded() { server_logs | grep -Eq 'Plugin loaded.*plugin_name=x509pop'; }
  wait_for "$TIMEOUT" "the x509pop attestor loaded on the restarted server" plugin_loaded
}

# `mediatore x509pop-bundle check` (ADR-0104 decision 1: every CA with a path length of zero
# and an accepted key) over keys of a ConfigMap, run from the broker's own image in
# a pod, so the binary under test is the one the cluster runs. The pod's end is left in
# BUNDLE_PHASE and what it printed in BUNDLE_OUT; common names only, never a certificate.
BUNDLE_PHASE=""
BUNDLE_OUT=""
bundle_check() { # <namespace> <configmap> <key>...
  local ns=$1 cm=$2 pod=x509pop-bundle-check files; shift 2
  files=$(printf '"/cas/%s", ' "$@")
  "${K[@]}" -n "$ns" delete pod "$pod" --ignore-not-found --wait=true >/dev/null
  "${K[@]}" -n "$ns" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata:
  name: $pod
spec:
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: check
      image: ghcr.io/firestoned/mediatore:kind
      imagePullPolicy: Never
      command: ["/usr/bin/mediatore", "x509pop-bundle", "check", ${files%, }]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: { drop: ["ALL"] }
      volumeMounts:
        - { name: cas, mountPath: /cas, readOnly: true }
  volumes:
    - { name: cas, configMap: { name: $cm } }
YAML
  bundle_phase() { BUNDLE_PHASE=$("${K[@]}" -n "$ns" get pod "$pod" -o jsonpath='{.status.phase}' 2>/dev/null || true); [ "$BUNDLE_PHASE" = Succeeded ] || [ "$BUNDLE_PHASE" = Failed ]; }
  wait_for "$TIMEOUT" "the bundle check over $ns/$cm to end" bundle_phase
  BUNDLE_OUT=$("${K[@]}" -n "$ns" logs "pod/$pod" 2>/dev/null | plain || true)
  "${K[@]}" -n "$ns" delete pod "$pod" --ignore-not-found --wait=true >/dev/null
}
bundle_refused() { # <what it must say> <what it must name> <configmap> <key>...
  local why=$1 names=$2; shift 2
  bundle_check "$NS" "$@"
  [ "$BUNDLE_PHASE" = Failed ] || fail "mediatore x509pop-bundle check passed a bundle it must refuse ($why): $BUNDLE_OUT"
  grep -F -- "$why" <<<"$BUNDLE_OUT" | grep -qF -- "$names" || fail "the bundle check refused, but not for '$why' naming $names: $BUNDLE_OUT"
  echo "refused by mediatore x509pop-bundle check: $(grep -F -- "$why" <<<"$BUNDLE_OUT" | tail -1 | cut -c1-200)"
}

# A pod shaped like a pool VM with no vTPM: the agent on the image's agent-x509pop.conf,
# its key and certificate where node-cert would have written them, and beside it, when
# <with guest> is yes, the guest as root on the pinned binary path (the node entry selects
# unix:uid:0 and unix:path, ADR-0006) over the agent's socket, reading the certificate and
# never the key. One PID namespace, as on a VM: the unix workload attestor reads the
# guest's /proc entry, which is what CAP_SYS_PTRACE is for, as in the VM's unit. No
# device, no privilege: there is no TPM to open.
member() { # <role> <secret> <with guest: yes|no>
  local guest=""
  if [ "$3" = yes ]; then
    guest=$(cat <<YAML
        - name: guest
          image: ghcr.io/firestoned/mediatore:kind
          imagePullPolicy: Never
          command:
            - /usr/bin/mediatore
            - guest
            - --node-attestation
            - x509pop
            - --dev-dmi-uuid
            - $DMI
            - --dev-skip-setup
          env:
            - { name: MEDIATORE_URL, value: "https://mediatore-sandbox.mediatore-system.svc" }
            - { name: SPIFFE_ENDPOINT_SOCKET, value: "unix:///run/spire/sockets/agent.sock" }
          securityContext:
            runAsUser: 0
            runAsGroup: 0
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
          volumeMounts:
            - { name: sockets, mountPath: /run/spire/sockets, readOnly: true }
            - { name: x509pop-cert, mountPath: /run/spire/x509pop, readOnly: true }
            # The VM's tmpfs /run, where the GuestReady marker goes (ADR-0019); the
            # container's root is read-only, a VM's /run is not.
            - { name: phase, mountPath: /run/banlieue }
YAML
)
  fi
  cat <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: $1
  namespace: $NS
spec:
  replicas: 1
  selector:
    matchLabels: { mediatore.dev/e2e-role: $1 }
  template:
    metadata:
      labels: { mediatore.dev/e2e-role: $1 }
    spec:
      shareProcessNamespace: true
      containers:
        - name: spire-agent
          image: $AGENT_IMAGE
          args: ["-config", "/etc/spire/agent.conf"]
          securityContext:
            runAsUser: 0
            runAsGroup: 0
            allowPrivilegeEscalation: false
            capabilities: { drop: ["ALL"], add: ["SYS_PTRACE"] }
          volumeMounts:
            - { name: conf, mountPath: /etc/spire, readOnly: true }
            # The data directory the image's configuration names: tmpfs, as a VM's /run is.
            - { name: data, mountPath: /run/spire/agent }
            - { name: sockets, mountPath: /run/spire/sockets }
            - { name: x509pop, mountPath: /run/spire/x509pop, readOnly: true }
$guest
      volumes:
        - { name: conf, configMap: { name: x509pop-agent } }
        - { name: data, emptyDir: { medium: Memory } }
        - { name: sockets, emptyDir: {} }
        - { name: x509pop, secret: { secretName: $2, defaultMode: 0400 } }
        - { name: x509pop-cert, secret: { secretName: $2, defaultMode: 0444, items: [{ key: cert.pem, path: cert.pem }] } }
        - { name: phase, emptyDir: { medium: Memory } }
YAML
}
node_files() { # <secret> <file stem>: cert.pem and key.pem, the names agent-x509pop.conf reads
  "${K[@]}" -n "$NS" create secret generic "$1" --from-file=cert.pem="$STATE/$2.pem" --from-file=key.pem="$STATE/$2.key" \
    --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
}

# The overlay's configuration with watcher.x509pop_pools added under its watcher section,
# applied, and the broker restarted on it.
say "broker: watcher.x509pop_pools lists $NS/$POOL; its role lists Providers and no more; the watcher Lease is held by the running pod"
"${K[@]}" get crd providers.banlieue.io >/dev/null 2>&1 \
  || fail "no Provider CRD (providers.banlieue.io): the watcher reads the Provider's class for its identity, so make kind-banlieue-crds must render it from the pinned banlieue-api"
may() { [ "$("${K[@]}" auth can-i "$1" providers.banlieue.io -n "$NS" --as="$BROKER_SA" 2>/dev/null || true)" = yes ]; }
may list || fail "the broker's ServiceAccount may not list providers.banlieue.io (deploy/base/rbac.yaml, ADR-0104 decision 4)"
for verb in get watch create update patch delete; do
  may "$verb" && fail "the broker's ServiceAccount may $verb providers.banlieue.io: decision 10 grants listing, nothing more"
done
awk -v pools="  x509pop_pools: [\"$NS/$POOL\"]" '{ print } /^watcher:[[:space:]]*$/ { print pools; n++ } END { exit n == 1 ? 0 : 1 }' \
  dev/kind/broker/mediatore.yaml > "$STATE/mediatore.yaml" \
  || fail "dev/kind/broker/mediatore.yaml has no single watcher: section to add x509pop_pools to"
"${K[@]}" -n "$BROKER_NS" create configmap mediatore-config --from-file=mediatore.yaml="$STATE/mediatore.yaml" \
  --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
"${K[@]}" -n "$BROKER_NS" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null \
  || fail "the broker did not roll out on a configuration with watcher.x509pop_pools"
BROKER_POD=$(broker_pod)
[ -n "$BROKER_POD" ] || fail "no Running broker pod in $BROKER_NS"
holder_is_pod() { [ "$("${K[@]}" -n "$BROKER_NS" get lease mediatore-watcher -o jsonpath='{.spec.holderIdentity}' 2>/dev/null)" = "${BROKER_POD#pod/}" ]; }
wait_for "$TIMEOUT" "lease mediatore-watcher held by ${BROKER_POD#pod/}" holder_is_pod
wait_for "$TIMEOUT" "'claim watcher running' in the broker log" log_has "claim watcher running"
echo "held by ${BROKER_POD#pod/}; controllers running; providers: listed, nothing else"

say "OpenBao signs for $PROVIDER_ID alone: the provider's ServiceAccount, its audience, its own name, one signing per login"
"${K[@]}" delete namespace "$NS" --ignore-not-found --wait=true >/dev/null
"${K[@]}" delete clusterstaticentries -l "$ENTRY_SELECTOR" --ignore-not-found --wait=true >/dev/null
"${K[@]}" create namespace "$NS" >/dev/null
"${K[@]}" get namespace "$PROVIDER_NS" >/dev/null 2>&1 || "${K[@]}" create namespace "$PROVIDER_NS" >/dev/null
for sa in "$PROVIDER_ID" "banlieue-provider-$CLASS-other-host" not-a-provider; do
  "${K[@]}" -n "$PROVIDER_NS" create serviceaccount "$sa" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
done
"${K[@]}" -n kube-system create serviceaccount "$PROVIDER_ID" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
[ -z "$(bao_login kube-system "$PROVIDER_ID")" ] || fail "a provider-named ServiceAccount outside $PROVIDER_NS logged in"
[ -z "$(bao_login "$PROVIDER_NS" not-a-provider)" ] || fail "a ServiceAccount not named banlieue-provider-* logged in"
[ -z "$(bao_login "$PROVIDER_NS" "$PROVIDER_ID" https://kubernetes.default.svc.cluster.local)" ] || fail "a token of the API server's audience logged in"
echo "refused at login: a ServiceAccount outside $PROVIDER_NS, one not named banlieue-provider-*, a token of another audience"
csr member
T=$(bao_login "$PROVIDER_NS" "$PROVIDER_ID"); [ -n "$T" ] || fail "$PROVIDER_ID could not log in to OpenBao"
bao_sign "$T" member "$SUBJECT" "x509pop://$TD/provider/banlieue-provider-$CLASS-other-host" && fail "$PROVIDER_ID obtained another provider's name"
echo "refused another provider's name: $(refusal member)"
T=$(bao_login "$PROVIDER_NS" "$PROVIDER_ID")
bao_sign "$T" member "$SUBJECT" || true
grep -q 'BEGIN CERTIFICATE' "$STATE/member.pem" 2>/dev/null && fail "OpenBao signed a request with no SAN for a provider"
echo "refused a request with no SAN: $(refusal member)"
T=$(bao_login "$PROVIDER_NS" "$PROVIDER_ID")
bao_sign "$T" member "$SUBJECT" "x509pop://$TD/provider/$PROVIDER_ID" || fail "OpenBao refused $PROVIDER_ID its own name: $(refusal member)"
csr member-again
bao_sign "$T" member-again "$SUBJECT" "x509pop://$TD/provider/$PROVIDER_ID" 2>/dev/null && fail "one login signed twice"
[ "$(sans "$STATE/member.pem")" = "URI:x509pop://$TD/provider/$PROVIDER_ID" ] || fail "the leaf's SAN is $(sans "$STATE/member.pem"), not its provider's alone"
openssl x509 -in "$STATE/member.pem" -noout -subject -nameopt multiline | grep -q "commonName *= *$SUBJECT" || fail "the leaf's subject is not the machine's UID"
openssl x509 -in "$STATE/member.pem" -noout -text | grep -qE 'CA:TRUE|Certificate Sign' && fail "the leaf may sign certificates"
openssl verify -CAfile "$NODE_CA" "$STATE/member.pem" >/dev/null 2>&1 || fail "the leaf does not chain to OpenBao's node CA"
echo "signed: $(describe "$STATE/member.pem"); a second signing on the same login refused"
# A leaf with no SAN from the role itself, by the root token: the policy is what keeps a
# provider from asking for one, and the server must refuse it anyway.
ROOT=$(jq -r .root_token "$OPENBAO_STATE/init.json")
csr nosan
bao_sign "$ROOT" nosan "$SUBJECT" || fail "the root token could not obtain a leaf with no SAN: $(refusal nosan)"
[ -z "$(sans "$STATE/nosan.pem")" ] || fail "the root's leaf carries a SAN"
# Another CA, outside the bundle, that signs a leaf with the right SAN; and a CA free to sign
# further CAs, for the bundle check.
make_ca stranger-ca stranger node_ca
make_ca loose-ca loose-ca loose_ca
make_leaf impostor stranger-ca "$SUBJECT"
openssl verify -CAfile "$NODE_CA" "$STATE/impostor.pem" >/dev/null 2>&1 && fail "the impostor's leaf chains to the node CA"
openssl x509 -in "$STATE/loose-ca.pem" -noout -ext basicConstraints 2>/dev/null | grep -q 'pathlen' && fail "the loose CA carries a path length"
openssl x509 -in "$NODE_CA" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE, pathlen:0' || fail "OpenBao's node CA does not carry CA:TRUE with a path length of zero"
echo "node CA: $(describe "$NODE_CA")"
node_files x509pop-member member
node_files x509pop-impostor impostor
node_files x509pop-nosan nosan
# The two placeholders, and the port: a VM reaches the server on 8081 where the operator
# exposes it; a pod reaches the Service, which maps 443 to the pod's 8081. The bundle: the
# image's configuration names the file its boot-time fetch writes, in the SPIFFE format
# (ADR-0037). This tier has no bundle endpoint, so it does what image/spire/agent.conf
# prescribes for such a deployment: the PEM root, trust_bundle_path pointed at it,
# trust_bundle_format dropped (`make kind-e2e-tpm` proves that root is the server's whole bundle).
sed -e "s#spire-server.sandbox.home.example#spire-server.$SPIRE_NS#" -e "s#sandbox.home.example#$TD#" \
  -e 's#server_port = "8081"#server_port = "443"#' \
  -e 's#trust_bundle_path = "/run/spire/bundle.json"#trust_bundle_path = "/etc/spire/bundle.pem"#' \
  -e '/^ *trust_bundle_format = /d' image/spire/agent-x509pop.conf > "$STATE/agent.conf"
grep -q "trust_domain = \"$TD\"" "$STATE/agent.conf" || fail "the trust domain placeholder was not replaced"
grep -q 'server_port = "443"' "$STATE/agent.conf" || fail "the server port was not replaced"
grep -q 'trust_bundle_path = "/etc/spire/bundle.pem"' "$STATE/agent.conf" || fail "the trust bundle path was not pointed at the mounted PEM"
! grep -qE '^ *trust_bundle_format *=' "$STATE/agent.conf" || fail "the SPIFFE bundle format was left on a PEM bundle"
grep -q 'NodeAttestor "x509pop"' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf names no x509pop attestor"
grep -q 'private_key_path = "/run/spire/x509pop/key.pem"' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf does not read the key where node-cert writes it"
grep -q 'certificate_path = "/run/spire/x509pop/cert.pem"' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf does not read the certificate where node-cert writes it"
! grep -qE '^ *intermediates_path *=' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf sets intermediates_path, which SPIRE refuses for a self-signed node CA"
# A member with no vTPM cannot seal its disk: the agent's SVID key stays in memory and its
# data directory is on tmpfs (ADR-0049, amended 2026-11-27). The agent here runs on exactly
# that, so its restart below is the proof that it attests again from nothing.
grep -q 'KeyManager "memory"' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf does not use the memory key manager"
grep -q 'KeyManager "disk"' "$STATE/agent.conf" && fail "image/spire/agent-x509pop.conf still names the disk key manager"
grep -qx ' *data_dir = "/run/spire/agent"' "$STATE/agent.conf" || fail "image/spire/agent-x509pop.conf does not keep the agent's data on tmpfs under /run/spire"
grep -v '^ *#' "$STATE/agent.conf" | grep -q '/var/lib' && fail "image/spire/agent-x509pop.conf names a path under /var/lib"
"${K[@]}" -n "$NS" create configmap x509pop-agent --from-file=agent.conf="$STATE/agent.conf" --from-file=bundle.pem="$UPSTREAM_ROOT" >/dev/null
echo "agent.conf for $TD at spire-server.$SPIRE_NS:443 from image/spire/agent-x509pop.conf; the agent this leaf can become is $AGENT_ID"

say "refused: the bundle without OpenBao's CA, a leaf from another CA with the right SAN, a leaf of OpenBao's with no provider SAN"
# The refusal is read on the server: its x509pop attestor saying the certificate did not
# verify, or that the template gave no ID. The agent's own "certificate signed by unknown
# authority" is also what a wrong TLS trust bundle looks like, and proves nothing about the
# attestor. Each attempt follows a server restart (node_ca), so the server's log holds this
# attempt's lines alone; that it holds none yet is checked before the agent exists.
SERVER_REFUSAL='nodeattestor(x509pop): certificate verification failed'
NOSAN_REFUSAL='invalid agent path suffix'
server_refused() { server_logs | grep -qiF "$SERVER_REFUSAL"; }
nosan_refused() { server_logs | grep -qiF "$NOSAN_REFUSAL"; }
refuse() { # <role> <secret> <what> [the server's line, default SERVER_REFUSAL]
  local line=${4:-$SERVER_REFUSAL}
  seen() { server_logs | grep -qiF "$line"; }
  seen && fail "the server already logged '$line' before the agent started ($3): the attempt cannot be told from an earlier one"
  member "$1" "$2" no | "${K[@]}" apply -f - >/dev/null
  wait_for "$TIMEOUT" "the server's '$line' ($3)" seen
  agent_logs "$1" | grep -q 'Node attestation was successful' && fail "the agent attested ($3)"
  x509pop_agents | grep -qxF "$AGENT_ID" && fail "$AGENT_ID is listed ($3)"
  "${K[@]}" -n "$NS" delete deploy "$1" --wait=true >/dev/null
  echo "refused by the server's attestor: $(server_logs | grep -iF "$line" | tail -1 | grep -oiE 'nodeattestor\(x509pop\)[^"]*|invalid agent path suffix[^"]*' | head -1 | cut -c1-200) ($3); $AGENT_ID not in spire-server agent list"
}
node_ca stranger.pem "$STATE/stranger-ca.pem"
refuse refused x509pop-member "the bundle is a CA that never signed this leaf"
node_ca node-ca.pem "$NODE_CA"
# The bundle the server now runs on is one ADR-0104 allows, by the command an operator runs
# before applying it; a CA free to sign further CAs is refused by the same command.
bundle_check "$SPIRE_NS" spire-x509pop-node-ca node-ca.pem
[ "$BUNDLE_PHASE" = Succeeded ] || fail "mediatore x509pop-bundle check refused the server's own bundle: $BUNDLE_OUT"
grep -qF "ok: 1 node CA" <<<"$BUNDLE_OUT" || fail "the bundle check did not pass one node CA: $BUNDLE_OUT"
echo "the server's bundle: $(grep -F 'ok:' <<<"$BUNDLE_OUT" | tail -1)"
"${K[@]}" -n "$NS" create configmap loose-cas --from-file=a.pem="$NODE_CA" --from-file=b.pem="$STATE/loose-ca.pem" >/dev/null
bundle_refused "path length constraint must be 0" loose-ca loose-cas a.pem b.pem
# The SAN is not the trust: the right SAN from a CA outside the bundle is refused.
refuse impostor x509pop-impostor "OpenBao's CA is in the bundle, the leaf is another CA's with the right SAN"
# And the trust is not the name: OpenBao's own leaf with no provider SAN gives no agent ID.
node_ca node-ca.pem "$NODE_CA"
refuse nosan x509pop-nosan "OpenBao's leaf with no provider SAN" "$NOSAN_REFUSAL"

say "attested: with OpenBao's CA in the bundle, the agent is $AGENT_ID"
member member x509pop-member yes | "${K[@]}" apply -f - >/dev/null
# The newest member pod's own agent, and under which ID: the line carries it.
attested() { agent_logs member | grep -F 'Node attestation was successful' | grep -qF "$AGENT_ID"; }
wait_for "$TIMEOUT" "'Node attestation was successful' as $AGENT_ID in the agent log" attested
listed() { x509pop_agents | grep -qxF "$AGENT_ID"; }
wait_for "$TIMEOUT" "$AGENT_ID in spire-server agent list" listed
n=$(x509pop_agents | grep -cxF "$AGENT_ID" || true)
[ "$n" -eq 1 ] || fail "expected $AGENT_ID once, the server lists it $n times"
n=$(x509pop_agents | grep -c "/spire/agent/x509pop/" || true)
[ "$n" -eq 1 ] || fail "expected one x509pop agent, the server lists $n"
# The agent that attested is the one with no key on disk: the catalog says which key
# manager it loaded.
memory_km() { agent_logs member | grep -F 'Plugin loaded' | grep -F 'plugin_type=KeyManager' | grep -qF 'plugin_name=memory'; }
memory_km || fail "the agent did not load the memory key manager: $(agent_logs member | grep -F 'plugin_type=KeyManager' | tail -2)"
agent_logs member | grep -F 'plugin_type=KeyManager' | grep -qF 'plugin_name=disk' && fail "the agent loaded the disk key manager"
echo "attested as $AGENT_ID: the server's agent_path_template gives the ID computed from the provider's ServiceAccount name and the machine's UID; the agent's key manager is the memory one, its data directory tmpfs"

say "the Provider's identity and the member's subject become the node entry under that agent"
provider() { # <name> <class>: a Provider; its identity is banlieue-provider-<class>-<name>
  jq -n --arg name "$1" --arg ns "$NS" --arg class "$2" '{
    apiVersion: "banlieue.io/v1alpha1", kind: "Provider", metadata: {name: $name, namespace: $ns},
    spec: {providerClassRef: {name: $class}, connection: {endpoint: "https://hv-01.home.example:8443"}}}' \
    | "${K[@]}" apply -f - >/dev/null
}
machine() { # <name> <pool>
  "${K[@]}" -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: banlieue.io/v1alpha1
kind: VirtualMachine
metadata:
  name: $1
  labels: { banlieue.io/pool: $2 }
spec:
  classRef: { name: small }
  imageRef: { name: sandbox }
YAML
}
status() { # <machine> <status as a jq program over \$ek>
  jq -n --rawfile ek "$EK_PEM" "{status: $2}" \
    | "${K[@]}" -n "$NS" patch virtualmachine "$1" --subresource=status --type=merge --patch-file=/dev/stdin >/dev/null
}
scheduled() { printf '{providerName: "%s", providerClass: "%s", failureDomain: "%s"}' "$1" "$CLASS" "$1"; }
provider "$PROVIDER" "$CLASS"
machine member-1 "$POOL"
status member-1 "{scheduled: $(scheduled "$PROVIDER"), attestationSubject: \"$SUBJECT\"}"
node_entry() { entries | grep -qxF "mediatore-node-$NODE_KEY $NODE_ID $AGENT_ID"; }
wait_for "$TIMEOUT" "node entry mediatore-node-$NODE_KEY with parent $AGENT_ID" node_entry
echo "mediatore-node-$NODE_KEY declared: $NODE_ID under $AGENT_ID"

say "fail closed: a listed machine with an EK and no subject gets no entry, and no tpm one"
machine member-nosubject "$POOL"
status member-nosubject "{scheduled: $(scheduled "$PROVIDER"), tpmEndorsementCertificates: [\$ek]}"
# Two resyncs of the kind configuration (watcher.resync_secs: 15) for anything to appear.
sleep 30
n=$(entries | wc -l | tr -d ' ')
[ "$n" -eq 1 ] || fail "expected the one node entry, saw $n"
entries | grep -qF "/spire/agent/tpm/" && fail "a listed machine fell back to its EK: a tpm entry was declared"
"${K[@]}" -n "$NS" delete virtualmachine member-nosubject --wait=true >/dev/null
echo "one entry still"

say "the guest registers the node over the SVID the attested agent issues, then announces GuestReady"
registered() { guest_logs member | grep -qF "node registered"; }
wait_for "$TIMEOUT" "'node registered' in the guest log" registered
guest_logs member | grep -F "SVID from the Workload API" | grep -qF "$NODE_ID" || fail "the guest's SVID is not the node's"
# Decision 8: the record is keyed by the node key and stores the agent ID the attestation
# gives, the x509pop one, never a tpm ID recomputed from the key.
recorded() { "${K[@]}" get sandboxnodes -A -o json 2>/dev/null | jq -e --arg id "$AGENT_ID" '[.items[] | select(.spec.nodeId == $id)] | length == 1' >/dev/null; }
wait_for "$TIMEOUT" "one SandboxNode whose nodeId is $AGENT_ID" recorded
"${K[@]}" get sandboxnodes -A -o json | jq -e --arg key "$NODE_KEY" '[.items[] | select(.spec.nodeId | endswith("/spire/agent/tpm/" + $key))] | length == 0' >/dev/null \
  || fail "a SandboxNode carries a tpm agent ID made from the x509pop node key"
# ADR-0019: the pool hears GuestReady only after the registration, never before. In the
# pod the marker file is the one channel (no rpctool, no /dev/vsock).
announced() { guest_logs member | grep -qF "GuestReady announced"; }
wait_for "$TIMEOUT" "'GuestReady announced' in the guest log" announced
announced_after_registered() {
  local reg ann
  reg=$(guest_logs member | grep -nF "node registered" | tail -1 | cut -d: -f1)
  ann=$(guest_logs member | grep -nF "GuestReady announced" | tail -1 | cut -d: -f1)
  [ -n "$reg" ] && [ -n "$ann" ] && [ "$ann" -gt "$reg" ] || fail "GuestReady (line ${ann:-none}) was not announced after the registration (line ${reg:-none})"
  guest_logs member | grep -F "GuestReady announced" | grep -qF "file=announced" || fail "the marker file was not written"
}
announced_after_registered
echo "the guest got $NODE_ID from the attested agent, registered (the record's agent is $AGENT_ID), then announced GuestReady"

say "replaced: a fresh pod (new agent state, the same key and certificate) re-attests as the same agent; the node registered again"
OLD_POD=$(member_pod member)
# What the server holds for the agent before: the serial of the SVID the first attestation
# was answered with. The agent list alone would still show this agent had the new pod never
# attested at all.
OLD_SERIAL=$(agent_serial)
[ -n "$OLD_SERIAL" ] || fail "spire-server agent list gives no SVID serial for $AGENT_ID"
"${K[@]}" -n "$NS" rollout restart deploy/member >/dev/null
new_pod() { local p; p=$(member_pod member); [ -n "$p" ] && [ "$p" != "$OLD_POD" ]; }
wait_for "$TIMEOUT" "a new member pod" new_pod
"${K[@]}" -n "$NS" rollout status deploy/member --timeout=120s >/dev/null
wait_for "$TIMEOUT" "'Node attestation was successful' as $AGENT_ID in the new pod's agent log" attested
[ "$(member_pod member)" != "$OLD_POD" ] || fail "the attestation line read is the old pod's"
memory_km || fail "the new pod's agent did not load the memory key manager"
reissued() { local now; now=$(agent_serial); [ -n "$now" ] && [ "$now" != "$OLD_SERIAL" ]; }
wait_for "$TIMEOUT" "a new SVID serial for $AGENT_ID in spire-server agent list (it was $OLD_SERIAL)" reissued
wait_for "$TIMEOUT" "$AGENT_ID listed after the re-attestation" listed
n=$(x509pop_agents | grep -cxF "$AGENT_ID" || true)
[ "$n" -eq 1 ] || fail "expected $AGENT_ID once after the re-attestation, the server lists it $n times"
wait_for "$TIMEOUT" "'node registered' in the new guest's log" registered
guest_logs member | grep -qF "already registered" && fail "the re-registration was taken for a clone"
wait_for "$TIMEOUT" "'GuestReady announced' in the new guest's log" announced
announced_after_registered
echo "re-attested as $AGENT_ID (${OLD_POD} replaced by $(member_pod member); the server's SVID serial for it went from $OLD_SERIAL to $(agent_serial)); registered and announced again"

say "the TPM path is untouched: a machine of a pool that is not listed, with the same subject and an EK certificate, gets its tpm entry and no x509pop one"
machine elsewhere-1 "$OTHER_POOL"
status elsewhere-1 "{scheduled: $(scheduled "$PROVIDER"), attestationSubject: \"$SUBJECT\", tpmEndorsementCertificates: [\$ek]}"
tpm_entry() { entries | grep -qxF "mediatore-node-$EK_HASH spiffe://$TD/banlieue/node/$EK_HASH $TPM_AGENT_ID"; }
wait_for "$TIMEOUT" "node entry mediatore-node-$EK_HASH with parent $TPM_AGENT_ID" tpm_entry
sleep 30
n=$(entries | grep -cF "/spire/agent/x509pop/" || true)
[ "$n" -eq 1 ] || fail "expected one x509pop entry (member-1's), saw $n"
n=$(entries | wc -l | tr -d ' ')
[ "$n" -eq 2 ] || fail "expected two entries (member-1's x509pop, elsewhere-1's tpm), saw $n"
node_entry || fail "member-1's node entry is gone"
echo "elsewhere-1 ($NS/$OTHER_POOL, not listed): mediatore-node-$EK_HASH under $TPM_AGENT_ID; still one x509pop entry"

say "a sandbox's claim, Bound to the listed machine, is bound under the x509pop node: the claim's entry is parented to $AGENT_ID"
# As the sandbox tier does it: the broker's ServiceAccount creates the AgentSandbox (the
# subject policy lets it name a subject), the reconciler creates the owned claim and its
# record, and the script stands in for banlieue's bind, in the order banlieue writes it: the
# phase with the machine, then what it mirrors from the machine.
KSA=("${K[@]}" --as="$BROKER_SA")
"${KSA[@]}" create -f - >/dev/null <<YAML || fail "the broker's ServiceAccount could not create an AgentSandbox in $NS"
apiVersion: mediatore.io/v1beta1
kind: AgentSandbox
metadata:
  name: sb-x509pop
  namespace: $NS
spec:
  subject: { issuer: "https://issuer.example.com", id: "octocat" }
  poolRef: { name: $POOL }
  ttlSeconds: 600
  audiences: []
  workload: { image: "registry.internal:5000/sandbox:e2e", args: ["sh"] }
YAML
has_claim() { "${K[@]}" -n "$NS" get virtualmachineclaim sb-x509pop >/dev/null 2>&1; }
wait_for "$TIMEOUT" "claim sb-x509pop" has_claim
CLAIM_UID=$("${K[@]}" -n "$NS" get virtualmachineclaim sb-x509pop -o jsonpath='{.metadata.uid}')
wait_for "$TIMEOUT" "'record created' for claim $CLAIM_UID in the broker log" log_has "record created" "$CLAIM_UID"
# The machine's EK certificate is mirrored too, as banlieue would for a guest that has both:
# the pool is listed, so it must count for nothing.
jq -n --rawfile ek "$EK_PEM" --arg subject "$SUBJECT" --arg pool "$POOL" \
  '{status: {phase: "Bound", virtualMachineRef: {name: "member-1"}, poolRef: {name: $pool}, attestationSubject: $subject, tpmEndorsementCertificates: [$ek], boundAt: "2026-11-27T10:00:00Z", expiresAt: "2026-11-27T10:10:00Z"}}' \
  | "${K[@]}" -n "$NS" patch virtualmachineclaim sb-x509pop --subresource=status --type=merge --patch-file=/dev/stdin >/dev/null
claim_entry() { entries | grep -qxF "mediatore-claim-$CLAIM_UID spiffe://$TD/banlieue/claim/$CLAIM_UID $AGENT_ID"; }
wait_for "$TIMEOUT" "claim entry mediatore-claim-$CLAIM_UID with parent $AGENT_ID" claim_entry
entries | grep -F "mediatore-claim-$CLAIM_UID " | grep -qF "/spire/agent/tpm/" && fail "the claim's entry is parented to a tpm agent"
sandbox_ready() { [ "$("${K[@]}" -n "$NS" get agentsandbox sb-x509pop -o jsonpath='{.status.phase}/{.status.entrySet}/{.status.ready}' 2>/dev/null)" = "Bound/true/true" ]; }
wait_for "$TIMEOUT" "sb-x509pop Bound, entry set, Ready" sandbox_ready
subject_fetched() { guest_logs member | grep -F "subject fetched" | grep -qF "$CLAIM_UID"; }
wait_for "$TIMEOUT" "'subject fetched' with claim $CLAIM_UID in the guest log" subject_fetched
echo "mediatore-claim-$CLAIM_UID declared under $AGENT_ID through the admission policy; sb-x509pop Ready; the guest, on its node SVID, fetched the claim"
"${K[@]}" -n "$NS" delete agentsandbox sb-x509pop --wait=false >/dev/null
claim_entry_gone() { ! entries | grep -qF "mediatore-claim-$CLAIM_UID "; }
wait_for "$TIMEOUT" "claim entry for $CLAIM_UID retracted after the sandbox's deletion" claim_entry_gone

say "a gateway's entries, printed before it boots (ADR-0105 decision 2): parented to the x509pop agent member-1 attested as, admitted by the gateway entry policy"
# member-1 stands in for a gateway VM: placed, its subject published, its agent attested.
# The host's binary (make dist, linux like this host) reads the VM and its Provider with the
# admin kubeconfig and prints the three entries; the server dry-runs them through the policy.
GW_BIN=${MEDIATORE_BIN:-dist/mediatore}
[ -x "$GW_BIN" ] || fail "no $GW_BIN: make dist builds it"
KUBECONFIG="$KUBECONFIG_PATH" "$GW_BIN" gateway-entries --name gateway-01 --vm "$NS/member-1" \
  --trust-domain "$TD" > "$STATE/gateway-entries.yaml" 2> "$STATE/gateway-entries.err" \
  || fail "gateway-entries refused: $(tail -1 "$STATE/gateway-entries.err")"
[ "$(grep -c "parentID: $AGENT_ID\$" "$STATE/gateway-entries.yaml")" = 3 ] \
  || fail "the gateway's entries are not all parented to $AGENT_ID: $(grep parentID "$STATE/gateway-entries.yaml" | sort -u)"
"${K[@]}" apply --dry-run=server -f "$STATE/gateway-entries.yaml" > "$STATE/gateway-entries.apply" 2>&1 \
  || fail "the gateway entry policy refused the printed entries: $(tail -2 "$STATE/gateway-entries.apply")"
# The policy is not vacuous here: the same entries under another trust domain's agent are refused.
sed "s|parentID: spiffe://$TD/|parentID: spiffe://other.test/|" "$STATE/gateway-entries.yaml" > "$STATE/gateway-entries-foreign.yaml"
"${K[@]}" apply --dry-run=server -f "$STATE/gateway-entries-foreign.yaml" >/dev/null 2>&1 \
  && fail "the gateway entry policy admitted entries parented to another trust domain's agent"
# A VM that publishes no subject gets no entries (fail closed): elsewhere-1 has one, so a VM
# that does not exist stands in for the refusal path.
KUBECONFIG="$KUBECONFIG_PATH" "$GW_BIN" gateway-entries --name gateway-02 --vm "$NS/no-such-vm" \
  --trust-domain "$TD" > /dev/null 2>&1 && fail "gateway-entries printed entries for a VM that does not exist"
echo "printed and admitted: gateway-01-envoy, -authorizer, -envoy-inject under $AGENT_ID; another trust domain's parent refused; no VM, no entries"

say "PASS: ADR-0049 and ADR-0104 hold against a real SPIRE, a real OpenBao and the real broker (deploy/spire-x509pop and the image's agent-x509pop.conf; OpenBao signing for banlieue-system/banlieue-provider-* with audience openbao alone, under the caller's own name, once per login, never without the SAN; the server refusing a bundle without OpenBao's CA, another CA's leaf with the right SAN and OpenBao's leaf with no SAN; attested as x509pop/<provider ServiceAccount>/<machine UID>; the node entry named by the SHA-256 of that agent ID, declared from the Provider's class and name and the machine's subject for a pool in watcher.x509pop_pools only; no entry without a subject; the guest registered with --node-attestation x509pop and the record holds the x509pop agent ID; re-attestation under the same ID with a new SVID; a pool not listed still tpm; a claim bound under the x509pop node with its entry parented to that agent; the bundle check passing the server's bundle and refusing a loose CA; a gateway's entries printed by mediatore gateway-entries under that agent and admitted, ADR-0105), and ADR-0019's GuestReady follows the registration"
