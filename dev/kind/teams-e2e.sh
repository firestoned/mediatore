#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# ADR-0121 against a real cluster (`make kind-e2e-teams`): the broker with
# `sandboxes.source: objects`, and a team onboarded, changed and taken away while the same
# broker pod keeps running (its UID and restart count are compared at the end).
#
#  - before the object: a person who logged in at Dex with the right group is refused, and a
#    sandbox created through the Kubernetes API fails with namespace_not_open;
#  - deploy/team, copied and renamed as its header says, opens the namespace: Ready turns
#    True once the bundles there are read, the policy notaio signs there is admitted, the
#    same person's claim is created and a sandbox under that policy gets its claim;
#  - without the broker's Role the object says BundlesUnread; an invalid edit says Invalid;
#    neither touches the other team;
#  - the object is written by the configured writers alone: the broker's own ServiceAccount
#    and a namespace's admin are refused; a pool's attestation cannot be edited;
#  - the group removed, then the object deleted: the next claim is refused, at once.
#
#   teams-e2e.sh <admin kubeconfig> <broker SA kubeconfig> <state dir>
set -euo pipefail
cd "$(dirname "$0")/../.."

ADMIN_KUBECONFIG=${1:?admin kubeconfig}
SA_KUBECONFIG=${2:?broker ServiceAccount kubeconfig}
STATE=${3:?state dir}
K=(kubectl --kubeconfig "$ADMIN_KUBECONFIG")
KSA=(kubectl --kubeconfig "$SA_KUBECONFIG")
BROKER_NS=mediatore-system
A=mediatore-e2e-team-a
B=mediatore-e2e-team-b
# Where the CLI pods run: no team's.
CLI_NS=mediatore-e2e-people
LOCAL_ISSUER=https://issuer.example.com
DEX_ISSUER=https://mediatore-dex.mediatore-system.svc:5556
USER_API=http://mediatore.mediatore-system.svc:8080
LOGIN=octocat
PASSWORD=octocat-e2e
GROUP=sandbox-users
POLICY=agent
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-120}
DIR=$STATE/teams

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*"; dump; exit 1; }
plain() { sed "s/$(printf '\033')\[[0-9;]*m//g"; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }
for f in public-key.txt mldsa-public-key.txt; do
  [ -f "$STATE/notaio/$f" ] || { echo "no $STATE/notaio/$f: run make kind-notaio first" >&2; exit 1; }
done

broker_json() { "${K[@]}" -n "$BROKER_NS" get pods -l app.kubernetes.io/name=mediatore -o json | jq -c '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")] | sort_by(.metadata.creationTimestamp) | last'; }
broker_logs() { "${K[@]}" -n "$BROKER_NS" logs "pod/$BROKER_POD" 2>/dev/null | plain || true; }
log_has()     { broker_logs | grep -F "$1" | grep -qF "${2:-}"; }
sandbox()     { "${K[@]}" -n "$1" get agentsandbox "$2" -o json 2>/dev/null | jq -r "$3 // empty"; }
ready()       { "${K[@]}" get sandboxnamespace "$1" -o json 2>/dev/null | jq -r '.metadata.generation as $g | .status.conditions[]? | select(.type == "Ready" and .observedGeneration == $g) | "\(.status) \(.reason)"'; }
is_ready()    { [ "$(ready "$1")" = "$2" ]; }

dump() {
  printf '\n--- broker (last 60 lines)\n'; broker_logs | tail -60
  printf '\n--- teams\n'; "${K[@]}" get sandboxnamespaces -o yaml 2>/dev/null || true
  "${K[@]}" -n "$A" get configmaps,agentsandboxes,virtualmachineclaims 2>/dev/null || true
}
cleanup() {
  "${K[@]}" delete sandboxnamespace "$A" "$B" --ignore-not-found >/dev/null 2>&1 || true
  "${K[@]}" delete namespace "$A" "$B" "$CLI_NS" --ignore-not-found --wait=false >/dev/null 2>&1 || true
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

# The SandboxNamespace of <namespace> for <group>, its one pool attesting with <attestation>.
team() {
  cat <<YAML
apiVersion: mediatore.io/v1alpha1
kind: SandboxNamespace
metadata: { name: $1 }
spec:
  groups: ["$2"]
  issuers: ["$DEX_ISSUER", "$LOCAL_ISSUER"]
  pools:
    - { name: e2e, attestation: ${3:-tpm} }
YAML
}
manifest() { # <namespace> <name>
  cat <<YAML
apiVersion: mediatore.io/v1beta1
kind: AgentSandbox
metadata: { name: $2, namespace: $1 }
spec:
  subject: { issuer: "$LOCAL_ISSUER", id: "octocat" }
  poolRef: { name: e2e }
  ttlSeconds: 600
  audiences: ["internal-git"]
  policyRef: { name: $POLICY }
  workload: { image: "registry.internal:5000/sandbox:e2e", args: ["sh"] }
YAML
}
# A person logs in at Dex and claims in <namespace>; the pod's phase says how it went.
person_claims() { # <pod> <namespace>
  "${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: { name: $1, namespace: $CLI_NS }
spec:
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: cli
      image: localhost/mediatore-e2e:kind
      imagePullPolicy: Never
      command:
        - /usr/bin/dex-driver
        - --issuer=$DEX_ISSUER
        - --ca-file=/etc/mediatore-dex/ca.pem
        - --login=$LOGIN
        - --password=$PASSWORD
        - --mediatore=$USER_API
        - --pool=e2e
        - --audience=internal-git
        - --image=registry.internal:5000/sandbox:e2e
        - --arg=sh
        - --namespace=$2
      env:
        - { name: MEDIATORE_ALLOW_PLAIN_HTTP, value: "true" }
      volumeMounts:
        - { name: work, mountPath: /work }
        - { name: dex-ca, mountPath: /etc/mediatore-dex, readOnly: true }
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ["ALL"] } }
  volumes:
    - { name: work, emptyDir: {} }
    - { name: dex-ca, configMap: { name: mediatore-dex-ca } }
YAML
  pod_done() { case "$("${K[@]}" -n "$CLI_NS" get pod "$1" -o jsonpath='{.status.phase}')" in Succeeded|Failed) ;; *) return 1 ;; esac; }
  wait_for "$TIMEOUT" "pod $1 finished" pod_done "$1"
}
# The front door's own audit line since <count> earlier ones: allowed or denied (ADR-0046).
decisions() { broker_logs | grep -F "namespace decision" | grep -F "requested=$1" | grep -cF "decision=\"$2\"" || true; }

say "broker: sandboxes.source: objects; no team in its file"
mkdir -p "$DIR"
"${K[@]}" delete sandboxnamespace "$A" "$B" --ignore-not-found >/dev/null
"${K[@]}" delete namespace "$A" "$B" "$CLI_NS" --ignore-not-found --wait=true >/dev/null
"${K[@]}" create namespace "$CLI_NS" >/dev/null
# The Dex CA the CLI pods trust, as the broker's namespace holds it.
"${K[@]}" -n "$BROKER_NS" get configmap mediatore-dex-ca -o json | jq '{apiVersion, kind, metadata: {name: .metadata.name}, data}' | "${K[@]}" -n "$CLI_NS" apply -f - >/dev/null
read -r KEY_ID PUBLIC_KEY < "$STATE/notaio/public-key.txt"
read -r ML_KEY_ID ML_PUBLIC_KEY < "$STATE/notaio/mldsa-public-key.txt"
{
  awk '/^sandboxes:/ { skip = 1; next } skip && /^[^ #]/ { skip = 0 } !skip' dev/kind/broker/mediatore.yaml
  cat <<YAML
sandboxes:
  source: objects
  declarative_issuers: [$LOCAL_ISSUER]
policy:
  trusted_keys:
    - { id: "$KEY_ID", public_key: "$PUBLIC_KEY" }
    - { id: "$ML_KEY_ID", algorithm: ml-dsa-65, public_key: "$ML_PUBLIC_KEY" }
  egress: enforce
YAML
} > "$DIR/mediatore.yaml"
"${K[@]}" -n "$BROKER_NS" create configmap mediatore-config --from-file=mediatore.yaml="$DIR/mediatore.yaml" --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
"${K[@]}" -n "$BROKER_NS" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$BROKER_NS" rollout status deploy/mediatore --timeout=120s >/dev/null
BROKER=$(broker_json)
BROKER_POD=$(echo "$BROKER" | jq -r .metadata.name)
wait_for "$TIMEOUT" "'claim watcher running' in the broker log" log_has "claim watcher running"
echo "running as $BROKER_POD"

say "before the object: nobody claims in $A"
sed "s/team-a/$A/g" deploy/team/namespace.yaml | "${K[@]}" apply -f - >/dev/null
person_claims before "$A"
[ "$(decisions "$A" denied)" -ge 1 ] || fail "the person's claim in $A was not denied"
manifest "$A" early | "${KSA[@]}" create -f - >/dev/null
not_open() { sandbox "$A" early '.status.reason' | grep -q '^namespace_not_open'; }
wait_for "$TIMEOUT" "early Failed with namespace_not_open" not_open
"${K[@]}" -n "$A" get virtualmachineclaims -o name | grep -q . && fail "a claim exists in $A"
echo "the person is denied; early: $(sandbox "$A" early '.status.reason')"

say "the object alone: only its writers may write it, and it says what is missing"
team "$A" "$GROUP" | "${KSA[@]}" create -f - >/dev/null 2>&1 && fail "the broker wrote a SandboxNamespace"
"${K[@]}" create clusterrolebinding mediatore-e2e-teams-writer --clusterrole=cluster-admin --user=tenant-admin --dry-run=client -o yaml | "${K[@]}" apply -f - >/dev/null
refusal=$(team "$A" "$GROUP" | "${K[@]}" --as=tenant-admin create -f - 2>&1) && fail "an unlisted cluster administrator wrote a SandboxNamespace"
"${K[@]}" delete clusterrolebinding mediatore-e2e-teams-writer >/dev/null
echo "$refusal" | grep -q "ADR-0121" || fail "refused, but not by the guard: $refusal"
team "$A" "$GROUP" | "${K[@]}" apply -f - >/dev/null
wait_for "$TIMEOUT" "$A not ready: BundlesUnread" is_ready "$A" "False BundlesUnread"
"${K[@]}" get sandboxnamespace "$A"

say "the rest of deploy/team and a signed policy: $A is Ready, on the same pod"
sed "s/team-a/$A/g" deploy/team/rbac.yaml | "${K[@]}" -n "$A" apply -f - >/dev/null
"${K[@]}" -n "$A" apply -f dev/kind/notaio/notaio-bundles.yaml >/dev/null
"${K[@]}" -n "$A" apply -f - >/dev/null <<YAML
apiVersion: sandbox.firestoned.io/v1alpha2
kind: ExposureCeiling
metadata: { name: $POLICY }
spec:
  audiences:
    - { name: internal-git, access: Read, maxTtlSeconds: 300, endpoints: ["git.foo.io:443"] }
  egressHosts: []
  tools: []
  profiles: ["hardened"]
  maxLeaseSeconds: 14400
  approvals:
    - { role: Security, reference: "https://github.com/firestoned/notaio/pull/1" }
---
apiVersion: sandbox.firestoned.io/v1alpha2
kind: SandboxPolicy
metadata: { name: $POLICY }
spec:
  profileRef: hardened
  subjects: { groups: ["$GROUP"] }
  audiences:
    - name: internal-git
      access: Read
      scopes: ["repo:read"]
      endpoints: ["git.foo.io:443"]
      rules: [{ method: GET, path: "/repos/**" }]
  egress: []
  tools: []
YAML
wait_for "$TIMEOUT" "$A Ready" is_ready "$A" "True Ready"
wait_for "$TIMEOUT" "$A's bundle admitted" log_has "policy bundle admitted" "namespace=$A"
person_claims after "$A"
[ "$(decisions "$A" allowed)" -ge 1 ] || fail "the person's claim in $A was not allowed"
[ "$("${K[@]}" -n "$CLI_NS" get pod after -o jsonpath='{.status.phase}')" = Succeeded ] || fail "the person's claim failed: $("${K[@]}" -n "$CLI_NS" logs after | tail -5)"
manifest "$A" under-policy | "${KSA[@]}" create -f - >/dev/null
claimed() { [ -n "$(sandbox "$1" "$2" '.status.claimRef.name')" ]; }
wait_for "$TIMEOUT" "under-policy with a claim" claimed "$A" under-policy
echo "the same person's claim is created; under-policy: $(sandbox "$A" under-policy '.status.phase')"

say "a second team, and mistakes that stay one team's"
"${K[@]}" create namespace "$B" >/dev/null
team "$B" nobody | "${K[@]}" apply -f - >/dev/null
wait_for "$TIMEOUT" "$B not ready: BundlesUnread" is_ready "$B" "False BundlesUnread"
team "$B" nobody | sed "s#\"$LOCAL_ISSUER\"#\"https://other.example.com\"#" | "${K[@]}" apply -f - >/dev/null
wait_for "$TIMEOUT" "$B not ready: IssuerNotTrusted" is_ready "$B" "False IssuerNotTrusted"
is_ready "$A" "True Ready" || fail "$A is no longer Ready: $(ready "$A")"
person_claims other "$B"
[ "$(decisions "$B" denied)" -ge 1 ] || fail "the person's claim in $B was not denied"
team "$A" "$GROUP" x509pop | "${K[@]}" apply -f - >/dev/null 2>&1 && fail "a pool's attestation was edited in place"
"${K[@]}" get sandboxnamespaces

say "taken away: the group, then the team"
denied_after() { [ "$(decisions "$A" denied)" -gt "$1" ]; }
n=$(decisions "$A" denied)
team "$A" another-group | "${K[@]}" apply -f - >/dev/null
wait_for 10 "the change read" log_has "team in force" "groups=another-group"
person_claims regrouped "$A"
denied_after "$n" || fail "the person claimed in $A without its group"
n=$(decisions "$A" denied)
"${K[@]}" delete sandboxnamespace "$A" >/dev/null
wait_for 10 "the team gone" log_has "team gone" "namespace=$A"
person_claims gone "$A"
denied_after "$n" || fail "the person claimed in $A with no team there"

NOW=$(broker_json)
same() { echo "$1" | jq -c '[.metadata.uid, .status.containerStatuses[0].restartCount]'; }
[ "$(same "$BROKER")" = "$(same "$NOW")" ] || fail "the broker restarted: $(same "$BROKER") then $(same "$NOW")"
say "PASS: ADR-0121 holds: two teams onboarded, changed and removed on one broker pod ($BROKER_POD, no restart)"
