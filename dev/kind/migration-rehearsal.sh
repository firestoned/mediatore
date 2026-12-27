#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The rehearsal of ADR-0096's store move (`make kind-rehearse-migration`): a running broker
# whose store is at home, in mediatore-system, has the store moved to mediatore-store by the
# copy path, with a claim bound before the move issuing a token after it. Not a tier of
# `make kind-e2e`: it is run when "Moving the store to its own namespace" in
# docs/guides/deploying.md changes, and its output is the transcript in docs/guides/testing.md.
#
# It starts from `make kind-broker` and puts the broker in the shape of an install that keeps
# its store at home: dev/kind/store-in-home (the store's Roles in mediatore-system, no
# mediatore-store Namespace) with `store.namespace: mediatore-system` set explicitly, which
# v0.6.4 accepts with a warning at start. It runs the first half of the Dex tier there, makes
# a PolicyFloor, a banned SandboxNode and a SubjectBlock as fixtures (the Dex tier reads no
# bundle, bans nobody and blocks nobody), performs the guide's five steps with the commands
# the guide gives, runs the second half of the Dex tier against the broker with its store
# moved, checks that the fixtures arrived unchanged, and removes them. Dex, glauth and OpenBao
# stay where `make kind-broker` put them.
#
# Until v0.6.4 the rehearsal first moved the broker itself from banlieue-system to
# mediatore-system (ADR-0056 decision 7) with the store at home in banlieue-system. v0.6.4
# refuses that shape, and that move was rehearsed and released long before, so that half was
# retired; its last version is this file in the git history before v0.6.4.
#
#   migration-rehearsal.sh <admin kubeconfig> <trust domain> <ek pem> <ek hash file> <state dir>
set -euo pipefail
cd "$(dirname "$0")/../.."

KUBECONFIG_PATH=${1:?kubeconfig}
TD=${2:?trust domain}
EK_PEM=${3:?ek pem}
EK_HASH_FILE=${4:?ek hash file}
STATE=${5:?state dir}
K=(kubectl --kubeconfig "$KUBECONFIG_PATH")
BROKER=mediatore-system
STORE=mediatore-store
DEX_STATE=$STATE/migration-claim
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-180}

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }
plain() { sed "s/$(printf '\033')\[[0-9;]*m//g"; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

broker_log() { "${K[@]}" -n "$BROKER" logs deploy/mediatore 2>/dev/null | plain || true; }
wait_log() { # <text>
  local i
  for ((i = 0; i < TIMEOUT; i++)); do broker_log | grep -qF "$1" && return 0; sleep 1; done
  broker_log | tail -30 >&2
  fail "'$1' not in the broker log within ${TIMEOUT}s"
}
no_pods() { [ -z "$("${K[@]}" -n "$BROKER" get pods -l app.kubernetes.io/name=mediatore -o name 2>/dev/null)" ]; }
wait_no_pods() { local i; for ((i = 0; i < TIMEOUT; i++)); do no_pods && return 0; sleep 1; done; fail "broker pods still in $BROKER"; }
# A namespaced object re-created elsewhere: the same name, labels and data, and none of what
# belongs to the object it was. The same filter as docs/guides/deploying.md gives: change
# both or neither.
copied() { # <new namespace>: a kubectl JSON list on stdin, the copies on stdout
  jq --arg ns "$1" '.items[] |= (del(.metadata.ownerReferences, .metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"], .status) | .metadata.namespace = $ns)' | jq '.items[]'
}
# The kind config with store.namespace naming the home, applied: an install that keeps its
# store at home on v0.6.4 (the key is required, so it names the home rather than going).
store_at_home() {
  "${K[@]}" -n "$BROKER" get configmap mediatore-config -o json \
    | jq --arg from "  namespace: $STORE" --arg to "  namespace: $BROKER" \
        '.data["mediatore.yaml"] |= (split("\n") | map(if . == $from then $to else . end) | join("\n"))' \
    | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])' \
    | "${K[@]}" apply -f - >/dev/null
  "${K[@]}" -n "$BROKER" get configmap mediatore-config -o jsonpath='{.data.mediatore\.yaml}' | grep -qx "  namespace: $BROKER" \
    || fail "store.namespace is not $BROKER in the broker's config"
}
store_log_in() { # <store namespace>
  broker_log | grep -F "store: the Kubernetes API" | tail -1 | grep -qF "namespace=\"$1\"" || fail "the broker keeps its store elsewhere than $1"
}
spec_of() { "${K[@]}" -n "$1" get "$2" "$3" -o json | jq -cS .spec; }
count() { "${K[@]}" -n "$1" get "$2" -o name "${@:3}" 2>/dev/null | wc -l | tr -d ' '; }
# The guide's step 2 waits on the pods' deletion; a kubectl that finds no pod left to wait on
# answers an error, which the check after it settles.
guide_wait_for_zero() {
  "${K[@]}" -n "$BROKER" wait --for=delete pod -l app.kubernetes.io/name=mediatore --timeout=120s >/dev/null 2>&1 || true
  no_pods || fail "broker pods still in $BROKER after the guide's wait"
}

cleanup() { rm -f "$DEX_STATE"; }
trap cleanup EXIT

say "before: an install that keeps its store at home (dev/kind/store-in-home, store.namespace: $BROKER)"
"${K[@]}" -n "$BROKER" scale deploy/mediatore --replicas=0 >/dev/null
wait_no_pods
"${K[@]}" -n "$BROKER" delete lease mediatore-watcher --ignore-not-found >/dev/null
# No store namespace in that shape: the one `make kind-broker` made goes, with its Roles and
# what earlier tiers left in it; the home starts empty of store objects too.
"${K[@]}" delete namespace "$STORE" --ignore-not-found --wait=true --timeout=120s >/dev/null
"${K[@]}" -n "$BROKER" delete sandboxnodes,policyfloors,subjectblocks --all --ignore-not-found >/dev/null
"${K[@]}" -n "$BROKER" delete secrets -l mediatore.io/sandbox-uid --ignore-not-found >/dev/null
"${K[@]}" -n "$BROKER" delete secrets -l mediatore.io/logs --ignore-not-found >/dev/null
"${K[@]}" apply -k dev/kind/store-in-home >/dev/null
store_at_home
"${K[@]}" -n "$BROKER" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$BROKER" rollout status deploy/mediatore --timeout=300s >/dev/null
wait_log "claim watcher running"
store_log_in "$BROKER"
broker_log | grep -F "store: the Kubernetes API" | tail -1
broker_log | grep -qF "The next release refuses to start in this shape (ADR-0096)" || fail "no ADR-0096 warning from the broker whose store shares its home with the STS key"
[ "$("${K[@]}" auth can-i get secret/mediatore-sts -n "$BROKER" --as="system:serviceaccount:$BROKER:mediatore")" = yes ] \
  || fail "the store's Role is not at home: this is not the shape the move starts from"
echo "warned at start: the store shares $BROKER with a mounted Secret, and the broker can read secret/mediatore-sts through the API (ADR-0096)"

MEDIATORE_BROKER_NS=$BROKER MEDIATORE_DEX_PHASE=until-first-token MEDIATORE_DEX_STATE=$DEX_STATE \
  ./dev/kind/dex-e2e.sh "$KUBECONFIG_PATH" "$TD" "$EK_PEM" "$EK_HASH_FILE"
read -r SANDBOX CLAIM_UID < "$DEX_STATE"
SANDBOX_UID=$("${K[@]}" -n mediatore-e2e-sandbox get agentsandbox "$SANDBOX" -o jsonpath='{.metadata.uid}')
"${K[@]}" -n "$BROKER" get secret "mediatore-session-$SANDBOX_UID" >/dev/null || fail "no session Secret for $SANDBOX in $BROKER"

# What step 3 carries beside the sessions, as fixtures: a version floor, a banned node and a
# block on a subject nobody in the Dex tier logs in as, each to be found unchanged in the
# store's namespace. The block's name is the one the broker reads it by (ADR-0099 decision 4).
FLOOR=mediatore-e2e-migration.rehearsal
BANNED=$(printf 'ba%062x' 7)
BLOCK_ISSUER=https://issuer.example.com
BLOCK_SUBJECT=rehearsal-blocked
BLOCK=sb-$(printf '%s\0%s' "$BLOCK_ISSUER" "$BLOCK_SUBJECT" | sha256sum | cut -c1-40)
"${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: mediatore.io/v1alpha1
kind: PolicyFloor
metadata: { name: $FLOOR, namespace: $BROKER }
spec:
  policyNamespace: mediatore-e2e-migration
  policyName: rehearsal
  uid: 5f0c1e2d-3b4a-4c5d-8e6f-7a8b9c0d1e2f
  version: 7
  issuedAt: "2026-11-27T00:00:00Z"
---
apiVersion: mediatore.io/v1alpha1
kind: SandboxNode
metadata: { name: $BANNED, namespace: $BROKER }
spec:
  ekHash: $BANNED
  nodeId: spiffe://$TD/spire/agent/tpm/$BANNED
  dmiUuid: 0b0a0d00-0000-4000-8000-000000000007
  hostname: banned-fixture
  banned: true
  registeredAt: "2026-11-27T00:00:00Z"
---
apiVersion: mediatore.io/v1alpha1
kind: SubjectBlock
metadata: { name: $BLOCK, namespace: $BROKER }
spec:
  issuer: $BLOCK_ISSUER
  subject: $BLOCK_SUBJECT
  blockedAt: "2026-12-26T00:00:00Z"
  expiresAt: "2099-01-01T00:00:00Z"
  reason: the store move rehearsal
YAML
FLOOR_SPEC=$(spec_of "$BROKER" policyfloor "$FLOOR")
BANNED_SPEC=$(spec_of "$BROKER" sandboxnode "$BANNED")
BLOCK_SPEC=$(spec_of "$BROKER" subjectblock "$BLOCK")
echo "in $BROKER: $(count "$BROKER" secrets -l mediatore.io/sandbox-uid) store Secret(s), $(count "$BROKER" sandboxnodes) SandboxNode(s), $(count "$BROKER" policyfloors) PolicyFloor(s), $(count "$BROKER" subjectblocks) SubjectBlock(s)"

say "store step 1: the store's namespace (docs/guides/deploying.md, Moving the store to its own namespace)"
"${K[@]}" apply -f deploy/base/store-namespace.yaml
"${K[@]}" get namespace "$STORE" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' | grep -qx restricted || fail "$STORE is not restricted"

say "store step 2: the broker scaled to zero (the one outage starts)"
"${K[@]}" -n "$BROKER" scale deploy/mediatore --replicas=0
guide_wait_for_zero
echo "no broker pod in $BROKER"

say "store step 3: the store's Secrets, SandboxNodes, PolicyFloors and SubjectBlocks copied to $STORE, with no ownerReferences, uid or resourceVersion"
"${K[@]}" -n "$BROKER" get secrets -l mediatore.io/sandbox-uid -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$BROKER" get secrets -l mediatore.io/logs -o json | copied "$STORE" | "${K[@]}" apply -f - 2>/dev/null | sed 's/^/  /' || true
"${K[@]}" -n "$BROKER" get sandboxnodes -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$BROKER" get policyfloors -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$BROKER" get subjectblocks -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$STORE" get secret "mediatore-session-$SANDBOX_UID" -o json | jq -e '(.metadata.ownerReferences // []) == []' >/dev/null || fail "the session Secret copied to $STORE carries an owner reference"
[ "$(spec_of "$STORE" policyfloor "$FLOOR")" = "$FLOOR_SPEC" ] || fail "the floor $FLOOR did not arrive in $STORE as it was in $BROKER"
[ "$(spec_of "$STORE" sandboxnode "$BANNED")" = "$BANNED_SPEC" ] || fail "the banned node did not arrive in $STORE as it was in $BROKER"
[ "$(spec_of "$STORE" subjectblock "$BLOCK")" = "$BLOCK_SPEC" ] || fail "the block $BLOCK did not arrive in $STORE as it was in $BROKER"
echo "in $STORE: the session of $SANDBOX (no owner reference), floor $FLOOR, node ${BANNED:0:12}... banned, block ${BLOCK:0:15}..."

say "store step 4: the Roles at home removed (the broker at zero), then the base as shipped applied (store.namespace: $STORE, the store's Roles there) and the broker started"
"${K[@]}" -n "$BROKER" delete rolebinding/mediatore-sessions rolebinding/mediatore-store \
  role/mediatore-sessions role/mediatore-store
[ "$("${K[@]}" auth can-i get secret/mediatore-sts -n "$BROKER" --as="system:serviceaccount:$BROKER:mediatore")" = no ] || fail "the broker can still read the STS key through the API"
echo "auth can-i get secret/mediatore-sts -n $BROKER as the broker: no"
"${K[@]}" apply -k dev/kind/broker >/dev/null
"${K[@]}" -n "$BROKER" scale deploy/mediatore --replicas=1
"${K[@]}" -n "$BROKER" rollout status deploy/mediatore --timeout=300s
wait_log "claim watcher running"
store_log_in "$STORE"
broker_log | grep -E 'store:|claim watcher running' | tail -2
if broker_log | grep -qF "The next release refuses to start in this shape (ADR-0096)"; then
  fail "the broker still warns that its store shares its home with the keys"
fi
[ "$("${K[@]}" auth can-i get secret/mediatore-sts -n "$BROKER" --as="system:serviceaccount:$BROKER:mediatore")" = no ] || fail "the overlay's apply put a Secret grant back at home"
echo "the broker keeps its store in $STORE, warns no more, and reads no Secret in $BROKER through the API"

say "store step 5: verify (the claim bound before the move issues after it, then the tier's revocations and a new login and claim), then delete the copies left at home"
MEDIATORE_BROKER_NS=$BROKER MEDIATORE_DEX_PHASE=from-second-token MEDIATORE_DEX_STATE=$DEX_STATE \
  ./dev/kind/dex-e2e.sh "$KUBECONFIG_PATH" "$TD" "$EK_PEM" "$EK_HASH_FILE"
[ "$(spec_of "$STORE" policyfloor "$FLOOR")" = "$FLOOR_SPEC" ] || fail "the floor $FLOOR changed in $STORE"
[ "$(spec_of "$STORE" sandboxnode "$BANNED")" = "$BANNED_SPEC" ] || fail "the banned node changed in $STORE"
[ "$(spec_of "$STORE" subjectblock "$BLOCK")" = "$BLOCK_SPEC" ] || fail "the block $BLOCK changed in $STORE"
echo "after the second half, in $STORE as made in $BROKER: floor $FLOOR at version $(jq .version <<<"$FLOOR_SPEC"), node ${BANNED:0:12}... banned, block ${BLOCK:0:15}... until $(jq -r .expiresAt <<<"$BLOCK_SPEC")"
"${K[@]}" -n "$BROKER" delete secrets -l mediatore.io/sandbox-uid
"${K[@]}" -n "$BROKER" delete secrets -l mediatore.io/logs
"${K[@]}" -n "$BROKER" delete sandboxnodes,policyfloors,subjectblocks --all
[ "$(count "$BROKER" secrets -l mediatore.io/sandbox-uid)" -eq 0 ] || fail "store Secret(s) left in $BROKER"
[ -z "$("${K[@]}" -n "$BROKER" get sandboxnodes,policyfloors,subjectblocks -o name 2>/dev/null)" ] || fail "store objects left in $BROKER"
echo "no store object left in $BROKER; the keys stay there, mounted, out of every Role the broker holds"

# The fixtures go; the cluster is left as `make kind-broker` leaves it.
"${K[@]}" -n "$STORE" delete policyfloor "$FLOOR" --ignore-not-found >/dev/null
"${K[@]}" -n "$STORE" delete sandboxnode "$BANNED" --ignore-not-found >/dev/null
"${K[@]}" -n "$STORE" delete subjectblock "$BLOCK" --ignore-not-found >/dev/null

say "PASS: ADR-0096 by the copy path: claim $CLAIM_UID bound with the store in $BROKER, its token issued with the store in $STORE; floor, ban and block carried unchanged"
