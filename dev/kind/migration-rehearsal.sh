#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The rehearsal of ADR-0056 decision 7 (`make kind-rehearse-migration`): a running broker
# moved from banlieue's namespace to its own by the copy path, with a claim bound before
# the move issuing a token after it. Not a tier of `make kind-e2e`: it is run when the
# migration procedure in docs/guides/deploying.md changes, and its output is the
# transcript in docs/guides/testing.md.
#
# It starts from `make kind-broker` (the new shape: the broker and its fixtures in
# mediatore-system), puts the broker back as it stood before the move (the overlay in
# dev/kind/migration, which is step 1 of the procedure: the fail-closed policies and the
# self-check in the old namespace, the parameter naming the old username), runs the first
# half of the Dex tier there, performs steps 2 to 8 with the commands the guide gives,
# and runs the second half of the Dex tier against the broker in its new namespace. Dex,
# glauth and OpenBao stay where `make kind-broker` put them throughout: they stand for an
# issuer and a transit engine outside the broker's namespace.
#
# Between the two halves the store moves too (ADR-0096): the broker arrives in its new
# namespace with its store still at home (dev/kind/store-in-home, store.namespace unset),
# and the store's Secrets, SandboxNodes and PolicyFloors are then copied to mediatore-store
# with the steps docs/guides/deploying.md gives ("Moving the store to its own namespace").
# The claim bound before both moves issues after them.
#
# Since v0.6.4 store.namespace is required and may not be banlieue-system, so the shapes
# this rehearsal starts from (the store at home in banlieue-system, then in mediatore-system
# with store.namespace unset) are refused by this build: the moves are made on v0.6.0 to
# v0.6.3, before the upgrade. Until the rehearsal is reworked or retired it fails at step 1.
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
OLD=banlieue-system
NEW=mediatore-system
STORE=mediatore-store
DEX_STATE=$STATE/migration-claim
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-180}

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fail() { printf '\033[31mFAIL: %s\033[0m\n' "$*" >&2; exit 1; }
plain() { sed "s/$(printf '\033')\[[0-9;]*m//g"; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

broker_log() { "${K[@]}" -n "$1" logs deploy/mediatore 2>/dev/null | plain || true; }
wait_log() { # <namespace> <text>
  local i
  for ((i = 0; i < TIMEOUT; i++)); do broker_log "$1" | grep -qF "$2" && return 0; sleep 1; done
  broker_log "$1" | tail -30 >&2
  fail "'$2' not in the broker log in $1 within ${TIMEOUT}s"
}
no_pods() { [ -z "$("${K[@]}" -n "$1" get pods -l app.kubernetes.io/name=mediatore -o name 2>/dev/null)" ]; }
wait_no_pods() { local i; for ((i = 0; i < TIMEOUT; i++)); do no_pods "$1" && return 0; sleep 1; done; fail "broker pods still in $1"; }
# The OpenBao role of the transit sealer, bound to these namespaces (ADR-0015).
ROOT=$(jq -r .root_token "$STATE/openbao/init.json")
bao_role() { # <comma-separated namespaces>
  "${K[@]}" -n "$NEW" exec deploy/mediatore-openbao -- env BAO_TOKEN="$ROOT" bao write auth/kubernetes/role/mediatore \
    bound_service_account_names=mediatore bound_service_account_namespaces="$1" audience=openbao \
    token_policies=mediatore-transit,mediatore-audiences token_ttl=1h >/dev/null
}
# A namespaced object re-created elsewhere: the same name, labels and data, and none of
# what belongs to the object it was (ADR-0056 decision 7 step 6). The same filter as
# docs/guides/deploying.md gives: change both or neither.
copied() { # <new namespace>: a kubectl JSON list on stdin, the copies on stdout
  jq --arg ns "$1" '.items[] |= (del(.metadata.ownerReferences, .metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"], .status) | .metadata.namespace = $ns)' | jq '.items[]'
}
# The kind config with store.namespace taken out, applied in <namespace>: the broker of
# before ADR-0096, its store at home (the overlays it runs under keep the Roles there).
store_at_home() { # <namespace>
  "${K[@]}" -n "$1" get configmap mediatore-config -o json \
    | jq --arg line "  namespace: $STORE" '.data["mediatore.yaml"] |= (split("\n") | map(select(. != $line)) | join("\n"))' \
    | jq 'del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .metadata.managedFields, .metadata.annotations["kubectl.kubernetes.io/last-applied-configuration"])' \
    | "${K[@]}" apply -f - >/dev/null
  if "${K[@]}" -n "$1" get configmap mediatore-config -o jsonpath='{.data.mediatore\.yaml}' | grep -qx "  namespace: $STORE"; then
    fail "store.namespace is still set in $1's config"
  fi
}
store_log_in() { # <broker namespace> <store namespace>
  broker_log "$1" | grep -F "store: the Kubernetes API" | tail -1 | grep -qF "namespace=\"$2\"" || fail "the broker in $1 keeps its store elsewhere than $2"
}
sha() { "${K[@]}" -n "$1" get secret "$2" -o json | jq -r '.data | to_entries | map(.key + "=" + .value) | join("\n")' | sha256sum | cut -c1-16; }

cleanup() {
  # Back to what `make kind-broker` leaves, whatever happened: nothing of the broker's in $OLD.
  bao_role "$NEW" 2>/dev/null || true
  "${K[@]}" delete namespace "$OLD" --ignore-not-found --wait=false >/dev/null 2>&1 || true
  rm -f "$DEX_STATE"
}
trap cleanup EXIT

# Apply an overlay that moves the broker between namespaces. As the guide says, one apply
# changes both the parameter that names the broker and the ClusterSPIFFEID that selects it,
# and the ClusterSPIFFEID can be judged against the old parameter in the moment before the
# new one is seen (ADR-0075); that one refusal is answered by applying again, in either
# direction. Any other refusal, or this one past the deadline, fails the step.
apply_moving() {
  local dir=$1 step=$2 out try
  for ((try = 1; ; try++)); do
    if out=$("${K[@]}" apply -k "$dir" 2>&1 >/dev/null); then return 0; fi
    if ((try < 15)) && grep -q "ValidatingAdmissionPolicy 'mediatore-clusterspiffeid'" <<<"$out"; then
      echo "  the ClusterSPIFFEID was judged against the old parameter; applying again ($try)"
      sleep 2
      continue
    fi
    fail "$step's apply: $out"
  done
}

say "before: the broker as it stood, in $OLD (step 1: this build and base, the parameter naming the old username)"
"${K[@]}" -n "$NEW" scale deploy/mediatore --replicas=0 >/dev/null
wait_no_pods "$NEW"
"${K[@]}" -n "$NEW" delete lease mediatore-watcher --ignore-not-found >/dev/null
# The new home starts empty of store objects, as a namespace just created is (earlier tiers left theirs).
"${K[@]}" -n "$NEW" delete sandboxnodes,policyfloors --all --ignore-not-found >/dev/null
"${K[@]}" -n "$NEW" delete secrets -l mediatore.io/sandbox-uid --ignore-not-found >/dev/null
# Before ADR-0096 there was no store namespace: the one `make kind-broker` made goes, with its Roles and objects.
"${K[@]}" delete namespace "$STORE" --ignore-not-found --wait=true --timeout=120s >/dev/null
"${K[@]}" get namespace "$OLD" >/dev/null 2>&1 || "${K[@]}" create namespace "$OLD" >/dev/null
# What the operator created there: the STS key and the two CA bundles the kind broker mounts.
"${K[@]}" -n "$NEW" get secret mediatore-sts -o json | jq '{items: [.]}' | copied "$OLD" | "${K[@]}" apply -f - >/dev/null
for cm in mediatore-dex-ca mediatore-openbao-ca; do
  "${K[@]}" -n "$NEW" get configmap "$cm" -o json | jq '{items: [.]}' | copied "$OLD" | "${K[@]}" apply -f - >/dev/null
done
bao_role "$OLD"
apply_moving dev/kind/migration "step 1"
store_at_home "$OLD"
"${K[@]}" -n "$OLD" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$OLD" rollout status deploy/mediatore --timeout=300s >/dev/null
wait_log "$OLD" "claim watcher running"
store_log_in "$OLD" "$OLD"
echo "broker in $OLD: its self-check passed under the parameter broker=$("${K[@]}" -n "$OLD" get configmap mediatore-agentsandbox-subject-policy -o jsonpath='{.data.broker}')"

MEDIATORE_BROKER_NS=$OLD MEDIATORE_DEX_PHASE=until-first-token MEDIATORE_DEX_STATE=$DEX_STATE \
  ./dev/kind/dex-e2e.sh "$KUBECONFIG_PATH" "$TD" "$EK_PEM" "$EK_HASH_FILE"
read -r SANDBOX CLAIM_UID < "$DEX_STATE"
SANDBOX_UID=$("${K[@]}" -n mediatore-e2e-sandbox get agentsandbox "$SANDBOX" -o jsonpath='{.metadata.uid}')
"${K[@]}" -n "$OLD" get secret "mediatore-session-$SANDBOX_UID" >/dev/null || fail "no session Secret for $SANDBOX in $OLD"
# What step 5 exists for, as fixtures (the Dex tier reads no bundle and bans nobody): a
# version floor and a banned node in the old home, each to be found unchanged in the new.
FLOOR=mediatore-e2e-migration.rehearsal
BANNED=$(printf 'ba%062x' 7)
"${K[@]}" apply -f - >/dev/null <<YAML
apiVersion: mediatore.io/v1alpha1
kind: PolicyFloor
metadata: { name: $FLOOR, namespace: $OLD }
spec:
  policyNamespace: mediatore-e2e-migration
  policyName: rehearsal
  uid: 5f0c1e2d-3b4a-4c5d-8e6f-7a8b9c0d1e2f
  version: 7
  issuedAt: "2026-11-27T00:00:00Z"
---
apiVersion: mediatore.io/v1alpha1
kind: SandboxNode
metadata: { name: $BANNED, namespace: $OLD }
spec:
  ekHash: $BANNED
  nodeId: spiffe://$TD/spire/agent/tpm/$BANNED
  dmiUuid: 0b0a0d00-0000-4000-8000-000000000007
  hostname: banned-fixture
  banned: true
  registeredAt: "2026-11-27T00:00:00Z"
YAML
spec_of() { "${K[@]}" -n "$1" get "$2" "$3" -o json | jq -cS .spec; }
echo "in $OLD: $("${K[@]}" -n "$OLD" get secrets -l mediatore.io/sandbox-uid -o name | wc -l | tr -d ' ') store Secret(s), $("${K[@]}" -n "$OLD" get sandboxnodes -o name | wc -l | tr -d ' ') SandboxNode(s), $("${K[@]}" -n "$OLD" get policyfloors -o name | wc -l | tr -d ' ') PolicyFloor(s)"

say "step 2: the namespace, and what the operator created, copied (the same STS key, so the kid and the JWKS do not change)"
"${K[@]}" apply -f deploy/base/namespace.yaml >/dev/null
"${K[@]}" -n "$OLD" get secret mediatore-sts -o json | jq '{items: [.]}' | copied "$NEW" | "${K[@]}" apply -f - >/dev/null
[ "$(sha "$OLD" mediatore-sts)" = "$(sha "$NEW" mediatore-sts)" ] || fail "the STS key in $NEW is not the one in $OLD"
echo "mediatore-sts in $NEW is the key in $OLD (digest of the data compared, never printed)"

say "step 3: the bindings outside the repository name the new subject beside the old one"
bao_role "$OLD,$NEW"
echo "OpenBao role mediatore: bound_service_account_namespaces=$OLD,$NEW (banlieue's brokers list and a policy namespace's RoleBinding take the same second line; neither exists in this cluster)"

say "step 4: the old broker scaled to zero (the one outage starts)"
"${K[@]}" -n "$OLD" scale deploy/mediatore --replicas=0 >/dev/null
wait_no_pods "$OLD"
echo "no broker pod in $OLD; the Lease there has no holder to renew it"

say "step 5: every PolicyFloor and every banned SandboxNode"
"${K[@]}" -n "$OLD" get policyfloors -o json | copied "$NEW" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$OLD" get sandboxnodes -o json | jq '.items |= map(select(.spec.banned == true))' | copied "$NEW" | "${K[@]}" apply -f - | sed 's/^/  /'
[ "$(spec_of "$NEW" policyfloor "$FLOOR")" = "$(spec_of "$OLD" policyfloor "$FLOOR")" ] || fail "the floor $FLOOR did not arrive in $NEW as it was in $OLD"
[ "$(spec_of "$NEW" sandboxnode "$BANNED" | jq .banned)" = "true" ] || fail "the banned node did not arrive in $NEW banned"
"${K[@]}" -n "$NEW" get sandboxnodes -o json | jq -e '[.items[] | select(.spec.banned != true)] | length == 0' >/dev/null || fail "step 5 copied a node that is not banned"
echo "in $NEW as in $OLD: floor $FLOOR at version $(spec_of "$NEW" policyfloor "$FLOOR" | jq .version), node ${BANNED:0:12}... banned; no unbanned node copied yet"

say "step 6 (claims not drained): the store's Secrets and the bound SandboxNodes, with no ownerReferences, uid or resourceVersion"
"${K[@]}" -n "$OLD" get secrets -l mediatore.io/sandbox-uid -o json | copied "$NEW" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$OLD" get secrets -l mediatore.io/logs -o json | copied "$NEW" | "${K[@]}" apply -f - 2>/dev/null | sed 's/^/  /' || true
"${K[@]}" -n "$OLD" get sandboxnodes -o json | copied "$NEW" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$NEW" get secret "mediatore-session-$SANDBOX_UID" -o json | jq -e '(.metadata.ownerReferences // []) == []' >/dev/null || fail "the copied session Secret carries an owner reference"
echo "the copied session of $SANDBOX carries no owner reference"

say "step 7: the base in $NEW, the parameter naming the new username (the store still at home: dev/kind/store-in-home)"
apply_moving dev/kind/store-in-home "step 7"
store_at_home "$NEW"
"${K[@]}" -n "$NEW" scale deploy/mediatore --replicas=1 >/dev/null
"${K[@]}" -n "$NEW" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$NEW" rollout status deploy/mediatore --timeout=300s >/dev/null
wait_log "$NEW" "claim watcher running"
store_log_in "$NEW" "$NEW"
broker_log "$NEW" | grep -F "store: the Kubernetes API" | tail -1
broker_log "$NEW" | grep -qF "The next release refuses to start in this shape (ADR-0096)" || fail "no ADR-0096 warning from the broker whose store shares its home with the STS key"
echo "warned at start: the store shares $NEW with a mounted Secret (ADR-0096)"
echo "parameter broker=$("${K[@]}" -n "$NEW" get configmap mediatore-agentsandbox-subject-policy -o jsonpath='{.data.broker}'); ClusterRoleBinding subject namespace=$("${K[@]}" get clusterrolebinding mediatore -o jsonpath='{.subjects[0].namespace}'); ClusterSPIFFEID selects $("${K[@]}" get clusterspiffeid mediatore -o jsonpath='{.spec.namespaceSelector.matchLabels.kubernetes\.io/metadata\.name}')"

say "store step 1: the store's namespace (ADR-0096; docs/guides/deploying.md, Moving the store to its own namespace)"
"${K[@]}" apply -f deploy/base/store-namespace.yaml >/dev/null
"${K[@]}" get namespace "$STORE" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' | grep -qx restricted || fail "$STORE is not restricted"

say "store step 2: the broker scaled to zero"
"${K[@]}" -n "$NEW" scale deploy/mediatore --replicas=0 >/dev/null
wait_no_pods "$NEW"

say "store step 3: the store's Secrets, SandboxNodes and PolicyFloors copied to $STORE, with no ownerReferences, uid or resourceVersion"
"${K[@]}" -n "$NEW" get secrets -l mediatore.io/sandbox-uid -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$NEW" get secrets -l mediatore.io/logs -o json | copied "$STORE" | "${K[@]}" apply -f - 2>/dev/null | sed 's/^/  /' || true
"${K[@]}" -n "$NEW" get sandboxnodes -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$NEW" get policyfloors -o json | copied "$STORE" | "${K[@]}" apply -f - | sed 's/^/  /'
"${K[@]}" -n "$STORE" get secret "mediatore-session-$SANDBOX_UID" -o json | jq -e '(.metadata.ownerReferences // []) == []' >/dev/null || fail "the session Secret copied to $STORE carries an owner reference"
[ "$(spec_of "$STORE" policyfloor "$FLOOR")" = "$(spec_of "$NEW" policyfloor "$FLOOR")" ] || fail "the floor $FLOOR did not arrive in $STORE as it was in $NEW"
[ "$(spec_of "$STORE" sandboxnode "$BANNED" | jq .banned)" = "true" ] || fail "the banned node did not arrive in $STORE banned"
echo "in $STORE: the session of $SANDBOX (no owner reference), floor $FLOOR, node ${BANNED:0:12}... banned"

say "store step 4: the base as shipped (store.namespace: $STORE, the store's Roles there), the Roles at home removed, the broker started"
apply_moving dev/kind/broker "store step 4"
"${K[@]}" -n "$NEW" delete rolebinding/mediatore-sessions rolebinding/mediatore-store role/mediatore-sessions role/mediatore-store --ignore-not-found >/dev/null
[ "$("${K[@]}" auth can-i get secret/mediatore-sts -n "$NEW" --as="system:serviceaccount:$NEW:mediatore")" = no ] || fail "the broker can still read the STS key through the API"
"${K[@]}" -n "$NEW" scale deploy/mediatore --replicas=1 >/dev/null
"${K[@]}" -n "$NEW" rollout restart deploy/mediatore >/dev/null
"${K[@]}" -n "$NEW" rollout status deploy/mediatore --timeout=300s >/dev/null
wait_log "$NEW" "claim watcher running"
store_log_in "$NEW" "$STORE"
broker_log "$NEW" | grep -F "store: the Kubernetes API" | tail -1
echo "the broker in $NEW keeps its store in $STORE and reads no Secret in $NEW through the API"

say "step 8: verify (the claim bound before both moves issues after them, then a new login and claim), then clean $OLD and the store's copies left in $NEW"
MEDIATORE_BROKER_NS=$NEW MEDIATORE_DEX_PHASE=from-second-token MEDIATORE_DEX_STATE=$DEX_STATE \
  ./dev/kind/dex-e2e.sh "$KUBECONFIG_PATH" "$TD" "$EK_PEM" "$EK_HASH_FILE"
"${K[@]}" -n "$OLD" delete deployment/mediatore service/mediatore service/mediatore-sandbox configmap/mediatore-config \
  rolebinding/mediatore-sessions rolebinding/mediatore-store rolebinding/mediatore-watcher-lease rolebinding/mediatore-admission-params \
  role/mediatore-sessions role/mediatore-store role/mediatore-watcher-lease role/mediatore-admission-params \
  serviceaccount/mediatore lease/mediatore-watcher configmap/mediatore-agentsandbox-subject-policy --ignore-not-found >/dev/null
"${K[@]}" -n "$OLD" delete secrets -l mediatore.io/sandbox-uid --ignore-not-found >/dev/null
"${K[@]}" -n "$OLD" delete secrets -l mediatore.io/logs --ignore-not-found >/dev/null
"${K[@]}" -n "$OLD" delete sandboxnodes,policyfloors --all --ignore-not-found >/dev/null
"${K[@]}" -n "$OLD" delete secret mediatore-sts --ignore-not-found >/dev/null
bao_role "$NEW"
# ADR-0096's last step: the store's copies left at home.
"${K[@]}" -n "$NEW" delete secrets -l mediatore.io/sandbox-uid --ignore-not-found >/dev/null
"${K[@]}" -n "$NEW" delete secrets -l mediatore.io/logs --ignore-not-found >/dev/null
"${K[@]}" -n "$NEW" delete sandboxnodes,policyfloors --all --ignore-not-found >/dev/null
"${K[@]}" -n "$STORE" delete policyfloor "$FLOOR" --ignore-not-found >/dev/null
"${K[@]}" -n "$STORE" delete sandboxnode "$BANNED" --ignore-not-found >/dev/null
left=$("${K[@]}" -n "$OLD" get secrets,serviceaccounts,roles,rolebindings,leases,sandboxnodes,policyfloors -o name 2>/dev/null | grep -c mediatore || true)
[ "$left" -eq 0 ] || fail "$left object(s) of the broker's left in $OLD"
echo "nothing of the broker's left in $OLD; the OpenBao role is bound to $NEW alone"
left=$("${K[@]}" -n "$NEW" get secrets -l mediatore.io/sandbox-uid -o name 2>/dev/null | wc -l | tr -d ' ')
[ "$left" -eq 0 ] || fail "$left store Secret(s) left in $NEW"
[ -z "$("${K[@]}" -n "$NEW" get sandboxnodes,policyfloors -o name 2>/dev/null)" ] || fail "store objects left in $NEW"
echo "no store object left in $NEW"

say "PASS: ADR-0056 decision 7 and ADR-0096 by the copy path: claim $CLAIM_UID bound with the broker in $OLD, its token issued by the broker in $NEW with its store in $STORE"
