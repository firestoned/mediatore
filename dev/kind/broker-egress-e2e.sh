#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# deploy/components/broker-egress against a CNI that enforces NetworkPolicy (kind's
# kindnet), run by `make kind-broker` once the broker is rolled out with the component and
# kind's values (dev/kind/broker/broker-egress.yaml):
#
#   broker-egress-e2e.sh <kubeconfig> <e2e image>
#
# An ephemeral container in a running broker pod shares that pod's network, so the
# policies that select the broker select it: from there, `gateway-probe reach` connects to
# each destination the broker uses (by name, so DNS is checked with them) and to two it
# must not reach, a Service in the same namespace and an unlisted port of an admitted pod.
# The tiers that follow prove the broker itself still does its work under the policies.
set -euo pipefail

KUBECONFIG_PATH=${1:?kubeconfig}
IMAGE=${2:?e2e image}
K=(kubectl --kubeconfig "$KUBECONFIG_PATH")
NS=mediatore-system
TIMEOUT=${MEDIATORE_KIND_TIMEOUT:-120}

for name in mediatore-egress mediatore-egress-dns mediatore-egress-apiserver mediatore-egress-issuers mediatore-egress-openbao; do
  "${K[@]}" -n "$NS" get networkpolicy "$name" >/dev/null
done

# A broker pod that is running and not on its way out after the rollout.
POD=$("${K[@]}" -n "$NS" get pods -l app.kubernetes.io/name=mediatore -o json \
  | jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")][0].metadata.name // empty')
[ -n "$POD" ] || { echo "broker-egress: no running broker pod in $NS" >&2; exit 1; }
PROBE=egress-probe-$(date +%s)

"${K[@]}" -n "$NS" debug "pod/$POD" --container="$PROBE" --image="$IMAGE" \
  --image-pull-policy=Never --profile=restricted -- \
  gateway-probe reach \
    --check "mediatore-dex.$NS.svc:5556=open" \
    --check "mediatore-openbao.$NS.svc:8200=open" \
    --check "kubernetes.default.svc:443=open" \
    --check "mediatore-glauth.$NS.svc:3893=closed" \
    --check "mediatore-dex.$NS.svc:5558=closed" >/dev/null

exit_code=
for _ in $(seq "$TIMEOUT"); do
  exit_code=$("${K[@]}" -n "$NS" get pod "$POD" -o json \
    | jq -r --arg c "$PROBE" '.status.ephemeralContainerStatuses[]? | select(.name == $c) | .state.terminated.exitCode // empty')
  [ -n "$exit_code" ] && break
  sleep 1
done
"${K[@]}" -n "$NS" logs "pod/$POD" -c "$PROBE" | sed 's/^/  /'
[ -n "$exit_code" ] || { echo "broker-egress: the probe did not finish in ${TIMEOUT}s" >&2; exit 1; }
[ "$exit_code" = 0 ] || { echo "broker-egress: a reach check did not end as expected" >&2; exit 1; }
echo "✓ the broker's pod reaches DNS, the API server, Dex and OpenBao, and nothing else it was probed for"
