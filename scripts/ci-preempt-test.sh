#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Proves ci-preempt.sh, on a release, cancels main's push runs except the documentation one
# (nothing else deploys the site), and on a merge cancels the merged PR's runs, its
# documentation one included (a pull request deploys nothing). A stub gh runs the script's
# own --jq filters over canned answers and logs any POST. Needs jq; no network.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
cat > "$tmp/gh" <<'STUB'
#!/usr/bin/env bash
args="$*"
case "$args" in *"-X POST"*) echo "$args" >> "$STUB_LOG"; exit 0 ;; esac
filter=.
while [ $# -gt 0 ]; do if [ "$1" = --jq ]; then filter=$2; fi; shift; done
run() { printf '{"id":%s,"name":"%s","path":"%s","head_branch":"%s"}' "$@"; }
case "$args" in
  *"/commits/abc/pulls"*) json='[{"head":{"ref":"fix/x"}}]' ;;
  *"/commits/"*"/pulls"*) json='[]' ;;
  *"event=push&branch=main&status=in_progress"*)
    json="{\"workflow_runs\":[$(run 1 Build .github/workflows/build.yaml main),$(run 2 Documentation .github/workflows/docs.yaml main)]}" ;;
  *"event=push&branch=main&status=queued"*)
    json="{\"workflow_runs\":[$(run 3 E2E .github/workflows/e2e.yaml main),$(run 4 "Docs, renamed" .github/workflows/docs.yaml@refs/heads/main main)]}" ;;
  *"event=pull_request&branch=fix%2Fx&status=queued"*)
    json="{\"workflow_runs\":[$(run 5 Build .github/workflows/build.yaml fix/x),$(run 6 Documentation .github/workflows/docs.yaml fix/x)]}" ;;
  *"/actions/runs?"*) json='{"workflow_runs":[]}' ;;
  *) echo "unexpected gh call: $args" >&2; exit 1 ;;
esac
printf '%s' "$json" | jq -r "$filter"
STUB
chmod +x "$tmp/gh"
export STUB_LOG="$tmp/post.log"
want() { # want <event> <sha> <the run ids cancelled, sorted> <what>
  : > "$STUB_LOG"
  PATH="$tmp:$PATH" GH_REPO=o/r GITHUB_SHA=$2 ./scripts/ci-preempt.sh "$1" > "$tmp/out" 2>&1 || fail "$4: script failed: $(cat "$tmp/out")"
  local got; got=$(sed -n 's|.*/actions/runs/\([0-9]*\)/cancel.*|\1|p' "$STUB_LOG" | sort -n | paste -sd' ' -)
  [ "$got" = "$3" ] || fail "$4: cancelled '$got', want '$3'"
}
want release abc "1 3" "a release leaves the documentation run, by its file and not its name"
want push abc "5 6" "a merge cancels the runs of its PR, documentation included"
want push def "" "a push that merged no PR cancels nothing"
if PATH="$tmp:$PATH" GH_REPO=o/r ./scripts/ci-preempt.sh schedule >/dev/null 2>&1; then fail "an unknown event accepted"; fi
if PATH="$tmp:$PATH" GH_REPO='' ./scripts/ci-preempt.sh release >/dev/null 2>&1; then fail "ran without GH_REPO"; fi
[ -f .github/workflows/docs.yaml ] || fail "docs.yaml is gone or renamed: ci-preempt.sh names it"
echo "ci-preempt-test: ok"
