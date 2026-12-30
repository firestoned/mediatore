#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Proves ci-darwin-rerun.sh reruns the darwin job only when it was cancelled for want of a
# runner, the run is the newest of its event and branch, and attempts remain; and leaves it
# alone otherwise. A stub gh answers the API calls and logs any POST. No network.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
cat > "$tmp/gh" <<'STUB'
#!/usr/bin/env bash
# The answers the real `gh api ... --jq` would print, chosen by the endpoint.
args="$*"
case "$args" in
  *"-X POST"*) echo "POST $args" >> "$STUB_LOG" ;;
  *"/attempts/"*"/jobs"*) if [ -n "$STUB_JOB" ]; then echo "$STUB_JOB"; fi ;;
  *"/check-runs/"*"/annotations"*) printf '%s\n' "$STUB_ANNOTATION" ;;
  *"/actions/workflows/77/runs"*) echo "$STUB_NEWEST" ;;
  *"/actions/runs/100"*) echo "$STUB_ATTEMPT $STUB_EVENT main 77" ;;
  *) echo "unexpected gh call: $args" >&2; exit 1 ;;
esac
STUB
chmod +x "$tmp/gh"
export STUB_LOG="$tmp/post.log"
case_() { # case_ <expect rerun: yes|no> ; env set by the caller
  : > "$STUB_LOG"
  PATH="$tmp:$PATH" GH_REPO=o/r ./scripts/ci-darwin-rerun.sh 100 >/dev/null 2>&1 || fail "script failed ($1)"
  if [ "$1" = yes ]; then
    grep -q 'actions/jobs/555/rerun' "$STUB_LOG" || fail "expected a rerun: $2"
  else
    [ ! -s "$STUB_LOG" ] || fail "unexpected rerun: $2"
  fi
}
base() {
  export STUB_ATTEMPT=1 STUB_EVENT=push STUB_JOB="555 cancelled" STUB_NEWEST=100
  export STUB_ANNOTATION='The job was not acquired by Runner of type hosted even after multiple attempts'
}
base; case_ yes "not acquired, newest, attempt 1"
base; STUB_EVENT=release; case_ yes "a release"
base; STUB_ATTEMPT=2; case_ yes "attempt 2 of 3"
base; STUB_ATTEMPT=3; case_ no "attempt 3 of 3"
base; STUB_ANNOTATION='The operation was canceled.'; case_ no "cancelled by a newer run"
base; STUB_ANNOTATION=''; case_ no "no annotation"
base; STUB_JOB="555 success"; case_ no "darwin succeeded"
base; STUB_JOB="555 failure"; case_ no "darwin failed in the build"
base; STUB_JOB=""; case_ no "no darwin job"
base; STUB_NEWEST=101; case_ no "superseded by a newer run"
if PATH="$tmp:$PATH" ./scripts/ci-darwin-rerun.sh 100 >/dev/null 2>&1; then fail "ran without GH_REPO"; fi
if PATH="$tmp:$PATH" GH_REPO=o/r ./scripts/ci-darwin-rerun.sh '1;id' >/dev/null 2>&1; then fail "a non-numeric run id accepted"; fi
echo "ci-darwin-rerun-test: ok"
