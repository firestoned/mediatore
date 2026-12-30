#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Rerun a Build run's darwin job when GitHub never found it a runner (`make ci-darwin-rerun`).
# Hosted macOS arm64 runners are scarce: a job that waits about 15 minutes is cancelled with
# the annotation "The job was not acquired by Runner of type hosted even after multiple
# attempts". On a release that blocks the release assets, which need the darwin binary.
#
# The job, and the jobs that need it, are rerun only when all of these hold:
#   - the darwin job was cancelled with that annotation (a run cancelled because a newer one
#     superseded it carries none, and is left alone);
#   - the run is still the newest Build run of its event and branch: rerunning an older one
#     would join the concurrency group and cancel the newer run;
#   - the run has had fewer than CI_DARWIN_RERUN_MAX attempts (default 3).
#
# Needs gh with a token that may write actions (GH_TOKEN; in CI the GITHUB_TOKEN of a job
# with `actions: write`) and GH_REPO (owner/name). Runs identically from a shell:
#
#   GH_REPO=firestoned/mediatore make ci-darwin-rerun CI_DARWIN_RUN_ID=<run id>
set -euo pipefail

run_id=${1:?usage: ci-darwin-rerun.sh <run id>}
case "$run_id" in
  ''|*[!0-9]*) echo "ci-darwin-rerun: '$run_id' is not a run id" >&2; exit 2 ;;
esac
repo=${GH_REPO:?GH_REPO (owner/name) is not set}
max=${CI_DARWIN_RERUN_MAX:-3}
job_name='🍎 CLI (darwin/arm64)'
not_acquired='was not acquired by Runner'

read -r attempt event branch workflow_id < <(gh api "repos/$repo/actions/runs/$run_id" \
  --jq '"\(.run_attempt) \(.event) \(.head_branch | @uri) \(.workflow_id)"')

job=$(gh api --paginate "repos/$repo/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100" \
  --jq ".jobs[] | select(.name == \"$job_name\") | \"\(.id) \(.conclusion)\"")
if [ -z "$job" ]; then
  echo "ci-darwin-rerun: run $run_id has no darwin job, nothing to do"
  exit 0
fi
read -r job_id conclusion <<< "$job"
if [ "$conclusion" != cancelled ]; then
  echo "ci-darwin-rerun: the darwin job of run $run_id ended $conclusion, nothing to do"
  exit 0
fi
if ! gh api "repos/$repo/check-runs/$job_id/annotations" --jq '.[].message' | grep -q "$not_acquired"; then
  echo "ci-darwin-rerun: the darwin job of run $run_id was cancelled, not for want of a runner; left alone"
  exit 0
fi
if [ "$attempt" -ge "$max" ]; then
  echo "ci-darwin-rerun: run $run_id is at attempt $attempt of $max, not rerun again" >&2
  exit 0
fi
newest=$(gh api "repos/$repo/actions/workflows/$workflow_id/runs?event=$event&branch=$branch&per_page=1" \
  --jq '.workflow_runs[0].id')
if [ "$newest" != "$run_id" ]; then
  echo "ci-darwin-rerun: run $run_id is superseded by run $newest, not rerun"
  exit 0
fi
echo "ci-darwin-rerun: rerunning the darwin job $job_id of run $run_id (attempt $attempt, $event)"
gh api -X POST "repos/$repo/actions/jobs/$job_id/rerun" >/dev/null
