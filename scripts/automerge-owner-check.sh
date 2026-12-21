#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a Dependabot auto-merge workflow that takes a held major's sign-off from anyone but
# the repository owner (`make automerge-owner-check`). Anyone with a GitHub account can submit
# an approving review on a public repository; the workflow counts one only when GitHub gives
# its author the OWNER association, in both places that decide it: the metadata job's `if:`
# and the Classify step's case statement. Outside comments, no other association may appear.
#
# Usage: automerge-owner-check.sh [--root DIR]   (default: the repository holding this script)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" = "--root" ]; then root=$2; fi
wf="$root/.github/workflows/dependabot-auto-merge.yaml"

fail() { echo "automerge-owner-check: $*" >&2; exit 1; }

[ -f "$wf" ] || { echo "automerge-owner-check: no Dependabot auto-merge workflow, nothing to check"; exit 0; }

code=$(grep -v '^[[:space:]]*#' "$wf")
others='MEMBER|COLLABORATOR|CONTRIBUTOR|FIRST_TIME_CONTRIBUTOR|FIRST_TIMER|MANNEQUIN|NONE'
if hits=$(grep -nE "\\b(${others})\\b" <<<"$code"); then
    fail "an association other than OWNER is accepted: ${hits}"
fi
grep -qF "github.event.review.author_association == 'OWNER'" <<<"$code" \
    || fail "the metadata job's if: does not require github.event.review.author_association == 'OWNER'"
grep -qE "^[[:space:]]*OWNER\) allow=true ;;$" <<<"$code" \
    || fail "the Classify step does not allow an approval by OWNER alone (case arm 'OWNER) allow=true ;;')"
[ "$(grep -cE '^[[:space:]]*[A-Z_|]+\) allow=true ;;$' <<<"$code")" = 1 ] \
    || fail "the Classify step has more than one association arm"

echo "automerge-owner-check: a held major is signed off by the repository owner alone"
