#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make automerge-owner-check` (scripts/automerge-owner-check.sh): it passes the tree,
# and in a scratch copy of the workflow it refuses MEMBER or COLLABORATOR added to the
# metadata job's if:, a Classify arm that accepts MEMBER, a second association arm, and an
# if: that no longer requires OWNER. A comment naming MEMBER stays allowed.
#
# Usage: automerge-owner-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
check="$root/scripts/automerge-owner-check.sh"
name=dependabot-auto-merge.yaml

fail() { echo "automerge-owner-check-test: $*"; exit 1; }

"$check" >/dev/null || fail "the tree itself was refused (run make automerge-owner-check)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
wf="$tmp/.github/workflows"
reset() { rm -rf "$tmp/.github"; mkdir -p "$wf"; cp "$root/.github/workflows/$name" "$wf/"; }
edit() { # <perl expression>: applied to the whole file at once
    cp "$wf/$name" "$wf/$name.new"
    perl -0pi -e "$1" "$wf/$name.new"
    cmp -s "$wf/$name" "$wf/$name.new" && fail "the edit '$1' changed nothing (the test is stale)"
    mv "$wf/$name.new" "$wf/$name"
}
run() { "$check" --root "$tmp" >"$tmp/out" 2>&1; }
refused() { # <label> <text the refusal must name>
    if run; then fail "$1 passed"; fi
    grep -q -- "$2" "$tmp/out" || { cat "$tmp/out"; fail "$1 was refused without naming '$2'"; }
}
passes() { run || { cat "$tmp/out"; fail "$1 was refused"; }; }

reset; passes "the unchanged copy"

reset; edit "s/github\.event\.review\.author_association == 'OWNER'/contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.review.author_association)/"
refused "MEMBER in the if:" "other than OWNER"

reset; edit "s/github\.event\.review\.author_association == 'OWNER'/github.event.review.author_association != 'NONE'/"
refused "an if: that no longer names OWNER alone" "other than OWNER"

reset; edit "s/github\.event\.review\.author_association == 'OWNER'/github.event.review.state == 'approved'/"
refused "an if: that does not check the association" "does not require"

reset; edit "s/( +)OWNER\) allow=true ;;/\$1OWNER|COLLABORATOR) allow=true ;;/"
refused "COLLABORATOR in the Classify arm" "other than OWNER"

reset; edit "s/(( +)OWNER\) allow=true ;;\n)/\$1\$2ADMIN) allow=true ;;\n/"
refused "a second association arm" "more than one association arm"

reset; edit "s/^(# Dependabot auto-merge)/\$1 (a MEMBER approval is not enough)/m"
passes "a comment naming MEMBER"

echo "automerge-owner-check-test: ok"
