#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make release-on-main` (scripts/release-on-main.sh) in a scratch repository: a commit
# on main passes, as does main's tip; a commit on a branch main never merged is refused, as is
# a tag on it; a commit unknown to the clone, a short or malformed RELEASE_SHA, a missing
# RELEASE_SHA and a MAIN_REF that is not a plain ref name are refused, and a refused value
# runs nothing (the marker file injected text would create never appears).
#
# Usage: release-on-main-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
check="$root/scripts/release-on-main.sh"

fail() { echo "release-on-main-test: $*"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
marker="$tmp/marker"
repo="$tmp/repo"
mkdir "$repo"
cd "$repo"
g() { git -c user.name=hexley -c user.email=hexley@example.com -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
g init --quiet --initial-branch=main
g commit --quiet --allow-empty -m one
first=$(git rev-parse HEAD)
g commit --quiet --allow-empty -m two
tip=$(git rev-parse HEAD)
g switch --quiet -c side "$first"
g commit --quiet --allow-empty -m side
side=$(git rev-parse HEAD)
g tag v9.9.9 "$side"
g switch --quiet main

run() { RELEASE_SHA=$1 MAIN_REF=${2:-main} "$check" >"$tmp/out" 2>&1; }
passes() { run "$2" "${3:-}" || { cat "$tmp/out"; fail "$1 was refused"; }; }
refused() { # <label> <sha> <main ref> <text the refusal must name>
    if run "$2" "$3"; then cat "$tmp/out"; fail "$1 passed"; fi
    grep -q -- "$4" "$tmp/out" || { cat "$tmp/out"; fail "$1 was refused without naming '$4'"; }
}

passes "a commit on main" "$first"
passes "main's tip" "$tip"
refused "a commit main never merged" "$side" main "is not on main"
refused "the commit a tag off main names" "$(git rev-parse 'v9.9.9^{commit}')" main "is not on main"
refused "a commit unknown to the clone" "$(printf 'f%.0s' $(seq 40))" main "is not in this clone"
refused "a short commit id" "${first:0:12}" main "40 lowercase hex"
refused "a ref name in place of a commit" "main" main "40 lowercase hex"
refused "an empty RELEASE_SHA" "" main "40 lowercase hex"
refused "a RELEASE_SHA carrying a command" "${first};touch ${marker}" main "40 lowercase hex"
refused "a MAIN_REF carrying a command" "$first" "main;touch ${marker}" "not a plain ref name"
refused "a MAIN_REF that does not exist" "$first" no-such-branch "is not in this clone"
[ ! -e "$marker" ] || fail "an injected command ran"

if RELEASE_SHA=$first MAIN_REF=main "$check" --bogus >"$tmp/out" 2>&1; then fail "an unknown argument passed"; fi

echo "release-on-main-test: ok"
