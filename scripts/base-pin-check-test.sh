#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make base-pin-check` (scripts/base-pin-check.py): it passes the tree, and in a
# scratch copy of the Dockerfiles it refuses a FROM by tag, a base ARG by tag, a FROM that
# names an undeclared ARG, and an allowance that covers nothing; a stage reference and
# `scratch` stay allowed.
#
# Usage: base-pin-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
check="$root/scripts/base-pin-check.py"

fail() { echo "base-pin-check-test: $*"; exit 1; }

python3 -I "$check" --root "$root" >/dev/null || fail "the tree itself was refused (run make base-pin-check)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
work="$tmp/work"
reset() {
    rm -rf "$work"
    mkdir -p "$work"
    (cd "$root" && find . \( -name target -o -name .git -o -name node_modules \) -prune -o -type f \
        \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' \) -print | sed 's#^\./##') | while read -r f; do
        mkdir -p "$work/$(dirname "$f")"
        cp "$root/$f" "$work/$f"
    done
}
edit() { # <file> <sed expression>
    sed -E "$2" "$work/$1" >"$work/$1.new"
    cmp -s "$work/$1" "$work/$1.new" && fail "the edit '$2' changed nothing in $1 (the test is stale)"
    mv "$work/$1.new" "$work/$1"
}
run() { python3 -I "$check" --root "$work" >"$tmp/out" 2>&1; }
refused() { # <label> <text the refusal must name>
    if run; then fail "$1 passed"; fi
    grep -qF -- "$2" "$tmp/out" || { cat "$tmp/out"; fail "$1 was refused without naming '$2'"; }
}

reset
run || { cat "$tmp/out"; fail "the unchanged copy was refused"; }

reset; edit Dockerfile 's/^(ARG STATIC_BASE=[^@]+)@sha256:[0-9a-f]{64}$/\1/'
refused "the runtime base by tag" "Dockerfile:"

reset; edit image/Dockerfile 's/^(ARG NSJAIL_BUILD_IMG=[^@]+)@sha256:[0-9a-f]{64}$/\1/'
refused "the nsjail build image by tag" "ARG NSJAIL_BUILD_IMG="

reset; edit dev/kind/Dockerfile.e2e 's/^(FROM [^@]+)@sha256:[0-9a-f]{64}$/\1/'
refused "a FROM by tag" "dev/kind/Dockerfile.e2e:"

reset; edit image/base/Dockerfile 's/^FROM \$\{KAIROS_BASE\}$/FROM ${UNDECLARED_BASE}/'
refused "a FROM naming an undeclared ARG" "names an ARG the file does not declare"

reset; edit image/gateway/Dockerfile 's/^ARG VM_BASE=(.*)$/ARG VM_BASE_RENAMED=\1/'
refused "an allowance that covers nothing" "the allowance image/gateway/Dockerfile VM_BASE covers nothing"

reset
printf 'FROM scratch AS a\nFROM a AS b\nARG X=b\nFROM b\n' >"$work/extra.Dockerfile"
run || { cat "$tmp/out"; fail "scratch and stage references were refused"; }

echo "base-pin-check-test: ok"
