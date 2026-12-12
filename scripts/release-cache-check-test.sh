#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make release-cache-check` (scripts/release-cache-check.py): it passes the tree, and
# in a scratch copy of the workflows it refuses each way a release could restore a cache: a
# cargo cache step without its release guard, a guard that does not exclude release, a
# cache-from read on release, an actions/cache step added to a release job, a setup
# action's cache input, and a reusable workflow called from a release job that restores one.
# A job kept off release by its own `if:` stays allowed.
#
# Usage: release-cache-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
check="$root/scripts/release-cache-check.py"

fail() { echo "release-cache-check-test: $*"; exit 1; }

python3 -I "$check" --root "$root" >/dev/null || fail "the tree itself was refused (run make release-cache-check)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
work="$tmp/work"
wf="$work/.github/workflows"
reset() { rm -rf "$work"; mkdir -p "$wf"; cp "$root"/.github/workflows/*.yaml "$wf/"; }
edit() { # <file> <perl expression>: applied to the whole file at once
    cp "$wf/$1" "$wf/$1.new"
    perl -0pi -e "$2" "$wf/$1.new"
    cmp -s "$wf/$1" "$wf/$1.new" && fail "the edit '$2' changed nothing in $1 (the test is stale)"
    mv "$wf/$1.new" "$wf/$1"
}
run() { python3 -I "$check" --root "$work" >"$tmp/out" 2>&1; }
refused() { # <label> <text the refusal must name>
    if run; then fail "$1 passed"; fi
    grep -q -- "$2" "$tmp/out" || { cat "$tmp/out"; fail "$1 was refused without naming '$2'"; }
}
passes() { # <label>
    run || { cat "$tmp/out"; fail "$1 was refused"; }
}

reset; passes "the unchanged copy"

reset; edit build.yaml "s/(        if: github.event_name != 'release'\n)(        uses: firestoned\/github-actions\/rust\/cache-cargo\@[0-9a-f]+ # v[0-9.]+\n\n      - name: Build the binary\n        run: make dist\n)/\$2/"
refused "the dist cargo cache without its guard" "(dist): firestoned/github-actions/rust/cache-cargo"

reset; edit build.yaml "s/(Cache cargo dependencies\n        if: )github.event_name != 'release'(\n        uses: [^\n]+\n\n      - name: Build the binary\n        run: make dist\n)/\${1}always()\$2/"
refused "a guard that does not exclude release" "(dist): firestoned/github-actions/rust/cache-cargo"

reset; edit build.yaml "s/(Cache cargo dependencies\n        if: )github.event_name != 'release'(\n        uses: [^\n]+\n\n      - name: Build the binary\n        run: make dist\n)/\${1}github.event_name != 'release' || github.event_name == 'release'\$2/"
refused "a guard with a branch that runs on release" "(dist): firestoned/github-actions/rust/cache-cargo"

reset; edit build.yaml "s/cache-from: \\$\{\{ github.event_name != 'release' && 'type=gha,scope=guest' \|\| '' \}\}/cache-from: type=gha,scope=guest/"
refused "cache-from read on release" "(guest-image): cache-from 'type=gha,scope=guest'"

reset; edit build.yaml "s/cache-from: \\$\{\{ github.event_name != 'release' && 'type=gha' \|\| '' \}\}/cache-from: \\$\{\{ github.event_name == 'release' && 'type=gha' || '' }}/"
refused "cache-from read on release alone" "(docker): cache-from"

reset; edit build.yaml "s/(  release-assets:\n(?:.*\n)*?    steps:\n)/\$1      - name: Restore\n        uses: actions\/cache\@0123456789abcdef0123456789abcdef01234567 # v9\n        with:\n          path: target\n          key: k\n/"
refused "an actions/cache step in a release job" "(release-assets): actions/cache"

reset; edit build.yaml "s/(  release-assets:\n(?:.*\n)*?    steps:\n)/\$1      - name: Node\n        uses: actions\/setup-node\@0123456789abcdef0123456789abcdef01234567 # v9\n        with:\n          cache: npm\n/"
refused "a setup action's cache input in a release job" "(release-assets): cache 'npm'"

reset
cat >"$wf/called.yaml" <<'YAML'
name: Called
on:
  workflow_call:
jobs:
  inner:
    runs-on: ubuntu-latest
    steps:
      - name: Restore
        uses: Swatinem/rust-cache@0123456789abcdef0123456789abcdef01234567 # v2
YAML
edit build.yaml "s/\njobs:\n/\njobs:\n  call:\n    uses: .\/.github\/workflows\/called.yaml\n/"
refused "a reusable workflow called on release that restores a cache" "called.yaml"

reset
cat >"$wf/called.yaml" <<'YAML'
name: Called
on:
  workflow_call:
jobs:
  inner:
    runs-on: ubuntu-latest
    steps:
      - name: Restore
        uses: Swatinem/rust-cache@0123456789abcdef0123456789abcdef01234567 # v2
YAML
edit build.yaml "s/\njobs:\n/\njobs:\n  call:\n    if: github.event_name == 'pull_request'\n    uses: .\/.github\/workflows\/called.yaml\n/"
passes "the same call kept off release by its job's if"

echo "release-cache-check-test: ok"
