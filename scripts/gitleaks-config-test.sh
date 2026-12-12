#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove the gitleaks configuration allows no path wholesale where a secret could be
# committed (`make gitleaks-config-test`): in a scratch repository carrying this repository's
# .gitleaks.toml and .gitleaksignore, a private key planted under .cargo/ and one under a
# crate's tests/ are each found, in a commit (what CI's history scan reads) and staged (what
# the pre-commit hook reads). The key is made here at random; none is in this file.
#
# Usage: GITLEAKS=<gitleaks binary> gitleaks-config-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
gitleaks=${GITLEAKS:?set GITLEAKS to the gitleaks binary (make gitleaks-config-test does)}

fail() { echo "gitleaks-config-test: $*"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
repo="$tmp/repo"
mkdir -p "$repo/.cargo" "$repo/crates/x/tests"
cp "$root/.gitleaks.toml" "$root/.gitleaksignore" "$repo/"
g() { git -C "$repo" -c user.name=octocat -c user.email=octocat@example.com -c commit.gpgsign=false "$@"; }
g init --quiet
g add .gitleaks.toml .gitleaksignore
g commit --quiet -m "the configuration"

# A PEM private key of random bytes, its armour assembled so this script holds none.
kind="PRIVATE KEY"
pem() {
    printf -- '-----BEGIN %s-----\n' "$kind"
    head -c 240 /dev/urandom | base64 | tr -d '\n' | fold -w 64
    printf '\n-----END %s-----\n' "$kind"
}
{ printf '[env]\nKEY = """\n'; pem; printf '"""\n'; } >"$repo/.cargo/config.toml"
{ printf 'const KEY: &str = "\n'; pem; printf '";\n'; } >"$repo/crates/x/tests/fixture.rs"
planted=(.cargo/config.toml crates/x/tests/fixture.rs)

found() { # <mode label> <report>: every planted file is in the report
    local f
    for f in "${planted[@]}"; do
        grep -q "\"File\": *\"$f\"" "$2" || { cat "$2"; fail "$1: the key under $f was not found"; }
    done
}
scan() { # <report> <gitleaks args...>
    local report=$1
    shift
    (cd "$repo" && "$gitleaks" git --no-banner --redact --config .gitleaks.toml \
        --gitleaks-ignore-path .gitleaksignore --report-format json --report-path "$report" "$@" . >/dev/null 2>&1) && return 1
    return 0
}

g add "${planted[@]}"
scan "$tmp/staged.json" --pre-commit --staged || fail "staged: no leak reported"
found staged "$tmp/staged.json"

g commit --quiet -m "the planted keys"
scan "$tmp/history.json" || fail "history: no leak reported"
found history "$tmp/history.json"

echo "gitleaks-config-test: ok"
