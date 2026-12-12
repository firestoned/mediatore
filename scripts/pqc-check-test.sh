#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make pqc-check` (scripts/pqc-check.sh): it passes the tree, and in a scratch
# repository it refuses a new classical identifier, an allowlist entry with no register
# row, an entry naming a row the register does not have, and a stale entry.
#
# Usage: pqc-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(git rev-parse --show-toplevel)
check="$root/scripts/pqc-check.sh"

fail() { echo "pqc-check-test: $*"; exit 1; }

"$check" --root "$root" >/dev/null || fail "the tree itself was refused (run make pqc-check)"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$tmp" init -q
mkdir -p "$tmp/crates/a/src" "$tmp/docs"
cat >"$tmp/register.md" <<'EOF'
| # | What is classical |
| --- | --- |
| S-1 | The STS token |
EOF
printf '%s\n' 'let alg = Algorithm::ES256;' >"$tmp/crates/a/src/lib.rs"
# Outside the searched trees: never a hit.
printf '%s\n' 'md5 is not searched here' >"$tmp/docs/notes.md"

run() { "$check" --root "$tmp" --allowlist "$tmp/allow.txt" --register "$tmp/register.md" >"$tmp/out" 2>&1; }

printf '%s\n' '# a comment' '' 'crates/a/src/*.rs Algorithm::ES256 # S-1 the STS token' >"$tmp/allow.txt"
run || { cat "$tmp/out"; fail "a covered hit was refused"; }

printf '%s\n' 'let digest = md5(x);' >"$tmp/crates/a/src/new.rs"
if run; then fail "a new classical identifier (untracked file) passed"; fi
grep -q 'crates/a/src/new.rs:1:' "$tmp/out" || fail "the refusal did not name the new hit"
rm "$tmp/crates/a/src/new.rs"

printf '%s\n' 'let v = &rustls::version::TLS12;' >>"$tmp/crates/a/src/lib.rs"
if run; then fail "a TLS 1.2 constant in a covered file passed"; fi
printf '%s\n' 'let alg = Algorithm::ES256;' >"$tmp/crates/a/src/lib.rs"

printf '%s\n' '[dependencies]' 'sha2.workspace = true' >"$tmp/crates/a/Cargo.toml"
if run; then fail "a second cryptographic crate in a manifest passed"; fi
grep -q 'crates/a/Cargo.toml:2:' "$tmp/out" || fail "the refusal did not name the manifest line"
rm "$tmp/crates/a/Cargo.toml"

printf '%s\n' 'crates/a/src/*.rs Algorithm::ES256' >"$tmp/allow.txt"
if run; then fail "an entry with no row id passed"; fi
grep -q "no .# <row> <why>." "$tmp/out" || fail "the refusal did not name the missing row id"

printf '%s\n' 'crates/a/src/*.rs Algorithm::ES256 #  the STS token' >"$tmp/allow.txt"
if run; then fail "an entry with an empty row id passed"; fi

printf '%s\n' 'crates/a/src/*.rs Algorithm::ES256 # S-99 a row the register does not have' >"$tmp/allow.txt"
if run; then fail "an entry naming an unknown row passed"; fi
grep -q "S-99. is not a register row" "$tmp/out" || fail "the refusal did not name the unknown row"

printf '%s\n' 'crates/a/src/*.rs Algorithm::ES256 # S-1' >"$tmp/allow.txt"
if run; then fail "an entry with no reason passed"; fi

printf '%s\n' 'crates/a/src/*.rs Algorithm::ES256 # S-1 the STS token' \
    'crates/b/*.rs RS256 # fixture a fixture that is gone' >"$tmp/allow.txt"
if run; then fail "a stale entry passed"; fi
grep -q 'stale' "$tmp/out" || fail "the refusal did not call the entry stale"

echo "pqc-check-test: ok"
