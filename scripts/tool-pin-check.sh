#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a tool installed at a version chosen when it runs, in the Makefile and the workflows:
# `npx` (it resolves a package and its graph at run time; the CALM CLI comes from
# tools/calm/package-lock.json through npm ci), `npm install` (npm ci installs a lockfile),
# `@latest`, `cargo install` without both `--locked` and `--version`, `pip install` without
# `--require-hashes`, `go install` without a version, and a download piped into a shell.
# Comment lines are skipped, and so is an `echo` that only prints an install hint.
#
# Usage: tool-pin-check.sh [file ...]   (default: Makefile and .github/workflows/*.y*ml)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
if [ "$#" -eq 0 ]; then
  set -- "$root/Makefile" "$root"/.github/workflows/*.yaml "$root"/.github/workflows/*.yml
fi

found=0
refuse() { echo "$1:$2: $3"; found=1; }

for f in "$@"; do
  [ -f "$f" ] || continue
  n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    # Comment lines, in YAML, shell and Makefile recipes (`@#`).
    [[ "$line" =~ ^[[:space:]]*@?# ]] && continue
    # A line that only prints a hint for a person runs nothing.
    [[ "$line" =~ (^|[[:space:]@{;])echo[[:space:]] ]] && continue
    if [[ "$line" =~ (^|[^[:alnum:]_-])npx([[:space:]]|$) ]]; then
      refuse "$f" "$n" "npx resolves a package at run time: install it from a lockfile with npm ci"
    fi
    if [[ "$line" =~ npm[[:space:]]+(install|i|add)([[:space:]]|$) ]]; then
      refuse "$f" "$n" "npm install: use npm ci with a committed package-lock.json"
    fi
    if [[ "$line" =~ @latest([^[:alnum:]_-]|$) ]]; then
      refuse "$f" "$n" "@latest: name an exact version"
    fi
    if [[ "$line" =~ cargo[[:space:]]+install[[:space:]] ]] &&
      ! { [[ "$line" =~ --locked ]] && [[ "$line" =~ --version[[:space:]=] ]]; }; then
      refuse "$f" "$n" "cargo install needs --locked and --version"
    fi
    if [[ "$line" =~ pip3?[[:space:]]+install[[:space:]] ]] && ! [[ "$line" =~ --require-hashes ]]; then
      refuse "$f" "$n" "pip install needs --require-hashes and a hashed requirements file"
    fi
    if [[ "$line" =~ (^|[^[:alnum:]_-])go[[:space:]]+install[[:space:]]+([^[:space:]]+) ]] &&
      ! [[ "${BASH_REMATCH[2]}" =~ @v[0-9] ]]; then
      refuse "$f" "$n" "go install needs an exact @vX.Y.Z"
    fi
    if [[ "$line" =~ (curl|wget)[[:space:]] ]] &&
      [[ "$line" =~ \|[[:space:]]*(sudo[[:space:]]+)?(sh|bash|zsh|python3?)([[:space:]]|$) ]]; then
      refuse "$f" "$n" "a download piped into an interpreter: fetch a pinned release and check its digest"
    fi
  done <"$f"
done

if [ "$found" -ne 0 ]; then
  echo "tool-pin-check: install each tool at an exact version from a lockfile or a pinned digest"
  exit 1
fi
echo "tool-pin-check: ok (every tool install in the Makefile and the workflows is pinned)"
