#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove `make tool-pin-check` (scripts/tool-pin-check.sh): the tree passes; each floating install
# is refused (npx, npm install, @latest, cargo install without --version, pip install without
# --require-hashes, go install without a version, curl piped into sh); a comment, an echoed hint
# and the pinned forms pass.
#
# Usage: tool-pin-check-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
check="$root/scripts/tool-pin-check.sh"

fail() { echo "tool-pin-check-test: $*"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$check" >"$tmp/out" 2>&1 || { cat "$tmp/out"; fail "the tree itself was refused"; }

refused() {
  printf '%s\n' "$2" >"$tmp/f"
  if "$check" "$tmp/f" >"$tmp/out" 2>&1; then fail "$1 was not refused"; fi
}
passes() {
  printf '%s\n' "$2" >"$tmp/f"
  "$check" "$tmp/f" >"$tmp/out" 2>&1 || { cat "$tmp/out"; fail "$1 was refused"; }
}

refused "npx" $'\tnpx --yes @finos/calm-cli@1.37.0 validate'
refused "npm install" '        run: npm install -g some-tool'
refused "@latest" $'\tgo run example.com/tool@latest'
refused "cargo install, no version" $'\tcargo install cargo-audit --locked'
refused "cargo install, not locked" $'\tcargo install cargo-audit --version 0.22.0'
refused "pip install, no hashes" '        run: pip install mkdocs'
refused "go install, no version" $'\tgo install example.com/tool'
refused "curl into sh" $'\tcurl -sSL https://example.com/install.sh | sh'
refused "wget into sudo bash" '        run: wget -qO- https://example.com/i | sudo bash'

passes "a comment" '  # npx --yes some-tool@latest'
passes "a recipe comment" $'\t@# npm install --package-lock-only'
passes "an echoed hint" $'\t@command -v poetry || { echo "Install: curl -sSL https://example.com | python3 -"; exit 1; }'
passes "npm ci" $'\tnpm ci --prefix tools/calm --ignore-scripts'
passes "cargo install, pinned" $'\tcargo install cargo-audit --locked --version $(CARGO_AUDIT_VERSION)'
passes "pip install, hashed" '          python3 -m pip install --user --require-hashes -r requirements.txt'
passes "go install, pinned" $'\tgo install example.com/tool@v1.2.3'
passes "curl to a file" $'\tcurl -sSLf -o "$tmp/x.tgz" "https://example.com/x.tgz"'

echo "tool-pin-check-test: ok"
