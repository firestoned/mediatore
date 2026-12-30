#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Proves darwin-needed.sh builds on every event but a pull request, builds a pull request that
# touches the crates, the lock, the Makefile or the build workflow, skips one that touches only
# docs or other workflows, and builds when it reads no paths. No network.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*"; exit 1; }
want() { # want <expected> <event> <paths...>
  local exp=$1 ev=$2; shift 2
  local got; got=$(printf '%s\n' "$@" | ./scripts/darwin-needed.sh "$ev" 2>/dev/null)
  [ "$got" = "build=$exp" ] || fail "$ev [$*]: got '$got', want build=$exp"
}
want true push docs/index.md
want true release docs/index.md
want true workflow_call README.md
want true pull_request crates/mediatore-guest/src/bundle.rs
want true pull_request docs/x.md Cargo.lock
want true pull_request Cargo.toml
want true pull_request Makefile
want true pull_request .cargo/config.toml
want true pull_request .github/workflows/build.yaml
want false pull_request docs/adr/0079-x.md README.md
want false pull_request examples/claude-code/package-lock.json tools/calm/package.json
want false pull_request .github/workflows/e2e.yaml image/systemd/mediatore-guest.service
want false pull_request docs/crates/x.md
got=$(./scripts/darwin-needed.sh pull_request < /dev/null 2>/dev/null)
[ "$got" = build=true ] || fail "no paths: got '$got', want build=true"
if ./scripts/darwin-needed.sh </dev/null >/dev/null 2>&1; then fail "no event accepted"; fi
echo "darwin-needed-test: ok"
