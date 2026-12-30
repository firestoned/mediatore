#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Does this run need the CLI built on a macOS arm64 runner (`make darwin-needed`)? GitHub's
# hosted macOS arm64 runners are scarce: a job that waits about 15 minutes for one is
# cancelled ("not acquired by Runner of type hosted"). So a pull request asks for one only
# when it changes what goes into the binary or how it is built; every other event builds.
#
#   darwin-needed.sh <event>      the changed paths on stdin (pull_request only)
#
# Prints `build=true` or `build=false` (the line a job appends to $GITHUB_OUTPUT). Fails
# safe: any event but pull_request, an empty list or an unreadable one builds.
set -euo pipefail

event=${1:?usage: darwin-needed.sh <event> < changed-paths}
if [ "$event" != pull_request ]; then
  echo "build=true"
  exit 0
fi

# What the darwin binary is made of, and how it is built.
pattern='^(crates/|Cargo\.toml$|Cargo\.lock$|\.cargo/|rust-toolchain|Makefile$|\.github/workflows/build\.yaml$|scripts/darwin-needed\.sh$)'

paths=$(cat)
if [ -z "$paths" ]; then
  echo "darwin-needed: no changed paths read, building" >&2
  echo "build=true"
  exit 0
fi
if printf '%s\n' "$paths" | grep -Eq "$pattern"; then
  echo "build=true"
else
  echo "darwin-needed: nothing the darwin CLI is built from changed, no macOS runner" >&2
  echo "build=false"
fi
