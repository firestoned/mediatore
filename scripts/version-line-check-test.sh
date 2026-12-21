#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Proves version-line-check.sh passes a MAJOR.MINOR.0 workspace version and refuses a patch, a
# pre-release and a tag on another line.

set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
f="$tmp/Cargo.toml"
write() { printf '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "%s"\nedition = "2024"\n\n[workspace.dependencies]\nfoo = { version = "1.2.3" }\n' "$1" > "$f"; }
pass() { if ! out=$(env -u RELEASE_TAG VERSION_FILE="$f" "$@" ./scripts/version-line-check.sh 2>&1); then echo "FAIL: refused: $out"; exit 1; fi; }
refuse() { if out=$(env -u RELEASE_TAG VERSION_FILE="$f" "$@" ./scripts/version-line-check.sh 2>&1); then echo "FAIL: passed: $out"; exit 1; fi; }

write 0.6.0;  pass;  pass RELEASE_TAG=v0.6.0; pass RELEASE_TAG=v0.6.4; pass RELEASE_TAG=v0.6.0-rc.2
write 1.0.0;  pass;  pass RELEASE_TAG=v1.0.0-rc.1
write 0.6.3;  refuse                                # a patch committed
write 0.7.0-rc.1; refuse                            # a pre-release committed
write 0.6;    refuse
write '';     refuse
write 0.6.0;  refuse RELEASE_TAG=v0.7.0             # a minor release with no prep
refuse RELEASE_TAG=v1.0.0                           # a major one
refuse RELEASE_TAG=v0.5.9                           # a tag on an older line
refuse RELEASE_TAG='v0.6.1;id'                      # a tag release-tag.sh refuses
# The dependency versions below the section are not read.
printf '[workspace.dependencies]\nfoo = { version = "1.2.3" }\n\n[workspace.package]\nversion = "0.6.0"\n' > "$f"; pass
echo "version-line-check-test: ok"
