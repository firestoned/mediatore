#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Proves ci-apt-install.sh drops the packages.microsoft.com sources (one-line and deb822),
# keeps every other source, refuses a file that mixes that host with another, and refuses an
# argument that is not a package name. Dry run: no apt, no sudo, no network.

set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
d="$tmp/sources.list.d"
run() { APT_SOURCES_DIR="$d" CI_APT_DRY_RUN=1 ./scripts/ci-apt-install.sh "$@" 2>&1; }
fail() { echo "FAIL: $*"; exit 1; }
reset() {
    rm -rf "$d"; mkdir -p "$d"
    printf 'deb [arch=amd64,arm64,armhf] https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n' > "$d/microsoft-prod.list"
    printf 'Types: deb\nURIs: https://packages.microsoft.com/repos/azure-cli/\nSuites: resolute\nComponents: main\n' > "$d/azure-cli.sources"
    printf 'Types: deb\nURIs: http://archive.ubuntu.com/ubuntu/\nSuites: resolute resolute-updates\nComponents: main universe\n' > "$d/ubuntu.sources"
    printf 'deb https://ppa.launchpadcontent.net/foo/bar/ubuntu resolute main\n' > "$d/foo-bar.list"
}

# The Microsoft sources go, the others stay, and apt is called with the packages.
reset
out=$(run musl-tools libnl-route-3-dev g++) || fail "refused: $out"
[ ! -e "$d/microsoft-prod.list" ] || fail "microsoft-prod.list kept"
[ ! -e "$d/azure-cli.sources" ] || fail "azure-cli.sources kept"
[ -e "$d/ubuntu.sources" ] && [ -e "$d/foo-bar.list" ] || fail "an unrelated source was removed"
printf '%s\n' "$out" | grep -q 'apt-get -o Acquire::Retries=3 update$' || fail "no update: $out"
printf '%s\n' "$out" | grep -q 'install -y --no-install-recommends musl-tools libnl-route-3-dev g++$' || fail "wrong install: $out"

# Nothing to remove is not an error.
out=$(run musl-tools) || fail "second run refused: $out"

# A file that names another host too is refused and kept.
reset
printf 'deb http://archive.ubuntu.com/ubuntu resolute main\ndeb https://packages.microsoft.com/ubuntu/26.04/prod resolute main\n' > "$d/mixed.list"
if out=$(run musl-tools); then fail "mixed source accepted: $out"; fi
[ -e "$d/mixed.list" ] || fail "mixed.list removed"

# Only package names reach apt-get.
reset
for bad in -oAPT::Get::AllowUnauthenticated=true --allow-downgrades 'a;id' '' 'Musl'; do
    if out=$(run musl-tools "$bad"); then fail "accepted '$bad': $out"; fi
done
if out=$(run); then fail "accepted no package: $out"; fi

echo "ci-apt-install-test: ok"
