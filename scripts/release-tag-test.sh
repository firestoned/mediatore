#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Prove a release tag reaches no shell (`make release-tag-test`): scripts/release-tag.sh
# takes vX.Y.Z and vX.Y.Z-rc.N and refuses anything else; `make set-version` refuses a
# VERSION holding anything but digits, letters, '.' and '-' before a recipe line runs, from
# the command line or from a tag; and RELEASE_TAG is refused on make's command line. A
# refused value runs nothing: the marker file the injected text would create never appears,
# and the version file is unchanged.
#
# Usage: release-tag-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tag="$root/scripts/release-tag.sh"

fail() { echo "release-tag-test: $*"; exit 1; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
marker="$tmp/marker"
cp Cargo.toml "$tmp/Cargo.toml"
before=$(cksum <"$tmp/Cargo.toml")

for good in v0.0.0:0.0.0 v1.2.3:1.2.3 v10.20.30-rc.4:10.20.30-rc.4 v0.5.0-rc.0:0.5.0-rc.0; do
    got=$(RELEASE_TAG=${good%%:*} "$tag") || fail "${good%%:*} was refused"
    [ "$got" = "${good#*:}" ] || fail "${good%%:*} gave '$got', expected '${good#*:}'"
done
bad=(
    ""
    "1.2.3"
    "v1.2"
    "v1.2.3-beta"
    "v01.2.3"
    "v1.2.3-rc."
    "v1.2.3;touch $marker"
    "v1.2.3\$(touch $marker)"
    "v1.2.3\`touch $marker\`"
    "v1.2.3 "
    $'v1.2.3\ntouch '"$marker"
)
for b in "${bad[@]}"; do
    if out=$(RELEASE_TAG=$b "$tag" 2>/dev/null); then fail "the tag '$b' was taken"; fi
    [ -z "$out" ] || fail "the refused tag '$b' printed '$out'"
done
RELEASE_TAG=v1.2.3 "$tag" extra >/dev/null 2>&1 && fail "an argument was taken"

mk() { make --no-print-directory -s "$@" VERSION_FILE="$tmp/Cargo.toml" >/dev/null 2>&1; }
for v in "1.0.0;touch $marker" "1.0.0\$(shell touch $marker)" "1.0.0\"; touch $marker; \"" "1.0.0 2.0.0" "1.0.0#x"; do
    if mk set-version VERSION="$v"; then fail "make set-version took VERSION='$v'"; fi
done
if RELEASE_TAG="v1.0.0\$(shell touch $marker)" mk set-version-from-tag; then fail "set-version-from-tag took a tag with make syntax"; fi
if RELEASE_TAG="v1.0.0;touch $marker" mk set-version-from-tag; then fail "set-version-from-tag took a tag with shell syntax"; fi
if mk set-version-from-tag RELEASE_TAG=v1.0.0; then fail "RELEASE_TAG was taken from the command line"; fi
[ ! -e "$marker" ] || fail "a refused value ran a command"
[ "$(cksum <"$tmp/Cargo.toml")" = "$before" ] || fail "a refused value changed the version file"

# A tag on another line than the file's is refused (version-line-check); on its line, stamped.
if RELEASE_TAG=v9.8.7-rc.6 mk set-version-from-tag; then fail "set-version-from-tag took a tag on another line"; fi
[ "$(cksum <"$tmp/Cargo.toml")" = "$before" ] || fail "a tag on another line changed the version file"
mk set-version VERSION=9.8.0 || fail "set-version refused 9.8.0"
RELEASE_TAG=v9.8.7-rc.6 mk set-version-from-tag || fail "set-version-from-tag refused a good tag"
grep -q '^version = "9.8.7-rc.6"$' "$tmp/Cargo.toml" || fail "set-version-from-tag did not set the version"

echo "release-tag-test: ok"
