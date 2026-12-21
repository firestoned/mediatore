#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The workspace version names a release line, never a patch or a pre-release: Cargo.toml's
# [workspace.package] version is MAJOR.MINOR.0, moved by hand only when a release changes the
# major or minor number. Every patch and rc is stamped from its tag at build time
# (`make set-version-from-tag` in each job that compiles the binary), so the binaries, the
# SBOMs, the images and the release assets carry the tag's version without a commit.
#
# With RELEASE_TAG set (the release run, through scripts/release-tag.sh), it also refuses a tag
# on another line: a v0.7.0 tag on a tree still at 0.6.0 is a minor release whose prep did not
# move Cargo.toml.
#
# Usage: version-line-check.sh            (VERSION_FILE overrides Cargo.toml, for the test)
#        RELEASE_TAG=v0.6.4 version-line-check.sh

set -euo pipefail
export LC_ALL=C

[ "$#" -eq 0 ] || { echo "version-line-check: takes no argument" >&2; exit 2; }
file=${VERSION_FILE:-Cargo.toml}
[ -r "$file" ] || { echo "version-line-check: cannot read $file" >&2; exit 1; }
v=$(awk -F'"' '/^\[workspace\.package\]/ { p = 1; next } /^\[/ { p = 0 } p && /^version *=/ { print $2; exit }' "$file")
if [[ ! "$v" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0$ ]]; then
    echo "version-line-check: $file says '$v'; the workspace version is MAJOR.MINOR.0, the release line. A patch or rc is stamped from its tag, never committed (rules/release-prep.md)" >&2
    exit 1
fi
line="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"

if [ -n "${RELEASE_TAG-}" ]; then
    tag=$(./scripts/release-tag.sh) || exit 1
    tag_line=$(printf '%s' "$tag" | cut -d. -f1,2)
    if [ "$tag_line" != "$line" ]; then
        echo "version-line-check: the tag is on line $tag_line, $file is on $line: a release that changes the major or minor version moves Cargo.toml first (make set-version VERSION=$tag_line.0)" >&2
        exit 1
    fi
    echo "version-line-check: ok ($file $v, tag v$tag)"
else
    echo "version-line-check: ok ($file $v)"
fi
