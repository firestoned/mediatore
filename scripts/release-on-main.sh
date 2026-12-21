#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a release whose commit is not on main (`make release-on-main`). The release workflow
# builds, signs and attests whatever commit a `v*` tag names; this check ties that commit to
# main's history, so a tag on a commit that never went through main builds nothing. It runs
# first in the release run (build.yaml, verify-commits), which every build job waits on.
#
# RELEASE_SHA: the commit the release names (the workflow passes github.sha), 40 hex digits.
# MAIN_REF:    the ref it must be an ancestor of (default origin/main).
# --fetch:     fetch main from origin into MAIN_REF first (CI; never needed locally).
#
# Usage: RELEASE_SHA=<sha> release-on-main.sh [--fetch]

set -euo pipefail
export LC_ALL=C

fail() { echo "release-on-main: $*" >&2; exit 1; }

sha=${RELEASE_SHA:-}
main=${MAIN_REF:-origin/main}
[[ $sha =~ ^[0-9a-f]{40}$ ]] || fail "RELEASE_SHA must be a full commit id (40 lowercase hex digits), got '${sha}'"
[[ $main =~ ^[A-Za-z0-9._/-]+$ ]] || fail "MAIN_REF '${main}' is not a plain ref name"

if [ "${1:-}" = "--fetch" ]; then
    [[ $main == origin/* ]] || fail "--fetch needs MAIN_REF under origin/"
    git fetch --no-tags --quiet origin "+refs/heads/main:refs/remotes/${main}" \
        || fail "could not fetch main from origin"
elif [ $# -gt 0 ]; then
    fail "unknown argument '$1'"
fi

git rev-parse --verify --quiet "${sha}^{commit}" >/dev/null || fail "commit ${sha} is not in this clone"
git rev-parse --verify --quiet "${main}^{commit}" >/dev/null || fail "${main} is not in this clone"

if git merge-base --is-ancestor "$sha" "$main"; then
    echo "release-on-main: ${sha} is on ${main}"
else
    fail "commit ${sha} is not on ${main}: a release is cut only from a commit main already has"
fi
