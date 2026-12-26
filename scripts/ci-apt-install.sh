#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Installs Debian packages on a CI runner without depending on apt repositories the jobs
# never install from. The GitHub-hosted Ubuntu image ships a packages.microsoft.com source;
# nothing here comes from it, but `apt-get update` fails the whole step when that one
# mirror answers 403 (seen 2026-12-21 on PR #278, where a sibling job fetched the same
# repo fine in the same second). So the step drops every source file that points there
# first, then updates and installs with retries.
#
# A source file that names packages.microsoft.com next to any other host is refused, not
# deleted: removing it would also remove that host's packages.
#
# Usage: ci-apt-install.sh PACKAGE...
#   APT_SOURCES_DIR  overrides /etc/apt/sources.list.d (for the test)
#   CI_APT_DRY_RUN=1 prunes the sources, then prints the apt-get commands instead of running them

set -euo pipefail
export LC_ALL=C

[ "$#" -gt 0 ] || { echo "ci-apt-install: name at least one package" >&2; exit 2; }
for p in "$@"; do
    # A package name, never an option: apt-get would take "-o..." as configuration.
    [[ "$p" =~ ^[a-z0-9][a-z0-9.+-]+$ ]] || { echo "ci-apt-install: '$p' is not a package name" >&2; exit 2; }
done

dir=${APT_SOURCES_DIR:-/etc/apt/sources.list.d}
sudo=(); rm_sudo=()
[ "$(id -u)" -eq 0 ] || sudo=(sudo)
[ -w "$dir" ] || rm_sudo=(sudo)

shopt -s nullglob
for f in "$dir"/*.list "$dir"/*.sources; do
    grep -q 'packages\.microsoft\.com' "$f" || continue
    others=$(grep -oE 'https?://[^/[:space:]]+' "$f" | grep -vE '^https?://packages\.microsoft\.com$' || true)
    if [ -n "$others" ]; then
        echo "ci-apt-install: $f names packages.microsoft.com and also $(echo "$others" | sort -u | paste -sd, -); refusing to delete it" >&2
        exit 1
    fi
    ${rm_sudo[@]+"${rm_sudo[@]}"} rm -f -- "$f"
    echo "ci-apt-install: removed $f (packages.microsoft.com, not used by these jobs)"
done

apt=(${sudo[@]+"${sudo[@]}"} apt-get -o Acquire::Retries=3)
if [ "${CI_APT_DRY_RUN-}" = 1 ]; then
    echo "${apt[*]} update"
    echo "${apt[*]} install -y --no-install-recommends $*"
    exit 0
fi
"${apt[@]}" update
"${apt[@]}" install -y --no-install-recommends "$@"
