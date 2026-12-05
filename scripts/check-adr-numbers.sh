#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a four-digit ADR number used by two files in docs/adr (`make adr-numbers`). ADRs
# are never renumbered, so a duplicate stays once merged; this stops the next one. Two pairs
# predate the check and are grandfathered, by exact file name: a third file on either
# number, or another pair, fails.
#
# Usage: check-adr-numbers.sh [dir]   (default docs/adr)

set -euo pipefail
# One collation everywhere: the grandfathered names are compared with the sorted listing.
export LC_ALL=C

dir="${1:-docs/adr}"

# The pairs that predate this check (2026-11-19 and 2026-11-20, two PRs each taking the
# same next number). Nothing is added here: a new duplicate is renamed before it merges.
grandfathered="0049-a-guest-without-a-vtpm-attests-with-x509pop-and-a-certificate-its-host-signs.md
0049-agentsandbox-served-as-v1alpha1-and-v1beta1.md
0053-an-audience-scoped-to-namespaces-each-with-its-own-rules.md
0053-the-gateways-authorizer-has-an-identity-of-its-own.md"

files=$(cd "$dir" && find . -maxdepth 1 -type f -name '[0-9][0-9][0-9][0-9]-*.md' | sed 's|^\./||' | sort)
[ -n "$files" ] || { echo "adr-numbers: no ADR files in $dir"; exit 1; }

status=0
for number in $(printf '%s\n' "$files" | cut -c1-4 | sort | uniq -d); do
    shared=$(printf '%s\n' "$files" | grep "^$number-")
    known=$(printf '%s\n' "$grandfathered" | grep "^$number-" | sort || true)
    if [ "$shared" != "$known" ]; then
        echo "adr-numbers: ADR $number is used by more than one file in $dir:"
        printf '%s\n' "$shared" | sed 's/^/  /'
        echo "  give the newer one the next free number (ADRs are never renumbered once merged)"
        status=1
    fi
done
if [ "$status" -eq 0 ]; then
    echo "adr-numbers: ok ($(printf '%s\n' "$files" | wc -l | tr -d ' ') ADR files, two grandfathered pairs)"
fi
exit "$status"
