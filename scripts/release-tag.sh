#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The version of a release tag (`make set-version-from-tag`, `make release-assets-from-tag`):
# reads RELEASE_TAG from the environment, never from an argument or make's command line, and
# prints it without its `v` when it is vMAJOR.MINOR.PATCH or vMAJOR.MINOR.PATCH-rc.N, the
# only tags this repository releases. Anything else is refused with nothing printed, so the
# value never reaches a make recipe or a shell line it could change.
#
# Usage: RELEASE_TAG=v1.2.3 release-tag.sh

set -euo pipefail
export LC_ALL=C

[ "$#" -eq 0 ] || { echo "release-tag: takes no argument; set RELEASE_TAG in the environment" >&2; exit 2; }
tag=${RELEASE_TAG-}
[ -n "$tag" ] || { echo "release-tag: RELEASE_TAG is unset or empty" >&2; exit 1; }
if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.(0|[1-9][0-9]*))?$ ]]; then
    echo "release-tag: refusing the tag: it is not vX.Y.Z or vX.Y.Z-rc.N" >&2
    exit 1
fi
printf '%s\n' "${tag#v}"
