#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The jail's kernel controls against a real kernel (`make jail-live-test`): every ignored
# test that runs nsjail, Landlock, the second seccomp filter or a loaded nftables table, as
# root, inside a throwaway network and mount namespace, so nothing of the host's own table,
# mounts or users is touched beyond the test users each test makes and removes:
#
#   crates/mediatore/tests/jail_exec_live.rs     jail-exec (Landlock, seccomp) and the
#                                                tripwire tests around a real nsjail
#   crates/mediatore-guest net::                 `nft -c` over the rendered rulesets
#   crates/mediatore-guest sandboxfs::           the claim's tmpfs with its pinned options
#   crates/mediatore-guest supervise::           the teardown order against a real kernel
#
# Run in CI (the E2E workflow) and by hand on the build host. Needs Linux with Landlock
# (6.12 or later), sudo, cargo, python3, nft, useradd, ip, unshare, nc, git, node and curl on
# PATH, and nsjail:
# NSJAIL names one, otherwise it is built here from the commit image/Dockerfile pins
# (NSJAIL_COMMIT), the same source the sandbox image carries, which needs git, make, a C++
# compiler, bison, flex, autoconf, libtool, pkg-config, protobuf and libnl-route-3.
# A missing fixture fails the run; nothing skips.
#
# Usage: jail-live-test.sh   (from anywhere in the repo)

set -euo pipefail
export LC_ALL=C

fail() { echo "jail-live-test: $*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || fail "needs Linux: the tests prove the kernel's controls"
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
for tool in cargo python3 sudo unshare; do
    command -v "$tool" >/dev/null || fail "$tool is needed"
done

nsjail=${NSJAIL:-}
if [ -z "$nsjail" ]; then
    commit=$(sed -n 's/^ARG NSJAIL_COMMIT=\([0-9a-f]\{40\}\)$/\1/p' image/Dockerfile)
    [ -n "$commit" ] || fail "image/Dockerfile pins no NSJAIL_COMMIT"
    tools=$(cargo metadata --format-version 1 --no-deps | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/tools
    nsjail="$tools/nsjail-$commit/nsjail"
    if [ ! -x "$nsjail" ]; then
        rm -rf "$tools/nsjail-$commit"
        mkdir -p "$tools"
        git clone --quiet https://github.com/google/nsjail "$tools/nsjail-$commit"
        git -C "$tools/nsjail-$commit" checkout --quiet --detach "$commit"
        git -C "$tools/nsjail-$commit" submodule --quiet update --init --recursive
        make -C "$tools/nsjail-$commit" -j"$(nproc)" >/dev/null
    fi
fi
[ -x "$nsjail" ] || fail "no nsjail at $nsjail"

# The test executables, built as the invoking user: the runs below are root's.
binaries() { # <cargo test args...>: the paths of the test executables they build
    cargo test --no-run --message-format=json "$@" \
        | python3 -I -c 'import json,sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("profile", {}).get("test") and m.get("executable"):
        print(m["executable"])'
}
jail_bin=$(binaries -p mediatore --test jail_exec_live)
guest_bin=$(binaries -p mediatore-guest --lib)
[ -n "$jail_bin" ] && [ -n "$guest_bin" ] || fail "cargo built no test executable"

# /usr/local/bin for node, which CI runners install there (the workloads test, ADR-0109).
path="$(dirname "$nsjail"):/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

failed=()

# Each test in a namespace of its own: a socket an earlier test left in TIME_WAIT, or a table
# it loaded, is never in the next one's view. The scratch directory is a tmpfs of the new
# mount namespace, gone with it.
tests=$("$jail_bin" --ignored --list --format terse | sed -n 's/: test$//p')
[ -n "$tests" ] || fail "jail_exec_live lists no ignored test"
echo "jail-live-test: jail_exec_live, $(printf '%s\n' "$tests" | wc -l | tr -d ' ') tests (nsjail $nsjail)"
for t in $tests; do
    # shellcheck disable=SC2016 # expanded by the inner shell
    if ! sudo env PATH="$path" JAIL_BIN="$jail_bin" TEST="$t" unshare --net --mount sh -c '
        set -e
        ip link set lo up
        scratch=$(mktemp -d)
        mount -t tmpfs tmpfs "$scratch"
        MEDIATORE_LIVE_ROOT="$scratch" "$JAIL_BIN" --ignored --exact "$TEST" --test-threads=1
    '; then
        failed+=("jail_exec_live::$t")
    fi
done

echo "jail-live-test: mediatore-guest net:: sandboxfs:: supervise::"
# As root already: the tests' own `sudo` is `env`.
# shellcheck disable=SC2016 # expanded by the inner shell
if ! sudo env PATH="$path" GUEST_BIN="$guest_bin" unshare --net --mount sh -c '
    set -e
    ip link set lo up
    MEDIATORE_NFT="$(command -v nft)" MEDIATORE_SUDO=env "$GUEST_BIN" --ignored --test-threads=1 net:: sandboxfs:: supervise::
'; then
    failed+=("mediatore-guest")
fi

[ "${#failed[@]}" -eq 0 ] || fail "failed: ${failed[*]}"
echo "jail-live-test: ok"
