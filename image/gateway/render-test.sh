#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# The keys image/gateway/render admits from an env file (env.keys): an unknown key, a misspelt
# optional one included, is refused with its name and nothing is written; a retired key is
# reported and skipped; the list holds every template placeholder and the authorizer's
# environment, and nothing else live; every env file the repository ships renders. Runs on any
# host with sh, grep and sed (`make gateway-render-check`).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "✓ $1"; }
bad() { echo "✗ $1"; fail=1; }

live=$(grep -E '^[A-Z][A-Z0-9_]*$' "$here/env.keys" | sort)
retired=$(sed -n 's/^\([A-Z][A-Z0-9_]*\) retired$/\1/p' "$here/env.keys" | sort)
placeholders=$(cat "$here"/envoy/*.yaml.in "$here"/nftables.conf.in "$here"/network.in "$here"/authorizer.in \
  | grep -o '@[A-Z][A-Z0-9_]*\(:-[^@]*\)\{0,1\}@' | sed 's/^@\([A-Z0-9_]*\).*/\1/' | sort -u)
flags=$(sed -n 's/.*env = "\([A-Z][A-Z0-9_]*\)".*/\1/p' "$root/crates/mediatore-gateway/src/serve.rs" | sort -u)
expected=$(printf '%s\n' $placeholders $flags RUST_LOG | sort -u)

if [ "$live" = "$expected" ]; then
  ok "env.keys lists every template placeholder and the authorizer's environment, and nothing else live"
else
  bad "env.keys and what the gateway reads differ:"
  diff <(printf '%s\n' "$live") <(printf '%s\n' "$expected") || true
fi
for k in $retired; do
  if printf '%s\n' "$expected" | grep -qx "$k"; then bad "$k is marked retired but is still read"; fi
done

# A misspelt optional key: without the check it would render EGRESS_DENY_ELEMENTS's default.
grep -v '^EGRESS_DENY_ELEMENTS=' "$here/env.example" > "$tmp/typo.env"
printf 'EGRESS_DENY_ELEMNTS=, 198.51.100.77\n' >> "$tmp/typo.env"
if "$here/render" "$here/nftables.conf.in" "$tmp/typo.out" "$tmp/typo.env" "$here/vm.env.example" 2> "$tmp/typo.err"; then
  bad "an env file with a misspelt key rendered"
elif grep -q 'unknown key EGRESS_DENY_ELEMNTS' "$tmp/typo.err" && [ ! -e "$tmp/typo.out" ]; then
  ok "a misspelt key is refused with its name and nothing is written"
else
  bad "a misspelt key was refused without its name, or left a file: $(cat "$tmp/typo.err")"
fi

# The per-VM file is checked the same way.
printf 'SANDBOX_ADDRES=198.51.100.1\n' > "$tmp/vm.env"
if "$here/render" "$here/network.in" - "$here/env.example" "$tmp/vm.env" > /dev/null 2> "$tmp/vm.err"; then
  bad "a vm.env with a misspelt key rendered"
elif grep -q 'unknown key SANDBOX_ADDRES' "$tmp/vm.err"; then
  ok "a misspelt key in vm.env is refused with its name"
else
  bad "a misspelt key in vm.env was refused without its name: $(cat "$tmp/vm.err")"
fi

# A retired key from an env file written for an earlier release: reported, skipped, the same render.
for k in $retired; do printf '%s=x\n' "$k"; done > "$tmp/old.env"
cat "$here/env.example" >> "$tmp/old.env"
if "$here/render" "$here/nftables.conf.in" "$tmp/old.out" "$tmp/old.env" "$here/vm.env.example" 2> "$tmp/old.err" \
  && "$here/render" "$here/nftables.conf.in" "$tmp/now.out" "$here/env.example" "$here/vm.env.example" \
  && cmp -s "$tmp/old.out" "$tmp/now.out" \
  && [ "$(grep -c 'retired' "$tmp/old.err")" = "$(printf '%s\n' $retired | grep -c .)" ]; then
  ok "a retired key is reported and skipped, and the table renders as without it"
else
  bad "a retired key was not reported and skipped: $(cat "$tmp/old.err")"
fi

# Without the list nothing is rendered.
mkdir "$tmp/bare"
cp "$here/render" "$tmp/bare/render"
if "$tmp/bare/render" "$here/network.in" - "$here/env.example" "$here/vm.env.example" > /dev/null 2> "$tmp/bare.err"; then
  bad "render without env.keys rendered"
elif grep -q 'env.keys: no such file' "$tmp/bare.err"; then
  ok "without env.keys nothing is rendered"
else
  bad "render without env.keys failed for another reason: $(cat "$tmp/bare.err")"
fi

# Every env file the repository ships holds known keys alone.
sed -n 's/^ *\([A-Z][A-Z0-9_]*=.*\)$/\1/p' "$here/cloud-config-deployment.example.yaml" > "$tmp/deployment.env"
for e in "$here/env.example" "$here/env.inject.example" "$here/vm.env.example" "$root/dev/kind/gateway/envoy.env" "$tmp/deployment.env"; do
  if ! "$here/render" "$here/network.in" - "$e" "$here/env.example" "$here/vm.env.example" > /dev/null 2> "$tmp/shipped.err"; then
    bad "$e: $(cat "$tmp/shipped.err")"
  fi
done
[ "$fail" = 0 ] && ok "every shipped env file holds known keys alone"
exit "$fail"
