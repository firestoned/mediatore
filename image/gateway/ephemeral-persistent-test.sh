#!/usr/bin/env bash
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# image/gateway/ephemeral-persistent on loop devices (ADR-0105 decision 4): a GPT disk laid
# out as a Kairos install leaves it (an OEM, a state and a persistent partition, each with
# its filesystem label), and the script run as three boots. Proven:
#   - boot 1 marks the COS_PERSISTENT partition and formats a new COS_PERSISTENT filesystem on
#     a plain dm-crypt mapping past the mark; the layout's VOLUMES names that label, which
#     immucore mounts read-write (it mounts every other VOLUMES source read-only: immucore
#     v0.12.0, pkg/state/steps_shared.go, seen on a gateway 2026-12-19);
#   - nothing of the install's filesystem survives boot 1 on the raw partition: its label was in
#     the primary superblock and in each backup (the fixture is checked to have backups), and
#     after boot 1 it is nowhere; every 4 KiB block past the mark has been written (ciphertext),
#     so a copy of the disk does not show which blocks a boot used (a live gateway's raw
#     partition still held the backups at 128 and 384 MiB, 2026-12-19);
#   - what boot 1 wrote is not on the raw partition (a known string is searched for), and
#     boot 2, under its own key, finds the partition by its mark and gets an empty filesystem;
#   - the OEM and state partitions are never touched (their checksums do not move);
#   - fail closed: with no candidate, with two marked partitions, or after a first boot that
#     stopped between clearing the install's head and writing the mark, nothing is mounted from
#     the disk, the layout keeps /usr/local on tmpfs, and the reason is recorded;
#   - every boot runs with nothing on PATH but the tools the script's `# initramfs-tools:`
#     line names, which gateway-image-check proves the image's initrd carries: the Kairos
#     initramfs has no `head`, and a script that called it refused at every boot on a real
#     gateway (2026-12-19) while this test passed on a full host.
# Needs root (losetup, dm-crypt) and cryptsetup, sfdisk and mkfs.ext4: run it on the build
# host with `sudo make gateway-ephemeral-test`. The Kairos boot itself (immucore reading
# the layout) is not exercised here; docs/guides/testing.md says how it was seen.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "FAIL: needs root (losetup, dm-crypt): sudo $0" >&2; exit 1; }
for t in cryptsetup sfdisk mkfs.ext4 losetup blkid od; do
  command -v "$t" >/dev/null || { echo "FAIL: $t not found" >&2; exit 1; }
done

work=$(mktemp -d)
# The initramfs' tools, and nothing else: sh is bash there, as here.
tools=$(sed -n 's/^# initramfs-tools: //p' "$here/ephemeral-persistent")
[ -n "$tools" ] || { echo "FAIL: ephemeral-persistent names no initramfs-tools" >&2; exit 1; }
mkdir -p "$work/bin"
for t in $tools; do
  if [ "$t" = sh ]; then p=$(command -v bash); else p=$(command -v "$t"); fi
  [ -n "$p" ] || { echo "FAIL: $t not found on this host" >&2; exit 1; }
  ln -s "$p" "$work/bin/$t"
done
loops=()
map=ephemeral-test-$$
cleanup() {
  umount "$work/mnt" 2>/dev/null || true
  cryptsetup close "$map" 2>/dev/null || true
  for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null || true; done
  rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

disk() { # <file>: a 3-partition GPT disk, labelled as Kairos labels them; prints the loop device
  truncate -s 192M "$1"
  printf 'label: gpt\n size=32M, name=oem\n size=64M, name=state\n name=persistent\n' | sfdisk -q "$1"
  local l; l=$(losetup --show -fP "$1")
  loops+=("$l")
  mkfs.ext4 -q -L COS_OEM "${l}p1"; mkfs.ext4 -q -L COS_STATE "${l}p2"; mkfs.ext4 -q -L COS_PERSISTENT "${l}p3"
  echo "$l"
}
layout() { # a fresh cos-layout.env as 00_rootfs.yaml writes it for active mode
  cat > "$work/layout.env" <<'ENV'
VOLUMES="LABEL=COS_PERSISTENT:/usr/local"
OVERLAY="tmpfs:25%"
RW_PATHS="/var /etc /srv"
PERSISTENT_STATE_PATHS="/etc/ssh /home /opt /root /var/log"
ENV
}
boot() { # <candidates>: one run of the script, as at one boot
  layout
  env -i PATH="$work/bin" EPHEMERAL_LAYOUT="$work/layout.env" EPHEMERAL_STATE_DIR="$work/state" \
    EPHEMERAL_MAP="$map" EPHEMERAL_CANDIDATES="$1" "$work/bin/sh" "$here/ephemeral-persistent"
}
sums() { sha256sum "${1}p1" "${1}p2" | cut -d' ' -f1 | tr '\n' ' '; }
labels() { grep -ao COS_PERSISTENT "$1" | wc -l; } # <device>: the label's occurrences in the clear
zero_blocks() { # <device>: the all-zero 4 KiB blocks past the mark's MiB
  dd if="$1" bs=1M skip=1 2>/dev/null | od -An -v -tx1 -w4096 | grep -cvE '[1-9a-f]' || true
}

l=$(disk "$work/a.img")
before=$(sums "$l")
[ "$(labels "${l}p3")" -ge 2 ] || fail "the fixture's COS_PERSISTENT has no backup superblock: the test would prove nothing"

# Boot 1: the install's COS_PERSISTENT is found, marked and replaced.
boot "${l}p1 ${l}p2 ${l}p3" || fail "boot 1 refused: $(cat "$work/state/ephemeral-persistent" 2>/dev/null)"
grep -qx 'VOLUMES="LABEL=COS_PERSISTENT:/usr/local"' "$work/layout.env" || fail "boot 1 left VOLUMES as: $(grep VOLUMES "$work/layout.env")"
grep -q '^PERSISTENT_STATE_PATHS=' "$work/layout.env" || fail "boot 1 dropped the state paths"
[ "$(cut -d' ' -f1 "$work/state/ephemeral-persistent")" = encrypted ] || fail "boot 1 recorded $(cat "$work/state/ephemeral-persistent")"
[ "$(blkid -o value -s LABEL "/dev/mapper/$map")" = COS_PERSISTENT ] || fail "no COS_PERSISTENT filesystem on the mapping"
[ "$(cryptsetup status "$map" | awk '/cipher:/ {print $2}')" = aes-xts-plain64 ] || fail "the mapping's cipher is not aes-xts-plain64"
[ "$(cryptsetup status "$map" | awk '/keysize:/ {print $2}')" = 512 ] || fail "the mapping's key is not 512 bits (AES-256-XTS)"
[ -z "$(blkid -p -o value -s LABEL "${l}p3" 2>/dev/null)" ] || fail "the raw partition still carries a filesystem label"
mkdir -p "$work/mnt"; mount "/dev/mapper/$map" "$work/mnt"
secret="mediatore-ephemeral-canary-$RANDOM$RANDOM"
for _ in $(seq 64); do echo "$secret"; done > "$work/mnt/canary"; sync
umount "$work/mnt"; cryptsetup close "$map"
grep -qa "$secret" "${l}p3" && fail "boot 1's data is readable on the raw partition"
[ "$(labels "${l}p3")" = 0 ] || fail "the install's filesystem survives on the raw partition ($(labels "${l}p3") COS_PERSISTENT labels: its backup superblocks)"
z=$(zero_blocks "${l}p3"); [ "$z" = 0 ] || fail "$z blocks past the mark were never written: a copy shows which blocks a boot used"
echo "boot 1: COS_PERSISTENT marked and replaced by a new COS_PERSISTENT on AES-256-XTS under a boot key; nothing it wrote is on the disk in the clear, nothing of the install's filesystem is left, every block past the mark is ciphertext"

# Boot 2: found by its mark, a new key, an empty filesystem.
boot "${l}p1 ${l}p2 ${l}p3" || fail "boot 2 refused: $(cat "$work/state/ephemeral-persistent")"
[ "$(cut -d' ' -f2 "$work/state/ephemeral-persistent")" = "${l}p3" ] || fail "boot 2 chose $(cat "$work/state/ephemeral-persistent")"
mount "/dev/mapper/$map" "$work/mnt"
[ ! -e "$work/mnt/canary" ] || fail "boot 2 sees boot 1's file"
umount "$work/mnt"; cryptsetup close "$map"
[ "$(sums "$l")" = "$before" ] || fail "the OEM or state partition changed"
echo "boot 2: found by its mark, a fresh empty filesystem; OEM and state untouched"

# Fail closed: no candidate at all.
if boot "${l}p1 ${l}p2"; then fail "a boot with no persistent partition succeeded"; fi
grep -q '^VOLUMES=' "$work/layout.env" && fail "the refused boot left a VOLUMES line"
grep -q '^PERSISTENT_STATE_PATHS=' "$work/layout.env" && fail "the refused boot left the state paths bound to the disk"
grep -qx 'RW_PATHS="/var /etc /srv /home /opt /root /usr/local"' "$work/layout.env" || fail "the refused boot did not put /usr/local on tmpfs"
[ "$(cut -d' ' -f1 "$work/state/ephemeral-persistent")" = tmpfs ] || fail "the refusal was not recorded"
[ -e "/dev/mapper/$map" ] && fail "a refused boot opened a mapping"
echo "refused, no candidate: $(cut -d' ' -f2- "$work/state/ephemeral-persistent")"

# Fail closed: two marked partitions (a cloned disk attached beside the first).
cp "$work/a.img" "$work/b.img"; l2=$(losetup --show -fP "$work/b.img"); loops+=("$l2")
if boot "${l}p3 ${l2}p3"; then fail "a boot with two marked partitions succeeded"; fi
grep -q 'two partitions carry the mark' "$work/state/ephemeral-persistent" || fail "two marks recorded as: $(cat "$work/state/ephemeral-persistent")"
echo "refused, two marks: $(cut -d' ' -f2- "$work/state/ephemeral-persistent")"

# Never a partition that is neither marked nor COS_PERSISTENT.
c=$(disk "$work/c.img"); e2label "${c}p3" OTHER
csum=$(sha256sum "${c}p3" | cut -d' ' -f1)
if boot "${c}p1 ${c}p2 ${c}p3"; then fail "a boot formatted a partition that was neither marked nor COS_PERSISTENT"; fi
[ "$(sha256sum "${c}p3" | cut -d' ' -f1)" = "$csum" ] || fail "an unmarked, unlabelled partition was written"
echo "refused, no COS_PERSISTENT and no mark: the other partitions untouched"

# A first boot that stopped before its mark (power lost during the fill): the head is cleared,
# no mark is written. The next boot refuses it and writes nothing, never takes it as done.
d=$(disk "$work/d.img"); dd if=/dev/zero of="${d}p3" bs=512 count=2048 conv=notrunc 2>/dev/null
dsum=$(sha256sum "${d}p3" | cut -d' ' -f1)
if boot "${d}p1 ${d}p2 ${d}p3"; then fail "a boot took a partition whose first boot stopped before the mark"; fi
grep -q 'no COS_PERSISTENT filesystem and no marked partition' "$work/state/ephemeral-persistent" || fail "an unfinished first boot recorded as: $(cat "$work/state/ephemeral-persistent")"
[ "$(sha256sum "${d}p3" | cut -d' ' -f1)" = "$dsum" ] || fail "a boot wrote to a partition whose first boot stopped before the mark"
echo "refused, a first boot stopped before its mark: nothing written"

echo "PASS: ephemeral-persistent (ADR-0105 decision 4)"
