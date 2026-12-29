<!-- Copyright (c) 2026 Erick Bourgeois, mediatore -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR-0118: The jail's user has a name in the workload's own rootfs

**Status:** Accepted, implemented 2026-12-29 (`crates/mediatore-guest/src/passwd.rs`, `guest.rs`,
unit-tested, `crates/mediatore/tests/jail_exec_live.rs`) · **Date:** 2026-12-29 ·
**Amends:** [ADR-0021](0021-sandbox-filesystem-tmpfs-and-rootfs-from-the-registry.md) (the guest
adds to the unpacked rootfs) · **Depends on:**
[ADR-0101](0101-the-sandbox-username-carries-96-bits-of-the-subject-hash.md) (the sandbox uid)

## Context

The jail runs the workload as the claim's sandbox uid, a number the guest allocates on the VM
(ADR-0101). The workload's rootfs is the image's, unpacked by the guest onto the claim's tmpfs
(ADR-0021), and the image's `/etc/passwd` and `/etc/group` know nothing of that uid.

Programs that look up their own user then fail. Found live on 2026-12-28, in the
ADR-0058 campaign: PostgreSQL's `initdb` stops at `could not look up effective user ID 101: user
does not exist`, so PostgreSQL cannot run in the jail at all. The same `getpwuid(3)` lookup is made
by `whoami`, `id -un`, Python's `getpass.getuser()` when no login variable is set, OpenSSH's
client, and many installers. Workloads cannot fix it themselves, because `/etc` is read-only to
them (Landlock grants writes only to `/work`, `/tmp`, the home and `/dev/shm`), and the images that
ship `nss_wrapper` for arbitrary uids are few.

## Decision

1. **After the pull and before the jail starts, the guest names the jail's uid and gid in the
   rootfs's `/etc/passwd` and `/etc/group`.** It appends `sandbox:x:<uid>:<gid>:mediatore
   sandbox:/home/sandbox:/bin/sh` and `sandbox:x:<gid>:`. The name is the fixed `sandbox`, not
   the VM's `sb-` username, which carries 96 bits of the subject's hash (ADR-0101) that the
   workload has no need to see. The home is the jail's (`JAIL_HOME`). The shell is `/bin/sh`,
   which the workload can already run, so the field grants nothing.
2. **An entry the image already has for that uid or gid is kept as it is.** The guest appends
   only when no line's third field is the id, so an image that planned for the uid wins, and the
   guest never edits or removes a line of the image's.
3. **The guest writes only a regular file inside the rootfs, never through a link.** `etc` must be
   a directory and not a symlink (it is created, `0755`, when the image has none). `passwd` and
   `group` must be absent (created `0644`) or regular files, checked without following a link and
   opened with `O_NOFOLLOW`. A file over 1 MiB is not read. Any refusal or I/O error is logged at
   `warn` and the claim runs without the entry, exactly as it did before this ADR: the entry is
   a convenience for the workload, and its absence is no less safe.
4. **No new reach.** The files stay read-only to the workload (the rootfs is outside Landlock's
   writable set), and they are wiped with the rest of the claim's tmpfs, or frozen with it on a
   hold (ADR-0079).

## Security analysis (STRIDE)

| Threat | Before | After |
| --- | --- | --- |
| A hostile image makes `/etc/passwd` or `/etc` a symlink to a file of the VM (`/etc/shadow`, a unit), so the guest, as root, writes or reads outside the rootfs (T/I/E, TB-11) | The guest wrote nothing into the rootfs after the unpack | `etc` checked as a real directory, both files checked without following a link and opened `O_NOFOLLOW`; a link is refused and nothing is written (tests: the symlinked file, the symlinked `etc`) |
| A hostile image makes `/etc/passwd` a device, a FIFO or a directory, so the open blocks or acts on a device as root (D/E) | n/a | Only a regular file is opened (`symlink_metadata` first); anything else is refused |
| A hostile image makes `/etc/passwd` huge, so the guest's read exhausts its memory (D) | n/a | Files over 1 MiB are not read; the claim runs without the entry |
| A line the image wrote to look like the jail's entry (the name `sandbox` for another uid) misleads a lookup by name (S) | n/a | The workload's own identity is its uid, which the image cannot change; a name collision changes only what `getpwnam("sandbox")` returns inside the image's own files, which the image already controls |
| The workload rewrites the entry to change who it is (E) | n/a | The rootfs is read-only to it (Landlock), and its uid is set by the jail, not by the file |

## Post-quantum posture

No cryptography: two text files written in the rootfs. Nothing to record in roadmap 19.

## Consequences

- `crates/mediatore-guest/src/passwd.rs` (new): `name_jail_user`, called by `serve_claim` in
  `guest.rs` just before the jail's spec is built, its outcome logged with the uid and gid.
- Programs that look up their own user work in the jail, PostgreSQL's `initdb` among them; the
  docs say what the workload finds (`docs/guides/running-workloads.md`).
- The image's files gain one line each in the claim's copy only; the image itself is unchanged.
- An older guest runs as before: no entry, the lookup fails.

## Alternatives rejected

- **The VM's `sb-` username:** the name carries 96 bits of the subject's hash (ADR-0101), a stable
  identifier across the subject's claims that the workload would then read.
- **A generated file bound over `/etc/passwd` by nsjail:** it hides the image's own entries (root,
  the service users its programs expect), and building it means reading the image's file anyway.
- **`nss_wrapper` through `LD_PRELOAD`:** it needs the library in every image and an environment
  the jail does not set (the jail applies nothing of the image's configuration).
- **Leaving it to images:** most images cannot know the uid, which the guest allocates per claim.

## Tests

- Unit (`passwd.rs`): lines appended after the image's own, a missing final newline added first;
  an existing entry for the uid or gid kept unchanged byte for byte; `etc` and both files created
  with their modes for an image without them; a symlinked file and a symlinked `etc` refused
  with the target outside unchanged; a directory in place of the file refused; a file over the cap
  refused.
- Live (`make jail-live-test`): the workload in a real nsjail jail reads its own name from
  `getpwuid` and `getgrgid`.
