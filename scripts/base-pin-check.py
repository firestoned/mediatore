#!/usr/bin/env python3
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a container base taken by a moving tag (`make base-pin-check`). Every image a
# tracked Dockerfile builds FROM is pinned by digest, so what a build compiles in, copies
# from or ships is what the repository names, and a tag moved upstream changes nothing
# until a reviewed pin bump (Dependabot's docker updates) says so:
#
#   FROM <image>     the reference carries @sha256:<64 hex>
#   FROM ${ARG}      the ARG's default carries @sha256:<64 hex>
#   ARG *_IMG, *_IMAGE, *_BASE, and any ARG a FROM names: the default carries a digest
#
# Allowed without one: `scratch`, a stage of the same file (by name, or `<prefix>-${ARG}`
# where the file declares a stage starting `<prefix>-`), and the ARGs in ALLOWED_TAGS with
# why. An allowance that covers nothing is an error.
#
# Usage: base-pin-check.py [--root DIR]   (default: the current directory)

import os
import re
import subprocess
import sys

# (file, ARG): allowed as a tag. VM_BASE is the VM base this repository builds itself
# (image/base/Dockerfile, pinned by digest); CI passes the digest it pushed in the same run
# and `make guest-image` / `make gateway-image` the local build, so the default is only the
# fallback of a hand-run docker build.
ALLOWED_TAGS = {
    ("image/Dockerfile", "VM_BASE"),
    ("image/gateway/Dockerfile", "VM_BASE"),
}

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
ARG_REF = re.compile(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$")
STAGE_REF = re.compile(r"^([A-Za-z0-9_.-]+-)\$\{[A-Za-z_][A-Za-z0-9_]*\}$")


def dockerfiles(root):
    if not os.path.exists(os.path.join(root, ".git")):
        return walk(root)
    try:
        out = subprocess.run(
            ["git", "-C", root, "ls-files", "--", "*Dockerfile", "*Dockerfile.*", "*.Dockerfile"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
        if out:
            return sorted(out)
    except (OSError, subprocess.CalledProcessError):
        pass
    return walk(root)


def walk(root):
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in ("target", ".git", "node_modules")]
        for f in files:
            if f == "Dockerfile" or f.startswith("Dockerfile.") or f.endswith(".Dockerfile"):
                found.append(os.path.relpath(os.path.join(d, f), root))
    return sorted(found)


def instructions(path):
    """(keyword, arguments, line) for each ARG and FROM, continuation lines joined."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    out = []
    buf, start = "", 0
    for no, line in enumerate(lines, 1):
        s = line.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = no
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        parts = buf.split(None, 1)
        kw = parts[0].upper()
        if kw in ("ARG", "FROM"):
            out.append((kw, parts[1] if len(parts) > 1 else "", start))
        buf = ""
    return out


def check(root, path):
    errors = []
    ins = instructions(os.path.join(root, path))
    args = {}
    stages = set()
    froms = []
    for kw, rest, no in ins:
        if kw == "ARG":
            name, eq, value = rest.partition("=")
            args[name.strip()] = (value.strip().strip("\"'") if eq else "", no)
        else:
            words = [w for w in rest.split() if not w.startswith("--")]
            if len(words) >= 3 and words[1].upper() == "AS":
                stages.add(words[2])
            froms.append((words[0] if words else "", no))
    from_args = set()
    for ref, no in froms:
        if ref == "scratch" or ref in stages:
            continue
        m = STAGE_REF.match(ref)
        if m and any(s.startswith(m.group(1)) for s in stages):
            continue
        m = ARG_REF.match(ref)
        if m:
            from_args.add(m.group(1))
            if m.group(1) not in args:
                errors.append(f"{path}:{no}: FROM {ref} names an ARG the file does not declare")
            continue
        if not DIGEST.search(ref):
            errors.append(f"{path}:{no}: FROM {ref} is a moving tag; pin it as <tag>@sha256:<digest>")
    for name, (value, no) in sorted(args.items()):
        if not (name.endswith(("_IMG", "_IMAGE", "_BASE")) or name in from_args):
            continue
        if DIGEST.search(value) or (path, name) in ALLOWED_TAGS:
            continue
        errors.append(f"{path}:{no}: ARG {name}={value} is a moving tag; pin it as <tag>@sha256:<digest>")
    return errors


def main():
    root = "."
    args = sys.argv[1:]
    while args:
        if args[0] == "--root" and len(args) > 1:
            root, args = args[1], args[2:]
        else:
            print(f"base-pin-check: unknown argument {args[0]}", file=sys.stderr)
            return 2
    files = dockerfiles(root)
    if not files:
        print("base-pin-check: no Dockerfile found")
        return 1
    errors = []
    for f in files:
        errors += check(root, f)
    for f, name in sorted(ALLOWED_TAGS):
        p = os.path.join(root, f)
        if not os.path.exists(p) or not any(
            kw == "ARG" and rest.split("=", 1)[0].strip() == name for kw, rest, _ in instructions(p)
        ):
            errors.append(f"the allowance {f} {name} covers nothing; remove it")
    for e in errors:
        print(f"base-pin-check: {e}")
    if errors:
        return 1
    print(f"base-pin-check: ok ({len(files)} Dockerfiles, every base by digest)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
