#!/usr/bin/env python3
# Copyright (c) 2026 Erick Bourgeois, mediatore
# SPDX-License-Identifier: Apache-2.0
#
# Refuse a cache restored on the release path (`make release-cache-check`). A release builds
# cold from the lockfile and the pinned bases: no step of a job that runs on `release` may
# restore a cache another ref wrote. Caches are shared across refs of the repository, so a
# job on main could otherwise choose what the release compiles, signs and attests.
#
# For every workflow that runs on `release` (and every workflow such a job calls), every job
# and step that can run on that event is refused when it:
#
#   - uses rust/cache-cargo, actions/cache (or /restore), or Swatinem/rust-cache;
#   - passes `cache-from:` anything but an expression that is '' on release, of the form
#     ${{ github.event_name != 'release' && '<value>' || '' }};
#   - passes a setup action's `cache:` input anything but '' or false.
#
# A job or step is off the release path only when its `if:` says so in a shape read here:
# every `||` branch holds `github.event_name != 'release'` or `github.event_name == '<x>'`
# for an x other than release, as one of its `&&` terms. Any other `if:` counts as running
# on release: fail closed.
#
# The workflows are read line by line in the shape this repository writes them (two-space
# indentation, one-line `if:` values), with no YAML library, so the check runs on any host.
#
# Usage: release-cache-check.py [--root DIR]   (default: the current directory)

import os
import re
import sys

CACHE_ACTIONS = re.compile(
    r"(^|/)(rust/cache-cargo|actions/cache(/restore)?|Swatinem/rust-cache)@"
)
EMPTY_ON_RELEASE = re.compile(
    r"^\$\{\{\s*github\.event_name\s*!=\s*'release'\s*&&\s*'[^']*'\s*\|\|\s*''\s*\}\}$"
)
TERM = re.compile(r"^\(?\s*github\.event_name\s*(==|!=)\s*'([a-z_]+)'\s*\)?$")


def strip_expr(value):
    value = value.strip()
    if value.startswith("${{") and value.endswith("}}"):
        value = value[3:-2]
    return value.strip()


def excludes_release(cond):
    """Whether `if: cond` is false on a release event, in the shapes read here."""
    if cond is None:
        return False
    expr = strip_expr(unquote(cond))
    if "(" in expr.replace("(github", "github"):
        return False
    for branch in expr.split("||"):
        excluded = False
        for term in branch.split("&&"):
            m = TERM.match(term.strip())
            if not m:
                continue
            op, event = m.groups()
            if (op == "!=" and event == "release") or (op == "==" and event != "release"):
                excluded = True
        if not excluded:
            return False
    return True


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def indent_of(line):
    return len(line) - len(line.lstrip(" "))


def strip_comment(value):
    # A ` #` outside quotes starts a comment; the values read here hold no quoted `#`.
    in_quote = None
    for i, c in enumerate(value):
        if c in "'\"":
            in_quote = None if in_quote == c else (in_quote or c)
        elif c == "#" and in_quote is None and (i == 0 or value[i - 1] == " "):
            return value[:i].rstrip()
    return value.rstrip()


def parse(path):
    """The triggers and the jobs of one workflow: {job: {"if", "uses", "line", "steps": [...]}}."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
    triggers = set()
    jobs = {}
    section = None
    job = None
    step = None
    in_steps = False
    in_with = False
    for no, raw in enumerate(lines, 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = indent_of(raw)
        text = strip_comment(raw.strip())
        if ind == 0:
            key = text.split(":", 1)[0].strip("\"'")
            section = key
            job = step = None
            if key == "on" and ":" in text and text.split(":", 1)[1].strip():
                # `on: [push, release]` or `on: release`
                for t in re.split(r"[\[\],\s]+", text.split(":", 1)[1]):
                    if t:
                        triggers.add(t)
            continue
        if section == "on" and ind == 2:
            triggers.add(text.rstrip(":").split(":", 1)[0].strip())
            continue
        if section != "jobs":
            continue
        if ind == 2:
            name = text.rstrip(":").strip()
            job = {"if": None, "uses": None, "line": no, "steps": []}
            jobs[name] = job
            step = None
            in_steps = False
            continue
        if job is None:
            continue
        if ind == 4:
            in_steps = text.startswith("steps:")
            step = None
            key, _, value = text.partition(":")
            if key == "if":
                job["if"] = value.strip()
            elif key == "uses":
                job["uses"] = value.strip()
            continue
        if not in_steps:
            continue
        if ind == 6 and text.startswith("- "):
            step = {"if": None, "uses": None, "with": {}, "line": no, "name": None}
            job["steps"].append(step)
            in_with = False
            text = text[2:]
            ind = 8
        if step is None:
            continue
        if ind == 8:
            key, _, value = text.partition(":")
            in_with = key == "with"
            if key in ("if", "uses", "name"):
                step[key] = value.strip()
            continue
        if ind == 10 and in_with:
            key, _, value = text.partition(":")
            step["with"][key.strip()] = (value.strip(), no)
    return triggers, jobs


def main():
    root = "."
    args = sys.argv[1:]
    while args:
        if args[0] == "--root" and len(args) > 1:
            root = args[1]
            args = args[2:]
        else:
            print(f"release-cache-check: unknown argument {args[0]}", file=sys.stderr)
            return 2
    wf_dir = os.path.join(root, ".github", "workflows")
    files = sorted(
        f for f in os.listdir(wf_dir) if f.endswith(".yaml") or f.endswith(".yml")
    )
    parsed = {f: parse(os.path.join(wf_dir, f)) for f in files}

    # The release workflows, then every workflow a job of theirs calls, to a fixed point.
    reachable = {f for f, (triggers, _) in parsed.items() if "release" in triggers}
    if not reachable:
        print("release-cache-check: no workflow runs on release; is the trigger parsed?")
        return 1
    changed = True
    while changed:
        changed = False
        for f in list(reachable):
            for job in parsed[f][1].values():
                uses = job["uses"] or ""
                m = re.match(r"^\./\.github/workflows/([^@\s]+)$", unquote(uses))
                if m and not excludes_release(job["if"]) and m.group(1) not in reachable:
                    if m.group(1) in parsed:
                        reachable.add(m.group(1))
                        changed = True

    errors = []
    checked = 0
    for f in sorted(reachable):
        for name, job in parsed[f][1].items():
            if excludes_release(job["if"]):
                continue
            for step in job["steps"]:
                if excludes_release(step["if"]):
                    continue
                checked += 1
                where = f"{f}:{step['line']} ({name})"
                uses = unquote(step["uses"] or "")
                if CACHE_ACTIONS.search(uses):
                    errors.append(
                        f"{where}: {uses.split('@')[0]} restores a cache on release; "
                        "give the step `if: github.event_name != 'release'`"
                    )
                for key, (value, no) in step["with"].items():
                    value = unquote(value)
                    if key == "cache-from" and value and not EMPTY_ON_RELEASE.match(value):
                        errors.append(
                            f"{f}:{no} ({name}): cache-from '{value}' is read on release; "
                            "make it ${{ github.event_name != 'release' && '<value>' || '' }}"
                        )
                    if key == "cache" and value not in ("", "false"):
                        errors.append(
                            f"{f}:{no} ({name}): cache '{value}' is restored on release"
                        )
    for e in errors:
        print(f"release-cache-check: {e}")
    if errors:
        return 1
    print(
        f"release-cache-check: ok ({', '.join(sorted(reachable))}: {checked} steps run on release, none restores a cache)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
