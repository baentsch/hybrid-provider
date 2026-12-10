#!/usr/bin/env python3
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Duplication guard for the C sources (issue #244), run by CI.

Compares a tree with its base (--base REV, in CI the merge base with main)
over the provider sources (top-level *.c) and the tests (test/*.c), using
lizard's copy-paste detector (lizard -Eduplicate). It counts the lines in the
duplicate blocks (every copy after the first) rather than using lizard's rate:
the rate's denominator is the whole code base, so removing a copy can raise
it, while the line count only falls. A scope fails when its count is higher
than on the base. Nothing is stored, so a change that removes duplication is
the new baseline at once.

lizard can under-report a copy: a ~500-line file copied with renamed
identifiers once showed up as a single 8-line block. Any increase fails, so
such a copy still fails here; the listed blocks and the diff show its size.

A change that must add duplication says why in its PR and passes with
--warn-only (CI: "[duplication-ok]" in the commit message or the PR label
duplication-ok). Without --base the script only reports.

Usage: python3 scripts/check-duplication.py [--base REV] [--warn-only]
       (needs lizard==1.24.0)
"""
import argparse
import glob
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPES = (("provider", "*.c"), ("tests", "test/*.c"))


def measure(root, pattern):
    """(files, duplicate blocks, duplicated lines, lizard's rate) for
    `pattern` under `root`. A block is a list of (file, first, last line)."""
    files = sorted(os.path.relpath(f, root)
                   for f in glob.glob(os.path.join(root, pattern)))
    if not files:
        sys.exit(f"no files match {pattern} under {root}")
    out = subprocess.run([sys.executable, "-m", "lizard", "-Eduplicate"]
                         + [os.path.join(root, f) for f in files],
                         capture_output=True, text=True, check=False)
    tail = out.stdout[out.stdout.find("Duplicates"):]
    rate = re.search(r"Total duplicate rate: ([\d.]+)%", tail)
    if rate is None:            # its exit status counts warnings, not errors
        sys.exit("lizard failed (pip install lizard==1.24.0):\n" + out.stderr)
    blocks = []
    for text in tail.split("Duplicate block:")[1:]:
        locs = [(os.path.relpath(f, root), int(a), int(b)) for f, a, b
                in re.findall(r"^(\S+):(\d+) ~ (\d+)$", text, re.M)]
        if len(locs) > 1:
            blocks.append(locs)
    lines = sum(b - a + 1 for locs in blocks for _, a, b in locs[1:])
    return files, blocks, lines, rate.group(1)


def export(rev, into):
    """Tree `rev` of this repository, unpacked under `into`."""
    tar = subprocess.run(["git", "-C", ROOT, "archive", rev],
                         capture_output=True, check=False)
    if tar.returncode != 0:
        sys.exit(f"git archive {rev} failed:\n" + tar.stderr.decode())
    with tarfile.open(fileobj=io.BytesIO(tar.stdout)) as t:
        t.extractall(into, filter="data")


def differs(base_root, f):
    """Whether `f` is new or changed against the base."""
    old = os.path.join(base_root, f)
    if not os.path.exists(old):
        return True
    with open(old, "rb") as a, open(os.path.join(ROOT, f), "rb") as b:
        return a.read() != b.read()


def check_scope(scope, pattern, base_root):
    """Report one scope; 1 if it adds duplication, else 0."""
    files, blocks, lines, rate = measure(ROOT, pattern)
    print(f"{scope}: {len(files)} files, {lines} duplicated lines "
          f"(lizard rate {rate}%)")
    if base_root is None:
        return 0
    _, _, base_lines, _ = measure(base_root, pattern)
    print(f"  base: {base_lines} duplicated lines")
    if lines <= base_lines:
        return 0
    print(f"  FAIL: {lines - base_lines} more duplicated lines than the base;"
          f" the blocks in new or changed files:")
    touched = {f for f in files if differs(base_root, f)}
    for locs in blocks:
        if any(f in touched for f, _, _ in locs):
            print("    " + ", ".join(f"{f}:{a}-{b}" for f, a, b in locs))
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", help="git revision to compare with")
    ap.add_argument("--warn-only", action="store_true",
                    help="report failures but exit 0 (justified duplication)")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        base_root = None
        if args.base:
            export(args.base, tmp)
            base_root = tmp
        fails = sum(check_scope(scope, pattern, base_root)
                    for scope, pattern in SCOPES)
    if fails and args.warn_only:
        print("duplication-ok: failures reported, not enforced")
        return 0
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
