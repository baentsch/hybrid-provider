#!/usr/bin/env python3
#
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
#
"""Check the spec revisions this repository cites and the vectors it vendors.

    python3 scripts/check-spec-drift.py [pins] [inventory] [vendored] [upstream]

With no argument, all four checks run.

  pins      (offline) every "<draft>-<rev>" citation in a tracked file names a
            draft pinned in test/spec_pins.txt, at the pinned revision, and
            every pin is cited. Catches a bump that missed a citation, and a
            revision cited without a pin.
  inventory (offline) every data file under test/ is either vendored or
            listed in NOT_VENDORED below. A vendored file declares itself with
            a "regenerate: python3 test/regen_<x>.py [args] > <itself>" line,
            so a copy added by hand, with no script to regenerate it, fails
            here. Every test/regen_*.py must be named by such a line, and
            every NOT_VENDORED entry must match a file.
  vendored  (network) each vendored file equals what its regeneration script
            produces at the pinned revision. Catches a hand-edited or
            corrupted file, and a pin bumped without regenerating.
  upstream  (network) the IETF datatracker lists no newer revision of a pinned
            draft, and does not list it as published as an RFC. A newer
            revision is a prompt to evaluate a bump, not to chase it: the
            vectors only compare at a matched revision. Vectors pinned to a
            commit rather than a revision tag (a "source: <owner>/<repo>
            <commit> <path>..." line in a vendored file) can change while the
            draft revision stays: the check also flags a newer commit on the
            repository's default branch that changes one of those paths.

Exit status: 0 = in sync, 1 = drift (report on stdout), 2 = tooling error.
Run weekly by .github/workflows/spec-drift.yml, which opens an issue on drift.
"""
import difflib
import fnmatch
import json
import os
import re
import subprocess
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "test"))
import spec_pins  # noqa: E402

PINS_FILE = os.path.relpath(spec_pins.PATH, ROOT)
DATATRACKER = "https://datatracker.ietf.org/doc/%s/doc.json"

# A draft citation with a revision: the draft name, then "-NN". The name needs
# a segment after "draft-", so a bare "draft-19" (a peer's revision in prose,
# with no name to check it against) is not a citation.
CITATION = re.compile(r"\b(draft-[a-z0-9]+(?:-[a-z0-9]+)+)"
                      r"-([0-9]{2})(?![a-z0-9])")
REGENERATE = re.compile(
    r"regenerate: python3 (test/regen_\w+\.py)((?: [^\s>]+)*) > (\S+)")
REGEN_SCRIPT = re.compile(r"test/regen_\w+\.py")
# A vendored file's source pinned to a commit: "source: <owner>/<repo>
# <40-hex commit> <path> ...". Sources pinned to a revision tag do not match.
COMMIT_SOURCE = re.compile(r"source: ([\w.-]+/[\w.-]+) ([0-9a-f]{40})\b(.*)")
GITHUB_API = "https://api.github.com/repos/%s"

# Tracked files under test/ that are data but not copied from a spec, each with
# what it is. Any other data file there has to declare itself vendored. Code
# and prose (CODE) are not data.
NOT_VENDORED = {
    "test/spec_pins.txt": "the pins themselves",
    "test/oqs_pins.env": "the liboqs / oqs-provider pair we build against",
    "test/pkcs11_pins.env": "the pkcs11-provider / Kryoptic pair we test with",
    "test/lsan.supp": "our LeakSanitizer suppressions",
    "test/tsan.supp": "our ThreadSanitizer suppressions",
    "test/corpus/*": "hand-made malformed decoder fuzz seeds (docs/FUZZING.md)",
}
CODE = (".c", ".h", ".py", ".sh", ".md")


class ToolingError(Exception):
    pass


def tracked():
    """Every tracked path."""
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-z"], check=True,
                         capture_output=True).stdout.decode()
    return [p for p in out.split("\0") if p]


def tracked_texts():
    """(path, text) of every tracked text file."""
    for path in tracked():
        try:
            with open(os.path.join(ROOT, path), "rb") as f:
                data = f.read()
        except OSError:
            continue        # tracked but deleted in the working tree
        if b"\0" in data:
            continue        # binary
        yield path, data.decode("utf-8", "replace")


def check_pins(pins):
    if not pins:
        raise ToolingError("%s pins nothing" % PINS_FILE)
    report, cited, count = [], set(), 0
    for path, text in tracked_texts():
        if path == PINS_FILE:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for m in CITATION.finditer(line):
                name, rev = m.groups()
                count += 1
                pin = pins.get(name)
                if pin is None:
                    report.append("%s:%d: %s-%s is not pinned in %s"
                                  % (path, n, name, rev, PINS_FILE))
                elif rev != pin.rev:
                    report.append("%s:%d: cites %s-%s, pinned at -%s"
                                  % (path, n, name, rev, pin.rev))
                else:
                    cited.add(name)
    for name in pins:
        if name not in cited:
            report.append("%s: %s is pinned but cited nowhere at -%s"
                          % (PINS_FILE, name, pins[name].rev))
    return report, "%d citations of %d pins" % (count, len(pins))


def clip(line, width=160):
    return line if len(line) <= width else line[:width] + " ..."


def vendored_files():
    """(path, script, args) of each file declaring itself vendored."""
    vendored = []
    for path, text in tracked_texts():
        for m in REGENERATE.finditer(text):
            script, args, target = m.groups()
            if target == path:      # other lines only quote a command
                vendored.append((path, script, args.split()))
    if not vendored:
        raise ToolingError("no vendored file declares a 'regenerate:' line")
    return vendored


def not_vendored(path):
    return next((pat for pat in NOT_VENDORED if fnmatch.fnmatch(path, pat)),
                None)


def check_inventory():
    vendored = vendored_files()
    declared = {p for p, _, _ in vendored}
    paths = tracked()
    data = [p for p in paths
            if p.startswith("test/") and not p.endswith(CODE)]
    report = []
    for path in data:
        listed = not_vendored(path)
        if path in declared and listed:
            report.append("%s: declares itself vendored but matches "
                          "NOT_VENDORED %s" % (path, listed))
        elif path not in declared and not listed:
            report.append("%s: a data file that is neither vendored (no "
                          "'regenerate:' line naming itself) nor listed in "
                          "NOT_VENDORED in %s" % (path, os.path.relpath(
                              os.path.abspath(__file__), ROOT)))
    for pat in NOT_VENDORED:
        if not any(fnmatch.fnmatch(p, pat) for p in data):
            report.append("NOT_VENDORED %s matches no data file" % pat)
    scripts = {p for p in paths if REGEN_SCRIPT.fullmatch(p)}
    for script in sorted(scripts - {s for _, s, _ in vendored}):
        report.append("%s: no vendored file names it in a 'regenerate:' line"
                      % script)
    return report, "%d data files under test/, %d vendored" % (
        len(data), len(declared))


def check_vendored():
    vendored = vendored_files()
    report = []
    for path, script, args in vendored:
        run = subprocess.run([sys.executable, os.path.join(ROOT, script)] + args,
                             capture_output=True, cwd=ROOT)
        if run.returncode != 0:
            raise ToolingError("%s %s failed:\n%s" % (
                script, " ".join(args), run.stderr.decode(errors="replace")))
        with open(os.path.join(ROOT, path), "rb") as f:
            have = f.read().decode(errors="replace").splitlines()
        want = run.stdout.decode(errors="replace").splitlines()
        if have != want:
            diff = list(difflib.unified_diff(have, want, path, "regenerated",
                                             lineterm="", n=0))
            report.append("%s differs from the output of %s at its pin:"
                          % (path, " ".join([script] + args)))
            report += [clip(d) for d in diff[:40]]
            if len(diff) > 40:
                report.append("... (%d more diff lines)" % (len(diff) - 40))
            report.append("Fix: python3 %s > %s"
                          % (" ".join([script] + args), path))
    return report, "%d vendored files" % len(vendored)


def check_upstream(pins):
    report, drafts = [], [p for p in pins.values() if not p.rfc]
    if not drafts:
        raise ToolingError("%s pins no unpublished draft" % PINS_FILE)
    for pin in drafts:
        try:
            with urllib.request.urlopen(DATATRACKER % pin.name,
                                        timeout=30) as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            raise ToolingError("datatracker lookup of %s failed: %s"
                               % (pin.name, e))
        rfcs = ["RFC " + h["name"][3:] for h in doc.get("rev_history", [])
                if h.get("name", "").startswith("rfc")]
        if rfcs:
            report.append("%s (pinned at -%s) is published as %s: cite and "
                          "test against the RFC, and mark the pin with it."
                          % (pin.name, pin.rev, ", ".join(rfcs)))
        elif doc.get("rev") != pin.rev:
            report.append("%s: datatracker lists -%s, we pin -%s. Evaluate "
                          "the bump: diff the revisions, bump the pin, "
                          "regenerate, re-run the tests."
                          % (pin.name, doc.get("rev"), pin.rev))
    commit_report, n_commit = check_commit_sources()
    report += commit_report
    return report, ("%d drafts looked up, %d pinned as RFC skipped, "
                    "%d commit-pinned vector sources compared" % (
                        len(drafts), len(pins) - len(drafts), n_commit))


def github(path):
    """GET a GitHub REST path (GH_TOKEN, when set, lifts the rate limit)."""
    req = urllib.request.Request(GITHUB_API % path,
                                 headers={"Accept": "application/vnd.github+json"})
    if os.environ.get("GH_TOKEN"):
        req.add_header("Authorization", "Bearer " + os.environ["GH_TOKEN"])
    try:
        with urllib.request.urlopen(req, timeout=30) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise ToolingError("GitHub lookup of %s failed: %s" % (path, e))


def commit_sources():
    """(vendored file, repo, commit, [paths]) of each source pinned to a
    commit."""
    sources = []
    for path, _, _ in vendored_files():
        with open(os.path.join(ROOT, path)) as f:
            for line in f:
                m = COMMIT_SOURCE.search(line)
                if m:
                    paths = [t for t in m.group(3).split() if "/" in t]
                    if not paths:
                        raise ToolingError("%s: source line names no path: %s"
                                           % (path, line.strip()))
                    sources.append((path, m.group(1), m.group(2), paths))
    return sources


def check_commit_sources():
    """Flag a newer default-branch commit that changes a commit-pinned
    vendored source path."""
    report = []
    sources = commit_sources()
    for path, repo, pinned, paths in sources:
        branch = github(repo)["default_branch"]
        cmp = github("%s/compare/%s...%s" % (repo, pinned, branch))
        changed = sorted({f["filename"] for f in cmp.get("files", [])}
                         & set(paths))
        if cmp.get("behind_by"):
            report.append("%s: pinned %s commit %s is not on %s's history"
                          % (path, repo, pinned[:7], branch))
        elif changed:
            head = cmp["commits"][-1]
            report.append("%s: %s %s changes %s since the pinned %s (newest: "
                          "%s %s). Evaluate: diff the vectors, bump the "
                          "regen script's commit, regenerate, re-run the tests."
                          % (path, repo, branch, ", ".join(changed),
                             pinned[:7], head["sha"][:7],
                             head["commit"]["message"].splitlines()[0][:80]))
    return report, len(sources)


def main():
    checks = {"pins": lambda: check_pins(pins),
              "inventory": check_inventory,
              "vendored": check_vendored,
              "upstream": lambda: check_upstream(pins)}
    modes = sys.argv[1:] or list(checks)
    unknown = set(modes) - set(checks)
    if unknown:
        sys.exit("unknown check: %s" % ", ".join(sorted(unknown)))
    drift = False
    try:
        pins = spec_pins.load()
        for mode in modes:
            report, scope = checks[mode]()
            print("== %s: %s, %s" % (mode, "drift" if report else "in sync",
                                     scope))
            for line in report:
                print(line)
            drift |= bool(report)
    except (ToolingError, ValueError, OSError,
            subprocess.CalledProcessError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
