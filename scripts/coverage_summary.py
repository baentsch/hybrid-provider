#!/usr/bin/env python3
# Copyright 2026 hybrid-provider contributors
# SPDX-License-Identifier: Apache-2.0
"""Per-test results summary from ctest's LastTest.log, and a regression check.

Not code coverage (that is the gcov job, "Code coverage" in ci.yml): this
tracks what each test reports it checked.

A test can keep passing while it silently stops exercising rows (a peer that
no longer loads, a component that went missing, a new skip path). ctest only
sees pass/fail, so compare what each test reports it did instead:

  summarize LOG -o OUT.json
      One record per test: ctest status and, where the test prints one, its
      own summary (passed / total / failed / skipped). ctest writes every
      test's full output to build/Testing/Temporary/LastTest.log on every run,
      so no -V is needed.

  compare BASE.json NEW.json [--summary FILE] [--warn-only]
      Regression = a test of BASE missing from NEW, a test whose passed count
      dropped, or whose skipped count rose. New tests and gains are listed, not
      failures. Exit 1 on a regression unless --warn-only. A markdown report
      goes to stdout and, with --summary, is appended to FILE
      (e.g. $GITHUB_STEP_SUMMARY).

The summary formats the suite prints are listed in PATTERNS; a test printing
none of them is tracked by its ctest status alone.
"""

import argparse
import json
import re
import sys

# (regex, mapping of its groups to fields). Tried in order on every line of a
# test's output; the LAST matching line of the first pattern that matches wins
# (a test may print per-section results before its final one). "passed" may be
# derived as total - failures where a test reports only checks and failures.
PATTERNS = [
    # "Results: 94/94 passed, 0 failed, 2 skipped" (verb varies: passed/matched;
    # "failed" / "skipped" parts optional; text may follow)
    (re.compile(r"Results:\s*(\d+)/(\d+)\s+\w+"
                r"(?:,\s*(\d+)\s+failed)?(?:,\s*(\d+)\s+skipped)?"),
     ("passed", "total", "failed", "skipped")),
    # CLI scenario harness: "passed: 16   failed: 0   skipped: 0"
    (re.compile(r"passed:\s*(\d+)\s+failed:\s*(\d+)\s+skipped:\s*(\d+)"),
     ("passed", "failed", "skipped")),
    # entry-guard sweep: "12155 checks, 0 failures"
    (re.compile(r"(\d+)\s+checks,\s*(\d+)\s+failures"),
     ("total", "failed")),
    # sizes: "checked 136 hybrids, skipped 1 (...), 0 mismatches"
    (re.compile(r"checked\s+(\d+)\s+\w+,\s*skipped\s+(\d+).*?(\d+)\s+mismatches"),
     ("total", "skipped", "failed")),
]

# Coverage guard: one "Checked ..." line per origin scanned, summed.
CHECKED_RE = re.compile(r"Checked\s+(.*?);\s*(\d+)\s+missing")


def parse_counts(output):
    lines = output.splitlines()
    for rx, fields in PATTERNS:
        hits = [m for m in (rx.search(l) for l in lines) if m]
        if not hits:
            continue
        rec = {f: (int(v) if v is not None else None)
               for f, v in zip(fields, hits[-1].groups())}
        if rec.get("passed") is None and rec.get("total") is not None:
            rec["passed"] = rec["total"] - (rec.get("failed") or 0)
        return rec
    checked = [m for m in (CHECKED_RE.search(l) for l in lines) if m]
    if checked:
        total = sum(sum(int(n) for n in re.findall(r"(\d+)", m.group(1)))
                    for m in checked)
        missing = sum(int(m.group(2)) for m in checked)
        return {"total": total, "passed": total - missing, "failed": missing}
    return {}


def summarize(log_path):
    text = open(log_path, errors="replace").read()
    tests = {}
    # Blocks start "N/M Testing: name"; output sits between "Output:" and
    # "<end of output>"; status is "Test Passed." / "Test Failed." etc.
    for block in re.split(r"\n(?=\d+/\d+ Testing: )", text):
        m = re.match(r"\d+/\d+ Testing: (\S+)", block)
        if not m:
            continue
        name = m.group(1)
        out = re.search(r"Output:\n-+\n(.*?)<end of output>", block, re.S)
        status = re.search(r"\nTest (Passed|Failed|Not Run)", block)
        rec = {"status": status.group(1) if status else "unknown"}
        rec.update(parse_counts(out.group(1) if out else ""))
        tests[name] = rec
    return tests


def compare(base, new):
    """Returns (regressions, notes): lists of markdown table rows."""
    regressions, notes = [], []
    for name in sorted(set(base) | set(new)):
        b, n = base.get(name), new.get(name)
        if n is None:
            regressions.append(f"| {name} | test missing | | |")
            continue
        if b is None:
            notes.append(f"| {name} | new test | | {n.get('passed')} passed |")
            continue
        for field, worse in (("passed", lambda o, x: x < o),
                             ("skipped", lambda o, x: x > o)):
            o, x = b.get(field), n.get(field)
            if o is None or x is None or o == x:
                continue
            row = f"| {name} | {field} | {o} | {x} |"
            (regressions if worse(o, x) else notes).append(row)
    return regressions, notes


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summarize")
    s.add_argument("log")
    s.add_argument("-o", "--output", required=True)
    c = sub.add_parser("compare")
    c.add_argument("base")
    c.add_argument("new")
    c.add_argument("--summary")
    c.add_argument("--warn-only", action="store_true")
    args = ap.parse_args()

    if args.cmd == "summarize":
        tests = summarize(args.log)
        with open(args.output, "w") as f:
            json.dump(tests, f, indent=1, sort_keys=True)
        print(f"{len(tests)} tests summarized "
              f"({sum(1 for t in tests.values() if 'passed' in t)} with counts)")
        return 0

    base = json.load(open(args.base))
    new = json.load(open(args.new))
    regressions, notes = compare(base, new)
    head = "| test | what | main | this run |\n|---|---|---|---|"
    rep = ["## Test results vs main"]
    if regressions:
        rep += ["", "**Regressions**" + (" (allowed)" if args.warn_only else ""),
                "", head] + regressions
    if notes:
        rep += ["", "Gains / new tests", "", head] + notes
    if not regressions and not notes:
        rep += ["", f"No change across {len(new)} tests."]
    report = "\n".join(rep) + "\n"
    sys.stdout.write(report)
    if args.summary:
        with open(args.summary, "a") as f:
            f.write(report)
    return 1 if regressions and not args.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
