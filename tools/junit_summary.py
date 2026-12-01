#!/usr/bin/env python3
"""JUnit test report summary for sw-audit.

Usage: junit_summary.py [--totals] <file.xml>

Default output: first line "tests T, failures F, errors E, skipped S",
then one "name verdict" line per test, sorted by name. Times are not
printed. --totals prints only the four integers, for machine parsing.
"""

import sys
import xml.etree.ElementTree as ET


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def main():
    args = sys.argv[1:]
    totals_only = False
    if args[:1] == ["--totals"]:
        totals_only = True
        args = args[1:]
    if len(args) != 1:
        print("usage: junit_summary.py [--totals] <file.xml>",
              file=sys.stderr)
        return 2
    try:
        root = ET.parse(args[0]).getroot()
    except (OSError, ET.ParseError) as exc:
        print(f"cannot read {args[0]}: {exc}", file=sys.stderr)
        return 1

    tests = failures = errors = skipped = 0
    rows = []
    for case in root.iter():
        if _local(case.tag) != "testcase":
            continue
        name = case.get("name") or "?"
        verdict = "passed"
        # ctest marks DISABLED tests with status="disabled" and no
        # skipped element - they did not run, so count them skipped
        if case.get("status") == "disabled":
            verdict = "skipped"
            skipped += 1
        for child in case:
            kind = _local(child.tag)
            if kind == "failure":
                verdict = "failed"
                failures += 1
            elif kind == "error":
                verdict = "error"
                errors += 1
            elif kind == "skipped" and verdict == "passed":
                verdict = "skipped"
                skipped += 1
        tests += 1
        rows.append((name, verdict))

    rows.sort()
    if totals_only:
        print(tests, failures, errors, skipped)
        return 0
    print(f"tests {tests}, failures {failures}, errors {errors}, skipped {skipped}")
    for name, verdict in rows:
        print(f"{name} {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
