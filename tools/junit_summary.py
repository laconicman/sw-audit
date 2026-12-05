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


def summarize(path):
    """-> (tests, failures, errors, skipped, rows) of a JUnit report;
    rows are (name, verdict) sorted by name. Raises OSError or
    ET.ParseError on an unreadable or malformed report."""
    root = ET.parse(path).getroot()
    tests = failures = errors = skipped = 0
    rows = []
    for case in root.iter():
        if _local(case.tag) != "testcase":
            continue
        name = case.get("name") or "?"
        has_failure = has_error = has_skipped = False
        for child in case:
            kind = _local(child.tag)
            if kind == "failure":
                has_failure = True
            elif kind == "error":
                has_error = True
            elif kind == "skipped":
                has_skipped = True
        # one verdict per case, error > failure > skipped > passed,
        # and exactly one counter per case however many outcome
        # children it carries. ctest marks DISABLED tests
        # status="disabled" and no outcome child; GoogleTest marks
        # disabled tests status="notrun" (result="suppressed") -
        # none of them ran, so they count as skipped
        if has_error:
            verdict = "error"
        elif has_failure:
            verdict = "failed"
        elif (has_skipped or case.get("status") in ("disabled",
                                                    "notrun")
              or case.get("result") == "suppressed"):
            verdict = "skipped"
        else:
            verdict = "passed"
        tests += 1
        if verdict == "error":
            errors += 1
        elif verdict == "failed":
            failures += 1
        elif verdict == "skipped":
            skipped += 1
        rows.append((name, verdict))
    rows.sort()
    return tests, failures, errors, skipped, rows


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
        tests, failures, errors, skipped, rows = summarize(args[0])
    except (OSError, ET.ParseError) as exc:
        print(f"cannot read {args[0]}: {exc}", file=sys.stderr)
        return 1
    if totals_only:
        print(tests, failures, errors, skipped)
        return 0
    print(f"tests {tests}, failures {failures}, errors {errors}, skipped {skipped}")
    for name, verdict in rows:
        print(f"{name} {verdict}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
