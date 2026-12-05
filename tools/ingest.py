#!/usr/bin/env python3
"""Judge one foreign CI report for sw-audit ingest.

Usage: ingest.py <format> <report> --summary <out>

Formats: "diagnostics-text" (the "file:line[:col]: severity: message
[id]" text cppcheck --template=gcc, GCC and clang-tidy print) and
"junit" (a JUnit XML test report, parsed by junit_summary.py).

Prints on stdout a verdict line "<VERDICT>\t<detail>" followed by
"<metric>\t<integer>" lines, and writes a deterministic summary to
--summary. Exit 0 on a judged report, 1 when the report cannot be
read, 2 on bad arguments.
"""

import argparse
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cppcheck_summary import INCOMPLETE_IDS  # noqa: E402
import junit_summary  # noqa: E402

VERDICTS = ("OK", "FINDINGS", "FAIL", "ERROR")

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

# file:line[:col]: severity: message [id] - the located diagnostic
LOCATED_RE = re.compile(
    r"^(?P<file>[^:\s][^:]*):(?P<line>\d+):"
    r"(?:(?P<col>\d+):)?\s*"
    r"(?P<sev>error|warning|style|performance|portability|"
    r"information):\s*(?P<msg>.*?)(?:\s+\[(?P<id>[^\]\s]+)\])?\s*$")
# severity: message [id] - a diagnostic with a check id but no
# file:line; it must be counted, never dropped
UNLOCATED_RE = re.compile(
    r"^(?P<sev>error|warning):\s*(?P<msg>.*?)\s+"
    r"\[(?P<id>[^\]\s]+)\]\s*$")

SEVERITIES = ("error", "warning", "style", "performance",
              "portability", "information")


def strip_ansi(text):
    return _ANSI_RE.sub("", text)


def parse_diagnostics(path):
    """-> (located, unlocated): lists of finding dicts. Every line is
    context unless it matches a diagnostic shape; 'note:' lines and
    everything else are ignored."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    located = []
    unlocated = []
    for line in strip_ansi(text).splitlines():
        m = LOCATED_RE.match(line)
        if m:
            located.append({
                "file": m.group("file"),
                "line": int(m.group("line")),
                "col": int(m.group("col")) if m.group("col") else None,
                "sev": m.group("sev"),
                "msg": m.group("msg"),
                "id": m.group("id")})
            continue
        m = UNLOCATED_RE.match(line)
        if m:
            unlocated.append({
                "file": None, "line": 0, "col": None,
                "sev": m.group("sev"), "msg": m.group("msg"),
                "id": m.group("id")})
    return located, unlocated


def finding_key(f):
    return (f["file"], f["line"], f["col"] or 0, f["id"] or "",
            f["msg"])


def finding_line(f):
    """'file:line:col: sev: msg [id]' - col and [id] omitted when
    absent."""
    head = f"{f['file']}:{f['line']}"
    if f["col"] is not None:
        head += f":{f['col']}"
    head += f": {f['sev']}: {f['msg']}"
    if f["id"]:
        head += f" [{f['id']}]"
    return head


def unlocated_groups(unlocated):
    """-> sorted '<count> x sev: msg [id]' entries: identical
    unlocated diagnostics collapse to a count, sorted by (id, msg)."""
    groups = {}
    for f in unlocated:
        key = (f["sev"], f["msg"], f["id"])
        groups[key] = groups.get(key, 0) + 1
    return sorted(
        ((n, sev, msg, fid) for (sev, msg, fid), n in groups.items()),
        key=lambda g: (g[3] or "", g[2]))


def cmd_diagnostics(path, summary_path):
    try:
        located, unlocated = parse_diagnostics(path)
    except ValueError as exc:
        print(f"ingest.py: {exc}", file=sys.stderr)
        return 1
    findings = located + unlocated
    incomplete = [f for f in findings
                  if (f["id"] or "") in INCOMPLETE_IDS]
    n_loc = len(located)
    n_unl = len(unlocated)
    n_inc = len(incomplete)

    if n_inc:
        ids = sorted({f["id"] for f in incomplete})
        verdict = "ERROR"
        detail = ("analysis incomplete: " + ", ".join(ids)
                  + f" ({n_inc} diagnostics)")
    elif findings:
        verdict = "FINDINGS"
        detail = (f"{len(findings)} findings ({n_unl} without a "
                  "location)")
    else:
        verdict = "OK"
        detail = "no diagnostics"

    metrics = [("findings_located", n_loc),
               ("findings_unlocated", n_unl),
               ("incomplete", n_inc)]

    lines = [f"{name}: {value}" for name, value in metrics]
    lines.append("incomplete analysis:")
    if incomplete:
        for f in sorted(
                (f for f in incomplete if f["file"] is not None),
                key=finding_key):
            lines.append("  " + finding_line(f))
        for f in sorted(
                (f for f in incomplete if f["file"] is None),
                key=lambda f: (f["id"] or "", f["msg"])):
            tail = f"{f['sev']}: {f['msg']}"
            if f["id"]:
                tail += f" [{f['id']}]"
            lines.append(f"  - {tail}")
    else:
        lines.append("  none")
    lines.append("findings:")
    if located:
        for f in sorted(located, key=finding_key):
            lines.append("  " + finding_line(f))
    else:
        lines.append("  none")
    lines.append("findings without a location:")
    if unlocated:
        for n, sev, msg, fid in unlocated_groups(unlocated):
            line = f"{n} x {sev}: {msg}"
            if fid:
                line += f" [{fid}]"
            lines.append("  " + line)
    else:
        lines.append("  none")
    _write_summary(summary_path, "\n".join(lines) + "\n")

    print(f"{verdict}\t{detail}")
    for name, value in metrics:
        print(f"{name}\t{value}")
    return 0


def cmd_junit(path, summary_path):
    try:
        tests, failures, errors, skipped, rows = \
            junit_summary.summarize(path)
    except (OSError, ET.ParseError) as exc:
        print(f"ingest.py: cannot read {path}: {exc}",
              file=sys.stderr)
        return 1
    if tests == 0:
        verdict = "ERROR"
        detail = "no tests in the report"
    elif failures + errors:
        verdict = "FAIL"
        detail = (f"{failures} failures, {errors} errors of "
                  f"{tests} tests")
    else:
        verdict = "OK"
        detail = f"{tests} tests, {skipped} skipped"
    metrics = [("tests", tests), ("failures", failures),
               ("errors", errors), ("skipped", skipped)]

    lines = [f"tests {tests}, failures {failures}, errors {errors}, "
             f"skipped {skipped}"]
    lines += [f"{name} {v}" for name, v in rows]
    _write_summary(summary_path, "\n".join(lines) + "\n")

    print(f"{verdict}\t{detail}")
    for name, value in metrics:
        print(f"{name}\t{value}")
    return 0


def _write_summary(path, text):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def main(argv):
    ap = argparse.ArgumentParser(
        prog="ingest.py",
        description="judge one foreign CI report for sw-audit ingest")
    ap.add_argument("format", choices=("diagnostics-text", "junit"))
    ap.add_argument("report")
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)

    if args.format == "diagnostics-text":
        return cmd_diagnostics(args.report, args.summary)
    return cmd_junit(args.report, args.summary)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
