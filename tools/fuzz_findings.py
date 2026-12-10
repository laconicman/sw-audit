#!/usr/bin/env python3
"""Sanitizer report entries -> findings rows for the fuzz step.

Usage: fuzz_findings.py --tree DIR

stdin carries san_report_entries --cols output (the "  kind" /
"    path:line:col" blocks of lib/common.sh). stdout carries one TSV
row per report for findings.py write: file, line, col, rule, message.

file/line/col are the report's location when it resolves to a regular
file inside --tree, else "-"/0/0. An unlocated row carries the target
name in its message, so findings of different targets never share a
fingerprint. rule is "asan:<kind>" for 'AddressSanitizer: <kind>',
"lsan:leak" for LeakSanitizer and "ubsan" for 'runtime error:' lines;
anything else gets the rule "sanitizer". message is the report
headline with addresses normalised - no input names, absolute paths
or pids.
"""

import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import findings  # noqa: E402

_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_LOC_COLON_RE = re.compile(r"^(.*):([0-9]+):([0-9]+)$")
_LOC_LINE_RE = re.compile(r"^(.*):([0-9]+)$")
# ubsan messages carry the runtime operand values; they are not part
# of the finding, so every number outside single-quoted text (quoted
# type names are static facts) collapses to N before the row is built
_UBSAN_NUM_RE = re.compile(r"-?\d+")
_QUOTED_RE = re.compile(r"('[^']*')")


def _ubsan_message(message):
    parts = _QUOTED_RE.split(message)
    for i in range(0, len(parts), 2):
        parts[i] = _UBSAN_NUM_RE.sub("N", parts[i])
    return "".join(parts)


def _rule(kind):
    """-> (rule, message-headline) for one report kind line."""
    message = findings.clean_message(_ADDR_RE.sub("0xADDR", kind))
    if kind.startswith("AddressSanitizer:"):
        body = kind[len("AddressSanitizer:"):].lstrip(" :")
        name = body.split()[0] if body.split() else "-"
        return f"asan:{name}", message
    if kind.startswith("LeakSanitizer"):
        return "lsan:leak", message
    if kind.startswith("runtime error:"):
        return "ubsan", message
    return "sanitizer", message


def _loc_path_line_col(loc):
    """-> (path, line, col) from a 'path:line[:col]' location."""
    m = _LOC_COLON_RE.match(loc)
    if m:
        return m.group(1), int(m.group(2)), int(m.group(3))
    m = _LOC_LINE_RE.match(loc)
    if m:
        return m.group(1), int(m.group(2)), 0
    return None, 0, 0


def _resolve(tree, path):
    """-> tree-relative file of path when it resolves to a regular
    file inside the tree, else None."""
    rel = findings.tree_rel(tree, path)
    if rel is None:
        return None
    real = os.path.realpath(os.path.join(
        os.path.realpath(tree), rel))
    if not os.path.isfile(real):
        return None
    return rel


def main(argv):
    ap = argparse.ArgumentParser(
        prog="fuzz_findings.py",
        description="sanitizer report entries -> findings TSV rows")
    ap.add_argument("--tree", required=True)
    ap.add_argument("--target")
    args = ap.parse_args(argv)

    tree_real = os.path.realpath(args.tree)
    rows = []
    kind = None
    loc = None

    def emit():
        nonlocal kind, loc
        if kind is None:
            return
        rule, message = _rule(kind)
        if rule == "ubsan":
            message = _ubsan_message(message)
        file, line, col = "-", 0, 0
        if loc:
            path, lno, cno = _loc_path_line_col(loc)
            if path is not None:
                rel = _resolve(tree_real, path)
                if rel is not None:
                    file, line, col = rel, lno, cno
        if file == "-" and args.target:
            message += " in target " + args.target
        rows.append((file, line, col, rule, message))
        kind = None
        loc = None

    for raw in sys.stdin:
        line = raw.rstrip("\n")
        if line.startswith("  ") and not line.startswith("    "):
            emit()
            kind = line[2:]
        elif line.startswith("    ") and kind is not None:
            loc = line[4:]
    emit()

    rows = list(dict.fromkeys(rows))
    for file, line, col, rule, message in rows:
        sys.stdout.write("\t".join(
            [file, str(line), str(col), rule, message]) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
