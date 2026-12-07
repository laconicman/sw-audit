#!/usr/bin/env python3
"""Judge one foreign CI report for sw-audit ingest.

Usage: ingest.py <format> <report> --summary <out>
       [--tree DIR --tool NAME --findings FILE]
       ingest.py tools-tsv <file>
       ingest.py compare-coverage <other-record.json>

Formats: "diagnostics-text" (the "file:line[:col]: severity: message
[id]" text cppcheck --template=gcc, GCC and clang-tidy print), "junit"
(a JUnit XML test report, parsed by junit_summary.py), "cobertura" (a
Cobertura XML coverage report) and "llvm-cov-text" (the table llvm-cov
report prints). "tools-tsv" is not a report format: it validates a
declared tool identity file - one "name<TAB>path<TAB>version" line per
tool, the shape of the tool lines in logs/versions.txt - and prints
the validated lines back. "compare-coverage" is not a report format
either: it compares the coverage metrics on stdin ("name<TAB>int"
lines, the record_metrics contract) with another check's record.

For "diagnostics-text" the optional --tree/--tool/--findings triple
writes the check's findings list (see tools/findings.py): located
findings get a tree-relative file when it resolves inside --tree and
keep the printed path otherwise, unlocated ones get file "-"; the
column is the diagnostic's or 0. The "findings" metric counts the
list's lines; it is emitted only when the list is written.

ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.1
(paraphrase: every tool is under configuration management so that it can be fully identified - name, version, variant and configuration)

Prints on stdout a verdict line "<VERDICT>\t<detail>" followed by
"<metric>\t<integer>" lines, and writes a deterministic summary to
--summary. Exit 0 on a judged report, 1 when the report cannot be
read, 2 on bad arguments, 3 when the findings list cannot be
written.
"""

import argparse
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cppcheck_summary import (  # noqa: E402
    CHECKERS_REPORT_ID, INCOMPLETE_IDS)
import criteria  # noqa: E402
import findings  # noqa: E402
import junit_summary  # noqa: E402

VERDICTS = ("OK", "FINDINGS", "FAIL", "ERROR")

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")

# file:line[:col]: severity: message [id] - the located diagnostic;
# the file may carry a drive letter (C:\... or C:/...) and the
# severity may be the two-word "fatal error"
LOCATED_RE = re.compile(
    r"^(?P<file>[A-Za-z]:[\\/][^:]*|[^:\s][^:]*):(?P<line>\d+):"
    r"(?:(?P<col>\d+):)?\s*"
    r"(?P<sev>fatal error|error|warning|style|performance|"
    r"portability|information):\s*(?P<msg>.*?)(?:\s+\[(?P<id>[^\]\s]+)\])?\s*$")
# severity: message [id] - a diagnostic with a check id but no
# file:line; it must be counted, never dropped. Every located
# severity is accepted; the [id] stays required
UNLOCATED_RE = re.compile(
    r"^(?P<sev>error|warning|style|performance|portability|"
    r"information):\s*(?P<msg>.*?)\s+"
    r"\[(?P<id>[^\]\s]+)\]\s*$")
# fatal error: message [id] - a fatal diagnostic stops the analysis;
# it is a finding and incomplete, with or without a check id
FATAL_UNLOCATED_RE = re.compile(
    r"^(?P<sev>fatal error):\s*(?P<msg>.*?)"
    r"(?:\s+\[(?P<id>[^\]\s]+)\])?\s*$")
# The safety net for diagnostic headers neither shape understood. One
# matcher finds the FIRST severity word at a header position: as few
# "prefix:" parts as possible (tool name, file, line, column - at
# most four), then at most two words, then note:, error: or warning:.
# A note header is context whatever its message quotes; an error or
# warning header ("cc1: fatal error: ...", "<word> error: ...") that
# no shape parsed is counted. Indented source excerpts never match.
_HEADER_RE = re.compile(
    r"^(?:[^\s:][^:]*:\s*){0,4}?(?:[A-Za-z-]+ ){0,2}?"
    r"(?P<sev>note|error|warning):\s")


def strip_ansi(text):
    return _ANSI_RE.sub("", text)


def _checkers_text(msg):
    """'Active checkers: 5/975' -> '5/975' (the same trimming
    cppcheck_summary.py applies); the raw message when the prefix
    is absent."""
    msg = msg or ""
    pos = msg.find("Active checkers")
    if pos >= 0:
        text = msg[pos + len("Active checkers"):].lstrip(" :")
        if text:
            return text
    return msg


def parse_diagnostics(path):
    """-> (located, unlocated, unparsed, active_checkers): lists of
    finding dicts, the diagnostic-looking lines neither shape
    understood, and the checkersReport text or None. Every line is
    context unless it matches a diagnostic shape or the severity
    token safety net; 'note:' lines and everything else are
    ignored."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    located = []
    unlocated = []
    unparsed = []
    active = None
    for line in strip_ansi(text).splitlines():
        m = LOCATED_RE.match(line)
        if m:
            if m.group("id") == CHECKERS_REPORT_ID:
                if active is None:
                    active = _checkers_text(m.group("msg"))
                continue
            located.append({
                "file": m.group("file"),
                "line": int(m.group("line")),
                "col": int(m.group("col")) if m.group("col") else None,
                "sev": m.group("sev"),
                "msg": m.group("msg"),
                "id": m.group("id")})
            continue
        m = UNLOCATED_RE.match(line) or FATAL_UNLOCATED_RE.match(line)
        if m:
            if m.group("id") == CHECKERS_REPORT_ID:
                if active is None:
                    active = _checkers_text(m.group("msg"))
                continue
            unlocated.append({
                "file": None, "line": 0, "col": None,
                "sev": m.group("sev"), "msg": m.group("msg"),
                "id": m.group("id")})
            continue
        m = _HEADER_RE.match(line)
        if m and m.group("sev") != "note":
            unparsed.append(line)
    return located, unlocated, unparsed, active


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


def cmd_diagnostics(path, summary_path, tree=None, findings_path=None,
                    tool=None):
    try:
        located, unlocated, unparsed, active = \
            parse_diagnostics(path)
    except ValueError as exc:
        print(f"ingest.py: {exc}", file=sys.stderr)
        return 1
    all_findings = located + unlocated
    # a fatal error stopped the analysis wherever it appeared; an
    # id-less one is named by the token fatal-error in the detail
    incomplete = [f for f in all_findings
                  if f["sev"] == "fatal error"
                  or (f["id"] or "") in INCOMPLETE_IDS]
    n_loc = len(located)
    n_unl = len(unlocated)
    n_inc = len(incomplete)
    n_unp = len(unparsed)

    if n_inc or n_unp:
        verdict = "ERROR"
        detail = ""
        if n_inc:
            ids = sorted({f["id"] or "fatal-error"
                          for f in incomplete})
            detail = ("analysis incomplete: " + ", ".join(ids)
                      + f" ({n_inc} diagnostics)")
        if n_unp:
            tail = (f"{n_unp} diagnostic-like lines not "
                    "understood")
            detail = f"{detail}; {tail}" if detail else tail
    elif all_findings:
        verdict = "FINDINGS"
        detail = (f"{len(all_findings)} findings ({n_unl} without a "
                  "location)")
    else:
        verdict = "OK"
        detail = "no diagnostics"

    # the findings list covers the same located+unlocated set the
    # verdict counts; a located file that resolves inside --tree is
    # listed tree-relative, anything else keeps the printed path
    n_findings = None
    if findings_path is not None:
        if tree is None or tool is None:
            print("ingest.py: --findings needs --tree and --tool",
                  file=sys.stderr)
            return 2
        rows = []
        for f in located:
            rel = findings.tree_rel(tree, f["file"])
            rows.append((rel if rel is not None else f["file"],
                         f["line"], f["col"] or 0, f["id"] or "-",
                         findings.clean_message(f["msg"])))
        for f in unlocated:
            rows.append(("-", f["line"], 0, f["id"] or "-",
                         findings.clean_message(f["msg"])))
        try:
            n_findings = findings.write_findings(
                tool, tree, rows, findings_path)
        except Exception as exc:
            print(f"ingest.py: cannot write findings list: {exc}",
                  file=sys.stderr)
            return 3

    metrics = [("findings_located", n_loc),
               ("findings_unlocated", n_unl),
               ("incomplete", n_inc),
               ("unparsed", n_unp)]
    if n_findings is not None:
        metrics.append(("findings", n_findings))

    lines = [f"{name}: {value}" for name, value in metrics]
    lines.append(f"active checkers: {active if active else 'not reported'}")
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
    lines.append("diagnostic-like lines not understood:")
    if unparsed:
        for ln in unparsed:
            lines.append("  " + ln)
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


# --- coverage formats -------------------------------------------------
#
# ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
# (paraphrase: the verification plan must define the objective
# evidence needed to confirm the extent of testing - a published
# coverage report is that evidence; two published numbers for one
# measurement that disagree are not objective evidence of either, so
# same_as reports the disagreement and does not pick one)
#
# Both formats reduce to the same metric pairs the engine's own cov
# step records - lines/branches/functions covered and total - and the
# same verdict shape: ERROR when no lines were measured, else OK with
# the cov step's "lines C/T, branches C/T[, functions C/T]" detail.
# There is no FINDINGS/FAIL: thresholds are the criteria step's
# business, not ingest's.

# metric pairs a coverage report can carry, in the fixed order they
# are compared, detailed and summarised
_COV_PAIRS = ("lines", "branches", "functions")


def _cov_int(text, what):
    """-> int of a strictly non-negative decimal attribute or table
    cell; raises ValueError."""
    if not re.fullmatch(r"\d+", text):
        raise ValueError(f"{what} {text!r} is not a non-negative "
                         "integer")
    return int(text)


def _cov_pair(c, t, what):
    """-> (covered, total) after the covered <= total check."""
    if c > t:
        raise ValueError(f"{what}: covered {c} exceeds total {t}")
    return c, t


def _cov_percent(covered, total):
    """'C/T (P.PP %)' truncated like criteria._percent; a zero total
    has no percent, so it prints bare 'C/T'."""
    if total == 0:
        return f"{covered}/{total}"
    return criteria._percent(covered, total)


def _coverage_result(fmt, pairs, warning_lines, summary_path):
    """pairs: {thing: (covered, total)} with 'lines' always present;
    warning_lines: list of verbatim warning lines or None (not a
    llvm-cov-text report). -> exit code; prints the verdict contract
    and writes the summary."""
    metrics = []
    for key in _COV_PAIRS:
        if key in pairs:
            c, t = pairs[key]
            metrics += [(key + "_covered", c), (key + "_total", t)]
    if warning_lines is not None:
        metrics.append(("warnings", len(warning_lines)))

    lc, lt = pairs["lines"]
    if lt == 0:
        verdict = "ERROR"
        detail = "no lines in the report"
    else:
        verdict = "OK"
        parts = [f"lines {lc}/{lt}"]
        for key in ("branches", "functions"):
            if key in pairs:
                c, t = pairs[key]
                parts.append(f"{key} {c}/{t}")
        detail = ", ".join(parts)

    lines = [fmt]
    for key in _COV_PAIRS:
        if key in pairs:
            c, t = pairs[key]
            lines.append(f"{key}: {_cov_percent(c, t)}")
    if warning_lines is not None:
        lines += warning_lines
    _write_summary(summary_path, "\n".join(lines) + "\n")

    print(f"{verdict}\t{detail}")
    for name, value in metrics:
        print(f"{name}\t{value}")
    return 0


def parse_cobertura(path):
    """-> {'lines': (c, t), 'branches': (c, t)|None}; raises
    ValueError with a one-line reason."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    # a DOCTYPE may carry an external identifier only - expat never
    # fetches it; an internal subset or any entity declaration is
    # rejected before parsing. The entity test covers the whole
    # file: a quoted ">" inside the external identifier would end the
    # scanned declaration early and hide the subset behind it.
    upper = raw.upper()
    pos = upper.find(b"<!DOCTYPE")
    if pos >= 0:
        end = raw.find(b">", pos)
        decl = raw[pos:end if end >= 0 else len(raw)]
        if b"[" in decl or b"<!ENTITY" in upper:
            raise ValueError(
                f"{path}: DOCTYPE with internal subset or entities")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"{path}: not XML: {exc}")
    if root.tag.rsplit("}", 1)[-1] != "coverage":
        raise ValueError(f"{path}: root element is not coverage")

    def attr(name, required):
        value = root.get(name)
        if value is None:
            if required:
                raise ValueError(f"{path}: missing {name} attribute")
            return None
        return _cov_int(value, f"{path}: {name}")

    lc = attr("lines-covered", True)
    lt = attr("lines-valid", True)
    pairs = {"lines": _cov_pair(lc, lt, "lines")}
    bc = attr("branches-covered", False)
    bt = attr("branches-valid", False)
    if (bc is None) != (bt is None):
        raise ValueError(f"{path}: branches-covered and "
                         "branches-valid must come as a pair")
    if bc is not None:
        pairs["branches"] = _cov_pair(bc, bt, "branches")
    return pairs


# column groups llvm-cov report can print: the total column, its
# "Missed" column (not always "Missed <Thing>") and a percent column
# (Cover or Executed). --show-instantiation-summary adds
# Instantiations, --show-mcdc-summary adds MC/DC Conditions; like
# Regions they are parsed for alignment but never recorded.
_LLVM_GROUPS = {
    "Regions": "Missed Regions",
    "Functions": "Missed Functions",
    "Lines": "Missed Lines",
    "Branches": "Missed Branches",
    "Instantiations": "Missed Insts.",
    "MC/DC Conditions": "Missed Conditions",
}
_LLVM_SKIP = frozenset(
    {"Regions", "Instantiations", "MC/DC Conditions"})
_LLVM_PCTS = ("Cover", "Executed")


def _is_divider(line):
    """A table divider: only '-' characters, at least 3."""
    s = line.strip()
    return len(s) >= 3 and set(s) == {"-"}


def parse_llvm_cov_text(path):
    """-> {'lines': (c, t), 'branches': (c, t)|None,
    'functions': (c, t)|None, 'warnings': [lines]}; raises ValueError
    with a one-line reason.

    The table is located by its structure, not by names alone - a
    source file may be called Filename.cpp or TOTAL: the header is
    the first line whose first column is exactly "Filename" and
    which a divider line follows; the aggregate row is the first
    non-empty line after the table's closing divider, and its first
    cell must be "TOTAL". Source rows between the dividers are not
    inspected."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    lines = strip_ansi(text).splitlines()
    header = None
    saw_filename = False
    for i in range(len(lines) - 1):
        cells = re.split(r" {2,}", lines[i].strip())
        if not cells or cells[0] != "Filename":
            continue
        saw_filename = True
        if _is_divider(lines[i + 1]):
            header = i
            break
    if header is None:
        if saw_filename:
            raise ValueError(f"{path}: no divider after the header "
                             "line")
        raise ValueError(f"{path}: no header line")
    hi = header
    warnings = [ln for ln in lines[:hi] if ln.startswith("warning:")]
    cols = re.split(r" {2,}", lines[hi].strip())
    # groups of three columns per measured thing
    groups = {}
    i = 1  # cols[0] is "Filename"
    while i < len(cols):
        thing = cols[i]
        missed = _LLVM_GROUPS.get(thing)
        if missed is None:
            raise ValueError(f"{path}: unexpected column {thing!r}")
        if thing in groups:
            raise ValueError(f"{path}: duplicate {thing} columns")
        if i + 2 >= len(cols) \
                or cols[i + 1] != missed \
                or cols[i + 2] not in _LLVM_PCTS:
            raise ValueError(f"{path}: malformed {thing} column group")
        groups[thing] = (i, i + 1)
        i += 3
    if "Lines" not in groups:
        raise ValueError(f"{path}: no Lines column group")
    ncols = len(cols)
    # llvm-cov prints one divider after the header and one before
    # the TOTAL row: the second divider closes the table, and the
    # aggregate row is the first non-empty line after it. Anything
    # further down - a footer with its own dashes or its own TOTAL -
    # is not part of the table
    dividers = [i for i in range(hi + 1, len(lines))
                if _is_divider(lines[i])]
    if len(dividers) < 2:
        raise ValueError(f"{path}: no divider before the TOTAL row")
    row = None
    for j in range(dividers[1] + 1, len(lines)):
        if lines[j].strip():
            row = lines[j]
            break
    if row is None:
        raise ValueError(f"{path}: no row after the closing divider")
    cells = re.split(r" {2,}", row.strip())
    if not cells or cells[0] != "TOTAL":
        raise ValueError(f"{path}: expected a TOTAL row after the "
                         "closing divider")
    if len(cells) != ncols:
        raise ValueError(f"{path}: TOTAL row has {len(cells)} columns, "
                         f"header has {ncols}")
    pairs = {}
    for thing, (ti, mi) in groups.items():
        if thing in _LLVM_SKIP:
            continue  # alignment only; not recorded
        total = _cov_int(cells[ti], f"{path}: TOTAL {thing}")
        missed = _cov_int(cells[mi], f"{path}: TOTAL Missed {thing}")
        if missed > total:
            raise ValueError(f"{path}: TOTAL Missed {thing} {missed} "
                             f"exceeds {thing} {total}")
        pairs[thing.lower()] = (total - missed, total)
    return pairs, warnings


def cmd_cobertura(path, summary_path):
    try:
        pairs = parse_cobertura(path)
    except ValueError as exc:
        print(f"ingest.py: {exc}", file=sys.stderr)
        return 1
    return _coverage_result("cobertura", pairs, None, summary_path)


def cmd_llvm_cov_text(path, summary_path):
    try:
        pairs, warnings = parse_llvm_cov_text(path)
    except ValueError as exc:
        print(f"ingest.py: {exc}", file=sys.stderr)
        return 1
    return _coverage_result("llvm-cov-text", pairs, warnings,
                            summary_path)


_COV_COMPARE_PAIRS = ("lines", "branches", "functions")


def _metrics_dict(raw):
    """-> {name: int} of non-negative int metrics, or None."""
    if not isinstance(raw, dict):
        return None
    out = {}
    for name, value in raw.items():
        if type(value) is not int or value < 0:
            return None
        out[name] = value
    return out


def _cov_pairs_of(metrics):
    """-> {thing: (covered, total)} for the coverage pairs a metrics
    dict carries completely."""
    pairs = {}
    for key in _COV_COMPARE_PAIRS:
        c = metrics.get(key + "_covered")
        t = metrics.get(key + "_total")
        if type(c) is int and type(t) is int and c >= 0 and t >= 0:
            pairs[key] = (c, t)
    return pairs


def cmd_compare_coverage(argv):
    """compare-coverage <other-record.json>: the declaring check's
    coverage metrics arrive on stdin as 'name<TAB>int' lines. Prints
    'RESULT\t<same|differs|cannot|nothing>' and, for differs, a
    'TEXT\t<pair> <own> vs <other>, ...' line in the fixed pair
    order."""
    if len(argv) != 1:
        print("usage: ingest.py compare-coverage <other-record.json>",
              file=sys.stderr)
        return 2
    own = {}
    for line in sys.stdin.read().splitlines():
        if not line:
            continue
        name, sep, value = line.partition("\t")
        if not sep:
            print(f"ingest.py: bad metric line {line!r}",
                  file=sys.stderr)
            return 2
        try:
            own[name] = int(value)
        except ValueError:
            print(f"ingest.py: bad metric value {value!r}",
                  file=sys.stderr)
            return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        rec = None
    other = _metrics_dict(rec.get("metrics")) if isinstance(
        rec, dict) else None
    if not other:
        # the named check has no usable metrics - it ended ERROR or
        # its record is unreadable
        print("RESULT\tcannot")
        return 0
    own_pairs = _cov_pairs_of(own)
    other_pairs = _cov_pairs_of(other)
    common = [k for k in _COV_COMPARE_PAIRS
              if k in own_pairs and k in other_pairs]
    if not common:
        print("RESULT\tnothing")
        return 0
    diffs = [k for k in common if own_pairs[k] != other_pairs[k]]
    if not diffs:
        print("RESULT\tsame")
        return 0
    text = ", ".join(
        f"{k} {own_pairs[k][0]}/{own_pairs[k][1]} vs "
        f"{other_pairs[k][0]}/{other_pairs[k][1]}"
        for k in diffs)
    print("RESULT\tdiffers")
    print(f"TEXT\t{text}")
    return 0


def _write_summary(path, text):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


# tools-tsv: one "name<TAB>path<TAB>version" line per tool - the shape
# of the tool lines in logs/versions.txt. name is the tool's
# identifier, path where it ran from (a binary path or an image
# reference, "-" when the producer does not know it), version its
# version string; every field non-empty, no control characters, name
# unique within the file.
TOOLS_TSV_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9+._-]*")
TOOLS_TSV_MAX_BYTES = 64 * 1024


def _has_cntrl(text):
    """Unicode category Cc: below 0x20 and 0x7f-0x9f."""
    return any(ord(c) < 32 or 0x7f <= ord(c) <= 0x9f for c in text)


def parse_tools_tsv(path):
    """-> the validated lines of a tools-tsv file; raises ValueError
    with a one-line reason on any violation."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(TOOLS_TSV_MAX_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    if len(raw) > TOOLS_TSV_MAX_BYTES:
        raise ValueError(f"{path}: larger than 64 KiB")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"{path}: not UTF-8")
    if "\r" in text:
        raise ValueError(f"{path}: contains CR")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # the final newline is optional
    if not lines:
        raise ValueError(f"{path}: empty")
    seen = set()
    for line in lines:
        if line == "":
            raise ValueError(f"{path}: empty line")
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError(
                f"{path}: line is not name<TAB>path<TAB>version")
        name, tpath, version = fields
        if not name or not tpath or not version:
            raise ValueError(f"{path}: empty field")
        if _has_cntrl(name) or _has_cntrl(tpath) \
                or _has_cntrl(version):
            raise ValueError(f"{path}: control character")
        if not TOOLS_TSV_NAME_RE.fullmatch(name):
            raise ValueError(f"{path}: bad tool name {name!r}")
        if name in seen:
            raise ValueError(f"{path}: duplicate tool {name!r}")
        seen.add(name)
    return lines


def cmd_tools_tsv(argv):
    if len(argv) != 1:
        print("usage: ingest.py tools-tsv <file>", file=sys.stderr)
        return 2
    try:
        lines = parse_tools_tsv(argv[0])
    except ValueError as exc:
        print(f"ingest.py: {exc}", file=sys.stderr)
        return 1
    # raw UTF-8 bytes, not the stdout text encoding: the record must
    # carry the declared text exactly whatever PYTHONIOENCODING says
    sys.stdout.buffer.write(
        ("\n".join(lines) + "\n").encode("utf-8"))
    return 0


def main(argv):
    if argv[:1] == ["tools-tsv"]:
        return cmd_tools_tsv(argv[1:])
    if argv[:1] == ["compare-coverage"]:
        return cmd_compare_coverage(argv[1:])
    ap = argparse.ArgumentParser(
        prog="ingest.py",
        description="judge one foreign CI report for sw-audit ingest")
    ap.add_argument(
        "format",
        choices=("diagnostics-text", "junit", "cobertura",
                 "llvm-cov-text"))
    ap.add_argument("report")
    ap.add_argument("--summary", required=True)
    ap.add_argument("--tree")
    ap.add_argument("--tool")
    ap.add_argument("--findings")
    args = ap.parse_args(argv)

    if args.format == "diagnostics-text":
        return cmd_diagnostics(args.report, args.summary,
                               tree=args.tree,
                               findings_path=args.findings,
                               tool=args.tool)
    if args.tree is not None or args.tool is not None \
            or args.findings is not None:
        print("ingest.py: --tree/--tool/--findings apply only to "
              "diagnostics-text", file=sys.stderr)
        return 2
    if args.format == "junit":
        return cmd_junit(args.report, args.summary)
    if args.format == "cobertura":
        return cmd_cobertura(args.report, args.summary)
    return cmd_llvm_cov_text(args.report, args.summary)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
