#!/usr/bin/env python3
"""Summarise a cppcheck XML report for the analyse scope.

Usage: cppcheck_summary.py [--verdict|--metrics|--findings]
<report.xml> <tree> <files.txt> <prefix>...

<files.txt> lists the translation units cppcheck reported as checked
(one tree-relative path per line); <prefix>... are the absolute analyse
directories (with trailing separator) that bound the reported scope.
cppcheck itself reads every translation unit of the build - the scope
restricts what is reported, not what is analysed.

Default mode prints the cppcheck version, the active-checkers line,
the number of files analysed, findings inside the scope grouped by id
and severity, findings outside the scope, the ids of analyses that did
not complete for in-scope files (ERROR input for the step), the ids of
incomplete analyses outside the scope (listed, not an error), and the
sorted per-finding list (tree-relative file:line:col severity id
message). --verdict prints one machine line instead:
"<findings-in-scope> <incomplete-in-scope-ids comma-separated or ->".
--findings prints the in-scope findings as TSV rows
"file<TAB>line<TAB>col<TAB>rule<TAB>message" for tools/findings.py.
--metrics prints "findings", "findings_outside" and "files"; its
findings count is the number of distinct TSV rows, which equals the
line count of the findings list. Exit 1 with a reason on stderr when
the report cannot be read.
"""

import os
import sys
import xml.etree.ElementTree as ET

# Error ids that mean a file was not (fully) analysed: syntaxError,
# internalError, preprocessorErrorDirective, noValidConfiguration,
# missingInclude (system includes are already suppressed by the step's
# arguments, so any missingInclude here is a real gap) and
# toomanyconfigs (partial analysis).
INCOMPLETE_IDS = {"syntaxError", "internalError",
                  "preprocessorErrorDirective", "noValidConfiguration",
                  "missingInclude", "toomanyconfigs"}

# cppcheck's checkersReport error is metadata about the run, not a
# finding; ingest's diagnostics-text format gives it the same
# treatment
CHECKERS_REPORT_ID = "checkersReport"

SEVERITY_ORDER = ["error", "warning", "style", "performance",
                  "portability", "information"]


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _in_scope(path, prefixes):
    for prefix in prefixes:
        if path.startswith(prefix):
            return True
    return False


def _location(err):
    """The first <location> child of an <error>, or None."""
    for child in err:
        if _local(child.tag) == "location":
            return child
    return None


def _scoped_path(loc_file, tree):
    """(absolute path, tree-relative path or None) for a location file;
    the relative path is only meaningful inside the tree."""
    if not loc_file:
        return None, None
    path = os.path.normpath(loc_file)
    if not os.path.isabs(path):
        path = os.path.normpath(os.path.join(tree, path))
    rel = os.path.relpath(path, tree)
    if rel.startswith(".." + os.sep) or rel == "..":
        rel = None
    return path, rel


def collect(xml_path, tree, prefixes):
    """Parse the report into (version, active_checkers, findings,
    outside, incomplete_in, incomplete_in_loc, incomplete_out).
    findings: in-scope (rel, line, col, severity, id, msg);
    incomplete_in: ids of INCOMPLETE_IDS on in-scope files;
    incomplete_in_loc/out: (label, line, col, id, msg) locations of
    those gaps, split by scope."""
    try:
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError) as exc:
        print(f"cannot read {os.path.basename(xml_path)}: {exc}",
              file=sys.stderr)
        return None

    version = root.get("cppcheck")
    if not version:
        cc = root.find("cppcheck")
        if cc is not None:
            version = cc.get("version")

    active = None
    findings = []
    outside = 0
    incomplete_in = set()
    incomplete_in_loc = []
    incomplete_out = []
    for err in root.iter():
        if _local(err.tag) != "error":
            continue
        eid = err.get("id") or ""
        if eid == CHECKERS_REPORT_ID:
            if active is None:
                active = err.get("msg") or ""
            continue
        loc = _location(err)
        f = loc.get("file") if loc is not None else None
        path, rel = _scoped_path(f, tree)
        in_scope = path is not None and _in_scope(path, prefixes)
        if eid in INCOMPLETE_IDS:
            # Analysis gaps are not findings: they never count toward
            # the findings totals, in or out of scope.
            line = col = 0
            if loc is not None:
                try:
                    line = int(loc.get("line") or 0)
                except ValueError:
                    pass
                try:
                    col = int(loc.get("column") or 0)
                except ValueError:
                    pass
            if in_scope:
                incomplete_in.add(eid)
                incomplete_in_loc.append(
                    (rel, line, col, eid, err.get("msg") or ""))
            else:
                if rel is not None:
                    label = rel
                elif f:
                    label = "<external>/" + os.path.basename(f)
                else:
                    label = "-"
                incomplete_out.append(
                    (label, line, col, eid, err.get("msg") or ""))
            continue
        if not in_scope:
            outside += 1
            continue
        try:
            line = int(loc.get("line") or 0)
        except (ValueError, AttributeError):
            line = 0
        try:
            col = int(loc.get("column") or 0)
        except (ValueError, AttributeError):
            col = 0
        findings.append(
            (rel, line, col, err.get("severity") or "", eid,
             err.get("msg") or ""))
    return version, active, findings, outside, incomplete_in, \
        incomplete_in_loc, incomplete_out


def _finding_row(f):
    """An in-scope finding tuple -> the TSV row findings.py consumes:
    (file, line, col, rule, message); rule is the error id or "-".
    The message is flattened to one line - a tab would split the row."""
    rel, line, col, _sev, eid, msg = f
    msg = msg.replace("\t", " ").replace("\n", " ").replace("\r", " ")
    return (rel if rel is not None else "-",
            line, col, eid if eid else "-", msg)


def main(argv):
    verdict_mode = metrics_mode = findings_mode = False
    while argv and argv[0] in ("--verdict", "--metrics", "--findings"):
        if argv[0] == "--verdict":
            verdict_mode = True
        elif argv[0] == "--metrics":
            metrics_mode = True
        else:
            findings_mode = True
        argv = argv[1:]
    if len(argv) < 4:
        print("usage: cppcheck_summary.py "
              "[--verdict|--metrics|--findings] "
              "<xml> <tree> <files> <prefix>...", file=sys.stderr)
        return 2
    xml_path, tree, files_path = argv[0], argv[1], argv[2]
    prefixes = [os.path.normpath(p) + os.sep for p in argv[3:]]

    try:
        with open(files_path, encoding="utf-8") as fh:
            n_files = sum(1 for ln in fh if ln.strip())
    except OSError:
        n_files = 0

    got = collect(xml_path, tree, prefixes)
    if got is None:
        return 1
    version, active, findings, outside, incomplete_in, \
        incomplete_in_loc, incomplete_out = got

    if verdict_mode:
        ids = ",".join(sorted(incomplete_in)) or "-"
        print(f"{len(findings)} {ids}")
        return 0

    if metrics_mode:
        # the findings list collapses rows identical in all five
        # fields, so the metric counts distinct rows, not raw reports
        print(f"findings\t{len({_finding_row(r) for r in findings})}")
        print(f"findings_outside\t{outside}")
        print(f"files\t{n_files}")
        return 0

    if findings_mode:
        for row in findings:
            print("\t".join(str(part) for part in _finding_row(row)))
        return 0

    findings.sort(key=lambda r: (r[0], r[1], r[2], r[4]))
    if active:
        pos = active.find("Active checkers")
        if pos >= 0:
            active = active[pos + len("Active checkers"):].lstrip(" :")

    by_id = {}
    by_sev = {}
    for _, _, _, sev, eid, _ in findings:
        by_id[eid] = by_id.get(eid, 0) + 1
        by_sev[sev] = by_sev.get(sev, 0) + 1

    print(f"cppcheck {version}" if version else "cppcheck")
    print(f"active checkers: {active if active else '-'}")
    print(f"files analysed: {n_files}")
    print(f"findings in scope: {len(findings)}, "
          f"outside scope: {outside}")
    print("incomplete analysis: "
          + (" ".join(sorted(incomplete_in)) if incomplete_in else "none"))
    if incomplete_in_loc:
        print("incomplete analysis in scope, locations:")
        for rel, line, col, eid, msg in sorted(
                incomplete_in_loc,
                key=lambda e: (e[0] or "", e[1], e[2], e[3])):
            print(f"  {rel}:{line}:{col} {eid} {msg}")
    out_ids = sorted({e[3] for e in incomplete_out})
    print("incomplete analysis outside scope: "
          + (" ".join(out_ids) if out_ids else "none"))
    print("by id:")
    for eid in sorted(by_id):
        sev = next(s for _, _, _, s, i, _ in findings if i == eid)
        print(f"  {eid} ({sev}): {by_id[eid]}")
    print("by severity:")
    for sev in SEVERITY_ORDER + sorted(
            s for s in by_sev if s not in SEVERITY_ORDER):
        if sev in by_sev:
            print(f"  {sev}: {by_sev[sev]}")
    print("findings in scope:")
    for rel, line, col, sev, eid, msg in findings:
        print(f"  {rel}:{line}:{col} {sev} {eid} {msg}")
    if incomplete_out:
        print("incomplete analysis outside scope, locations:")
        for label, line, col, eid, msg in sorted(
                incomplete_out, key=lambda e: (e[0], e[1], e[2], e[3])):
            print(f"  {label}:{line}:{col} {eid} {msg}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
