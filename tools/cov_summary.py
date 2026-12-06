#!/usr/bin/env python3
"""Coverage report summary for sw-audit (gcovr JSON).

Usage: cov_summary.py [--metrics] <unit.json> <gcovr-version>
<gcov-version>

--metrics prints the totals as "name<TAB>int" lines instead of the
human report; the numbers come from the same computation either way.

Per file and in total: functions, lines, branches "covered/total" and
branches excluding those marked exceptional (throw) by gcov. Then
lists: functions never called, lines never executed, lines with
non-exceptional untaken branches. Paths are printed as in the JSON
(already relative to the gcovr root).
"""

import json
import sys


def _branch_stats(lines):
    total = covered = 0
    total_nt = covered_nt = 0
    untaken_lines = set()
    for line in lines:
        for br in line.get("branches") or []:
            total += 1
            if br.get("count", 0) > 0:
                covered += 1
            if not br.get("throw", False):
                total_nt += 1
                if br.get("count", 0) > 0:
                    covered_nt += 1
                else:
                    untaken_lines.add(line.get("line_number", 0))
    return total, covered, total_nt, covered_nt, untaken_lines


def main():
    args = sys.argv[1:]
    metrics_mode = args[:1] == ["--metrics"]
    if metrics_mode:
        args = args[1:]
    if len(args) != 3:
        print(
            "usage: cov_summary.py [--metrics] <json> <gcovr-version> "
            "<gcov-version>",
            file=sys.stderr,
        )
        return 2
    try:
        with open(args[0], "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"cannot read {args[0]}: {exc}", file=sys.stderr)
        return 1

    if not metrics_mode:
        print(f"{args[1]}, {args[2]}")

    files = data.get("files") or []
    rows = []
    tot = {"f": [0, 0], "l": [0, 0], "b": [0, 0], "bn": [0, 0]}
    never_funcs = []
    never_lines = []
    untaken = []

    for entry in files:
        name = entry.get("file") or "?"
        funcs = entry.get("functions") or []
        f_cov = sum(1 for fn in funcs if fn.get("execution_count", 0) > 0)
        lines = entry.get("lines") or []
        l_cov = sum(1 for ln in lines if ln.get("count", 0) > 0)
        b_tot, b_cov, bn_tot, bn_cov, untaken_set = _branch_stats(lines)
        rows.append((name, len(funcs), f_cov, len(lines), l_cov,
                     b_tot, b_cov, bn_tot, bn_cov))
        tot["f"][0] += len(funcs)
        tot["f"][1] += f_cov
        tot["l"][0] += len(lines)
        tot["l"][1] += l_cov
        tot["b"][0] += b_tot
        tot["b"][1] += b_cov
        tot["bn"][0] += bn_tot
        tot["bn"][1] += bn_cov
        for fn in funcs:
            if fn.get("execution_count", 0) == 0:
                label = fn.get("demangled_name") or fn.get("name") or "?"
                never_funcs.append((name, fn.get("lineno", 0), label))
        for ln in lines:
            if ln.get("count", 0) == 0:
                never_lines.append((name, ln.get("line_number", 0)))
        for num in untaken_set:
            untaken.append((name, num))

    if metrics_mode:
        print(f"functions_covered\t{tot['f'][1]}")
        print(f"functions_total\t{tot['f'][0]}")
        print(f"lines_covered\t{tot['l'][1]}")
        print(f"lines_total\t{tot['l'][0]}")
        print(f"branches_covered\t{tot['b'][1]}")
        print(f"branches_total\t{tot['b'][0]}")
        return 0

    width = max([len("file")] + [len(r[0]) for r in rows]) + 2
    header = (
        f"{'file':<{width}}{'functions':>10}{'lines':>9}{'branches':>10}"
        f"{'branches w/o throw':>19}"
    )
    print(header)
    for name, nf, fc, nl, lc, bt, bc, bnt, bnc in rows:
        print(
            f"{name:<{width}}{fc}/{nf:<8}{lc}/{nl:<7}{bc}/{bt:<8}"
            f"{bnc}/{bnt:<16}"
        )
    print(
        f"{'total':<{width}}{tot['f'][1]}/{tot['f'][0]:<8}"
        f"{tot['l'][1]}/{tot['l'][0]:<7}{tot['b'][1]}/{tot['b'][0]:<8}"
        f"{tot['bn'][1]}/{tot['bn'][0]:<16}"
    )

    never_funcs.sort(key=lambda r: (r[0], r[1], r[2]))
    never_lines.sort()
    untaken.sort()

    print("functions without calls:")
    if never_funcs:
        for name, line, label in never_funcs:
            print(f"  {name}:{line} {label}")
    else:
        print("  -")
    print("lines without execution:")
    if never_lines:
        for name, line in never_lines:
            print(f"  {name}:{line}")
    else:
        print("  -")
    print("lines with untaken branches:")
    if untaken:
        for name, line in untaken:
            print(f"  {name}:{line}")
    else:
        print("  -")
    return 0


if __name__ == "__main__":
    sys.exit(main())
