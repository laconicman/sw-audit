#!/usr/bin/env python3
"""Corpus coverage of a gcovr JSON report for one fuzz target.

Usage: corpus_cov.py <gcovr.json>
       [--functions a,b,...] [--excluded FILE.tsv --target NAME]
       [--metrics [--prefix P] | --stale |
        --growth G --corpus-seed N --corpus-final M [--waived-at-lines W]
        | human summary]

This is the campaign's corpus coverage - the share of a target's
functions the kept corpus exercises - NOT the cov step's test
coverage: different metrics, different records, different criteria.

Attribution: gcovr 7.x line entries carry no function name, only a
line number, count and branches; the functions[] entries carry a
start line (lineno) and nothing more. A line is attributed to the
function of the same file whose start line is the greatest one not
exceeding the line's number; a line before the first function start
belongs to no function. Several functions starting on one line form
one group: its lines are selected when a declared name matches any
member. gcov instruments only lines of function bodies and C
functions do not nest, so for C this attribution is exact; for C++
code with functions defined inside other functions or classes
(lambdas, local classes, in-class members) the lines after an inner
function are attributed to it, not to the enclosing one.

A declared name matches a function entry's name, its demangled_name
when present, either of those up to the first '(', or the bare
qualified name of either - template arguments removed, so 'ns::parse'
matches 'int ns::parse<int>(int)'; gcovr 7.x prints the signature
inside name for C++. A name matching entries in several files
selects all of them. A declared name absent from the
report is an error (exit 2) naming it. Without --functions the
denominator is every line, branch and function gcovr reports for the
analyse scope.

--excluded FILE.tsv --target NAME applies the policy's
[[criteria.fuzz.excluded]] entries for this target: target<TAB>file
<TAB>line<TAB>reason per line, the file as gcovr prints it (relative
to --root). An excluded line is removed from the line denominator
and its branches from the branch denominator. An entry is STALE when
its line is not an instrumented line of the target's functions or
the corpus covers it (count > 0): stale entries are reported and the
campaign's verdict fails on them, so a list that no longer matches
the code cannot keep widening the criterion silently.

--metrics prints name<TAB>int lines: the six coverage metrics
(lines/branches/functions covered+total, --prefix P prepends P to
those names only), excluded_lines (applied exclusions) and
stale_exclusions. --stale prints file:line per stale exclusion.
--growth G --corpus-seed N --corpus-final M [--waived-at-lines W]
prints state<TAB>detail - met, waived, unmet or cannot-evaluate -
evaluating corpus_final >= growth*corpus_seed on Decimal arithmetic
like tools/criteria.py, with the line-coverage waiver when set. With
no mode flag a human summary lists, per target function, the
uncovered lines and the lines with untaken branches as file:line -
the copy-friendly list a verifier turns into excluded entries - plus
the applied and stale exclusions with their reasons.

Exit 0 on success (stale exclusions included - they are data for the
verdict, not a tool error), 2 on bad arguments or an unreadable
input.
"""

import argparse
import bisect
import json
import os
import sys
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import criteria  # noqa: E402  (the C/T (P.PP %) format, like criteria.py)
import policy_config  # noqa: E402  (_num for the waiver display)


def _err(msg):
    print(f"corpus_cov.py: {msg}", file=sys.stderr)
    return 2


def _groups(fentry):
    """-> sorted [(lineno, [function entries])] of one file's
    functions; entries without an integer lineno cannot anchor a
    group and are skipped."""
    groups = {}
    for fn in fentry.get("functions") or []:
        if not isinstance(fn, dict):
            continue
        lineno = fn.get("lineno")
        if type(lineno) is not int:
            continue
        groups.setdefault(lineno, []).append(fn)
    return sorted(groups.items())


def _bare_name(value):
    """-> the bare qualified name of a display name: cut at the
    first '(' outside <...>, remove every <...> group, keep the
    last whitespace-separated token - 'int ns::parse<int>(int)'
    gives 'ns::parse'. '' when nothing usable remains, as with
    operator names whose '<' and '(' are not delimiters."""
    depth = 0
    cut = len(value)
    for i, ch in enumerate(value):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif ch == "(" and depth == 0:
            cut = i
            break
    out = []
    depth = 0
    for ch in value[:cut]:
        if ch == "<":
            depth += 1
        elif ch == ">":
            if depth:
                depth -= 1
            else:
                out.append(ch)
        elif depth == 0:
            out.append(ch)
    tokens = "".join(out).split()
    return tokens[-1] if tokens else ""


def _candidates(fn):
    """The strings a declared name may match: name and demangled_name,
    each also up to the first '(' so a signatured display name still
    matches the bare qualified name, plus that bare qualified name
    itself - template arguments removed - so 'ns::parse' matches
    'int ns::parse<int>(int)'."""
    cands = set()
    for key in ("name", "demangled_name"):
        value = fn.get(key)
        if isinstance(value, str) and value:
            cands.add(value)
            cands.add(value.split("(", 1)[0])
            bare = _bare_name(value)
            if bare:
                cands.add(bare)
    return cands


def _line_count(line):
    count = line.get("count", 0)
    return count if type(count) is int else 0


def _branch_stats(line):
    """-> (covered, total) of a line's branches; every branch entry
    counts, a throw branch too (the cov step's headline numbers do
    the same), covered when its count is positive."""
    covered = total = 0
    for br in line.get("branches") or []:
        if not isinstance(br, dict):
            continue
        total += 1
        count = br.get("count", 0)
        if type(count) is int and count > 0:
            covered += 1
    return covered, total


def analyze(data, declared):
    """-> (denominator, functions, missing).

    denominator: {(file, line_number): line entry} - the instrumented
    lines attributed to the selected functions (or every reported
    line when declared is None), before exclusions.
    functions: the selected function entries - the matched ones, or
    every reported entry when declared is None.
    missing: declared names that matched no function entry."""
    denominator = {}
    functions = []
    found = set()
    dset = set(declared) if declared is not None else None
    for fentry in data.get("files") or []:
        if not isinstance(fentry, dict):
            continue
        fname = fentry.get("file")
        groups = _groups(fentry)
        if declared is None:
            selected = {lineno for lineno, _ in groups}
            functions.extend(fn for _, entries in groups
                             for fn in entries)
        else:
            selected = set()
            for lineno, entries in groups:
                hits = []
                for fn in entries:
                    matched = _candidates(fn) & dset
                    if matched:
                        hits.append(fn)
                        found.update(matched)
                if hits:
                    selected.add(lineno)
                    functions.extend(hits)
        lines = fentry.get("lines") or []
        if declared is None:
            for line in lines:
                if isinstance(line, dict) \
                        and type(line.get("line_number")) is int:
                    denominator[(fname, line["line_number"])] = line
            continue
        starts = [lineno for lineno, _ in groups]
        for line in lines:
            if not isinstance(line, dict) \
                    or type(line.get("line_number")) is not int:
                continue
            n = line["line_number"]
            i = bisect.bisect_right(starts, n) - 1
            if i < 0 or starts[i] not in selected:
                continue
            denominator[(fname, n)] = line
    missing = sorted(dset - found) if dset is not None else []
    return denominator, functions, missing


def _exclusions(path, target):
    """-> this target's [[criteria.fuzz.excluded]] entries from the
    TSV policy_config.py --write-excluded wrote:
    target<TAB>file<TAB>line<TAB>reason per line."""
    entries = []
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                raw = raw.rstrip("\n")
                if not raw:
                    continue
                parts = raw.split("\t")
                if len(parts) != 4:
                    raise ValueError("not four tab-separated fields")
                t, f, l, reason = parts
                try:
                    line = int(l)
                except ValueError:
                    raise ValueError(f"bad line number {l!r}")
                if line < 1:
                    raise ValueError(f"bad line number {l!r}")
                if t == target:
                    entries.append({"file": f, "line": line,
                                    "reason": reason})
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    return entries


def measure(data, declared, excluded=None):
    """-> the measurement dict for one report: the post-exclusion
    line/branch/function counts plus the applied and stale exclusion
    entries (each with its reason)."""
    attributed, functions, missing = analyze(data, declared)
    applied, stale = [], []
    remaining = dict(attributed)
    for e in excluded or []:
        key = (e["file"], e["line"])
        line = attributed.get(key)
        if line is None:
            stale.append({**e, "why": "not an instrumented line"})
            continue
        applied.append(e)
        del remaining[key]
        if _line_count(line) > 0:
            stale.append({**e, "why": "covered by the corpus"})
    lc = lt = bc = bt = 0
    for line in remaining.values():
        lt += 1
        if _line_count(line) > 0:
            lc += 1
        cb, tb = _branch_stats(line)
        bc += cb
        bt += tb
    fc = sum(1 for fn in functions
             if type(fn.get("execution_count")) is int
             and fn["execution_count"] > 0)
    return {"lines_covered": lc, "lines_total": lt,
            "branches_covered": bc, "branches_total": bt,
            "functions_covered": fc, "functions_total": len(functions),
            "excluded_lines": len(applied),
            "stale_exclusions": len(stale),
            "applied": applied, "stale": stale,
            "remaining": remaining, "functions": functions,
            "missing": missing}


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read gcovr report {path}: {exc}")
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not a gcovr JSON report")
    return data


def _untaken(remaining):
    """-> [(file, line)] of denominator lines having at least one
    untaken non-throw branch - the cov step's untaken-lines rule."""
    out = []
    for (fname, n), line in sorted(remaining.items()):
        for br in line.get("branches") or []:
            if isinstance(br, dict) and not br.get("throw") \
                    and not (type(br.get("count")) is int
                             and br["count"] > 0):
                out.append((fname, n))
                break
    return out


def _human(m, declared):
    out = []
    if declared is None:
        out.append("corpus coverage: every line gcovr reports for "
                   "the analyse scope")
    else:
        out.append("corpus coverage: functions "
                   + ", ".join(declared))
    uncovered = sorted(k for k, line in m["remaining"].items()
                       if _line_count(line) == 0)
    out.append("uncovered lines:")
    out += [f"  {f}:{n}" for f, n in uncovered] or ["  -"]
    untaken = _untaken(m["remaining"])
    out.append("lines with untaken branches:")
    out += [f"  {f}:{n}" for f, n in untaken] or ["  -"]
    out.append("excluded lines applied:")
    out += [f"  {e['file']}:{e['line']} - {e['reason']}"
            for e in m["applied"]] or ["  -"]
    out.append("stale exclusions:")
    out += [f"  {e['file']}:{e['line']} - {e['reason']} "
            f"({e['why']})" for e in m["stale"]] or ["  -"]
    out.append("totals: lines %d/%d, branches %d/%d, "
               "functions %d/%d" % (
                   m["lines_covered"], m["lines_total"],
                   m["branches_covered"], m["branches_total"],
                   m["functions_covered"], m["functions_total"]))
    return "\n".join(out) + "\n"


def _growth(m, growth, seed, final, waived):
    """-> (state, detail): the growth criterion on Decimal
    arithmetic - corpus_final >= growth*corpus_seed - with the
    line-coverage waiver of [criteria.fuzz] when set."""
    g = Decimal(str(growth))
    need = g * Decimal(seed)
    have = Decimal(final)
    pct = criteria._percent(m["lines_covered"], m["lines_total"]) \
        if m["lines_total"] else "0/0"
    if have >= need:
        return "met", f"corpus {final} >= {growth}*{seed}"
    if waived is None:
        ratio = _ratio(final, seed)
        return ("unmet", f"corpus {final}/{seed} ({ratio}x) < "
                f"growth {growth}; lines {pct}")
    if m["lines_total"] == 0:
        return ("cannot-evaluate",
                "growth unmet but the final corpus covers no lines: "
                "the waiver cannot be evaluated")
    if Decimal(m["lines_covered"]) * 100 \
            >= Decimal(str(waived)) * m["lines_total"]:
        return ("waived",
                f"growth waived: lines {pct} >= "
                f"{policy_config._num(waived)} %")
    ratio = _ratio(final, seed)
    return ("unmet", f"corpus {final}/{seed} ({ratio}x) < "
            f"growth {growth}; lines {pct} "
            f"< {policy_config._num(waived)} % waiver")


def _ratio(final, seed):
    """final/seed truncated to two decimals, 'inf' when seed is 0
    (unreachable: 0 seeds always meet growth)."""
    if seed == 0:
        return "inf"
    r = final * 100 // seed
    return f"{r // 100}.{r % 100:02d}"


def main(argv):
    ap = argparse.ArgumentParser(
        prog="corpus_cov.py",
        description="Corpus coverage of a gcovr JSON report for one "
                    "fuzz target (not the cov step's test coverage)")
    ap.add_argument("report", help="gcovr JSON report")
    ap.add_argument("--functions", metavar="A,B,...",
                    help="comma-separated function names the corpus "
                         "coverage is measured against; absent means "
                         "every reported line")
    ap.add_argument("--excluded", metavar="FILE",
                    help="TSV of [[criteria.fuzz.excluded]] entries "
                         "(policy_config.py --write-excluded)")
    ap.add_argument("--target", metavar="NAME",
                    help="the fuzz target --excluded entries apply "
                         "to")
    ap.add_argument("--metrics", action="store_true",
                    help="print name<TAB>int metric lines")
    ap.add_argument("--prefix", metavar="P", default="",
                    help="with --metrics, prepend P to the six "
                         "coverage metric names")
    ap.add_argument("--stale", action="store_true",
                    help="print file:line per stale exclusion")
    ap.add_argument("--growth", metavar="G",
                    help="evaluate corpus_final >= G*corpus_seed")
    ap.add_argument("--corpus-seed", metavar="N", type=int)
    ap.add_argument("--corpus-final", metavar="N", type=int)
    ap.add_argument("--waived-at-lines", metavar="P", type=float)
    args = ap.parse_args(argv)

    modes = sum(bool(x) for x in (args.metrics, args.stale,
                                 args.growth is not None))
    if modes > 1:
        return _err("choose one of --metrics, --stale, --growth")
    if (args.excluded is None) != (args.target is None):
        return _err("--excluded and --target go together")
    if args.stale and args.excluded is None:
        return _err("--stale needs --excluded and --target")
    growth_args = (args.corpus_seed is not None,
                   args.corpus_final is not None,
                   args.waived_at_lines is not None)
    if args.growth is None and any(growth_args):
        return _err("--corpus-seed/--corpus-final/--waived-at-lines "
                    "need --growth")
    if args.growth is not None \
            and (args.corpus_seed is None
                 or args.corpus_final is None):
        return _err("--growth needs --corpus-seed and --corpus-final")
    if args.growth is not None:
        try:
            if Decimal(str(args.growth)) < 1:
                raise ValueError
        except Exception:
            return _err("--growth must be a number of at least 1")
        if args.corpus_seed < 0 or args.corpus_final < 0:
            return _err("corpus counts must be non-negative")
        if args.waived_at_lines is not None \
                and not 0 <= args.waived_at_lines <= 100:
            return _err("--waived-at-lines must be from 0 to 100")

    declared = None
    if args.functions is not None:
        declared = args.functions.split(",")
        if any(not d for d in declared):
            return _err("--functions has an empty name")

    try:
        data = _load(args.report)
        excluded = _exclusions(args.excluded, args.target) \
            if args.excluded is not None else None
    except ValueError as exc:
        return _err(str(exc))

    m = measure(data, declared, excluded)
    if m["missing"]:
        return _err("function(s) not in the report: "
                    + ", ".join(m["missing"]))

    if args.metrics:
        p = args.prefix
        for name in ("lines_covered", "lines_total",
                     "branches_covered", "branches_total",
                     "functions_covered", "functions_total"):
            sys.stdout.write(f"{p}{name}\t{m[name]}\n")
        sys.stdout.write(f"excluded_lines\t{m['excluded_lines']}\n")
        sys.stdout.write(f"stale_exclusions\t{m['stale_exclusions']}\n")
        return 0
    if args.stale:
        for e in m["stale"]:
            sys.stdout.write(f"{e['file']}:{e['line']}\n")
        return 0
    if args.growth is not None:
        state, detail = _growth(m, args.growth, args.corpus_seed,
                                args.corpus_final,
                                args.waived_at_lines)
        sys.stdout.write(f"{state}\t{detail}\n")
        return 0
    sys.stdout.write(_human(m, declared))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
