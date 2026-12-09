#!/usr/bin/env python3
"""Accepted findings of a sw-audit run.

Usage: accepted.py --out DIR --accepted FILE

Reads the findings lists of the findings-producing steps
(<out>/findings/{build,cppcheck,tidy}.jsonl) and their step records
(<out>/records/<step>.json for the verdict), the verifier's
accepted.toml through accepted_config.load, splits every finding
into new / accepted / known defects and every list entry into
matched / stale, writes <out>/logs/accepted-summary.txt and prints
"<VERDICT>\t<detail>" then the five metric lines.

ГОСТ Р МЭК 60880-2010, 8.1 «Процедура верификации программного обеспечения», п. 8.1.7
(paraphrase: the verification group must have the necessary grounds
for formulating its conclusions - each accepted finding carries its
reason)

A step's list is evaluated only when its record verdict is OK or
FINDINGS; a missing or ERROR record, a missing list or an
unreadable one is "cannot evaluate". An entry whose tool, rule or
file disagrees with the finding its fingerprint matches is an
ERROR. Verdicts: OK "no findings" (no list, no findings), FINDINGS
"no accepted list: N findings, all new" (no list, findings), OK
"new: 0, accepted: A, known defects: 0, stale: 0" or FINDINGS "new:
N, accepted: A, known defects: K, stale: S" (list present). Metrics
findings, new, accepted, known_defects, stale are printed on OK and
FINDINGS only. Exits 0 when a verdict was reached, 2 on bad
arguments or an unreadable accepted list.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import accepted_config  # noqa: E402

# the steps whose findings lists this tool reads - the same names
# verdict_rc in lib/common.sh and record.py's run excuse; keep the
# three lists in step
FINDINGS_STEPS = ("build", "cppcheck", "tidy", "fuzz")
# a step's list is evidence only when its verdict says findings were
# evaluated; anything else has no verdict to judge
EVALUABLE = ("OK", "FINDINGS")
METRICS = ("findings", "new", "accepted", "known_defects", "stale")
ACCEPTED_DECISIONS = ("false-positive", "deliberate", "not-applicable")


def _record_verdict(out, step):
    """-> the verdict of <out>/records/<step>.json, or None when the
    record is absent or unreadable."""
    try:
        with open(os.path.join(out, "records", step + ".json"),
                  encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, ValueError):
        return None
    verdict = rec.get("verdict") if isinstance(rec, dict) else None
    return verdict if isinstance(verdict, str) else None


def _findings(out, step):
    """-> the finding dicts of <out>/findings/<step>.jsonl; raises
    ValueError on a missing file or a malformed line."""
    path = os.path.join(out, "findings", step + ".jsonl")
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                row = json.loads(line)
                if not isinstance(row, dict) \
                        or not isinstance(row.get("fingerprint"), str) \
                        or not isinstance(row.get("tool"), str) \
                        or not isinstance(row.get("rule"), str) \
                        or not isinstance(row.get("file"), str) \
                        or type(row.get("line")) is not int \
                        or type(row.get("col")) is not int:
                    raise ValueError(f"malformed row in {path}")
                rows.append(row)
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}")
    return rows


def _loc(f):
    return f"{f['file']}:{f['line']}:{f['col']}"


def _entry_line(e):
    return (f"{e['fingerprint']} {e['tool']} {e['rule']} "
            f"{e['file']} {e['decision']}")


def _summary(total, new, accepted, known, stale, new_by_tool,
             entries_present, entries):
    """-> the accepted-summary.txt lines."""
    lines = ["accepted summary",
             f"accepted list: {'absent' if not entries_present else str(len(entries)) + ' entries'}",
             f"findings: {total}",
             f"new: {len(new)}, accepted: {len(accepted)}, "
             f"known defects: {len(known)}, stale: {len(stale)}"]
    tools = sorted(new_by_tool)
    lines.append("new by tool: " + (
        ", ".join(f"{t} {new_by_tool[t]}" for t in tools)
        if tools else "none"))
    lines.append("new findings:")
    for f in sorted(new, key=lambda f: f["fingerprint"]):
        lines.append(f"  {f['fingerprint']} {f['tool']} {f['rule']} "
                     f"{_loc(f)}")
    lines.append("accepted entries:")
    if accepted:
        for f, e in sorted(accepted, key=lambda p: p[1]["fingerprint"]):
            lines.append(f"  {_entry_line(e)}")
            lines.append(f"    reason: {e['reason']}")
    else:
        lines.append("  (none)")
    lines.append("known defects:")
    if known:
        for f, e in sorted(known, key=lambda p: p[1]["fingerprint"]):
            lines.append(f"  {_entry_line(e)}")
            lines.append(f"    reason: {e['reason']}")
    else:
        lines.append("  (none)")
    lines.append("stale entries:")
    if stale:
        for e in sorted(stale, key=lambda e: e["fingerprint"]):
            lines.append(f"  {_entry_line(e)}")
            lines.append(f"    reason: {e['reason']}")
    else:
        lines.append("  (none)")
    # a reason text shared by more than one entry is a remark for the
    # verifier, never a verdict input
    reasons = {}
    for e in entries:
        reasons.setdefault(e["reason"], []).append(e["fingerprint"])
    shared = sorted((r, fps) for r, fps in reasons.items()
                    if len(fps) > 1)
    lines.append("remarks:")
    if shared:
        for reason, fps in shared:
            lines.append(f"  entries sharing one reason "
                         f"({len(fps)} entries): {reason}")
    else:
        lines.append("  (none)")
    return lines


def evaluate(out, entries, entries_present):
    """-> (summary lines or None, verdict, detail, metrics or None)."""
    findings = []
    cannot = []
    for step in FINDINGS_STEPS:
        verdict = _record_verdict(out, step)
        if verdict not in EVALUABLE:
            cannot.append(f"{step} has no verdict")
            continue
        list_path = os.path.join(out, "findings", step + ".jsonl")
        if not os.path.lexists(list_path):
            cannot.append(f"no findings list for {step}")
            continue
        try:
            findings.extend(_findings(out, step))
        except ValueError:
            cannot.append(f"cannot read findings list for {step}")
    if cannot:
        return None, "ERROR", "cannot evaluate: " + ", ".join(cannot), \
            None

    by_fp = {e["fingerprint"]: e for e in entries}
    new, accepted, known = [], [], []
    disagree = []
    for f in findings:
        e = by_fp.get(f["fingerprint"])
        if e is None:
            new.append(f)
        elif (e["tool"], e["rule"], e["file"]) != \
                (f["tool"], f["rule"], f["file"]):
            disagree.append(f["fingerprint"])
        elif e["decision"] == "defect":
            known.append((f, e))
        else:
            accepted.append((f, e))
    if disagree:
        return None, "ERROR", \
            "entry disagrees with its finding: " + \
            ", ".join(sorted(disagree)), None

    matched = {f["fingerprint"] for f in findings}
    stale = [e for e in entries
             if e["fingerprint"] not in matched]

    total = len(findings)
    new_by_tool = {}
    for f in new:
        new_by_tool[f["tool"]] = new_by_tool.get(f["tool"], 0) + 1
    metrics = {"findings": total, "new": len(new),
               "accepted": len(accepted),
               "known_defects": len(known), "stale": len(stale)}

    if not entries_present:
        # no accepted.toml: every finding is new; with none at all the
        # run is simply clean
        if total == 0:
            verdict, detail = "OK", "no findings"
        else:
            verdict = "FINDINGS"
            detail = f"no accepted list: {total} findings, all new"
        summary_new, summary_accepted = findings, []
        summary_known, summary_stale = [], []
    else:
        if new or known or stale:
            verdict = "FINDINGS"
            detail = (f"new: {len(new)}, accepted: {len(accepted)}, "
                      f"known defects: {len(known)}, "
                      f"stale: {len(stale)}")
        else:
            verdict = "OK"
            detail = (f"new: 0, accepted: {len(accepted)}, "
                      f"known defects: 0, stale: 0")
        summary_new = new
        summary_accepted = accepted
        summary_known = known
        summary_stale = stale
    lines = _summary(total, summary_new, summary_accepted,
                     summary_known, summary_stale, new_by_tool,
                     entries_present, entries)
    return lines, verdict, detail, metrics


def main(argv):
    ap = argparse.ArgumentParser(
        prog="accepted.py",
        description="Accepted findings of the run against the "
                    "verifier's accepted.toml")
    ap.add_argument("--out", required=True,
                    help="run output directory (findings/, records/, "
                         "logs/accepted-summary.txt)")
    ap.add_argument("--accepted", required=True,
                    help="accepted.toml file (may be absent)")
    args = ap.parse_args(argv)

    try:
        entries = accepted_config.load(args.accepted)
    except accepted_config.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    entries_present = os.path.lexists(args.accepted)

    lines, verdict, detail, metrics = evaluate(
        args.out, entries, entries_present)

    if lines is not None:
        logdir = os.path.join(args.out, "logs")
        try:
            os.makedirs(logdir, exist_ok=True)
            with open(os.path.join(logdir, "accepted-summary.txt"),
                      "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        except OSError as exc:
            print(f"accepted.py: cannot write summary: {exc}",
                  file=sys.stderr)
            return 2

    sys.stdout.write(f"{verdict}\t{detail}\n")
    if metrics:
        for name in METRICS:
            sys.stdout.write(f"{name}\t{metrics[name]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
