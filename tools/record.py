#!/usr/bin/env python3
"""Machine-readable records of sw-audit runs.

'step' writes <out>/records/<step>.json - one step's verdict, detail
and the digests of the evidence it produced; 'run' aggregates the step
records of a complete 'all' invocation into <out>/run.json. Both files
are built only from files already in <out>: nothing here runs a check
or judges a verdict, and no timestamps are recorded.
"""

import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA_RECORD = "sw-audit.record/1"
SCHEMA_RUN = "sw-audit.run/1"
VERDICTS = ("OK", "FINDINGS", "FAIL", "ERROR")
# worst-of order for run.json: ERROR > FAIL > FINDINGS > OK
VERDICT_RANK = {"OK": 0, "FINDINGS": 1, "FAIL": 2, "ERROR": 3}
# the steps whose FINDINGS the accepted step judges: in a run that
# has accepted their verdicts do not count toward the run verdict -
# verdict_rc in lib/common.sh mirrors this list
FINDINGS_STEPS = ("build", "cppcheck", "tidy", "fuzz")
METRIC_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")
METRIC_VALUE_RE = re.compile(r"[0-9]+")


class RecordError(Exception):
    pass


def fail(msg):
    print(f"record.py: {msg}", file=sys.stderr)
    return 2


def write_json(path, obj):
    """Atomically write obj as sorted, indented JSON with a trailing
    newline: a temp file in the same directory, then os.replace, so a
    failure never leaves a partial file. The temp file is created
    with mode 0666 like a shell redirection, so the kernel applies the
    umask or the directory's default ACL exactly as it does for the
    text evidence."""
    data = json.dumps(obj, sort_keys=True, indent=2,
                      ensure_ascii=False) + "\n"
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(directory, f".tmp-{os.getpid()}.json")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def hash_file(path):
    """-> (sha256 hex, size) of a regular file; raises RecordError on
    any read failure."""
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise RecordError(f"cannot read evidence {path}: {exc}")
    return digest.hexdigest(), size


def evidence_entries(out, paths):
    """-> evidence entries sorted by path. A path that is not absolute,
    is a symlink, lies outside OUT or does not exist is skipped
    silently; a directory is expanded to its regular files
    recursively. records/ and run.json are never listed."""
    out_real = os.path.realpath(out)
    found = {}

    def add_file(real):
        rel = os.path.relpath(real, out_real).replace(os.sep, "/")
        if rel == "run.json" or rel == "records" \
                or rel.startswith("records/"):
            return
        if rel in found:
            return
        sha, size = hash_file(real)
        found[rel] = {"path": rel, "sha256": sha, "bytes": size}

    def walk_error(exc):
        raise RecordError(f"cannot list evidence {exc.filename}: "
                          f"{exc.strerror or exc}")

    for path in paths:
        if not os.path.isabs(path) or os.path.islink(path):
            continue
        real = os.path.realpath(path)
        if real != out_real \
                and not real.startswith(out_real + os.sep):
            continue
        if not os.path.exists(real):
            continue
        if os.path.isdir(real):
            for dirpath, dirnames, filenames in os.walk(
                    real, followlinks=False, onerror=walk_error):
                dirnames[:] = [
                    d for d in dirnames
                    if not os.path.islink(os.path.join(dirpath, d))]
                for name in filenames:
                    fp = os.path.join(dirpath, name)
                    if os.path.islink(fp) or not os.path.isfile(fp):
                        continue
                    add_file(fp)
        elif os.path.isfile(real):
            add_file(real)
    return [found[rel] for rel in sorted(found)]


def valid_step_name(name):
    return name not in ("", ".", "..") and "/" not in name \
        and "\\" not in name


def check_records_dir(out):
    """<out>/records must be absent or a real directory, never a
    symlink: a symlink would let record writes and the engine's
    record cleanup escape --out."""
    path = os.path.join(out, "records")
    if os.path.islink(path):
        raise RecordError("records is a symlink")
    if os.path.exists(path) and not os.path.isdir(path):
        raise RecordError("records is not a directory")


def tool_entry(line):
    """One 'name<TAB>path<TAB>version' payload -> the record's tool
    object. argv reaches Python surrogate-escaped under a non-UTF-8
    locale: encode back to the original bytes and require UTF-8, so
    the record holds the exact text or the step fails - never altered
    text. -> dict; raises RecordError."""
    try:
        text = line.encode("utf-8", "surrogateescape").decode("utf-8")
    except UnicodeError:
        raise RecordError(f"tool line is not UTF-8: {line!r}")
    # the first two tabs separate the fields; a version that itself
    # holds a tab stays whole, as it does in logs/versions.txt
    fields = text.split("\t", 2)
    if len(fields) != 3:
        raise RecordError(f"bad tool line: {line!r}")
    return {"name": fields[0], "path": fields[1],
            "version": fields[2]}


def cmd_step(args):
    out = args.out
    if not valid_step_name(args.step):
        return fail(f"bad step name: {args.step!r}")
    try:
        check_records_dir(out)
        entries = evidence_entries(out, args.evidence)
        rec = {
            "schema": SCHEMA_RECORD,
            "step": args.step,
            "verdict": args.verdict,
            "detail": args.detail,
            "evidence": entries,
        }
        if args.tool_line:
            rec["tools"] = [tool_entry(line)
                            for line in args.tool_line]
        if args.metric:
            metrics = {}
            for name, value in args.metric:
                if not METRIC_NAME_RE.fullmatch(name):
                    return fail(f"bad metric name: {name!r}")
                if not METRIC_VALUE_RE.fullmatch(value):
                    return fail(f"bad metric value: {value!r}")
                metrics[name] = int(value)
            rec["metrics"] = metrics
        write_json(os.path.join(out, "records", args.step + ".json"),
                   rec)
    except (RecordError, OSError) as exc:
        return fail(str(exc))
    return 0


def read_run_id(out):
    try:
        with open(os.path.join(out, "run-id"), encoding="utf-8") as fh:
            run_id = fh.read().strip()
    except OSError as exc:
        raise RecordError(f"cannot read run-id: {exc}")
    if not run_id:
        raise RecordError("missing run-id")
    return run_id


def read_inputs(out):
    """-> {"tree_sha256": ..., "vav_sha256": ...} from the <out>/inputs
    lines "<name> sha256 <hex>"."""
    found = {}
    try:
        with open(os.path.join(out, "inputs"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) == 3 and parts[1] == "sha256":
                    found[parts[0]] = parts[2]
    except OSError as exc:
        raise RecordError(f"cannot read inputs: {exc}")
    tree = found.get("tree")
    vav = found.get("vav")
    if not tree or not vav:
        raise RecordError("missing inputs binding")
    inputs = {"tree_sha256": tree, "vav_sha256": vav}
    # ingest runs bind a third digest: the foreign report folder
    if found.get("from"):
        inputs["from_sha256"] = found["from"]
    return inputs


def read_record(out, step):
    """-> the parsed record of <step>, or None when absent; raises
    RecordError on a malformed record."""
    path = os.path.join(out, "records", step + ".json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise RecordError(f"malformed record {step}: {exc}")
    if not isinstance(rec, dict) or rec.get("verdict") not in VERDICTS:
        raise RecordError(f"malformed record {step}: bad verdict")
    return rec


def aggregate(run_id, engine, inputs, step_names, steps, missing):
    """-> the run.json object of a complete run, built only from the
    step records already read: the worst verdict (a missing record
    is ERROR), exit_code, the versions record's tools and the
    exceptions figure. Pure - cmd_run writes the result."""
    if missing:
        verdict = "ERROR"
    else:
        # a FINDINGS of a findings-producing step is judged by the
        # accepted step: in a run that has it, their verdicts do
        # not count (verdict_rc in lib/common.sh mirrors this)
        excused = "accepted" in step_names
        verdict = max(
            (("OK" if excused and r["verdict"] == "FINDINGS"
              and r.get("step") in FINDINGS_STEPS
              else r["verdict"]) for r in steps),
            key=lambda v: VERDICT_RANK[v], default="OK")
    if verdict == "ERROR":
        exit_code = 2
    elif verdict in ("FAIL", "FINDINGS"):
        exit_code = 1
    else:
        exit_code = 0
    tools = []
    for rec in steps:
        if rec.get("step") == "versions":
            tools = rec.get("tools", [])
            break
    # the run's exceptions, the same figures write_status puts in
    # status.txt's bracket: accepted findings matched by the
    # accepted step, tolerated files of the scope step
    exceptions = {}
    for rec in steps:
        metrics = rec.get("metrics")
        if not isinstance(metrics, dict):
            continue
        if rec.get("step") == "accepted":
            n = metrics.get("accepted")
            if type(n) is int and n > 0:
                exceptions["accepted_findings"] = n
        elif rec.get("step") == "scope":
            try:
                t = (metrics["unanalysed"]
                     - metrics["unanalysed_beyond"]
                     + metrics["uncovered"]
                     - metrics["uncovered_beyond"]
                     + metrics["untested"]
                     - metrics["untested_beyond"])
            except KeyError:
                continue
            if t > 0:
                exceptions["scope_tolerated"] = t
    obj = {
        "schema": SCHEMA_RUN,
        "run_id": run_id,
        "engine": engine,
        "inputs": inputs,
        "verdict": verdict,
        "exit_code": exit_code,
        "steps": steps,
        "missing_steps": missing,
        "tools": tools,
    }
    if exceptions:
        obj["exceptions"] = exceptions
    return obj


def cmd_run(args):
    out = args.out
    for s in args.steps:
        if not valid_step_name(s):
            return fail(f"bad step name: {s!r}")
    try:
        check_records_dir(out)
        run_id = read_run_id(out)
        inputs = read_inputs(out)
        steps = []
        missing = []
        for s in args.steps:
            rec = read_record(out, s)
            if rec is None:
                missing.append(s)
            else:
                steps.append(rec)
        obj = aggregate(run_id, args.engine, inputs, args.steps,
                        steps, missing)
        write_json(os.path.join(out, "run.json"), obj)
        # the engine cross-checks this against the status verdict
        # before sealing --out; stdout carries digits only
        print(obj["exit_code"])
    except (RecordError, OSError) as exc:
        return fail(str(exc))
    return 0


def main():
    parser = argparse.ArgumentParser(
        description="write sw-audit step records and run.json")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("step", help="write records/<step>.json")
    p.add_argument("--out", required=True)
    p.add_argument("--step", required=True)
    p.add_argument("--verdict", required=True, choices=VERDICTS)
    p.add_argument("--detail", default="")
    p.add_argument("--tool-line", action="append", default=[],
                   metavar="LINE",
                   help="a tool line 'name<TAB>path<TAB>version' as "
                        "one argument, repeatable")
    p.add_argument("--evidence", action="append", default=[],
                   metavar="PATH",
                   help="an evidence path, repeatable; paths outside "
                        "--out, missing paths and symlinks are skipped")
    p.add_argument("--metric", nargs=2, action="append", default=[],
                   metavar=("NAME", "VALUE"),
                   help="a metric, repeatable; NAME is "
                        "[a-z][a-z0-9_]*, VALUE a non-negative integer")
    p.set_defaults(func=cmd_step)

    p = sub.add_parser("run", help="write run.json of an 'all' run")
    p.add_argument("--out", required=True)
    p.add_argument("--engine", required=True)
    p.add_argument("--steps", nargs="+", required=True, metavar="STEP",
                   help="step names in canonical order")
    p.set_defaults(func=cmd_run)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
