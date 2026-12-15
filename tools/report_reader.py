#!/usr/bin/env python3
"""Read-only evidence reader for a sealed 'all' run.

Checks that an unpacked results directory is internally consistent -
the sealed marker, run-id, inputs bindings, run.json against the
step records and the supplied V&V snapshot - and prints the checked
aggregate JSON. Nothing is re-evaluated: no step is rerun and no
measurement is recomputed, so a recorded negative outcome is a valid
input. Local consistency is checked, authenticity is not proven.
"""

import argparse
import json
import os
import re
import subprocess
import sys

# run as a script, the tool must leave the engine directory unchanged:
# no bytecode cache beside the modules it imports (the sw-audit
# launcher sets PYTHONDONTWRITEBYTECODE for the same reason)
if __name__ == "__main__":
    sys.dont_write_bytecode = True

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import record  # noqa: E402

try:
    import jsonschema  # noqa: E402
except ImportError:
    jsonschema = None

ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA_PATH = os.path.join(ENGINE_DIR, "schema", "records.schema.json")
HEX64 = re.compile(r"[0-9a-f]{64}")

_SCHEMA = None


def schema_validator():
    """A draft 2020-12 validator for schema/records.schema.json; the
    file is self-contained ($defs + internal $refs only)."""
    global _SCHEMA
    if jsonschema is None:
        raise record.RecordError("jsonschema is not installed")
    if _SCHEMA is None:
        try:
            with open(SCHEMA_PATH, encoding="utf-8") as fh:
                _SCHEMA = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            raise record.RecordError(f"cannot load schema: {exc}")
    return jsonschema.Draft202012Validator(_SCHEMA)


def no_duplicates(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise record.RecordError(f"duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def no_float(text):
    raise record.RecordError(f"non-integer number {text}")


def load_json(path, what):
    """-> the parsed JSON of a regular file; duplicate keys and
    non-integer numbers (any float, NaN, Infinity) are refused."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise record.RecordError(f"cannot read {what}: {exc}")
    try:
        return json.loads(text, object_pairs_hook=no_duplicates,
                          parse_float=no_float,
                          parse_constant=no_float)
    except json.JSONDecodeError as exc:
        raise record.RecordError(f"malformed {what}: {exc}")


def validate(obj, what):
    """obj must satisfy schema/records.schema.json (the oneOf of the
    record and run defs); the most specific error is reported."""
    errors = sorted(schema_validator().iter_errors(obj),
                    key=lambda e: [str(p) for p in e.absolute_path])
    if not errors:
        return
    e = errors[0]
    # a oneOf failure carries the branch errors in .context
    while e.context:
        e = sorted(e.context,
                   key=lambda c: [str(p) for p in c.absolute_path])[0]
    where = "/".join(str(p) for p in e.absolute_path) or "<root>"
    raise record.RecordError(f"{what} fails the schema at {where}: "
                             f"{e.message}")


def check_evidence(results_real, entry):
    """One evidence entry of a step record: the path stays a regular
    file inside results - no absolute, empty, '.' or '..' component,
    no symlink on the way, no special file - and its size and sha256
    match the record."""
    rel = entry["path"]
    parts = rel.split("/")
    if rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise record.RecordError(
            f"unsafe evidence path {rel!r}")
    probe = results_real
    for part in parts:
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            raise record.RecordError(
                f"evidence path crosses a symlink: {rel!r}")
    real = os.path.realpath(probe)
    if real != results_real \
            and not real.startswith(results_real + os.sep):
        raise record.RecordError(
            f"evidence path escapes results: {rel!r}")
    if not os.path.isfile(real):
        raise record.RecordError(
            f"evidence is not a regular file: {rel!r}")
    sha, size = record.hash_file(real)
    if sha != entry["sha256"] or size != entry["bytes"]:
        raise record.RecordError(f"evidence digest mismatch: {rel!r}")


def regular_file(path, name):
    """A control file must be a regular file where it is read -
    a symlink, directory, special file or absent path is refused."""
    if os.path.islink(path) or not os.path.isfile(path):
        raise record.RecordError(f"{name} must be a regular file")


def bound_inputs(results):
    """-> record.read_inputs' dict, after proving the inputs file
    holds exactly the tree/vav sha256 bindings: no 'from' or
    'command' marker, no other lines, each digest valid hex."""
    regular_file(os.path.join(results, "inputs"), "inputs")
    inputs = record.read_inputs(results)
    path = os.path.join(results, "inputs")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise record.RecordError(f"cannot read inputs: {exc}")
    seen = set()
    for line in lines:
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 3 or parts[1] != "sha256" \
                or parts[0] not in ("tree", "vav") \
                or not HEX64.fullmatch(parts[2]) \
                or parts[0] in seen:
            raise record.RecordError(
                f"unexpected inputs line: {line!r}")
        seen.add(parts[0])
    if seen != {"tree", "vav"}:
        raise record.RecordError("inputs lacks the tree/vav bindings")
    return inputs


def engine_names_and_vav_digest(vav):
    """-> (step names, vav dir digest) from one bash call into the
    trusted engine lib: paths go positionally, never interpolated."""
    script = ("set -eo pipefail\n"
              '. "$1/lib/common.sh"\n'
              'printf \'%s\\n\' "${STATUS_STEPS[@]}"\n'
              'dir_digest "$2"\n')
    try:
        proc = subprocess.run(
            ["bash", "-c", script, "report-reader",
             ENGINE_DIR, vav],
            capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        raise record.RecordError(f"cannot query the engine: {exc}")
    if proc.returncode != 0:
        detail = proc.stderr.strip() or "engine query failed"
        raise record.RecordError(f"cannot digest vav: {detail}")
    lines = proc.stdout.splitlines()
    if len(lines) < 2 or not HEX64.fullmatch(lines[-1]):
        raise record.RecordError("unexpected engine query output")
    names = lines[:-1]
    if not names or len(set(names)) != len(names) \
            or any(not n or "/" in n or "\\" in n for n in names):
        raise record.RecordError("unexpected step list from the engine")
    return names, lines[-1]


def check_provenance(results, run_id, engine, inputs, prov):
    """An OK provenance step binds the run: provenance.txt must be
    one of its evidence files, and the file must open with the run
    id and engine lines followed by exactly the tree/vav sha256
    bindings of inputs - the producer's format
    (steps/provenance.sh). An ERROR or missing provenance step is
    not held to this."""
    if not any(e["path"] == "provenance.txt"
               for e in prov["evidence"]):
        raise record.RecordError(
            "OK provenance does not record provenance.txt as evidence")
    path = os.path.join(results, "provenance.txt")
    regular_file(path, "provenance.txt")
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise record.RecordError(f"cannot read provenance.txt: {exc}")
    if len(lines) < 2 or lines[0] != f"run id {run_id}" \
            or lines[1] != f"engine {engine}":
        raise record.RecordError(
            "provenance.txt does not open with 'run id' and 'engine'")
    rest = lines[2:]
    for key, want in (("tree sha256", inputs["tree_sha256"]),
                      ("vav sha256", inputs["vav_sha256"])):
        found = [line for line in rest if line.startswith(key + " ")]
        if found != [f"{key} {want}"]:
            raise record.RecordError(
                f"provenance.txt {key} disagrees with the inputs")


def read_all(results, vav):
    """-> the checked run.json object of a sealed 'all' results
    directory. Raises record.RecordError on any inconsistency; reads
    only, never writes inside results or vav."""
    results_real = os.path.realpath(results)
    if not os.path.isdir(results_real):
        raise record.RecordError(
            f"not a results directory: {results}")
    vav_real = os.path.realpath(vav)
    if not os.path.isdir(vav_real):
        raise record.RecordError(
            f"not a vav snapshot directory: {vav}")

    sealed = os.path.join(results_real, "sealed")
    regular_file(sealed, "sealed")
    if os.path.getsize(sealed) != 0:
        raise record.RecordError("sealed marker is not empty")

    record.check_records_dir(results_real)
    records_dir = os.path.join(results_real, "records")
    if not os.path.isdir(records_dir):
        raise record.RecordError("missing records directory")

    regular_file(os.path.join(results_real, "run-id"), "run-id")
    run_id = record.read_run_id(results_real)
    inputs = bound_inputs(results_real)

    names, digest = engine_names_and_vav_digest(vav_real)
    if digest != inputs["vav_sha256"]:
        raise record.RecordError(
            "vav snapshot does not match the recorded vav binding")

    run_path = os.path.join(results_real, "run.json")
    regular_file(run_path, "run.json")
    run = load_json(run_path, "run.json")
    validate(run, "run.json")
    if run.get("schema") != record.SCHEMA_RUN:
        raise record.RecordError("run.json is not a run record")

    present = {}
    for name in os.listdir(records_dir):
        if not name.endswith(".json"):
            continue
        step = name[:-len(".json")]
        if step not in names:
            raise record.RecordError(
                f"unexpected record file records/{name}")
        fpath = os.path.join(records_dir, name)
        if os.path.islink(fpath):
            raise record.RecordError(
                f"record is a symlink: records/{name}")
        if not os.path.isfile(fpath):
            raise record.RecordError(
                f"record is not a regular file: records/{name}")
        present[step] = fpath

    steps = []
    by_step = {}
    for name in names:
        fpath = present.get(name)
        if fpath is None:
            continue
        rec = load_json(fpath, f"record {name}")
        validate(rec, f"record {name}")
        if rec.get("schema") != record.SCHEMA_RECORD:
            raise record.RecordError(
                f"record {name} is not a step record")
        if rec.get("step") != name:
            raise record.RecordError(
                f"record {name}: step field is {rec.get('step')!r}")
        for entry in rec["evidence"]:
            check_evidence(results_real, entry)
        by_step[name] = rec
        steps.append(rec)
    missing = [n for n in names if n not in by_step]

    engine = run.get("engine")
    if not isinstance(engine, str) or not engine:
        raise record.RecordError("run.json has no engine identity")
    prov = by_step.get("provenance")
    if prov is not None and prov.get("verdict") == "OK":
        check_provenance(results_real, run_id, engine, inputs, prov)

    expected = record.aggregate(run_id, engine, inputs, names,
                                steps, missing)
    if expected != run:
        raise record.RecordError(
            "run.json disagrees with step records or bindings")
    return run


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="check a sealed sw-audit 'all' results directory "
                    "and print its verified run.json")
    parser.add_argument("--from", dest="results", required=True,
                        metavar="RESULTS",
                        help="unpacked results directory of a sealed "
                             "'all' run")
    parser.add_argument("--vav", required=True, metavar="VAV",
                        help="the V&V snapshot the run was bound to")
    args = parser.parse_args(argv)
    try:
        run = read_all(args.results, args.vav)
    except record.RecordError as exc:
        print(f"report_reader: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # no traceback on stderr
        print(f"report_reader: {type(exc).__name__}: {exc}",
              file=sys.stderr)
        return 2
    json.dump(run, sys.stdout, sort_keys=True, indent=2,
              ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
