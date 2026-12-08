"""Step records and run.json tests: tools/record.py and the engine
integration (records/<step>.json per set_status, run.json per 'all')."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import (
    PROBE_TOOLS, ROOT, SAMPLE_TOOLS, STATUS_STEP_NAMES, EngineTestCase,
    bash_major, read_status, san_compilers_on_path, tools_on_path,
    write_file)

RECORD = os.path.join(ROOT, "tools", "record.py")
SCHEMA = os.path.join(ROOT, "schema", "records.schema.json")


def run_record(*args):
    return subprocess.run([sys.executable, RECORD, *args],
                          capture_output=True, text=True, timeout=30)


def schema_validator():
    """A draft 2020-12 validator for schema/records.schema.json; the
    file is self-contained ($defs + internal $refs only)."""
    import jsonschema
    with open(SCHEMA, encoding="utf-8") as fh:
        return jsonschema.Draft202012Validator(json.load(fh))


def jsonschema_available():
    try:
        import jsonschema  # noqa: F401
    except ImportError:
        return False
    return True


class RecordToolsTest(unittest.TestCase):
    """tools/record.py step and run: stdlib only, no engine - these
    run on every platform."""

    def make_out(self, td):
        out = os.path.join(td, "out")
        os.makedirs(out)
        return out

    def make_run(self, td, verdicts, tools=None):
        """An --out with run-id, inputs and one record per step in
        verdicts (a None verdict leaves the record absent)."""
        out = self.make_out(td)
        write_file(os.path.join(out, "run-id"), "rid-1\n")
        write_file(os.path.join(out, "inputs"),
                   "tree sha256 %s\nvav sha256 %s\n"
                   % ("a" * 64, "b" * 64))
        for step, verdict in verdicts.items():
            if verdict is None:
                continue
            rec = {"schema": "sw-audit.record/1", "step": step,
                   "verdict": verdict, "detail": "", "evidence": []}
            if tools and step in tools:
                rec["tools"] = tools[step]
            write_file(os.path.join(out, "records", step + ".json"),
                       json.dumps(rec))
        return out

    def test_step_record_shape(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            os.makedirs(os.path.join(out, "logs"))
            write_file(os.path.join(out, "logs", "a.txt"), "alpha\n")
            write_file(os.path.join(out, "logs", "b.txt"), "beta beta\n")
            r = run_record(
                "step", "--out", out, "--step", "versions",
                "--verdict", "OK", "--detail", "fine",
                "--evidence", os.path.join(out, "logs", "b.txt"),
                "--evidence", os.path.join(out, "logs", "a.txt"))
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "versions.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(rec["schema"], "sw-audit.record/1")
            self.assertEqual(rec["step"], "versions")
            self.assertEqual(rec["verdict"], "OK")
            self.assertEqual(rec["detail"], "fine")
            # evidence sorted by path, relative to --out, digested
            self.assertEqual([e["path"] for e in rec["evidence"]],
                             ["logs/a.txt", "logs/b.txt"])
            ea = rec["evidence"][0]
            self.assertEqual(ea["sha256"],
                             hashlib.sha256(b"alpha\n").hexdigest())
            self.assertEqual(ea["bytes"], len(b"alpha\n"))
            self.assertNotIn("tools", rec)

    def test_evidence_directory_and_skips(self):
        """A directory expands recursively; paths outside --out,
        missing paths and symlinks are skipped silently."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            d = os.path.join(out, "logs", "dir")
            os.makedirs(os.path.join(d, "sub"))
            write_file(os.path.join(d, "x.txt"), "x\n")
            write_file(os.path.join(d, "sub", "y.txt"), "y\n")
            link = os.path.join(d, "link.txt")
            os.symlink(os.path.join(d, "x.txt"), link)
            outside = os.path.join(td, "outside.txt")
            write_file(outside, "out\n")
            r = run_record(
                "step", "--out", out, "--step", "probe",
                "--verdict", "FINDINGS",
                "--evidence", d, "--evidence", outside,
                "--evidence", os.path.join(out, "logs", "missing.txt"),
                "--evidence", link)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "probe.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual([e["path"] for e in rec["evidence"]],
                             ["logs/dir/sub/y.txt", "logs/dir/x.txt"])

    def test_tools_key_only_with_tool_args(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            tools = [["gcc", "/usr/bin/gcc", "gcc 15.2"],
                     ["cmake", "/usr/bin/cmake", "cmake 4.2"]]
            args = ["step", "--out", out, "--step", "versions",
                    "--verdict", "OK"]
            for t in tools:
                args += ["--tool-line=" + "\t".join(t)]
            r = run_record(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "versions.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(
                rec["tools"],
                [{"name": n, "path": p, "version": v}
                 for n, p, v in tools])

    def test_tool_line_option_like_fields(self):
        """Fields that look like options ('-', '-snapshot',
        '--evidence') are data inside the --tool-line payload, not
        argparse options."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            r = run_record(
                "step", "--out", out, "--step", "versions",
                "--verdict", "OK",
                "--tool-line=odd\t-\t-snapshot",
                "--tool-line=--evidence\tp\t--tool")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "versions.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(
                rec["tools"],
                [{"name": "odd", "path": "-", "version": "-snapshot"},
                 {"name": "--evidence", "path": "p",
                  "version": "--tool"}])

    def test_bad_tool_line_fails(self):
        """A payload with fewer than three tab-separated fields, or
        whose bytes are not UTF-8, fails the record - the text is
        never altered to fit."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            for payload in ("a\tb", "no-tabs", "a\tb\t\udcff"):
                with self.subTest(payload=payload):
                    r = run_record(
                        "step", "--out", out, "--step", "versions",
                        "--verdict", "OK",
                        "--tool-line=" + payload)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertIn("tool line", r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(out, "records", "versions.json")))

    def test_tool_line_version_keeps_tabs(self):
        """Only the first two tabs separate fields: a version holding
        a tab stays whole."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            r = run_record(
                "step", "--out", out, "--step", "versions",
                "--verdict", "OK", "--tool-line=a\tb\tc\td")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "versions.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(
                rec["tools"],
                [{"name": "a", "path": "b", "version": "c\td"}])

    def test_invalid_verdict_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            r = run_record("step", "--out", out, "--step", "versions",
                           "--verdict", "MAYBE")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(
                os.path.join(out, "records")))

    def test_run_verdict_table(self):
        cases = [
            ({"versions": "OK", "build": "OK"}, "OK", 0, []),
            ({"versions": "OK", "build": "FINDINGS"},
             "FINDINGS", 1, []),
            ({"versions": "FAIL", "build": "FINDINGS"},
             "FAIL", 1, []),
            ({"versions": "ERROR", "build": "OK"},
             "ERROR", 2, []),
            ({"versions": "OK", "build": None},
             "ERROR", 2, ["build"]),
        ]
        for verdicts, want_v, want_rc, want_missing in cases:
            with self.subTest(verdicts=verdicts):
                with tempfile.TemporaryDirectory() as td:
                    out = self.make_run(td, verdicts)
                    r = run_record(
                        "run", "--out", out, "--engine", "eng-1",
                        "--steps", *verdicts)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    with open(os.path.join(out, "run.json"),
                              encoding="utf-8") as fh:
                        run = json.load(fh)
                    self.assertEqual(run["verdict"], want_v)
                    self.assertEqual(run["exit_code"], want_rc)
                    self.assertEqual(run["missing_steps"], want_missing)

    def test_run_order_and_tools(self):
        tools = {"versions": [
            {"name": "gcc", "path": "/usr/bin/gcc", "version": "gcc 15"}]}
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(
                td, {"probe": "OK", "versions": "OK", "build": "OK"},
                tools=tools)
            r = run_record(
                "run", "--out", out, "--engine", "eng-1",
                "--steps", "probe", "versions", "build")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "run.json"),
                      encoding="utf-8") as fh:
                run = json.load(fh)
            self.assertEqual([s["step"] for s in run["steps"]],
                             ["probe", "versions", "build"])
            self.assertEqual(run["tools"], tools["versions"])
            self.assertEqual(run["run_id"], "rid-1")
            self.assertEqual(run["inputs"]["tree_sha256"], "a" * 64)
            self.assertEqual(run["inputs"]["vav_sha256"], "b" * 64)

    def test_run_tools_empty_without_versions_tools(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(td, {"versions": "OK"})
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "run.json"),
                      encoding="utf-8") as fh:
                run = json.load(fh)
            self.assertEqual(run["tools"], [])

    def test_run_missing_run_id_or_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(
                os.path.join(out, "run.json")))
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            write_file(os.path.join(out, "run-id"), "rid-1\n")
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(
                os.path.join(out, "run.json")))

    def test_write_json_follows_umask(self):
        """mkstemp makes 0600; the record gets 0o666 masked by the
        process umask, like the text evidence does."""
        for mask, want in ((0o027, 0o640), (0o022, 0o644)):
            with self.subTest(umask=oct(mask)):
                with tempfile.TemporaryDirectory() as td:
                    out = self.make_out(td)
                    old = os.umask(mask)
                    try:
                        r = run_record(
                            "step", "--out", out, "--step",
                            "versions", "--verdict", "OK")
                    finally:
                        os.umask(old)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    mode = os.stat(os.path.join(
                        out, "records", "versions.json")
                        ).st_mode & 0o777
                    self.assertEqual(mode, want)

    def test_records_symlink_refused(self):
        """<out>/records as a symlink is refused by both subcommands:
        nothing is written through it."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            target = os.path.join(td, "target")
            os.makedirs(target)
            os.symlink(target, os.path.join(out, "records"))
            r = run_record("step", "--out", out, "--step",
                           "versions", "--verdict", "OK")
            self.assertEqual(r.returncode, 2)
            self.assertEqual(os.listdir(target), [])
            write_file(os.path.join(out, "run-id"), "rid-1\n")
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       % ("a" * 64, "b" * 64))
            r = run_record("run", "--out", out, "--engine", "e",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(
                os.path.join(out, "run.json")))
            self.assertEqual(os.listdir(target), [])

    def test_run_prints_exit_code(self):
        """'run' prints the exit_code it wrote as one digits-only
        line on stdout, so the engine can cross-check it against
        the status verdict before sealing."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(td, {"versions": "OK"})
            r = run_record("run", "--out", out, "--engine", "e",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "0\n")
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(td, {"versions": None})
            r = run_record("run", "--out", out, "--engine", "e",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "2\n")

    def test_run_malformed_record(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(td, {"versions": "OK"})
            write_file(os.path.join(out, "records", "versions.json"),
                       "not json{{{\n")
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "versions")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(os.path.exists(
                os.path.join(out, "run.json")))

    @unittest.skipUnless(jsonschema_available(),
                         "jsonschema not installed")
    def test_step_record_validates(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            write_file(os.path.join(out, "logs", "a.txt"), "alpha\n")
            r = run_record(
                "step", "--out", out, "--step", "versions",
                "--verdict", "OK",
                "--evidence", os.path.join(out, "logs", "a.txt"),
                "--tool-line=gcc\t/usr/bin/gcc\tgcc 15")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "versions.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            validator = schema_validator()
            self.assertEqual(list(validator.iter_errors(rec)), [])

    @unittest.skipUnless(jsonschema_available(),
                         "jsonschema not installed")
    def test_run_json_validates(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(
                td, {"versions": "OK", "build": "FINDINGS"})
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "versions", "build")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "run.json"),
                      encoding="utf-8") as fh:
                run = json.load(fh)
            validator = schema_validator()
            self.assertEqual(list(validator.iter_errors(run)), [])

    @unittest.skipUnless(jsonschema_available(),
                         "jsonschema not installed")
    def test_step_record_with_metrics_validates(self):
        with tempfile.TemporaryDirectory() as td:
            out = self.make_out(td)
            r = run_record(
                "step", "--out", out, "--step", "static-a",
                "--verdict", "FINDINGS", "--detail", "d",
                "--metric", "findings_located", "3",
                "--metric", "incomplete", "0")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "records", "static-a.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            validator = schema_validator()
            self.assertEqual(list(validator.iter_errors(rec)), [])

    @unittest.skipUnless(jsonschema_available(),
                         "jsonschema not installed")
    def test_run_with_from_sha256_validates(self):
        """An ingest run's inputs carry a third digest."""
        with tempfile.TemporaryDirectory() as td:
            out = self.make_run(td, {"static-a": "OK"})
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       "from sha256 %s\n"
                       % ("a" * 64, "b" * 64, "c" * 64))
            r = run_record("run", "--out", out, "--engine", "eng-1",
                           "--steps", "static-a")
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "run.json"),
                      encoding="utf-8") as fh:
                run = json.load(fh)
            self.assertEqual(run["inputs"]["from_sha256"], "c" * 64)
            validator = schema_validator()
            self.assertEqual(list(validator.iter_errors(run)), [])


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class RecordEngineTest(EngineTestCase):
    """records/<step>.json and run.json as the engine writes them."""

    def test_all_writes_run_json_and_rerun_removes_it(self):
        """'all' on the minimal fixture leaves a valid run.json whose
        exit_code equals the process exit code; a single-step rerun
        removes it together with the seal."""
        if not tools_on_path(SAMPLE_TOOLS):
            self.skipTest("not all tools on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("all", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            rj = os.path.join(out, "run.json")
            self.assertTrue(os.path.isfile(rj))
            with open(rj, encoding="utf-8") as fh:
                run = json.load(fh)
            self.assertEqual(run["schema"], "sw-audit.run/1")
            self.assertEqual(run["exit_code"], r.returncode)
            self.assertEqual([s["step"] for s in run["steps"]],
                             STATUS_STEP_NAMES)
            self.assertEqual(run["missing_steps"], [])
            self.assertTrue(run["tools"])
            # every evidence digest matches the file on disk
            for rec in run["steps"]:
                for e in rec["evidence"]:
                    p = os.path.join(out, e["path"])
                    self.assertTrue(os.path.isfile(p), e["path"])
                    with open(p, "rb") as fh:
                        self.assertEqual(
                            hashlib.sha256(fh.read()).hexdigest(),
                            e["sha256"], e["path"])
                    self.assertEqual(os.path.getsize(p), e["bytes"],
                                     e["path"])
            if jsonschema_available():
                validator = schema_validator()
                self.assertEqual(
                    list(validator.iter_errors(run)), [])
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(rj))
            self.assertFalse(os.path.exists(
                os.path.join(out, "sealed")))

    def test_record_tools_split_keeps_empty_path(self):
        """A RECORD_TOOLS entry 'name<TAB><TAB>version' (empty path)
        reaches record.py as one --tool-line payload: the empty field
        stays empty instead of collapsing like 'read' would."""
        common = os.path.join(ROOT, "lib", "common.sh")
        script = (
            "set -u; . '%s'; OUT=/tmp/rec-split-out; ENGINE_DIR='%s'; "
            "python3() { printf '<%%s>\\n' \"$@\"; }; "
            "RECORD_TOOLS=(\"a\"$'\\t'\"pa\"$'\\t'\"va\" "
            "\"b\"$'\\t'$'\\t'\"vb\"); record_step versions OK ''"
            % (common, ROOT))
        r = subprocess.run(["bash", "-c", script], capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertIn("<--tool-line=a\tpa\tva>", lines)
        self.assertIn("<--tool-line=b\t\tvb>", lines)

    def test_seal_run_checks_agreement(self):
        """seal_run seals --out and returns the status verdict's rc
        when run.json's exit_code agrees; on disagreement it drops
        run.json unsealed (3), and returns 4 when the seal cannot be
        written. This covers the compare-and-seal 'all' runs before
        verdict_rc: a live disagreement cannot be forced without a
        test hook in the engine."""
        common = os.path.join(ROOT, "lib", "common.sh")

        def fixture(td, verdicts, head, sealed_dir=False):
            out = os.path.join(td, "out")
            lines = [head]
            for s in STATUS_STEP_NAMES:
                v = verdicts.get(s, "OK")
                write_file(os.path.join(out, ".status", s),
                           "%s\t%s\t\n" % (s, v))
                lines.append("%-10s %s \n" % (s, v))
            write_file(os.path.join(out, "status.txt"), "".join(lines))
            write_file(os.path.join(out, "run.json"), "{}\n")
            if sealed_dir:
                os.makedirs(os.path.join(out, "sealed"))
            return out

        def call_seal(out, json_rc):
            script = ("set -u; . '%s'; OUT='%s'; seal_run %s; "
                      "echo \"$?\"" % (common, out, json_rc))
            r = subprocess.run(["bash", "-c", script],
                               capture_output=True, text=True,
                               timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.strip()

        cases = [
            # (verdicts, status head, json rc, sealed-is-dir,
            #  want rc, want sealed, want run.json)
            ({}, "OK\n", 0, False, "0", True, True),
            ({}, "OK\n", 1, False, "3", False, False),
            ({"symbols": "FINDINGS"}, "OK\n", 1, False,
             "1", True, True),
            ({"symbols": "FINDINGS"}, "OK\n", 0, False,
             "3", False, False),
            # a findings-producing step's FINDINGS is judged by the
            # accepted step present in every run: it does not count
            ({"build": "FINDINGS"}, "OK\n", 0, False,
             "0", True, True),
            # the accepted step's own FINDINGS counts as before
            ({"accepted": "FINDINGS"}, "OK\n", 1, False,
             "1", True, True),
            ({}, "OK\n", 0, True, "4", False, True),
        ]
        for i, (verdicts, head, jrc, sdir, want_rc,
                want_sealed, want_run) in enumerate(cases):
            with self.subTest(case=i):
                with tempfile.TemporaryDirectory() as td:
                    out = fixture(td, verdicts, head, sdir)
                    self.assertEqual(call_seal(out, jrc), want_rc)
                    sealed = os.path.join(out, "sealed")
                    self.assertEqual(os.path.isfile(sealed),
                                     want_sealed)
                    self.assertEqual(
                        os.path.exists(os.path.join(out, "run.json")),
                        want_run)

    def test_check_run_agrees_never_seals(self):
        """check_run_agrees is the agreement half seal_run shares
        with ingest: it returns the status rc or 3 on disagreement,
        and never writes sealed - an ingest --out stays unsealed."""
        common = os.path.join(ROOT, "lib", "common.sh")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            write_file(os.path.join(out, "status.txt"),
                       "OK\n%-10s OK \n" % "provenance")
            write_file(os.path.join(out, ".status", "provenance"),
                       "provenance\tOK\t\n")
            write_file(os.path.join(out, "run.json"), "{}\n")
            script = ("set -u; . '%s'; STATUS_STEPS=(provenance); "
                      "OUT='%s'; check_run_agrees 0; echo \"$?\""
                      % (common, out))
            r = subprocess.run(["bash", "-c", script],
                               capture_output=True, text=True,
                               timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "0")
            self.assertFalse(os.path.exists(
                os.path.join(out, "sealed")))
            self.assertTrue(os.path.exists(
                os.path.join(out, "run.json")))

    def test_unclearable_evidence_gives_empty_record(self):
        """When fresh_evidence cannot clear a stale path the step
        ERRORs without running; its record must list no evidence -
        hashing the leftovers would attribute them to a step that
        never ran. The old summary stays on disk throughout."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write read-only files")
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            summary = os.path.join(out, "logs", "probe-summary.txt")
            r = self.run_engine("probe", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.isfile(summary))
            os.remove(summary)
            os.mkdir(summary)
            write_file(os.path.join(summary, "stuck"), "x\n")
            os.chmod(summary, 0o555)
            try:
                r = self.run_engine("probe", *args)
            finally:
                os.chmod(summary, 0o755)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot clear stale evidence",
                          read_status(out))
            self.assertTrue(os.path.isdir(summary))
            with open(os.path.join(out, "records", "probe.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(rec["verdict"], "ERROR")
            self.assertEqual(rec["evidence"], [])

    def test_symlinked_records_errors_step(self):
        """records/ as a symlink: record.py refuses, set_status fails
        closed to ERROR 'cannot write step record', and nothing is
        written through the link."""
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            target = os.path.join(td, "target")
            os.makedirs(target)
            args = self.fixture_args(out, work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            shutil.rmtree(os.path.join(out, "records"))
            os.symlink(target, os.path.join(out, "records"))
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot write step record",
                          read_status(out))
            self.assertEqual(os.listdir(target), [])

    def test_record_failure_errors_step(self):
        """A step whose record cannot be written ends ERROR: with
        records/ replaced by a plain file, set_status fails closed -
        no tool gate needed, provenance needs none."""
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.isfile(
                os.path.join(out, "records", "provenance.json")))
            shutil.rmtree(os.path.join(out, "records"))
            write_file(os.path.join(out, "records"), "not a dir\n")
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("provenance", status)
            self.assertIn("cannot write step record", status)

    def test_build_rerun_clears_consumer_records(self):
        """A build rerun removes the records of its consumers
        (cppcheck, tidy, test, symbols) together with their status,
        mirroring the status invalidation."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "cppcheck", "nm", "readelf", "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/consumer tools not all on PATH")
        consumers = ("cppcheck", "tidy", "test", "symbols")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step in consumers:
                r = self.run_engine(step, *args)
                self.assertTrue(
                    os.path.isfile(
                        os.path.join(out, "records", step + ".json")),
                    step + r.stderr)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step in consumers:
                self.assertFalse(os.path.exists(
                    os.path.join(out, "records", step + ".json")),
                    step)
                self.assertFalse(os.path.exists(
                    os.path.join(out, ".status", step)), step)
            self.assertTrue(os.path.isfile(
                os.path.join(out, "records", "build.json")))
