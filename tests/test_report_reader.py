"""tools/report_reader.py tests: fabricated sealed results dirs and
V&V snapshots in temp dirs - no engine run, no private data."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT, STATUS_STEP_NAMES, write_file

sys.path.insert(0, os.path.join(ROOT, "tools"))
import record  # noqa: E402

READER = os.path.join(ROOT, "tools", "report_reader.py")
ENGINE_ID = "git " + "c" * 40
VERSIONS_DATA = b"gcc\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0) 15.2.0\n"


def jsonschema_available():
    try:
        import jsonschema  # noqa: F401
    except ImportError:
        return False
    return True


def dir_digest(path):
    """The engine's dir_digest of path, through the trusted lib -
    the same algorithm bind_inputs used for the fixture's inputs."""
    script = '. "$1/lib/common.sh"\ndir_digest "$2"\n'
    r = subprocess.run(["bash", "-c", script, "fixture-digest",
                        ROOT, path],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError(f"dir_digest failed: {r.stderr}")
    return r.stdout.strip()


def make_vav(td, name="vav", marker="minimal"):
    vav = os.path.join(td, name)
    os.makedirs(vav)
    write_file(os.path.join(vav, "project.toml"),
               'name = "%s"\nanalyse = ["src"]\n' % marker)
    return vav


def make_results(td, vav_hex, verdicts=None, missing=(),
                 engine=ENGINE_ID, extras=False,
                 evidence_path="logs/versions.txt"):
    """A complete sealed 'all' results dir: run-id, inputs, sealed,
    provenance.txt, one record per STATUS_STEP_NAMES entry (minus
    missing) and a run.json built by record.aggregate itself."""
    verdicts = verdicts or {}
    missing = list(missing)
    out = os.path.join(td, "results")
    os.makedirs(os.path.join(out, "records"))
    os.makedirs(os.path.join(out, "logs"))
    write_file(os.path.join(out, "sealed"), "")
    write_file(os.path.join(out, "run-id"), "rid-1\n")
    write_file(os.path.join(out, "logs", "versions.txt"),
               VERSIONS_DATA.decode())
    write_file(os.path.join(out, "inputs"),
               "tree sha256 %s\nvav sha256 %s\n" % ("a" * 64, vav_hex))
    prov_text = ("run id rid-1\nengine %s\ntree sha256 %s\n"
                 "vav sha256 %s\n" % (engine, "a" * 64, vav_hex))
    write_file(os.path.join(out, "provenance.txt"), prov_text)
    prov_data = prov_text.encode()
    prov_evidence = [{"path": "provenance.txt",
                      "sha256": hashlib.sha256(prov_data).hexdigest(),
                      "bytes": len(prov_data)}]
    evidence = [{"path": evidence_path,
                 "sha256": hashlib.sha256(VERSIONS_DATA).hexdigest(),
                 "bytes": len(VERSIONS_DATA)}]
    recs = {}
    for step in STATUS_STEP_NAMES:
        if step in missing:
            continue
        rec = {"schema": "sw-audit.record/1", "step": step,
               "verdict": verdicts.get(step, "OK"), "detail": "",
               "evidence": []}
        if step == "versions":
            rec["evidence"] = evidence
            rec["tools"] = [{"name": "gcc", "path": "/usr/bin/gcc",
                             "version": "gcc 15"}]
        if extras and step == "scope":
            rec["metrics"] = {"unanalysed": 5, "unanalysed_beyond": 0,
                              "uncovered": 0, "uncovered_beyond": 0,
                              "untested": 0, "untested_beyond": 0,
                              "tree_files": 10}
        if extras and step == "accepted":
            rec["metrics"] = {"findings": 1, "new": 0, "accepted": 1,
                              "known_defects": 0, "stale": 0}
        if step == "provenance":
            rec["evidence"] = prov_evidence
        recs[step] = rec
        record.write_json(os.path.join(out, "records",
                                       step + ".json"), rec)
    steps = [recs[s] for s in STATUS_STEP_NAMES if s in recs]
    inputs = {"tree_sha256": "a" * 64, "vav_sha256": vav_hex}
    run = record.aggregate("rid-1", engine, inputs,
                           STATUS_STEP_NAMES, steps, missing)
    record.write_json(os.path.join(out, "run.json"), run)
    return out, run


def rewrite_json(path, mutate):
    with open(path, encoding="utf-8") as fh:
        obj = json.load(fh)
    mutate(obj)
    record.write_json(path, obj)


def run_reader(out, vav):
    return subprocess.run([sys.executable, READER,
                           "--from", out, "--vav", vav],
                          capture_output=True, text=True, timeout=60)


@unittest.skipUnless(jsonschema_available(), "jsonschema not installed")
class ReportReaderTest(unittest.TestCase):

    def fixture(self, td, **kw):
        vav = make_vav(td)
        out, run = make_results(td, dir_digest(vav), **kw)
        return out, vav, run

    def test_standalone_reader_leaves_engine_unchanged(self):
        """Run directly, as the report's appendix tells a reader to,
        the tool writes no bytecode cache into a writable engine."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            engine = os.path.join(td, "engine")
            for d in ("tools", "lib", "schema"):
                shutil.copytree(
                    os.path.join(ROOT, d), os.path.join(engine, d),
                    ignore=shutil.ignore_patterns("__pycache__"))
            env = {k: v for k, v in os.environ.items()
                   if k not in ("PYTHONDONTWRITEBYTECODE",
                                "PYTHONPYCACHEPREFIX")}
            r = subprocess.run(
                [sys.executable,
                 os.path.join(engine, "tools", "report_reader.py"),
                 "--from", out, "--vav", vav],
                capture_output=True, text=True, timeout=60, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout), run)
            caches = [p for p, dirs, _ in os.walk(engine)
                      if "__pycache__" in dirs]
            self.assertEqual(caches, [])

    def test_ok_run_prints_run_json(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout), run)
            self.assertEqual(run["verdict"], "OK")

    def test_negative_verdict_still_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, verdicts={"build": "FAIL", "test": "FAIL"})
            self.assertEqual(run["verdict"], "FAIL")
            self.assertEqual(run["exit_code"], 1)
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 0, r.stderr)
            got = json.loads(r.stdout)
            self.assertEqual(got["verdict"], "FAIL")
            self.assertEqual(got["exit_code"], 1)

    def test_exceptions_in_output(self):
        with tempfile.TemporaryDirectory() as td:
            # build's FINDINGS is judged by the accepted step, so the
            # run is OK carrying the accepted-findings exception
            out, vav, run = self.fixture(
                td, verdicts={"build": "FINDINGS"}, extras=True)
            self.assertEqual(run["verdict"], "OK")
            self.assertEqual(run["exit_code"], 0)
            self.assertEqual(run["exceptions"],
                             {"accepted_findings": 1,
                              "scope_tolerated": 5})
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 0, r.stderr)
            got = json.loads(r.stdout)
            self.assertEqual(got["exceptions"], run["exceptions"])
            self.assertEqual(got["verdict"], "OK")

    def test_explicit_missing_step_is_recorded_error(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, missing=["cov"])
            self.assertEqual(run["verdict"], "ERROR")
            self.assertEqual(run["exit_code"], 2)
            self.assertEqual(run["missing_steps"], ["cov"])
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 0, r.stderr)
            got = json.loads(r.stdout)
            self.assertEqual(got["verdict"], "ERROR")
            self.assertEqual(got["missing_steps"], ["cov"])

    def test_run_json_disagrees_with_records(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "run.json"),
                         lambda o: o.update(verdict="FINDINGS"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disagrees", r.stderr)
            self.assertEqual(r.stdout, "")

    def test_step_record_disagrees_with_run_json(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "records", "build.json"),
                         lambda o: o.update(verdict="FAIL"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disagrees", r.stderr)

    def test_provenance_engine_mismatch(self):
        """run.json's engine is what provenance.txt must match: change
        it alone - provenance.txt itself still hashes clean."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "run.json"),
                         lambda o: o.update(engine="other-engine"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("provenance", r.stderr)

    def test_unsealed_rejected(self):
        """No sealed marker: an unsealed directory is not an 'all'
        result, whatever else it holds."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            os.unlink(os.path.join(out, "sealed"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("sealed", r.stderr)

    def test_sealed_must_be_empty(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "sealed"), "x")
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("sealed", r.stderr)

    def test_run_id_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "run-id"), "rid-2\n")
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            # the provenance binding names the run id before the
            # aggregate comparison would
            self.assertIn("run id", r.stderr)

    def test_inputs_binding_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       % ("b" * 64, "a" * 64))
            # the file bindings no longer match run.json's inputs
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)

    def test_inputs_extra_marker_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            vav_hex = run["inputs"]["vav_sha256"]
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       "command campaign\n" % ("a" * 64, vav_hex))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("inputs", r.stderr)

    def test_wrong_vav_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            other = make_vav(td, name="vav2", marker="other")
            r = run_reader(out, other)
            self.assertEqual(r.returncode, 2)
            self.assertIn("vav", r.stderr)

    def test_evidence_hash_mismatch_same_length(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            # same length, different bytes: the size alone cannot
            # tell them apart, the sha256 must
            write_file(os.path.join(out, "logs", "versions.txt"),
                       "gXX\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0) 15.2.0\n")
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("digest", r.stderr)

    def test_absent_evidence_file(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            os.unlink(os.path.join(out, "logs", "versions.txt"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("regular file", r.stderr)

    def test_unsafe_evidence_paths(self):
        bad = ["/etc/passwd", "../outside.txt", "logs/./versions.txt",
               "logs//versions.txt", "records/../logs/versions.txt"]
        for path in bad:
            with self.subTest(path=path), \
                    tempfile.TemporaryDirectory() as td:
                out, vav, run = self.fixture(td)
                rewrite_json(
                    os.path.join(out, "records", "versions.json"),
                    lambda o: o.update(evidence=[
                        {"path": path, "sha256": "0" * 64,
                         "bytes": 0}]))
                r = run_reader(out, vav)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("unsafe evidence path", r.stderr)
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            os.symlink(os.path.join(out, "logs"),
                       os.path.join(out, "linkdir"))
            rewrite_json(
                os.path.join(out, "records", "versions.json"),
                lambda o: o.update(evidence=[
                    {"path": "linkdir/versions.txt",
                     "sha256": "0" * 64, "bytes": 0}]))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("symlink", r.stderr)

    def test_duplicate_json_key_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "records", "build.json"),
                       '{"schema": "sw-audit.record/1", "step": "build",'
                       ' "step": "build", "verdict": "OK",'
                       ' "detail": "", "evidence": []}\n')
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("duplicate", r.stderr)

    def test_noninteger_number_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "records", "versions.json"),
                       '{"schema": "sw-audit.record/1",'
                       ' "step": "versions", "verdict": "OK",'
                       ' "detail": "", "evidence": [{"path": "x",'
                       ' "sha256": "'
                       + "0" * 64 + '", "bytes": 1.5}]}\n')
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("non-integer", r.stderr)

    def test_schema_violation_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "records", "build.json"),
                         lambda o: o.update(verdict="MAYBE"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("schema", r.stderr)

    def test_unsupported_run_schema_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "run.json"),
                         lambda o: o.update(schema="sw-audit.run/9"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)

    def test_unexpected_record_file_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "records", "rogue.json"),
                       '{"schema": "sw-audit.record/1",'
                       ' "step": "rogue", "verdict": "OK",'
                       ' "detail": "", "evidence": []}\n')
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("unexpected record", r.stderr)

    def test_missing_run_json_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            os.unlink(os.path.join(out, "run.json"))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("run.json", r.stderr)

    def test_control_files_reject_symlinks(self):
        for name in ("run-id", "inputs", "run.json", "sealed",
                     "provenance.txt"):
            with self.subTest(name=name), \
                    tempfile.TemporaryDirectory() as td:
                out, vav, run = self.fixture(td)
                path = os.path.join(out, name)
                os.rename(path, os.path.join(td, "real-" + name))
                os.symlink(os.path.join(td, "real-" + name), path)
                r = run_reader(out, vav)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(name, r.stderr)

    def test_duplicate_step_object_rejected(self):
        """run.json's steps must equal the records on disk: an extra
        copy of a step record appended to the aggregate is refused."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(os.path.join(out, "run.json"),
                         lambda o: o["steps"].append(o["steps"][0]))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disagrees", r.stderr)

    def test_provenance_binding_mismatch(self):
        """The sha256 lines of provenance.txt are bound to inputs, not
        just hashed: rewrite one and re-hash the evidence entry so
        only the binding check can fire."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            prov_path = os.path.join(out, "provenance.txt")
            with open(prov_path, encoding="utf-8") as fh:
                text = fh.read()
            text = text.replace("tree sha256 " + "a" * 64,
                                "tree sha256 " + "b" * 64)
            write_file(prov_path, text)
            data = text.encode()
            rewrite_json(
                os.path.join(out, "records", "provenance.json"),
                lambda o: o.update(evidence=[{
                    "path": "provenance.txt",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data)}]))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("tree sha256", r.stderr)

    def test_ok_provenance_requires_its_evidence(self):
        """An OK provenance step must list provenance.txt as evidence:
        without the hash binding the file's content is unchecked."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            rewrite_json(
                os.path.join(out, "records", "provenance.json"),
                lambda o: o.update(evidence=[]))
            r = run_reader(out, vav)
            self.assertEqual(r.returncode, 2)
            self.assertIn("provenance.txt", r.stderr)


if __name__ == "__main__":
    unittest.main()
