"""tools/report.py tests: fabricated sealed runs and V&V snapshots
in temp dirs, rendered through the real CLI - no engine run, no
private data."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT, STATUS_STEP_NAMES, snapshot, write_file

sys.path.insert(0, os.path.join(ROOT, "tools"))
import junit_summary  # noqa: E402
import record  # noqa: E402
import report  # noqa: E402

REPORT = os.path.join(ROOT, "tools", "report.py")
SW_AUDIT = os.path.join(ROOT, "sw-audit")
ENGINE_ID = "git " + "c" * 40
RUN_ID = "rid-report-1"
TIMESTAMP = "2026-12-10T15:04:39Z"
VERSIONS_TXT = (TIMESTAMP + "\n"
                "gcc\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0) 15.2.0\n"
                "cmake\t/usr/bin/cmake\tcmake version 4.2.3\n")

JUNIT_FILES = {"test": "tests/unit.xml", "cov": "coverage/tests.xml",
               "san": "tests/san.xml"}
FINDINGS_FILES = {"build": "findings/build.jsonl",
                  "cppcheck": "findings/cppcheck.jsonl",
                  "tidy": "findings/tidy.jsonl",
                  "fuzz": "findings/fuzz.jsonl"}


def deps_available():
    for mod in ("jsonschema", "jinja2"):
        try:
            __import__(mod)
        except ImportError:
            return False
    return True


def dir_digest(path):
    """The engine's dir_digest of path through the trusted lib - the
    same algorithm the fixture's inputs binding must carry."""
    script = '. "$1/lib/common.sh"\ndir_digest "$2"\n'
    r = subprocess.run(["bash", "-c", script, "fixture-digest",
                        ROOT, path],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise AssertionError(f"dir_digest failed: {r.stderr}")
    return r.stdout.strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def junit_xml(cases):
    """A ctest-shaped JUnit document; cases are (name, classname,
    status, outcome) with outcome None/'failure'/'error'/'skipped'."""
    rows = []
    for name, cls, status, outcome in cases:
        attrs = ('name="%s" classname="%s" status="%s" time="0.01"'
                 % (name, cls, status))
        if outcome == "failure":
            rows.append("<testcase %s><failure message=\"boom\"/>"
                        "</testcase>" % attrs)
        elif outcome == "error":
            rows.append("<testcase %s><error message=\"err\"/>"
                        "</testcase>" % attrs)
        elif outcome == "skipped":
            rows.append("<testcase %s><skipped/></testcase>" % attrs)
        else:
            rows.append("<testcase %s/>" % attrs)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<testsuites>\n<testsuite name="(empty)">\n'
            + "\n".join(rows)
            + "\n</testsuite>\n</testsuites>\n")


TEST_CASES = [("test_a", "test_a", "run", None),
              ("test_b", "test_b", "run", "failure"),
              ("test_c", "test_c", "run", "error"),
              ("test_d", "test_d", "disabled", None),
              ("test_d", "test_d", "disabled", None)]
COV_CASES = [("test_a", "test_a", "run", None),
             ("test_b", "test_b", "run", None)]
SAN_CASES = [("test_a", "test_a", "run", "failure")]
CASE_SETS = {"test": TEST_CASES, "cov": COV_CASES, "san": SAN_CASES}


def finding_row(fp, tool="cppcheck", rule="rule-one",
                file="src/a.c", line=1, message="a finding"):
    return {"fingerprint": fp, "tool": tool, "rule": rule,
            "file": file, "line": line, "col": 2, "message": message}


FINDING_ROWS = {
    "build": [finding_row("1" * 32, tool="gcc",
                          rule="compiler-warning", file="src/a.c",
                          line=3, message="unused variable")],
    "cppcheck": [finding_row("2" * 32, tool="cppcheck",
                             rule="unusedFunction", file="src/b.c",
                             line=7, message="function not used")],
    "tidy": [finding_row("3" * 32, tool="tidy",
                         rule="modernize-use-nullptr", file="src/c.c",
                         line=11, message="use nullptr")],
    "fuzz": [finding_row("4" * 32, tool="fuzz-replay",
                         rule="asan:heap-buffer-overflow",
                         file="src/d.c", line=13,
                         message="heap overflow")],
}


def write_jsonl(path, rows):
    write_file(path, "".join(json.dumps(r) + "\n" for r in rows))


def toml_str(value):
    return json.dumps(value, ensure_ascii=False)


SCOPE_GROUNDS = {"date": "2026-12-15",
                 "reason": "fixture scope grounds"}
COVERAGE_GROUNDS = {"date": "2026-12-01",
                    "reason": "fixture coverage grounds"}


def _scope_entry_dicts(value):
    """-> entry dicts of a make_vav scope value: a path string, a
    list of paths, or a list of entry dicts; missing grounds get the
    fixture defaults."""
    if isinstance(value, str):
        value = [value]
    out = []
    for item in value:
        if isinstance(item, str):
            item = {"path": item}
        e = dict(SCOPE_GROUNDS)
        e.update(item)
        e.setdefault("ref", None)
        e.setdefault("statement", None)
        out.append(e)
    return out


def _grounds_lines(grounds):
    """-> the TOML lines of one grounds dict (date stays a bare
    ISO date; ref/statement only when set)."""
    out = "date = %s\nreason = %s\n" % (grounds["date"],
                                      toml_str(grounds["reason"]))
    if grounds.get("ref") is not None:
        out += "ref = %s\n" % toml_str(grounds["ref"])
    if grounds.get("statement") is not None:
        out += "statement = %s\n" % toml_str(grounds["statement"])
    return out


def documents_toml(*entries):
    """-> documents.toml text for entry dicts: kind, title,
    revision, date (bare ISO date) and the optional file and ref."""
    out = ""
    for e in entries:
        out += "[[document]]\n"
        for k in ("kind", "title", "revision"):
            out += "%s = %s\n" % (k, toml_str(e[k]))
        out += "date = %s\n" % e["date"]
        for k in ("file", "ref"):
            if e.get(k) is not None:
                out += "%s = %s\n" % (k, toml_str(e[k]))
    return out


def make_vav(td, name="vav", project_name="fixture-project",
             thresholds=True, accepted=None, scope=None,
             legacy=False):
    """A V&V snapshot: project.toml with a name, policy.toml coverage
    thresholds and optionally an accepted.toml list and [scope]
    allowance entries. legacy=True writes the pre-grounds format the
    report still reads: string scope lists and no grounds."""
    vav = os.path.join(td, name)
    os.makedirs(vav)
    write_file(os.path.join(vav, "project.toml"),
               'name = "%s"\nanalyse = ["src"]\n' % project_name)
    if thresholds or scope is not None:
        policy = ""
        if thresholds:
            policy += ("[criteria.coverage]\nlines = 90\n"
                       "branches = 80.5\nfunctions = 100\n")
            if not legacy:
                policy += _grounds_lines(COVERAGE_GROUNDS)
        if scope is not None:
            if legacy:
                policy += ("[scope]\n" + "".join(
                    '%s = [%s]\n' % (
                        k, ", ".join(toml_str(e["path"])
                                     for e in _scope_entry_dicts(v)))
                    for k, v in scope.items()))
            else:
                for k, v in scope.items():
                    for e in _scope_entry_dicts(v):
                        policy += ("[[scope.%s]]\npath = %s\n"
                                   % (k, toml_str(e["path"])))
                        policy += _grounds_lines(e)
        write_file(os.path.join(vav, "policy.toml"), policy)
    if accepted is not None:
        entries = ""
        for entry in accepted:
            if isinstance(entry, dict):
                e = dict(entry)
            else:
                e = dict(zip(("fingerprint", "tool", "rule", "file",
                              "decision", "reason"), entry))
            entries += "[[accepted]]\n"
            for k in ("fingerprint", "tool", "rule", "file",
                      "decision", "reason"):
                entries += "%s = %s\n" % (k, toml_str(e[k]))
            if not legacy:
                entries += "date = %s\n" % e.get("date", "2026-12-15")
            for k in ("ref", "statement"):
                if e.get(k) is not None:
                    entries += "%s = %s\n" % (k, toml_str(e[k]))
        write_file(os.path.join(vav, "accepted.toml"), entries)
    return vav


def make_results(td, vav_hex, verdicts=None, missing=(),
                 engine=ENGINE_ID, rich=False, bad_junit=False,
                 wrong_totals=False, run_id=RUN_ID,
                 accepted_metrics=None, tools=None):
    """A complete sealed 'all' results dir. Every detail step gets its
    JUnit report or findings list, hashed into its evidence; rich=True
    adds the coverage pairs and the scope/criteria/accepted/probe/
    symbols metrics on top. bad_junit plants a malformed XML,
    wrong_totals makes the test record's metrics disagree with the
    XML totals."""
    verdicts = verdicts or {}
    missing = list(missing)
    out = os.path.join(td, "results")
    os.makedirs(os.path.join(out, "records"))
    for d in ("logs", "tests", "coverage", "findings"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    write_file(os.path.join(out, "sealed"), "")
    write_file(os.path.join(out, "run-id"), run_id + "\n")
    write_file(os.path.join(out, "logs", "versions.txt"), VERSIONS_TXT)
    write_file(os.path.join(out, "inputs"),
               "tree sha256 %s\nvav sha256 %s\n"
               % ("a" * 64, vav_hex))
    prov_text = ("run id %s\nengine %s\ntree git %s\n"
                 "tree sha256 %s\nvav git %s\nvav sha256 %s\n"
                 % (run_id, engine, "d" * 40, "a" * 64,
                    "e" * 40, vav_hex))
    write_file(os.path.join(out, "provenance.txt"), prov_text)
    prov_data = prov_text.encode()

    def evidence_of(rel):
        full = os.path.join(out, rel)
        with open(full, "rb") as fh:
            data = fh.read()
        return [{"path": rel, "sha256": sha(data),
                 "bytes": len(data)}]

    for step, rel in JUNIT_FILES.items():
        if step in missing:
            continue
        if bad_junit and step == "test":
            write_file(os.path.join(out, rel), "<not-xml\n")
        else:
            write_file(os.path.join(out, rel),
                       junit_xml(CASE_SETS[step]))
    for step, rel in FINDINGS_FILES.items():
        if step in missing:
            continue
        write_jsonl(os.path.join(out, rel), FINDING_ROWS[step])

    recs = {}
    for step in STATUS_STEP_NAMES:
        if step in missing:
            continue
        rec = {"schema": "sw-audit.record/1", "step": step,
               "verdict": verdicts.get(step, "OK"), "detail": "",
               "evidence": []}
        if step == "versions":
            rec["evidence"] = evidence_of("logs/versions.txt")
            rec["tools"] = tools if tools is not None else [
                {"name": "gcc", "path": "/usr/bin/gcc",
                 "version": "gcc 15"}]
        elif step in JUNIT_FILES:
            rec["evidence"] = evidence_of(JUNIT_FILES[step])
            if bad_junit and step == "test":
                totals = (5, 1, 1, 2)
            else:
                totals = junit_summary.summarize(
                    os.path.join(out, JUNIT_FILES[step]))[:4]
            metrics = dict(zip(("tests", "failures", "errors",
                                "skipped"), totals))
            if wrong_totals and step == "test":
                metrics["tests"] = 999
            if step == "cov" and rich:
                metrics.update({
                    "lines_covered": 90, "lines_total": 100,
                    "branches_covered": 40, "branches_total": 80,
                    "functions_covered": 8, "functions_total": 10})
            if step == "san":
                metrics["sanitizer_reports"] = 1
            rec["metrics"] = metrics
        elif step in FINDINGS_FILES:
            rec["evidence"] = evidence_of(FINDINGS_FILES[step])
            rec["metrics"] = {"findings": len(FINDING_ROWS[step])}
            if rich:
                if step == "tidy":
                    rec["metrics"].update({"diagnostics": 1,
                                           "units": 4})
                elif step == "cppcheck":
                    rec["metrics"]["files"] = 4
                elif step == "build":
                    rec["metrics"].update({"warnings": 1,
                                           "warnings_outside": 0})
                elif step == "fuzz":
                    rec["metrics"].update({
                        "targets": 1, "inputs": 9,
                        "failing_inputs": 1,
                        "sanitizer_reports": 1})
        elif step == "scope" and rich:
            rec["metrics"] = {
                "tree_files": 12, "unanalysed": 1, "uncovered": 0,
                "untested": 0, "unanalysed_beyond": 0,
                "uncovered_beyond": 0, "untested_beyond": 0}
        elif step == "criteria" and rich:
            rec["metrics"] = {"criteria_set": 3, "criteria_met": 1,
                              "criteria_unmet": 2}
        elif step == "accepted" and rich:
            rec["metrics"] = accepted_metrics or {
                "findings": 4, "new": 4, "accepted": 0,
                "known_defects": 0, "stale": 0}
        elif step == "probe" and rich:
            rec["metrics"] = {"detectors": 2, "fired": 2, "off": 0,
                              "silent": 0}
        elif step == "symbols" and rich:
            rec["metrics"] = {"executables": 2, "unhardened": 0}
        if step == "provenance":
            rec["evidence"] = [{"path": "provenance.txt",
                                "sha256": sha(prov_data),
                                "bytes": len(prov_data)}]
        recs[step] = rec
        record.write_json(os.path.join(out, "records",
                                       step + ".json"), rec)
    steps = [recs[s] for s in STATUS_STEP_NAMES if s in recs]
    inputs = {"tree_sha256": "a" * 64, "vav_sha256": vav_hex}
    run = record.aggregate(run_id, engine, inputs,
                           STATUS_STEP_NAMES, steps, missing)
    record.write_json(os.path.join(out, "run.json"), run)
    return out, run


def set_step_metrics(out, step, metrics):
    """Replace one step's metrics in its record file and in the
    embedded copy of run.json, keeping the two identical."""
    rec_path = os.path.join(out, "records", step + ".json")
    with open(rec_path, encoding="utf-8") as fh:
        rec = json.load(fh)
    rec["metrics"] = metrics
    record.write_json(rec_path, rec)
    run_path = os.path.join(out, "run.json")
    with open(run_path, encoding="utf-8") as fh:
        run = json.load(fh)
    for i, embedded in enumerate(run["steps"]):
        if embedded["step"] == step:
            run["steps"][i] = rec
    record.write_json(run_path, run)


def refresh_step(out, step):
    """Re-hash the step record's evidence entries after an evidence
    file changed, and mirror the record into run.json's steps."""
    rec_path = os.path.join(out, "records", step + ".json")
    with open(rec_path, encoding="utf-8") as fh:
        rec = json.load(fh)
    for entry in rec.get("evidence", []):
        full = os.path.join(out, entry["path"])
        with open(full, "rb") as fh:
            data = fh.read()
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        entry["bytes"] = len(data)
    record.write_json(rec_path, rec)
    run_path = os.path.join(out, "run.json")
    with open(run_path, encoding="utf-8") as fh:
        run = json.load(fh)
    for i, embedded in enumerate(run["steps"]):
        if embedded["step"] == step:
            run["steps"][i] = rec
    record.write_json(run_path, run)


def set_evidence(out, step, rel):
    """Give a step record an evidence entry for rel - the file must
    already exist under out - mirroring the record into run.json's
    embedded steps."""
    full = os.path.join(out, rel)
    with open(full, "rb") as fh:
        data = fh.read()
    entry = {"path": rel,
             "sha256": hashlib.sha256(data).hexdigest(),
             "bytes": len(data)}
    rec_path = os.path.join(out, "records", step + ".json")
    with open(rec_path, encoding="utf-8") as fh:
        rec = json.load(fh)
    rec["evidence"] = [e for e in rec.get("evidence", [])
                       if e["path"] != rel] + [entry]
    record.write_json(rec_path, rec)
    run_path = os.path.join(out, "run.json")
    with open(run_path, encoding="utf-8") as fh:
        run = json.load(fh)
    for i, embedded in enumerate(run["steps"]):
        if embedded["step"] == step:
            run["steps"][i] = rec
    record.write_json(run_path, run)


def reaggregate(out):
    """Rebuild run.json's aggregate from the step records after a
    test mutated metrics or evidence - the reader recomputes it and
    refuses a stale copy."""
    recs = {}
    for step in STATUS_STEP_NAMES:
        path = os.path.join(out, "records", step + ".json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                recs[step] = json.load(fh)
    run_path = os.path.join(out, "run.json")
    with open(run_path, encoding="utf-8") as fh:
        run = json.load(fh)
    steps = [recs[s] for s in STATUS_STEP_NAMES if s in recs]
    record.write_json(run_path, record.aggregate(
        run["run_id"], run["engine"], run["inputs"],
        STATUS_STEP_NAMES, steps, run["missing_steps"]))


def set_junit(out, step, xml):
    """Replace a JUnit step's report, re-hash its evidence and set
    the record's metrics to the document's own totals."""
    path = os.path.join(out, JUNIT_FILES[step])
    write_file(path, xml)
    refresh_step(out, step)
    totals = junit_summary.summarize(path)[:4]
    set_step_metrics(out, step, dict(
        zip(("tests", "failures", "errors", "skipped"), totals)))


JOB_FACTS = {"image": "registry.example.com/sw-audit-tools:1",
             "pipeline": "https://ci.example.com/vav/p/1",
             "source": "trigger", "started_by": "ci-bot",
             "runner": "runner-01"}


def job_doc():
    """A launch description bound to the standard fixture run: the
    fixture records engine 'git '+c*40, tree git d*40, vav git e*40."""
    return {"engine": {"commit": "c" * 40},
            "target": {"commit": "d" * 40},
            "vav": {"commit": "e" * 40},
            "job": dict(JOB_FACTS)}


def run_report(out, vav, dest, job=None):
    """The real CLI path: `sw-audit report` with the running
    interpreter's directory first on PATH, so the engine's python3
    resolves to the same environment (jinja2, jsonschema)."""
    env = dict(os.environ)
    env["PATH"] = (os.path.dirname(sys.executable)
                   + os.pathsep + env.get("PATH", ""))
    cmd = [SW_AUDIT, "report", "--from", out, "--vav", vav,
           "--out", dest]
    if job is not None:
        cmd += ["--job", job]
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=120, env=env)


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


@unittest.skipUnless(deps_available(),
                     "jsonschema and jinja2 not installed")
class ReportTest(unittest.TestCase):

    VAV_KEYS = ("project_name", "thresholds", "accepted", "scope",
                "legacy")

    def fixture(self, td, **kw):
        vav = make_vav(td, **{k: v for k, v in kw.items()
                              if k in self.VAV_KEYS})
        out, run = make_results(td, dir_digest(vav), **{
            k: v for k, v in kw.items()
            if k not in self.VAV_KEYS})
        return out, vav, run

    def render(self, td, name="dest", **kw):
        out, vav, run = self.fixture(td, **kw)
        dest = os.path.join(td, name)
        r = run_report(out, vav, dest)
        return r, out, vav, run, dest

    def markdown(self, dest):
        with open(os.path.join(dest, "REPORT.md"),
                  encoding="utf-8") as fh:
            return fh.read()

    def model(self, dest):
        return read_json(os.path.join(dest, "report.json"))

    def test_ok_run_renders_both_files(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(sorted(os.listdir(dest)),
                             ["REPORT.md", "report.json"])
            model = self.model(dest)
            self.assertEqual(model["schema"], "sw-audit.report/1")
            self.assertEqual(model["project"], "fixture-project")
            self.assertEqual(model["sources"][0]["id"], RUN_ID)
            self.assertEqual(model["sources"][0]["recorded_utc"],
                             TIMESTAMP)
            self.assertEqual(model["sources"][0]["tree_git"],
                             "d" * 40)
            self.assertEqual(model["sources"][0]["vav_git"],
                             "e" * 40)
            self.assertEqual(model["finding_counts"],
                             {"build": 1, "cppcheck": 1, "tidy": 1,
                              "fuzz": 1})
            self.assertEqual(model["scope_policy"],
                             {"unanalysed": [], "uncovered": [],
                              "untested": []})
            self.assertEqual(model["results"][0]["verdict"], "OK")
            self.assertEqual(len(model["sources"]), 1)
            self.assertEqual(model["coverage"][0]["threshold"], "90")
            self.assertEqual(model["coverage"][1]["threshold"],
                             "80.5")
            text = self.markdown(dest)
            for heading in ("## 1. Общие сведения", "## 2. Заключение",
                            "## 3. Объект верификации",
                            "## 4. Среда и инструменты",
                            "## 5. Критерии приемки и методы",
                            "## 6. Результаты",
                            "## 7. Находки и их разбор",
                            "## 8. Покрытие кода тестами",
                            "## 9. Воспроизводимость",
                            "## 10. Ограничения и непроверенное",
                            "## 11. Выводы и рекомендации",
                            "Приложение А", "Приложение Б"):
                self.assertIn(heading, text)
            self.assertIn("Основная проверка", text)
            # the git ids of the verified provenance.txt show in
            # section 3; the three SHA-256 digests live only in
            # section 9 (run.json's also repeats in appendix A)
            self.assertIn("Дерево исходного кода (git)", text)
            self.assertIn("d" * 40, text)
            self.assertIn("e" * 40, text)
            self.assertEqual(text.count("a" * 64), 1)
            vav_hex = run["inputs"]["vav_sha256"]
            self.assertEqual(text.count(vav_hex), 1)

    def test_deterministic_byte_identical(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            dest1 = os.path.join(td, "one")
            dest2 = os.path.join(td, "two")
            r1 = run_report(out, vav, dest1)
            r2 = run_report(out, vav, dest2)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            for name in ("REPORT.md", "report.json"):
                with open(os.path.join(dest1, name), "rb") as fh:
                    a = fh.read()
                with open(os.path.join(dest2, name), "rb") as fh:
                    b = fh.read()
                self.assertEqual(a, b, name)

    def test_sources_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            before = (snapshot(out), snapshot(vav))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(before, (snapshot(out), snapshot(vav)))

    def test_fail_verdict_preserved_exit_0(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, verdicts={"test": "FAIL", "san": "FAIL"})
            self.assertEqual(run["verdict"], "FAIL")
            self.assertEqual(run["exit_code"], 1)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["results"][0]["verdict"], "FAIL")
            self.assertEqual(model["results"][0]["exit_code"], 1)
            self.assertIn("**FAIL**", self.markdown(dest))

    def test_error_verdict_preserved(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, verdicts={"build": "ERROR"})
            self.assertEqual(run["verdict"], "ERROR")
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["results"][0]["verdict"], "ERROR")
            fields = [g["field"] for g in model["gaps"]]
            self.assertIn("run.step_error", fields)

    def test_cases_outcomes_and_repeated_names(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td, rich=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            cases = model["cases"]
            self.assertEqual(len(cases), 8)
            test = [c for c in cases if c["step"] == "test"]
            self.assertEqual({c["status"] for c in test},
                             {"passed", "failed", "error", "skipped"})
            d = [c for c in test if c["name"] == "test_d"]
            self.assertEqual(sorted(c["occurrence"] for c in d),
                             [1, 2])
            self.assertTrue(all(c["occurrence"] == 1
                                for c in test
                                if c["name"] != "test_d"))
            self.assertTrue(all(c["source"] == RUN_ID for c in cases))
            self.assertTrue(all("#testcase[" in c["locator"]
                                for c in cases))
            self.assertEqual(test[0]["suite"], ["(empty)"])
            text = self.markdown(dest)
            self.assertIn("не пройден", text)
            # the side-by-side table names the three builds
            self.assertIn("Сборка Release", text)
            self.assertIn("Сборка для измерения покрытия", text)
            self.assertIn("Сборка с санитайзерами", text)
            self.assertIn("нет записи", text)
            # rich fixture: fuzz targets=1, verdict OK -> the replay
            # claim uses the new positive wording
            self.assertIn("В основную проверку вошло повторное "
                          "выполнение сохранённых входов фаззера",
                          text)
            # presentation: the intro names the command, the
            # conclusion counts passed tests per build, the run.json
            # digest appears exactly once (section 9 only)
            self.assertIn("sw-audit all", text)
            self.assertIn("Release — 1 из 5", text)
            self.assertIn("сборка для измерения покрытия кода "
                          "тестами — 2 из 2", text)
            self.assertIn("сборка с санитайзерами — 0 из 1", text)
            self.assertIn("Самопроверка sw-audit", text)
            self.assertIn("## 8. Покрытие кода тестами", text)
            # coverage share is a whole percent, floored
            self.assertIn("90/100 | 90 %", text)
            self.assertNotIn(",00 %", text)
            self.assertIn("без защитных опций сборки "
                          "(PIE, RELRO, NX)", text)
            self.assertIn("sha256sum run.json", text)
            self.assertEqual(
                text.count(model["sources"][0]["sha256"]), 1)
            self.assertNotIn("Движок", text)
            self.assertNotIn("не повторялись", text)
            # no --job supplied: section 4 says so, model job is null
            self.assertIsNone(model["job"])
            self.assertIn("Описание запуска (конвейер, машина, "
                          "учётная запись, образ с инструментами) "
                          "генератору отчёта не передано", text)

    def test_findings_rows_and_decision(self):
        fp = "3" * 32
        accepted = [(fp, "tidy", "modernize-use-nullptr",
                     "src/c.c", "defect", "known seeded defect")]
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=accepted)
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 0, "known_defects": 1,
                                  "stale": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            findings = self.model(dest)["findings"]
            self.assertEqual(len(findings), 4)
            self.assertEqual({f["step"] for f in findings},
                             {"build", "cppcheck", "tidy", "fuzz"})
            tidy = [f for f in findings if f["step"] == "tidy"][0]
            self.assertEqual(tidy["fingerprint"], fp)
            self.assertEqual(tidy["decision"], "defect")
            self.assertEqual(tidy["reason"], "known seeded defect")
            self.assertEqual(tidy["path"], "findings/tidy.jsonl")
            self.assertIn("#row[", tidy["locator"])
            others = [f for f in findings if f["step"] != "tidy"]
            self.assertTrue(all("decision" not in f for f in others))
            self.assertEqual(tidy["message"], "use nullptr")
            self.assertEqual(tidy["line"], 11)
            # the decisions table shows a 12-hex prefix with an
            # ellipsis; the full fingerprint stays in report.json
            text = self.markdown(dest)
            self.assertIn("| Отпечаток |", text)
            self.assertNotIn("Начало отпечатка", text)
            self.assertIn(fp[:12] + "…", text)
            self.assertNotIn(fp, text)
            self.assertIn("Отпечаток показан сокращённо", text)

    def test_coverage_percentage_truncated(self):
        """66.666... % must print 66 % (floored to a whole percent),
        never rounded and never two decimals."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            junit_four = {"tests": 2, "failures": 0, "errors": 0,
                          "skipped": 0}
            set_step_metrics(out, "cov", dict(
                junit_four, lines_covered=2, lines_total=3,
                branches_covered=1, branches_total=3,
                functions_covered=0, functions_total=0))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            cov = {c["name"]: c for c in
                   self.model(dest)["coverage"]}
            self.assertEqual(cov["lines"]["pct"], 6666)
            self.assertEqual(cov["branches"]["pct"], 3333)
            self.assertIsNone(cov["functions"]["pct"])
            text = self.markdown(dest)
            self.assertIn("| 66 % |", text)
            self.assertIn("| 33 % |", text)
            self.assertNotIn("66,66", text)
            self.assertNotIn("33,33", text)
            self.assertIn("не определено", text)

    def test_coverage_unmeasured(self):
        """No coverage pairs in the cov record: every row is
        'not measured', and absent thresholds read 'no criterion'."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertTrue(all(not c["measured"]
                                for c in model["coverage"]))
            self.assertTrue(all(c["pct"] is None
                                for c in model["coverage"]))
            self.assertEqual(model["coverage"][0]["threshold"], "90")
            text = self.markdown(dest)
            self.assertIn("не измерено", text)

    def test_missing_threshold_shown(self):
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, thresholds=False)
            out, run = make_results(td, dir_digest(vav), rich=True)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertTrue(all(c["threshold"] is None
                                for c in model["coverage"]))
            self.assertIn("измерение, критерия нет",
                          self.markdown(dest))

    def test_declared_missing_step_is_gap(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, missing=["cov"], rich=True)
            self.assertEqual(run["verdict"], "ERROR")
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            gaps = {(g["field"], g["subject"]) for g in model["gaps"]}
            self.assertIn(("run.missing_step", "cov"), gaps)
            self.assertIn(("document.approved_plan",
                           "утверждённый план верификации "
                           "и спецификация испытаний"), gaps)
            text = self.markdown(dest)
            self.assertIn("нет записи", text)
            self.assertIn("отсутствует", text)
            # internal field ids stay in report.json only
            self.assertNotIn("run.missing_step", text)

    def test_standing_gaps_always_present(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            fields = {g["field"] for g in model["gaps"]}
            self.assertEqual(fields, {
                "document.approved_plan", "document.test_values",
                "document.bench_justification",
                "document.tool_passports",
                "document.signed_conclusion"})
            self.assertTrue(all(g["state"] == "not_provided"
                                for g in model["gaps"]))

    def test_exceptions_and_decision(self):
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=[
                ("3" * 32, "tidy", "modernize-use-nullptr",
                 "src/c.c", "false-positive", "not a defect")])
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                verdicts={"build": "FINDINGS"},
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 1, "known_defects": 0,
                                  "stale": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["results"][0].get("exceptions"),
                             {"accepted_findings": 1,
                              "scope_tolerated": 1})
            tidy = [f for f in model["findings"]
                    if f["step"] == "tidy"][0]
            self.assertEqual(tidy["decision"], "false-positive")
            # exceptions render translated, never as raw keys; an OK
            # run carrying exceptions says so next to the verdict
            text = self.markdown(dest)
            self.assertIn("**OK** (с исключениями)", text)
            self.assertIn("Принятые находки: 1", text)
            self.assertIn("Согласованные изъятия из области "
                          "проверки: 1", text)
            self.assertIn("Изъятия перечислены в разделе 5", text)
            self.assertNotIn("accepted_findings", text)
            self.assertNotIn("scope_tolerated", text)

    def test_hostile_markdown_escaped(self):
        # hostile text in fields the Markdown actually renders: the
        # project name (title and section 3) and an accepted reason
        # (the decisions table); the findings message itself stays
        # raw in report.json only
        hostile_name = "proj|*`#<x>&"
        hostile_reason = "why | * ` <b> [l](u) ~ = end"
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(
                td, project_name=hostile_name,
                accepted=[("3" * 32, "tidy",
                           "modernize-use-nullptr", "src/c.c",
                           "false-positive", hostile_reason)])
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 1, "known_defects": 0,
                                  "stale": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertNotIn(hostile_name, text)
            self.assertNotIn(hostile_reason, text)
            for frag in ("\\|", "\\*", "\\`", "&lt;x&gt;", "&amp;",
                         "&lt;b&gt;", "\\[", "\\]"):
                self.assertIn(frag, text)
            model = self.model(dest)
            self.assertEqual(model["project"], hostile_name)
            tidy = [f for f in model["findings"]
                    if f["step"] == "tidy"][0]
            self.assertEqual(tidy["reason"], hostile_reason)

    def test_bad_junit_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, bad_junit=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("malformed JUnit", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_junit_metric_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, wrong_totals=True)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disagree", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_source_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            other = make_vav(td, name="vav2",
                             project_name="other-project")
            dest = os.path.join(td, "dest")
            r = run_report(out, other, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("vav", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_findings_row_count_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            set_step_metrics(out, "tidy", {
                "findings": 99, "diagnostics": 1, "units": 4})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("row count", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_out_must_not_exist(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(td, "dest")
            os.makedirs(dest)
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("already exists", r.stderr)
            self.assertEqual(os.listdir(dest), [])

    def test_out_inside_results_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(out, "report-out")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disjoint", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_out_is_results_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            r = run_report(out, vav, out)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disjoint", r.stderr)

    def test_out_inside_vav_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(vav, "report-out")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disjoint", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_out_missing_parent_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(td, "no-such-dir", "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("parent", r.stderr)

    def test_out_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(td, "dest")
            os.symlink(os.path.join(td, "nowhere"), dest)
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("already exists", r.stderr)

    def test_out_ancestor_symlink_into_results(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            link = os.path.join(td, "link")
            os.symlink(out, link)
            dest = os.path.join(link, "report-out")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("disjoint", r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(out, "report-out")))

    def test_project_name_absent_is_none(self):
        with tempfile.TemporaryDirectory() as td:
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            write_file(os.path.join(vav, "project.toml"),
                       'analyse = ["src"]\n')
            out, run = make_results(td, dir_digest(vav))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIsNone(self.model(dest)["project"])

    def test_timestamp_only_when_valid(self):
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_file(os.path.join(out, "logs", "versions.txt"),
                       "gcc\t/usr/bin/gcc\tgcc 15\n")
            refresh_step(out, "versions")
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIsNone(
                self.model(dest)["sources"][0]["recorded_utc"])

    def test_evidence_index_complete(self):
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td, rich=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            evidence = self.model(dest)["evidence"]
            paths = {e["path"] for e in evidence}
            for rel in ("logs/versions.txt", "tests/unit.xml",
                        "coverage/tests.xml", "tests/san.xml",
                        "findings/build.jsonl",
                        "findings/cppcheck.jsonl",
                        "findings/tidy.jsonl",
                        "findings/fuzz.jsonl", "provenance.txt"):
                self.assertIn(rel, paths)
            unit = [e for e in evidence
                    if e["path"] == "tests/unit.xml"][0]
            self.assertEqual(unit["steps"], ["test"])
            self.assertEqual(unit["source"], RUN_ID)
            self.assertEqual(len(unit["sha256"]), 64)

    def test_findings_unavailable_is_none_not_zero(self):
        """An ERROR findings step leaves its count unknown, not 0;
        the aggregate check is skipped rather than invented."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, verdicts={"tidy": "ERROR"})
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["finding_counts"],
                             {"build": 1, "cppcheck": 1, "tidy": None,
                              "fuzz": 1})
            text = self.markdown(dest)
            self.assertIn("| Clang-tidy | нет данных |", text)

    def test_findings_empty_list_is_zero(self):
        """A parsed-but-empty JSONL is a real 0, distinct from the
        unavailable case; the accepted totals must agree."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, rich=True,
                accepted_metrics={"findings": 3, "new": 3,
                                  "accepted": 0, "known_defects": 0,
                                  "stale": 0})
            write_jsonl(os.path.join(out, FINDINGS_FILES["tidy"]),
                        [])
            refresh_step(out, "tidy")
            set_step_metrics(out, "tidy",
                             {"findings": 0, "diagnostics": 1,
                              "units": 4})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["finding_counts"]["tidy"], 0)
            self.assertEqual(len(model["findings"]), 3)
            self.assertIn("| Clang-tidy | 0 |",
                          self.markdown(dest))

    def test_bogus_decision_key_rejected(self):
        """A row carrying a 'decision' field is not the seven finding
        keys - it must never become a verifier decision."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            row = dict(FINDING_ROWS["tidy"][0])
            row["decision"] = "defect"
            write_jsonl(os.path.join(out, FINDINGS_FILES["tidy"]),
                        [row])
            refresh_step(out, "tidy")
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2)
            self.assertIn("finding keys", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_accepted_metrics_conflict_rejected(self):
        """Recorded accepted totals that the lists cannot reproduce
        are a conflict, not a report."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True,
                accepted_metrics={"findings": 4, "new": 5,
                                  "accepted": 0, "known_defects": 0,
                                  "stale": 0})
            self.assertEqual(r.returncode, 2)
            self.assertIn("disagrees", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_nested_suite_collisions(self):
        """Same testcase name under different suite paths stays
        distinct in the side-by-side table."""
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<testsuites>\n<testsuite name="outer">\n'
               '<testcase name="dup" classname="dup" status="run"/>'
               '<testsuite name="inner">\n'
               '<testcase name="dup" classname="dup" status="run">'
               '<failure message="boom"/></testcase>\n'
               '</testsuite>\n</testsuite>\n</testsuites>\n')
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            set_junit(out, "test", xml)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            cases = [c for c in self.model(dest)["cases"]
                     if c["name"] == "dup"]
            self.assertEqual(len(cases), 2)
            self.assertEqual({tuple(c["suite"]) for c in cases},
                             {("outer",), ("outer", "inner")})
            text = self.markdown(dest)
            self.assertIn("outer / dup", text)
            self.assertIn("outer / inner / dup", text)

    def test_no_replay_claim_when_fuzz_error(self):
        """An ERROR fuzz step means no replay ran - the report must
        not claim it did."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, verdicts={"fuzz": "ERROR"})
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("Повторный запуск на сохранённых входах "
                          "фаззера не подтверждён записями", text)
            self.assertNotIn("В основную проверку вошло", text)

    def test_no_replay_claim_when_zero_targets(self):
        """A completed fuzz step with targets=0 replayed nothing."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            set_step_metrics(out, "fuzz", {
                "findings": 1, "targets": 0, "inputs": 0,
                "failing_inputs": 0, "sanitizer_reports": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("Повторный запуск на сохранённых входах "
                          "фаззера не подтверждён записями", text)
            self.assertNotIn("В основную проверку вошло", text)

    def test_scope_policy_table(self):
        """The [scope] allowance lists render as configured
        allowances, marked as policy not observation."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True,
                scope={"unanalysed": "src/legacy",
                       "uncovered": "src/gen",
                       "untested": "tools"})
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["scope_policy"], {
                "unanalysed": [{"path": "src/legacy",
                                "date": "2026-12-15",
                                "reason": "fixture scope grounds",
                                "ref": None, "statement": None,
                                "statement_text": None}],
                "uncovered": [{"path": "src/gen",
                               "date": "2026-12-15",
                               "reason": "fixture scope grounds",
                               "ref": None, "statement": None,
                               "statement_text": None}],
                "untested": [{"path": "tools",
                              "date": "2026-12-15",
                              "reason": "fixture scope grounds",
                              "ref": None, "statement": None,
                              "statement_text": None}]})
            text = self.markdown(dest)
            self.assertIn("Согласованные изъятия: файлы, которые "
                          "разрешено не охватывать", text)
            self.assertIn("src/legacy", text)
            # the fixture's scope step lists no evidence, so the
            # scope-summary pointer must not appear
            self.assertNotIn("logs/scope-summary.txt", text)
            self.assertIn(
                "Файл, присутствующий в отчёте о покрытии, не "
                "обязательно исполнен полностью", text)

    def test_grounds_and_statements_render(self):
        """New-format grounds: the section 5 justifications table,
        the section 7 decision columns, the section 8 coverage
        grounds line and the statement quotes - hostile Markdown
        escaped everywhere it renders."""
        fp = "3" * 32
        accepted = [dict(
            zip(("fingerprint", "tool", "rule", "file",
                 "decision", "reason"),
                (fp, "tidy", "modernize-use-nullptr", "src/c.c",
                 "false-positive", "hostile | reason `x`")),
            date="2026-12-11",
            ref="ref | `one`",
            statement="statements/finding.md")]
        scope = {"unanalysed": [dict(
            path="src/generated.h", date="2026-12-10",
            reason="generated | reason", ref="ref-1",
            statement="statements/generated-h.md")]}
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=accepted, scope=scope)
            os.makedirs(os.path.join(vav, "statements"))
            write_file(os.path.join(vav, "statements",
                                    "generated-h.md"),
                       "scope statement | * text\n\n> not a quote\n")
            write_file(os.path.join(vav, "statements", "finding.md"),
                       "finding statement & <b> text\n\nlast `line`\n")
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 1, "known_defects": 0,
                                  "stale": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            model = self.model(dest)
            # section 5: the justifications table and the escaped
            # statement quote
            self.assertIn("Обоснования согласованных изъятий:", text)
            self.assertIn(
                "| src/generated.h | статический анализ | "
                "2026-12-10 | generated \\| reason | ref-1 |", text)
            self.assertIn(
                "Заявление, на которое отвечает решение по "
                "src/generated.h (`statements/generated-h.md`):",
                text)
            self.assertIn("> scope statement \\| \\* text", text)
            self.assertIn("\n>\n", text)
            self.assertIn("> &gt; not a quote", text)
            self.assertNotIn("не требовала записывать обоснования",
                             text)
            # section 7: date and ref columns on the decision row
            self.assertIn(
                "| %s… | tidy | modernize-use-nullptr | src/c.c:11 "
                "| ложное срабатывание | 2026-12-11 | "
                "ref \\| \\`one\\` | hostile \\| reason \\`x\\` |"
                % fp[:12], text)
            self.assertIn(
                "Заявление, на которое отвечает решение по находке "
                "%s… (`statements/finding.md`):" % fp[:12], text)
            self.assertIn("> finding statement &amp; &lt;b&gt; text",
                          text)
            self.assertIn("> last \\`line\\`", text)
            # section 8: the coverage grounds line
            self.assertIn(
                "Обоснование критериев покрытия (решение от "
                "2026-12-01): fixture coverage grounds\n", text)
            # the model carries the grounds and the statement text
            tidy = [f for f in model["findings"]
                    if f["step"] == "tidy"][0]
            self.assertEqual(tidy["date"], "2026-12-11")
            self.assertEqual(tidy["ref"], "ref | `one`")
            self.assertEqual(tidy["statement"],
                             "statements/finding.md")
            self.assertEqual(tidy["statement_text"],
                             "finding statement & <b> text\n\n"
                             "last `line`\n")
            cov = model["criteria_grounds"]["coverage"]
            self.assertEqual(cov["date"], "2026-12-01")
            self.assertIsNone(model["criteria_grounds"]["fuzz"])
            ent = model["scope_policy"]["unanalysed"][0]
            self.assertEqual(ent["statement_text"],
                             "scope statement | * text\n\n"
                             "> not a quote\n")

    def test_passports_render_and_gap(self):
        """passports/<tool>.md presence drives the section 4 column,
        the sentence and the conditional tool-passports gap."""
        tools = [{"name": "gcc", "path": "/usr/bin/gcc",
                  "version": "gcc 15"},
                 {"name": "clang", "path": "/usr/bin/clang",
                  "version": "clang 21"}]
        passport = ("Инструмент: gcc\nВерсия: 15\n"
                    "Назначение: компилятор\n")
        # none: both missing -> the not-provided sentence and the
        # gap naming both basenames
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, tools=tools)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("| gcc | /usr/bin/gcc | gcc 15 | нет |",
                          text)
            self.assertIn("| clang | /usr/bin/clang | clang 21 | "
                          "нет |", text)
            self.assertIn("Паспорта инструментов (назначение, "
                          "происхождение", text)
            gaps = {g["field"]: g for g in self.model(dest)["gaps"]}
            self.assertEqual(
                gaps["document.tool_passports"]["reason"],
                "не переданы для: gcc, clang")
        # partial: only gcc has a passport
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            os.makedirs(os.path.join(vav, "passports"))
            write_file(os.path.join(vav, "passports", "gcc.md"),
                       passport)
            out, run = make_results(td, dir_digest(vav), rich=True,
                                    tools=tools)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("| gcc | /usr/bin/gcc | gcc 15 | "
                          "passports/gcc.md |", text)
            self.assertIn("| clang | /usr/bin/clang | clang 21 | "
                          "нет |", text)
            self.assertIn("Инструменты без паспорта перечислены в "
                          "разделе 10", text)
            gaps = {g["field"]: g for g in self.model(dest)["gaps"]}
            self.assertEqual(
                gaps["document.tool_passports"]["reason"],
                "не переданы для: clang")
            self.assertEqual(
                self.model(dest)["passports"],
                [{"tool": "gcc", "file": "passports/gcc.md"},
                 {"tool": "clang", "file": None}])
        # all present: the catalog sentence and no gap
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            os.makedirs(os.path.join(vav, "passports"))
            write_file(os.path.join(vav, "passports", "gcc.md"),
                       passport)
            write_file(os.path.join(vav, "passports", "clang.md"),
                       passport.replace("gcc", "clang"))
            out, run = make_results(td, dir_digest(vav), rich=True,
                                    tools=tools)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("Паспорта инструментов находятся в снимке "
                          "настроек проверки, в каталоге "
                          "`passports/`.", text)
            fields = {g["field"] for g in self.model(dest)["gaps"]}
            self.assertNotIn("document.tool_passports", fields)
        # no recorded tools: the generic reason
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, tools=[])
            self.assertEqual(r.returncode, 0, r.stderr)
            gaps = {g["field"]: g for g in self.model(dest)["gaps"]}
            self.assertEqual(
                gaps["document.tool_passports"]["reason"],
                "не переданы генератору отчёта")

    def test_documents_render_and_gaps(self):
        """documents.toml lists the governing documents in file
        order, hashes a named file, suppresses the approved-plan
        and bench-justification gaps, and renders the section 3
        table; output stays byte-identical across renders."""
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            os.makedirs(os.path.join(vav, "documents"))
            write_file(os.path.join(vav, "documents", "plan.txt"),
                       "plan bytes")
            write_file(
                os.path.join(vav, "documents.toml"),
                documents_toml(
                    {"kind": "test-specification",
                     "title": "Spec *v2*", "revision": "ред. 1",
                     "date": "2026-11-20"},
                    {"kind": "plan",
                     "title": "План | верификации",
                     "revision": "ред. 2", "date": "2026-11-30",
                     "file": "documents/plan.txt",
                     "ref": "реестр № 5"},
                    {"kind": "bench-justification",
                     "title": "Стенд", "revision": "ред. 1",
                     "date": "2026-11-25"},
                    {"kind": "other", "title": "Note",
                     "revision": "draft", "date": "2026-12-01"}))
            out, run = make_results(td, dir_digest(vav))
            dest1 = os.path.join(td, "dest1")
            dest2 = os.path.join(td, "dest2")
            r1 = run_report(out, vav, dest1)
            r2 = run_report(out, vav, dest2)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            for name in ("REPORT.md", "report.json"):
                with open(os.path.join(dest1, name), "rb") as fh:
                    a = fh.read()
                with open(os.path.join(dest2, name), "rb") as fh:
                    b = fh.read()
                self.assertEqual(a, b, name)
            model = self.model(dest1)
            docs = model["documents"]
            self.assertEqual([d["kind"] for d in docs],
                             ["test-specification", "plan",
                              "bench-justification", "other"])
            self.assertEqual(docs[0]["title"], "Spec *v2*")
            self.assertEqual(docs[1]["revision"], "ред. 2")
            self.assertEqual(docs[1]["date"], "2026-11-30")
            self.assertEqual(docs[1]["file"], "documents/plan.txt")
            self.assertEqual(docs[1]["sha256"], sha(b"plan bytes"))
            self.assertEqual(docs[1]["bytes"], len(b"plan bytes"))
            self.assertEqual(docs[1]["ref"], "реестр № 5")
            self.assertIsNone(docs[0]["file"])
            self.assertIsNone(docs[0]["sha256"])
            self.assertIsNone(docs[0]["bytes"])
            fields = {g["field"] for g in model["gaps"]}
            self.assertNotIn("document.approved_plan", fields)
            self.assertNotIn("document.bench_justification", fields)
            text = self.markdown(dest1)
            self.assertIn("### Документы, по которым проводилась "
                          "проверка", text)
            self.assertIn("| Спецификация испытаний | Spec \\*v2\\* | "
                          "ред. 1 | 2026-11-20 | — | — |", text)
            self.assertIn("| План верификации | План \\| "
                          "верификации | ред. 2 | 2026-11-30 | "
                          "documents/plan.txt<br>sha256: "
                          + sha(b"plan bytes") + " | реестр № 5 |",
                          text)
            self.assertIn("| Обоснование выбора средств и стенда | "
                          "Стенд | ред. 1 | 2026-11-25 | — | — |",
                          text)
            self.assertIn("| Иной документ | Note | draft | "
                          "2026-12-01 | — | — |", text)
            self.assertIn("Перечень составлен верификатором и приведён "
                          "как заявлен", text)

    def test_documents_absent_renders_empty_sentence(self):
        """No documents.toml: an empty list, the empty-list sentence
        and both document gaps stay."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["documents"], [])
            fields = {g["field"] for g in model["gaps"]}
            self.assertIn("document.approved_plan", fields)
            self.assertIn("document.bench_justification", fields)
            text = self.markdown(dest)
            self.assertIn("Перечень документов, по которым проводилась "
                          "проверка (план верификации, спецификация "
                          "испытаний), в снимке настроек не записан.",
                          text)

    def test_documents_gap_suppression(self):
        """approved_plan needs BOTH a plan and a test-specification;
        bench_justification needs a bench-justification."""
        cases = [
            # plan alone: both gaps stay
            ([{"kind": "plan", "title": "t", "revision": "r",
               "date": "2026-11-30"}],
             {"document.approved_plan", "document.bench_justification"}),
            # plan + test-specification: approved_plan goes, bench stays
            ([{"kind": "plan", "title": "t", "revision": "r",
               "date": "2026-11-30"},
              {"kind": "test-specification", "title": "s",
               "revision": "r", "date": "2026-11-30"}],
             {"document.bench_justification"}),
            # test-specification alone: approved_plan stays
            ([{"kind": "test-specification", "title": "s",
               "revision": "r", "date": "2026-11-30"}],
             {"document.approved_plan", "document.bench_justification"}),
            # bench-justification alone: bench gap goes
            ([{"kind": "bench-justification", "title": "b",
               "revision": "r", "date": "2026-11-30"}],
             {"document.approved_plan"}),
        ]
        for entries, expected in cases:
            with self.subTest(kinds=[e["kind"] for e in entries]), \
                    tempfile.TemporaryDirectory() as td:
                vav = make_vav(td)
                write_file(os.path.join(vav, "documents.toml"),
                           documents_toml(*entries))
                out, run = make_results(td, dir_digest(vav))
                dest = os.path.join(td, "dest")
                r = run_report(out, vav, dest)
                self.assertEqual(r.returncode, 0, r.stderr)
                fields = {g["field"]
                          for g in self.model(dest)["gaps"]}
                present = fields & {"document.approved_plan",
                                    "document.bench_justification"}
                self.assertEqual(present, expected)

    def test_documents_bad_config_rejected(self):
        """An invalid documents.toml refuses the report before
        publish, like the other configs."""
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            write_file(os.path.join(vav, "documents.toml"),
                       '[[document]]\nkind = "plan"\n'
                       'title = "t"\nrevision = "r"\n'
                       'date = 2026-11-30\nextra = 1\n')
            out, run = make_results(td, dir_digest(vav))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("documents", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_document_file_under_git_rejected(self):
        """collect_documents refuses a .git file path even if it
        reached the collector - the snapshot digest skips .git, so
        the hash would not be bound to the run."""
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            entry = {"kind": "plan", "title": "t", "revision": "r",
                     "date": "2026-11-30", "file": ".git/plan.pdf",
                     "ref": None}
            with self.assertRaises(record.RecordError):
                report.collect_documents(os.path.realpath(vav),
                                         [entry])

    def test_repeated_checks_subsection(self):
        """Section 6 ends with the fixed repeated-checks note: one
        run in the report, nothing about previous runs."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(td, rich=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("### Повторные проверки", text)
            self.assertIn("В отчёт включён один запуск проверки. "
                          "Сведения о предыдущих запусках и о том, "
                          "что проверялось повторно и почему, "
                          "генератору отчёта не переданы.", text)

    def test_open_items_render(self):
        """Section 2 names every open item in the fixed kind order
        with З-N ids: failed and errored cases, a known defect,
        per-metric unmet criteria, scope excess and new findings."""
        defect_fp = "3" * 32  # the tidy finding row
        summary = ("criteria summary\n"
                   "coverage lines: 90/100 (90.00 %), criterion >= "
                   "95 %: not met\n"
                   "coverage branches: 40/80 (50.00 %), criterion >= "
                   "60 %: not met\n"
                   "coverage functions: 8/10 (80.00 %), criterion >= "
                   "80 %: met\n"
                   "criteria set: 3, met: 1, not met: 2\n")
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=[
                (defect_fp, "tidy", "modernize-use-nullptr",
                 "src/c.c", "defect", "known crash on reset")])
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                verdicts={"criteria": "FAIL", "scope": "ERROR"},
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 0, "known_defects": 1,
                                  "stale": 0})
            write_file(os.path.join(out, "logs",
                                    "criteria-summary.txt"), summary)
            set_evidence(out, "criteria", "logs/criteria-summary.txt")
            set_step_metrics(out, "scope", {
                "tree_files": 12, "unanalysed": 3, "uncovered": 1,
                "untested": 0, "unanalysed_beyond": 2,
                "uncovered_beyond": 1, "untested_beyond": 0})
            reaggregate(out)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            items = model["open_items"]
            self.assertEqual([i["kind"] for i in items], [
                "test_failed", "test_failed", "test_failed",
                "known_defect",
                "criterion_unmet", "criterion_unmet",
                "scope_excess", "new_findings"])
            self.assertEqual([i["id"] for i in items],
                             ["З-%d" % n for n in range(1, 9)])
            self.assertEqual(items[0], {
                "id": "З-1", "kind": "test_failed", "step": "test",
                "name": "test_b", "status": "failed",
                "locator": "tests/unit.xml#testcase[2]"})
            self.assertEqual(items[1]["name"], "test_c")
            self.assertEqual(items[1]["status"], "error")
            self.assertEqual(items[2], {
                "id": "З-3", "kind": "test_failed", "step": "san",
                "name": "test_a", "status": "failed",
                "locator": "tests/san.xml#testcase[1]"})
            self.assertEqual(items[3], {
                "id": "З-4", "kind": "known_defect", "tool": "tidy",
                "rule": "modernize-use-nullptr", "file": "src/c.c",
                "fingerprint": defect_fp,
                "reason": "known crash on reset",
                "date": "2026-12-15"})
            self.assertEqual(items[4], {
                "id": "З-5", "kind": "criterion_unmet",
                "metric": "lines", "covered": 90, "total": 100,
                "threshold": "95"})
            self.assertEqual(items[5]["metric"], "branches")
            self.assertEqual(items[6], {
                "id": "З-7", "kind": "scope_excess",
                "unanalysed": 2, "uncovered": 1, "untested": 0})
            self.assertEqual(items[7], {
                "id": "З-8", "kind": "new_findings", "count": 3})
            text = self.markdown(dest)
            self.assertIn("### Открытые замечания", text)
            for row in (
                    "| З-1 | Тест `test_b` не пройден (Release) | "
                    "раздел 6 «Результаты», приложение В |",
                    "| З-2 | Тест `test_c` завершился ошибкой "
                    "(Release) | раздел 6 «Результаты», приложение В |",
                    "| З-3 | Тест `test_a` не пройден (сборка с "
                    "санитайзерами) | раздел 6 «Результаты», "
                    "приложение В |",
                    "| З-4 | Известный дефект: `modernize-"
                    "use-nullptr`, `src/c.c`, отпечаток "
                    "`333333333333…` — known crash on reset | "
                    "раздел 7 «Находки и их разбор» |",
                    "| З-5 | Критерий покрытия не выполнен: строки "
                    "90 из 100 при требуемых не менее 95 % | "
                    "раздел 8 «Покрытие кода тестами» |",
                    "| З-6 | Критерий покрытия не выполнен: ветви "
                    "40 из 80 при требуемых не менее 60 % | "
                    "раздел 8 «Покрытие кода тестами» |",
                    "| З-7 | Не охвачено сверх согласованных "
                    "изъятий: статический анализ: 2; покрытие кода "
                    "тестами: 1 | раздел 5 «Критерии приемки и "
                    "методы» |",
                    "| З-8 | Новых находок без решения верификатора: "
                    "3 | раздел 7 «Находки и их разбор», "
                    "приложение Б |"):
                self.assertIn(row, text)
            self.assertIn("- Группе верификации: принять и записать "
                          "решение по каждому открытому замечанию из "
                          "раздела 2 «Заключение».", text)

    def clean_run(self, td, verdicts=None, missing=(),
                  accepted_metrics=None):
        """-> (out, vav, run) of a fixture with no open items of
        the specific kinds: all-pass JUnit, every finding decided
        false-positive, criteria OK, scope clean."""
        pass_cases = {"test": [("test_a", "test_a", "run", None)],
                      "cov": [("test_a", "test_a", "run", None)],
                      "san": [("test_a", "test_a", "run", None)]}
        specs = [("1" * 32, "gcc", "compiler-warning", "src/a.c"),
                 ("2" * 32, "cppcheck", "unusedFunction", "src/b.c"),
                 ("3" * 32, "tidy", "modernize-use-nullptr",
                  "src/c.c"),
                 ("4" * 32, "fuzz-replay",
                  "asan:heap-buffer-overflow", "src/d.c")]
        accepted = [(fp, tool, rule, file, "false-positive",
                     "not a defect")
                    for fp, tool, rule, file in specs]
        vav = make_vav(td, accepted=accepted)
        out, run = make_results(
            td, dir_digest(vav), rich=True,
            verdicts=verdicts or {}, missing=list(missing),
            accepted_metrics=accepted_metrics or {
                "findings": 4, "new": 0, "accepted": 4,
                "known_defects": 0, "stale": 0})
        for step, cases in pass_cases.items():
            if step not in missing:
                set_junit(out, step, junit_xml(cases))
        return out, vav, run

    def test_open_items_empty(self):
        """A clean run: no failed cases, no defect decisions, no
        unmet criteria, no scope excess, no new findings - the
        empty sentence renders and section 11 stays silent."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.clean_run(td)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.model(dest)["open_items"], [])
            text = self.markdown(dest)
            self.assertIn("Открытых замечаний по результатам "
                          "автоматизированной проверки нет.", text)
            self.assertNotIn("принять и записать решение по каждому "
                             "открытому замечанию", text)

    def test_open_items_criterion_fallback(self):
        """A FAIL criteria verdict whose evidence carries no
        per-metric outcome falls through to the generic step item -
        no bare criterion_unmet kind exists anymore."""
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, verdicts={"criteria": "FAIL"})
            self.assertEqual(r.returncode, 0, r.stderr)
            items = [i for i in self.model(dest)["open_items"]
                     if i.get("step") == "criteria"]
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["kind"], "step_not_ok")
            self.assertEqual(items[0]["verdict"], "FAIL")
            self.assertIsNone(items[0]["detail"])
            self.assertNotIn("metric", items[0])
            text = self.markdown(dest)
            self.assertIn("Проверка «Критерии приемки» завершилась "
                          "с итогом FAIL", text)
            self.assertIn("раздел 6 «Результаты»", text)
            self.assertNotIn("Критерии покрытия не выполнены", text)

    def test_open_items_step_not_ok_cases(self):
        """Every non-OK step no specific kind covers gets one
        generic step_not_ok item and the empty sentence is gone."""
        for verdicts, step, verdict in [
                ({"symbols": "FINDINGS"}, "symbols", "FINDINGS"),
                ({"criteria": "ERROR"}, "criteria", "ERROR"),
                ({"scope": "ERROR"}, "scope", "ERROR"),
                ({"build": "FAIL"}, "build", "FAIL")]:
            with self.subTest(step=step, verdict=verdict), \
                    tempfile.TemporaryDirectory() as td:
                out, vav, run = self.clean_run(td, verdicts=verdicts)
                if step == "scope":
                    # an ERROR scope record may carry no metrics
                    rec_path = os.path.join(out, "records",
                                            "scope.json")
                    with open(rec_path, encoding="utf-8") as fh:
                        rec = json.load(fh)
                    rec.pop("metrics", None)
                    record.write_json(rec_path, rec)
                    reaggregate(out)
                dest = os.path.join(td, "dest")
                r = run_report(out, vav, dest)
                self.assertEqual(r.returncode, 0, r.stderr)
                items = [i for i in self.model(dest)["open_items"]
                         if i.get("step") == step]
                self.assertEqual(len(items), 1, items)
                self.assertEqual(items[0]["kind"], "step_not_ok")
                self.assertEqual(items[0]["verdict"], verdict)
                text = self.markdown(dest)
                self.assertNotIn(
                    "Открытых замечаний по результатам "
                    "автоматизированной проверки нет.", text)

    def test_open_items_accepted_stale_only(self):
        """accepted FINDINGS driven by stale entries alone - no new
        findings, no known defects - still names the step."""
        specs = [("1" * 32, "gcc", "compiler-warning", "src/a.c"),
                 ("2" * 32, "cppcheck", "unusedFunction", "src/b.c"),
                 ("3" * 32, "tidy", "modernize-use-nullptr",
                  "src/c.c"),
                 ("4" * 32, "fuzz-replay",
                  "asan:heap-buffer-overflow", "src/d.c"),
                 ("9" * 32, "tidy", "stale-rule", "src/none.c")]
        accepted = [(fp, tool, rule, file, "false-positive",
                     "not a defect")
                    for fp, tool, rule, file in specs]
        pass_cases = {"test": [("test_a", "test_a", "run", None)],
                      "cov": [("test_a", "test_a", "run", None)],
                      "san": [("test_a", "test_a", "run", None)]}
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=accepted)
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                verdicts={"accepted": "FINDINGS"},
                accepted_metrics={"findings": 4, "new": 0,
                                  "accepted": 4, "known_defects": 0,
                                  "stale": 1})
            for step, cases in pass_cases.items():
                set_junit(out, step, junit_xml(cases))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            items = self.model(dest)["open_items"]
            self.assertEqual([i["kind"] for i in items],
                             ["step_not_ok"])
            self.assertEqual(items[0]["step"], "accepted")
            self.assertEqual(items[0]["verdict"], "FINDINGS")
            text = self.markdown(dest)
            self.assertIn("Проверка «Сопоставление с решениями "
                          "верификатора» завершилась с итогом "
                          "FINDINGS", text)
            self.assertIn("раздел 6 «Результаты»", text)

    def test_open_items_findings_steps_all_accepted(self):
        """FINDINGS of every findings-producing step whose findings
        the accepted step decided (all false-positive here) is an
        OK-with-exceptions run: no open items, empty sentence."""
        verdicts = {s: "FINDINGS" for s in record.FINDINGS_STEPS}
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.clean_run(td, verdicts=verdicts)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(self.model(dest)["open_items"], [])
            text = self.markdown(dest)
            self.assertIn("Открытых замечаний по результатам "
                          "автоматизированной проверки нет.", text)
            self.assertNotIn("принять и записать решение по каждому "
                             "открытому замечанию", text)

    def test_open_items_findings_step_accepted_unevaluated(self):
        """A FINDINGS findings step is still covered without an
        accepted evaluation when a new_findings item names the
        undecided findings; the unevaluated accepted step itself
        gets step_not_ok."""
        am = {"findings": 4, "new": 4, "accepted": 0,
              "known_defects": 0, "stale": 0}
        verdicts = {"cppcheck": "FINDINGS", "accepted": "ERROR"}
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.clean_run(
                td, verdicts=verdicts, accepted_metrics=am)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            items = self.model(dest)["open_items"]
            self.assertEqual([i["kind"] for i in items],
                             ["new_findings", "step_not_ok"])
            self.assertEqual(items[0]["count"], 4)
            self.assertEqual(items[1]["step"], "accepted")
            self.assertEqual(items[1]["verdict"], "ERROR")
            self.assertFalse(any(i.get("step") == "cppcheck"
                                 for i in items), items)

    def test_open_items_step_missing(self):
        """A declared missing step gets a step_missing item pointing
        to section 10."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.clean_run(td, missing=["cov"])
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            items = self.model(dest)["open_items"]
            self.assertEqual(items, [
                {"id": "З-1", "kind": "step_missing", "step": "cov"}])
            text = self.markdown(dest)
            self.assertIn("Запись проверки «Покрытие кода тестами» "
                          "отсутствует", text)
            self.assertIn("раздел 10 «Ограничения и непроверенное»",
                          text)
            self.assertNotIn(
                "Открытых замечаний по результатам "
                "автоматизированной проверки нет.", text)

    def test_open_items_names_every_non_ok_step(self):
        """Invariant: a recorded non-OK verdict or a missing step is
        always named by at least one open item."""
        for step in STATUS_STEP_NAMES:
            with self.subTest(step=step), \
                    tempfile.TemporaryDirectory() as td:
                # an unevaluated accepted step attaches no
                # decisions: every finding stays new
                am = {"findings": 4, "new": 4, "accepted": 0,
                      "known_defects": 0, "stale": 0} \
                    if step == "accepted" else None
                out, vav, run = self.clean_run(
                    td, verdicts={step: "ERROR"},
                    accepted_metrics=am)
                dest = os.path.join(td, "dest")
                r = run_report(out, vav, dest)
                self.assertEqual(r.returncode, 0, r.stderr)
                model = self.model(dest)
                items = model["open_items"]
                self.assertTrue(items, step)
                self.assertTrue(
                    any(i.get("step") == step for i in items),
                    f"{step}: {items}")
                text = self.markdown(dest)
                self.assertNotIn(
                    "Открытых замечаний по результатам "
                    "автоматизированной проверки нет.", text)
        for step in ("cov", "san"):
            with self.subTest(missing=step), \
                    tempfile.TemporaryDirectory() as td:
                out, vav, run = self.clean_run(td, missing=[step])
                dest = os.path.join(td, "dest")
                r = run_report(out, vav, dest)
                self.assertEqual(r.returncode, 0, r.stderr)
                items = self.model(dest)["open_items"]
                self.assertTrue(
                    any(i.get("step") == step for i in items),
                    f"missing {step}: {items}")

    def test_open_items_criterion_exponent_threshold(self):
        """policy_config._num prints a tiny threshold in exponent
        form (1e-05); the summary line still parses into an item."""
        summary = ("criteria summary\n"
                   "coverage lines: 0/100 (0.00 %), criterion >= "
                   "1e-05 %: not met\n"
                   "criteria set: 1, met: 0, not met: 1\n")
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, verdicts={"criteria": "FAIL"})
            self.assertEqual(r.returncode, 0, r.stderr)
            write_file(os.path.join(out, "logs",
                                    "criteria-summary.txt"), summary)
            set_evidence(out, "criteria", "logs/criteria-summary.txt")
            dest2 = os.path.join(td, "dest2")
            r = run_report(out, vav, dest2)
            self.assertEqual(r.returncode, 0, r.stderr)
            items = [i for i in self.model(dest2)["open_items"]
                     if i["kind"] == "criterion_unmet"]
            self.assertEqual(items, [{
                "id": items[0]["id"], "kind": "criterion_unmet",
                "metric": "lines", "covered": 0, "total": 100,
                "threshold": "1e-05"}])
            text = self.markdown(dest2)
            self.assertIn("строки 0 из 100 при требуемых не менее "
                          "1e-05 %", text)

    def test_open_items_criteria_error_keeps_unmet(self):
        """A criterion that cannot be evaluated makes the step
        ERROR; the measured unmet ones are still named, beside the
        generic item for the ERROR itself."""
        summary = ("criteria summary\n"
                   "coverage lines: 8/10 (80.00 %), criterion >= "
                   "90 %: not met\n"
                   "coverage branches: no measurement, criterion >= "
                   "80 %: cannot evaluate\n")
        with tempfile.TemporaryDirectory() as td:
            r, out, vav, run, dest = self.render(
                td, rich=True, verdicts={"criteria": "ERROR"})
            self.assertEqual(r.returncode, 0, r.stderr)
            write_file(os.path.join(out, "logs",
                                    "criteria-summary.txt"), summary)
            set_evidence(out, "criteria", "logs/criteria-summary.txt")
            dest2 = os.path.join(td, "dest2")
            r = run_report(out, vav, dest2)
            self.assertEqual(r.returncode, 0, r.stderr)
            items = self.model(dest2)["open_items"]
            self.assertEqual(
                [(i["kind"], i.get("metric"), i.get("step"))
                 for i in items
                 if i["kind"] == "criterion_unmet"
                 or i.get("step") == "criteria"],
                [("criterion_unmet", "lines", None),
                 ("step_not_ok", None, "criteria")])

    def test_md_table_code_escapes_pipe(self):
        # a pipe splits a table row even inside a code span
        self.assertEqual(report.md_table_code("operator|"),
                         "`operator\\|`")
        self.assertEqual(report.md_code("operator|"), "`operator|`")

    def test_legacy_configs_render_ne_pisano(self):
        """A pre-grounds snapshot: string scope lists and an
        accepted entry without date read through legacy=True and
        render 'не записано' plus the legacy sentence."""
        fp = "3" * 32
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(
                td, legacy=True,
                scope={"uncovered": "src/gen"},
                accepted=[(fp, "tidy", "modernize-use-nullptr",
                           "src/c.c", "deliberate", "old reason")])
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 4, "new": 3,
                                  "accepted": 1, "known_defects": 0,
                                  "stale": 0})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            model = self.model(dest)
            ent = model["scope_policy"]["uncovered"][0]
            self.assertEqual(ent["path"], "src/gen")
            self.assertIsNone(ent["date"])
            self.assertIsNone(ent["reason"])
            self.assertIn("| src/gen | покрытие кода тестами | "
                          "не записано | не записано | — |", text)
            self.assertIn("Проверка выполнена версией `sw-audit`, "
                          "которая не требовала записывать "
                          "обоснования.", text)
            tidy = [f for f in model["findings"]
                    if f["step"] == "tidy"][0]
            self.assertIsNone(tidy["date"])
            self.assertIn("| %s… | tidy | modernize-use-nullptr | "
                          "src/c.c:11 | намеренное | не записано | "
                          "— | old reason |" % fp[:12], text)
            cov = model["criteria_grounds"]["coverage"]
            self.assertIsNone(cov["date"])
            self.assertIsNone(cov["reason"])
            self.assertIn("Обоснование критериев покрытия в "
                          "настройках проверки не записано.", text)

    def test_bad_statement_file_rejected(self):
        """A statement that is oversize, not UTF-8 or reached
        through a symlink refuses the report before publish."""
        scope = {"unanalysed": [dict(
            path="src/generated.h", date="2026-12-10",
            reason="grounds", statement="statements/gen.md")]}
        for kind in ("oversize", "utf8", "symlink", "git"):
            with self.subTest(kind=kind), \
                    tempfile.TemporaryDirectory() as td:
                if kind == "git":
                    # .git is outside the snapshot digest
                    scope["unanalysed"][0]["statement"] = \
                        ".git/gen.md"
                vav = make_vav(td, scope=scope)
                os.makedirs(os.path.join(vav, "statements"))
                stmt = os.path.join(vav, "statements", "gen.md")
                if kind == "git":
                    os.makedirs(os.path.join(vav, ".git"))
                    write_file(os.path.join(vav, ".git", "gen.md"),
                               "unbound\n")
                elif kind == "oversize":
                    write_file(stmt, "x" * (report.STATEMENT_MAX + 1))
                elif kind == "utf8":
                    with open(stmt, "wb") as fh:
                        fh.write(b"\xff\xfe bad utf-8")
                else:
                    target = os.path.join(td, "real.md")
                    write_file(target, "real statement\n")
                    os.symlink(target, stmt)
                out, run = make_results(td, dir_digest(vav))
                dest = os.path.join(td, "dest")
                r = run_report(out, vav, dest)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertFalse(os.path.exists(dest))

    def test_job_description_renders(self):
        """A --job file bound to the run's recorded commits adds
        the launch facts to section 4 and the model."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td, rich=True)
            job = os.path.join(td, "job.json")
            write_file(job, json.dumps(job_doc()))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest, job=job)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            self.assertEqual(model["job"]["runner"], "runner-01")
            self.assertEqual(model["job"]["pipeline"],
                             JOB_FACTS["pipeline"])
            self.assertEqual(model["job"]["image"],
                             JOB_FACTS["image"])
            self.assertEqual(model["job"]["source"], "trigger")
            self.assertEqual(model["job"]["started_by"], "ci-bot")
            with open(job, "rb") as fh:
                self.assertEqual(
                    model["job"]["sha256"],
                    hashlib.sha256(fh.read()).hexdigest())
            text = self.markdown(dest)
            self.assertIn("runner-01", text)
            self.assertIn(JOB_FACTS["pipeline"], text)
            self.assertIn("GitLab Runner, выполнивший задание", text)
            self.assertIn("Где выполнена проверка", text)

    def test_job_description_rejected(self):
        """Every malformed or unbound --job document fails with one
        stderr line and leaves no --out directory."""
        texts = []
        doc = job_doc()
        doc["target"]["commit"] = "0" * 40
        texts.append(json.dumps(doc))                    # wrong target
        doc = job_doc()
        doc["engine"]["commit"] = "0" * 40
        texts.append(json.dumps(doc))                    # wrong engine
        doc = job_doc()
        for key in ("engine", "target", "vav"):
            del doc[key]
        texts.append(json.dumps(doc))         # no commit fields
        doc = job_doc()
        doc["job"] = "runner-01"
        texts.append(json.dumps(doc))              # job not an object
        doc = job_doc()
        doc["job"] = {}
        texts.append(json.dumps(doc))           # no launch facts
        doc = job_doc()
        doc["job"]["runner"] = ""
        texts.append(json.dumps(doc))          # empty runner value
        doc = job_doc()
        doc["job"]["runner"] = 7
        texts.append(json.dumps(doc))          # non-string runner
        doc = job_doc()
        doc["job"]["runner"] = None
        texts.append(json.dumps(doc))          # explicit null runner
        texts.append("[1, 2]")                 # top level not object
        texts.append('{"job": {"runner": "a"},'
                     ' "job": {"runner": "b"},'
                     ' "target": {"commit": "' + "d" * 40 + '"}}')
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            dest = os.path.join(td, "dest")
            for i, text in enumerate(texts):
                job = os.path.join(td, "job%d.json" % i)
                write_file(job, text)
                r = run_report(out, vav, dest, job=job)
                self.assertEqual(r.returncode, 2, text[:60])
                self.assertTrue(r.stderr.startswith("report:"),
                                r.stderr)
                self.assertEqual(
                    len(r.stderr.strip().splitlines()), 1)
                self.assertFalse(os.path.exists(dest), text[:60])

    def test_job_unrecorded_commit_rejected(self):
        """A commit the run does not record (provenance step ERROR,
        no git ids) cannot be bound by --job."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, verdicts={"provenance": "ERROR"})
            job = os.path.join(td, "job.json")
            write_file(job, json.dumps(job_doc()))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest, job=job)
            self.assertEqual(r.returncode, 2)
            self.assertIn("does not record", r.stderr)
            self.assertFalse(os.path.exists(dest))

    def test_job_file_must_be_regular(self):
        """--job refuses a symlink, a missing path and a directory
        before any rendering."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            real = os.path.join(td, "job.json")
            write_file(real, json.dumps(job_doc()))
            link = os.path.join(td, "job-link.json")
            os.symlink(real, link)
            dest = os.path.join(td, "dest")
            for bad in (link, os.path.join(td, "absent.json"), td):
                r = run_report(out, vav, dest, job=bad)
                self.assertEqual(r.returncode, 2, bad)
                self.assertTrue(r.stderr.startswith("report:"),
                                r.stderr)
                self.assertFalse(os.path.exists(dest), bad)

    def test_job_fields_markdown_escaped(self):
        """Hostile text in launch facts is escaped like every other
        dynamic string; report.json keeps it raw."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            doc = job_doc()
            doc["job"]["runner"] = "run|`ner` *x*"
            job = os.path.join(td, "job.json")
            write_file(job, json.dumps(doc))
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest, job=job)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertNotIn("run|`ner`", text)
            self.assertIn("\\|", text)
            self.assertIn("\\`", text)
            self.assertEqual(self.model(dest)["job"]["runner"],
                             "run|`ner` *x*")

    def test_appendix_b_finding_lines(self):
        """Appendix Б lists every finding as file:line[:col]: message
        grouped by check and rule, the rules by name and the rows by
        (file, line, col, fingerprint); a decided finding names its
        decision and date; the full fingerprint never reaches the
        Markdown."""
        fp_decided = "2" * 32
        rows = [
            finding_row("1" * 32, rule="a-rule", file="src/a.c",
                        line=2, message="aye"),
            finding_row(fp_decided, rule="a-rule", file="src/a.c",
                        line=2, message="aye-bis"),
            finding_row("3" * 32, rule="a-rule", file="src/b.c",
                        line=9, message="bee"),
            finding_row("4" * 32, rule="z-rule", file="src/z.c",
                        line=5, message="zero col"),
        ]
        rows[0]["col"] = 1
        rows[1]["col"] = 1
        rows[2]["col"] = 3
        rows[3]["col"] = 0
        accepted = [(fp_decided, "cppcheck", "a-rule", "src/a.c",
                     "defect", "known crash on reset")]
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=accepted)
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 7, "new": 6,
                                  "accepted": 0, "known_defects": 1,
                                  "stale": 0})
            write_jsonl(os.path.join(out, FINDINGS_FILES["cppcheck"]),
                        rows)
            refresh_step(out, "cppcheck")
            set_step_metrics(out, "cppcheck",
                             {"findings": 4, "files": 4})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            model = self.model(dest)
            decided = [f for f in model["findings"]
                       if f.get("fingerprint") == fp_decided]
            self.assertEqual(decided[0]["decision"], "defect")
            self.assertEqual(decided[0]["date"], "2026-12-15")
            text = self.markdown(dest)
            for head in ("### Б.1 Сборка", "### Б.2 Cppcheck",
                         "### Б.3 Clang-tidy",
                         "### Б.4 Повторное выполнение сохранённых "
                         "входов"):
                self.assertIn(head, text)
            self.assertLess(text.index("### Б.1 Сборка"),
                            text.index("### Б.2 Cppcheck"))
            self.assertIn("**`a-rule`** — 3", text)
            self.assertIn("**`z-rule`** — 1", text)
            self.assertLess(text.index("**`a-rule`**"),
                            text.index("**`z-rule`**"))
            self.assertIn("src/a.c:2:1: aye\n"
                          "src/a.c:2:1: aye-bis\n"
                          "src/b.c:9:3: bee", text)
            self.assertIn("src/z.c:5: zero col", text)
            self.assertNotIn("src/z.c:5:0:", text)
            self.assertIn(
                "С решением верификатора:\n\n"
                "- `src/a.c:2:1: aye-bis` — "
                "известный дефект, 2026-12-15\n", text)
            self.assertIn("Все находки перечислены в приложении Б "
                          "«Находки инструментов».", text)
            self.assertNotIn(fp_decided, text)
            self.assertEqual(
                text.count(model["sources"][0]["sha256"]), 1)
            self.assertEqual(
                text.count(model["results"][0]["inputs"]
                           ["vav_sha256"]), 1)
            self.assertNotIn("Указатель протоколов", text)

    def test_appendix_b_hostile_message(self):
        """A hostile finding message stays one physical line inside
        a fence longer than its backtick run, and the Markdown after
        the block renders as before."""
        hostile = ("bad ```x``` | pipe \x1b[31m red \u2028next\nline")
        rows = [finding_row("7" * 32, rule="hostile-rule",
                            file="src/h.c", line=1,
                            message=hostile)]
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            write_jsonl(os.path.join(out, FINDINGS_FILES["cppcheck"]),
                        rows)
            refresh_step(out, "cppcheck")
            set_step_metrics(out, "cppcheck", {"findings": 1})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            line = ("src/h.c:1:2: bad ```x``` | pipe  [31m red  "
                    "next line")
            self.assertIn(line, text)
            self.assertIn("````\n" + line + "\n````", text)
            self.assertIn("\n### Б.3 Clang-tidy\n", text)
            self.assertIn("Все находки перечислены в приложении Б "
                          "«Находки инструментов».", text)

    def test_appendix_b_decided_bullets(self):
        """A rule's decisions are one bullet per decided finding
        carrying the full finding line, so two findings sharing
        file/line/col stay distinguishable; the undecided twin's
        message appears only inside the fenced block."""
        fp_first = "5" * 32
        fp_second = "6" * 32
        rows = [finding_row(fp_first, rule="same-rule",
                            file="src/s.c", line=7,
                            message="first message"),
                finding_row(fp_second, rule="same-rule",
                            file="src/s.c", line=7,
                            message="second message")]
        accepted = [(fp_second, "cppcheck", "same-rule", "src/s.c",
                     "defect", "real defect")]
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, accepted=accepted)
            out, run = make_results(
                td, dir_digest(vav), rich=True,
                accepted_metrics={"findings": 5, "new": 4,
                                  "accepted": 0, "known_defects": 1,
                                  "stale": 0})
            write_jsonl(os.path.join(out, FINDINGS_FILES["cppcheck"]),
                        rows)
            refresh_step(out, "cppcheck")
            set_step_metrics(out, "cppcheck", {"findings": 2})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn("**`same-rule`** — 2", text)
            self.assertIn("src/s.c:7:2: first message\n"
                          "src/s.c:7:2: second message", text)
            self.assertIn(
                "С решением верификатора:\n\n"
                "- `src/s.c:7:2: second message` — "
                "известный дефект, 2026-12-15\n", text)
            self.assertEqual(text.count("С решением верификатора:"),
                             1)
            self.assertNotIn("- `src/s.c:7:2: first message`",
                             text)
            self.assertEqual(text.count("first message"), 1)
            self.assertIn("Все находки перечислены в приложении Б "
                          "«Находки инструментов».", text)

    def test_appendix_v_message_and_output(self):
        """Appendix В renders each failed/errored case's message and
        output; the testsuite-level system-out is never read, a
        failure's body stands in when the case has none, and the
        first failure child wins."""
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<testsuites>\n<testsuite name="(empty)">\n'
               '<system-out>suite level noise</system-out>\n'
               '<testcase name="fails" classname="fails" status="run">'
               '<failure message="assert failed">detailed body'
               '</failure>'
               '<system-out>line one\nline two</system-out>'
               '</testcase>\n'
               '<testcase name="errs" classname="errs" status="run">'
               '<error message="err msg"/>'
               '<system-out>err output</system-out>'
               '</testcase>\n'
               '<testcase name="body" classname="body" status="run">'
               '<failure message="m">body text here</failure>'
               '</testcase>\n'
               '<testcase name="bare" classname="bare" status="run">'
               '<failure message="only msg"/>'
               '</testcase>\n'
               '<testcase name="two" classname="two" status="run">'
               '<failure message="first msg"/>'
               '<failure message="second msg"/>'
               '<system-out>two out</system-out>'
               '</testcase>\n'
               '<testcase name="ok" classname="ok" status="run"/>'
               '<testcase name="skip" classname="skip" '
               'status="disabled"/>'
               '</testsuite>\n</testsuites>\n')
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            set_junit(out, "test", xml)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            cases = {c["name"]: c for c in self.model(dest)["cases"]
                     if c["step"] == "test"}
            fails = cases["fails"]
            self.assertEqual(fails["message"], "assert failed")
            self.assertEqual(fails["output"], "line one\nline two")
            self.assertIs(fails["output_truncated"], False)
            errs = cases["errs"]
            self.assertEqual(errs["status"], "error")
            self.assertEqual(errs["message"], "err msg")
            self.assertEqual(errs["output"], "err output")
            self.assertEqual(cases["body"]["output"],
                             "body text here")
            bare = cases["bare"]
            self.assertEqual(bare["message"], "only msg")
            self.assertNotIn("output", bare)
            self.assertNotIn("output_truncated", bare)
            self.assertEqual(cases["two"]["message"], "first msg")
            self.assertEqual(cases["two"]["output"], "two out")
            for name in ("ok", "skip"):
                for key in ("message", "output", "output_truncated"):
                    self.assertNotIn(key, cases[name])
            for c in cases.values():
                self.assertNotIn("suite level noise",
                                 c.get("output") or "")
            text = self.markdown(dest)
            self.assertIn("Вывод непройденных тестов — в приложении "
                          "В.", text)
            for head in ("### В.1 `fails` — Release, не пройден",
                         "### В.2 `errs` — Release, ошибка",
                         "### В.3 `body` — Release, не пройден",
                         "### В.4 `bare` — Release, не пройден",
                         "### В.5 `two` — Release, не пройден"):
                self.assertIn(head, text)
            self.assertIn("Сообщение: assert failed", text)
            self.assertIn("```\nline one\nline two\n```", text)
            self.assertIn("```\nbody text here\n```", text)
            self.assertIn("Сообщение: only msg", text)
            self.assertIn("Сообщение: first msg", text)
            self.assertIn("Вывод в протоколе отсутствует.", text)
            self.assertNotIn("suite level noise", text)
            self.assertNotIn("detailed body", text)

    def test_appendix_v_output_bounds(self):
        """output keeps the first 40 lines and at most 4000 chars;
        output_truncated is set and the note names the evidence
        file."""
        many = "\n".join("line %02d" % i for i in range(1, 42))
        wide = "x" * 4001
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<testsuites>\n<testsuite name="(empty)">\n'
               '<testcase name="many" classname="many" status="run">'
               '<failure message="m"/>'
               '<system-out>' + many + '</system-out>'
               '</testcase>\n'
               '<testcase name="wide" classname="wide" status="run">'
               '<failure message="m"/>'
               '<system-out>' + wide + '</system-out>'
               '</testcase>\n'
               '</testsuite>\n</testsuites>\n')
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            set_junit(out, "test", xml)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            cases = {c["name"]: c for c in self.model(dest)["cases"]
                     if c["step"] == "test"}
            self.assertEqual(len(cases["many"]["output"]
                                 .split("\n")), 40)
            self.assertTrue(cases["many"]["output_truncated"])
            self.assertEqual(len(cases["wide"]["output"]), 4000)
            self.assertTrue(cases["wide"]["output_truncated"])
            text = self.markdown(dest)
            self.assertEqual(
                text.count("Вывод сокращён до первых 40 строк и 4000 "
                           "знаков; полностью — в файле "
                           "`tests/unit.xml`."), 2)
            self.assertIn("line 40", text)
            self.assertNotIn("line 41", text)

    def test_appendix_v_output_sanitized(self):
        """CR, U+2028 and U+2029 become line breaks, other control
        characters spaces, tab survives, trailing whitespace is
        stripped and blank edges dropped; the message collapses to
        one line."""
        xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
               '<testsuites>\n<testsuite name="(empty)">\n'
               '<testcase name="ctl" classname="ctl" status="run">'
               '<failure message="a&#x0D;b"/>'
               '<system-out>a&#x7F;b&#x85;c&#x0D;d&#x2028;e\tf  '
               '\n\n\ng&#x2029;h\n\n</system-out>'
               '</testcase>\n'
               '</testsuite>\n</testsuites>\n')
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(td)
            set_junit(out, "test", xml)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            case = [c for c in self.model(dest)["cases"]
                    if c["step"] == "test"][0]
            self.assertEqual(case["message"], "a b")
            self.assertEqual(case["output"],
                             "a b c\nd\ne\tf\n\n\ng\nh")
            self.assertIs(case["output_truncated"], False)

    def test_appendix_v_unparsed_builds(self):
        """When cases were read but a test build's step produced
        none (an ERROR step's JUnit is not read), appendix В names
        the missing builds right after the intro; with no failed
        cases left it still says so in the parsed-protocols
        sentence."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, verdicts={"san": "ERROR"})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn(
                "Для каждого непройденного теста приведены "
                "сообщение и вывод теста из протокола.\n\n"
                "Протоколы тестов не разобраны: сборка с "
                "санитайзерами; см. раздел 10 "
                "«Ограничения и непроверенное».", text)
            self.assertLess(
                text.index("Протоколы тестов не разобраны"),
                text.index("### В.1"))
            self.assertIn("### В.1 `test_b` — Release, не пройден",
                          text)
            self.assertIn("### В.2 `test_c` — Release, ошибка",
                          text)
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, verdicts={"test": "ERROR", "san": "ERROR"})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertIn(
                "Протоколы тестов не разобраны: Release, сборка с "
                "санитайзерами; см. раздел 10 "
                "«Ограничения и непроверенное».", text)
            self.assertIn("В разобранных протоколах непройденных "
                          "тестов нет.", text)
            self.assertNotIn("### В.", text)

    def test_appendix_v_no_cases(self):
        """When no test/cov/san protocol was parsed at all,
        appendix В says there is no case data and claims neither
        'no failed tests' nor a list of missing builds."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.fixture(
                td, verdicts={"test": "ERROR", "cov": "ERROR",
                              "san": "ERROR"})
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            appendix = self.markdown(dest).split(
                "## Приложение В", 1)[1]
            self.assertIn(
                "Нет данных об отдельных тестах (см. раздел 10 "
                "«Ограничения и непроверенное»).", appendix)
            self.assertNotIn("Непройденных тестов нет.", appendix)
            self.assertNotIn("В разобранных протоколах", appendix)
            self.assertNotIn("Протоколы тестов не разобраны",
                             appendix)
            self.assertNotIn("### В.", appendix)

    def test_appendices_empty_states(self):
        """Empty findings lists render 'Находок нет.', an unread
        step's count reads 'нет данных' like section 7, and an
        all-pass run renders the appendix В empty sentence; the old
        protocol index heading is gone."""
        with tempfile.TemporaryDirectory() as td:
            out, vav, run = self.clean_run(
                td, verdicts={"tidy": "ERROR"},
                accepted_metrics={"findings": 0, "new": 0,
                                  "accepted": 0, "known_defects": 0,
                                  "stale": 0})
            for step, metrics in (
                    ("build", {"findings": 0, "warnings": 1,
                               "warnings_outside": 0}),
                    ("cppcheck", {"findings": 0, "files": 4}),
                    ("fuzz", {"findings": 0, "targets": 1,
                              "inputs": 9, "failing_inputs": 1,
                              "sanitizer_reports": 1})):
                write_jsonl(os.path.join(out, FINDINGS_FILES[step]),
                            [])
                refresh_step(out, step)
                set_step_metrics(out, step, metrics)
            dest = os.path.join(td, "dest")
            r = run_report(out, vav, dest)
            self.assertEqual(r.returncode, 0, r.stderr)
            text = self.markdown(dest)
            self.assertEqual(text.count("Находок нет."), 3)
            self.assertIn("Записей: нет данных.", text)
            self.assertIn("### Б.3 Clang-tidy", text)
            self.assertIn("В разобранных протоколах непройденных "
                          "тестов нет.", text)
            self.assertNotIn("Непройденных тестов нет.", text)
            self.assertNotIn("Протоколы тестов не разобраны", text)
            self.assertNotIn("Нет данных об отдельных тестах", text)
            self.assertNotIn("Указатель протоколов", text)


class MdEscapeTest(unittest.TestCase):
    """The single Markdown-escaping filter, unit-level (no deps)."""

    def test_escapes_punctuation_and_html(self):
        out = report.md_escape("a|b *c* _d_ [x](y) `z` <b> ~~/ #h")
        for frag in ("\\|", "\\*", "\\_", "\\[", "\\]", "\\`",
                     "&lt;b&gt;", "\\~"):
            self.assertIn(frag, out)
        self.assertNotIn("[x](y)", out)

    def test_control_chars_and_newlines_collapse(self):
        out = report.md_escape("a\nb\tc\x01d")
        self.assertNotIn("\n", out)
        self.assertNotIn("\t", out)
        self.assertIn("a b c d", out)

    def test_leading_list_and_heading_escaped(self):
        self.assertTrue(report.md_escape("- item").startswith("\\-"))
        self.assertTrue(report.md_escape("# head").startswith("\\#"))
        self.assertIn("1\\.", report.md_escape("1. item"))
        self.assertIn("2\\)", report.md_escape("2) item"))

    def test_backslash_first(self):
        out = report.md_escape("\\`x`")
        self.assertTrue(out.startswith("\\\\"))

    def test_md_code_span(self):
        # a code span shows backslashes literally, so nothing is
        # escaped; the fence outgrows any backtick run inside
        self.assertEqual(report.md_code("statements/safety_review.md"),
                         "`statements/safety_review.md`")
        self.assertEqual(report.md_code("a`b"), "``a`b``")
        self.assertEqual(report.md_code("`a``"), "``` `a`` ```")
        self.assertEqual(report.md_code("a\nb"), "`a b`")

    def test_none_and_numbers(self):
        self.assertEqual(report.md_escape(None), "")
        self.assertEqual(report.md_escape(7), "7")


class SanitizerTest(unittest.TestCase):
    """native_text and the appendix filters, unit-level (no deps)."""

    def test_native_text_normalises(self):
        out = report.native_text(
            "a\r\nb\rc\u2028d\u2029e\x1b[31mf\x7fg\x01h\tend  \n\n")
        self.assertEqual(out, "a\nb\nc\nd\nef g h\tend")

    def test_native_text_edges(self):
        # leading and trailing blank lines drop, interior ones stay,
        # and only trailing whitespace is stripped per line
        self.assertEqual(report.native_text("\n\n\na\n\n\nb\n \n\n"),
                         "a\n\n\nb")
        self.assertEqual(report.native_text("  x  \n  y"),
                         "  x\n  y")
        self.assertEqual(report.native_text(""), "")
        self.assertEqual(report.native_text(None), "")

    def test_native_message_one_line(self):
        self.assertEqual(report.native_message("a\nb\tc"), "a b c")
        self.assertEqual(report.native_message("  x  "), "x")
        self.assertEqual(report.native_message(None), "")

    def test_bounded_output(self):
        out, trunc = report._bounded_output(
            "\n".join("l%d" % i for i in range(41)))
        self.assertTrue(trunc)
        self.assertEqual(len(out.split("\n")), 40)
        out, trunc = report._bounded_output("x" * 4001)
        self.assertTrue(trunc)
        self.assertEqual(len(out), 4000)
        out, trunc = report._bounded_output("x" * 4000)
        self.assertFalse(trunc)
        self.assertEqual(len(out), 4000)
        out, trunc = report._bounded_output("\n".join(["l"] * 40))
        self.assertFalse(trunc)
        self.assertEqual(len(out.split("\n")), 40)

    def test_md_fence(self):
        self.assertEqual(report.md_fence("a\nb"), "```\na\nb\n```")
        self.assertEqual(report.md_fence("a```b"), "````\na```b\n````")
        self.assertEqual(report.md_fence("a````b"),
                         "`````\na````b\n`````")
        self.assertEqual(report.md_fence("a\n\n"), "```\na\n```")
        self.assertEqual(report.md_fence("`x`"), "```\n`x`\n```")

    def test_finding_line(self):
        f = {"file": "src/a.c", "line": 3, "col": 2, "message": "m"}
        self.assertEqual(report.finding_line(f), "src/a.c:3:2: m")
        f["col"] = 0
        self.assertEqual(report.finding_line(f), "src/a.c:3: m")
        f["col"] = 2
        f["message"] = "a\nb\x01c\u2028d"
        self.assertEqual(report.finding_line(f), "src/a.c:3:2: a b c d")

    def test_finding_groups(self):
        findings = [
            {"step": "cppcheck", "rule": "b-rule", "file": "f2",
             "line": 1, "col": 0, "fingerprint": "2" * 32,
             "message": ""},
            {"step": "cppcheck", "rule": "a-rule", "file": "f1",
             "line": 2, "col": 1, "fingerprint": "1" * 32,
             "message": ""},
            {"step": "tidy", "rule": "x-rule", "file": "f",
             "line": 1, "col": 0, "fingerprint": "3" * 32,
             "message": ""}]
        groups = report.finding_groups(findings, "cppcheck")
        self.assertEqual([r for r, _ in groups],
                         ["a-rule", "b-rule"])
        rows = groups[0][1] + groups[1][1]
        self.assertEqual([f["fingerprint"] for f in rows],
                         ["1" * 32, "2" * 32])
        self.assertEqual(report.finding_groups(findings, "fuzz"), [])


if __name__ == "__main__":
    unittest.main()
