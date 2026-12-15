#!/usr/bin/env python3
"""criteria step tests: tools/criteria.py on synthetic inputs, plus
engine-gated runs of the step itself."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import (
    FIXTURE_TREE, FIXTURE_VAV, ROOT, SAMPLE_TOOLS, EngineTestCase,
    bash_major, read_status, san_compilers_on_path, tools_on_path,
    write_file)

CRITERIA_PY = os.path.join(ROOT, "tools", "criteria.py")

# the grounds a coverage criterion requires since the recorded-
# justifications change
GROUNDS = 'date = 2026-12-15\nreason = "test grounds"\n'


def cov_record(metrics, verdict="OK"):
    rec = {"schema": "sw-audit.record/1", "step": "cov",
           "verdict": verdict, "detail": "", "evidence": []}
    if metrics is not None:
        rec["metrics"] = metrics
    return rec


class CriteriaToolTest(unittest.TestCase):
    """tools/criteria.py with synthetic policies and cov records."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.out = os.path.join(self.td.name, "out")
        os.makedirs(self.out, exist_ok=True)
        self.policy = os.path.join(self.td.name, "policy.toml")

    def write_policy(self, text):
        write_file(self.policy, text)
        return self.policy

    def write_cov(self, metrics, verdict="OK"):
        write_file(os.path.join(self.out, "records", "cov.json"),
                   json.dumps(cov_record(metrics, verdict)))

    def run_tool(self, policy=None):
        args = [sys.executable, CRITERIA_PY, "--out", self.out]
        args += ["--policy", policy or self.policy]
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=30)

    def summary(self):
        with open(os.path.join(self.out, "logs",
                               "criteria-summary.txt"),
                  encoding="utf-8") as fh:
            return fh.read()

    def metrics(self):
        return {"lines_covered": 2, "lines_total": 3,
                "branches_covered": 1, "branches_total": 2,
                "functions_covered": 1, "functions_total": 1}

    def test_met_boundary_is_exact(self):
        """2/3 = 66.66 %: criterion 66.66 met, 66.67 not met - the
        comparison is exact, not a float one; 1/1 with 100 met."""
        self.write_cov(self.metrics())
        self.write_policy("[criteria.coverage]\nlines = 66.66\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tcriteria met: 1 of 1")
        self.write_policy("[criteria.coverage]\nlines = 66.67\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "FAIL\tcriteria not met: 1 of 1")
        # an exactly-equal criterion is met (>=)
        self.write_cov({"lines_covered": 1, "lines_total": 1})
        self.write_policy("[criteria.coverage]\nlines = 100\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tcriteria met: 1 of 1")
        self.assertIn("coverage lines: 1/1 (100.00 %), criterion >= "
                      "100 %: met", self.summary())

    def test_displayed_percent_is_truncated(self):
        """2/3 = 66.666... % prints 66.66, never a rounded 66.67."""
        self.write_cov(self.metrics())
        self.write_policy("")
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("coverage lines: 2/3 (66.66 %): "
                      "measurement, no criterion", self.summary())
        self.assertNotIn("66.67", self.summary())

    def test_no_measurement_without_criterion(self):
        """Absent cov record, missing metrics or a missing pair with
        no criterion: 'no measurement, no criterion' lines, verdict
        OK 'no criterion set'."""
        self.write_policy("")
        for setup in ("absent", "no-metrics", "partial"):
            with self.subTest(setup=setup):
                for f in ("records", "logs"):
                    d = os.path.join(self.out, f)
                    if os.path.isdir(d):
                        for fn in os.listdir(d):
                            os.unlink(os.path.join(d, fn))
                if setup == "no-metrics":
                    self.write_cov(None)
                elif setup == "partial":
                    self.write_cov({"lines_covered": 2,
                                    "lines_total": 3})
                r = self.run_tool()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout.splitlines()[0],
                                 "OK\tno criterion set")
                s = self.summary()
                if setup == "absent" or setup == "no-metrics":
                    self.assertEqual(s.count("no measurement, "
                                             "no criterion"), 3)
                else:
                    self.assertIn("coverage lines: 2/3 (66.66 %): "
                                  "measurement, no criterion", s)
                    self.assertEqual(s.count("no measurement, "
                                             "no criterion"), 2)

    def test_cannot_evaluate_needs_criterion(self):
        """No measurement or 0/0 with a criterion set is ERROR
        'cannot evaluate' naming the metrics in fixed order."""
        self.write_cov({"lines_covered": 0, "lines_total": 0,
                        "branches_covered": 1, "branches_total": 2})
        self.write_policy("[criteria.coverage]\n"
                          "lines = 60\nbranches = 70\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        # lines is 0/0 -> cannot evaluate; branches is measured -> met
        self.assertEqual(
            r.stdout.splitlines()[0],
            "ERROR\tcannot evaluate: coverage lines")
        s = self.summary()
        self.assertIn("coverage lines: 0/0, criterion >= 60 %: "
                      "cannot evaluate", s)
        self.assertIn("coverage branches: 1/2 (50.00 %), criterion >= "
                      "70 %: not met", s)
        # functions has no criterion: plain no-measurement line
        self.assertIn("coverage functions: no measurement, no criterion",
                      s)
        # metrics: only the verdict line, no metric lines on ERROR
        self.assertEqual(len(r.stdout.splitlines()), 1)

    def test_no_measurement_with_criterion(self):
        """A criterion over a metric the cov record lacks is
        'no measurement ... cannot evaluate'."""
        self.write_cov({"lines_covered": 2, "lines_total": 3})
        self.write_policy("[criteria.coverage]\nfunctions = 80\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "ERROR\tcannot evaluate: coverage functions")
        self.assertIn("coverage functions: no measurement, criterion >= "
                      "80 %: cannot evaluate", self.summary())

    def test_zero_total_without_criterion(self):
        """0/0 with no criterion is a measurement line, not an error."""
        self.write_cov({"lines_covered": 0, "lines_total": 0,
                        "branches_covered": 1, "branches_total": 2,
                        "functions_covered": 1, "functions_total": 1})
        self.write_policy("")
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tno criterion set")
        self.assertIn("coverage lines: 0/0: measurement, no criterion",
                      self.summary())

    def test_cov_fail_verdict_still_evaluated(self):
        """A cov record with verdict FAIL still carries metrics: the
        criteria step evaluates them."""
        self.write_cov(self.metrics(), verdict="FAIL")
        self.write_policy("[criteria.coverage]\nlines = 60\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tcriteria met: 1 of 1")

    def test_error_cov_record_is_no_measurement(self):
        """An ERROR cov record's metrics are not a measurement - cov
        records totals and then may still ERROR. With a criterion set
        the metric cannot evaluate; without, every line reads 'no
        measurement, no criterion' and the verdict is OK 'no criterion
        set'."""
        self.write_cov(self.metrics(), verdict="ERROR")
        self.write_policy("[criteria.coverage]\nlines = 60\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "ERROR\tcannot evaluate: coverage lines")
        self.assertIn("coverage lines: no measurement, criterion >= "
                      "60 %: cannot evaluate", self.summary())
        self.write_policy("")
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tno criterion set")
        self.assertEqual(self.summary().count("no measurement, "
                                               "no criterion"), 3)

    def test_verdict_details(self):
        self.write_cov(self.metrics())
        self.write_policy("[criteria.coverage]\n"
                          "lines = 60\nbranches = 70\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0],
                         "FAIL\tcriteria not met: 1 of 2")
        self.assertEqual(r.stdout.splitlines()[1:],
                         ["criteria_set\t2", "criteria_met\t1",
                          "criteria_unmet\t1"])
        self.write_policy("[criteria.coverage]\n"
                          "lines = 60\nbranches = 50\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.stdout.splitlines()[0],
                         "OK\tcriteria met: 2 of 2")
        self.assertEqual(r.stdout.splitlines()[1:],
                         ["criteria_set\t2", "criteria_met\t2",
                          "criteria_unmet\t0"])

    def test_summary_byte_exact(self):
        """One full case, byte for byte."""
        self.write_cov(self.metrics())
        self.write_policy("[criteria.coverage]\nlines = 66.66\n" + GROUNDS)
        r = self.run_tool()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            self.summary(),
            "criteria summary\n"
            "coverage lines: 2/3 (66.66 %), criterion >= 66.66 %: met\n"
            "coverage branches: 1/2 (50.00 %): measurement, no criterion\n"
            "coverage functions: 1/1 (100.00 %): measurement, no criterion\n"
            "criteria set: 1, met: 1, not met: 0\n")

    def test_bad_policy_is_exit_2(self):
        self.write_policy("[criteria.coverage]\nlines = 101\n")
        r = self.run_tool()
        self.assertEqual(r.returncode, 2)
        self.assertIn("verifier policy", r.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "logs", "criteria-summary.txt")))

    def test_missing_arguments_is_exit_2(self):
        r = subprocess.run([sys.executable, CRITERIA_PY],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class CriteriaStepTest(EngineTestCase):
    """The criteria step inside the engine: fixture runs and the
    cov-rerun invalidation."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)

    def fixture_all(self, key):
        base = os.path.join(self.td.name, key)
        out = os.path.join(base, "out")
        work = os.path.join(base, "work")
        r = self.run_engine("all", "--tree", FIXTURE_TREE,
                            "--vav", FIXTURE_VAV,
                            "--out", out, "--work", work)
        return r, out, work

    def status_lines(self, out):
        lines = {}
        for ln in read_status(out).splitlines()[1:]:
            parts = ln.split(None, 2)
            if len(parts) >= 2:
                lines[parts[0]] = (parts[1], parts[2] if len(parts) > 2
                                   else "")
        return lines

    def test_fixture_all_no_criterion(self):
        """The fixture policy sets no criteria: the step reports the
        measurements and OK 'no criterion set' with zero metrics."""
        r, out, _work = self.fixture_all("nocrit")
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        verdict, detail = self.status_lines(out)["criteria"]
        self.assertEqual((verdict, detail), ("OK", "no criterion set"))
        with open(os.path.join(out, "records", "criteria.json"),
                  encoding="utf-8") as fh:
            rec = json.load(fh)
        self.assertEqual(rec["verdict"], "OK")
        self.assertEqual(rec["detail"], "no criterion set")
        self.assertEqual(rec["metrics"],
                         {"criteria_set": 0, "criteria_met": 0,
                          "criteria_unmet": 0})
        with open(os.path.join(out, "logs", "criteria-summary.txt"),
                  encoding="utf-8") as fh:
            s = fh.read()
        self.assertTrue(s.startswith("criteria summary\n"))
        self.assertIn("criteria set: 0, met: 0, not met: 0", s)

    def test_cov_rerun_drops_criteria(self):
        """cov feeds criteria: rerunning cov alone drops criteria's
        status row, record and evidence; a following criteria run
        restores them."""
        r, out, work = self.fixture_all("producers")
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        args = ("--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
        r = self.run_engine("cov", *args)
        self.assertIn(r.returncode, (0, 1), r.stderr + read_status(out))
        self.assertNotIn("criteria", self.status_lines(out))
        self.assertFalse(os.path.exists(
            os.path.join(out, "records", "criteria.json")))
        self.assertFalse(os.path.exists(
            os.path.join(out, "logs", "criteria-summary.txt")))
        r = self.run_engine("criteria", *args)
        self.assertEqual(r.returncode, 0,
                         r.stderr + read_status(out))
        self.assertEqual(
            self.status_lines(out).get("criteria"), ("OK", "no criterion set"))


if __name__ == "__main__":
    unittest.main()
