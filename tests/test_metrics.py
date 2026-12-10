"""Step metrics: the record_metrics helper's contract and the metric
records a full engine run leaves behind."""

import json
import os
import re
import subprocess
import tempfile
import unittest

from helpers import (
    FIXTURE_TREE, FIXTURE_VAV, SAMPLE_TOOLS, EngineTestCase, bash_major,
    read_status, san_compilers_on_path, tools_on_path)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMON_SH = os.path.join(REPO, "lib", "common.sh")


def record_metrics(lines):
    """Run lib/common.sh's record_metrics on `lines` in a fresh bash;
    return (rc, RECORD_METRICS elements)."""
    r = subprocess.run(
        ["bash", "-c",
         'source "$1"; RECORD_METRICS=(); record_metrics; rc=$?; '
         'printf "rc=%d\\n" "$rc"; '
         'if [ "${#RECORD_METRICS[@]}" -gt 0 ]; then '
         'printf "<%s>\\n" "${RECORD_METRICS[@]}"; fi',
         "bash", COMMON_SH],
        input=lines, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = r.stdout.splitlines()
    rc = int(out[0][3:])
    return rc, [ln[1:-1] for ln in out[1:]]


class RecordMetricsTest(unittest.TestCase):
    """record_metrics <name><TAB>int> lines -> RECORD_METRICS."""

    def test_valid_lines(self):
        rc, metrics = record_metrics("a\t1\nbb_c22\t0\n")
        self.assertEqual(rc, 0)
        self.assertEqual(metrics, ["a\t1", "bb_c22\t0"])

    def test_empty_lines_skipped(self):
        rc, metrics = record_metrics("\n\na\t1\n\n")
        self.assertEqual(rc, 0)
        self.assertEqual(metrics, ["a\t1"])

    def test_empty_input(self):
        rc, metrics = record_metrics("")
        self.assertEqual(rc, 0)
        self.assertEqual(metrics, [])

    def test_malformed_lines_rejected(self):
        for bad in ("A\t1", "1a\t1", "_a\t1", "a b\t1", "a\t-1",
                    "a\t1.5", "a\tx", "a 1", "a\t", "\ta\t1"):
            with self.subTest(line=bad):
                rc, metrics = record_metrics(bad + "\n")
                self.assertEqual(rc, 1)
                self.assertEqual(metrics, [])

    def test_duplicate_name_rejected(self):
        rc, metrics = record_metrics("a\t1\na\t2\n")
        self.assertEqual(rc, 1)
        self.assertEqual(metrics, [])

    def test_failure_leaves_metrics_untouched(self):
        """A bad line after good ones must not leave a partial set."""
        rc, metrics = record_metrics("a\t1\nBAD!\t2\n")
        self.assertEqual(rc, 1)
        self.assertEqual(metrics, [])


# the metric names each step's record must carry - the stable contract
# of docs/records.md
EXPECTED = {
    "probe": {"detectors", "fired", "off", "silent"},
    "build": {"warnings", "warnings_outside", "findings"},
    "cppcheck": {"findings", "findings_outside", "files"},
    "tidy": {"diagnostics", "units", "findings"},
    "test": {"tests", "failures", "errors", "skipped"},
    "cov": {"tests", "failures", "errors", "skipped",
            "functions_covered", "functions_total",
            "lines_covered", "lines_total",
            "branches_covered", "branches_total"},
    "san": {"tests", "failures", "errors", "skipped",
            "sanitizer_reports"},
    "fuzz": {"targets", "inputs", "failing_inputs",
             "sanitizer_reports", "findings"},
    "symbols": {"executables", "unhardened"},
    "scope": {"unanalysed", "unanalysed_beyond", "uncovered",
              "uncovered_beyond", "untested", "untested_beyond",
              "tree_files"},
    "criteria": {"criteria_set", "criteria_met", "criteria_unmet"},
    "accepted": {"findings", "new", "accepted", "known_defects",
                 "stale"},
}
NO_METRICS = {"versions", "provenance"}


def read_record(out, step):
    path = os.path.join(out, "records", step + ".json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def status_details(out):
    """status.txt -> {step: (verdict, detail)}"""
    lines = {}
    for ln in read_status(out).splitlines()[1:]:
        parts = ln.split(None, 2)
        if len(parts) >= 2:
            lines[parts[0]] = (parts[1], parts[2] if len(parts) > 2
                               else "")
    return lines


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class StepMetricsTest(EngineTestCase):
    """Metric records and status details of a fixture `all` run."""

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
        return r, out

    def test_fixture_all_metrics(self):
        """Every measured step's record carries exactly its metric
        names as non-negative integers; versions and provenance carry
        none."""
        r, out = self.fixture_all("metrics")
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        details = status_details(out)
        for step, names in EXPECTED.items():
            with self.subTest(step=step):
                rec = read_record(out, step)
                metrics = rec.get("metrics")
                self.assertIsNotNone(metrics, step)
                self.assertEqual(set(metrics), names, step)
                for value in metrics.values():
                    self.assertIsInstance(value, int)
                    self.assertGreaterEqual(value, 0)
        for step in NO_METRICS:
            with self.subTest(step=step):
                self.assertNotIn("metrics", read_record(out, step))
        # the status details are built from the same numbers
        probe_v, probe_d = details["probe"]
        self.assertEqual(probe_v, "OK")
        m = re.fullmatch(r"(\d+) detectors fired(, (\d+) off)?",
                         probe_d)
        self.assertIsNotNone(m, probe_d)
        pm = read_record(out, "probe")["metrics"]
        self.assertEqual(int(m.group(1)), pm["fired"])
        self.assertEqual(int(m.group(3) or 0), pm["off"])
        test_v, test_d = details["test"]
        self.assertEqual(test_v, "OK")
        m = re.fullmatch(r"(\d+) tests, (\d+) skipped", test_d)
        self.assertIsNotNone(m, test_d)
        tm = read_record(out, "test")["metrics"]
        self.assertEqual(int(m.group(1)), tm["tests"])
        self.assertEqual(int(m.group(2)), tm["skipped"])
        cov_v, cov_d = details["cov"]
        self.assertEqual(cov_v, "OK")
        m = re.fullmatch(r"lines (\d+)/(\d+), branches (\d+)/(\d+)",
                         cov_d)
        self.assertIsNotNone(m, cov_d)
        cm = read_record(out, "cov")["metrics"]
        self.assertEqual(int(m.group(1)), cm["lines_covered"])
        self.assertEqual(int(m.group(2)), cm["lines_total"])
        self.assertEqual(int(m.group(3)), cm["branches_covered"])
        self.assertEqual(int(m.group(4)), cm["branches_total"])
        san_v, san_d = details["san"]
        self.assertEqual(san_v, "OK")
        m = re.fullmatch(r"(\d+) tests, (\d+) skipped", san_d)
        self.assertIsNotNone(m, san_d)
        sm = read_record(out, "san")["metrics"]
        self.assertEqual(int(m.group(1)), sm["tests"])
        self.assertEqual(int(m.group(2)), sm["skipped"])
        sym_v, sym_d = details["symbols"]
        self.assertEqual(sym_v, "OK")
        m = re.fullmatch(r"(\d+) executables", sym_d)
        self.assertIsNotNone(m, sym_d)
        self.assertEqual(int(m.group(1)),
                         read_record(out, "symbols")["metrics"]
                         ["executables"])
        # the fixture builds clean: no warnings, empty detail
        self.assertEqual(details["build"], ("OK", ""))
        # no tabs or newlines in any detail
        for _step, (_v, d) in details.items():
            self.assertNotIn("\t", d)
            self.assertNotIn("\n", d)

    def test_unmeasured_error_has_no_metrics(self):
        """A step that cannot measure - no release build for cppcheck
        or test - records ERROR with no metrics key."""
        out = os.path.join(self.td.name, "unmeasured", "out")
        work = os.path.join(self.td.name, "unmeasured", "work")
        args = ("--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
        for step in ("cppcheck", "test"):
            with self.subTest(step=step):
                r = self.run_engine(step, *args)
                self.assertEqual(r.returncode, 2,
                                 step + r.stderr + read_status(out))
                rec = read_record(out, step)
                self.assertEqual(rec["verdict"], "ERROR")
                self.assertNotIn("metrics", rec)


class SanReportEntriesTest(unittest.TestCase):
    """lib/common.sh san_report_entries: sanitizer report blocks ->
    '  kind'/'    loc' entries; every LeakSanitizer leak block is an
    entry of its own, deduplicated by kind and location."""

    def entries(self, text, tree="/tree", work="/work"):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "log.txt")
            with open(log, "w") as fh:
                fh.write(text)
            r = subprocess.run(
                ["bash", "-c",
                 'source "$1"; TREE="$2"; WORK="$3"; '
                 'san_report_entries "$4"',
                 "bash", COMMON_SH, tree, work, log],
                capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def test_each_leak_block_is_an_entry(self):
        out = self.entries(
            "==1==ERROR: LeakSanitizer: detected memory leaks\n"
            "\n"
            "Direct leak of 64 byte(s) in 1 object(s) allocated from:\n"
            "    #0 0x1111 in malloc /usr/lib/x.c:1\n"
            "    #1 0x2222 in foo /tree/src/a.c:10:5\n"
            "\n"
            "Indirect leak of 32 byte(s) in 1 object(s) allocated from:\n"
            "    #0 0x1111 in malloc /usr/lib/x.c:1\n"
            "    #1 0x2222 in bar /tree/src/b.c:20:7\n"
            "\n"
            "SUMMARY: LeakSanitizer: detected memory leaks\n")
        self.assertEqual(out, (
            "  LeakSanitizer: detected memory leaks\n"
            "    src/a.c:10\n"
            "  LeakSanitizer: detected memory leaks\n"
            "    src/b.c:20\n"))

    def test_same_location_dedupes(self):
        out = self.entries(
            "==1==ERROR: LeakSanitizer: detected memory leaks\n"
            "\n"
            "Direct leak of 64 byte(s) in 1 object(s) allocated from:\n"
            "    #1 0x2222 in foo /tree/src/a.c:10:5\n"
            "\n"
            "Indirect leak of 32 byte(s) in 1 object(s) allocated from:\n"
            "    #1 0x2222 in foo /tree/src/a.c:10:5\n")
        self.assertEqual(out, (
            "  LeakSanitizer: detected memory leaks\n"
            "    src/a.c:10\n"))


if __name__ == "__main__":
    unittest.main()
