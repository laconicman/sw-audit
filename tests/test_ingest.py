#!/usr/bin/env python3
"""Tests for 'sw-audit ingest' and tools/ingest.py."""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from helpers import (
    ENGINE, HERE, ROOT, EngineTestCase, bash_major, snapshot, write_file)

FIXTURE_INGEST = os.path.join(HERE, "fixtures", "ingest")
INGEST_TREE = os.path.join(FIXTURE_INGEST, "tree")
INGEST_VAV = os.path.join(FIXTURE_INGEST, "vav")
INGEST_FROM = os.path.join(FIXTURE_INGEST, "from")

INGEST_TOOL = os.path.join(ROOT, "tools", "ingest.py")
RECORD_TOOL = os.path.join(ROOT, "tools", "record.py")


def run_ingest_tool(*args):
    return subprocess.run(["python3", INGEST_TOOL, *args],
                          capture_output=True, text=True, timeout=30)


def write_bytes(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def slurp(path, binary=False):
    with open(path, "rb" if binary else "r",
              encoding=None if binary else "utf-8") as fh:
        return fh.read()


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class IngestToolTest(unittest.TestCase):
    """tools/ingest.py: verdict line + metric lines on stdout, a
    deterministic summary file."""

    def run_diag(self, text, td, name="report.txt"):
        path = os.path.join(td, name)
        write_file(path, text)
        summary = os.path.join(td, "summary.txt")
        r = run_ingest_tool("diagnostics-text", path,
                            "--summary", summary)
        return r, summary

    def test_located_and_unlocated_counted(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                "src/a.c:1:2: warning: one [id-a]\n"
                "src/b.c:3: warning: two\n"
                "warning: stray [id-b]\n"
                "error: bad [id-c]\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "FINDINGS\t4 findings (2 without a location)")
            self.assertEqual(
                r.stdout.splitlines()[1:],
                ["findings_located\t2", "findings_unlocated\t2",
                 "incomplete\t0", "unparsed\t0"])
            text = slurp(summary)
            self.assertIn("findings_located: 2", text)
            self.assertIn("findings_unlocated: 2", text)
            self.assertIn("src/a.c:1:2: warning: one [id-a]", text)
            self.assertIn("src/b.c:3: warning: two", text)
            self.assertIn("1 x error: bad [id-c]", text)
            self.assertIn("1 x warning: stray [id-b]", text)

    def test_context_lines_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                "Checking 1 file ...\n"
                "note: a note is context\n"
                "src/a.c:4:5: note: still context\n"
                "random noise\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tno diagnostics")
            self.assertEqual(
                r.stdout.splitlines()[1:],
                ["findings_located\t0", "findings_unlocated\t0",
                 "incomplete\t0", "unparsed\t0"])
            self.assertIn("active checkers: not reported",
                          slurp(summary))

    def test_ansi_stripped(self):
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "\x1b[01m\x1b[Ksrc/a.c:1:1: warning: hi [w]\x1b[m\n",
                td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "FINDINGS\t1 findings (0 without a "
                             "location)")

    def test_empty_report_ok_zeros(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag("", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tno diagnostics")
            text = slurp(summary)
            self.assertIn("findings_located: 0", text)
            self.assertIn("findings without a location:\n  none", text)

    def test_incomplete_ids_error(self):
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "src/a.c:1:1: error: syntax error [syntaxError]\n"
                "src/a.c:2:1: warning: fine [someCheck]\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\tanalysis incomplete: syntaxError "
                "(1 diagnostics)")
            self.assertEqual(r.stdout.splitlines()[3], "incomplete\t1")

    def test_fatal_error_located_and_unlocated(self):
        """fatal error is a finding AND incomplete, located or not;
        an id-less one is named fatal-error in the detail."""
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                "app.c:1:10: fatal error: missing.h: No such file "
                "or directory\n"
                "compilation terminated.\n"
                "fatal error: 'other.h' file not found\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\tanalysis incomplete: fatal-error "
                "(2 diagnostics)")
            self.assertEqual(
                r.stdout.splitlines()[1:],
                ["findings_located\t1", "findings_unlocated\t1",
                 "incomplete\t2", "unparsed\t0"])
            text = slurp(summary)
            self.assertIn("app.c:1:10: fatal error: missing.h: No "
                          "such file or directory", text)
            self.assertIn("1 x fatal error: 'other.h' file not "
                          "found", text)
        with tempfile.TemporaryDirectory() as td:
            # a fatal error carrying an id names that id instead
            r, _ = self.run_diag(
                "fatal error: stopped [fatalId]\n", td)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\tanalysis incomplete: fatalId "
                "(1 diagnostics)")

    def test_drive_letter_paths_located(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                "C:\\src\\app.c:9:2: warning: win [winId]\n"
                "C:/src/app.c:9: warning: fwd\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "FINDINGS\t2 findings (0 without a location)")
            self.assertEqual(r.stdout.splitlines()[1],
                             "findings_located\t2")
            text = slurp(summary)
            self.assertIn("C:\\src\\app.c:9:2: warning: win "
                          "[winId]", text)
            self.assertIn("C:/src/app.c:9: warning: fwd", text)

    def test_unlocated_all_severities(self):
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "information: meta [i1]\n"
                "style: s [i2]\n"
                "performance: p [i3]\n"
                "portability: q [i4]\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "FINDINGS\t4 findings (4 without a location)")
            self.assertEqual(r.stdout.splitlines()[2],
                             "findings_unlocated\t4")
        with tempfile.TemporaryDirectory() as td:
            # the [id] stays required for non-fatal severities; a
            # warning without one falls to the unparsed safety net
            r, _ = self.run_diag("warning: no id here\n", td)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\t1 diagnostic-like lines not understood")

    def test_checkers_report_is_metadata(self):
        line = ("nofile:0:0: information: Active checkers: 5/975 "
                "[checkersReport]\n")
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(line, td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tno diagnostics")
            self.assertEqual(
                r.stdout.splitlines()[1:],
                ["findings_located\t0", "findings_unlocated\t0",
                 "incomplete\t0", "unparsed\t0"])
            self.assertIn("active checkers: 5/975",
                          slurp(summary))
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                line + "a.c:1:1: warning: x [w]\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "FINDINGS\t1 findings (0 without a location)")
            text = slurp(summary)
            self.assertIn("active checkers: 5/975", text)
            self.assertIn("a.c:1:1: warning: x [w]", text)

    def test_unparsed_diagnostic_like_lines(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_diag(
                "error: too many errors emitted, stopping now\n"
                "a.c:1:1: strange error: boom\n"
                # ordinary noise must NOT be counted
                "2061 warnings generated.\n"
                "Suppressed 1201 warnings (1201 in non-user "
                "code).\n"
                "findings: 1\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\t2 diagnostic-like lines not understood")
            self.assertEqual(r.stdout.splitlines()[4],
                             "unparsed\t2")
            text = slurp(summary)
            self.assertIn("diagnostic-like lines not "
                          "understood:\n"
                          "  error: too many errors emitted, "
                          "stopping now\n"
                          "  a.c:1:1: strange error: boom\n",
                          text)
            self.assertNotIn("2061 warnings generated.",
                             text.split(
                                 "diagnostic-like lines not "
                                 "understood:")[1])

    def test_quoted_severity_in_context_is_not_unparsed(self):
        """A note header or an indented source excerpt that merely
        quotes 'warning:' or 'error:' is context, not a diagnostic."""
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "a.c:3:9: note: '#pragma message: API warning: "
                "legacy mode enabled'\n"
                "a.c:3: note: API error: old\n"
                "    3 | #pragma message(\"API warning: legacy "
                "mode enabled\")\n"
                "      |         ^~~~~~~\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tno diagnostics")
            self.assertEqual(r.stdout.splitlines()[4],
                             "unparsed\t0")
        with tempfile.TemporaryDirectory() as td:
            # an unsupported header with a tool prefix still counts
            r, _ = self.run_diag(
                "cc1: fatal error: cannot open x\n"
                "cppcheck: error: could not find file\n"
                # the message quotes 'note:'; the header is an error
                "cc1: fatal error: note: No such file or "
                "directory\n", td)
            self.assertEqual(r.stdout.splitlines()[4],
                             "unparsed\t3")

    def test_unparsed_after_incomplete(self):
        """Both errors at once: the detail names the incomplete
        analysis first, then the unparsed count."""
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "src/a.c:1:1: error: syntax error [syntaxError]\n"
                "error: too many errors emitted, stopping now\n",
                td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\tanalysis incomplete: syntaxError "
                "(1 diagnostics); 1 diagnostic-like lines not "
                "understood")
            self.assertEqual(r.stdout.splitlines()[3],
                             "incomplete\t1")
            self.assertEqual(r.stdout.splitlines()[4],
                             "unparsed\t1")

    def test_unlocated_incomplete_counted(self):
        with tempfile.TemporaryDirectory() as td:
            r, _ = self.run_diag(
                "error: cannot parse [internalError]\n", td)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "ERROR\tanalysis incomplete: internalError "
                "(1 diagnostics)")
            self.assertEqual(r.stdout.splitlines()[1],
                             "findings_located\t0")
            self.assertEqual(r.stdout.splitlines()[2],
                             "findings_unlocated\t1")

    def test_unreadable_report_fails(self):
        r = run_ingest_tool("diagnostics-text",
                            "/nonexistent/report.txt",
                            "--summary", "/tmp/x-summary.txt")
        self.assertEqual(r.returncode, 1)

    def test_junit_ok(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite name="u" tests="3" failures="0" errors="0" skipped="1">
  <testcase name="a" time="0.1"/>
  <testcase name="b" time="0.1"><skipped/></testcase>
  <testcase name="c" time="0.1"/>
</testsuite>
""")
            summary = os.path.join(td, "summary.txt")
            r = run_ingest_tool("junit", xml, "--summary", summary)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\t3 tests, 1 skipped")
            self.assertEqual(
                r.stdout.splitlines()[1:],
                ["tests\t3", "failures\t0", "errors\t0", "skipped\t1"])
            self.assertEqual(
                slurp(summary),
                "tests 3, failures 0, errors 0, skipped 1\n"
                "a passed\nb skipped\nc passed\n")

    def test_junit_failures(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite name="u">
  <testcase name="a"><failure/></testcase>
  <testcase name="b"><error/></testcase>
  <testcase name="c"/>
</testsuite>
""")
            r = run_ingest_tool("junit", xml,
                                "--summary",
                                os.path.join(td, "s.txt"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "FAIL\t1 failures, 1 errors of 3 tests")

    def test_junit_notrun_counts_skipped(self):
        """GoogleTest's disabled-test shape (status="notrun",
        result="suppressed") is skipped, not passed."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite name="u" tests="2" failures="0" errors="0" skipped="1">
  <testcase name="on" time="0.1"/>
  <testcase name="off" time="0" status="notrun"
            result="suppressed"/>
</testsuite>
""")
            r = run_ingest_tool("junit", xml,
                                "--summary",
                                os.path.join(td, "s.txt"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\t2 tests, 1 skipped")
            self.assertEqual(r.stdout.splitlines()[4],
                             "skipped\t1")
            self.assertIn("off skipped",
                          slurp(os.path.join(td, "s.txt")))

    def test_junit_zero_tests(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, '<testsuite name="u"></testsuite>\n')
            r = run_ingest_tool("junit", xml,
                                "--summary",
                                os.path.join(td, "s.txt"))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "ERROR\tno tests in the report")

    def test_junit_malformed(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, "<testsuite>")
            r = run_ingest_tool("junit", xml,
                                "--summary",
                                os.path.join(td, "s.txt"))
            self.assertNotEqual(r.returncode, 0)

    def test_unknown_format(self):
        r = run_ingest_tool("xml", "x", "--summary", "y")
        self.assertEqual(r.returncode, 2)

    def test_summary_deterministic(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "r.txt")
            write_file(path, "b.c:2:1: warning: z [i]\n"
                            "a.c:1:1: warning: a\n")
            sums = []
            for i in range(2):
                s = os.path.join(td, f"s{i}.txt")
                r = run_ingest_tool("diagnostics-text", path,
                                    "--summary", s)
                self.assertEqual(r.returncode, 0, r.stderr)
                sums.append(slurp(s, binary=True))
            self.assertEqual(sums[0], sums[1])


class CoverageToolTest(unittest.TestCase):
    """tools/ingest.py cobertura and llvm-cov-text: the coverage
    totals become the same metric pairs the cov step records."""

    def run_cov(self, fmt, text, td, name="report"):
        path = os.path.join(td, name)
        write_file(path, text)
        summary = os.path.join(td, "summary.txt")
        r = run_ingest_tool(fmt, path, "--summary", summary)
        return r, summary

    COBERTURA = """<?xml version="1.0" ?>
<coverage lines-covered="56" lines-valid="59"
          branches-covered="10" branches-valid="12">
  <packages><package name="p"><classes>
    <class name="a" filename="a.c"/>
  </classes></package></packages>
</coverage>
"""

    LLVM = """Filename                      Regions    Missed Regions     Cover    Functions  Missed Functions  Executed    Lines      Missed Lines     Cover    Branches   Missed Branches   Cover
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
/src/a.cpp                       100                10    90.00%          22                 2    90.91%          59                 3    94.92%          12                 2    83.33%
--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
TOTAL                           100                10    90.00%          22                 2    90.91%          59                 3    94.92%          12                 2    83.33%
"""

    def test_cobertura_ok_with_branches(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_cov("cobertura", self.COBERTURA,
                                      td, "cov.xml")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines(),
                ["OK\tlines 56/59, branches 10/12",
                 "lines_covered\t56", "lines_total\t59",
                 "branches_covered\t10", "branches_total\t12"])
            self.assertEqual(
                slurp(summary),
                "cobertura\n"
                "lines: 56/59 (94.91 %)\n"
                "branches: 10/12 (83.33 %)\n")

    def test_cobertura_ok_without_branches(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_cov(
                "cobertura",
                '<coverage lines-covered="7" lines-valid="10">'
                "</coverage>\n", td, "cov.xml")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(),
                             ["OK\tlines 7/10",
                              "lines_covered\t7", "lines_total\t10"])
            self.assertEqual(
                slurp(summary),
                "cobertura\nlines: 7/10 (70.00 %)\n")

    def test_cobertura_doctype_external_only(self):
        """A DOCTYPE with an external identifier is accepted and
        never fetched; an internal subset or entity declaration is
        rejected."""
        decl = '<?xml version="1.0" ?>\n'
        with tempfile.TemporaryDirectory() as td:
            doc = self.COBERTURA.replace(
                decl, decl + '<!DOCTYPE coverage SYSTEM '
                '"http://example.invalid/coverage.dtd">\n', 1)
            r, _ = self.run_cov("cobertura", doc, td, "cov.xml")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tlines 56/59, branches 10/12")
            for bad in (
                    '<!DOCTYPE coverage [ <!ENTITY x "y"> ]>\n',
                    '<!DOCTYPE coverage SYSTEM "x" '
                    '[ <!ENTITY x "y"> ]>\n',
                    # a quoted ">" must not hide the subset
                    '<!DOCTYPE coverage SYSTEM "a>b" '
                    '[ <!ENTITY x "y"> ]>\n'):
                with self.subTest(bad=bad):
                    doc = self.COBERTURA.replace(
                        decl, decl + bad, 1)
                    r, _ = self.run_cov("cobertura", doc, td,
                                        "cov.xml")
                    self.assertEqual(r.returncode, 1)
                    self.assertIn("DOCTYPE", r.stderr)

    def test_cobertura_rejections(self):
        cases = {
            "wrong root":
                '<coveragex lines-covered="1" lines-valid="2"/>',
            "not xml": "<coverage",
            "missing lines-covered":
                '<coverage lines-valid="10"></coverage>',
            "missing lines-valid":
                '<coverage lines-covered="5"></coverage>',
            "non-integer":
                '<coverage lines-covered="x" lines-valid="10"/>',
            "negative":
                '<coverage lines-covered="-1" lines-valid="10"/>',
            "covered over valid":
                '<coverage lines-covered="11" lines-valid="10"/>',
            "one branch attr":
                '<coverage lines-covered="5" lines-valid="10" '
                'branches-covered="3"/>',
            "branches covered over valid":
                '<coverage lines-covered="5" lines-valid="10" '
                'branches-covered="12" branches-valid="10"/>',
        }
        with tempfile.TemporaryDirectory() as td:
            for name, text in cases.items():
                with self.subTest(case=name):
                    r, _ = self.run_cov("cobertura", text, td,
                                        "cov.xml")
                    self.assertEqual(r.returncode, 1, r.stderr)

    def test_cobertura_zero_lines_is_error(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_cov(
                "cobertura",
                '<coverage lines-covered="0" lines-valid="0"/>\n',
                td, "cov.xml")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(),
                             ["ERROR\tno lines in the report",
                              "lines_covered\t0", "lines_total\t0"])
            self.assertEqual(slurp(summary),
                             "cobertura\nlines: 0/0\n")

    def test_llvm_cov_text_ok(self):
        with tempfile.TemporaryDirectory() as td:
            r, summary = self.run_cov("llvm-cov-text", self.LLVM,
                                      td, "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines(),
                ["OK\tlines 56/59, branches 10/12, functions 20/22",
                 "lines_covered\t56", "lines_total\t59",
                 "branches_covered\t10", "branches_total\t12",
                 "functions_covered\t20", "functions_total\t22",
                 "warnings\t0"])
            self.assertEqual(
                slurp(summary),
                "llvm-cov-text\n"
                "lines: 56/59 (94.91 %)\n"
                "branches: 10/12 (83.33 %)\n"
                "functions: 20/22 (90.90 %)\n")

    def test_llvm_cov_text_without_branches(self):
        """Older llvm-cov has no Branches group; absent pairs are
        simply not reported."""
        with tempfile.TemporaryDirectory() as td:
            text = (
                "Filename                      Regions    Missed "
                "Regions     Cover    Functions  Missed Functions  "
                "Executed    Lines      Missed Lines     Cover\n"
                "------------------------------------------------------------------"
                "--------------------------------------------------------------------------------------------------------------------\n"
                "/src/a.cpp                       100                10"
                "    90.00%          22                 2    90.91%"
                "          48                 3    93.75%\n"
                "------------------------------------------------------------------"
                "--------------------------------------------------------------------------------------------------------------------\n"
                "TOTAL                           100                10"
                "    90.00%          22                 2    90.91%"
                "          48                 3    93.75%\n")
            r, summary = self.run_cov("llvm-cov-text", text, td,
                                      "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines(),
                             ["OK\tlines 45/48, functions 20/22",
                              "lines_covered\t45", "lines_total\t48",
                              "functions_covered\t20",
                              "functions_total\t22", "warnings\t0"])
            self.assertNotIn("branches", slurp(summary))

    def test_llvm_cov_text_warnings_and_ansi(self):
        with tempfile.TemporaryDirectory() as td:
            text = ("\x1b[1mwarning: first problem\x1b[0m\n"
                    "warning: second problem\n"
                    "not a warning line\n" + self.LLVM)
            r, summary = self.run_cov("llvm-cov-text", text, td,
                                      "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("warnings\t2", r.stdout.splitlines())
            self.assertTrue(
                slurp(summary).endswith(
                    "warning: first problem\n"
                    "warning: second problem\n"))
            self.assertNotIn("\x1b", slurp(summary))

    def test_llvm_cov_text_dash_percent(self):
        """Percent cells are ignored: a '-' there (normal at a
        zero total) changes nothing."""
        with tempfile.TemporaryDirectory() as td:
            text = self.LLVM.replace("83.33%", "-")
            r, _ = self.run_cov("llvm-cov-text", text, td, "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("branches_covered\t10",
                          r.stdout.splitlines())
            self.assertIn("branches_total\t12",
                          r.stdout.splitlines())

    def test_llvm_cov_text_rejections(self):
        no_total = self.LLVM.replace(
            "TOTAL                           100", "XOTAL          100")
        bad_cols = self.LLVM.replace(
            "TOTAL                           100                10",
            "TOTAL                10")
        # the divider before the TOTAL row, the table's second one
        llvm_lines = self.LLVM.splitlines()
        div_idx = [i for i, ln in enumerate(llvm_lines)
                   if set(ln.strip()) == {"-"}]
        no_second_divider = "\n".join(
            ln for i, ln in enumerate(llvm_lines)
            if i != div_idx[-1]) + "\n"
        # the table ends at its closing divider: no row follows it
        no_row_after = "\n".join(llvm_lines[:div_idx[-1] + 1]) + "\n"
        no_lines = (
            "Filename                      Regions    Missed "
            "Regions     Cover    Functions  Missed Functions  "
            "Executed    Branches   Missed Branches   Cover\n"
            "------------------------------------------------------------------"
            "--------------------------------------------------------------------------------------------------------------------\n"
            "/src/a.cpp                       100                10"
            "    90.00%          22                 2    90.91%"
            "          12                 2    83.33%\n"
            "------------------------------------------------------------------"
            "--------------------------------------------------------------------------------------------------------------------\n"
            "TOTAL                           100                10"
            "    90.00%          22                 2    90.91%"
            "          12                 2    83.33%\n")
        missed_over = self.LLVM.replace(
            "          59                 3", "          59                60")
        cases = {
            "no header": "just text\nTOTAL 1 2 3\n",
            "header without divider":
                self.LLVM.splitlines()[0] + "\n" +
                self.LLVM.splitlines()[2] + "\n",
            "missing TOTAL": no_total,
            "TOTAL column mismatch": bad_cols,
            "no second divider": no_second_divider,
            "no row after closing divider": no_row_after,
            "no Lines group": no_lines,
            "missed over total": missed_over,
            "empty": "",
        }
        with tempfile.TemporaryDirectory() as td:
            for name, text in cases.items():
                with self.subTest(case=name):
                    r, _ = self.run_cov("llvm-cov-text", text, td,
                                        "cov.txt")
                    self.assertEqual(r.returncode, 1,
                                     f"{name}: {r.stdout} {r.stderr}")

    def test_llvm_cov_text_source_names_are_not_structure(self):
        """A source file named Filename.cpp or TOTAL is a table row,
        not the header or the aggregate row: those are located by
        the dividers."""
        with tempfile.TemporaryDirectory() as td:
            text = (
                "Filename    Lines    Missed Lines    Cover\n"
                "--------------------------------------------\n"
                "Filename.cpp   48    3    93.75%\n"
                "TOTAL           48    3    93.75%\n"
                "TOTAL  x        99    9    90.00%\n"
                "--------------------------------------------\n"
                "TOTAL           48    3    93.75%\n")
            r, _ = self.run_cov("llvm-cov-text", text, td, "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tlines 45/48")
            self.assertIn("lines_covered\t45", r.stdout.splitlines())
            self.assertIn("lines_total\t48", r.stdout.splitlines())

    def test_llvm_cov_text_trailing_text_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            text = self.LLVM + "\nCoverage: 94.92%\n\n"
            r, _ = self.run_cov("llvm-cov-text", text, td, "cov.txt")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.splitlines()[0],
                             "OK\tlines 56/59, branches 10/12, "
                             "functions 20/22")

    def test_llvm_cov_text_footer_after_total_ignored(self):
        """A footer with its own dashed line, even one followed by a
        TOTAL-like row, is not part of the table."""
        with tempfile.TemporaryDirectory() as td:
            for footer in (
                    "-----\nCoverage report complete\n",
                    "-----\nTOTAL    20    2    90.00%\n"):
                with self.subTest(footer=footer):
                    r, _ = self.run_cov("llvm-cov-text",
                                        self.LLVM + footer, td,
                                        "cov.txt")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(
                        r.stdout.splitlines()[0],
                        "OK\tlines 56/59, branches 10/12, "
                        "functions 20/22")

    def test_llvm_cov_text_optional_groups(self):
        """--show-instantiation-summary and --show-mcdc-summary add
        column groups that are aligned but never recorded."""
        inst = (
            "    Instantiations  Missed Insts.  Executed")
        mcdc = ("    MC/DC Conditions  Missed Conditions  Cover")
        cells_i = "          100                20    80.00%"
        cells_m = "          200                40    80.00%"

        def table(extra_head, extra_cells):
            head = self.LLVM.splitlines()[0] + extra_head + "\n"
            body = []
            for ln in self.LLVM.splitlines()[1:]:
                if set(ln.strip()) == {"-"}:
                    body.append(ln + "\n")
                elif ln.startswith(("/src", "TOTAL")):
                    body.append(ln + extra_cells + "\n")
                else:
                    body.append(ln + "\n")
            return head + "".join(body)

        with tempfile.TemporaryDirectory() as td:
            for name, extra_head, extra_cells in (
                    ("instantiations", inst, cells_i),
                    ("mcdc", mcdc, cells_m),
                    ("both", inst + mcdc, cells_i + cells_m)):
                with self.subTest(groups=name):
                    r, _ = self.run_cov(
                        "llvm-cov-text",
                        table(extra_head, extra_cells), td,
                        "cov.txt")
                    self.assertEqual(r.returncode, 0, r.stderr)
                    out = r.stdout.splitlines()
                    self.assertEqual(
                        out,
                        ["OK\tlines 56/59, branches 10/12, "
                         "functions 20/22",
                         "lines_covered\t56", "lines_total\t59",
                         "branches_covered\t10", "branches_total\t12",
                         "functions_covered\t20", "functions_total\t22",
                         "warnings\t0"])


class CompareCoverageToolTest(unittest.TestCase):
    """tools/ingest.py compare-coverage: own metrics on stdin, the
    named check's record as the argument."""

    def run_cmp(self, own_lines, record):
        with tempfile.TemporaryDirectory() as td:
            if record is not None:
                path = os.path.join(td, "other.json")
                write_file(path, record)
            else:
                path = os.path.join(td, "missing.json")
            return subprocess.run(
                ["python3", INGEST_TOOL, "compare-coverage", path],
                input=own_lines, capture_output=True, text=True,
                timeout=30)

    OWN = ("lines_covered\t56\nlines_total\t59\n"
           "branches_covered\t10\nbranches_total\t12\n"
           "warnings\t0\n")

    def test_same(self):
        rec = json.dumps({"metrics": {
            "lines_covered": 56, "lines_total": 59,
            "branches_covered": 10, "branches_total": 12}})
        r = self.run_cmp(self.OWN, rec)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "RESULT\tsame\n")

    def test_differs_lists_every_pair_in_order(self):
        rec = json.dumps({"metrics": {
            "lines_covered": 45, "lines_total": 48,
            "branches_covered": 9, "branches_total": 12,
            "functions_covered": 3, "functions_total": 4}})
        own = self.OWN + "functions_covered\t3\nfunctions_total\t4\n"
        r = self.run_cmp(own, rec)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "RESULT\tdiffers\n"
            "TEXT\tlines 56/59 vs 45/48, branches 10/12 vs 9/12\n")

    def test_pairs_not_in_common_are_ignored(self):
        """warnings and any non-coverage metric never compare."""
        rec = json.dumps({"metrics": {
            "lines_covered": 56, "lines_total": 59,
            "warnings": 7, "tests": 3}})
        r = self.run_cmp(self.OWN, rec)
        self.assertEqual(r.stdout, "RESULT\tsame\n")

    def test_cannot_without_metrics(self):
        for rec in (None, "{}", '{"metrics": {}}',
                    '{"metrics": {"lines_covered": "x"}}',
                    "not json"):
            with self.subTest(rec=rec):
                r = self.run_cmp(self.OWN, rec)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, "RESULT\tcannot\n")

    def test_nothing_in_common(self):
        rec = json.dumps({"metrics": {"tests": 3, "failures": 0}})
        r = self.run_cmp(self.OWN, rec)
        self.assertEqual(r.stdout, "RESULT\tnothing\n")

    def test_bad_stdin_fails(self):
        r = self.run_cmp("lines_covered\n", "{}")
        self.assertEqual(r.returncode, 2)
        r = self.run_cmp("lines_covered\tabc\n", "{}")
        self.assertEqual(r.returncode, 2)

    def test_usage_error(self):
        r = subprocess.run(
            ["python3", INGEST_TOOL, "compare-coverage"],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)


class ToolsTsvToolTest(unittest.TestCase):
    """tools/ingest.py tools-tsv: the declared tool identity file -
    one name<TAB>path<TAB>version line per tool."""

    def run_tsv(self, path):
        return run_ingest_tool("tools-tsv", path)

    def write_tsv(self, td, data, name="tools.tsv"):
        path = os.path.join(td, name)
        if isinstance(data, str):
            data = data.encode("utf-8")
        write_bytes(path, data)
        return path

    def test_valid_lines_printed_back(self):
        with tempfile.TemporaryDirectory() as td:
            lines = ("gcc\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0) 15.2.0\n"
                     "cppcheck\t-\tCppcheck 2.19.0\n"
                     "image-tool\tdocker.io/library/img:1\tv2")
            for content in (lines + "\n", lines):
                with self.subTest(final_newline=content.endswith("\n")):
                    path = self.write_tsv(td, content)
                    r = self.run_tsv(path)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertEqual(r.stdout, lines + "\n")

    def test_rejections(self):
        cases = {
            "missing": None,
            "empty": b"",
            "only-newline": b"\n",
            "bad-utf8": b"gcc\t/usr/bin/gcc\tgcc \xff\n",
            "crlf": b"gcc\t/usr/bin/gcc\tv\r\n",
            "cr": b"gcc\t/usr/bin/gcc\tv\r",
            "empty-line": b"gcc\t/usr/bin/gcc\tv\n\n",
            "middle-empty": b"a\t-\t1\n\nb\t-\t2\n",
            "two-fields": b"gcc\t/usr/bin/gcc\n",
            "four-fields": b"gcc\t/usr/bin/gcc\tv\textra\n",
            "empty-name": b"\t/usr/bin/gcc\tv\n",
            "empty-path": b"gcc\t\tv\n",
            "empty-version": b"gcc\t/usr/bin/gcc\t\n",
            "bad-name": b"-gcc\t/usr/bin/gcc\tv\n",
            "underscore-name": b"_gcc\t/usr/bin/gcc\tv\n",
            "space-name": b"g cc\t/usr/bin/gcc\tv\n",
            "control-char": b"gcc\t/usr/bin/gcc\tv\x01\n",
            "duplicate": b"gcc\t-a\t1\ngcc\t-b\t2\n",
            "comment": b"# gcc\t/usr/bin/gcc\tv\n",
        }
        with tempfile.TemporaryDirectory() as td:
            for name, data in cases.items():
                with self.subTest(case=name):
                    path = (os.path.join(td, "absent.tsv")
                            if data is None
                            else self.write_tsv(td, data,
                                                name + ".tsv"))
                    r = self.run_tsv(path)
                    self.assertEqual(r.returncode, 1,
                                     (name, r.returncode, r.stdout))
                    self.assertTrue(r.stderr.strip(), name)
                    self.assertEqual(r.stdout, "")

    def test_oversize_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            line = b"t\t-\t1\n"
            path = self.write_tsv(
                td, line * (64 * 1024 // len(line) + 1), "big.tsv")
            self.assertGreater(os.path.getsize(path), 64 * 1024)
            r = self.run_tsv(path)
            self.assertEqual(r.returncode, 1)
            self.assertIn("64 KiB", r.stderr)

    def test_usage_errors(self):
        self.assertEqual(run_ingest_tool("tools-tsv").returncode, 2)
        with tempfile.TemporaryDirectory() as td:
            path = self.write_tsv(td, "a\t-\t1\n")
            self.assertEqual(
                run_ingest_tool("tools-tsv", path, "extra")
                .returncode, 2)
        # tools-tsv is not a report format
        r = run_ingest_tool("tools-tsv", "/dev/null",
                            "--summary", "/tmp/x")
        self.assertEqual(r.returncode, 2)


class IngestRecordToolTest(unittest.TestCase):
    """tools/record.py: --metric and the run's from_sha256 input."""

    def run_record(self, out, *args):
        return subprocess.run(
            ["python3", RECORD_TOOL, *args, "--out", out],
            capture_output=True, text=True, timeout=30)

    def test_metric_written(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(out)
            r = subprocess.run(
                ["python3", RECORD_TOOL, "step", "--out", out,
                 "--step", "static-a", "--verdict", "FINDINGS",
                 "--detail", "d",
                 "--metric", "findings_located", "3",
                 "--metric", "incomplete", "0"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            rec = load_json(os.path.join(
                out, "records", "static-a.json"))
            self.assertEqual(
                rec["metrics"],
                {"findings_located": 3, "incomplete": 0})

    def test_metric_absent_without_flag(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(out)
            r = subprocess.run(
                ["python3", RECORD_TOOL, "step", "--out", out,
                 "--step", "s", "--verdict", "OK", "--detail", ""],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            rec = load_json(os.path.join(out, "records",
                                           "s.json"))
            self.assertNotIn("metrics", rec)

    def test_metric_bad_name_or_value(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(out)
            for name, value in (("Bad", "1"), ("a b", "1"),
                                ("ok_name", "-1"), ("ok_name", "1.5"),
                                ("ok_name", "x")):
                with self.subTest(name=name, value=value):
                    r = subprocess.run(
                        ["python3", RECORD_TOOL, "step", "--out", out,
                         "--step", "s", "--verdict", "OK",
                         "--detail", "",
                         "--metric", name, value],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(r.returncode, 2,
                                     (name, value, r.stderr))

    def test_run_from_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(os.path.join(out, "records"))
            write_file(os.path.join(out, "inputs"),
                       "tree sha256 %s\nvav sha256 %s\n"
                       "from sha256 %s\n"
                       % ("a" * 64, "b" * 64, "c" * 64))
            write_file(os.path.join(out, "run-id"), "r-1\n")
            r = subprocess.run(
                ["python3", RECORD_TOOL, "run", "--out", out,
                 "--engine", "test", "--steps", "s"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            run = load_json(os.path.join(out, "run.json"))
            self.assertEqual(run["inputs"]["from_sha256"], "c" * 64)


@unittest.skipUnless(bash_major() >= 4, "engine needs bash >= 4")
class IngestEngineTest(EngineTestCase):
    """The ingest command end to end on the fixture."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = self.td.name

    def ingest_args(self, out, frm=INGEST_FROM, vav=INGEST_VAV):
        return ("ingest", "--tree", INGEST_TREE, "--vav", vav,
                "--from", frm, "--out", out)

    def run_ingest(self, out, **kw):
        return self.run_engine(*self.ingest_args(out, **kw))

    def read_record(self, out, step):
        with open(os.path.join(out, "records", f"{step}.json"),
                  encoding="utf-8") as fh:
            return json.load(fh)

    def test_fixture_run(self):
        out = os.path.join(self.dir, "out")
        before = snapshot(INGEST_FROM)
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2, r.stderr)
        status = slurp(os.path.join(out, "status.txt")) \
            .splitlines()
        self.assertEqual(status[0], "ERROR")
        self.assertEqual(
            [ln.split()[0] for ln in status[1:]],
            ["static-a", "static-b", "unit", "provenance"])
        self.assertIn("static-a   FINDINGS", "\n".join(status))
        self.assertIn("static-b   ERROR", "\n".join(status))
        self.assertIn("unit       OK", "\n".join(status))
        self.assertIn("provenance OK", "\n".join(status))

        rec_a = self.read_record(out, "static-a")
        self.assertEqual(rec_a["verdict"], "FINDINGS")
        self.assertEqual(rec_a["detail"],
                         "5 findings (2 without a location)")
        self.assertEqual(
            rec_a["metrics"],
            {"findings_located": 3, "findings_unlocated": 2,
             "incomplete": 0, "unparsed": 0, "findings": 4})
        rec_b = self.read_record(out, "static-b")
        self.assertEqual(rec_b["verdict"], "ERROR")
        self.assertEqual(
            rec_b["detail"],
            "analysis incomplete: syntaxError (1 diagnostics)")
        rec_u = self.read_record(out, "unit")
        self.assertEqual(rec_u["verdict"], "OK")
        self.assertEqual(rec_u["detail"], "4 tests, 1 skipped")
        self.assertEqual(
            rec_u["metrics"],
            {"tests": 4, "failures": 0, "errors": 0, "skipped": 1})

        # evidence: the copied report, summary and findings list are
        # listed with digests matching the files under --out
        ev = {e["path"]: e for e in rec_a["evidence"]}
        for rel in ("ingest/static-a/report/static-a.txt",
                    "ingest/static-a/summary.txt",
                    "ingest/static-a/findings.jsonl"):
            self.assertIn(rel, ev)
            data = slurp(os.path.join(out, rel), binary=True)
            self.assertEqual(
                ev[rel]["sha256"],
                hashlib.sha256(data).hexdigest())
            self.assertEqual(ev[rel]["bytes"], len(data))
        # the copied report is the foreign original's content
        self.assertEqual(
            slurp(os.path.join(out, "ingest/static-a/report",
                               "static-a.txt"), binary=True),
            slurp(os.path.join(INGEST_FROM,
                               "reports/static-a.txt"), binary=True))

        run = load_json(os.path.join(out, "run.json"))
        self.assertEqual(run["exit_code"], 2)
        self.assertEqual(run["verdict"], "ERROR")
        self.assertIn("from_sha256", run["inputs"])
        self.assertEqual(
            [s["step"] for s in run["steps"]],
            ["static-a", "static-b", "unit", "provenance"])
        self.assertFalse(os.path.exists(os.path.join(out, "sealed")))

        # the config that was asked for, and the bound from digest
        cfg = slurp(os.path.join(out, "logs",
                                  "ingest-config.txt"))
        self.assertIn('check = "static-a"', cfg)
        inputs = slurp(os.path.join(out, "inputs"))
        self.assertIn("from sha256 ", inputs)
        prov = slurp(os.path.join(out, "provenance.txt"))
        self.assertIn("from sha256 ", prov)
        # --from is never written
        self.assertEqual(snapshot(INGEST_FROM), before)

    def write_vav(self, name, entries):
        """A vav dir whose project.toml has exactly the given
        [[ingest]] entries (check/format/report triples)."""
        vav = os.path.join(self.dir, name)
        os.makedirs(vav)
        lines = ['name = "ingest-%s"' % name, 'analyse = ["src"]', ""]
        for check, fmt, rep in entries:
            lines += ["[[ingest]]", f'check = "{check}"',
                      f'format = "{fmt}"', f'report = "{rep}"', ""]
        write_file(os.path.join(vav, "project.toml"), "\n".join(lines))
        return vav

    def test_clean_entries_exit_0(self):
        vav = self.write_vav("vav-ok", [
            ("unit", "junit", "reports/unit.xml")])
        out = os.path.join(self.dir, "out-ok")
        r = self.run_ingest(out, vav=vav)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("unit       OK", read_status_text(out))

    def test_findings_only_exit_1(self):
        vav = self.write_vav("vav-f", [
            ("static-a", "diagnostics-text",
             "reports/static-a.txt")])
        out = os.path.join(self.dir, "out-f")
        r = self.run_ingest(out, vav=vav)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("static-a   FINDINGS", read_status_text(out))

    def test_diagnostics_text_findings_list(self):
        """A diagnostics-text check writes findings.jsonl next to its
        report copy: located findings tree-relative when they resolve
        inside --tree (the printed path kept otherwise), unlocated
        ones file '-', whole-tuple duplicates collapsed. An ERROR
        verdict still leaves its list; other formats have none."""
        out = os.path.join(self.dir, "out-fl")
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2, r.stderr)
        path = os.path.join(out, "ingest", "static-a",
                            "findings.jsonl")
        self.assertTrue(os.path.isfile(path), path)
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(ln) for ln in fh if ln.strip()]
        self.assertEqual(len(rows), 4, rows)
        keys = {"fingerprint", "tool", "rule", "file", "line",
                "col", "message"}
        by_key = {}
        for f in rows:
            self.assertEqual(set(f), keys)
            self.assertEqual(f["tool"], "static-a")
            by_key[(f["file"], f["line"], f["col"], f["rule"])] = f
        self.assertIn(("src/app.c", 5, 5, "unusedVariable"), by_key)
        self.assertIn(("src/app.c", 8, 1, "missingReturn"), by_key)
        # src/lib.c is not in the fixture tree: the printed path stays
        self.assertIn(("src/lib.c", 12, 9,
                       "readability-identifier-naming"), by_key)
        # the two identical unlocated lines collapse to one row
        un = [f for f in rows if f["file"] == "-"]
        self.assertEqual(len(un), 1)
        self.assertEqual((un[0]["line"], un[0]["col"],
                          un[0]["rule"], un[0]["message"]),
                         (0, 0, "some-check-id", "some message"))
        # static-b's report is an incomplete analysis - ERROR, and
        # its list is still written; the junit check has no list
        self.assertTrue(os.path.isfile(
            os.path.join(out, "ingest", "static-b",
                         "findings.jsonl")))
        self.assertFalse(os.path.exists(
            os.path.join(out, "ingest", "unit", "findings.jsonl")))

    def test_missing_report_errors_others_continue(self):
        vav = self.write_vav("vav-m", [
            ("gone", "junit", "reports/absent.xml"),
            ("unit", "junit", "reports/unit.xml")])
        out = os.path.join(self.dir, "out-m")
        r = self.run_ingest(out, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr)
        status = read_status_text(out)
        self.assertIn("gone       ERROR", status)
        self.assertIn("unit       OK", status)
        rec = self.read_record(out, "gone")
        self.assertEqual(rec["verdict"], "ERROR")
        self.assertIn("report missing", rec["detail"])
        self.assertEqual(rec["evidence"], [])

    def test_report_named_summary_txt(self):
        """A foreign report literally named summary.txt must not be
        overwritten by the generated summary: the copy lives under
        report/, both files are evidence, digests match."""
        frm = os.path.join(self.dir, "from-sum")
        os.makedirs(os.path.join(frm, "reports"))
        report_text = "src/app.c:3:1: warning: named [w]\n"
        write_file(os.path.join(frm, "reports", "summary.txt"),
                   report_text)
        vav = self.write_vav("vav-sum", [
            ("summ", "diagnostics-text", "reports/summary.txt")])
        out = os.path.join(self.dir, "out-sum")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 1, r.stderr)
        rec = self.read_record(out, "summ")
        self.assertEqual(rec["verdict"], "FINDINGS")
        ev = {e["path"]: e for e in rec["evidence"]}
        for rel in ("ingest/summ/report/summary.txt",
                    "ingest/summ/summary.txt"):
            self.assertIn(rel, ev)
        copied = slurp(os.path.join(out, "ingest/summ/report",
                                    "summary.txt"), binary=True)
        generated = slurp(os.path.join(out, "ingest/summ",
                                       "summary.txt"))
        self.assertEqual(copied.decode(), report_text)
        self.assertNotEqual(copied, generated.encode())
        self.assertEqual(
            ev["ingest/summ/report/summary.txt"]["sha256"],
            hashlib.sha256(copied).hexdigest())
        self.assertEqual(
            ev["ingest/summ/summary.txt"]["sha256"],
            hashlib.sha256(generated.encode()).hexdigest())

    def test_symlink_escaping_from_refused(self):
        frm = os.path.join(self.dir, "from-link")
        os.makedirs(os.path.join(frm, "reports"))
        outside = os.path.join(self.dir, "outside.txt")
        write_file(outside, "src/a.c:1:1: warning: x [w]\n")
        os.symlink(outside, os.path.join(frm, "reports", "evil.txt"))
        vav = self.write_vav("vav-s", [
            ("evil", "diagnostics-text", "reports/evil.txt")])
        out = os.path.join(self.dir, "out-s")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr)
        rec = self.read_record(out, "evil")
        self.assertEqual(rec["verdict"], "ERROR")
        self.assertIn("leaves --from", rec["detail"])
        self.assertFalse(
            os.path.exists(os.path.join(out, "ingest", "evil")))

    def test_nonempty_out_refused(self):
        out = os.path.join(self.dir, "out-used")
        os.makedirs(out)
        write_file(os.path.join(out, "stale.txt"), "x\n")
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2)
        self.assertIn("absent or empty", r.stderr)

    def test_empty_ingest_list_refused(self):
        vav = self.write_vav("vav-e", [])
        out = os.path.join(self.dir, "out-e")
        r = self.run_ingest(out, vav=vav)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no [[ingest]] entries", r.stderr)

    def test_step_and_all_refused_on_ingest_out(self):
        out = os.path.join(self.dir, "out-r")
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2, r.stderr)
        for args in (("versions", "--tree", INGEST_TREE, "--vav",
                      INGEST_VAV, "--out", out, "--work",
                      os.path.join(self.dir, "w1")),
                     ("all", "--tree", INGEST_TREE, "--vav",
                      INGEST_VAV, "--out", out, "--work",
                      os.path.join(self.dir, "w2"))):
            with self.subTest(cmd=args[0]):
                rr = self.run_engine(*args)
                self.assertEqual(rr.returncode, 2, rr.stderr)
                self.assertIn("ingest run", rr.stderr)

    def test_record_refused_on_ingest_out(self):
        out = os.path.join(self.dir, "out-rec")
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2, r.stderr)
        ref = os.path.join(self.dir, "ref")
        os.makedirs(ref)
        rr = self.run_engine("record", "--out", out, "--ref", ref)
        self.assertEqual(rr.returncode, 2, rr.stderr)

    def write_from(self, name, files):
        """A --from dir holding the given {relpath: text|bytes}."""
        frm = os.path.join(self.dir, name)
        for rel, data in files.items():
            path = os.path.join(frm, rel)
            if isinstance(data, str):
                data = data.encode("utf-8")
            write_bytes(path, data)
        return frm

    def good_report(self):
        return "src/a.c:1:1: warning: x [w]\n"

    def good_tools(self):
        return ("gcc\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0) 15.2.0\n"
                "cppcheck\t-\tCppcheck 2.19.0\n")

    def vav_with_tools(self, name, entries):
        """write_vav entries as (check, format, report[, tools
        [, same_as]]); a falsy optional element skips its key."""
        vav = os.path.join(self.dir, name)
        os.makedirs(vav)
        lines = ['name = "ingest-%s"' % name, 'analyse = ["src"]', ""]
        for e in entries:
            check, fmt, rep = e[:3]
            lines += ["[[ingest]]", f'check = "{check}"',
                      f'format = "{fmt}"', f'report = "{rep}"']
            if len(e) > 3 and e[3]:
                lines.append(f'tools = "{e[3]}"')
            if len(e) > 4 and e[4]:
                lines.append(f'same_as = "{e[4]}"')
            lines.append("")
        write_file(os.path.join(vav, "project.toml"), "\n".join(lines))
        return vav

    def test_tools_identity_recorded(self):
        """A declared tools file is copied under ingest/<check>/tools/,
        hashed as evidence, parsed into the record's tools entries;
        run.json's top-level tools stays the versions table ([])."""
        tools_text = self.good_tools()
        frm = self.write_from("from-tools", {
            "reports/a/report.txt": self.good_report(),
            "reports/a/tools.tsv": tools_text})
        vav = self.vav_with_tools("vav-t", [
            ("with-tools", "diagnostics-text",
             "reports/a/report.txt", "reports/a/tools.tsv")])
        out = os.path.join(self.dir, "out-t")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 1, r.stderr + read_status_text(out))
        rec = self.read_record(out, "with-tools")
        self.assertEqual(rec["verdict"], "FINDINGS")
        self.assertEqual(
            rec["tools"],
            [{"name": "gcc", "path": "/usr/bin/gcc",
              "version": "gcc (Ubuntu 15.2.0) 15.2.0"},
             {"name": "cppcheck", "path": "-",
              "version": "Cppcheck 2.19.0"}])
        # the copy is evidence, byte-identical to the foreign file
        rel = "ingest/with-tools/tools/tools.tsv"
        ev = {e["path"]: e for e in rec["evidence"]}
        self.assertIn(rel, ev)
        copied = slurp(os.path.join(out, rel), binary=True)
        self.assertEqual(copied.decode(), tools_text)
        self.assertEqual(ev[rel]["sha256"],
                         hashlib.sha256(copied).hexdigest())
        self.assertEqual(ev[rel]["bytes"], len(copied))
        # the report and its summary are still evidence too
        self.assertIn("ingest/with-tools/report/report.txt", ev)
        self.assertIn("ingest/with-tools/summary.txt", ev)
        run = load_json(os.path.join(out, "run.json"))
        self.assertEqual(run["tools"], [])
        self.assertEqual(run["steps"][0]["tools"], rec["tools"])
        try:
            import jsonschema
        except ImportError:
            jsonschema = None
        if jsonschema is not None:
            with open(os.path.join(ROOT, "schema",
                                   "records.schema.json"),
                      encoding="utf-8") as fh:
                validator = jsonschema.Draft202012Validator(
                    json.load(fh))
            self.assertEqual(list(validator.iter_errors(rec)), [])
            self.assertEqual(list(validator.iter_errors(run)), [])

    def test_tools_identity_failures(self):
        """Each broken declaration is a broken check: the four ERROR
        details, and the report is never judged."""
        good = "reports/good.tsv"
        # a tools file larger than the engine's file-size limit makes
        # cp fail after the copy checks pass - the only deterministic
        # "cannot copy" trigger (an unreadable source never gets this
        # far: dir_digest refuses the whole --from first)
        big = "gcc\t/usr/bin/gcc\tgcc 15\n" * 200000
        frm = self.write_from("from-fail", {
            "reports/unit.xml":
                "<testsuite><testcase name='a'/></testsuite>\n",
            "reports/good.tsv": self.good_tools(),
            "reports/bad.tsv": "not\ttsv\n",
            "reports/big.tsv": big,
            "reports/evil.tsv": self.good_tools()})
        outside = os.path.join(self.dir, "outside.tsv")
        write_file(outside, self.good_tools())
        os.remove(os.path.join(frm, "reports", "evil.tsv"))
        os.symlink(outside, os.path.join(frm, "reports", "evil.tsv"))
        wrap = os.path.join(self.dir, "wrap.sh")
        write_file(wrap, "#!/bin/sh\nulimit -c 0\nulimit -f 256\n"
                         'exec "%s" "$@"\n' % ENGINE)
        os.chmod(wrap, 0o755)
        vav = self.vav_with_tools("vav-fail", [
            ("t-missing", "junit", "reports/unit.xml",
             "reports/absent.tsv"),
            ("t-escape", "junit", "reports/unit.xml",
             "reports/evil.tsv"),
            ("t-nocopy", "junit", "reports/unit.xml",
             "reports/big.tsv"),
            ("t-bad", "junit", "reports/unit.xml",
             "reports/bad.tsv"),
            ("t-ok", "junit", "reports/unit.xml", good)])
        out = os.path.join(self.dir, "out-fail")
        r = self.run_engine(*self.ingest_args(out, frm=frm, vav=vav),
                            engine=wrap)
        self.assertEqual(r.returncode, 2, r.stderr + read_status_text(out))
        status = read_status_text(out)
        for check in ("t-missing", "t-escape", "t-nocopy", "t-bad"):
            self.assertIn(check + " " * (10 - len(check)) + " ERROR",
                          status)
        self.assertIn("t-ok       OK", status)
        details = {
            "t-missing": "tool identity missing: reports/absent.tsv",
            "t-escape": "tool identity leaves --from: reports/evil.tsv",
            "t-nocopy": "cannot copy tool identity: reports/big.tsv",
            "t-bad": "cannot read tool identity: reports/bad.tsv",
        }
        for check, detail in details.items():
            with self.subTest(check=check):
                rec = self.read_record(out, check)
                self.assertEqual(rec["verdict"], "ERROR")
                self.assertEqual(rec["detail"], detail)
                # a broken declaration never reaches the tools array
                self.assertNotIn("tools", rec)
        # the two failures before the copy leave no tools file; the
        # two after it leave the copy itself as evidence
        for check in ("t-missing", "t-escape"):
            rec = self.read_record(out, check)
            self.assertNotIn("ingest/%s/tools/" % check,
                             [e["path"] for e in rec["evidence"]])
        for check in ("t-nocopy", "t-bad"):
            rec = self.read_record(out, check)
            self.assertTrue(
                any(e["path"].startswith("ingest/%s/tools/" % check)
                    for e in rec["evidence"]), check)
        rec = self.read_record(out, "t-ok")
        self.assertEqual(rec["verdict"], "OK")
        self.assertEqual(len(rec["tools"]), 2)

    def test_tools_do_not_leak_into_next_check(self):
        """A check that ERRORs after its tools were parsed still
        consumes them into its own record; the following check
        without a declaration gets no tools key at all."""
        frm = self.write_from("from-leak", {
            "reports/bad.xml": "<testsuite>",
            "reports/good.xml":
                "<testsuite><testcase name='a'/></testsuite>\n",
            "reports/good.tsv": self.good_tools()})
        vav = self.vav_with_tools("vav-leak", [
            ("leak-a", "junit", "reports/bad.xml",
             "reports/good.tsv"),
            ("leak-b", "junit", "reports/good.xml")])
        out = os.path.join(self.dir, "out-leak")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr + read_status_text(out))
        rec_a = self.read_record(out, "leak-a")
        self.assertEqual(rec_a["verdict"], "ERROR")
        self.assertIn("cannot read report", rec_a["detail"])
        # the identity was read before the report failed: it is on
        # this check's record, not the next one's
        self.assertEqual(len(rec_a["tools"]), 2)
        rec_b = self.read_record(out, "leak-b")
        self.assertEqual(rec_b["verdict"], "OK")
        self.assertNotIn("tools", rec_b)

    def test_tools_option_like_fields(self):
        """'-' paths and option-looking versions are data in the
        record, not argparse options of record.py."""
        frm = self.write_from("from-opts", {
            "reports/unit.xml":
                "<testsuite><testcase name='a'/></testsuite>\n",
            "reports/t.tsv": "compiler\t-\t-snapshot\n"})
        vav = self.vav_with_tools("vav-opts", [
            ("opt-fields", "junit", "reports/unit.xml",
             "reports/t.tsv")])
        out = os.path.join(self.dir, "out-opts")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 0,
                         r.stderr + read_status_text(out))
        rec = self.read_record(out, "opt-fields")
        self.assertEqual(rec["verdict"], "OK")
        self.assertEqual(
            rec["tools"],
            [{"name": "compiler", "path": "-",
              "version": "-snapshot"}])
        run = load_json(os.path.join(out, "run.json"))
        step = [s for s in run["steps"] if s["step"] == "opt-fields"]
        self.assertEqual(step[0]["tools"], rec["tools"])

    def test_tools_identity_utf8_regardless_of_stdio_encoding(self):
        """The declared text is carried as UTF-8 bytes end to end:
        PYTHONIOENCODING=ascii:replace cannot alter it, and under
        LC_ALL=C argv's surrogateescape round-trips it exactly."""
        for i, extra in enumerate(
                ({"PYTHONIOENCODING": "ascii:replace"},
                 {"LC_ALL": "C"})):
            with self.subTest(env=extra):
                check = "enc-%d" % i
                frm = self.write_from("from-enc%d" % i, {
                    "reports/unit.xml":
                        "<testsuite><testcase name='a'/>"
                        "</testsuite>\n",
                    "reports/t.tsv":
                        "toolx\timg:1\tv1 Édition\n"})
                vav = self.vav_with_tools("vav-enc%d" % i, [
                    (check, "junit", "reports/unit.xml",
                     "reports/t.tsv")])
                out = os.path.join(self.dir, "out-enc%d" % i)
                r = self.run_engine(
                    *self.ingest_args(out, frm=frm, vav=vav),
                    env=dict(os.environ, **extra))
                self.assertEqual(r.returncode, 0,
                                 r.stderr + read_status_text(out))
                want = [{"name": "toolx", "path": "img:1",
                         "version": "v1 Édition"}]
                rec = self.read_record(out, check)
                self.assertEqual(rec["tools"], want)
                run = load_json(os.path.join(out, "run.json"))
                step = [s for s in run["steps"]
                        if s["step"] == check]
                self.assertEqual(step[0]["tools"], want)

    def test_no_tools_key_without_declaration(self):
        """The standard fixture declares no tools: its records are
        exactly what they were - no tools key anywhere."""
        out = os.path.join(self.dir, "out-plain")
        r = self.run_ingest(out)
        self.assertEqual(r.returncode, 2, r.stderr)
        for check in ("static-a", "static-b", "unit"):
            rec = self.read_record(out, check)
            self.assertNotIn("tools", rec, check)
            self.assertFalse(
                os.path.exists(os.path.join(out, "ingest", check,
                                            "tools")))

    # synthetic coverage reports: the cobertura root attributes are
    # the published totals; the llvm table's TOTAL row gives
    # (total, missed) per group, covered = total - missed
    COBERTURA = (
        '<?xml version="1.0" ?>\n'
        '<coverage lines-covered="56" lines-valid="59" '
        'branches-covered="10" branches-valid="12">\n'
        '</coverage>\n')

    LLVM_AGREE = (
        "Filename                      Regions    Missed Regions"
        "     Cover    Functions  Missed Functions  Executed"
        "    Lines      Missed Lines     Cover    Branches"
        "   Missed Branches   Cover\n"
        "------------------------------------------------------------------"
        "--------------------------------------------------------------------------------------------------------------------\n"
        "/src/a.cpp                       100                10"
        "    90.00%          22                 2    90.91%"
        "          59                 3    94.92%          12"
        "                 2    83.33%\n"
        "------------------------------------------------------------------"
        "--------------------------------------------------------------------------------------------------------------------\n"
        "TOTAL                           100                10"
        "    90.00%          22                 2    90.91%"
        "          59                 3    94.92%          12"
        "                 2    83.33%\n")

    LLVM_DISAGREE = LLVM_AGREE.replace(
        "          59                 3    94.92%          12"
        "                 2    83.33%",
        "          48                 3    93.75%          12"
        "                 3    75.00%")

    def coverage_from(self, name, llvm=None):
        files = {"reports/cov-a.xml": self.COBERTURA}
        if llvm is not None:
            files["reports/cov-b.txt"] = llvm
        return self.write_from(name, files)

    def test_same_as_agree(self):
        """Two reports of one measurement that agree: the later
        check keeps OK and says so; the earlier record is
        untouched."""
        frm = self.coverage_from("from-sa", self.LLVM_AGREE)
        vav = self.vav_with_tools("vav-sa", [
            ("cov-a", "cobertura", "reports/cov-a.xml"),
            ("cov-b", "llvm-cov-text", "reports/cov-b.txt",
             None, "cov-a")])
        out = os.path.join(self.dir, "out-sa")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status_text(out))
        rec_b = self.read_record(out, "cov-b")
        self.assertEqual(rec_b["verdict"], "OK")
        self.assertEqual(
            rec_b["detail"],
            "lines 56/59, branches 10/12, functions 20/22; "
            "same as cov-a")
        self.assertEqual(
            rec_b["metrics"],
            {"lines_covered": 56, "lines_total": 59,
             "branches_covered": 10, "branches_total": 12,
             "functions_covered": 20, "functions_total": 22,
             "warnings": 0})
        self.assertIn("same as cov-a: yes\n",
                      slurp(os.path.join(
                          out, "ingest/cov-b/summary.txt")))
        rec_a = self.read_record(out, "cov-a")
        self.assertEqual(rec_a["verdict"], "OK")
        self.assertEqual(rec_a["detail"], "lines 56/59, branches 10/12")
        self.assertNotIn("same as", rec_a["detail"])

    def test_same_as_disagree(self):
        """Disagreement is a broken-evidence ERROR on the declaring
        check only; its measured metrics stay on the record."""
        frm = self.coverage_from("from-sd", self.LLVM_DISAGREE)
        vav = self.vav_with_tools("vav-sd", [
            ("cov-a", "cobertura", "reports/cov-a.xml"),
            ("cov-b", "llvm-cov-text", "reports/cov-b.txt",
             None, "cov-a")])
        out = os.path.join(self.dir, "out-sd")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr + read_status_text(out))
        rec_b = self.read_record(out, "cov-b")
        self.assertEqual(rec_b["verdict"], "ERROR")
        self.assertEqual(
            rec_b["detail"],
            "disagrees with cov-a: lines 45/48 vs 56/59, "
            "branches 9/12 vs 10/12")
        # the metrics were measured: they stay on the ERROR record
        self.assertEqual(rec_b["metrics"]["lines_covered"], 45)
        self.assertEqual(rec_b["metrics"]["lines_total"], 48)
        self.assertIn(
            "same as cov-a: no - lines 45/48 vs 56/59, "
            "branches 9/12 vs 10/12\n",
            slurp(os.path.join(out, "ingest/cov-b/summary.txt")))
        # the named check's own verdict is not changed
        rec_a = self.read_record(out, "cov-a")
        self.assertEqual(rec_a["verdict"], "OK")
        self.assertEqual(rec_a["detail"], "lines 56/59, branches 10/12")

    def test_same_as_named_check_errored(self):
        """A named check that ended ERROR has no metrics: cannot
        compare."""
        frm = self.write_from("from-se", {"reports/cov-b.txt":
                                          self.LLVM_AGREE})
        vav = self.vav_with_tools("vav-se", [
            ("cov-a", "cobertura", "reports/cov-a.xml"),
            ("cov-b", "llvm-cov-text", "reports/cov-b.txt",
             None, "cov-a")])
        out = os.path.join(self.dir, "out-se")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr + read_status_text(out))
        rec_a = self.read_record(out, "cov-a")
        self.assertEqual(rec_a["verdict"], "ERROR")
        self.assertIn("report missing", rec_a["detail"])
        rec_b = self.read_record(out, "cov-b")
        self.assertEqual(rec_b["verdict"], "ERROR")
        self.assertEqual(rec_b["detail"], "cannot compare with cov-a")
        self.assertIn("same as cov-a: no\n",
                      slurp(os.path.join(
                          out, "ingest/cov-b/summary.txt")))

    def test_same_as_not_compared_when_not_ok(self):
        """An ERROR verdict of the declaring check is not compared:
        there is no measurement to stand behind."""
        frm = self.write_from("from-sn", {
            "reports/cov-a.xml": self.COBERTURA,
            "reports/cov-b.xml":
                '<coverage lines-covered="0" lines-valid="0"/>\n'})
        vav = self.vav_with_tools("vav-sn", [
            ("cov-a", "cobertura", "reports/cov-a.xml"),
            ("cov-b", "cobertura", "reports/cov-b.xml",
             None, "cov-a")])
        out = os.path.join(self.dir, "out-sn")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 2, r.stderr + read_status_text(out))
        rec_b = self.read_record(out, "cov-b")
        self.assertEqual(rec_b["verdict"], "ERROR")
        self.assertEqual(rec_b["detail"], "no lines in the report")
        self.assertNotIn("same as",
                         slurp(os.path.join(
                             out, "ingest/cov-b/summary.txt")))

    def test_coverage_without_same_as(self):
        frm = self.write_from("from-c", {
            "reports/cov-a.xml": self.COBERTURA,
            "reports/cov-b.txt": self.LLVM_AGREE})
        vav = self.vav_with_tools("vav-c", [
            ("cov-a", "cobertura", "reports/cov-a.xml"),
            ("cov-b", "llvm-cov-text", "reports/cov-b.txt")])
        out = os.path.join(self.dir, "out-c")
        r = self.run_ingest(out, frm=frm, vav=vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status_text(out))
        rec_b = self.read_record(out, "cov-b")
        self.assertEqual(rec_b["verdict"], "OK")
        self.assertEqual(
            rec_b["detail"],
            "lines 56/59, branches 10/12, functions 20/22")
        self.assertNotIn("same as", rec_b["detail"])
        self.assertNotIn("same as",
                         slurp(os.path.join(
                             out, "ingest/cov-b/summary.txt")))

    def test_flag_rules(self):
        out = os.path.join(self.dir, "out-fg")
        work = os.path.join(self.dir, "work-fg")
        # --from belongs to no other command
        r = self.run_engine(
            "versions", "--tree", INGEST_TREE, "--vav", INGEST_VAV,
            "--out", out, "--work", work, "--from", INGEST_FROM)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)
        # --work is not used by ingest
        r = self.run_engine(*self.ingest_args(out), "--work", work)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)
        # --ref is not taken by ingest
        r = self.run_engine(*self.ingest_args(out), "--ref", work)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage", r.stderr)
        # --from is required
        r = self.run_engine(
            "ingest", "--tree", INGEST_TREE, "--vav", INGEST_VAV,
            "--out", out)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--from", r.stderr)
        # --from belongs to no other command, record/compare included
        for cmd in ("record", "compare"):
            with self.subTest(cmd=cmd):
                rr = self.run_engine(
                    cmd, "--out", out, "--ref", work,
                    "--from", INGEST_FROM)
                self.assertEqual(rr.returncode, 2)
                self.assertIn("usage", rr.stderr)


def read_status_text(out):
    with open(os.path.join(out, "status.txt"), encoding="utf-8") as fh:
        return fh.read()


if __name__ == "__main__":
    unittest.main()
