"""Unit tests for the engine's python helper tools."""

import json
import os
import re
import subprocess
import tempfile
import unittest

from helpers import (
    ROOT, write_file)


class CheckInstrumentedTest(unittest.TestCase):
    """tools/check_instrumented.py: every translation unit of the tree
    must carry the step's marker flags in its compile command."""

    TOOL = os.path.join(ROOT, "tools", "check_instrumented.py")

    def run_tool(self, cc, tree, *markers):
        return subprocess.run(
            ["python3", self.TOOL, cc, tree, *markers],
            capture_output=True, text=True, timeout=30)

    def write_cc(self, td, entries):
        path = os.path.join(td, "compile_commands.json")
        write_file(path, json.dumps(entries))
        return path

    def entry(self, directory, src, args):
        return {"directory": directory, "file": src,
                "arguments": args}

    def test_all_instrumented(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                # outside the tree: ignored even without markers
                self.entry("/usr", "/usr/x/b.c", ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_missing_marker_reported(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, os.path.join(tree, "b.c"),
                           ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 2", r.stderr)
            self.assertIn("b.c", r.stderr)

    def test_sanitize_combined_token(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c",
                            "-fsanitize=address,undefined"]),
            ])
            r = self.run_tool(cc, tree,
                              "-fsanitize=address", "-fsanitize=undefined")
            self.assertEqual(r.returncode, 0, r.stderr)
            r = self.run_tool(cc, tree, "-fsanitize=address")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_unreadable_and_empty(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            r = self.run_tool(os.path.join(td, "none.json"), tree,
                              "--coverage")
            self.assertEqual(r.returncode, 1)
            cc = self.write_cc(td, [
                self.entry("/usr", "/usr/x/b.c", ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("no translation units", r.stderr)

    def test_sanitize_set_evaluated_in_order(self):
        """-fno-sanitize= removes names a -fsanitize= added, a later
        -fsanitize= re-adds them, '-fno-sanitize=all' clears the whole
        set and '-fsanitize=all' enables nothing."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cases = [
                # (compile args, markers, expected rc)
                (["cc", "-c", "a.c", "-fsanitize=address,undefined",
                  "-fno-sanitize=address"],
                 ["-fsanitize=address", "-fsanitize=undefined"], 1),
                (["cc", "-c", "a.c", "-fsanitize=address,undefined",
                  "-fno-sanitize=all"],
                 ["-fsanitize=address"], 1),
                (["cc", "-c", "a.c", "-fsanitize=all"],
                 ["-fsanitize=address"], 1),
                (["cc", "-c", "a.c", "-fno-sanitize=address",
                  "-fsanitize=address,undefined"],
                 ["-fsanitize=address", "-fsanitize=undefined"], 0),
            ]
            for i, (args, markers, rc) in enumerate(cases):
                cc = self.write_cc(td, [self.entry(
                    tree, os.path.join(tree, "a%d.c" % i), args)])
                r = self.run_tool(cc, tree, *markers)
                self.assertEqual(r.returncode, rc,
                                 (args, markers, r.stderr))

    def test_coverage_marker_alternatives(self):
        """--coverage is satisfied by a --coverage token or by both
        -fprofile-arcs and -ftest-coverage together; either alone is
        not enough."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cases = [
                (["cc", "-c", "a.c", "--coverage"], 0),
                (["cc", "-c", "a.c", "-fprofile-arcs",
                  "-ftest-coverage"], 0),
                (["cc", "-c", "a.c", "-fprofile-arcs"], 1),
                (["cc", "-c", "a.c", "-ftest-coverage"], 1),
            ]
            for i, (args, rc) in enumerate(cases):
                cc = self.write_cc(td, [self.entry(
                    tree, os.path.join(tree, "a%d.c" % i), args)])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, rc, (args, r.stderr))

    def test_non_c_cpp_sources_skipped(self):
        """Assembly and other languages are built but not checked:
        they count as 'skipped: N non-C/C++' on stdout, while a .C
        file is still a checked C++ translation unit."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, os.path.join(tree, "tramp.S"),
                           ["cc", "-c", "tramp.S"]),
                self.entry(tree, os.path.join(tree, "helper.s"),
                           ["cc", "-c", "helper.s"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("skipped: 2 non-C/C++", r.stdout)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.C"),
                           ["c++", "-c", "a.C"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 1", r.stderr)

    def test_less_common_cpp_suffixes_are_checked(self):
        """.CPP and .cp are C++ translation units: instrumented ones
        pass on their own, and a bare one is not hidden by a
        well-instrumented neighbour."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            for name in ("main.CPP", "main.cp"):
                cc = self.write_cc(td, [
                    self.entry(tree, os.path.join(tree, name),
                               ["c++", "-c", name, "--coverage"]),
                ])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("skipped: 0 non-C/C++", r.stdout)
                cc = self.write_cc(td, [
                    self.entry(tree, os.path.join(tree, name),
                               ["c++", "-c", name]),
                    self.entry(tree, os.path.join(tree, "helper.cpp"),
                               ["c++", "-c", "helper.cpp", "--coverage"]),
                ])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, 1)
                self.assertIn("not instrumented: 1 of 2", r.stderr)

    def test_same_source_two_commands_checked_separately(self):
        """One source compiled twice is two entries: a second
        compile without the marker fails even when the first has it."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            src = os.path.join(tree, "a.c")
            cc = self.write_cc(td, [
                self.entry(tree, src,
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, src, ["cc", "-c", "a.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 2", r.stderr)

    def test_overlapping_roots_do_not_double_count(self):
        """--also naming a dir the tree already covers yields the
        same compile-database entries again; each is checked once."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, os.path.join(tree, "b.c"),
                           ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--also=" + tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 2", r.stderr)

class CovUnexecutedTest(unittest.TestCase):
    """tools/cov_unexecuted.py: file:line for zero-count gcovr lines."""

    TOOL = os.path.join(ROOT, "tools", "cov_unexecuted.py")

    def run_tool(self, path):
        return subprocess.run(["python3", self.TOOL, path],
                              capture_output=True, text=True, timeout=30)

    def test_zero_count_lines(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "cov.json")
            import json
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": [{
                    "file": "p_branch.c",
                    "lines": [
                        {"line_number": 10, "count": 0},
                        {"line_number": 11, "count": 3},
                        {"line_number": 12, "count": 0},
                    ]}]}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "p_branch.c:10\np_branch.c:12\n")

    def test_invalid_json_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "cov.json")
            with open(report, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())

    def test_missing_file_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            r = self.run_tool(os.path.join(td, "absent.json"))
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())

class JunitSummaryTest(unittest.TestCase):
    """tools/junit_summary.py: totals line plus per-test verdicts."""

    TOOL = os.path.join(ROOT, "tools", "junit_summary.py")

    def run_tool(self, path):
        return subprocess.run(["python3", self.TOOL, path],
                              capture_output=True, text=True, timeout=30)

    def test_totals_and_rows(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="4" failures="1" errors="0" skipped="1">
  <testcase name="b_test" time="0.1"/>
  <testcase name="a_test" time="0.2"><failure message="x"/></testcase>
  <testcase name="c_test" time="0.0"><skipped/></testcase>
  <testcase name="d_test" time="0.0"/>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0],
                "tests 4, failures 1, errors 0, skipped 1")
            self.assertEqual(
                lines[1:],
                ["a_test failed", "b_test passed",
                 "c_test skipped", "d_test passed"])

    def test_empty_suite(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, '<testsuite tests="0"></testsuite>\n')
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "tests 0, failures 0, errors 0, skipped 0")

    def test_totals_flag(self):
        """--totals prints exactly the four integers on one line."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="4" failures="1" errors="0" skipped="1">
  <testcase name="a" time="0"><failure/></testcase>
  <testcase name="b" time="0"/>
  <testcase name="c" time="0"><skipped/></testcase>
  <testcase name="d" time="0"/>
</testsuite>
""")
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", xml],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "4 1 0 1\n")
            bad = os.path.join(td, "bad.xml")
            write_file(bad, "<testsuite>")
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", bad],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 1)

    def test_disabled_counts_as_skipped(self):
        """ctest marks DISABLED tests status=\"disabled\" with no
        skipped element; they did not run, so they count as skipped."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="2" failures="0" errors="0" skipped="0" disabled="1">
  <testcase name="ran" time="0.1"/>
  <testcase name="off" time="0" status="disabled">
    <system-out>Disabled</system-out>
  </testcase>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0], "tests 2, failures 0, errors 0, skipped 1")
            self.assertEqual(lines[1:], ["off skipped", "ran passed"])
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", xml],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout, "2 0 0 1\n")

    def test_invalid_xml_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, "<testsuite>")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())

    def test_one_verdict_per_case(self):
        """A case with several outcome children counts once:
        error beats failure beats skipped."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite name="u">
  <testcase name="a"><failure/><failure/></testcase>
  <testcase name="b"><error/><failure/></testcase>
  <testcase name="c"><skipped/><failure/></testcase>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0],
                "tests 3, failures 2, errors 1, skipped 0")
            self.assertEqual(
                lines[1:], ["a failed", "b error", "c failed"])
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", xml],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout, "3 2 1 0\n")

    def test_notrun_and_suppressed_count_skipped(self):
        """GoogleTest disabled tests: status="notrun" (and/or
        result="suppressed") with no outcome child is skipped."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite name="u">
  <testcase name="off" status="notrun" result="suppressed"/>
  <testcase name="on"/>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0], "tests 2, failures 0, errors 0, skipped 1")
            self.assertEqual(lines[1:], ["off skipped", "on passed"])

class CovSummaryTest(unittest.TestCase):
    """tools/cov_summary.py: per-file and total coverage figures plus
    the never-executed lists; no absolute paths or timestamps."""

    TOOL = os.path.join(ROOT, "tools", "cov_summary.py")

    def run_tool(self, json_path, *versions, metrics=False):
        args = ["python3", self.TOOL]
        if metrics:
            args.append("--metrics")
        args += [json_path, *(versions or ("gcovr 8.8", "gcov 13.2"))]
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=30)

    def test_summary_content(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": [{
                    "file": "src/a.c",
                    "functions": [
                        {"name": "used_fn", "lineno": 3,
                         "execution_count": 2},
                        {"name": "dead_fn", "lineno": 9,
                         "execution_count": 0},
                    ],
                    "lines": [
                        {"line_number": 3, "count": 2},
                        {"line_number": 4, "count": 0,
                         "branches": [{"count": 0, "throw": False},
                                      {"count": 5, "throw": False}]},
                        {"line_number": 9, "count": 0},
                    ]}]}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("gcovr 8.8, gcov 13.2", out)
            self.assertIn("src/a.c", out)
            self.assertIn("functions without calls:", out)
            self.assertIn("src/a.c:9 dead_fn", out)
            self.assertIn("lines without execution:", out)
            self.assertIn("  src/a.c:4", out)
            self.assertIn("  src/a.c:9", out)
            self.assertIn("lines with untaken branches:", out)
            self.assertIn("total", out)

    def test_metrics_match_total_row(self):
        """--metrics prints the total row's covered/total figures as
        name<TAB>int lines."""
        import json
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": [{
                    "file": "src/a.c",
                    "functions": [
                        {"name": "used_fn", "lineno": 3,
                         "execution_count": 2},
                        {"name": "dead_fn", "lineno": 9,
                         "execution_count": 0},
                    ],
                    "lines": [
                        {"line_number": 3, "count": 2},
                        {"line_number": 4, "count": 0,
                         "branches": [{"count": 0, "throw": False},
                                      {"count": 5, "throw": False}]},
                        {"line_number": 9, "count": 0},
                    ]}]}, fh)
            human = self.run_tool(report)
            self.assertEqual(human.returncode, 0, human.stderr)
            total = re.search(r"^total\s+(\d+)/(\d+)\s+(\d+)/(\d+)"
                              r"\s+(\d+)/(\d+)", human.stdout, re.M)
            self.assertIsNotNone(total)
            r = self.run_tool(report, metrics=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout,
                "functions_covered\t%s\nfunctions_total\t%s\n"
                "lines_covered\t%s\nlines_total\t%s\n"
                "branches_covered\t%s\nbranches_total\t%s\n"
                % total.groups())

    def test_no_files(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": []}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("functions without calls:", r.stdout)

    def test_invalid_json_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            write_file(report, "{not json")
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())

class CompileTusTest(unittest.TestCase):
    """tools/compile_tus.py: the C/C++ translation units of a tree
    from compile_commands.json, tree-relative, sorted, deduplicated."""

    TOOL = os.path.join(ROOT, "tools", "compile_tus.py")

    def run_tool(self, cc, tree, *prefixes):
        return subprocess.run(
            ["python3", self.TOOL, cc, tree, *prefixes],
            capture_output=True, text=True, timeout=30)

    def write_cc(self, td, entries):
        path = os.path.join(td, "compile_commands.json")
        write_file(path, json.dumps(entries))
        return path

    def entry(self, directory, src, args):
        return {"directory": directory, "file": src,
                "arguments": args}

    def test_lists_only_tree_cpp_sources(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(os.path.join(tree, "src", "sub"))
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "src", "b.cpp"),
                           ["c++", "-c", "b.cpp"]),
                self.entry(tree, os.path.join(tree, "src", "a.c"),
                           ["cc", "-c", "a.c"]),
                self.entry(tree, os.path.join(tree, "src", "sub",
                                              "deep.c"),
                           ["cc", "-c", "deep.c"]),
                # non-C/C++ and outside-tree entries are skipped
                self.entry(tree, os.path.join(tree, "src", "tramp.S"),
                           ["cc", "-c", "tramp.S"]),
                self.entry("/usr", "/usr/x/lib.c", ["cc", "-c", "lib.c"]),
            ])
            r = self.run_tool(cc, tree)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.split(),
                ["src/a.c", "src/b.cpp", "src/sub/deep.c"])

    def test_dir_prefixes_filter(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(os.path.join(tree, "src"))
            os.makedirs(os.path.join(tree, "other"))
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "src", "a.c"),
                           ["cc", "-c", "a.c"]),
                self.entry(tree, os.path.join(tree, "other", "b.c"),
                           ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "src")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.split(), ["src/a.c"])

    def test_unreadable_is_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            r = self.run_tool(os.path.join(td, "none.json"), tree)
            self.assertEqual(r.returncode, 1)
            self.assertIn("cannot read none.json", r.stderr)
            self.assertNotIn(td, r.stderr)

class CppcheckSummaryTest(unittest.TestCase):
    """tools/cppcheck_summary.py: scope split, per-id grouping and the
    incomplete-analysis ids the step turns into an ERROR."""

    TOOL = os.path.join(ROOT, "tools", "cppcheck_summary.py")

    XML = """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="zerodiv" severity="error" msg="division by zero">
<location file="{tree}/src/a.c" line="5"/>
</error>
<error id="syntaxError" severity="error" msg="syntax error">
<location file="{tree}/src/bad.c" line="3"/>
</error>
<error id="noValidConfiguration" severity="error" msg="no config">
<location file="{tree}/src/bad.c" line="1"/>
</error>
<error id="unusedFunction" severity="style" msg="unused">
<location file="{tree}/src/ok.c" line="9"/>
</error>
<error id="nullPointer" severity="error" msg="null deref">
<location file="/elsewhere/x.c" line="4"/>
</error>
<error id="checkersReport" severity="information"
 msg="Active checkers: 5/975"/>
</results>
"""

    def run_tool(self, xml, tree, files, *prefixes, verdict=False,
                 metrics=False):
        args = ["python3", self.TOOL]
        if verdict:
            args.append("--verdict")
        if metrics:
            args.append("--metrics")
        args += [xml, tree, files, *prefixes]
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=30)

    def test_scope_split_and_incomplete_ids(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            scope = os.path.join(tree, "src")
            xml = os.path.join(td, "r.xml")
            write_file(xml, self.XML.format(tree=tree))
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\nsrc/bad.c\n")
            r = self.run_tool(xml, tree, files, scope + "/")
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("files analysed: 2", out)
            self.assertIn("findings in scope: 2, outside scope: 1",
                          out)
            # the in-scope analysis gaps the step turns into ERROR
            self.assertIn(
                "incomplete analysis: noValidConfiguration syntaxError",
                out)
            self.assertIn("incomplete analysis outside scope: none",
                          out)
            self.assertIn("zerodiv (error): 1", out)
            self.assertIn("src/bad.c:3:0 syntaxError", out)
            self.assertIn("src/ok.c:9:0 style unusedFunction", out)
            # --verdict: findings count + comma-separated in-scope
            # incomplete ids, sorted
            r = self.run_tool(xml, tree, files, scope + "/",
                              verdict=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.strip(),
                "2 noValidConfiguration,syntaxError")

    def test_metrics_match_human_summary(self):
        """--metrics prints the same counts the human summary does:
        findings in scope, findings outside scope, files analysed."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            scope = os.path.join(tree, "src")
            xml = os.path.join(td, "r.xml")
            write_file(xml, self.XML.format(tree=tree))
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\nsrc/bad.c\n")
            human = self.run_tool(xml, tree, files, scope + "/")
            self.assertEqual(human.returncode, 0, human.stderr)
            m_files = re.search(r"files analysed: (\d+)", human.stdout)
            m_scope = re.search(
                r"findings in scope: (\d+), outside scope: (\d+)",
                human.stdout)
            self.assertIsNotNone(m_files)
            self.assertIsNotNone(m_scope)
            r = self.run_tool(xml, tree, files, scope + "/",
                              metrics=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout,
                "findings\t%s\nfindings_outside\t%s\nfiles\t%s\n"
                % (m_scope.group(1), m_scope.group(2),
                   m_files.group(1)))

    def test_incomplete_outside_scope_listed_not_error(self):
        """An incomplete-analysis id on a file outside the analyse
        scope is listed under its own heading and stays out of the
        --verdict error input."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="syntaxError" severity="error" msg="syntax error">
<location file="%s/tests/x.c" line="7"/>
</error>
<error id="zerodiv" severity="error" msg="division by zero">
<location file="%s/src/a.c" line="2"/>
</error>
</results>
""" % (tree, tree))
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\ntests/x.c\n")
            scope = os.path.join(tree, "src") + "/"
            r = self.run_tool(xml, tree, files, scope)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("incomplete analysis: none", r.stdout)
            self.assertIn(
                "incomplete analysis outside scope: syntaxError",
                r.stdout)
            self.assertIn("tests/x.c:7:0 syntaxError", r.stdout)
            # analysis gaps are not findings: only the zerodiv counts
            self.assertIn("findings in scope: 1, outside scope: 0",
                          r.stdout)
            r = self.run_tool(xml, tree, files, scope, verdict=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "1 -")

    def test_no_gaps_says_none(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="zerodiv" severity="error" msg="division by zero">
<location file="%s/src/a.c" line="2"/>
</error>
</results>
""" % tree)
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\n")
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("incomplete analysis: none", r.stdout)
            self.assertIn("incomplete analysis outside scope: none",
                          r.stdout)
            self.assertIn("findings in scope: 1, outside scope: 0",
                          r.stdout)
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/",
                              verdict=True)
            self.assertEqual(r.stdout.strip(), "1 -")

    def test_unreadable_xml_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, "not xml at all")
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\n")
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/")
            self.assertEqual(r.returncode, 1)
            self.assertIn("cannot read r.xml", r.stderr)

