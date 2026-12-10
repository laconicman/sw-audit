#!/usr/bin/env python3
"""Tests for tools/corpus_cov.py - corpus coverage of a gcovr JSON
report: function attribution, exclusions, staleness and the growth
verdict, all on small fixtures."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "tools", "corpus_cov.py")


def fn(name, lineno, count=0, demangled=None):
    entry = {"name": name, "lineno": lineno,
             "execution_count": count, "returned_count": count,
             "blocks_percent": 0.0}
    if demangled is not None:
        entry["demangled_name"] = demangled
    return entry


def branch(count, throw=False):
    return {"blockno": 1, "count": count, "fallthrough": True,
            "throw": throw}


def line(n, count=0, branches=None):
    return {"line_number": n, "count": count,
            "branches": branches or []}


def fentry(path, functions, lines):
    return {"file": path, "functions": functions, "lines": lines}


def report(*files):
    return {"files": list(files), "gcovr/format_version": "0.8"}


class CorpusCovTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = self.td.name

    def write_report(self, data, name="unit.json"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        return path

    def write_tsv(self, rows, name="excluded.tsv"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            for t, f, l, r in rows:
                fh.write(f"{t}\t{f}\t{l}\t{r}\n")
        return path

    def run_cov(self, *args):
        return subprocess.run(
            [sys.executable, SCRIPT, *args],
            capture_output=True, text=True, timeout=30)

    def metrics(self, path, *extra):
        r = self.run_cov(path, "--metrics", *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = {}
        for ln in r.stdout.splitlines():
            name, _, value = ln.partition("\t")
            out[name] = value
        return out

    # a.c: fa at line 10 (covered), fb at line 20 (not covered);
    # line 5 sits before the first function and belongs to none
    TWO_FN = report(fentry(
        "src/a.c",
        [fn("fa", 10, 1), fn("fb", 20, 0)],
        [line(5, 1), line(10, 1),
         line(15, 0, [branch(1), branch(0)]),
         line(20, 1), line(25, 0)]))

    def test_function_restriction_splits_at_second_start(self):
        path = self.write_report(self.TWO_FN)
        m = self.metrics(path, "--functions", "fa")
        # only lines 10 and 15 are fa's: line 5 is before the first
        # function, 20 and 25 belong to fb
        self.assertEqual(m["lines_covered"], "1")
        self.assertEqual(m["lines_total"], "2")
        self.assertEqual(m["branches_covered"], "1")
        self.assertEqual(m["branches_total"], "2")
        self.assertEqual(m["functions_covered"], "1")
        self.assertEqual(m["functions_total"], "1")
        m = self.metrics(path, "--functions", "fb")
        self.assertEqual(m["lines_covered"], "1")
        self.assertEqual(m["lines_total"], "2")
        self.assertEqual(m["branches_total"], "0")
        self.assertEqual(m["functions_covered"], "0")

    def test_line_before_first_function_is_no_denominator(self):
        path = self.write_report(self.TWO_FN)
        # with every function selected the pre-function line 5 still
        # belongs to none of them
        m = self.metrics(path, "--functions", "fa,fb")
        self.assertEqual(m["lines_total"], "4")
        self.assertEqual(m["lines_covered"], "2")

    def test_same_line_group(self):
        # fa and fb start on the same line: one group - a declared
        # name matching either selects the group's lines, but only
        # the matched entries count as functions
        data = report(fentry(
            "src/a.c",
            [fn("fa", 10, 1), fn("fb", 10, 0)],
            [line(10, 1), line(15, 0)]))
        path = self.write_report(data)
        m = self.metrics(path, "--functions", "fb")
        self.assertEqual(m["lines_total"], "2")
        self.assertEqual(m["functions_total"], "1")
        self.assertEqual(m["functions_covered"], "0")
        m = self.metrics(path, "--functions", "fa,fb")
        self.assertEqual(m["functions_total"], "2")
        self.assertEqual(m["functions_covered"], "1")

    def test_name_in_two_files_selects_both(self):
        data = report(
            fentry("src/a.c", [fn("shared", 5, 1)],
                   [line(5, 1), line(9, 0)]),
            fentry("src/b.c", [fn("shared", 7, 0)],
                   [line(7, 0), line(8, 1)]))
        path = self.write_report(data)
        m = self.metrics(path, "--functions", "shared")
        # a.c: lines 5,9 ; b.c: lines 7,8 -> 4 lines, 2 covered
        self.assertEqual(m["lines_total"], "4")
        self.assertEqual(m["lines_covered"], "2")
        self.assertEqual(m["functions_total"], "2")
        self.assertEqual(m["functions_covered"], "1")

    def test_missing_function_is_exit_2(self):
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa,ghost")
        self.assertEqual(r.returncode, 2)
        self.assertIn("ghost", r.stderr)

    def test_no_functions_means_everything_reported(self):
        path = self.write_report(self.TWO_FN)
        m = self.metrics(path)
        # every reported line, including the pre-function line 5
        self.assertEqual(m["lines_total"], "5")
        self.assertEqual(m["lines_covered"], "3")
        self.assertEqual(m["branches_total"], "2")
        self.assertEqual(m["functions_total"], "2")

    def test_exclusion_applied(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 15, "unreachable")])
        m = self.metrics(path, "--functions", "fa",
                         "--excluded", tsv, "--target", "t")
        # line 15 and its two branches leave the denominators
        self.assertEqual(m["lines_total"], "1")
        self.assertEqual(m["lines_covered"], "1")
        self.assertEqual(m["branches_total"], "0")
        self.assertEqual(m["excluded_lines"], "1")
        self.assertEqual(m["stale_exclusions"], "0")

    def test_exclusion_stale_by_covered(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 10, "was uncovered")])
        m = self.metrics(path, "--functions", "fa",
                         "--excluded", tsv, "--target", "t")
        # still removed from the denominator, but flagged stale
        self.assertEqual(m["lines_total"], "1")
        self.assertEqual(m["stale_exclusions"], "1")
        self.assertEqual(m["excluded_lines"], "1")

    def test_exclusion_stale_by_not_a_line(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 99, "gone")])
        m = self.metrics(path, "--functions", "fa",
                         "--excluded", tsv, "--target", "t")
        self.assertEqual(m["excluded_lines"], "0")
        self.assertEqual(m["stale_exclusions"], "1")
        self.assertEqual(m["lines_total"], "2")

    def test_exclusion_stale_by_unattributed_line(self):
        # line 5 is instrumented but belongs to no function - not a
        # line of the target's functions
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 5, "pre-function")])
        m = self.metrics(path, "--functions", "fa",
                         "--excluded", tsv, "--target", "t")
        self.assertEqual(m["stale_exclusions"], "1")
        self.assertEqual(m["excluded_lines"], "0")

    def test_exclusion_other_target_ignored(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("other", "src/a.c", 15, "r")])
        m = self.metrics(path, "--functions", "fa",
                         "--excluded", tsv, "--target", "t")
        self.assertEqual(m["excluded_lines"], "0")
        self.assertEqual(m["stale_exclusions"], "0")
        self.assertEqual(m["lines_total"], "2")

    def test_excluded_and_target_go_together(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 15, "r")])
        for extra in (("--excluded", tsv), ("--target", "t")):
            with self.subTest(extra=extra):
                r = self.run_cov(path, *extra)
                self.assertEqual(r.returncode, 2)

    def test_demangled_name_matching(self):
        # gcovr 7.x prints C++ signatures inside name; a declared
        # bare qualified name matches up to the first '('
        data = report(fentry(
            "src/a.cpp",
            [fn("ns::f()", 10, 1, demangled="ns::f(int)"),
             fn("ns::g()", 20, 0, demangled="ns::g(int)")],
            [line(10, 1), line(20, 0)]))
        path = self.write_report(data)
        m = self.metrics(path, "--functions", "ns::f")
        self.assertEqual(m["functions_total"], "1")
        self.assertEqual(m["functions_covered"], "1")
        self.assertEqual(m["lines_total"], "1")
        # the full demangled form also matches
        m = self.metrics(path, "--functions", "ns::g(int)")
        self.assertEqual(m["functions_total"], "1")

    def test_template_instantiation_name_matching(self):
        # a declared 'ns::parse' must match demangled
        # 'int ns::parse<int>(int)': the bare qualified name - cut
        # at the first '(' outside <...>, every <...> group removed,
        # last whitespace token - is a candidate too
        data = report(fentry(
            "src/a.cpp",
            [fn("_ZN2ns5parseIiEEvT_", 10, 1,
                demangled="int ns::parse<int>(int)"),
             fn("_ZN1a1bISt6vectorIiEE3runEi", 20, 0,
                demangled="void a::b<std::vector<int> >::run(int)")],
            [line(10, 1), line(20, 0)]))
        path = self.write_report(data)
        m = self.metrics(path, "--functions", "ns::parse")
        self.assertEqual(m["functions_total"], "1")
        self.assertEqual(m["functions_covered"], "1")
        self.assertEqual(m["lines_total"], "1")
        m = self.metrics(path, "--functions", "a::b::run")
        self.assertEqual(m["functions_total"], "1")
        self.assertEqual(m["lines_total"], "1")
        # a plain C name is unchanged
        data = report(fentry(
            "src/a.c", [fn("demo_sum", 4, 1)], [line(4, 1)]))
        path = self.write_report(data, "c.json")
        m = self.metrics(path, "--functions", "demo_sum")
        self.assertEqual(m["functions_total"], "1")

    def test_operator_name_does_not_crash(self):
        # operator< and operator() carry '<' and '(' that are not
        # template/argument delimiters: the bare-name extraction
        # must not crash and the tool still answers
        data = report(fentry(
            "src/a.cpp",
            [fn("_ZNK2ns1AltERKS0_", 10, 1,
                demangled="bool ns::A::operator<(ns::A const&) const"),
             fn("_ZN2ns1AclERKS0_", 20, 0,
                demangled="ns::A ns::A::operator()(int) const"),
             fn("plain", 30, 1)],
            [line(10, 1), line(20, 0), line(30, 1)]))
        path = self.write_report(data)
        m = self.metrics(path, "--functions", "plain")
        self.assertEqual(m["functions_total"], "1")
        r = self.run_cov(path)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_metrics_prefix(self):
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa", "--metrics",
                         "--prefix", "seed_cov_")
        self.assertEqual(r.returncode, 0, r.stderr)
        names = [ln.split("\t")[0] for ln in r.stdout.splitlines()]
        self.assertIn("seed_cov_lines_covered", names)
        self.assertIn("seed_cov_functions_total", names)
        # the exclusion metrics are never prefixed
        self.assertIn("excluded_lines", names)
        self.assertIn("stale_exclusions", names)
        self.assertNotIn("seed_cov_excluded_lines", names)

    def test_stale_mode_prints_file_line(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 99, "gone"),
                              ("t", "src/a.c", 10, "covered")])
        r = self.run_cov(path, "--functions", "fa", "--stale",
                         "--excluded", tsv, "--target", "t")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(r.stdout.split()),
                         ["src/a.c:10", "src/a.c:99"])

    def test_human_summary_lists_uncovered_and_exclusions(self):
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 25, "out of scope")])
        r = self.run_cov(path, "--functions", "fa,fb",
                         "--excluded", tsv, "--target", "t",
                         )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("corpus coverage: functions fa, fb", r.stdout)
        self.assertIn("  src/a.c:15\n", r.stdout)   # uncovered line
        self.assertIn("untaken branches", r.stdout)
        self.assertIn("  src/a.c:25 - out of scope\n", r.stdout)
        self.assertIn("totals: lines 2/3, branches 1/2, "
                      "functions 1/2", r.stdout)

    # --growth verdicts

    def test_growth_met(self):
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa", "--growth", "2",
                         "--corpus-seed", "5", "--corpus-final", "30")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "met\tcorpus 30 >= 2*5\n")

    def test_growth_unmet_names_ratio_and_coverage(self):
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa", "--growth", "2",
                         "--corpus-seed", "5", "--corpus-final", "8",
                         "--waived-at-lines", "90")
        self.assertEqual(r.returncode, 0, r.stderr)
        state, detail = r.stdout.rstrip("\n").split("\t")
        self.assertEqual(state, "unmet")
        self.assertIn("8/5", detail)
        self.assertIn("1.60x", detail)
        self.assertIn("lines 1/2", detail)

    def test_growth_waived(self):
        # fa's lines: 10 covered, 15 not -> 1/2 = 50 %; waive at 50
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa", "--growth", "2",
                         "--corpus-seed", "5", "--corpus-final", "8",
                         "--waived-at-lines", "50")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "waived\tgrowth waived: lines 1/2 (50.00 %) >= 50 %\n")

    def test_growth_waiver_not_reached_is_unmet(self):
        path = self.write_report(self.TWO_FN)
        r = self.run_cov(path, "--functions", "fa", "--growth", "2",
                         "--corpus-seed", "5", "--corpus-final", "8",
                         "--waived-at-lines", "90")
        state, detail = r.stdout.rstrip("\n").split("\t")
        self.assertEqual(state, "unmet")
        self.assertIn("50.00 %", detail)

    def test_growth_cannot_evaluate_on_zero_total(self):
        # every attributed line excluded -> lines_total 0 with a
        # waiver needed: cannot evaluate
        path = self.write_report(self.TWO_FN)
        tsv = self.write_tsv([("t", "src/a.c", 10, "a"),
                              ("t", "src/a.c", 15, "b")])
        r = self.run_cov(path, "--functions", "fa", "--growth", "2",
                         "--corpus-seed", "5", "--corpus-final", "8",
                         "--waived-at-lines", "90",
                         "--excluded", tsv, "--target", "t")
        self.assertEqual(r.returncode, 0, r.stderr)
        state, detail = r.stdout.rstrip("\n").split("\t")
        self.assertEqual(state, "cannot-evaluate")
        self.assertIn("cannot", detail)

    def test_growth_decimal_exact(self):
        # 2.5*3 = 7.5: final 7 fails, final 8 passes - no float drift
        path = self.write_report(self.TWO_FN)
        for final, want in (("7", "unmet"), ("8", "met")):
            with self.subTest(final=final):
                r = self.run_cov(path, "--functions", "fa",
                                 "--growth", "2.5",
                                 "--corpus-seed", "3",
                                 "--corpus-final", final)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(r.stdout.startswith(want + "\t"),
                                r.stdout)

    def test_growth_args_validation(self):
        path = self.write_report(self.TWO_FN)
        bad = [
            # corpus counts without --growth
            ("--corpus-seed", "5"),
            # --growth without the counts
            ("--growth", "2"),
            ("--growth", "2", "--corpus-seed", "5"),
            # growth below 1, not a number
            ("--growth", "0.5", "--corpus-seed", "5",
             "--corpus-final", "9"),
            ("--growth", "x", "--corpus-seed", "5",
             "--corpus-final", "9"),
            # waived out of range
            ("--growth", "2", "--corpus-seed", "5",
             "--corpus-final", "9", "--waived-at-lines", "101"),
            ("--growth", "2", "--corpus-seed", "5",
             "--corpus-final", "9", "--waived-at-lines", "-1"),
            # two modes at once
            ("--growth", "2", "--corpus-seed", "5",
             "--corpus-final", "9", "--metrics"),
            ("--metrics", "--stale"),
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                r = self.run_cov(path, "--functions", "fa", *extra)
                self.assertEqual(r.returncode, 2, extra)

    def test_bad_excluded_tsv_rejected(self):
        path = self.write_report(self.TWO_FN)
        for content in ("only\tthree\n",
                        "t\tf\tx\tr\n",
                        "t\tf\t0\tr\n",
                        "t\tf\t-1\tr\n"):
            with self.subTest(content=content):
                tsv = os.path.join(self.dir, "bad.tsv")
                with open(tsv, "w", encoding="utf-8") as fh:
                    fh.write(content)
                r = self.run_cov(path, "--functions", "fa",
                                 "--excluded", tsv, "--target", "t")
                self.assertEqual(r.returncode, 2)

    def test_unreadable_report_rejected(self):
        r = self.run_cov(os.path.join(self.dir, "nope.json"))
        self.assertEqual(r.returncode, 2)
        bad = os.path.join(self.dir, "bad.json")
        with open(bad, "w") as fh:
            fh.write("not json")
        r = self.run_cov(bad)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
