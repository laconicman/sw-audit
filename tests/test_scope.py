#!/usr/bin/env python3
"""scope step tests: tools/scope.py on synthetic inputs, plus
engine-gated runs of the step itself."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import (
    FIXTURE_TREE, FIXTURE_VAV, ROOT, SAMPLE_TOOLS, EngineTestCase,
    bash_major, read_status, san_compilers_on_path, tools_on_path,
    write_file)

SCOPE_PY = os.path.join(ROOT, "tools", "scope.py")


def depfile_text(tu_abs, prereqs):
    """A CMake Makefile-generator *.o.d: target, backslash
    continuations, one prerequisite per line."""
    lines = ["CMakeFiles/t.dir/%s.o: \\" % os.path.basename(tu_abs)]
    for i, pre in enumerate(prereqs):
        tail = " \\" if i < len(prereqs) - 1 else ""
        lines.append(" %s%s" % (pre, tail))
    return "\n".join(lines) + "\n"


class ScopeToolTest(unittest.TestCase):
    """tools/scope.py with synthetic trees, outputs and builds."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        d = self.td.name
        self.tree = os.path.join(d, "tree")
        self.out = os.path.join(d, "out")
        self.work = os.path.join(d, "work")
        self.build = os.path.join(self.work, "build", "release")
        for sub in (self.tree, self.out, self.build):
            os.makedirs(sub)
        self.exes = []

    def tree_write(self, rel, text="x\n"):
        write_file(os.path.join(self.tree, rel), text)

    def depfile(self, tu, prereqs):
        """tu is tree-relative; prereqs are absolute paths."""
        dep_dir = os.path.join(
            self.build, "CMakeFiles", "t.dir",
            os.path.dirname(tu))
        os.makedirs(dep_dir, exist_ok=True)
        path = os.path.join(dep_dir, os.path.basename(tu) + ".o.d")
        write_file(path, depfile_text(
            os.path.join(self.tree, tu), prereqs))

    def inputs(self, tus, covered=(), ran=("t1",), skipped=(),
               ctest=None, exes=()):
        """The minimal complete input set; kwargs override pieces."""
        write_file(os.path.join(self.out, "sast",
                                "cppcheck-files.txt"),
                   "".join(t + "\n" for t in tus))
        write_file(os.path.join(self.out, "coverage", "unit.json"),
                   json.dumps({"files": [{"file": f} for f in covered],
                               "gcovr/format_version": "0.0"}))
        cases = "".join(
            '<testcase name="%s">%s</testcase>\n' % (
                n, "<skipped/>" if n in skipped else "")
            for n in ran)
        write_file(os.path.join(self.out, "tests", "unit.xml"),
                   "<testsuite>\n" + cases + "</testsuite>\n")
        if ctest is None:
            ctest = {"tests": [
                {"name": n,
                 "command": [os.path.join(self.build, "tool")],
                 "properties": [{"name": "WORKING_DIRECTORY",
                                 "value": self.build}]}
                for n in ran]}
        write_file(os.path.join(self.out, "scope",
                                "ctest-tests.json"),
                   json.dumps(ctest))
        self.exes = list(exes)

    def run_scope(self, *extra, tree=None, work=None):
        args = [sys.executable, SCOPE_PY,
                "--tree", tree or self.tree, "--out", self.out,
                "--work", work or self.work, "--analyse", "src"]
        for e in self.exes:
            args += ["--exe", e]
        args += list(extra)
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=30)

    def verdict(self, r):
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()[0]

    def test_clean_ok(self):
        self.tree_write("src/a.c")
        self.tree_write("src/inc.h")
        a = os.path.join(self.tree, "src", "a.c")
        inc = os.path.join(self.tree, "src", "inc.h")
        self.depfile("src/a.c", [a, inc, "/usr/include/stdio.h"])
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=["tool"])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        self.assertIn("unanalysed\t0", r.stdout)
        self.assertIn("uncovered\t0", r.stdout)
        self.assertIn("untested\t0", r.stdout)
        self.assertIn("tree_files\t2", r.stdout)
        with open(os.path.join(self.out, "logs",
                               "scope-summary.txt")) as fh:
            self.assertIn("tree files: 2", fh.read())

    def test_outside_analyse_is_unanalysed(self):
        self.tree_write("src/a.c")
        self.tree_write("extra/x.c")
        a = os.path.join(self.tree, "src", "a.c")
        x = os.path.join(self.tree, "extra", "x.c")
        self.depfile("src/a.c", [a])
        self.depfile("extra/x.c", [x])
        # x.c is a translation unit cppcheck read, but it sits outside
        # analyse = ["src"]: unanalysed only, it is covered
        self.inputs(["src/a.c", "extra/x.c"],
                    covered=["src/a.c", "extra/x.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 1 unanalysed")
        # tolerated by the directory entry
        r = self.run_scope("--unanalysed", "extra")
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        # and by the exact path
        r = self.run_scope("--unanalysed", "extra/x.c")
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_no_substring_tolerance(self):
        self.tree_write("tests/x.c")
        x = os.path.join(self.tree, "tests", "x.c")
        self.depfile("tests/x.c", [x])
        # outside analyse = ["src"] and absent from coverage: both
        # lists hold it
        self.inputs(["tests/x.c"], covered=[], exes=[])
        # 'tes' is not 'tests' as a path: no tolerance
        r = self.run_scope("--unanalysed", "tes",
                           "--uncovered", "tes")
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 1 unanalysed, 1 uncovered")
        r = self.run_scope("--unanalysed", "tests",
                           "--uncovered", "tests")
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_depfile_header_counts_as_read(self):
        self.tree_write("src/a.c")
        self.tree_write("src/only.h")
        a = os.path.join(self.tree, "src", "a.c")
        only = os.path.join(self.tree, "src", "only.h")
        self.depfile("src/a.c", [a, only])
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        with open(os.path.join(self.out, "scope",
                               "read-files.txt")) as fh:
            self.assertIn("src/only.h", fh.read())

    def test_unincluded_header_is_unanalysed(self):
        self.tree_write("src/a.c")
        self.tree_write("src/lonely.h")
        a = os.path.join(self.tree, "src", "a.c")
        self.depfile("src/a.c", [a])
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 1 unanalysed")

    def test_depfile_continuation_and_escaped_space(self):
        self.tree_write("src/a.c")
        self.tree_write("src/my dir/h h.h")
        a = os.path.join(self.tree, "src", "a.c")
        hdr = os.path.join(self.tree, "src", "my dir", "h h.h")
        dep_dir = os.path.join(self.build, "CMakeFiles", "t.dir",
                               "src")
        os.makedirs(dep_dir, exist_ok=True)
        # hand-written: continuation lines and '\ ' escaped spaces
        write_file(os.path.join(dep_dir, "a.c.o.d"),
                   "CMakeFiles/t.dir/src/a.c.o: \\\n"
                   " %s \\\n"
                   " %s \\\n"
                   " /usr/include/stdio.h\n"
                   % (a, hdr.replace(" ", "\\ ")))
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_unit_without_depfile_is_error(self):
        self.tree_write("src/a.c")
        self.tree_write("src/b.c")
        a = os.path.join(self.tree, "src", "a.c")
        self.depfile("src/a.c", [a])
        self.inputs(["src/a.c", "src/b.c"],
                    covered=["src/a.c", "src/b.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(
            self.verdict(r), "ERROR\tno dependency file for src/b.c")

    def test_no_depfiles_is_cannot_check(self):
        self.tree_write("src/a.c")
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(
            self.verdict(r), "ERROR\tcannot check: dependency files")

    def test_source_absent_from_coverage_is_uncovered(self):
        self.tree_write("src/a.c")
        self.tree_write("src/inc.h")
        a = os.path.join(self.tree, "src", "a.c")
        inc = os.path.join(self.tree, "src", "inc.h")
        self.depfile("src/a.c", [a, inc])
        # only the header is in the report: a.c is uncovered, the
        # header's absence does not count
        self.inputs(["src/a.c"], covered=["src/inc.h"], exes=[])
        r = self.run_scope()
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 1 uncovered")
        r = self.run_scope("--uncovered", "src")
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_executables_not_run_are_untested(self):
        self.tree_write("src/a.c")
        a = os.path.join(self.tree, "src", "a.c")
        self.depfile("src/a.c", [a])
        ctest = {"tests": [
            {"name": "t1",
             "command": [os.path.join(self.build, "tool")],
             "properties": [{"name": "WORKING_DIRECTORY",
                             "value": self.build}]},
            {"name": "t2",
             "command": [os.path.join(self.build, "skippedtool")],
             "properties": [{"name": "WORKING_DIRECTORY",
                             "value": self.build}]}]}
        # t1 ran and passed; t2's only outcome was skipped - its
        # executable still counts as untested
        self.inputs(["src/a.c"], covered=["src/a.c"],
                    ran=("t1", "t2"), skipped=("t2",), ctest=ctest)
        r = self.run_scope("--exe", "tool", "--exe", "other",
                           "--exe", "skippedtool")
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 2 untested")
        r = self.run_scope("--exe", "tool", "--exe", "other",
                           "--exe", "skippedtool",
                           "--untested", "other",
                           "--untested", "skippedtool")
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_missing_inputs_never_ok(self):
        self.tree_write("src/a.c")
        a = os.path.join(self.tree, "src", "a.c")
        self.depfile("src/a.c", [a])
        for missing in ("sast/cppcheck-files.txt",
                        "coverage/unit.json",
                        "tests/unit.xml",
                        "scope/ctest-tests.json"):
            with self.subTest(missing=missing):
                # inputs() rewrites the whole set each round
                self.inputs(["src/a.c"], covered=["src/a.c"],
                            exes=[])
                os.remove(os.path.join(self.out, missing))
                r = self.run_scope()
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(
                    r.stdout.startswith("ERROR\tcannot check:"),
                    r.stdout)

    def test_symlinked_tree_and_work(self):
        """--tree/--work reached through a symlinked parent: depfile
        prerequisites and the ctest command naming the physical paths
        still resolve, and the reverse spelling does too."""
        link = os.path.join(self.td.name, "link")
        os.symlink(self.td.name, link)
        ltree = os.path.join(link, "tree")
        lwork = os.path.join(link, "work")
        self.tree_write("src/a.c")
        a = os.path.join(self.tree, "src", "a.c")
        # the depfile names the physical path while tree/work and the
        # ctest command go through the symlink
        self.depfile("src/a.c", [a])
        lbuild = os.path.join(lwork, "build", "release")
        ctest = {"tests": [
            {"name": "t1",
             "command": [os.path.join(lbuild, "tool")],
             "properties": [{"name": "WORKING_DIRECTORY",
                             "value": lbuild}]}]}
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=["tool"],
                    ctest=ctest)
        r = self.run_scope(tree=ltree, work=lwork)
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        # the reverse: physical args, depfile naming the symlinked
        # spelling
        self.depfile("src/a.c",
                     [os.path.join(ltree, "src", "a.c")])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_duplicate_ctest_names_credit_nothing(self):
        """The JUnit report joins cases by bare name: a name
        registered twice credits no executable whatever the cases
        say; a single registration whose cases all ran is credited."""
        self.tree_write("src/a.c")
        a = os.path.join(self.tree, "src", "a.c")
        self.depfile("src/a.c", [a])
        exe_a = os.path.join(self.build, "exe-a")
        exe_b = os.path.join(self.build, "exe-b")

        def prop():
            return {"name": "WORKING_DIRECTORY", "value": self.build}

        two = {"tests": [
            {"name": "smoke", "command": [exe_a],
             "properties": [prop()]},
            {"name": "smoke", "command": [exe_b],
             "properties": [prop()]}]}
        # one passed case, one skipped namesake: ambiguous
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[],
                    ctest=two)
        write_file(os.path.join(self.out, "tests", "unit.xml"),
                   "<testsuite>\n"
                   '<testcase name="smoke"></testcase>\n'
                   '<testcase name="smoke"><skipped/></testcase>\n'
                   "</testsuite>\n")
        r = self.run_scope("--exe", "exe-a", "--exe", "exe-b")
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 2 untested")
        # both cases passed: still ambiguous by registration count
        write_file(os.path.join(self.out, "tests", "unit.xml"),
                   "<testsuite>\n"
                   '<testcase name="smoke"></testcase>\n'
                   '<testcase name="smoke"></testcase>\n'
                   "</testsuite>\n")
        r = self.run_scope("--exe", "exe-a", "--exe", "exe-b")
        self.assertEqual(
            self.verdict(r),
            "ERROR\tbeyond the policy: 2 untested")
        # a single registration whose case ran is credited
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[],
                    ran=("smoke",),
                    ctest={"tests": [
                        {"name": "smoke", "command": [exe_a],
                         "properties": [prop()]}]})
        r = self.run_scope("--exe", "exe-a", "--exe", "exe-b",
                           "--untested", "exe-b")
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_file_symlink_is_not_a_tree_file(self):
        """A symlinked header is not inventoried: the tree holds only
        the physical target, and a depfile naming either spelling
        reads it."""
        self.tree_write("src/a.c")
        self.tree_write("src/actual.h")
        os.symlink("actual.h",
                   os.path.join(self.tree, "src", "public.h"))
        a = os.path.join(self.tree, "src", "a.c")
        actual = os.path.join(self.tree, "src", "actual.h")
        public = os.path.join(self.tree, "src", "public.h")
        # the depfile names the alias
        self.depfile("src/a.c", [a, public])
        self.inputs(["src/a.c"], covered=["src/a.c"], exes=[])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        with open(os.path.join(self.out, "scope",
                               "tree-files.txt")) as fh:
            inv = fh.read()
        self.assertIn("src/actual.h", inv)
        self.assertNotIn("public.h", inv)
        with open(os.path.join(self.out, "scope",
                               "read-files.txt")) as fh:
            self.assertIn("src/actual.h", fh.read())
        # and the physical spelling gives the same picture
        self.depfile("src/a.c", [a, actual])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")

    def test_tu_spelled_through_symlinked_dir(self):
        """A cppcheck unit spelled through a symlinked directory
        resolves to the physical path its depfile prerequisite
        names."""
        real = os.path.join(self.tree, "src", "real")
        os.makedirs(real)
        write_file(os.path.join(real, "a.c"), "x\n")
        os.symlink("real", os.path.join(self.tree, "src", "alias"))
        a = os.path.join(real, "a.c")
        self.depfile("src/real/a.c", [a])
        # the file list spells the unit through the alias
        self.inputs(["src/alias/a.c"], covered=["src/real/a.c"],
                    exes=[])
        r = self.run_scope()
        self.assertEqual(self.verdict(r), "OK\tscope complete")
        with open(os.path.join(self.out, "scope",
                               "read-files.txt")) as fh:
            self.assertIn("src/real/a.c", fh.read())

    def test_output_deterministic_no_absolute_paths(self):
        self.tree_write("src/a.c")
        self.tree_write("app/x.cpp")
        a = os.path.join(self.tree, "src", "a.c")
        x = os.path.join(self.tree, "app", "x.cpp")
        self.depfile("src/a.c", [a])
        self.depfile("app/x.cpp", [x])
        self.inputs(["src/a.c", "app/x.cpp"],
                    covered=["src/a.c", "app/x.cpp"], exes=[])
        spath = os.path.join(self.out, "logs", "scope-summary.txt")
        r1 = self.run_scope()
        with open(spath, encoding="utf-8") as fh:
            s1 = fh.read()
        r2 = self.run_scope()
        with open(spath, encoding="utf-8") as fh:
            s2 = fh.read()
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertEqual(s1, s2)
        self.assertNotIn(self.td.name, s1)
        self.assertNotIn(self.tree, s1)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class ScopeEngineTest(EngineTestCase):
    """The scope step inside real engine runs."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)

    def fixture_all(self, key, tree, vav):
        base = os.path.join(self.td.name, key)
        out = os.path.join(base, "out")
        work = os.path.join(base, "work")
        r = self.run_engine("all", "--tree", tree, "--vav", vav,
                            "--out", out, "--work", work)
        return r, out, work

    def status_lines(self, out):
        lines = {}
        for ln in read_status(out).splitlines()[1:]:
            parts = ln.split(None, 2)
            if len(parts) >= 2:
                lines[parts[0]] = parts[1]
        return lines

    def test_fixture_all_scope_ok(self):
        """The minimal fixture has no policy.toml: every file is
        analysed, covered and tested, so all three lists are empty."""
        r, out, _work = self.fixture_all("fixture", FIXTURE_TREE,
                                         FIXTURE_VAV)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        lines = self.status_lines(out)
        self.assertEqual(lines.get("scope"), "OK")
        with open(os.path.join(out, "logs", "scope-summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        self.assertIn("tree files: 3", summary)
        self.assertIn("0 beyond the policy", summary)

    def test_orphan_source_errors_then_policy_tolerates(self):
        """An unreferenced source in the tree is beyond an empty
        policy; a policy tolerating it makes the step OK."""
        tree = os.path.join(self.td.name, "tree-orphan")
        shutil.copytree(FIXTURE_TREE, tree)
        write_file(os.path.join(tree, "src", "orphan.c"),
                   "int orphan(void) { return 0; }\n")
        vav = os.path.join(self.td.name, "vav-orphan")
        shutil.copytree(FIXTURE_VAV, vav)
        r, out, _work = self.fixture_all("orphan", tree, vav)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(self.status_lines(out).get("scope"), "ERROR")
        with open(os.path.join(out, "status.txt"),
                  encoding="utf-8") as fh:
            self.assertIn("beyond the policy", fh.read())
        # the same orphan tolerated by exact paths: unanalysed (never
        # compiled) and uncovered (absent from the gcovr report)
        write_file(os.path.join(vav, "policy.toml"), """\
[[scope.unanalysed]]
path = "src/orphan.c"
date = 2026-12-15
reason = "orphan file tolerated for the test"

[[scope.uncovered]]
path = "src/orphan.c"
date = 2026-12-15
reason = "orphan file tolerated for the test"
""")
        r, out, _work = self.fixture_all("orphan-policy", tree, vav)
        self.assertEqual(r.returncode, 0,
                         r.stderr + read_status(out))
        self.assertEqual(self.status_lines(out).get("scope"), "OK")

    def test_invalid_policy_dies_before_steps(self):
        vav = os.path.join(self.td.name, "vav-badpolicy")
        shutil.copytree(FIXTURE_VAV, vav)
        write_file(os.path.join(vav, "policy.toml"),
                   "[scope]\nnot_a_key = []\n")
        out = os.path.join(self.td.name, "bad-out")
        work = os.path.join(self.td.name, "bad-work")
        r = self.run_engine("versions", "--tree", FIXTURE_TREE,
                            "--vav", vav, "--out", out,
                            "--work", work)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("verifier policy", r.stderr)
        self.assertFalse(os.path.exists(out))

    def test_producer_rerun_drops_scope(self):
        """cppcheck, test and cov each feed scope: rerunning one
        alone drops scope's status row, record and evidence; a
        following scope run restores them."""
        r, out, work = self.fixture_all("producers", FIXTURE_TREE,
                                        FIXTURE_VAV)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        args = ("--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
        for step in ("cppcheck", "test", "cov"):
            with self.subTest(producer=step):
                r = self.run_engine(step, *args)
                self.assertIn(r.returncode, (0, 1),
                              step + r.stderr + read_status(out))
                self.assertNotIn("scope", self.status_lines(out))
                self.assertFalse(os.path.exists(
                    os.path.join(out, "records", "scope.json")))
                self.assertFalse(os.path.exists(
                    os.path.join(out, "logs", "scope-summary.txt")))
                r = self.run_engine("scope", *args)
                self.assertEqual(r.returncode, 0,
                                 r.stderr + read_status(out))
                self.assertEqual(
                    self.status_lines(out).get("scope"), "OK")

    def test_scope_single_step_rerun(self):
        """sw-audit scope on a finished --out reruns just the step and
        drops run.json and sealed like any single-step rerun."""
        r, out, work = self.fixture_all("rerun", FIXTURE_TREE,
                                        FIXTURE_VAV)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        self.assertTrue(os.path.exists(os.path.join(out, "sealed")))
        self.assertTrue(os.path.exists(os.path.join(out, "run.json")))
        r = self.run_engine("scope", "--tree", FIXTURE_TREE,
                            "--vav", FIXTURE_VAV, "--out", out,
                            "--work", work)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        self.assertFalse(os.path.exists(os.path.join(out, "sealed")))
        self.assertFalse(os.path.exists(os.path.join(out, "run.json")))
        self.assertEqual(self.status_lines(out).get("scope"), "OK")


if __name__ == "__main__":
    unittest.main()
