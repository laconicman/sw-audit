"""End-to-end CLI tests on the seeded-defects sample."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import (
    ENGINE, ROOT, SAMPLE_TOOLS, SAMPLE_TREE, SAMPLE_VAV, bash_major,
    read_status, sample_vav_text, san_compilers_on_path, snapshot,
    tools_on_path, write_file)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class SampleCliTest(unittest.TestCase):
    """sw-audit all on the seeded-defects sample: overlay on -> exit 1
    with the seeded defects visible; overlay off -> cppcheck FINDINGS
    only; plus the failure modes."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)
        cls._cache = {}
        cls.tree_before = snapshot(SAMPLE_TREE)

    def run_sample(self, key, tree, vav):
        """One engine run per scenario, shared by all assertions."""
        if key in self._cache:
            return self._cache[key]
        base = os.path.join(self.td.name, key)
        out = os.path.join(base, "out")
        work = os.path.join(base, "work")
        r = subprocess.run(
            [ENGINE, "all", "--tree", tree, "--vav", vav,
             "--out", out, "--work", work],
            capture_output=True, text=True, timeout=600)
        self._cache[key] = (r, out)
        return self._cache[key]

    def status_lines(self, out):
        lines = {}
        for ln in read_status(out).splitlines()[1:]:
            parts = ln.split(None, 2)
            if len(parts) >= 2:
                lines[parts[0]] = parts[1]
        return lines

    def test_overlay_on_exit_1(self):
        r, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        self.assertEqual(r.returncode, 1, r.stderr)
        lines = self.status_lines(out)
        self.assertEqual(lines.get("build"), "FINDINGS")
        self.assertEqual(lines.get("cppcheck"), "FINDINGS")
        self.assertEqual(lines.get("tidy"), "FINDINGS")
        self.assertEqual(lines.get("test"), "OK")
        self.assertEqual(lines.get("cov"), "OK")
        self.assertEqual(lines.get("san"), "FAIL")
        self.assertEqual(lines.get("fuzz"), "FINDINGS")
        self.assertEqual(lines.get("symbols"), "OK")
        self.assertEqual(lines.get("scope"), "OK")
        self.assertEqual(lines.get("criteria"), "FAIL")
        self.assertEqual(lines.get("accepted"), "FINDINGS")

    def test_overlay_static_defects_visible(self):
        """Every seeded static defect (S01-S10, see
        seeded-defects-sample/DEFECTS.md) is shown by at least one of
        the detectors named for it. Which of them fires depends on the
        tool versions found, so each row lists alternatives."""
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "cppcheck-summary.txt"),
                  encoding="utf-8") as fh:
            found = fh.read()
        with open(os.path.join(out, "logs", "tidy-summary.txt"),
                  encoding="utf-8") as fh:
            found += fh.read()
        detectors = {
            "S01": ("zerodiv", "clang-analyzer-core.DivideZero"),
            "S02": ("arrayIndexOutOfBounds ",
                    "clang-analyzer-security.ArrayBound"),
            "S03": ("doubleFree", "clang-analyzer-unix.Malloc"),
            "S04": ("nullPointer", "clang-analyzer-core.NullDereference"),
            "S05": ("memleak", "clang-analyzer-unix.Malloc"),
            "S06": ("unusedFunction",),
            "S07": ("bugprone-use-after-move", "accessMoved"),
            "S08": ("bufferAccessOutOfBounds",
                    "DeprecatedOrUnsafeBufferHandling"),
            "S09": ("arrayIndexOutOfBoundsCond",),
            "S10": ("modernize-use-nullptr",),
        }
        for defect, needles in detectors.items():
            self.assertTrue(any(n in found for n in needles),
                            "%s: none of %s reported" % (defect, needles))

    def test_overlay_warnings_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "build-warnings.txt"),
                  encoding="utf-8") as fh:
            warnings = fh.read()
        self.assertIn("unused", warnings)
        self.assertIn("signedness", warnings)
        self.assertIn("fall through", warnings)

    def test_overlay_san_reports_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "san-summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        for needle in ("heap-use-after-free", "detected memory leaks",
                       "shift exponent", "signed integer overflow",
                       "defects.c"):
            self.assertIn(needle, summary)
        # the OOB read is reported either as ASan heap-buffer-overflow
        # or, when UBSan's object-size check fires first, as an
        # 'insufficient space' runtime error - both are sanitizer hits
        self.assertTrue(
            "heap-buffer-overflow" in summary
            or "insufficient space" in summary, summary)
        # no absolute paths or addresses leak into the summary
        self.assertNotIn(self.td.name, summary)
        self.assertNotIn("0x", summary.replace("0xADDR", ""))

    def test_overlay_metrics(self):
        """The step records carry the contract metrics on real
        numbers: build warnings > 0, cppcheck findings equal the
        detail's count, test counts sum sensibly."""
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)

        def rec(name):
            with open(os.path.join(out, "records", name + ".json"),
                      encoding="utf-8") as fh:
                return json.load(fh)

        build = rec("build")
        self.assertGreater(build["metrics"]["warnings"], 0)
        cpp = rec("cppcheck")
        with open(os.path.join(out, "status.txt"),
                  encoding="utf-8") as fh:
            status = fh.read()
        m = re.search(
            r"^cppcheck\s+FINDINGS\s+findings in scope: (\d+)",
            status, re.M)
        self.assertIsNotNone(m)
        # the metric counts the findings list's lines; the detail
        # counts raw in-scope reports, which can be more when a
        # report repeats a finding (same file:line:rule:message)
        with open(os.path.join(out, "findings", "cppcheck.jsonl"),
                  encoding="utf-8") as fh:
            listed = [ln for ln in fh if ln.strip()]
        self.assertEqual(cpp["metrics"]["findings"], len(listed))
        self.assertLessEqual(cpp["metrics"]["findings"],
                             int(m.group(1)))
        t = rec("test")["metrics"]
        self.assertGreater(t["tests"], 0)
        self.assertGreaterEqual(
            t["tests"], t["failures"] + t["errors"] + t["skipped"])

    def test_overlay_findings_lists(self):
        """build, cppcheck and tidy each leave findings/<step>.jsonl:
        it is record evidence, the findings metric equals its line
        count, every listed file exists in the tree, and the objects
        carry exactly the documented keys in sorted order."""
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)

        def rec(name):
            with open(os.path.join(out, "records", name + ".json"),
                      encoding="utf-8") as fh:
                return json.load(fh)

        for step, tool in (("build", "compiler"),
                           ("cppcheck", "cppcheck"),
                           ("tidy", "clang-tidy")):
            with self.subTest(step=step):
                rel = "findings/%s.jsonl" % step
                path = os.path.join(out, rel)
                self.assertTrue(os.path.isfile(path), rel)
                with open(path, encoding="utf-8") as fh:
                    rows = [json.loads(ln) for ln in fh if ln.strip()]
                self.assertGreater(len(rows), 0, rel)
                r = rec(step)
                self.assertEqual(r["metrics"]["findings"], len(rows))
                ev = {e["path"]: e for e in r["evidence"]}
                self.assertIn(rel, ev)
                with open(path, "rb") as fh:
                    data = fh.read()
                self.assertEqual(
                    ev[rel]["sha256"],
                    hashlib.sha256(data).hexdigest())
                keys = {"fingerprint", "tool", "rule", "file",
                        "line", "col", "message"}
                tuples = []
                for f in rows:
                    self.assertEqual(set(f), keys)
                    self.assertEqual(f["tool"], tool)
                    self.assertRegex(f["fingerprint"],
                                     r"^[0-9a-f]{32}$")
                    if f["file"] != "-":
                        self.assertTrue(
                            os.path.isfile(
                                os.path.join(SAMPLE_TREE, f["file"])),
                            "%s: %s" % (rel, f["file"]))
                    self.assertIsInstance(f["col"], int)
                    tuples.append((f["file"], f["line"], f["col"],
                                   f["rule"], f["message"]))
                self.assertEqual(tuples, sorted(tuples))

    def test_overlay_accepted_summary(self):
        """The accepted step splits the run's findings against the
        sample's accepted.toml. Counts of matched entries depend on
        the tool versions, so only the structure and the
        demonstration stale entry are pinned."""
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "accepted-summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        self.assertIn("accepted list: 5 entries", summary)
        self.assertRegex(
            summary,
            r"new: \d+, accepted: \d+, known defects: \d+, "
            r"stale: \d+")
        for section in ("new findings:", "accepted entries:",
                        "known defects:", "stale entries:",
                        "remarks:"):
            self.assertIn(section, summary)
        # the demonstration stale entry matches no finding on any
        # tool version
        self.assertIn("0" * 32, summary)

    def test_overlay_coverage_gaps_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "coverage", "summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        self.assertIn("def_cov_never_called", summary)
        self.assertIn("defects.c", summary)
        with open(os.path.join(out, "logs", "test-summary.txt"),
                  encoding="utf-8") as fh:
            self.assertIn("tests 9, failures 0", fh.read())

    def test_overlay_tree_unchanged(self):
        # the snapshot in setUpClass predates every sample run
        self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        self.assertEqual(snapshot(SAMPLE_TREE), self.tree_before)

    def test_space_in_tree_path_summaries_identical(self):
        """A tree path containing spaces yields the same summaries as
        the space-free run - sanitizer frame locations stay
        tree-relative."""
        tree = os.path.join(self.td.name, "dir with space", "tree")
        os.makedirs(os.path.dirname(tree))
        shutil.copytree(SAMPLE_TREE, tree)
        r, out = self.run_sample("space", tree, SAMPLE_VAV)
        self.assertEqual(r.returncode, 1, r.stderr)
        _, out0 = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        for rel in ("status.txt", "logs/build-warnings.txt",
                    "logs/test-summary.txt", "coverage/summary.txt",
                    "logs/san-summary.txt", "logs/fuzz-summary.txt",
                    "logs/probe-summary.txt",
                    "logs/cppcheck-summary.txt",
                    "logs/tidy-summary.txt",
                    "logs/symbols-summary.txt",
                    "logs/scope-summary.txt",
                    "logs/criteria-summary.txt",
                    "logs/accepted-summary.txt",
                    "sast/cppcheck-files.txt", "sast/tidy-files.txt"):
            with open(os.path.join(out, rel), encoding="utf-8") as fh:
                new = fh.read()
            with open(os.path.join(out0, rel), encoding="utf-8") as fh:
                old = fh.read()
            self.assertEqual(new, old, rel)

    def test_overlay_off_clean(self):
        """Overlay off: cppcheck reads every translation unit of the
        build, so the library API's callers in tests/ and app/ are
        seen and the tree is finding-free - every step OK, exit 0."""
        vav = os.path.join(self.td.name, "vav-off")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include"]))
        # analyse covers src+include only, so everything under app/,
        # defects/ and tests/ is outside the reported scope: the
        # policy tolerates it all, and locker-app is the product
        # binary no CTest test runs
        write_file(os.path.join(vav, "policy.toml"), """\
[[scope.unanalysed]]
path = "app"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.unanalysed]]
path = "defects"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.unanalysed]]
path = "tests"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.uncovered]]
path = "app"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.uncovered]]
path = "defects"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.uncovered]]
path = "tests"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.untested]]
path = "locker-app"
date = 2026-12-15
reason = "product binary no CTest test runs"
""")
        r, out = self.run_sample("off", SAMPLE_TREE, vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        for verdict in self.status_lines(out).values():
            self.assertEqual(verdict, "OK")

    def test_build_failure_errors_later_steps(self):
        tree = os.path.join(self.td.name, "tree-broken")
        shutil.copytree(SAMPLE_TREE, tree)
        locker = os.path.join(tree, "src", "locker.c")
        with open(locker, "a", encoding="utf-8") as fh:
            fh.write("\nthis is not valid c\n")
        vav = os.path.join(self.td.name, "vav-broken")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include"]))
        r, out = self.run_sample("broken", tree, vav)
        self.assertEqual(r.returncode, 2, r.stderr)
        lines = self.status_lines(out)
        self.assertEqual(lines.get("build"), "ERROR")
        for step in ("test", "cov", "san"):
            self.assertNotEqual(lines.get(step), "OK", step)

    def test_reference_compare(self):
        """compare the overlay-on run against the committed reference:
        0 on a machine with the recorded tool versions, 2 'not
        comparable' on any other - never 1."""
        ref = os.path.join(ROOT, "seeded-defects-sample", "reference",
                           "ubuntu-26.04")
        if not os.path.isdir(ref):
            self.skipTest("no committed reference")
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        c = subprocess.run(
            [ENGINE, "compare", "--out", out, "--ref", ref],
            capture_output=True, text=True, timeout=120)
        self.assertIn(c.returncode, (0, 2), c.stderr + c.stdout)
        if c.returncode == 2:
            self.assertIn("not comparable", c.stderr)

    def test_failing_test_fails_step(self):
        tree = os.path.join(self.td.name, "tree-failtest")
        shutil.copytree(SAMPLE_TREE, tree)
        test_c = os.path.join(tree, "tests", "test_locker.c")
        with open(test_c, encoding="utf-8") as fh:
            content = fh.read()
        with open(test_c, "w", encoding="utf-8") as fh:
            fh.write(content.replace("    return 0;",
                                     "    CHECK(0);\n    return 0;", 1))
        vav = os.path.join(self.td.name, "vav-failtest")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include", "defects"],
                                   ["-DLOCKER_DEFECTS=ON"]))
        # same scope picture as the committed sample: app/ and tests/
        # are compiled but outside analyse, locker-app runs no test
        write_file(os.path.join(vav, "policy.toml"), """\
[[scope.unanalysed]]
path = "app"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.unanalysed]]
path = "tests"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.uncovered]]
path = "app"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.uncovered]]
path = "tests"
date = 2026-12-15
reason = "outside analyse for the test"
[[scope.untested]]
path = "locker-app"
date = 2026-12-15
reason = "product binary no CTest test runs"
""")
        # a failing test is a failed run, not a missing one: 'all'
        # exits 1, test and cov both FAIL (coverage is still measured),
        # and no step reports ERROR
        r, out = self.run_sample("failtest", tree, vav)
        self.assertEqual(r.returncode, 1, r.stderr + read_status(out))
        lines = self.status_lines(out)
        self.assertEqual(lines.get("test"), "FAIL")
        self.assertEqual(lines.get("cov"), "FAIL")
        for verdict in lines.values():
            self.assertNotEqual(verdict, "ERROR")

