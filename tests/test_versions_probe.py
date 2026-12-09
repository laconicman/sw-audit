"""versions and probe step CLI tests."""

import json
import os
import shutil
import tempfile
import unittest

from helpers import (
    EngineTestCase, FIXTURE_TREE, FIXTURE_VAV, PROBE_TOOLS,
    VERSIONS_TOOLS, bash_major, io_args, path_without, read_status,
    san_compilers_on_path, snapshot, tools_on_path, write_shim)


@unittest.skipUnless(bash_major() >= 4,
    "sw-audit needs bash >= 4")
class VersionsProbeTest(EngineTestCase):
    """versions and probe steps."""
    def test_versions_broken_tool(self):
        """A tool that prints no version makes versions ERROR while the
        log is still written."""
        needed = [t for t in VERSIONS_TOOLS if t != "cppcheck"]
        if not tools_on_path(needed):
            self.skipTest("versions tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "cppcheck", "#!/bin/sh\nexit 1\n")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "versions", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("versions", status)
            self.assertIn("ERROR", status)
            self.assertIn("no version from:", status)
            self.assertIn("cppcheck", status)
            log = os.path.join(out, "logs", "versions.txt")
            self.assertTrue(os.path.exists(log))
            with open(log, encoding="utf-8") as fh:
                self.assertIn("cppcheck", fh.read())

    def test_versions_records_build_environment(self):
        """versions.txt records the build environment: the fixed
        BUILD_ENV_VARS list always (empty when unset) and every
        CMAKE_* variable, sorted by name."""
        needed = VERSIONS_TOOLS + ["clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("versions tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            env = dict(os.environ, CC="cc-probe",
                       CXXFLAGS="-O2 -DPROBE=1",
                       CMAKE_BUILD_TYPE="Debug",
                       CMAKE_PROBE_VAR="yes")
            env.pop("CPPFLAGS", None)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "versions", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "logs", "versions.txt"),
                      encoding="utf-8") as fh:
                text = fh.read()
            for name in ("CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS",
                         "LDFLAGS", "CPATH", "C_INCLUDE_PATH",
                         "CPLUS_INCLUDE_PATH", "LIBRARY_PATH"):
                self.assertIn("  %s=" % name, text)
            self.assertIn("  CC=cc-probe\n", text)
            self.assertIn("  CXXFLAGS=-O2 -DPROBE=1\n", text)
            self.assertIn("  CPPFLAGS=\n", text)
            self.assertIn("  CMAKE_BUILD_TYPE=Debug\n", text)
            self.assertIn("  CMAKE_PROBE_VAR=yes\n", text)
            self.assertLess(text.index("  CMAKE_BUILD_TYPE="),
                            text.index("  CMAKE_PROBE_VAR="))

    def test_probe_silent_detectors(self):
        """A cppcheck that prints nothing makes its lines SILENT and the
        step ERROR; rerunning into the same --out stays SILENT (no stale
        evidence)."""
        # the first run must succeed with the real tools, cppcheck included
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "cppcheck", "#!/bin/sh\nexit 0\n")
            env = dict(os.environ, SAN_LEAKS="1")
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            summary_path = os.path.join(out, "logs", "probe-summary.txt")

            # a clean run first: the same --out must not let the next
            # run inherit 'fired' verdicts from stale logs
            r = self.run_engine("probe", *args)
            self.assertEqual(r.returncode, 0, r.stderr)

            r = self.run_engine("probe", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(summary_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            saw_cppcheck = False
            for ln in lines:
                parts = ln.split()
                if len(parts) < 3:
                    continue
                detector, verdict = parts[1], parts[2]
                if detector == "cppcheck":
                    saw_cppcheck = True
                    self.assertEqual(verdict, "SILENT", ln)
                elif detector == "lsan":
                    self.assertIn(verdict, ("fired", "off"), ln)
                else:
                    self.assertEqual(verdict, "fired", ln)
            self.assertTrue(saw_cppcheck)
            status = read_status(out)
            self.assertIn("probe", status)
            self.assertIn("ERROR", status)
            self.assertIn("silent detectors", status)

            # a sanitizer compiler that cannot build leaves no runtime
            # log at all: the san detectors must be SILENT, not fed by
            # the previous run's logs
            badcc = write_shim(shim, "badcc", "#!/bin/sh\nexit 1\n")
            env2 = dict(os.environ, SAN_LEAKS="1")
            env2["SAN_CC"] = badcc
            r = self.run_engine("probe", *args, env=env2)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(summary_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            saw_san = False
            for ln in lines:
                parts = ln.split()
                if len(parts) < 3:
                    continue
                detector, verdict = parts[1], parts[2]
                if detector in ("asan", "ubsan", "lsan", "replay"):
                    saw_san = True
                    self.assertEqual(verdict, "SILENT", ln)
                else:
                    self.assertEqual(verdict, "fired", ln)
            self.assertTrue(saw_san)
            self.assertIn("silent detectors", read_status(out))

    def test_probe_missing_tool_clears_evidence(self):
        """A probe rerun that fails need_tools must not keep the
        previous run's evidence: fresh_evidence runs first, so the
        ERROR record lists no stale probe-summary.txt."""
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            summary_path = os.path.join(out, "logs", "probe-summary.txt")
            r = self.run_engine("probe", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(os.path.exists(summary_path))
            shim = path_without(td, {"gcovr"})
            env = dict(os.environ, PATH=shim)
            r = self.run_engine("probe", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("probe", status)
            self.assertIn("ERROR", status)
            self.assertIn("missing tools:", status)
            self.assertFalse(os.path.exists(summary_path))
            with open(os.path.join(out, "records", "probe.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(rec["verdict"], "ERROR")
            self.assertNotIn(
                "logs/probe-summary.txt",
                [e["path"] for e in rec["evidence"]])

    def test_probe_runs_in_work_dir(self):
        """Built probe binaries run inside --work with core dumps off:
        the caller's directory (here a copy of the tree) stays clean."""
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            before = snapshot(tree)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "probe", *io_args(tree, FIXTURE_VAV, out, work),
                cwd=tree)
            self.assertEqual(r.returncode, 0, r.stderr)
            # nothing was written into the caller's directory
            self.assertEqual(before, snapshot(tree))
            for dirpath, _dirnames, filenames in os.walk(tree):
                for fn in filenames:
                    self.assertFalse(fn.startswith("core"),
                                     os.path.join(dirpath, fn))
            # coverage data landed under --work
            gcda = [os.path.join(dp, fn)
                    for dp, _dn, fns in os.walk(work)
                    for fn in fns if fn.endswith(".gcda")]
            self.assertTrue(gcda, "no .gcda under --work")

    def test_probe_run_has_no_abort_noise(self):
        """The sanitizer probes abort by design; run_in keeps the
        shell's job-death notices off the engine's stderr while the
        reports themselves still land in the run logs."""
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "probe", *self.fixture_args(out, work))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("Aborted", r.stderr)
            self.assertNotIn("core dumped", r.stderr)
            # nothing of the command's own output was lost: the
            # sanitizer reports are still in the run logs
            for probe in ("p_oob", "p_leak", "p_uaf"):
                with open(os.path.join(
                        out, "logs", "probe", "san-%s.log" % probe),
                        encoding="utf-8") as fh:
                    self.assertIn("Sanitizer", fh.read())

