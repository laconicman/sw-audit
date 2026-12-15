"""build, test, cov and san step CLI tests."""

import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
import unittest

from helpers import (
    ENGINE, EngineTestCase, FIXTURE_TREE, FIXTURE_VAV, bash_major,
    io_args, make_tree, make_vav, read_status, san_compilers_on_path,
    tools_on_path, write_file, write_shim)


@unittest.skipUnless(bash_major() >= 4,
    "sw-audit needs bash >= 4")
class DynamicStepsTest(EngineTestCase):
    """build, test, cov and san steps."""
    def test_rerun_never_reads_stale_evidence(self):
        """A step removes its evidence before running: a rerun whose
        ctest dies before writing JUnit must ERROR, not OK on the old
        unit.xml - which is deleted too."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("test", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            xml = os.path.join(out, "tests", "unit.xml")
            self.assertTrue(os.path.exists(xml))
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "ctest", "#!/bin/sh\nexit 1\n")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            r = self.run_engine("test", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("no junit report or unreadable", status)
            self.assertFalse(os.path.exists(xml))

    def test_release_build_bound_to_run(self):
        """A build directory is stamped with its run: 'test' on a
        different tree sharing --work refuses the foreign build."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree_a = os.path.join(td, "tree_a")
            shutil.copytree(FIXTURE_TREE, tree_a)
            write_file(os.path.join(tree_a, "marker_a.txt"), "a\n")
            tree_b = os.path.join(td, "tree_b")
            shutil.copytree(FIXTURE_TREE, tree_b)
            write_file(os.path.join(tree_b, "marker_b.txt"), "b\n")
            work = os.path.join(td, "work")
            out_a = os.path.join(td, "out_a")
            r = self.run_engine(
                "build", "--tree", tree_a, "--vav", FIXTURE_VAV,
                "--out", out_a, "--work", work)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            out_b = os.path.join(td, "out_b")
            r = self.run_engine(
                "test", "--tree", tree_b, "--vav", FIXTURE_VAV,
                "--out", out_b, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out_b)
            self.assertIn("release build belongs to another run", status)

    def test_uninstrumented_tree_errors_cov_san(self):
        """A tree that clears CMAKE_C_FLAGS after project() compiles
        without the step markers: cov and san ERROR 'not
        instrumented'."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov/san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "set(CMAKE_C_FLAGS \"\")\n"
                    "add_executable(t src/hello.c)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            for step in ("cov", "san"):
                r = self.run_engine(step, *args)
                self.assertEqual(r.returncode, 2, step + r.stderr)
            verdicts = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    verdicts[parts[0]] = (parts[1],
                                          parts[2] if len(parts) > 2 else "")
            for step in ("cov", "san"):
                self.assertEqual(verdicts[step][0], "ERROR", step)
                self.assertIn("not instrumented", verdicts[step][1])

    def test_fno_sanitize_disables_marker(self):
        """target_compile_options(-fno-sanitize=address) removes
        address from the effective sanitizer set: san ERROR 'not
        instrumented'."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/hello.c)\n"
                    "target_compile_options(t PRIVATE "
                    "-fno-sanitize=address)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "san", *io_args(tree, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("not instrumented", status)

    def test_asm_source_skipped_by_instrumentation_check(self):
        """A .S file is assembled, not instrumented: cov and san count
        it as skipped and proceed instead of ERRORing."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov/san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        if not (shutil.which("as")
                and platform.machine() in ("x86_64", "AMD64")):
            self.skipTest("x86_64 assembler not available")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "enable_testing()\n"
                    "enable_language(ASM)\n"
                    "add_executable(t src/hello.c asm/tramp.S)\n"
                    "add_test(NAME t COMMAND t)\n",
                "src/hello.c":
                    "int asm_helper(void);\n"
                    "int main(void) { return asm_helper(); }\n",
                "asm/tramp.S":
                    "    .text\n"
                    "    .globl asm_helper\n"
                    "    .type asm_helper, @function\n"
                    "asm_helper:\n"
                    "    xorl %eax, %eax\n"
                    "    ret\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            for step in ("cov", "san"):
                r = self.run_engine(step, *args)
                self.assertEqual(r.returncode, 0,
                                 step + r.stderr + read_status(out))
                self.assertIn("skipped: 1 non-C/C++", r.stderr)
                verdicts = {}
                for ln in read_status(out).splitlines()[1:]:
                    parts = ln.split(None, 2)
                    if len(parts) >= 2:
                        verdicts[parts[0]] = parts[1]
                self.assertEqual(verdicts.get(step), "OK", step)

    def test_rebuild_clears_test_evidence(self):
        """A second build wipes the evidence and status of every step
        that consumes the release build (cppcheck, tidy, test,
        symbols): their files are gone and status.txt keeps only the
        build line; a following provenance run is unaffected."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "cppcheck", "nm", "readelf", "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/consumer tools not all on PATH")
        evidence = {
            "test": ["tests/unit.xml"],
            "cppcheck": ["sast/cppcheck.xml",
                         "sast/cppcheck-files.txt",
                         "logs/cppcheck-summary.txt"],
            "tidy": ["logs/tidy-summary.txt", "sast/tidy-files.txt"],
            "symbols": ["logs/symbols-summary.txt",
                        "logs/symbols"],
        }
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step in ("test", "cppcheck", "tidy", "symbols"):
                r = self.run_engine(step, *args)
                self.assertIn(r.returncode, (0, 1),
                              step + r.stderr + read_status(out))
                for rel in evidence[step]:
                    self.assertTrue(
                        os.path.exists(os.path.join(out, rel)),
                        step + ": " + rel)
            lines = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    lines[parts[0]] = parts[1]
            self.assertEqual(
                sorted(lines), ["build", "cppcheck", "symbols", "test",
                                "tidy"])
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step, rels in evidence.items():
                for rel in rels:
                    self.assertFalse(
                        os.path.exists(os.path.join(out, rel)),
                        step + ": " + rel)
            lines = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    lines[parts[0]] = parts[1]
            self.assertEqual(list(lines), ["build"])
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(
                os.path.exists(os.path.join(out, "provenance.txt")))

    def test_disabled_tests_error_dynamic_steps(self):
        """A project whose only test is DISABLED: test, cov and san
        must all ERROR - no tests actually ran."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("dynamic-step tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/hello.c)\n"
                    "enable_testing()\n"
                    "add_test(NAME disabled COMMAND t)\n"
                    "set_tests_properties(disabled PROPERTIES "
                    "DISABLED TRUE)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "all", *io_args(tree, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            verdicts = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    verdicts[parts[0]] = parts[1]
            for step in ("test", "cov", "san"):
                self.assertEqual(verdicts.get(step), "ERROR", step)

    def test_work_build_symlink_escape_refused(self):
        """work/build as a symlink out of --work: build refuses to wipe
        through it and the target's files survive."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            work = os.path.join(td, "work")
            os.makedirs(work)
            escaped = os.path.join(td, "escaped")
            os.makedirs(escaped)
            keep = os.path.join(escaped, "keep.txt")
            write_file(keep, "x\n")
            os.symlink(escaped, os.path.join(work, "build"))
            out = os.path.join(td, "out")
            r = self.run_engine("build", *self.fixture_args(out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("leaves --work", status)
            self.assertTrue(os.path.exists(keep))

    def test_colored_diagnostics_still_parse(self):
        """-fdiagnostics-color=always wraps warnings in escapes; the
        warnings summary must strip them and still report FINDINGS."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            write_file(os.path.join(tree, "CMakeLists.txt"),
                       "cmake_minimum_required(VERSION 3.16)\n"
                       "project(minimal C)\n"
                       "enable_testing()\n"
                       "add_compile_options(-Wall -Wextra "
                       "-fdiagnostics-color=always)\n"
                       "add_executable(hello src/hello.c)\n"
                       "add_test(NAME hello COMMAND hello)\n")
            write_file(os.path.join(tree, "src", "hello.c"),
                       "int main(void) {\n"
                       "    int unused;\n"
                       "    return 0;\n"
                       "}\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "build", *io_args(tree, FIXTURE_VAV, out, work))
            self.assertEqual(r.returncode, 1, r.stderr)
            with open(os.path.join(out, "logs", "build-warnings.txt"),
                      encoding="utf-8") as fh:
                warnings = fh.read()
            self.assertIn("unused variable", warnings)
            self.assertNotIn("\x1b", warnings)

    def test_build_writes_findings_list(self):
        """build's findings list is the unique in-tree warnings as
        JSON Lines: findings == warnings == its line count, the
        -W flag is the rule, and the file is listed as evidence."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            write_file(os.path.join(tree, "CMakeLists.txt"),
                       "cmake_minimum_required(VERSION 3.16)\n"
                       "project(minimal C)\n"
                       "add_compile_options(-Wall -Wextra)\n"
                       "add_executable(hello src/hello.c)\n")
            write_file(os.path.join(tree, "src", "hello.c"),
                       "int main(void) {\n"
                       "    int unused;\n"
                       "    return 0;\n"
                       "}\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "build", *io_args(tree, FIXTURE_VAV, out, work))
            self.assertEqual(r.returncode, 1, r.stderr)
            path = os.path.join(out, "findings", "build.jsonl")
            self.assertTrue(os.path.isfile(path), path)
            with open(path, encoding="utf-8") as fh:
                rows = [json.loads(ln) for ln in fh if ln.strip()]
            self.assertGreater(len(rows), 0)
            with open(os.path.join(out, "records", "build.json"),
                      encoding="utf-8") as fh:
                rec = json.load(fh)
            self.assertEqual(rec["metrics"]["findings"], len(rows))
            self.assertEqual(rec["metrics"]["findings"],
                             rec["metrics"]["warnings"])
            ev = {e["path"] for e in rec["evidence"]}
            self.assertIn("findings/build.jsonl", ev)
            hit = [f for f in rows
                   if f["rule"] == "-Wunused-variable"]
            self.assertTrue(hit, rows)
            for f in hit:
                self.assertEqual(f["tool"], "compiler")
                self.assertEqual(f["file"], "src/hello.c")
                self.assertTrue(
                    os.path.isfile(os.path.join(tree, f["file"])))
                self.assertEqual(
                    set(f), {"fingerprint", "tool", "rule", "file",
                             "line", "col", "message"})

    def test_symlinked_findings_dir_errors(self):
        """<out>/findings must be absent or a real directory, never
        a symlink: on a rerun fresh_evidence would delete through it
        and the list write create outside --out (the records/ rule)."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            # swap the real findings/ for a symlink holding a sentinel
            # the cleanup must not reach
            outside = os.path.join(td, "outside")
            os.makedirs(outside)
            sentinel = os.path.join(outside, "build.jsonl")
            write_file(sentinel, "keep me\n")
            shutil.rmtree(os.path.join(out, "findings"))
            os.symlink(outside, os.path.join(out, "findings"))
            r = self.run_engine("build", *args)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot clear stale evidence",
                          read_status(out))
            with open(sentinel, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep me\n")
            self.assertEqual(os.listdir(outside), ["build.jsonl"])

    def test_interrupted_cov_rerun_leaves_no_stale_record(self):
        """cov retires its status and record when it starts: a rerun
        killed while the build runs must not leave the previous OK
        record for criteria to evaluate - the cov status line and
        records/cov.json are gone, and a following criteria run
        ERRORs 'cannot evaluate'."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td, "vav")
            write_file(os.path.join(vav, "policy.toml"),
                       '[criteria.coverage]\nlines = 50\n'
                       'date = 2026-12-15\n'
                       'reason = "test grounds"\n')
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(FIXTURE_TREE, vav, out, work)
            r = self.run_engine("cov", *args)
            self.assertEqual(r.returncode, 0,
                             r.stderr + read_status(out))
            cov_json = os.path.join(out, "records", "cov.json")
            with open(cov_json, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["verdict"], "OK")
            # rerun cov with a cmake that marks its start and then
            # hangs; killing the engine mid-build reproduces the
            # state an interrupted rerun leaves behind
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            mark = os.path.join(td, "cmake-ran")
            write_shim(shim, "cmake", "#!/bin/sh\n"
                       'echo ran >> "$SW_AUDIT_CMAKE_MARK"\n'
                       "sleep 30\n")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            env["SW_AUDIT_CMAKE_MARK"] = mark
            proc = subprocess.Popen([ENGINE, "cov", *args], env=env,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            deadline = time.time() + 120
            while proc.poll() is None and not os.path.exists(mark):
                if time.time() > deadline:
                    break
                time.sleep(0.2)
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=30)
            self.assertTrue(os.path.exists(mark),
                            "cov never reached the cmake shim")
            self.assertFalse(os.path.exists(cov_json))
            self.assertFalse(any(
                ln.split(None, 1)[0] == "cov"
                for ln in read_status(out).splitlines()))
            r = self.run_engine("criteria", *args)
            self.assertEqual(r.returncode, 2,
                             r.stderr + read_status(out))
            self.assertIn("cannot evaluate: coverage lines",
                          read_status(out))

    def test_cov_summary_tool_failure_errors(self):
        """A gcovr that writes corrupt JSON makes cov ERROR 'summary
        tool failed' - a broken summary is not evidence of OK."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "gcovr", """#!/bin/sh
for a in "$@"; do
    case $a in --json=*) printf 'not json\\n' > "${a#--json=}";; esac
done
exit 0
""")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "cov", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("summary tool failed: cov_summary.py",
                          status)

    def test_test_summary_tool_failure_errors(self):
        """A ctest that writes corrupt JUnit makes test ERROR 'summary
        tool failed' - a broken summary is not evidence of OK."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "ctest", """#!/bin/sh
prev=
for a in "$@"; do
    if [ "$prev" = "--output-junit" ]; then printf '<x' > "$a"; fi
    prev=$a
done
exit 0
""")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            r = self.run_engine("test", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("summary tool failed: junit_summary.py",
                          status)

