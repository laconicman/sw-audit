"""cppcheck, tidy and symbols step CLI tests."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import (
    EngineTestCase, FIXTURE_TREE, bash_major, gen_header_tree,
    io_args, make_tree, make_vav, path_without, read_status,
    tools_on_path, write_cppcheck_shim, write_file, write_shim)


@unittest.skipUnless(bash_major() >= 4,
    "sw-audit needs bash >= 4")
class StaticStepsTest(EngineTestCase):
    """cppcheck, tidy and symbols steps."""
    def test_cppcheck_no_files_analysed_errors(self):
        """A cppcheck that exits 0 without checking anything (shim)
        leaves an empty file list: the step ERRORs 'no files
        analysed' rather than passing silently."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_shim(shim, "cppcheck", "#!/usr/bin/env bash\nexit 0\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim)
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("no files analysed", read_status(out))

    def test_cppcheck_covers_nested_analyse_dirs(self):
        """A source in a subdirectory of an analyse dir is analysed:
        cppcheck reads every translation unit of the build, so
        cppcheck-files.txt lists it."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "cppcheck"]
        if not tools_on_path(needed):
            self.skipTest("build/cppcheck tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c src/sub/inner.c)\n",
                "src/main.c":
                    "int inner(void);\n"
                    "int main(void) { return inner(); }\n",
                "src/sub/inner.c": "int inner(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("cppcheck", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            with open(os.path.join(out, "sast", "cppcheck-files.txt"),
                      encoding="utf-8") as fh:
                files = fh.read().split()
            self.assertIn("src/main.c", files)
            self.assertIn("src/sub/inner.c", files)

    def test_cppcheck_incomplete_in_scope_errors(self):
        """The verdict comes from the tool's machine line: a
        noValidConfiguration on an in-scope TU is an ERROR even
        though cppcheck itself exited 0."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_cppcheck_shim(shim)
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c)\n",
                "src/main.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim,
                       SHIM_ERROR_PATH=os.path.join(
                           tree, "src", "main.c"))
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 2,
                             r.stderr + read_status(out))
            self.assertIn("incomplete analysis: noValidConfiguration",
                          read_status(out))

    def test_cppcheck_incomplete_outside_scope_ok(self):
        """The same id on a TU outside the analyse dirs is listed in
        the summary under its own heading but does not ERROR."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_cppcheck_shim(shim)
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c extra/helper.c)\n",
                "src/main.c":
                    "int helper(void);\n"
                    "int main(void) { return helper(); }\n",
                "extra/helper.c": "int helper(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim,
                       SHIM_ERROR_PATH=os.path.join(
                           tree, "extra", "helper.c"))
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 0,
                             r.stderr + read_status(out))
            with open(os.path.join(out, "logs",
                                   "cppcheck-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn(
                "incomplete analysis outside scope: noValidConfiguration",
                summary)
            self.assertIn("extra/helper.c:1:0 noValidConfiguration",
                          summary)

    def findings_rows(self, out, step):
        path = os.path.join(out, "findings", step + ".jsonl")
        self.assertTrue(os.path.isfile(path), path)
        with open(path, encoding="utf-8") as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def findings_metric(self, out, step):
        with open(os.path.join(out, "records", step + ".json"),
                  encoding="utf-8") as fh:
            rec = json.load(fh)
        ev = {e["path"] for e in rec["evidence"]}
        self.assertIn("findings/%s.jsonl" % step, ev)
        return rec["metrics"]["findings"]

    def test_cppcheck_writes_findings_list(self):
        """cppcheck's findings list is the in-scope collect() set as
        JSON Lines: record evidence, metric findings == its lines,
        the column keeps same-line reports apart, and a rerun leaves
        no stale list (fresh_evidence)."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_cppcheck_shim(shim)
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c)\n",
                "src/main.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim,
                       SHIM_FINDING_PATH=os.path.join(
                           tree, "src", "main.c"))
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            rows = self.findings_rows(out, "cppcheck")
            # the shim reports the same warning twice on line 3 at
            # columns 5 and 9: two findings, not one
            self.assertEqual(len(rows), 2, rows)
            self.assertEqual(
                sorted((f["line"], f["col"]) for f in rows),
                [(3, 5), (3, 9)])
            for f in rows:
                self.assertEqual(
                    (f["tool"], f["rule"], f["file"], f["message"]),
                    ("cppcheck", "unreadVariable", "src/main.c",
                     "unused variable"))
                self.assertEqual(
                    set(f), {"fingerprint", "tool", "rule", "file",
                             "line", "col", "message"})
            self.assertEqual(
                len({f["fingerprint"] for f in rows}), 2)
            self.assertEqual(self.findings_metric(out, "cppcheck"), 2)
            # a rerun clears the list first: garbage planted in it is
            # gone and the step writes the same list again
            path = os.path.join(out, "findings", "cppcheck.jsonl")
            with open(path, "rb") as fh:
                before = fh.read()
            write_file(path, "stale garbage\n")
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), before)
            self.assertEqual(len(self.findings_rows(out, "cppcheck")),
                             2)

    def test_symbols_evidence_dir_per_executable(self):
        """Build-relative paths differing only by '/' vs '_'
        (module/app vs module_app) must not collide: each executable
        gets logs/symbols/<path>/{nm,hardening}.log, and the non-PIE
        one is a FINDING naming its own path."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "nm", "readelf"]
        if not tools_on_path(needed):
            self.skipTest("build/symbols tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(app module/app.c)\n"
                    "set_target_properties(app PROPERTIES "
                    "RUNTIME_OUTPUT_DIRECTORY "
                    "${CMAKE_BINARY_DIR}/module)\n"
                    "target_link_options(app PRIVATE -no-pie)\n"
                    "add_executable(module_app module_app.c)\n",
                "module/app.c": "int main(void) { return 0; }\n",
                "module_app.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("symbols", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            self.assertIn("module/app", read_status(out))
            with open(os.path.join(out, "logs", "symbols-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn("== module/app", summary)
            self.assertIn("== module_app", summary)
            for rel in ("module/app", "module_app"):
                for name in ("nm.log", "hardening.log"):
                    self.assertTrue(
                        os.path.exists(os.path.join(
                            out, "logs", "symbols", rel, name)),
                        rel + "/" + name)

    def test_symbols_static_pie_is_executable(self):
        """A static-PIE executable (ET_DYN, PIE flag in FLAGS_1, no
        interpreter) is an executable with pie: yes; a shared library
        beside it is not listed."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "nm", "readelf"]
        if not tools_on_path(needed):
            self.skipTest("build/symbols tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            # static PIE needs a static libc; skip cleanly without one
            probe_c = os.path.join(td, "sp.c")
            probe_out = os.path.join(td, "sp")
            write_file(probe_c, "int main(void) { return 0; }\n")
            r = subprocess.run(
                ["gcc", "-static-pie", probe_c, "-o", probe_out],
                capture_output=True, timeout=60)
            if r.returncode != 0:
                self.skipTest("toolchain cannot link -static-pie")
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_library(shared SHARED lib.c)\n"
                    "add_executable(sp main.c)\n"
                    "target_link_options(sp PRIVATE -static-pie)\n",
                "lib.c": "int shared_fn(void) { return 1; }\n",
                "main.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            r = self.run_engine("symbols", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            with open(os.path.join(out, "logs", "symbols-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            m = re.search(r"== sp\n(.*?)(?=\n== |\Z)", summary, re.S)
            self.assertIsNotNone(m, summary)
            self.assertIn("pie: yes", m.group(1))
            # the shared library is not an executable: exactly one
            # binary section, and it is sp
            self.assertEqual(
                len(re.findall(r"(?m)^== \S", summary)), 1, summary)
            self.assertNotIn("libshared", summary)

    def test_tidy_warnings_as_errors_are_findings(self):
        """WarningsAsErrors promotes a warning to an error and
        clang-tidy exits non-zero; the located diagnostics explain the
        exit, so the verdict is FINDINGS, not ERROR."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                ".clang-tidy":
                    "Checks: 'modernize-use-nullptr'\n"
                    "WarningsAsErrors: 'modernize-use-nullptr'\n",
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp":
                    "#include <cstddef>\n"
                    "int main() {\n"
                    "    int *p = NULL;\n"
                    "    return p == nullptr ? 0 : 1;\n"
                    "}\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            self.assertIn("clang-tidy diagnostics", read_status(out))
            # and the promoted diagnostic is listed as a finding
            with open(os.path.join(out, "logs", "tidy-summary.txt"),
                      encoding="utf-8") as fh:
                self.assertIn("modernize-use-nullptr", fh.read())

    def test_tidy_units_counts_given_translation_units(self):
        """units is the distinct TU count clang-tidy was given: the
        project list (which contains the audit list) when the project
        pass ran, the audit list otherwise."""
        needed = ["cmake", "make", "gcc", "g++", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        files = {
            "CMakeLists.txt":
                "cmake_minimum_required(VERSION 3.16)\n"
                "project(t CXX)\n"
                "add_executable(t src/main.cpp extra/helper.cpp)\n",
            "src/main.cpp":
                "int helper();\n"
                "int main() { return helper(); }\n",
            "extra/helper.cpp": "int helper() { return 0; }\n"}
        for has_clang_tidy, expected in ((True, 2), (False, 1)):
            with self.subTest(clang_tidy=has_clang_tidy):
                with tempfile.TemporaryDirectory() as td:
                    all_files = dict(files)
                    if has_clang_tidy:
                        all_files[".clang-tidy"] = \
                            "Checks: 'modernize-use-nullptr'\n"
                    tree = make_tree(td, "tree", all_files)
                    vav = make_vav(td, "vav")
                    out = os.path.join(td, "out")
                    work = os.path.join(td, "work")
                    args = io_args(tree, vav, out, work)
                    r = self.run_engine("build", *args)
                    self.assertIn(r.returncode, (0, 1), r.stderr)
                    r = self.run_engine("tidy", *args)
                    self.assertIn(r.returncode, (0, 1),
                                  r.stderr + read_status(out))
                    with open(os.path.join(out, "records",
                                           "tidy.json"),
                              encoding="utf-8") as fh:
                        metrics = json.load(fh)["metrics"]
                    self.assertEqual(metrics["units"], expected)

    def test_tidy_failure_with_plain_warning_is_error(self):
        """A clang-tidy that prints an ordinary located warning and
        then fails has not finished the analysis: ERROR, not FINDINGS."""
        needed = ["cmake", "make", "gcc", "g++", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp": "int main() { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            fake = write_shim(shim, "fake-tidy", (
                "#!/bin/sh\n"
                "echo \"%s/src/main.cpp:1:5: warning: something"
                " [modernize-use-nullptr]\"\n"
                "exit 2\n") % tree)
            env = dict(os.environ, CLANG_TIDY=fake)
            r = self.run_engine("tidy", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr + read_status(out))
            self.assertIn("clang-tidy exited 2", read_status(out))

    def test_tidy_config_path_with_apostrophe(self):
        """The audit --config is JSON-serialised: a tree path and an
        analyse dir containing apostrophes still give tidy OK with the
        audit run covering the TU."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            # copy the fixture under a path with an apostrophe, rename
            # its analyse dir to one with an apostrophe too
            tree = os.path.join(td, "it's", "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            os.rename(os.path.join(tree, "src"),
                      os.path.join(tree, "s'rc"))
            cm = os.path.join(tree, "CMakeLists.txt")
            with open(cm, encoding="utf-8") as fh:
                content = fh.read()
            with open(cm, "w", encoding="utf-8") as fh:
                fh.write(content.replace("src/hello.c",
                                         '"s\'rc/hello.c"')
                         .replace("src/pool.c",
                                  '"s\'rc/pool.c"'))
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            write_file(os.path.join(vav, "project.toml"),
                       'name = "apostrophe"\nanalyse = ["s\'rc"]\n')
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 0,
                             r.stderr + read_status(out))
            with open(os.path.join(out, "sast", "tidy-files.txt"),
                      encoding="utf-8") as fh:
                files = fh.read()
            self.assertIn("== audit", files)
            self.assertIn("s'rc/hello.c", files)

    def test_tidy_writes_findings_list(self):
        """tidy's findings list: the located in-tree diagnostics as
        JSON Lines with the tree-relative file and the check name as
        rule; the findings metric equals the list's lines while
        diagnostics keeps its own meaning."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                ".clang-tidy":
                    "Checks: 'modernize-use-nullptr'\n",
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp":
                    "#include <cstddef>\n"
                    "int main() {\n"
                    "    int *p = NULL;\n"
                    "    return p == nullptr ? 0 : 1;\n"
                    "}\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            rows = self.findings_rows(out, "tidy")
            self.assertEqual(len(rows), 1, rows)
            f = rows[0]
            self.assertEqual(f["tool"], "clang-tidy")
            self.assertEqual(f["file"], "src/main.cpp")
            self.assertGreater(f["line"], 0)
            self.assertIn("modernize-use-nullptr",
                          f["rule"] + " " + f["message"])
            self.assertEqual(
                set(f), {"fingerprint", "tool", "rule", "file",
                         "line", "col", "message"})
            self.assertEqual(self.findings_metric(out, "tidy"), 1)
            with open(os.path.join(out, "records", "tidy.json"),
                      encoding="utf-8") as fh:
                metrics = json.load(fh)["metrics"]
            self.assertGreaterEqual(metrics["diagnostics"],
                                    metrics["findings"])
            self.assertGreater(f["col"], 0)

    def test_tidy_outside_tree_diagnostic_is_listed(self):
        """A located diagnostic outside the tree - the generated
        header the project pass reports - is a finding like any
        other: the list carries its <work>/ label and the verdict
        counts it."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = gen_header_tree(td)
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            rows = self.findings_rows(out, "tidy")
            self.assertEqual(len(rows), 1, rows)
            f = rows[0]
            self.assertEqual(f["tool"], "clang-tidy")
            self.assertEqual(f["file"], "<work>/build/release/gen.h")
            self.assertEqual(f["rule"], "modernize-use-nullptr")
            self.assertEqual(
                set(f), {"fingerprint", "tool", "rule", "file",
                         "line", "col", "message"})
            self.assertEqual(self.findings_metric(out, "tidy"), 1)
            with open(os.path.join(out, "records", "tidy.json"),
                      encoding="utf-8") as fh:
                metrics = json.load(fh)["metrics"]
            self.assertEqual(metrics["findings"], 1)
            self.assertGreaterEqual(metrics["diagnostics"], 1)
            # the summary labels the same path the list does
            with open(os.path.join(out, "logs", "tidy-summary.txt"),
                      encoding="utf-8") as fh:
                self.assertIn("<work>/build/release/gen.h", fh.read())

    def test_tidy_ununderstood_diagnostics_error(self):
        """Diagnostic-shaped lines the findings list cannot parse -
        here a source excerpt containing 'error:' - must not make
        the step FINDINGS on rows nobody can accept: w>0 with an
        empty list is ERROR 'diagnostics not understood'."""
        needed = ["cmake", "make", "gcc", "g++", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp": "int main() { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            fake = write_shim(shim, "fake-tidy", (
                "#!/bin/sh\n"
                "echo '  3 |     const char *e = \"error: cannot "
                "open\";'\n"
                "exit 0\n"))
            env = dict(os.environ, CLANG_TIDY=fake)
            r = self.run_engine("tidy", *args, env=env)
            self.assertEqual(r.returncode, 2,
                             r.stderr + read_status(out))
            self.assertIn("diagnostics not understood",
                          read_status(out))
            # the list exists and is empty; the metrics still record
            # what was seen
            self.assertEqual(self.findings_rows(out, "tidy"), [])
            with open(os.path.join(out, "records", "tidy.json"),
                      encoding="utf-8") as fh:
                metrics = json.load(fh)["metrics"]
            self.assertEqual(metrics["diagnostics"], 1)
            self.assertEqual(metrics["findings"], 0)

