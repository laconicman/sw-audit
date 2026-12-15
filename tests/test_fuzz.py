#!/usr/bin/env python3
"""Tests for the fuzz step: project.toml [[fuzz]] entries, the CMake
overlay, the replay and findings tools, the step itself and the
replay probe."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from helpers import (  # noqa: E402
    SAMPLE_TOOLS, EngineTestCase, io_args, read_status,
    san_compilers_on_path, tools_on_path, write_file)

PROJECT_CONFIG = os.path.join(ROOT, "tools", "project_config.py")
OVERLAY = os.path.join(ROOT, "tools", "fuzz_overlay.py")
REPLAY = os.path.join(ROOT, "tools", "fuzz_replay.py")
FINDINGS_TOOL = os.path.join(ROOT, "tools", "fuzz_findings.py")

FUZZ_TOML = """\
name = "cfgtest"
analyse = ["src"]

[[fuzz]]
target = "demo"
harness = ["fuzz/demo/harness.c", "fuzz/demo/extra.cpp"]
link = "fuzzlib"
corpus = "fuzz/demo/corpus"
crashes = "fuzz/demo/crashes"
"""


def status_rows(out):
    """status.txt -> {step: (verdict, detail)} and the first line."""
    lines = read_status(out).splitlines()
    rows = {}
    for ln in lines[1:]:
        parts = ln.split(None, 2)
        if len(parts) >= 2:
            rows[parts[0]] = (parts[1], parts[2] if len(parts) > 2
                              else "")
    return lines[0], rows


def read_text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class FuzzConfigTest(unittest.TestCase):
    """project_config.py [[fuzz]] entries: the valid shape and every
    rejection exit 2."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.path = os.path.join(self.td.name, "project.toml")

    def run_cfg(self, text, *extra):
        write_file(self.path, text)
        return subprocess.run(
            [sys.executable, PROJECT_CONFIG, self.path, *extra],
            capture_output=True, text=True, timeout=30)

    def check_invalid(self, fuzz_block):
        r = self.run_cfg('name = "x"\nanalyse = ["src"]\n' + fuzz_block)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_valid_emit_and_show(self):
        r = self.run_cfg(FUZZ_TOML)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_TARGETS=(demo)\n", r.stdout)
        self.assertIn("FUZZ_LINKS=(fuzzlib)\n", r.stdout)
        self.assertIn("FUZZ_CORPORA=(fuzz/demo/corpus)\n", r.stdout)
        self.assertIn("FUZZ_CRASHES=(fuzz/demo/crashes)\n", r.stdout)
        r = self.run_cfg(FUZZ_TOML, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('fuzz = {target = "demo"', r.stdout)
        self.assertIn('link = "fuzzlib"', r.stdout)
        self.assertIn('corpus = "fuzz/demo/corpus"', r.stdout)
        self.assertIn('crashes = "fuzz/demo/crashes"', r.stdout)

    def test_valid_without_crashes(self):
        r = self.run_cfg(FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n', ""))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_CRASHES=('')\n", r.stdout)

    def test_valid_with_dict(self):
        r = self.run_cfg(FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n',
            'crashes = "fuzz/demo/crashes"\n'
            'dict = "fuzz/demo/dict.txt"\n'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_DICTS=(fuzz/demo/dict.txt)\n", r.stdout)
        r = self.run_cfg(FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n', ""))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_DICTS=('')\n", r.stdout)
        r = self.run_cfg(FUZZ_TOML + """
[[fuzz]]
target = "other"
harness = ["h.c"]
link = "l"
corpus = "c"
dict = "d.txt"
""")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_DICTS=('' d.txt)\n", r.stdout)
        r = self.run_cfg(FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n',
            'crashes = "fuzz/demo/crashes"\n'
            'dict = "fuzz/demo/dict.txt"\n'), "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('dict = "fuzz/demo/dict.txt"', r.stdout)

    def test_bad_dict(self):
        for val in ("/abs/dict", "../up", "a/../b", "a//b", "d\td",
                    5, ["x"]):
            lit = '"%s"' % val if isinstance(val, str) else repr(val)
            self.check_invalid(
                '[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                'link = "l"\ncorpus = "c"\ndict = %s\n' % lit)

    def test_unknown_key(self):
        self.check_invalid(
            '[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
            'link = "l"\ncorpus = "c"\nextra = 1\n')

    def test_missing_required(self):
        for key in ("target", "harness", "link", "corpus"):
            lines = ['[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                     'link = "l"\ncorpus = "c"\n']
            lines = [ln for ln in lines[0].splitlines(True)
                     if not ln.startswith(key + " ")]
            self.check_invalid("".join(lines))

    def test_bad_target_name(self):
        for name in ("Demo", "-x", "a_b", "", "a b"):
            self.check_invalid(
                '[[fuzz]]\ntarget = "%s"\nharness = ["h.c"]\n'
                'link = "l"\ncorpus = "c"\n' % name)

    def test_duplicate_target(self):
        self.check_invalid(FUZZ_TOML + """
[[fuzz]]
target = "demo"
harness = ["h.c"]
link = "l"
corpus = "c2"
""")

    def test_bad_paths(self):
        for key, val in (
                ("corpus", "/abs/dir"), ("corpus", "../up"),
                ("corpus", "a/../b"),
                ("crashes", "/abs"), ("crashes", "x/../y"),
                ("harness", ["/abs/h.c"]), ("harness", ["../h.c"]),
                ("harness", ["a/./h.c"])):
            block = ('[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                     'link = "l"\ncorpus = "c"\n')
            if key == "harness":
                block = ('[[fuzz]]\ntarget = "a"\nharness = %r\n'
                         'link = "l"\ncorpus = "c"\n'
                         % (val[0] if isinstance(val, list) else val))
                if isinstance(val, list):
                    block = ('[[fuzz]]\ntarget = "a"\nharness = [%s]\n'
                             'link = "l"\ncorpus = "c"\n'
                             % ", ".join('"%s"' % v for v in val))
            else:
                block += '%s = "%s"\n' % (key, val)
            self.check_invalid(block)

    def test_bad_harness_entry(self):
        for entry in ("h.h", "h.txt", "h c.c", "h$c.c", "h\tc.c"):
            self.check_invalid(
                '[[fuzz]]\ntarget = "a"\nharness = ["%s"]\n'
                'link = "l"\ncorpus = "c"\n' % entry)
        # a good extension list
        for entry in ("h.c", "h.cc", "h.cpp", "h.cxx"):
            r = self.run_cfg(
                'name = "x"\nanalyse = ["src"]\n'
                '[[fuzz]]\ntarget = "a"\nharness = ["%s"]\n'
                'link = "l"\ncorpus = "c"\n' % entry)
            self.assertEqual(r.returncode, 0, entry + ": " + r.stderr)

    def test_bad_link(self):
        for link in ("9lib", "a b", "a$b", "", "lib;rm",
                     "Foo::", "::Bar", "Foo:Bar", "Foo:::Bar"):
            self.check_invalid(
                '[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                'link = "%s"\ncorpus = "c"\n' % link)

    def test_namespaced_link(self):
        for link in ("Foo::Bar", "foo::bar_baz::Qux2", "a::b"):
            r = self.run_cfg(
                'name = "x"\nanalyse = ["src"]\n'
                '[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                'link = "%s"\ncorpus = "c"\n' % link)
            self.assertEqual(r.returncode, 0, link + ": " + r.stderr)

    def test_harness_not_a_list(self):
        self.check_invalid(
            '[[fuzz]]\ntarget = "a"\nharness = "h.c"\n'
            'link = "l"\ncorpus = "c"\n')

    def test_empty_harness_list(self):
        self.check_invalid(
            '[[fuzz]]\ntarget = "a"\nharness = []\n'
            'link = "l"\ncorpus = "c"\n')

    def test_valid_functions(self):
        r = self.run_cfg(FUZZ_TOML.replace(
            'corpus = "fuzz/demo/corpus"\n',
            'corpus = "fuzz/demo/corpus"\n'
            'functions = ["demo_sum", "ns::helper", '
            '"Locker::~Locker"]\n'))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FUZZ_FUNCTIONS=('demo_sum,ns::helper,"
                      "Locker::~Locker')\n", r.stdout)
        r = self.run_cfg(FUZZ_TOML.replace(
            'corpus = "fuzz/demo/corpus"\n',
            'corpus = "fuzz/demo/corpus"\n'
            'functions = ["demo_sum", "ns::helper"]\n'), "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('functions = ["demo_sum", "ns::helper"]',
                      r.stdout)
        # absent functions emits the empty placeholder
        r = self.run_cfg(FUZZ_TOML)
        self.assertIn("FUZZ_FUNCTIONS=('')\n", r.stdout)
        # a second target without functions keeps the arrays aligned
        r = self.run_cfg(FUZZ_TOML + """
[[fuzz]]
target = "other"
harness = ["h.c"]
link = "l"
corpus = "c"
functions = ["f"]
""")
        self.assertIn("FUZZ_FUNCTIONS=('' f)\n", r.stdout)

    def test_bad_functions(self):
        for val in ("demo_sum", 5, [], [""], ["a b"], ["a,b"],
                    ["9x"], ["a::"], ["::b"], ["a:::b"], ["a::b c"],
                    ["demo_sum", "demo_sum"], ["f()"], ["a~b"]):
            lit = ("[%s]" % ", ".join('"%s"' % v for v in val)
                   if isinstance(val, list)
                   else repr(val) if not isinstance(val, str)
                   else '"%s"' % val)
            self.check_invalid(
                '[[fuzz]]\ntarget = "a"\nharness = ["h.c"]\n'
                'link = "l"\ncorpus = "c"\nfunctions = %s\n' % lit)


class OverlayTest(unittest.TestCase):
    """fuzz_overlay.py: the generated CMakeLists carries the tree,
    vav and driver only as cache variables - never as paths; harness
    files must be regular files inside --vav."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.toml = os.path.join(self.td.name, "project.toml")
        self.out = os.path.join(self.td.name, "overlay")
        os.makedirs(self.out)
        self.vav = os.path.join(self.td.name, "vav")
        for rel in ("fuzz/demo/harness.c", "fuzz/demo/extra.cpp",
                    "f/h.cpp"):
            write_file(os.path.join(self.vav, rel), "int x;\n")

    def run_overlay(self, *extra):
        return subprocess.run(
            [sys.executable, OVERLAY, self.toml, self.out,
             "--vav", self.vav, *extra],
            capture_output=True, text=True, timeout=30)

    def test_two_targets_no_paths(self):
        write_file(self.toml, FUZZ_TOML + """
[[fuzz]]
target = "other"
harness = ["f/h.cpp"]
link = "otherlib"
corpus = "f/corpus"
""")
        r = self.run_overlay()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout.splitlines(),
            ["demo\tfuzz/demo/harness.c,fuzz/demo/extra.cpp",
             "other\tf/h.cpp"])
        cmake = read_text(os.path.join(self.out, "CMakeLists.txt"))
        self.assertIn("cmake_minimum_required(VERSION 3.16)", cmake)
        self.assertIn("project(sw-audit-fuzz LANGUAGES C CXX)", cmake)
        self.assertIn("if(SWA_BUILD_TREE)\n"
                      "    add_subdirectory(\"${SWA_TREE}\" tree)\n"
                      "else()\n"
                      '    add_subdirectory("${SWA_TREE}" tree '
                      "EXCLUDE_FROM_ALL)\n"
                      "endif()", cmake)
        self.assertIn('add_executable(swa-fuzz-demo '
                      '"${SWA_VAV}/fuzz/demo/harness.c" '
                      '"${SWA_VAV}/fuzz/demo/extra.cpp" '
                      '"${SWA_DRIVER}")', cmake)
        self.assertIn("target_link_libraries(swa-fuzz-demo PRIVATE fuzzlib)",
                      cmake)
        # a link that is no CMake target must fail the configure, not
        # degrade into a linker search for an installed library
        self.assertIn("if(NOT TARGET fuzzlib)\n"
                      "    message(FATAL_ERROR \"fuzz target demo: "
                      "link 'fuzzlib' is not a CMake target of the "
                      "tree\")\n"
                      "endif()\n"
                      "target_link_libraries(swa-fuzz-demo PRIVATE "
                      "fuzzlib)", cmake)
        self.assertIn('add_executable(swa-fuzz-other '
                      '"${SWA_VAV}/f/h.cpp" "${SWA_DRIVER}")', cmake)
        self.assertIn("target_link_libraries(swa-fuzz-other "
                      "PRIVATE otherlib)", cmake)
        # the optional link-options hook for the campaign's fuzzer
        # runtime, guarded so the replay build is unaffected
        self.assertIn("if(SWA_LINK_OPTIONS)\n"
                      "    target_link_options(swa-fuzz-demo PRIVATE "
                      "${SWA_LINK_OPTIONS})\n"
                      "endif()", cmake)
        for var in ("SWA_TREE", "SWA_VAV", "SWA_DRIVER"):
            self.assertNotIn(self.td.name, cmake)
            self.assertNotIn("/Users/", cmake)
        # no absolute location leaks in at all
        self.assertNotIn(self.toml, cmake)
        self.assertNotRegex(cmake, r"/[^\s\"]*sw-audit")

    def test_missing_harness_is_error(self):
        write_file(self.toml, FUZZ_TOML)
        os.unlink(os.path.join(self.vav, "fuzz", "demo", "extra.cpp"))
        r = self.run_overlay()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stderr.strip(), "fuzz/demo/extra.cpp")
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "CMakeLists.txt")))

    def test_symlinked_harness_is_error(self):
        write_file(self.toml, FUZZ_TOML)
        p = os.path.join(self.vav, "fuzz", "demo", "harness.c")
        real = os.path.join(self.td.name, "real-harness.c")
        shutil.move(p, real)
        os.symlink(real, p)
        r = self.run_overlay()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stderr.strip(), "fuzz/demo/harness.c")

    def test_harness_escaping_vav_is_error(self):
        # a symlinked parent dir resolves the harness outside --vav
        outside = os.path.join(self.td.name, "outside")
        os.makedirs(os.path.join(outside, "demo"))
        for name in ("harness.c", "extra.cpp"):
            write_file(os.path.join(outside, "demo", name), "int x;\n")
        shutil.rmtree(os.path.join(self.vav, "fuzz"))
        os.symlink(outside, os.path.join(self.vav, "fuzz"))
        write_file(self.toml, FUZZ_TOML)
        r = self.run_overlay()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stderr.strip(), "fuzz/demo/harness.c")

    def test_missing_dict_is_error_only_with_check_dict(self):
        write_file(self.toml, FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n',
            'crashes = "fuzz/demo/crashes"\n'
            'dict = "fuzz/demo/dict.txt"\n'))
        # the replay build never reads the dictionary: without
        # --check-dict a missing one is not the overlay's problem
        r = self.run_overlay()
        self.assertEqual(r.returncode, 0, r.stderr)
        # the campaign asks for the check explicitly
        shutil.rmtree(self.out)
        os.makedirs(self.out)
        r = self.run_overlay("--check-dict")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(r.stderr.strip(), "fuzz/demo/dict.txt")
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "CMakeLists.txt")))

    def test_dict_file_accepted(self):
        write_file(self.toml, FUZZ_TOML.replace(
            'crashes = "fuzz/demo/crashes"\n',
            'crashes = "fuzz/demo/crashes"\n'
            'dict = "fuzz/demo/dict.txt"\n'))
        write_file(os.path.join(self.vav, "fuzz", "demo",
                                "dict.txt"), "kw1\nkw2\n")
        r = self.run_overlay()
        self.assertEqual(r.returncode, 0, r.stderr)


class ReplayToolTest(unittest.TestCase):
    """fuzz_replay.py: one process per input, TSV rows and the
    per-input log blocks; the error exits."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.work = os.path.join(self.td.name, "work")
        os.makedirs(self.work)
        self.bin = os.path.join(self.td.name, "fakebin")
        write_file(self.bin, """#!/bin/sh
case "${1##*/}" in
  slow) sleep 10 ;;
  boom) kill -11 $$ ;;
  bad)  exit 3 ;;
esac
exit 0
""")
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        self.corpus = os.path.join(self.td.name, "corpus")
        self.crashes = os.path.join(self.td.name, "crashes")
        os.makedirs(self.corpus)
        os.makedirs(self.crashes)
        for name in ("ok1", "bad", "boom", "slow"):
            write_file(os.path.join(self.corpus, name), "x")
        os.makedirs(os.path.join(self.corpus, "subdir"))
        write_file(os.path.join(self.crashes, "boom"), "y")
        write_file(os.path.join(self.crashes, "ok"), "z")
        self.log = os.path.join(self.td.name, "replay.log")

    def run_replay(self, *extra):
        return subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "2",
             self.work, "--corpus", self.corpus, *extra],
            capture_output=True, text=True, timeout=60)

    def test_rows_results_and_order(self):
        r = self.run_replay("--crashes", self.crashes)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertEqual(
            rows,
            [["corpus", "bad", "exit:3"],
             ["corpus", "boom", "signal:11"],
             ["corpus", "ok1", "ok"],
             ["corpus", "slow", "timeout"],
             ["crash", "boom", "signal:11"],
             ["crash", "ok", "ok"]])

    def test_log_block_format(self):
        r = self.run_replay("--crashes", self.crashes)
        self.assertEqual(r.returncode, 0, r.stderr)
        log = read_text(self.log)
        for marker in ("$ corpus bad\n", "$ corpus boom\n",
                       "$ corpus ok1\n", "$ corpus slow\n",
                       "$ crash boom\n", "$ crash ok\n",
                       "[exit 3]\n", "[signal 11]\n", "[exit 0]\n",
                       "[timeout]\n"):
            self.assertIn(marker, log)
        # '$' lines carry the bare file name, never a path
        for ln in log.splitlines():
            if ln.startswith("$"):
                self.assertNotIn("/", ln)
                self.assertNotIn(self.td.name, ln)

    def test_no_crashes_dir_key_absent_ok(self):
        r = self.run_replay()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stdout.splitlines()), 4)

    def test_hangs_dir_rows(self):
        hangs = os.path.join(self.td.name, "hangs")
        os.makedirs(hangs)
        write_file(os.path.join(hangs, "slow"), "h")
        write_file(os.path.join(hangs, "ok"), "o")
        r = self.run_replay("--crashes", self.crashes,
                            "--hangs", hangs)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertEqual(rows[-2:],
                         [["hang", "ok", "ok"],
                          ["hang", "slow", "timeout"]])
        self.assertIn("$ hang slow\n", read_text(self.log))
        self.assertIn("$ hang ok\n", read_text(self.log))

    def test_missing_hangs_dir_is_error(self):
        r = self.run_replay("--hangs",
                            os.path.join(self.td.name, "nope"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("hang dir", r.stderr)

    def test_missing_crashes_dir_is_error(self):
        r = self.run_replay("--crashes",
                            os.path.join(self.td.name, "nope"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("crash dir", r.stderr)

    def test_empty_corpus_is_error(self):
        empty = os.path.join(self.td.name, "empty")
        os.makedirs(empty)
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "2",
             self.work, "--corpus", empty],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no input files", r.stderr)

    def test_missing_corpus_dir_is_error(self):
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "2",
             self.work, "--corpus",
             os.path.join(self.td.name, "nope")],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)

    def test_symlink_in_corpus_is_error(self):
        os.symlink(os.path.join(self.corpus, "ok1"),
                   os.path.join(self.corpus, "link"))
        r = self.run_replay()
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)

    def test_symlinked_dir_is_error(self):
        real = os.path.join(self.td.name, "real-corpus")
        os.makedirs(real)
        write_file(os.path.join(real, "x"), "x")
        link = os.path.join(self.td.name, "link-corpus")
        os.symlink(real, link)
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "2",
             self.work, "--corpus", link],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)

    def test_control_char_name_is_error(self):
        write_file(os.path.join(self.corpus, "a\nb"), "x")
        r = self.run_replay()
        self.assertEqual(r.returncode, 2)
        self.assertIn("control character", r.stderr)
        # the name is reported escaped, never raw
        self.assertIn("a\\nb", r.stderr)
        self.assertNotIn("a\nb", r.stderr)

    def test_unexecutable_binary_is_error(self):
        notexec = os.path.join(self.td.name, "notexec")
        write_file(notexec, "x")
        r = subprocess.run(
            [sys.executable, REPLAY, notexec, self.log, "2",
             self.work, "--corpus", self.corpus],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot exec", r.stderr)
        self.assertNotIn("exit:127", r.stdout)

    def test_timeout_setsid_descendant_cannot_block(self):
        """A descendant that left the process group and still holds
        the output must not hold the replay open: the child's output
        goes to a file, so the timeout row returns promptly."""
        write_file(self.bin, """#!/bin/sh
setsid sleep 15 >&1 &
sleep 15
""")
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "1",
             self.work, "--corpus", self.corpus],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(row[2] == "timeout" for row in rows), rows)

    def test_late_group_output_is_captured(self):
        """A worker forked into the driver's process group that
        outlives it still counts: the replay waits for the group, so
        the worker's late report lands in the log block."""
        write_file(self.bin, """#!/bin/sh
( sleep 1; echo "runtime error: late" ) &
exit 0
""")
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "3",
             self.work, "--corpus", self.corpus],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("runtime error: late", read_text(self.log))
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertTrue(all(row[2] == "ok" for row in rows), rows)

    def test_group_worker_past_deadline_is_timeout(self):
        """A worker still in the group when the input's deadline
        expires makes the input a timeout, whatever the driver's own
        exit status was."""
        write_file(self.bin, """#!/bin/sh
sleep 15 &
exit 0
""")
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        one = os.path.join(self.td.name, "one")
        os.makedirs(one)
        write_file(os.path.join(one, "x"), "x")
        r = subprocess.run(
            [sys.executable, REPLAY, self.bin, self.log, "1",
             self.work, "--corpus", one],
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(),
                         ["corpus\tx\ttimeout"])

    def test_zombie_worker_is_reaped(self):
        """A worker exiting after the driver leaves a zombie in the
        group until something reaps it; under a parent that is a
        non-reaping child subreaper the replay tool must reap it
        itself (it marks itself a subreaper on Linux) and still
        return ok promptly."""
        warden = os.path.join(self.td.name, "warden.py")
        write_file(warden, """#!/usr/bin/env python3
import ctypes, subprocess, sys
if sys.platform == "linux":
    ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)
sys.exit(subprocess.run(sys.argv[1:]).returncode)
""")
        write_file(self.bin, """#!/bin/sh
( sleep 0.5; echo "runtime error: late" ) &
exit 0
""")
        os.chmod(self.bin, os.stat(self.bin).st_mode | stat.S_IXUSR
                 | stat.S_IXGRP | stat.S_IXOTH)
        one = os.path.join(self.td.name, "one")
        os.makedirs(one)
        write_file(os.path.join(one, "x"), "x")
        start = time.monotonic()
        r = subprocess.run(
            [sys.executable, warden, sys.executable, REPLAY, self.bin,
             self.log, "10", self.work, "--corpus", one],
            capture_output=True, text=True, timeout=30)
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["corpus\tx\tok"])
        self.assertIn("runtime error: late", read_text(self.log))


class FindingsToolTest(unittest.TestCase):
    """fuzz_findings.py: san_report_entries --cols blocks -> findings
    TSV rows; locations resolve only inside --tree."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree = os.path.join(self.td.name, "tree")
        os.makedirs(os.path.join(self.tree, "src"))
        write_file(os.path.join(self.tree, "src", "lib.c"), "x\n")

    def run_findings(self, text):
        return subprocess.run(
            [sys.executable, FINDINGS_TOOL, "--tree", self.tree],
            input=text, capture_output=True, text=True, timeout=30)

    def test_asan_located(self):
        r = self.run_findings(
            "  AddressSanitizer: heap-buffer-overflow READ of size 1\n"
            "    %s/src/lib.c:12:5\n"
            "  SUMMARY: AddressSanitizer: heap-buffer-overflow\n"
            % self.tree)
        self.assertEqual(r.returncode, 0, r.stderr)
        row = r.stdout.splitlines()[0].split("\t")
        self.assertEqual(row[:4],
                         ["src/lib.c", "12", "5",
                          "asan:heap-buffer-overflow"])
        self.assertIn("heap-buffer-overflow", row[4])

    def test_ubsan_and_outside_tree(self):
        r = self.run_findings(
            "  runtime error: load of misaligned address\n"
            "    /nowhere/x.c:3:1\n"
            "  LeakSanitizer: detected memory leaks\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertEqual(rows[0][:4], ["-", "0", "0", "ubsan"])
        self.assertEqual(rows[1][:4], ["-", "0", "0", "lsan:leak"])

    def test_unlocated_carries_target(self):
        r = subprocess.run(
            [sys.executable, FINDINGS_TOOL, "--tree", self.tree,
             "--target", "demo"],
            input="  AddressSanitizer: SEGV on unknown address\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        row = r.stdout.splitlines()[0].split("\t")
        self.assertEqual(row[:4], ["-", "0", "0",
                                   "asan:SEGV"])
        self.assertTrue(row[4].endswith(" in target demo"), row)

    def test_unknown_headline_gets_sanitizer_rule(self):
        r = self.run_findings(
            "  SomethingEngine: peculiar failure\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        row = r.stdout.splitlines()[0].split("\t")
        self.assertEqual(row[:4], ["-", "0", "0", "sanitizer"])
        self.assertIn("SomethingEngine", row[4])

    def test_ubsan_operand_values_collapse(self):
        """Two ubsan reports at one location with different operand
        values are one finding: every number in the message becomes
        N and the duplicate row drops."""
        r = self.run_findings(
            "  runtime error: signed integer overflow: 2147483647 + 1 "
            "cannot be represented in type 'int'\n"
            "    %s/src/lib.c:7:12\n"
            "  runtime error: signed integer overflow: -5 + 2 cannot be "
            "represented in type 'int'\n"
            "    %s/src/lib.c:7:12\n" % (self.tree, self.tree))
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = r.stdout.splitlines()
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("N + N", rows[0])
        self.assertNotIn("2147483647", rows[0])

    def test_ubsan_quoted_type_names_keep_digits(self):
        """Digits inside single quotes are static type facts, not
        operand values: same index with different types stays two
        rows, different indices with the same type is one."""
        r = self.run_findings(
            "  runtime error: index 4 out of bounds for type 'int [2]'\n"
            "    %s/src/lib.c:7:12\n"
            "  runtime error: index 4 out of bounds for type 'int [4]'\n"
            "    %s/src/lib.c:7:12\n" % (self.tree, self.tree))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(len(r.stdout.splitlines()), 2)
        r = self.run_findings(
            "  runtime error: index 2 out of bounds for type 'int [4]'\n"
            "    %s/src/lib.c:7:12\n"
            "  runtime error: index 9 out of bounds for type 'int [4]'\n"
            "    %s/src/lib.c:7:12\n" % (self.tree, self.tree))
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = r.stdout.splitlines()
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("index N out of bounds", rows[0])
        self.assertIn("'int [4]'", rows[0])

    def test_each_leak_block_is_a_row(self):
        """Two leak blocks at two locations give two findings rows."""
        write_file(os.path.join(self.tree, "src", "other.c"), "y\n")
        r = self.run_findings(
            "  LeakSanitizer: detected memory leaks\n"
            "    %s/src/lib.c:10\n"
            "  LeakSanitizer: detected memory leaks\n"
            "    %s/src/other.c:20\n" % (self.tree, self.tree))
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = [ln.split("\t") for ln in r.stdout.splitlines()]
        self.assertEqual(len(rows), 2, rows)
        self.assertEqual({row[0] for row in rows},
                         {"src/lib.c", "src/other.c"})


TREE_FILES = {
    "CMakeLists.txt": """\
cmake_minimum_required(VERSION 3.16)
project(fuzzdemo C)
enable_testing()
add_library(fuzzlib STATIC src/lib.c)
add_executable(app src/main.c)
target_link_libraries(app PRIVATE fuzzlib)
add_test(NAME smoke COMMAND app)
""",
    "src/lib.c": """\
#include <stddef.h>
#include <stdint.h>

int demo_sum(const uint8_t *buf, size_t len) {
    if (len == 0)
        return 0;
    uint8_t n = buf[0];
    int sum = 0;
    for (uint8_t i = 0; i < n; i++)
        sum += buf[i + 1];
    return sum;
}
""",
    "src/main.c": """\
#include <stddef.h>
#include <stdint.h>

int demo_sum(const uint8_t *buf, size_t len);

int main(void)
{
    const uint8_t input[] = {1, 42};
    return demo_sum(input, sizeof(input)) == 42 ? 0 : 1;
}
""",
}

HARNESS_C = """\
#include <stddef.h>
#include <stdint.h>

int demo_sum(const uint8_t *buf, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)demo_sum(data, size);
    return 0;
}
"""


def write_bin(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data)


def make_fuzz_project(td, crashes=True, harness_entry=None):
    """tree + vav of the fuzz step tests; returns (tree, vav)."""
    tree = os.path.join(td, "tree")
    for rel, text in TREE_FILES.items():
        write_file(os.path.join(tree, rel), text)
    vav = os.path.join(td, "vav")
    corpus = os.path.join(vav, "fuzz", "demo", "corpus")
    os.makedirs(corpus)
    write_bin(os.path.join(corpus, "a"), b"\x01\x2a")
    write_bin(os.path.join(corpus, "b"), b"\x00")
    write_bin(os.path.join(corpus, "empty"), b"")
    write_file(os.path.join(vav, "fuzz", "demo", "harness.c"),
               HARNESS_C)
    toml = ('name = "fuzzdemo"\nanalyse = ["src"]\n'
            '[[fuzz]]\ntarget = "demo"\n'
            'harness = ["%s"]\nlink = "fuzzlib"\n'
            'corpus = "fuzz/demo/corpus"\n'
            % (harness_entry or "fuzz/demo/harness.c"))
    if crashes:
        cdir = os.path.join(vav, "fuzz", "demo", "crashes")
        os.makedirs(cdir)
        write_bin(os.path.join(cdir, "boom"), b"\x09")
        toml += 'crashes = "fuzz/demo/crashes"\n'
    write_file(os.path.join(vav, "project.toml"), toml)
    return tree, vav


@unittest.skipUnless(tools_on_path(SAMPLE_TOOLS)
                     and san_compilers_on_path(),
                     "engine tools or sanitizers not on PATH")
class FuzzStepTest(EngineTestCase):
    """steps/fuzz.sh on the engine: statuses, findings, metrics and
    the accepted interplay."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree, self.vav = make_fuzz_project(self.td.name)
        self.out = os.path.join(self.td.name, "out")
        self.work = os.path.join(self.td.name, "work")

    def run_step(self, *steps):
        return self.run_engine(*steps, *io_args(self.tree, self.vav,
                                                self.out, self.work))

    def test_no_targets_ok_empty_findings(self):
        vav = os.path.join(self.td.name, "vav-empty")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   'name = "x"\nanalyse = ["src"]\n')
        out = os.path.join(self.td.name, "out-empty")
        r = self.run_engine("fuzz", *io_args(self.tree, vav,
                                             out, self.work))
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(out)
        self.assertEqual(first, "OK")
        self.assertEqual(rows["fuzz"][0], "OK")
        self.assertIn("no fuzz targets", rows["fuzz"][1])
        self.assertEqual(
            read_text(os.path.join(out, "findings", "fuzz.jsonl")), "")
        rec = read_text(os.path.join(out, "records", "fuzz.json"))
        self.assertIn('"targets"', rec)

    def test_clean_corpus_ok(self):
        # no crashes key: drop it from the vav
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('crashes = "fuzz/demo/crashes"\n', ""))
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(first, "OK")
        self.assertEqual(rows["fuzz"][0], "OK")
        self.assertIn("3 inputs of 1 targets", rows["fuzz"][1])
        self.assertEqual(
            read_text(os.path.join(self.out, "findings", "fuzz.jsonl")), "")
        summary = read_text(os.path.join(
            self.out, "logs", "fuzz-summary.txt"))
        self.assertIn("target demo", summary)
        self.assertIn("corpus inputs: 3", summary)
        self.assertNotIn(self.out, summary)
        self.assertNotIn(self.td.name, summary)

    def test_stored_crash_is_finding(self):
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        # the first line is the worst ERROR/FAIL verdict; a lone
        # FINDINGS row leaves it OK and the exit code comes from
        # step_rc
        self.assertEqual(first, "OK")
        self.assertEqual(rows["fuzz"][0], "FINDINGS")
        findings = [json.loads(ln) for ln in read_text(os.path.join(self.out, "findings", "fuzz.jsonl")).splitlines()]
        located = [f for f in findings
                   if f["file"] == "src/lib.c"]
        self.assertTrue(located, findings)
        self.assertTrue(located[0]["rule"].startswith("asan:"),
                        located[0])
        self.assertGreater(located[0]["line"], 0)
        self.assertEqual(located[0]["tool"], "fuzz-replay")
        summary = read_text(os.path.join(
            self.out, "logs", "fuzz-summary.txt"))
        self.assertIn("crash boom", summary)
        self.assertIn("reports:", summary)
        rec = json.loads(read_text(os.path.join(
            self.out, "records", "fuzz.json")))
        metrics = rec.get("metrics", {})
        self.assertIsInstance(metrics.get("findings"), int)
        self.assertGreater(metrics["findings"], 0)
        self.assertEqual(metrics["targets"], 1)
        self.assertEqual(metrics["inputs"], 4)

    def test_build_failure_is_error(self):
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('link = "fuzzlib"',
                                'link = "nosuchlib"'))
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(first, "ERROR")
        self.assertEqual(rows["fuzz"][0], "ERROR")

    def test_link_that_is_not_a_target_is_error(self):
        """'m' exists as a system library: without the NOT TARGET
        guard the link would silently succeed against libm."""
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('link = "fuzzlib"', 'link = "m"'))
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(first, "ERROR")
        self.assertEqual(rows["fuzz"][0], "ERROR")

    def test_missing_harness_is_error(self):
        tree, vav = make_fuzz_project(
            os.path.join(self.td.name, "case2"), crashes=False,
            harness_entry="fuzz/demo/absent.c")
        out = os.path.join(self.td.name, "out2")
        work = os.path.join(self.td.name, "work2")
        r = self.run_engine("fuzz", *io_args(tree, vav, out, work))
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(out)
        self.assertEqual(rows["fuzz"][0], "ERROR")
        self.assertIn("regular file", rows["fuzz"][1])

    def test_symlinked_harness_is_error(self):
        link = os.path.join(self.vav, "fuzz", "demo", "harness.c")
        real = os.path.join(self.td.name, "real-harness.c")
        shutil.move(link, real)
        os.symlink(real, link)
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz"][0], "ERROR")
        self.assertIn("harness", rows["fuzz"][1])

    def test_missing_dict_does_not_fail_the_step(self):
        # a declared but absent dictionary is the campaign's problem,
        # not the replay step's: the fuzz step must not ERROR on it
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('crashes = "fuzz/demo/crashes"\n',
                                'crashes = "fuzz/demo/crashes"\n'
                                'dict = "fuzz/demo/dict.txt"\n'))
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz"][0], "FINDINGS")

    def test_harness_return_value_is_ignored(self):
        # the LLVMFuzzerTestOneInput return is the fuzzer's contract,
        # not a result: -1 and 2 must replay as ok, not exit:255 /
        # driver exit 2
        toml = read_text(os.path.join(self.vav, "project.toml"))
        write_file(os.path.join(self.vav, "project.toml"),
                   toml.replace('crashes = "fuzz/demo/crashes"\n', ""))
        hpath = os.path.join(self.vav, "fuzz", "demo", "harness.c")
        for i, rv in enumerate(("-1", "2")):
            write_file(hpath, HARNESS_C.replace("return 0;",
                                                "return %s;" % rv))
            out = os.path.join(self.td.name, "out-rv%d" % i)
            work = os.path.join(self.td.name, "work-rv%d" % i)
            r = self.run_engine("fuzz", *io_args(self.tree, self.vav,
                                                out, work))
            self.assertEqual(r.returncode, 0, rv + ": " + r.stderr)
            first, rows = status_rows(out)
            self.assertEqual(rows["fuzz"][0], "OK", rv)
            self.assertIn("3 inputs of 1 targets", rows["fuzz"][1])
            tsv = read_text(os.path.join(work, "fuzz",
                                         "rows-demo.tsv"))
            self.assertEqual(
                [ln.rsplit("\t", 1)[1] for ln in
                 tsv.splitlines()], ["ok"] * 3)

    def test_corpus_escaping_vav_is_error(self):
        # a symlinked parent dir must not smuggle in outside inputs
        outside = os.path.join(self.td.name, "outside-corpus")
        os.makedirs(os.path.join(outside, "corpus"))
        write_bin(os.path.join(outside, "corpus", "x"), b"\x01")
        vav = os.path.join(self.td.name, "vav-esc")
        os.makedirs(os.path.join(vav, "fuzz", "demo"))
        write_file(os.path.join(vav, "fuzz", "demo", "harness.c"),
                   HARNESS_C)
        os.symlink(outside, os.path.join(vav, "data"))
        write_file(os.path.join(vav, "project.toml"),
                   'name = "fuzzdemo"\nanalyse = ["src"]\n'
                   '[[fuzz]]\ntarget = "demo"\n'
                   'harness = ["fuzz/demo/harness.c"]\n'
                   'link = "fuzzlib"\n'
                   'corpus = "data/corpus"\n')
        out = os.path.join(self.td.name, "out-esc")
        work = os.path.join(self.td.name, "work-esc")
        r = self.run_engine("fuzz", *io_args(self.tree, vav, out, work))
        self.assertEqual(r.returncode, 2, r.stderr)
        first, rows = status_rows(out)
        self.assertEqual(rows["fuzz"][0], "ERROR")
        self.assertIn("corpus leaves --vav", rows["fuzz"][1])

    def test_all_exit_codes_and_accepted(self):
        r = self.run_step("all")
        self.assertEqual(r.returncode, 1, r.stderr)
        first, rows = status_rows(self.out)
        self.assertEqual(rows["fuzz"][0], "FINDINGS")
        findings = [json.loads(ln) for ln in read_text(os.path.join(self.out, "findings", "fuzz.jsonl")).splitlines()]
        self.assertTrue(findings)
        f = findings[0]
        accepted = os.path.join(self.vav, "accepted.toml")
        write_file(accepted,
                   "[[accepted]]\n"
                   'fingerprint = "%s"\n' % f["fingerprint"] +
                   'tool = "%s"\n' % f["tool"] +
                   'rule = "%s"\n' % f["rule"] +
                   'file = "%s"\n' % f["file"] +
                   'decision = "deliberate"\n'
                   'reason = "test: seeded on purpose"\n'
                   'date = 2026-12-15\n')
        # 'all' seals its --out: the accepted rerun needs a fresh pair
        out2 = os.path.join(self.td.name, "out2")
        work2 = os.path.join(self.td.name, "work2")
        r = self.run_engine("all", *io_args(self.tree, self.vav,
                                            out2, work2))
        # the replay finding is the run's only one: accepted as a
        # known defect it no longer counts, so the run is clean
        self.assertEqual(r.returncode, 0, r.stderr)
        first, rows = status_rows(out2)
        self.assertEqual(rows["fuzz"][0], "FINDINGS")
        self.assertEqual(rows["accepted"][0], "OK")
        # run.json agrees with the step records
        run = json.loads(read_text(os.path.join(
            out2, "run.json")))
        self.assertEqual(run["exit_code"], 0)
        self.assertIn("fuzz", [s["step"] for s in run["steps"]])

    def test_fuzz_rerun_invalidates_accepted(self):
        # an 'all' run leaves an accepted verdict; a fuzz rerun
        # replaces the evidence it judged, so the verdict is stale
        r = self.run_step("all")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertTrue(os.path.exists(
            os.path.join(self.out, ".status", "accepted")))
        r = self.run_step("fuzz")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(self.out, ".status", "accepted")))

    def test_probe_replay_detector(self):
        r = self.run_step("probe")
        self.assertEqual(r.returncode, 0, r.stderr)
        summary = read_text(os.path.join(
            self.out, "logs", "probe-summary.txt"))
        self.assertIn("p_fuzz", summary)
        self.assertIn("replay", summary)


if __name__ == "__main__":
    unittest.main()
