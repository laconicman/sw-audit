#!/usr/bin/env python3
"""Tests for tools/policy_config.py - the verifier policy of policy.toml."""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "tools", "policy_config.py")


class PolicyConfigTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = self.td.name

    def write_toml(self, text, name="policy.toml"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def run_cfg(self, path, *extra):
        return subprocess.run(
            [sys.executable, SCRIPT, path, *extra],
            capture_output=True, text=True, timeout=30)

    def eval_emit(self, cfg_text):
        path = self.write_toml(cfg_text)
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = {}
        for line in r.stdout.splitlines():
            name, _, value = line.partition("=")
            out[name] = value
        return out

    def test_absent_file_is_empty_policy(self):
        path = os.path.join(self.dir, "nope.toml")
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=()\nSCOPE_UNCOVERED=()\n"
            "SCOPE_UNTESTED=()\n")
        self.assertEqual(r.stderr, "")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "unanalysed = []\nuncovered = []\nuntested = []\n"
            "criteria.coverage.lines = not set\n"
            "criteria.coverage.branches = not set\n"
            "criteria.coverage.functions = not set\n")

    def test_minimal(self):
        path = self.write_toml(
            '[scope]\nunanalysed = ["app", "tests"]\n'
            'uncovered = ["app"]\nuntested = ["locker-app"]\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=(app tests)\n"
            "SCOPE_UNCOVERED=(app)\n"
            "SCOPE_UNTESTED=(locker-app)\n")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'unanalysed = ["app", "tests"]\n'
            'uncovered = ["app"]\n'
            'untested = ["locker-app"]\n'
            'criteria.coverage.lines = not set\n'
            'criteria.coverage.branches = not set\n'
            'criteria.coverage.functions = not set\n')

    def test_empty_scope_table(self):
        path = self.write_toml("[scope]\n")
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=()\nSCOPE_UNCOVERED=()\n"
            "SCOPE_UNTESTED=()\n")

    def test_unknown_top_level_key_rejected(self):
        r = self.run_cfg(self.write_toml(
            '[scope]\nunanalysed = []\nother = 1\n'))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown keys", r.stderr)
        self.assertIn("other", r.stderr)
        self.assertIn("verifier policy", r.stderr)

    def test_unknown_scope_key_rejected(self):
        r = self.run_cfg(self.write_toml(
            '[scope]\nuntestedx = []\n'))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown keys", r.stderr)
        self.assertIn("untestedx", r.stderr)

    def test_scope_not_a_table_rejected(self):
        for text in ("scope = 1\n", 'scope = "x"\n', "scope = []\n"):
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2)
                self.assertIn("scope", r.stderr)

    def test_path_entries_validated(self):
        bad = [
            # not a list
            '[scope]\nunanalysed = "app"\n',
            '[scope]\nuncovered = "app"\n',
            '[scope]\nuntested = "app"\n',
            # non-string entries
            '[scope]\nunanalysed = [1]\n',
            '[scope]\nuncovered = [true]\n',
            '[scope]\nuntested = [["a"]]\n',
            # absolute paths
            '[scope]\nunanalysed = ["/abs"]\n',
            '[scope]\nuncovered = ["/abs"]\n',
            # dot components
            '[scope]\nunanalysed = ["a/../b"]\n',
            '[scope]\nuncovered = [".."]\n',
            '[scope]\nuntested = ["."]\n',
            '[scope]\nunanalysed = ["./src"]\n',
            '[scope]\nuncovered = ["src//lib"]\n',
            '[scope]\nuntested = ["src/"]\n',
            '[scope]\nunanalysed = [""]\n',
            # control characters
            '[scope]\nunanalysed = ["a\\nb"]\n',
            '[scope]\nuncovered = ["a\\tb"]\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_bad_toml_rejected(self):
        r = self.run_cfg(self.write_toml("[scope\nunclosed\n"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot parse", r.stderr)

    def test_unrelated_keys_tolerated_when_scope_absent(self):
        # the closed set is top-level: only [scope] and [criteria] are
        # allowed, so an empty file and a file with nothing but
        # comments are empty policies too
        for text in ("", "# nothing\n"):
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("SCOPE_UNTESTED=()", r.stdout)

    def test_criteria_table(self):
        path = self.write_toml(
            '[criteria.coverage]\nlines = 60\nbranches = 90.5\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        # emit stays scope-only: the criteria step reads the file
        # itself through policy_config.load
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=()\nSCOPE_UNCOVERED=()\n"
            "SCOPE_UNTESTED=()\n")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "unanalysed = []\nuncovered = []\nuntested = []\n"
            "criteria.coverage.lines = 60\n"
            "criteria.coverage.branches = 90.5\n"
            "criteria.coverage.functions = not set\n")

    def test_criteria_show_normalises_numbers(self):
        # 100.0 and 100 print the same; a non-integral float prints by
        # repr; zero is a valid criterion
        for text, want in (
                ("lines = 100\n", "criteria.coverage.lines = 100\n"),
                ("lines = 100.0\n", "criteria.coverage.lines = 100\n"),
                ("branches = 66.66\n",
                 "criteria.coverage.branches = 66.66\n"),
                ("functions = 0\n",
                 "criteria.coverage.functions = 0\n")):
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(
                    "[criteria.coverage]\n" + text), "--show")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(want, r.stdout)

    def test_criteria_rejected(self):
        bad = [
            # unknown keys at each level
            '[criteria]\nfoo = 1\n',
            '[criteria]\ncoveragex = {}\n',
            '[criteria.coverage]\nmodule = 50\n',
            # criteria / coverage not tables
            'criteria = 1\n',
            'criteria = "x"\n',
            '[criteria]\ncoverage = 5\n',
            '[criteria]\ncoverage = "x"\n',
            # bad values: bool, string, list, negative, >100, nan, inf
            '[criteria.coverage]\nlines = true\n',
            '[criteria.coverage]\nlines = false\n',
            '[criteria.coverage]\nlines = "60"\n',
            '[criteria.coverage]\nlines = [60]\n',
            '[criteria.coverage]\nlines = -0.1\n',
            '[criteria.coverage]\nlines = -1\n',
            '[criteria.coverage]\nlines = 100.1\n',
            '[criteria.coverage]\nlines = 101\n',
            '[criteria.coverage]\nlines = nan\n',
            '[criteria.coverage]\nlines = inf\n',
            '[criteria.coverage]\nlines = -inf\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_error_names_key(self):
        r = self.run_cfg(self.write_toml(
            "[criteria.coverage]\nbranches = 101\n"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("criteria.coverage.branches", r.stderr)


if __name__ == "__main__":
    unittest.main()
