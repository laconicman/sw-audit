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
            "unanalysed = []\nuncovered = []\nuntested = []\n")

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
            'untested = ["locker-app"]\n')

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
        # the closed set is top-level: only [scope] is allowed, so an
        # empty file and a file with nothing but comments are empty
        # policies too
        for text in ("", "# nothing\n"):
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("SCOPE_UNTESTED=()", r.stdout)


if __name__ == "__main__":
    unittest.main()
