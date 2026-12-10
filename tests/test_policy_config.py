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
            "SCOPE_UNTESTED=()\n"
            "CRIT_FUZZ_NO_NEW_PATH=''\nCRIT_FUZZ_STABILITY=''\n"
            "CRIT_FUZZ_STABILITY_BP=''\n"
            "CRIT_FUZZ_REQUIRED=()\n")
        self.assertEqual(r.stderr, "")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "unanalysed = []\nuncovered = []\nuntested = []\n"
            "criteria.coverage.lines = not set\n"
            "criteria.coverage.branches = not set\n"
            "criteria.coverage.functions = not set\n"
            "criteria.fuzz.no_new_path_seconds = not set\n"
            "criteria.fuzz.stability = not set\n"
            "criteria.fuzz.required = []\n")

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
            "SCOPE_UNTESTED=(locker-app)\n"
            "CRIT_FUZZ_NO_NEW_PATH=''\nCRIT_FUZZ_STABILITY=''\n"
            "CRIT_FUZZ_STABILITY_BP=''\n"
            "CRIT_FUZZ_REQUIRED=()\n")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'unanalysed = ["app", "tests"]\n'
            'uncovered = ["app"]\n'
            'untested = ["locker-app"]\n'
            'criteria.coverage.lines = not set\n'
            'criteria.coverage.branches = not set\n'
            'criteria.coverage.functions = not set\n'
            'criteria.fuzz.no_new_path_seconds = not set\n'
            'criteria.fuzz.stability = not set\n'
            'criteria.fuzz.required = []\n')

    def test_empty_scope_table(self):
        path = self.write_toml("[scope]\n")
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=()\nSCOPE_UNCOVERED=()\n"
            "SCOPE_UNTESTED=()\n"
            "CRIT_FUZZ_NO_NEW_PATH=''\nCRIT_FUZZ_STABILITY=''\n"
            "CRIT_FUZZ_STABILITY_BP=''\n"
            "CRIT_FUZZ_REQUIRED=()\n")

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
        # emit carries the campaign criteria too; the coverage
        # criteria stay file-only for the criteria step
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=()\nSCOPE_UNCOVERED=()\n"
            "SCOPE_UNTESTED=()\n"
            "CRIT_FUZZ_NO_NEW_PATH=''\nCRIT_FUZZ_STABILITY=''\n"
            "CRIT_FUZZ_STABILITY_BP=''\n"
            "CRIT_FUZZ_REQUIRED=()\n")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "unanalysed = []\nuncovered = []\nuntested = []\n"
            "criteria.coverage.lines = 60\n"
            "criteria.coverage.branches = 90.5\n"
            "criteria.coverage.functions = not set\n"
            "criteria.fuzz.no_new_path_seconds = not set\n"
            "criteria.fuzz.stability = not set\n"
            "criteria.fuzz.required = []\n")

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

    def test_criteria_fuzz_emit_and_show(self):
        path = self.write_toml(
            '[criteria.fuzz]\nno_new_path_seconds = 120\n'
            'stability = 85.5\nrequired = ["demo", "other"]\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CRIT_FUZZ_NO_NEW_PATH=120\n", r.stdout)
        self.assertIn("CRIT_FUZZ_STABILITY=85.5\n", r.stdout)
        self.assertIn("CRIT_FUZZ_STABILITY_BP=8550\n", r.stdout)
        self.assertIn("CRIT_FUZZ_REQUIRED=(demo other)\n", r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("criteria.fuzz.no_new_path_seconds = 120\n",
                      r.stdout)
        self.assertIn("criteria.fuzz.stability = 85.5\n", r.stdout)
        self.assertIn('criteria.fuzz.required = ["demo", "other"]\n',
                      r.stdout)

    def test_criteria_fuzz_stability_bp_rounds_up(self):
        # the integer threshold the campaign compares: percent times
        # 100, rounded UP so a measured basis point count below the
        # exact requirement can never pass
        for pct, bp in (("80.04", "8004"), ("80.05", "8005"),
                        ("80.041", "8005"), ("80.039", "8004"),
                        ("95", "9500"), ("85.5", "8550"),
                        ("100", "10000")):
            with self.subTest(stability=pct):
                out = self.eval_emit(
                    "[criteria.fuzz]\nstability = %s\n" % pct)
                self.assertEqual(out["CRIT_FUZZ_STABILITY_BP"], bp)

    def test_criteria_fuzz_show_normalises(self):
        r = self.run_cfg(self.write_toml(
            "[criteria.fuzz]\nstability = 100.0\n"), "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("criteria.fuzz.stability = 100\n", r.stdout)

    def test_criteria_fuzz_rejected(self):
        bad = [
            # unknown key
            '[criteria.fuzz]\nfoo = 1\n',
            # fuzz not a table
            'criteria = { fuzz = 1 }\n',
            '[criteria]\nfuzz = 5\n',
            # no_new_path_seconds: bool, float, string, zero, negative
            '[criteria.fuzz]\nno_new_path_seconds = true\n',
            '[criteria.fuzz]\nno_new_path_seconds = 1.5\n',
            '[criteria.fuzz]\nno_new_path_seconds = "60"\n',
            '[criteria.fuzz]\nno_new_path_seconds = 0\n',
            '[criteria.fuzz]\nno_new_path_seconds = -3\n',
            # stability: bool, string, out of range
            '[criteria.fuzz]\nstability = false\n',
            '[criteria.fuzz]\nstability = "90"\n',
            '[criteria.fuzz]\nstability = -0.5\n',
            '[criteria.fuzz]\nstability = 100.1\n',
            '[criteria.fuzz]\nstability = nan\n',
            # required: not a list, bad names, duplicates
            '[criteria.fuzz]\nrequired = "demo"\n',
            '[criteria.fuzz]\nrequired = [1]\n',
            '[criteria.fuzz]\nrequired = ["Demo"]\n',
            '[criteria.fuzz]\nrequired = ["a_b"]\n',
            '[criteria.fuzz]\nrequired = ["-x"]\n',
            '[criteria.fuzz]\nrequired = ["demo", "demo"]\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_fuzz_error_names_key(self):
        r = self.run_cfg(self.write_toml(
            "[criteria.fuzz]\nrequired = [\"a\", \"a\"]\n"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("criteria.fuzz.required", r.stderr)


if __name__ == "__main__":
    unittest.main()
