#!/usr/bin/env python3
"""Tests for tools/policy_config.py - the verifier policy of policy.toml."""

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
SCRIPT = os.path.join(TOOLS, "policy_config.py")
sys.path.insert(0, TOOLS)
import policy_config  # noqa: E402

DATE = "2026-12-15"


def sha12(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def grounds(reason="recorded reason", date=DATE, ref=None,
            statement=None):
    """The grounds keys of one decision as TOML lines."""
    lines = ["date = %s" % date, 'reason = "%s"' % reason]
    if ref is not None:
        lines.append('ref = "%s"' % ref)
    if statement is not None:
        lines.append('statement = "%s"' % statement)
    return "\n".join(lines) + "\n"


def scope_entry(key, path, reason="recorded reason", date=DATE,
                ref=None, statement=None, raw=None):
    """One [[scope.<key>]] table; raw replaces the whole entry body
    after the path line for malformed-entry tests."""
    lines = ["[[scope.%s]]" % key, 'path = "%s"' % path]
    lines.append(raw if raw is not None
                 else grounds(reason, date, ref, statement).rstrip("\n"))
    return "\n".join(lines) + "\n"


def coverage(pairs=(), reason="recorded reason", date=DATE,
             ref=None, statement=None):
    """A [criteria.coverage] table: (key, toml-value) threshold lines
    plus grounds."""
    return ("[criteria.coverage]\n" + "".join(
        "%s = %s\n" % (k, v) for k, v in pairs)
        + grounds(reason, date, ref, statement))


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

    def write_file(self, rel, text="x\n"):
        path = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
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
            "CRIT_FUZZ_REQUIRED=()\n"
            "CRIT_FUZZ_GROWTH=''\n"
            "CRIT_FUZZ_GROWTH_WAIVED_AT_LINES=''\n"
            "CRIT_FUZZ_EXCLUDED_TARGETS=()\n")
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
            "criteria.fuzz.growth = not set\n"
            "criteria.fuzz.growth_waived_at_lines = not set\n"
            "criteria.fuzz.required = []\n"
            "criteria.fuzz.excluded = []\n"
            "criteria.coverage.grounds = not set\n"
            "criteria.fuzz.grounds = not set\n")

    def test_minimal(self):
        path = self.write_toml(
            scope_entry("unanalysed", "app")
            + scope_entry("unanalysed", "tests")
            + scope_entry("uncovered", "app")
            + scope_entry("untested", "locker-app"))
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "SCOPE_UNANALYSED=(app tests)\n"
            "SCOPE_UNCOVERED=(app)\n"
            "SCOPE_UNTESTED=(locker-app)\n"
            "CRIT_FUZZ_NO_NEW_PATH=''\nCRIT_FUZZ_STABILITY=''\n"
            "CRIT_FUZZ_STABILITY_BP=''\n"
            "CRIT_FUZZ_REQUIRED=()\n"
            "CRIT_FUZZ_GROWTH=''\n"
            "CRIT_FUZZ_GROWTH_WAIVED_AT_LINES=''\n"
            "CRIT_FUZZ_EXCLUDED_TARGETS=()\n")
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
            'criteria.fuzz.growth = not set\n'
            'criteria.fuzz.growth_waived_at_lines = not set\n'
            'criteria.fuzz.required = []\n'
            'criteria.fuzz.excluded = []\n'
            'scope.unanalysed.app = 2026-12-15 '
            f'reason-sha256:{sha12("recorded reason")}\n'
            'scope.unanalysed.tests = 2026-12-15 '
            f'reason-sha256:{sha12("recorded reason")}\n'
            'scope.uncovered.app = 2026-12-15 '
            f'reason-sha256:{sha12("recorded reason")}\n'
            'scope.untested.locker-app = 2026-12-15 '
            f'reason-sha256:{sha12("recorded reason")}\n'
            'criteria.coverage.grounds = not set\n'
            'criteria.fuzz.grounds = not set\n')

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
            "CRIT_FUZZ_REQUIRED=()\n"
            "CRIT_FUZZ_GROWTH=''\n"
            "CRIT_FUZZ_GROWTH_WAIVED_AT_LINES=''\n"
            "CRIT_FUZZ_EXCLUDED_TARGETS=()\n")

    def test_unknown_top_level_key_rejected(self):
        r = self.run_cfg(self.write_toml(
            scope_entry("unanalysed", "app") + 'other = 1\n'))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown keys", r.stderr)
        self.assertIn("other", r.stderr)
        self.assertIn("verifier policy", r.stderr)

    def test_unknown_scope_key_rejected(self):
        r = self.run_cfg(self.write_toml(
            scope_entry("untestedx", "app")))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown keys", r.stderr)
        self.assertIn("untestedx", r.stderr)

    def test_scope_not_a_table_rejected(self):
        for text in ("scope = 1\n", 'scope = "x"\n', "scope = []\n"):
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2)
                self.assertIn("scope", r.stderr)

    def test_scope_string_list_rejected(self):
        # the pre-grounds form: a list of plain paths is an error now
        for key in ("unanalysed", "uncovered", "untested"):
            with self.subTest(key=key):
                r = self.run_cfg(self.write_toml(
                    "[scope]\n%s = [\"app\"]\n" % key))
                self.assertEqual(r.returncode, 2)
                self.assertIn(
                    f"scope.{key}: entries must be tables with path, "
                    "date and reason", r.stderr)

    def test_scope_entry_rejected(self):
        bad = [
            # entry not a table
            '[scope]\nunanalysed = [1]\n',
            '[scope]\nuncovered = [["a"]]\n',
            '[scope]\nuntested = [true]\n',
            # unknown keys
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "r"\n'
                            'bogus = 1'),
            # missing path
            "[[scope.unanalysed]]\n" + grounds() + "\n",
            # path not a plain relative path
            '[[scope.unanalysed]]\npath = "/abs"\n' + grounds(),
            '[[scope.unanalysed]]\npath = "a/../b"\n' + grounds(),
            '[[scope.unanalysed]]\npath = ""\n' + grounds(),
            '[[scope.unanalysed]]\npath = 1\n' + grounds(),
            # missing grounds
            '[[scope.unanalysed]]\npath = "app"\n',
            '[[scope.unanalysed]]\npath = "app"\ndate = 2026-12-15\n',
            '[[scope.unanalysed]]\npath = "app"\nreason = "r"\n',
            # date: string, datetime, int
            scope_entry("unanalysed", "app",
                        raw='date = "2026-12-15"\nreason = "r"'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15T10:00:00\n'
                            'reason = "r"'),
            scope_entry("unanalysed", "app",
                        raw='date = 20261215\nreason = "r"'),
            # reason: empty, blank, non-string, control characters
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = ""'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "   "'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = 1'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "a\\nb"'),
            # ref: empty, non-string, control characters
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "r"\n'
                            'ref = ""'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "r"\n'
                            'ref = "  "'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "r"\n'
                            'ref = 1'),
            scope_entry("unanalysed", "app",
                        raw='date = 2026-12-15\nreason = "r"\n'
                            'ref = "a\\tb"'),
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_scope_duplicate_path_rejected(self):
        text = (scope_entry("unanalysed", "app")
                + scope_entry("unanalysed", "app")
                + scope_entry("unanalysed", "tests"))
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 2)
        self.assertIn("duplicate path", r.stderr)
        # the same path under a different scope key is fine
        text = (scope_entry("unanalysed", "app")
                + scope_entry("uncovered", "app"))
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_scope_statement_rejected(self):
        stmt = 'statement = "docs/why.md"\n'
        # missing file
        text = scope_entry("unanalysed", "app",
                           raw='date = 2026-12-15\nreason = "r"\n'
                               + stmt)
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 2)
        self.assertIn("statement", r.stderr)
        # a directory is not a regular file
        os.makedirs(os.path.join(self.dir, "docs"))
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 2)
        self.assertIn("statement", r.stderr)
        self.write_file("docs/why.md")
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 0, r.stderr)
        # a symlinked component
        os.remove(os.path.join(self.dir, "docs", "why.md"))
        os.rmdir(os.path.join(self.dir, "docs"))
        os.makedirs(os.path.join(self.dir, "real"))
        self.write_file("real/why.md")
        os.symlink(os.path.join(self.dir, "real"),
                   os.path.join(self.dir, "docs"))
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)
        # the statement file itself a symlink
        os.remove(os.path.join(self.dir, "docs"))
        os.makedirs(os.path.join(self.dir, "docs"))
        os.symlink(os.path.join(self.dir, "real", "why.md"),
                   os.path.join(self.dir, "docs", "why.md"))
        r = self.run_cfg(self.write_toml(text))
        self.assertEqual(r.returncode, 2)
        self.assertIn("symlink", r.stderr)

    def test_scope_statement_under_git_rejected(self):
        # the directory digest skips .git, so a statement there
        # would be quoted without being bound to the run
        for rel in (".git/why.md", "docs/.git/why.md"):
            with self.subTest(rel=rel):
                self.write_file(rel)
                text = scope_entry(
                    "unanalysed", "app",
                    raw='date = 2026-12-15\nreason = "r"\n'
                        'statement = "%s"\n' % rel)
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2)
                self.assertIn(".git", r.stderr)

    def test_scope_statement_path_rejected(self):
        for stmt in ('"../x.md"', '"/abs/x.md"', '"a//b.md"',
                     '"./x.md"', '""'):
            with self.subTest(stmt=stmt):
                text = scope_entry(
                    "unanalysed", "app",
                    raw='date = 2026-12-15\nreason = "r"\n'
                        'statement = %s' % stmt)
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2)
                self.assertIn("verifier policy", r.stderr)

    def test_scope_show_ref_and_statement(self):
        self.write_file("docs/why.md", "because reasons\n")
        text = scope_entry(
            "uncovered", "src/gen", reason="generated output",
            ref="plan-5", statement="docs/why.md")
        r = self.run_cfg(self.write_toml(text), "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        digest = hashlib.sha256(b"because reasons\n").hexdigest()[:12]
        self.assertIn(
            "scope.uncovered.src/gen = 2026-12-15 "
            f'reason-sha256:{sha12("generated output")} '
            f'ref plan-5 statement-sha256:{digest}\n', r.stdout)

    def test_legacy_scope_string_lists(self):
        # legacy=True reads the pre-grounds form: plain path lists and
        # missing grounds tolerated as None - tools/report.py only
        path = self.write_toml(
            '[scope]\nunanalysed = ["app", "tests"]\n'
            'uncovered = ["app"]\nuntested = []\n')
        cfg = policy_config.load(path, legacy=True)
        self.assertEqual(cfg["unanalysed"], ["app", "tests"])
        self.assertEqual(
            cfg["scope_entries"]["unanalysed"],
            [{"path": "app", "date": None, "reason": None,
              "ref": None, "statement": None},
             {"path": "tests", "date": None, "reason": None,
              "ref": None, "statement": None}])
        # strict load refuses the same file
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(path)

    def test_legacy_scope_entries_missing_grounds(self):
        # table entries missing date/reason are tolerated in legacy
        path = self.write_toml(
            '[[scope.unanalysed]]\npath = "app"\n')
        cfg = policy_config.load(path, legacy=True)
        self.assertEqual(cfg["scope_entries"]["unanalysed"],
                         [{"path": "app", "date": None,
                           "reason": None, "ref": None,
                           "statement": None}])
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(path)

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
        path = self.write_toml(coverage([("lines", 60),
                                         ("branches", 90.5)]))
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
            "CRIT_FUZZ_REQUIRED=()\n"
            "CRIT_FUZZ_GROWTH=''\n"
            "CRIT_FUZZ_GROWTH_WAIVED_AT_LINES=''\n"
            "CRIT_FUZZ_EXCLUDED_TARGETS=()\n")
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
            "criteria.fuzz.growth = not set\n"
            "criteria.fuzz.growth_waived_at_lines = not set\n"
            "criteria.fuzz.required = []\n"
            "criteria.fuzz.excluded = []\n"
            "criteria.coverage.grounds = 2026-12-15 "
            f'reason-sha256:{sha12("recorded reason")}\n'
            "criteria.fuzz.grounds = not set\n")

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
                    "[criteria.coverage]\n" + text + grounds()),
                    "--show")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn(want, r.stdout)

    def test_criteria_rejected(self):
        bad = [
            # unknown keys at each level
            '[criteria]\nfoo = 1\n',
            '[criteria]\ncoveragex = {}\n',
            '[criteria.coverage]\nmodule = 50\n' + grounds(),
            # criteria / coverage not tables
            'criteria = 1\n',
            'criteria = "x"\n',
            '[criteria]\ncoverage = 5\n',
            '[criteria]\ncoverage = "x"\n',
            # bad values: bool, string, list, negative, >100, nan, inf
            coverage([("lines", "true")], reason="r"),
            coverage([("lines", "false")], reason="r"),
            coverage([("lines", '"60"')], reason="r"),
            coverage([("lines", "[60]")], reason="r"),
            coverage([("lines", "-0.1")], reason="r"),
            coverage([("lines", "-1")], reason="r"),
            coverage([("lines", "100.1")], reason="r"),
            coverage([("lines", "101")], reason="r"),
            coverage([("lines", "nan")], reason="r"),
            coverage([("lines", "inf")], reason="r"),
            coverage([("lines", "-inf")], reason="r"),
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_grounds_rejected(self):
        bad = [
            # grounds keys without any threshold
            "[criteria.coverage]\n" + grounds(),
            "[criteria.coverage]\n" + grounds() + 'ref = "x"\n',
            # threshold without grounds
            "[criteria.coverage]\nlines = 60\n",
            "[criteria.coverage]\nlines = 60\ndate = 2026-12-15\n",
            "[criteria.coverage]\nlines = 60\nreason = \"r\"\n",
            # grounds values invalid
            coverage([("lines", 60)], reason=""),
            coverage([("lines", 60)], date="2026-12-15T00:00:00"),
            coverage([("lines", 60)], date='"2026-12-15"'),
            # grounds keys on a criteria table with no coverage
            "[criteria]\ncoverage = {date = 2026-12-15, "
            "reason = \"r\"}\n",
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_error_names_key(self):
        r = self.run_cfg(self.write_toml(
            coverage([("branches", 101)])))
        self.assertEqual(r.returncode, 2)
        self.assertIn("criteria.coverage.branches", r.stderr)

    def test_criteria_fuzz_emit_and_show(self):
        path = self.write_toml(
            "[criteria.fuzz]\nno_new_path_seconds = 120\n"
            "stability = 85.5\nrequired = [\"demo\", \"other\"]\n"
            + grounds())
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
        self.assertIn(
            "criteria.fuzz.grounds = 2026-12-15 "
            f'reason-sha256:{sha12("recorded reason")}\n', r.stdout)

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
                    "[criteria.fuzz]\nstability = %s\n" % pct
                    + grounds())
                self.assertEqual(out["CRIT_FUZZ_STABILITY_BP"], bp)

    def test_criteria_fuzz_show_normalises(self):
        r = self.run_cfg(self.write_toml(
            "[criteria.fuzz]\nstability = 100.0\n" + grounds()),
            "--show")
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
            '[criteria.fuzz]\nno_new_path_seconds = true\n' + grounds(),
            '[criteria.fuzz]\nno_new_path_seconds = 1.5\n' + grounds(),
            '[criteria.fuzz]\nno_new_path_seconds = "60"\n' + grounds(),
            '[criteria.fuzz]\nno_new_path_seconds = 0\n' + grounds(),
            '[criteria.fuzz]\nno_new_path_seconds = -3\n' + grounds(),
            # stability: bool, string, out of range
            '[criteria.fuzz]\nstability = false\n' + grounds(),
            '[criteria.fuzz]\nstability = "90"\n' + grounds(),
            '[criteria.fuzz]\nstability = -0.5\n' + grounds(),
            '[criteria.fuzz]\nstability = 100.1\n' + grounds(),
            '[criteria.fuzz]\nstability = nan\n' + grounds(),
            # required: not a list, bad names, duplicates
            '[criteria.fuzz]\nrequired = "demo"\n' + grounds(),
            '[criteria.fuzz]\nrequired = [1]\n' + grounds(),
            '[criteria.fuzz]\nrequired = ["Demo"]\n' + grounds(),
            '[criteria.fuzz]\nrequired = ["a_b"]\n' + grounds(),
            '[criteria.fuzz]\nrequired = ["-x"]\n' + grounds(),
            '[criteria.fuzz]\nrequired = ["demo", "demo"]\n'
            + grounds(),
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_fuzz_grounds_rejected(self):
        bad = [
            # grounds keys without any criterion (excluded alone is
            # not a criterion)
            "[criteria.fuzz]\n" + grounds(),
            "[criteria.fuzz]\n" + grounds() + 'ref = "x"\n',
            "[criteria.fuzz]\nexcluded = []\n" + grounds(),
            # a criterion without grounds
            "[criteria.fuzz]\nstability = 90\n",
            "[criteria.fuzz]\nrequired = [\"demo\"]\n",
            # grounds values invalid
            "[criteria.fuzz]\nstability = 90\n" + grounds(reason=""),
            "[criteria.fuzz]\nstability = 90\n"
            + grounds(date="2026-12-15T00:00:00"),
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_fuzz_error_names_key(self):
        r = self.run_cfg(self.write_toml(
            "[criteria.fuzz]\nrequired = [\"a\", \"a\"]\n" + grounds()))
        self.assertEqual(r.returncode, 2)
        self.assertIn("criteria.fuzz.required", r.stderr)

    def test_criteria_fuzz_growth_emit_and_show(self):
        path = self.write_toml(
            "[criteria.fuzz]\ngrowth = 2.0\n"
            "growth_waived_at_lines = 90\n" + grounds())
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CRIT_FUZZ_GROWTH=2\n", r.stdout)
        self.assertIn("CRIT_FUZZ_GROWTH_WAIVED_AT_LINES=90\n",
                      r.stdout)
        self.assertIn("CRIT_FUZZ_EXCLUDED_TARGETS=()\n", r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("criteria.fuzz.growth = 2\n", r.stdout)
        self.assertIn("criteria.fuzz.growth_waived_at_lines = 90\n",
                      r.stdout)
        self.assertIn("criteria.fuzz.excluded = []\n", r.stdout)

    def test_criteria_fuzz_growth_rejected(self):
        bad = [
            # growth: bool, string, below 1, nan, inf
            '[criteria.fuzz]\ngrowth = true\n' + grounds(),
            '[criteria.fuzz]\ngrowth = "2"\n' + grounds(),
            '[criteria.fuzz]\ngrowth = 0.9\n' + grounds(),
            '[criteria.fuzz]\ngrowth = 0\n' + grounds(),
            '[criteria.fuzz]\ngrowth = -1\n' + grounds(),
            '[criteria.fuzz]\ngrowth = nan\n' + grounds(),
            '[criteria.fuzz]\ngrowth = inf\n' + grounds(),
            # growth_waived_at_lines: bool, string, out of range
            '[criteria.fuzz]\ngrowth = 2\n'
            'growth_waived_at_lines = false\n' + grounds(),
            '[criteria.fuzz]\ngrowth = 2\n'
            'growth_waived_at_lines = "90"\n' + grounds(),
            '[criteria.fuzz]\ngrowth = 2\n'
            'growth_waived_at_lines = -0.5\n' + grounds(),
            '[criteria.fuzz]\ngrowth = 2\n'
            'growth_waived_at_lines = 100.1\n' + grounds(),
            # growth_waived_at_lines without growth
            '[criteria.fuzz]\ngrowth_waived_at_lines = 90\n'
            + grounds(),
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_fuzz_excluded_emit_and_show(self):
        path = self.write_toml(
            '[criteria.fuzz]\ngrowth = 2\n' + grounds() + '\n'
            '[[criteria.fuzz.excluded]]\n'
            'target = "demo"\nfile = "src/lib.c"\nline = 12\n'
            'reason = "unreachable with the caller args"\n'
            'date = 2026-12-14\n\n'
            '[[criteria.fuzz.excluded]]\n'
            'target = "other"\nfile = "src/x.c"\nline = 40\n'
            'reason = "defensive branch"\n'
            'date = 2026-12-15\nref = "plan-2"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CRIT_FUZZ_EXCLUDED_TARGETS=(demo other)\n",
                      r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            'criteria.fuzz.excluded[0] = {target = "demo", '
            'file = "src/lib.c", line = 12, reason = "unreachable '
            'with the caller args"}\n', r.stdout)
        self.assertIn(
            'criteria.fuzz.excluded[1] = {target = "other", '
            'file = "src/x.c", line = 40, reason = "defensive '
            'branch"}\n', r.stdout)
        self.assertRegex(
            r.stdout,
            r'criteria\.fuzz\.excluded\[0\]\.grounds = 2026-12-14 '
            r'reason-sha256:[0-9a-f]{12}\n')
        self.assertRegex(
            r.stdout,
            r'criteria\.fuzz\.excluded\[1\]\.grounds = 2026-12-15 '
            r'reason-sha256:[0-9a-f]{12} ref plan-2\n')

    def test_criteria_fuzz_excluded_rejected(self):
        entry = ('[[criteria.fuzz.excluded]]\ntarget = "demo"\n'
                 'file = "src/lib.c"\nline = 12\nreason = "r"\n'
                 'date = 2026-12-15\n')
        bad = [
            # excluded not a list of tables
            '[criteria.fuzz]\nexcluded = 1\n',
            '[criteria.fuzz]\nexcluded = ["x"]\n',
            # entry key set: missing and unknown
            '[criteria.fuzz]\n'
            '[[criteria.fuzz.excluded]]\ntarget = "demo"\n'
            'file = "src/lib.c"\nline = 12\nreason = "r"\n'
            'date = 2026-12-15\nfile2 = "x"\n',
            entry.replace('date = 2026-12-15\n', ''),
            entry.replace('reason = "r"\n', ''),
            # target: bad type, bad name
            entry.replace('target = "demo"', 'target = 1'),
            entry.replace('target = "demo"', 'target = "Demo"'),
            entry.replace('target = "demo"', 'target = "a_b"'),
            # file: bad type, absolute, dot components
            entry.replace('file = "src/lib.c"', 'file = 1'),
            entry.replace('file = "src/lib.c"', 'file = "/abs"'),
            entry.replace('file = "src/lib.c"', 'file = "../x"'),
            entry.replace('file = "src/lib.c"', 'file = "a//b"'),
            # line: bool, float, string, zero, negative
            entry.replace('line = 12', 'line = true'),
            entry.replace('line = 12', 'line = 1.5'),
            entry.replace('line = 12', 'line = "12"'),
            entry.replace('line = 12', 'line = 0'),
            entry.replace('line = 12', 'line = -2'),
            # reason: empty, non-string, control characters
            entry.replace('reason = "r"', 'reason = ""'),
            entry.replace('reason = "r"', 'reason = 1'),
            entry.replace('reason = "r"', 'reason = "a\\nb"'),
            entry.replace('reason = "r"', 'reason = "a\\tb"'),
            # date: missing covered above; wrong types
            entry.replace('date = 2026-12-15', 'date = "2026-12-15"'),
            entry.replace('date = 2026-12-15',
                          'date = 2026-12-15T10:00:00'),
            # duplicate (target, file, line)
            entry + entry,
        ]
        for text in bad:
            with self.subTest(text=text[:80]):
                r = self.run_cfg(self.write_toml(text))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("verifier policy", r.stderr)

    def test_criteria_fuzz_excluded_same_line_other_target_ok(self):
        # the same file:line under a different target is a different
        # entry - only (target, file, line) triples must be unique
        path = self.write_toml(
            '[[criteria.fuzz.excluded]]\ntarget = "a"\n'
            'file = "src/lib.c"\nline = 12\nreason = "r"\n'
            'date = 2026-12-15\n\n'
            '[[criteria.fuzz.excluded]]\ntarget = "b"\n'
            'file = "src/lib.c"\nline = 12\nreason = "r"\n'
            'date = 2026-12-15\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CRIT_FUZZ_EXCLUDED_TARGETS=(a b)\n", r.stdout)

    def test_legacy_criteria_missing_grounds(self):
        # legacy=True tolerates thresholds without grounds: the
        # grounds dict comes back with None fields
        path = self.write_toml(
            "[criteria.coverage]\nlines = 60\n"
            "[criteria.fuzz]\nstability = 90\n")
        cfg = policy_config.load(path, legacy=True)
        self.assertEqual(
            cfg["criteria"]["coverage_grounds"],
            {"date": None, "reason": None, "ref": None,
             "statement": None})
        self.assertEqual(
            cfg["criteria"]["fuzz_grounds"],
            {"date": None, "reason": None, "ref": None,
             "statement": None})
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(path)

    def test_legacy_excluded_blank_reason(self):
        # before grounds were required an exclusion needed only a
        # non-empty reason: spaces alone sealed a run, so legacy
        # reads it; strict mode and an empty reason still refuse
        text = ('[[criteria.fuzz.excluded]]\ntarget = "a"\n'
                'file = "src/lib.c"\nline = 12\nreason = "%s"\n')
        path = self.write_toml(text % " ")
        cfg = policy_config.load(path, legacy=True)
        self.assertEqual(
            cfg["criteria"]["fuzz"]["excluded"][0]["reason"], " ")
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(self.write_toml(
                text % " " + 'date = 2026-12-15\n'))
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(self.write_toml(text % ""),
                               legacy=True)

    def test_legacy_excluded_missing_date(self):
        # excluded entries keep reason required in legacy; a missing
        # date is tolerated as None
        path = self.write_toml(
            '[[criteria.fuzz.excluded]]\ntarget = "a"\n'
            'file = "src/lib.c"\nline = 12\nreason = "r"\n')
        cfg = policy_config.load(path, legacy=True)
        self.assertEqual(cfg["criteria"]["fuzz"]["excluded"],
                         [{"target": "a", "file": "src/lib.c",
                           "line": 12, "reason": "r", "date": None,
                           "ref": None, "statement": None}])
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(path)
        # a missing reason is an error even in legacy
        path = self.write_toml(
            '[[criteria.fuzz.excluded]]\ntarget = "a"\n'
            'file = "src/lib.c"\nline = 12\ndate = 2026-12-15\n')
        with self.assertRaises(policy_config.ConfigError):
            policy_config.load(path, legacy=True)

    def test_write_excluded_tsv(self):
        path = self.write_toml(
            '[[criteria.fuzz.excluded]]\ntarget = "demo"\n'
            'file = "src/lib.c"\nline = 12\n'
            'reason = "unreachable; with: punctuation"\n'
            'date = 2026-12-15\n\n'
            '[[criteria.fuzz.excluded]]\ntarget = "other"\n'
            'file = "src/x.c"\nline = 40\nreason = "r2"\n'
            'date = 2026-12-15\n')
        tsv = os.path.join(self.dir, "excluded.tsv")
        r = self.run_cfg(path, "--write-excluded", tsv)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "")
        with open(tsv, encoding="utf-8") as fh:
            self.assertEqual(
                fh.read(),
                "demo\tsrc/lib.c\t12\tunreachable; with: punctuation\n"
                "other\tsrc/x.c\t40\tr2\n")

    def test_write_excluded_absent_policy_writes_empty(self):
        tsv = os.path.join(self.dir, "excluded.tsv")
        r = self.run_cfg(os.path.join(self.dir, "nope.toml"),
                         "--write-excluded", tsv)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(tsv, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "")

    def test_write_excluded_bad_policy_rejected(self):
        path = self.write_toml(
            '[criteria.fuzz]\nexcluded = 1\n')
        r = self.run_cfg(path, "--write-excluded",
                         os.path.join(self.dir, "x.tsv"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("verifier policy", r.stderr)


if __name__ == "__main__":
    unittest.main()
