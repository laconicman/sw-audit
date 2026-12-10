#!/usr/bin/env python3
"""Tests for tools/project_config.py - project description from project.toml."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "tools", "project_config.py")


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.dir = self.td.name

    def write_toml(self, text, name="project.toml"):
        # analyse is a required key; tests that do not exercise it get
        # a valid default appended
        if "analyse" not in text:
            text += 'analyse = ["src"]\n'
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
        # eval the bash assignment in a subshell
        out = subprocess.run(
            ["bash", "-c", f'eval "$1"; printf %s "$PROJECT_NAME"',
             "x", r.stdout],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout

    def test_minimal(self):
        path = self.write_toml('name = "minimal"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            "PROJECT_NAME=minimal\nANALYSE=(src)\nCMAKE_ARGS=()\n"
            "INGEST_CHECKS=()\nINGEST_FORMATS=()\nINGEST_REPORTS=()\n"
            "INGEST_TOOLS=()\nINGEST_SAME_AS=()\n"
            "FUZZ_TARGETS=()\nFUZZ_LINKS=()\nFUZZ_CORPORA=()\n"
            "FUZZ_CRASHES=()\nFUZZ_DICTS=()\nFUZZ_FUNCTIONS=()\n")
        self.assertEqual(r.stderr, "")
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'name = minimal\nanalyse = ["src"]\ncmake_args = []\n')

    def test_name_charsets(self):
        for name in ("a", "a.b-c_d", "org/proj", "a..b", "A/9.z-Z_0"):
            with self.subTest(name=name):
                self.assertEqual(self.eval_emit(f'name = "{name}"\n'), name)

    def test_unknown_key_rejected(self):
        r = self.run_cfg(self.write_toml(
            'name = "x"\nsrc = "src"\n'))
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown keys", r.stderr)
        self.assertIn("src", r.stderr)

    def test_missing_name_rejected(self):
        r = self.run_cfg(self.write_toml("# empty\n"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("missing required key name", r.stderr)

    def test_name_wrong_type_rejected(self):
        for bad in ("42", "[1, 2]", "true"):
            with self.subTest(bad=bad):
                r = self.run_cfg(self.write_toml(f"name = {bad}\n"))
                self.assertEqual(r.returncode, 2)
                self.assertIn("must be a string", r.stderr)

    def test_name_invalid_rejected(self):
        bad_names = ["", "a b", "a'b", 'a"b', "a;b", "${x}", "a$b",
                     "../a", "a/../b", "..", "a//b", "/a", "a/", "a b/c"]
        for name in bad_names:
            with self.subTest(name=name):
                r = self.run_cfg(self.write_toml(
                    "name = " + json.dumps(name) + "\n"))
                self.assertEqual(r.returncode, 2, name)
                self.assertIn("project description", r.stderr)

    def test_bad_toml_rejected(self):
        r = self.run_cfg(self.write_toml("name = [unclosed\n"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot parse", r.stderr)

    def test_missing_file_rejected(self):
        r = self.run_cfg(os.path.join(self.dir, "nope.toml"))
        self.assertEqual(r.returncode, 2)
        self.assertIn("cannot read", r.stderr)

    def test_analyse_required(self):
        r = self.run_cfg(self.write_toml('name = "x"\nanalyse = []\n'))
        self.assertEqual(r.returncode, 2)
        self.assertIn("analyse", r.stderr)
        # a toml without the key at all
        path = os.path.join(self.dir, "bare.toml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write('name = "x"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 2)
        self.assertIn("missing required key analyse", r.stderr)

    def test_analyse_entries_validated(self):
        bad = [
            'analyse = ["src", ""]',
            'analyse = ["/abs"]',
            'analyse = ["a/../b"]',
            'analyse = [".."]',
            'analyse = ["."]',
            'analyse = ["./src"]',
            'analyse = ["src//lib"]',
            'analyse = ["src/"]',
            'analyse = [42]',
            'analyse = "src"',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(f'name = "x"\n{text}\n'))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("analyse", r.stderr)

    def test_analyse_emit_quoted(self):
        path = self.write_toml(
            'name = "x"\nanalyse = ["src dir", "a/b"]\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ANALYSE=('src dir' a/b)\n", r.stdout)

    def test_cmake_args_rules(self):
        good = self.write_toml(
            'name = "x"\nanalyse = ["src"]\n'
            'cmake_args = ["-DLOCKER_DEFECTS=ON:BOOL", '
            '"-DGREETING=hello world", "-DNUM:STRING=42"]\n')
        r = self.run_cfg(good)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            "CMAKE_ARGS=(-DLOCKER_DEFECTS=ON:BOOL '-DGREETING=hello world' "
            "-DNUM:STRING=42)\n", r.stdout)
        bad = [
            'cmake_args = "-DX"',
            'cmake_args = [1]',
            'cmake_args = ["a\\nb"]',
            'cmake_args = ["a$b"]',
            'cmake_args = ["a`b`"]',
            # not -D<name>[:<type>]=<value>
            'cmake_args = ["-C"]',
            'cmake_args = ["-Pfoo.cmake"]',
            'cmake_args = ["-G Ninja"]',
            'cmake_args = ["-UX"]',
            'cmake_args = ["--toolchain=/tmp/t.cmake"]',
            'cmake_args = ["justaword"]',
            'cmake_args = ["-DX"]',
            'cmake_args = ["-D=X"]',
            'cmake_args = ["-D1BAD=x"]',
            'cmake_args = ["-DBAD-NAME=x"]',
            'cmake_args = ["-DNAME:NOSUCHTYPE=x"]',
            'cmake_args = ["-DNAME"]',
            # CMAKE_* and SWA_* are the engine's namespaces
            'cmake_args = ["-DCMAKE_BUILD_TYPE=Debug"]',
            'cmake_args = ["-DCMAKE_C_FLAGS=-O0"]',
            'cmake_args = ["-DSWA_TREE=/x"]',
            'cmake_args = ["-DSWA_VAV=/x"]',
            'cmake_args = ["-DSWA_DRIVER=/x"]',
            'cmake_args = ["-DSWA_X=1"]',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(f'name = "x"\n{text}\n'))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("cmake_args", r.stderr)

    def test_ingest_emit_and_show(self):
        path = self.write_toml(
            'name = "x"\nanalyse = ["src"]\n'
            '[[ingest]]\n'
            'check = "static-a"\n'
            'format = "diagnostics-text"\n'
            'report = "reports/a/report.txt"\n'
            '[[ingest]]\n'
            'check = "unit"\n'
            'format = "junit"\n'
            'report = "reports/unit.xml"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("INGEST_CHECKS=(static-a unit)\n", r.stdout)
        self.assertIn(
            "INGEST_FORMATS=(diagnostics-text junit)\n", r.stdout)
        self.assertIn(
            "INGEST_REPORTS=(reports/a/report.txt reports/unit.xml)\n",
            r.stdout)
        self.assertIn("INGEST_TOOLS=('' '')\n", r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'name = x\nanalyse = ["src"]\ncmake_args = []\n'
            'ingest = {check = "static-a", format = "diagnostics-text", '
            'report = "reports/a/report.txt"}\n'
            'ingest = {check = "unit", format = "junit", '
            'report = "reports/unit.xml"}\n')

    def test_ingest_tools_emit_and_show(self):
        """An entry's optional tools path lands in INGEST_TOOLS
        aligned with the other arrays ('' when unset) and in --show
        only when set."""
        path = self.write_toml(
            'name = "x"\nanalyse = ["src"]\n'
            '[[ingest]]\n'
            'check = "static-a"\n'
            'format = "diagnostics-text"\n'
            'report = "reports/a/report.txt"\n'
            'tools = "reports/a/tools.tsv"\n'
            '[[ingest]]\n'
            'check = "unit"\n'
            'format = "junit"\n'
            'report = "reports/unit.xml"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            "INGEST_TOOLS=(reports/a/tools.tsv '')\n", r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'name = x\nanalyse = ["src"]\ncmake_args = []\n'
            'ingest = {check = "static-a", format = "diagnostics-text", '
            'report = "reports/a/report.txt", '
            'tools = "reports/a/tools.tsv"}\n'
            'ingest = {check = "unit", format = "junit", '
            'report = "reports/unit.xml"}\n')

    def test_ingest_same_as_emit_and_show(self):
        """same_as lands in INGEST_SAME_AS aligned with the other
        arrays and in --show after tools, only when set."""
        path = self.write_toml(
            'name = "x"\nanalyse = ["src"]\n'
            '[[ingest]]\n'
            'check = "cov-a"\n'
            'format = "cobertura"\n'
            'report = "reports/a.xml"\n'
            '[[ingest]]\n'
            'check = "cov-b"\n'
            'format = "llvm-cov-text"\n'
            'report = "reports/b.txt"\n'
            'tools = "reports/b/tools.tsv"\n'
            'same_as = "cov-a"\n'
            '[[ingest]]\n'
            'check = "unit"\n'
            'format = "junit"\n'
            'report = "reports/unit.xml"\n')
        r = self.run_cfg(path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(
            "INGEST_SAME_AS=('' cov-a '')\n", r.stdout)
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'name = x\nanalyse = ["src"]\ncmake_args = []\n'
            'ingest = {check = "cov-a", format = "cobertura", '
            'report = "reports/a.xml"}\n'
            'ingest = {check = "cov-b", format = "llvm-cov-text", '
            'report = "reports/b.txt", tools = "reports/b/tools.tsv", '
            'same_as = "cov-a"}\n'
            'ingest = {check = "unit", format = "junit", '
            'report = "reports/unit.xml"}\n')

    def test_ingest_same_as_validation(self):
        good = ('analyse = ["src"]\n'
                '[[ingest]]\ncheck = "cov-a"\n'
                'format = "cobertura"\nreport = "a.xml"\n'
                '[[ingest]]\ncheck = "cov-b"\n'
                'format = "llvm-cov-text"\nreport = "b.txt"\n'
                'same_as = "cov-a"\n')
        self.assertEqual(
            self.run_cfg(self.write_toml('name = "x"\n' + good))
            .returncode, 0)
        bad = [
            # same_as on a non-coverage entry
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\nsame_as = "a"\n',
            '[[ingest]]\ncheck = "covx"\nformat = "cobertura"\n'
            'report = "c.xml"\n'
            '[[ingest]]\ncheck = "b"\nformat = "diagnostics-text"\n'
            'report = "b.txt"\nsame_as = "covx"\n',
            # same_as naming a later entry
            '[[ingest]]\ncheck = "a"\nformat = "cobertura"\n'
            'report = "a.xml"\nsame_as = "b"\n'
            '[[ingest]]\ncheck = "b"\nformat = "cobertura"\n'
            'report = "b.xml"\n',
            # same_as naming itself
            '[[ingest]]\ncheck = "a"\nformat = "cobertura"\n'
            'report = "a.xml"\nsame_as = "a"\n',
            # same_as naming an unknown check
            '[[ingest]]\ncheck = "a"\nformat = "cobertura"\n'
            'report = "a.xml"\nsame_as = "nope"\n',
            # same_as naming an earlier non-coverage check
            '[[ingest]]\ncheck = "u"\nformat = "junit"\n'
            'report = "u.xml"\n'
            '[[ingest]]\ncheck = "a"\nformat = "cobertura"\n'
            'report = "a.xml"\nsame_as = "u"\n',
            # same_as not a string
            '[[ingest]]\ncheck = "a"\nformat = "cobertura"\n'
            'report = "a.xml"\nsame_as = 1\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(
                    self.write_toml('name = "x"\nanalyse = ["s"]\n'
                                    + text))
                self.assertEqual(r.returncode, 2, r.stdout)
                self.assertIn("same_as", r.stderr)

    def test_ingest_show_unchanged_when_absent(self):
        """--show without [[ingest]] stays byte-identical: the
        committed reference's basis depends on it."""
        path = self.write_toml('name = "x"\n')
        r = self.run_cfg(path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(
            r.stdout,
            'name = x\nanalyse = ["src"]\ncmake_args = []\n')

    def test_ingest_validation(self):
        good = ('analyse = ["src"]\n'
                '[[ingest]]\ncheck = "static-a"\n'
                'format = "diagnostics-text"\n'
                'report = "reports/a.txt"\n')
        self.assertEqual(
            self.run_cfg(self.write_toml('name = "x"\n' + good))
            .returncode, 0)
        bad = [
            # not a list of tables
            'ingest = "x"',
            'ingest = [1]',
            'ingest = [{}]',
            # entry keys must be exactly check/format/report
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\nextra = 1\n',
            # check name
            '[[ingest]]\ncheck = "A"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "a_b"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = ""\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = 1\nformat = "junit"\n'
            'report = "r"\n',
            # reserved: engine steps and commands
            '[[ingest]]\ncheck = "versions"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "scope"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "criteria"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "accepted"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "provenance"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "all"\nformat = "junit"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "ingest"\nformat = "junit"\n'
            'report = "r"\n',
            # duplicates
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r1"\n'
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r2"\n',
            # format
            '[[ingest]]\ncheck = "a"\nformat = "xml"\n'
            'report = "r"\n',
            '[[ingest]]\ncheck = "a"\nformat = 1\nreport = "r"\n',
            # report path rules, same as analyse plus control chars
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "/abs"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "a/../b"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = ""\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "a\\nb"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = 42\n',
            # tools: same path rules as report, plus key-set rules
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = "/abs"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = "a/../b"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = ""\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = "a\\nb"\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = 42\n',
            '[[ingest]]\ncheck = "a"\nformat = "junit"\n'
            'report = "r"\ntools = "t.tsv"\nextra = 1\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(
                    f'name = "x"\nanalyse = ["src"]\n{text}\n'))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("ingest", r.stderr)


if __name__ == "__main__":
    unittest.main()
