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
            "PROJECT_NAME=minimal\nANALYSE=(src)\nCMAKE_ARGS=()\n")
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
            # CMAKE_* is the engine's namespace
            'cmake_args = ["-DCMAKE_BUILD_TYPE=Debug"]',
            'cmake_args = ["-DCMAKE_C_FLAGS=-O0"]',
        ]
        for text in bad:
            with self.subTest(text=text):
                r = self.run_cfg(self.write_toml(f'name = "x"\n{text}\n'))
                self.assertEqual(r.returncode, 2, text)
                self.assertIn("cmake_args", r.stderr)


if __name__ == "__main__":
    unittest.main()
