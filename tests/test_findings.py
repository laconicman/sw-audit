#!/usr/bin/env python3
"""tools/findings.py: the findings list format and fingerprint v1."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT, write_file

sys.path.insert(0, os.path.join(ROOT, "tools"))
import findings  # noqa: E402

FINDINGS_TOOL = os.path.join(ROOT, "tools", "findings.py")
KEYS = {"fingerprint", "tool", "rule", "file", "line", "col",
        "message"}


def run_write(tool, tree, out, rows):
    """The write CLI: TSV rows on stdin -> the findings list file."""
    text = "".join("%s\t%s\t%s\t%s\t%s\n" % row for row in rows)
    return subprocess.run(
        ["python3", FINDINGS_TOOL, "write",
         "--tool", tool, "--tree", tree, "--out", out],
        input=text, capture_output=True, text=True, timeout=30)


def read_jsonl(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(ln) for ln in fh if ln.strip()]


class FingerprintTest(unittest.TestCase):
    """fingerprint v1 (docs/findings.md): stable under line shifts
    above the finding, sensitive to the flagged line's text."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree = os.path.join(self.td.name, "tree")
        os.makedirs(self.tree)

    def src(self, rel, lines):
        path = os.path.join(self.tree, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        write_file(path, "".join(ln + "\n" for ln in lines))
        return rel

    def rows(self, *rows):
        return findings.finding_rows("tool-x", self.tree, list(rows))

    def single_fp(self, rows):
        out = self.rows(*rows)
        self.assertEqual(len(out), 1, out)
        return out[0]

    def test_stable_when_lines_inserted_above(self):
        name = self.src("src/a.c",
                        ["int a;", "int bad;", "int c;"])
        fp1 = self.single_fp([(name, 2, 0, "r", "msg")])["fingerprint"]
        self.src("src/a.c",
                 ["// one", "// two", "// three",
                  "int a;", "int bad;", "int c;"])
        fp2 = self.single_fp([(name, 5, 0, "r", "msg")])["fingerprint"]
        self.assertEqual(fp1, fp2)

    def test_changes_when_flagged_line_text_changes(self):
        name = self.src("src/a.c", ["int a;", "int bad;", "int c;"])
        fp1 = self.single_fp([(name, 2, 0, "r", "msg")])["fingerprint"]
        self.src("src/a.c", ["int a;", "int worse;", "int c;"])
        fp2 = self.single_fp([(name, 2, 0, "r", "msg")])["fingerprint"]
        self.assertNotEqual(fp1, fp2)

    def test_unchanged_under_reindent(self):
        name = self.src("src/a.c", ["int a;", "  int bad;  ", "int c;"])
        fp1 = self.single_fp([(name, 2, 0, "r", "msg")])["fingerprint"]
        self.src("src/a.c",
                 ["int a;", "\t\tint bad;\t", "int c;"])
        fp2 = self.single_fp([(name, 2, 0, "r", "msg")])["fingerprint"]
        self.assertEqual(fp1, fp2)

    def test_form_feed_above_flagged_line(self):
        """Only LF ends a source line for compilers: a form feed (or
        VT/U+2028) inside the file must not shift the line count -
        splitlines() used to and hashed the wrong line's text."""
        name = self.src("src/a.c", ["int a;", "int bad;", "int c;"])
        write_file(os.path.join(self.tree, name),
                   "int a;\n\f\nint bad;\nint c;\n")
        fp = self.single_fp([(name, 3, 0, "r", "msg")])["fingerprint"]
        self.assertEqual(
            fp, findings.fingerprint("tool-x", "r", name,
                                     "int bad;", 0))

    def test_identical_lines_get_ordinals(self):
        """Identical source lines with the same rule are told apart
        by order: 'foo();' at lines 1, 3, 5 takes ordinals 0, 1, 2;
        'bar();' at line 2 is its own group, ordinal 0."""
        name = self.src("src/a.c",
                        ["foo();", "bar();", "foo();", "baz();",
                         "foo();"])
        out = self.rows((name, 1, 0, "r", "same"),
                        (name, 2, 0, "r", "same"),
                        (name, 3, 0, "r", "same"),
                        (name, 5, 0, "r", "same"))
        by_line = {f["line"]: f["fingerprint"] for f in out}
        for line, ordinal in ((1, 0), (3, 1), (5, 2)):
            self.assertEqual(
                by_line[line],
                findings.fingerprint(
                    "tool-x", "r", name, "foo();", ordinal),
                "line %d" % line)
        self.assertEqual(
            by_line[2],
            findings.fingerprint("tool-x", "r", name, "bar();", 0))
        self.assertEqual(
            len({by_line[1], by_line[3], by_line[5]}), 3)

    def test_same_line_two_columns_two_findings(self):
        """The defect this field exists for: two reports on one line
        with the same rule, message and flagged text but different
        columns are two findings - ordinals 0 and 1, distinct
        fingerprints (the column itself is not hashed)."""
        name = self.src("src/a.c", ["int x, y;", "int z;"])
        out = self.rows((name, 1, 9, "r", "same"),
                        (name, 1, 16, "r", "same"))
        self.assertEqual(len(out), 2, out)
        self.assertEqual([f["col"] for f in out], [9, 16])
        text = "int x, y;"
        self.assertEqual(
            out[0]["fingerprint"],
            findings.fingerprint("tool-x", "r", name, text, 0))
        self.assertEqual(
            out[1]["fingerprint"],
            findings.fingerprint("tool-x", "r", name, text, 1))
        self.assertNotEqual(out[0]["fingerprint"],
                            out[1]["fingerprint"])

    def test_unlocated_finding_uses_message(self):
        out = self.single_fp([("-", 0, 0, "some-check", "the message")])
        self.assertEqual(out["file"], "-")
        self.assertEqual(out["line"], 0)
        self.assertEqual(out["col"], 0)
        self.assertEqual(
            out["fingerprint"],
            findings.fingerprint(
                "tool-x", "some-check", "-", "the message", 0))

    def test_unusable_location_uses_message(self):
        """Missing file, out-of-range line and file "-" all hash the
        message, not any source text."""
        name = self.src("src/a.c", ["only one line"])
        for file, line in (("src/missing.c", 1), (name, 99), ("-", 0)):
            with self.subTest(file=file, line=line):
                out = self.single_fp([(file, line, 0, "r", "the msg")])
                self.assertEqual(
                    out["fingerprint"],
                    findings.fingerprint(
                        "tool-x", "r", file, "the msg", 0))

    def test_escape_paths_never_read_outside(self):
        """A '..' path and a symlink out of the tree fall back to the
        message: the outside file's content is never hashed."""
        outside = os.path.join(self.td.name, "outside")
        os.makedirs(outside)
        write_file(os.path.join(outside, "secret.txt"), "SECRET\n")
        os.symlink(os.path.join(outside, "secret.txt"),
                   os.path.join(self.tree, "link.c"))
        for file in ("../outside/secret.txt", "link.c"):
            with self.subTest(file=file):
                self.assertIsNone(findings.tree_rel(self.tree, file))
                out = self.single_fp([(file, 1, 0, "r", "the msg")])
                self.assertEqual(
                    out["fingerprint"],
                    findings.fingerprint(
                        "tool-x", "r", file, "the msg", 0))
        # an absolute path inside the tree resolves for the source
        # text; the file field stays as the row gave it (making it
        # tree-relative is the producer's job)
        inside = self.src("src/in.c", ["int x;"])
        abs_path = os.path.join(self.tree, inside)
        out = self.single_fp([(abs_path, 1, 0, "r", "m")])
        self.assertEqual(out["file"], abs_path)
        self.assertEqual(
            out["fingerprint"],
            findings.fingerprint("tool-x", "r", abs_path, "int x;", 0))


class WriteCliTest(unittest.TestCase):
    """The write CLI: TSV stdin -> sorted JSON Lines, exact keys."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree = os.path.join(self.td.name, "tree")
        os.makedirs(self.tree)
        self.out = os.path.join(self.td.name, "deep", "dir", "f.jsonl")

    def test_sorted_output_and_duplicates_collapsed(self):
        r = run_write("t", self.tree, self.out, [
            ("b.c", 1, 0, "r", "m2"),
            ("a.c", 5, 0, "r", "m1"),
            ("b.c", 1, 0, "r", "m2"),   # identical row: collapses
            ("a.c", 2, 0, "-", "x"),
            ("a.c", 2, 7, "-", "x"),    # only the col differs: two rows
            ("a.c", 2, 0, "-", "x"),
        ])
        self.assertEqual(r.returncode, 0, r.stderr)
        out = read_jsonl(self.out)
        self.assertEqual(
            [(f["file"], f["line"], f["col"], f["rule"], f["message"])
             for f in out],
            [("a.c", 2, 0, "-", "x"), ("a.c", 2, 7, "-", "x"),
             ("a.c", 5, 0, "r", "m1"), ("b.c", 1, 0, "r", "m2")])

    def test_exact_key_set_and_format(self):
        r = run_write("t", self.tree, self.out,
                      [("-", 0, 0, "-", "hello")])
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.out, "rb") as fh:
            raw = fh.read()
        self.assertTrue(raw.endswith(b"\n"))
        self.assertNotIn(b"\r", raw)
        lines = raw.decode("utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        # compact separators, the documented key order
        self.assertRegex(
            lines[0],
            r'^\{"fingerprint":"[0-9a-f]{32}","tool":"t",'
            r'"rule":"-","file":"-","line":0,"col":0,'
            r'"message":"hello"\}$')
        self.assertEqual(set(json.loads(lines[0])), KEYS)

    def test_empty_input_writes_empty_file(self):
        r = subprocess.run(
            ["python3", FINDINGS_TOOL, "write",
             "--tool", "t", "--tree", self.tree, "--out", self.out],
            input="", capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.out))
        self.assertEqual(os.path.getsize(self.out), 0)

    def test_malformed_row_fails_without_file(self):
        for bad in ("only\tthree\tfields\n",
                    "f\tabc\t0\tr\tm\n",
                    "f\t1\tabc\tr\tm\n",
                    "f\t-1\t0\tr\tm\n",
                    "f\t1\t0\tr\n"):
            with self.subTest(row=bad.strip()):
                r = subprocess.run(
                    ["python3", FINDINGS_TOOL, "write",
                     "--tool", "t", "--tree", self.tree,
                     "--out", self.out],
                    input=bad, capture_output=True, text=True,
                    timeout=30)
                self.assertNotEqual(r.returncode, 0)
                self.assertTrue(r.stderr.strip())
                self.assertFalse(os.path.exists(self.out))

    def test_unicode_line_separator_is_message_text(self):
        """Rows end on LF only: U+2028 inside a message is text, not
        a row boundary - str.splitlines() used to break the row
        there and the step ERRORed on the malformed half."""
        msg = "first\u2028second"
        r = subprocess.run(
            ["python3", FINDINGS_TOOL, "write",
             "--tool", "t", "--tree", self.tree, "--out", self.out],
            input="-\t0\t0\t-\t%s\n" % msg,
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = read_jsonl(self.out)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["message"], msg)
        # the producer-side flattening covers the same characters
        self.assertEqual(findings.clean_message("a\u2028b"), "a b")

    def test_crlf_row_endings(self):
        """One trailing CR per row is dropped; LF is the only row
        terminator."""
        r = subprocess.run(
            ["python3", FINDINGS_TOOL, "write",
             "--tool", "t", "--tree", self.tree, "--out", self.out],
            input="-\t0\t0\t-\tone\r\n-\t1\t0\t-\ttwo\r\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = read_jsonl(self.out)
        self.assertEqual([f["message"] for f in out], ["one", "two"])

    def test_symlinked_out_dir_refused(self):
        """The output directory must not be a symlink: the write
        would place the list outside --out."""
        target = os.path.join(self.td.name, "target")
        os.makedirs(target)
        link = os.path.join(self.td.name, "link")
        os.symlink(target, link)
        r = run_write("t", self.tree,
                      os.path.join(link, "f.jsonl"),
                      [("-", 0, 0, "-", "m")])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("symlink", r.stderr)
        self.assertEqual(os.listdir(target), [])

    def test_unwritable_out_fails(self):
        # a regular file where the directory must be
        blocker = os.path.join(self.td.name, "blocker")
        write_file(blocker, "x\n")
        out = os.path.join(blocker, "f.jsonl")
        r = run_write("t", self.tree, out, [("-", 0, 0, "-", "m")])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("cannot write", r.stderr)


class ProducerRowsTest(unittest.TestCase):
    """tidy_rows/build_rows: the engine's diagnostic lines -> TSV
    rows; tree_rel decides which located files are listed and
    _outside_label names the ones outside the tree."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tree = os.path.join(self.td.name, "tree")
        self.work = os.path.join(self.td.name, "work")
        self.out = os.path.join(self.td.name, "out")
        for d in (self.tree, self.work, self.out):
            os.makedirs(d)
        os.makedirs(os.path.join(self.tree, "src"))
        write_file(os.path.join(self.tree, "src", "a.c"),
                   "int a;\n")

    def tidy_rows(self, lines):
        return list(findings.tidy_rows(
            lines, self.tree, self.work, self.out))

    def test_tidy_rows(self):
        inside = os.path.join(self.tree, "src", "a.c")
        lines = [
            "%s:3:5: warning: bad thing [some-check]\n" % inside,
            "/usr/include/x.h:9:1: warning: system header "
            "[header-check]\n",
            "warning: unlocated message [unlocated-check]\n",
            "error: plain error line\n",
            "error: fatal problem [clang-diagnostic-error]\n",
            "clang-tidy: warning: tool-prefixed [prefix-check]\n",
            "%s:4:1: error: promoted [chk,-warnings-as-errors]\n"
            % inside,
            # not diagnostic headers: no rows
            '  17 |     fprintf(stderr, "error: cannot open %s",'
            ' path);\n',
            "    ^~~~~~~~~~\n",
            "%s:5:3: note: see also this\n" % inside,
            "17 warnings treated as errors\n",
            "random warning: text mid-line\n",
        ]
        rows = self.tidy_rows(lines)
        self.assertEqual(
            rows,
            [("src/a.c", 3, 5, "some-check", "bad thing"),
             ("/usr/include/x.h", 9, 1, "header-check",
              "system header"),
             ("-", 0, 0, "unlocated-check", "unlocated message"),
             ("-", 0, 0, "-", "plain error line"),
             ("-", 0, 0, "clang-diagnostic-error", "fatal problem"),
             ("-", 0, 0, "prefix-check", "tool-prefixed"),
             ("src/a.c", 4, 1, "chk", "promoted")])
        # identical lines collapse in the list, not in the rows
        dup = findings.finding_rows(
            "clang-tidy", self.tree,
            self.tidy_rows(lines[:1] * 2))
        self.assertEqual(len(dup), 1)

    def test_tidy_rows_outside_labels(self):
        """A located diagnostic outside the tree keeps a
        machine-independent file: '<work>/<rel>' or '<out>/<rel>'
        under those dirs, the printed path elsewhere - and its
        fingerprint text is the message, never a file read."""
        gen = os.path.join(self.work, "build", "release", "gen.h")
        os.makedirs(os.path.dirname(gen))
        write_file(gen, "inline int *f() { return 0; }\n")
        rep = os.path.join(self.out, "report", "x.h")
        os.makedirs(os.path.dirname(rep))
        write_file(rep, "int x;\n")
        lines = [
            "%s:3:5: warning: generated header [gen-check]\n" % gen,
            "%s:7:2: warning: report header [rep-check]\n" % rep,
            "/opt/toolchain/inc/sys.h:11:4: warning: system "
            "[sys-check]\n",
        ]
        rows = self.tidy_rows(lines)
        self.assertEqual(
            rows,
            [("<work>/build/release/gen.h", 3, 5, "gen-check",
              "generated header"),
             ("<out>/report/x.h", 7, 2, "rep-check", "report header"),
             ("/opt/toolchain/inc/sys.h", 11, 4, "sys-check",
              "system")])
        # the labels hash like any other file field: the same
        # diagnostic under a different --work gives the same
        # fingerprint, and the text hashed is the message (the file
        # is never read - it lives outside the tree)
        other_work = os.path.join(self.td.name, "work2")
        other_out = os.path.join(self.td.name, "out2")
        os.makedirs(other_work)
        os.makedirs(other_out)
        gen2 = os.path.join(other_work, "build", "release", "gen.h")
        os.makedirs(os.path.dirname(gen2))
        write_file(gen2, "inline int *f() { return 0; }\n")
        line2 = "%s:3:5: warning: generated header [gen-check]\n" \
            % gen2
        rows2 = list(findings.tidy_rows(
            [line2], self.tree, other_work, other_out))
        self.assertEqual(rows2[0][0], "<work>/build/release/gen.h")
        f1 = findings.finding_rows("clang-tidy", self.tree,
                                   [rows[0]])
        f2 = findings.finding_rows("clang-tidy", self.tree,
                                   [rows2[0]])
        self.assertEqual(f1[0]["fingerprint"],
                         f2[0]["fingerprint"])
        self.assertEqual(f1[0]["message"], "generated header")

    def test_tidy_promoted_warning_same_row(self):
        """clang-tidy prints [check,-warnings-as-errors] for a
        warning promoted to an error: the marker is stripped, so the
        promoted and unpromoted forms give the same row (and the
        same fingerprint)."""
        inside = os.path.join(self.tree, "src", "a.c")
        pairs = [
            ("%s:3:5: warning: bad thing [some-check]\n" % inside,
             "%s:3:5: error: bad thing "
             "[some-check,-warnings-as-errors]\n" % inside),
            ("warning: msg [chk]\n",
             "error: msg [chk,-warnings-as-errors]\n"),
        ]
        for plain, promoted in pairs:
            with self.subTest(plain=plain.strip()):
                self.assertEqual(
                    self.tidy_rows([plain]),
                    self.tidy_rows([promoted]))

    def test_build_rows(self):
        lines = [
            "src/a.c:2:9: warning: unused variable 'x' "
            "[-Wunused-variable]\n",
            "src/a.c:5:1: warning: a warning without a flag\n",
            "src/b.c:7: warning: no column at all\n",
            "warnings outside tree: 2 (unique in-tree warnings: 2)\n",
            "no warnings\n",
            "src/a.c:2:9: note: not a warning\n",
        ]
        self.assertEqual(
            list(findings.build_rows(lines)),
            [("src/a.c", 2, 9, "-Wunused-variable",
              "unused variable 'x'"),
             ("src/a.c", 5, 1, "-", "a warning without a flag"),
             ("src/b.c", 7, 0, "-", "no column at all")])


if __name__ == "__main__":
    unittest.main()
