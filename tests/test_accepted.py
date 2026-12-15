"""Accepted findings: accepted.toml validation, the accepted step's
split and verdicts, and the run verdict's exceptions."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import (
    FIXTURE_TREE, FIXTURE_VAV, SAMPLE_TOOLS, EngineTestCase,
    bash_major, gen_header_tree, io_args, make_vav, read_status,
    san_compilers_on_path, tools_on_path, write_file)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)
import accepted_config  # noqa: E402
ACCEPTED_CONFIG = os.path.join(TOOLS, "accepted_config.py")
ACCEPTED_TOOL = os.path.join(ROOT, "tools", "accepted.py")
INGEST_TREE = os.path.join(HERE, "fixtures", "ingest", "tree")
INGEST_VAV = os.path.join(HERE, "fixtures", "ingest", "vav")
INGEST_FROM = os.path.join(HERE, "fixtures", "ingest", "from")

FINDINGS_STEPS = ("build", "cppcheck", "tidy", "fuzz")


def fp(ch):
    """A valid 32-lowercase-hex fingerprint from one hex char."""
    return ch * 32


def finding(fingerprint, tool="compiler", rule="-Wunused-variable",
            file="src/hello.c", line=3, col=9):
    return {"fingerprint": fingerprint, "tool": tool, "rule": rule,
            "file": file, "line": line, "col": col,
            "message": "demo message"}


def entry_text(fingerprint="a" * 32, tool="compiler",
               rule="-Wunused-variable", file="src/hello.c",
               decision="false-positive", reason="demo reason",
               date="2026-12-15", ref=None, statement=None):
    text = ("[[accepted]]\n"
            f'fingerprint = "{fingerprint}"\n'
            f'tool = "{tool}"\n'
            f'rule = "{rule}"\n'
            f'file = "{file}"\n'
            f'decision = "{decision}"\n'
            f'reason = "{reason}"\n'
            f'date = {date}\n')
    if ref is not None:
        text += f'ref = "{ref}"\n'
    if statement is not None:
        text += f'statement = "{statement}"\n'
    return text


def run_config(path, *extra):
    return subprocess.run(
        ["python3", ACCEPTED_CONFIG, path, *extra],
        capture_output=True, text=True, timeout=30)


def run_accepted(out, accepted):
    return subprocess.run(
        ["python3", ACCEPTED_TOOL, "--out", out,
         "--accepted", accepted],
        capture_output=True, text=True, timeout=30)


def verdict_of(proc):
    """(verdict, detail, metrics dict) of an accepted.py run."""
    lines = proc.stdout.splitlines()
    v, _, d = lines[0].partition("\t")
    metrics = {}
    for ln in lines[1:]:
        name, _, val = ln.partition("\t")
        metrics[name] = int(val)
    return v, d, metrics


def make_out(td, findings=None, verdicts=None, missing=()):
    """Fabricate <td>/out with findings/*.jsonl and records/*.json of
    the three findings steps; `findings` maps step -> row list,
    `verdicts` step -> verdict (default OK), `missing` steps get no
    findings list. Returns (out, accepted.toml path)."""
    out = os.path.join(td, "out")
    for step in FINDINGS_STEPS:
        os.makedirs(os.path.join(out, "findings"), exist_ok=True)
        os.makedirs(os.path.join(out, "records"), exist_ok=True)
        if step not in missing:
            with open(os.path.join(out, "findings",
                                   step + ".jsonl"), "w",
                      encoding="utf-8") as fh:
                for row in (findings or {}).get(step, []):
                    fh.write(json.dumps(row, separators=(",", ":"))
                             + "\n")
        verdict = (verdicts or {}).get(step, "OK")
        if verdict is not None:
            with open(os.path.join(out, "records",
                                   step + ".json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"schema": "sw-audit.record/1",
                           "step": step, "verdict": verdict,
                           "detail": "", "evidence": []}, fh)
    acc = os.path.join(td, "vav", "accepted.toml")
    return out, acc


def write_accepted(acc, text):
    os.makedirs(os.path.dirname(acc), exist_ok=True)
    write_file(acc, text)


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


class AcceptedConfigTest(unittest.TestCase):
    """accepted_config.py: every invalid shape exits 2; a valid or
    absent file exits 0."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.path = os.path.join(self.td.name, "accepted.toml")

    def check_invalid(self, text):
        write_file(self.path, text)
        r = run_config(self.path)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("accepted list", r.stderr)

    def test_absent_file_ok(self):
        r = run_config(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "")
        r = run_config(self.path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "no accepted list\n")

    def test_valid_file_and_show(self):
        write_file(self.path,
                   entry_text(fp("a"), reason="first reason")
                   + entry_text(fp("b"), tool="cppcheck",
                                rule="unreadVariable",
                                file="src/x.c",
                                decision="defect",
                                reason="second reason"))
        r = run_config(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_config(self.path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(len(lines), 2)
        # sorted by fingerprint, tab-separated, reason as sha256:12
        self.assertTrue(lines[0].startswith(fp("a") + "\tcompiler\t"))
        self.assertIn("false-positive", lines[0])
        self.assertIn("reason-sha256:", lines[0])
        self.assertTrue(lines[1].startswith(fp("b") + "\tcppcheck\t"))
        self.assertNotIn("first reason", r.stdout)
        self.assertNotIn("second reason", r.stdout)

    def test_empty_list_ok(self):
        write_file(self.path, "# no entries\n")
        r = run_config(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_config(self.path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "")

    def test_bad_toml(self):
        self.check_invalid("[[accepted]\nnot toml ===\n")

    def test_top_level_key(self):
        self.check_invalid("[scope]\nunanalysed = []\n")
        self.check_invalid('accepted = "x"\n')

    def test_entry_not_table(self):
        self.check_invalid('accepted = [1]\n')

    def test_missing_key(self):
        for key in ("fingerprint", "tool", "rule", "file",
                    "decision", "reason", "date"):
            text = entry_text()
            text = "\n".join(
                ln for ln in text.splitlines()
                if not ln.startswith(key + " ")) + "\n"
            with self.subTest(key=key):
                self.check_invalid(text)

    def test_extra_key(self):
        self.check_invalid(entry_text() + 'extra = "x"\n')
        # an unknown key inside the entry table
        text = entry_text().replace(
            'decision = "false-positive"',
            'bogus = 1\ndecision = "false-positive"')
        self.check_invalid(text)

    def test_bad_fingerprint(self):
        for bad in ("A" * 32, "g" * 32, "a" * 31, "a" * 33,
                    "0x" + "a" * 30, ""):
            with self.subTest(fp=bad):
                self.check_invalid(entry_text(fingerprint=bad))
        self.check_invalid(entry_text().replace(
            'fingerprint = "' + fp("a") + '"',
            'fingerprint = 123'))

    def test_empty_strings(self):
        for key, good in (("tool", "compiler"),
                          ("rule", "-Wunused-variable"),
                          ("file", "src/hello.c")):
            with self.subTest(key=key):
                text = entry_text().replace(
                    f'{key} = "{good}"', f'{key} = ""')
                self.check_invalid(text)

    def test_bad_decision(self):
        self.check_invalid(entry_text(decision="wontfix"))
        self.check_invalid(entry_text(decision="FALSE-POSITIVE"))

    def test_bad_reason(self):
        self.check_invalid(entry_text(reason=""))
        self.check_invalid(entry_text(reason="   "))
        self.check_invalid('[[accepted]]\n'
                           f'fingerprint = "{fp("a")}"\n'
                           'tool = "compiler"\n'
                           'rule = "-Wunused-variable"\n'
                           'file = "src/hello.c"\n'
                           'decision = "false-positive"\n'
                           'reason = "has\\u0001ctrl"\n')
        self.check_invalid(entry_text().replace(
            'reason = "demo reason"', 'reason = 5'))

    def test_duplicate_fingerprint(self):
        self.check_invalid(entry_text(fp("a")) + entry_text(fp("a")))

    def test_bad_date(self):
        # a TOML local date only: not a string, not a datetime, not
        # an integer
        self.check_invalid(entry_text(date='"2026-12-15"'))
        self.check_invalid(entry_text(date="2026-12-15T10:00:00"))
        self.check_invalid(entry_text(date="20261215"))

    def test_bad_ref(self):
        self.check_invalid(entry_text(ref=""))
        self.check_invalid(entry_text(ref="   "))
        self.check_invalid(entry_text().replace(
            'date = 2026-12-15', 'ref = 1\ndate = 2026-12-15'))
        self.check_invalid(entry_text().replace(
            'date = 2026-12-15', 'ref = "a\\tb"\ndate = 2026-12-15'))

    def test_statement(self):
        # the statement file must exist beside accepted.toml as a
        # regular file with no symlinked component
        self.check_invalid(entry_text(statement="docs/why.md"))
        os.makedirs(os.path.join(self.td.name, "docs"))
        self.check_invalid(entry_text(statement="docs/why.md"))
        write_file(os.path.join(self.td.name, "docs", "why.md"),
                   "because reasons\n")
        write_file(self.path, entry_text(statement="docs/why.md"))
        r = run_config(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)
        # a bad statement path is a path error
        self.check_invalid(entry_text(statement="../x.md"))
        self.check_invalid(entry_text(statement="/abs/x.md"))
        # a symlinked component is refused
        os.remove(os.path.join(self.td.name, "docs", "why.md"))
        os.rmdir(os.path.join(self.td.name, "docs"))
        os.makedirs(os.path.join(self.td.name, "real"))
        write_file(os.path.join(self.td.name, "real", "why.md"),
                   "because reasons\n")
        os.symlink(os.path.join(self.td.name, "real"),
                   os.path.join(self.td.name, "docs"))
        self.check_invalid(entry_text(statement="docs/why.md"))

    def test_show_appends_date(self):
        write_file(self.path, entry_text(ref="plan-1",
                                         statement=None))
        r = run_config(self.path, "--show")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.endswith("\t2026-12-15\n"),
                        r.stdout)

    def test_legacy_missing_date(self):
        # legacy=True tolerates a missing date - snapshots verified
        # before grounds were required; the reason stays required
        text = entry_text().replace("date = 2026-12-15\n", "")
        write_file(self.path, text)
        entries = accepted_config.load(self.path, legacy=True)
        self.assertEqual(len(entries), 1)
        self.assertIsNone(entries[0]["date"])
        self.assertIsNone(entries[0]["ref"])
        self.assertIsNone(entries[0]["statement"])
        with self.assertRaises(accepted_config.ConfigError):
            accepted_config.load(self.path)
        bad = text.replace('reason = "demo reason"\n', "")
        write_file(self.path, bad)
        with self.assertRaises(accepted_config.ConfigError):
            accepted_config.load(self.path, legacy=True)

    def test_file_dash_valid(self):
        write_file(self.path, entry_text(file="-"))
        r = run_config(self.path)
        self.assertEqual(r.returncode, 0, r.stderr)


class AcceptedToolTest(unittest.TestCase):
    """accepted.py on a synthetic out: the split, the verdict strings
    and the summary."""

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)

    def evaluate(self, findings=None, verdicts=None, missing=(),
                 accepted=None):
        out, acc = make_out(self.td.name, findings, verdicts,
                            missing)
        if accepted is not None:
            write_accepted(acc, accepted)
        r = run_accepted(out, acc)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out, acc, r

    def summary(self, out):
        path = os.path.join(out, "logs", "accepted-summary.txt")
        if not os.path.isfile(path):
            return None
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_no_list_no_findings(self):
        out, acc, r = self.evaluate()
        v, d, m = verdict_of(r)
        self.assertEqual((v, d), ("OK", "no findings"))
        self.assertEqual(m, {"findings": 0, "new": 0, "accepted": 0,
                             "known_defects": 0, "stale": 0})
        text = self.summary(out)
        self.assertIn("accepted list: absent", text)
        self.assertIn("findings: 0", text)

    def test_no_list_findings_all_new(self):
        rows = {"build": [finding(fp("a"))],
                "cppcheck": [finding(fp("b"), tool="cppcheck",
                                     rule="unreadVariable",
                                     file="src/x.c", line=5, col=2)],
                "tidy": []}
        out, acc, r = self.evaluate(findings=rows)
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("FINDINGS", "no accepted list: 2 findings, all new"))
        self.assertEqual(m["findings"], 2)
        self.assertEqual(m["new"], 2)
        self.assertEqual(m["accepted"], 0)
        text = self.summary(out)
        self.assertIn("new by tool: compiler 1, cppcheck 1", text)
        self.assertIn(f"{fp('a')} compiler -Wunused-variable "
                      "src/hello.c:3:9", text)

    def test_all_accepted_ok(self):
        rows = {"build": [finding(fp("a"))],
                "cppcheck": [finding(fp("b"), tool="cppcheck",
                                     rule="unreadVariable",
                                     file="src/x.c", line=5, col=2)],
                "tidy": [finding(fp("c"), tool="clang-tidy",
                                 rule="bugprone-*", file="-",
                                 line=0, col=0)]}
        toml = "".join(
            entry_text(f["fingerprint"], f["tool"], f["rule"],
                       f["file"], reason=f"reason {i}")
            for i, f in enumerate(
                [rows["build"][0], rows["cppcheck"][0],
                 rows["tidy"][0]]))
        out, acc, r = self.evaluate(findings=rows, accepted=toml)
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("OK", "new: 0, accepted: 3, known defects: 0, stale: 0"))
        self.assertEqual(m["accepted"], 3)
        text = self.summary(out)
        self.assertIn("accepted entries:", text)
        self.assertIn("reason: reason 0", text)

    def test_mixed_split_findings(self):
        rows = {"build": [finding(fp("a")), finding(fp("d")),
                          finding(fp("f"))],
                "cppcheck": [finding(fp("b"), tool="cppcheck",
                                     rule="unreadVariable",
                                     file="src/x.c", line=5, col=2)],
                "tidy": []}
        toml = (entry_text(fp("a"), reason="ok one")
                + entry_text(fp("b"), tool="cppcheck",
                             rule="unreadVariable", file="src/x.c",
                             decision="defect", reason="known bug")
                + entry_text(fp("e"), tool="cppcheck",
                             rule="staleRule", file="src/gone.c",
                             decision="deliberate",
                             reason="file removed"))
        out, acc, r = self.evaluate(findings=rows, accepted=toml)
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("FINDINGS", "new: 2, accepted: 1, known defects: 1, "
                         "stale: 1"))
        self.assertEqual(m["new"], 2)
        self.assertEqual(m["accepted"], 1)
        self.assertEqual(m["known_defects"], 1)
        self.assertEqual(m["stale"], 1)
        text = self.summary(out)
        self.assertIn("stale entries:", text)
        self.assertIn(fp("e"), text)

    def test_disagreeing_entry_error(self):
        rows = {"build": [finding(fp("a"))]}
        # same fingerprint, different rule: the entry does not
        # describe this finding
        toml = entry_text(fp("a"), rule="-Wother")
        out, acc, r = self.evaluate(findings=rows, accepted=toml)
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("ERROR", f"entry disagrees with its finding: {fp('a')}"))
        self.assertEqual(m, {})
        self.assertIsNone(self.summary(out))

    def test_missing_findings_list(self):
        out, acc, r = self.evaluate(missing=("cppcheck",))
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("ERROR", "cannot evaluate: no findings list for cppcheck"))
        self.assertEqual(m, {})

    def test_step_without_verdict(self):
        out, acc, r = self.evaluate(verdicts={"tidy": "ERROR"})
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("ERROR", "cannot evaluate: tidy has no verdict"))
        # an absent record is the same
        out2, acc2 = make_out(self.td.name + "b",
                              verdicts={"cppcheck": None})
        r = run_accepted(out2, acc2)
        self.assertEqual(r.returncode, 0, r.stderr)
        v, d, m = verdict_of(r)
        self.assertEqual(
            (v, d),
            ("ERROR", "cannot evaluate: cppcheck has no verdict"))

    def test_unreadable_list(self):
        out, acc = make_out(self.td.name)
        with open(os.path.join(out, "findings", "build.jsonl"),
                  "w") as fh:
            fh.write("not json\n")
        r = run_accepted(out, acc)
        self.assertEqual(r.returncode, 0, r.stderr)
        v, d, m = verdict_of(r)
        self.assertEqual(v, "ERROR")
        self.assertIn("cannot evaluate", d)

    def test_shared_reason_is_a_remark(self):
        rows = {"build": [finding(fp("a")), finding(fp("b"),
                                                   line=9)]}
        toml = (entry_text(fp("a"), reason="same grounds")
                + entry_text(fp("b"), reason="same grounds"))
        out, acc, r = self.evaluate(findings=rows, accepted=toml)
        v, d, m = verdict_of(r)
        self.assertEqual(v, "OK")
        self.assertEqual(d, "new: 0, accepted: 2, known defects: 0, "
                              "stale: 0")
        text = self.summary(out)
        self.assertIn("entries sharing one reason (2 entries): "
                      "same grounds", text)

    def test_summary_new_findings_sorted(self):
        rows = {"build": [finding(fp("f"), line=20),
                          finding(fp("a"), line=3)]}
        out, acc, r = self.evaluate(findings=rows)
        v, d, m = verdict_of(r)
        self.assertEqual(v, "FINDINGS")
        text = self.summary(out)
        i_a = text.index(fp("a"))
        i_f = text.index(fp("f"))
        self.assertLess(i_a, i_f)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class AcceptedConfigEngineTest(EngineTestCase):
    """An invalid accepted.toml exits 2 before any step runs."""

    def test_invalid_accepted_toml_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            vav = make_vav(td)
            write_file(os.path.join(vav, "accepted.toml"),
                       "[[accepted]]\nfingerprint = \"xyz\"\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine("versions", *io_args(
                FIXTURE_TREE, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("accepted list", r.stderr)
            self.assertFalse(os.path.exists(
                os.path.join(out, "status.txt")))


def findings_tree(td):
    """A fixture copy whose build warns: -Wunused-variable."""
    tree = os.path.join(td, "tree")
    shutil.copytree(FIXTURE_TREE, tree)
    write_file(os.path.join(tree, "CMakeLists.txt"),
               "cmake_minimum_required(VERSION 3.16)\n"
               "project(minimal C)\n"
               "enable_testing()\n"
               "add_compile_options(-Wall -Wextra)\n"
               "add_library(pool STATIC src/pool.c)\n"
               "add_executable(hello src/hello.c)\n"
               "target_link_libraries(hello PRIVATE pool)\n"
               "add_test(NAME hello COMMAND hello)\n")
    write_file(os.path.join(tree, "src", "hello.c"),
               "int main(void) {\n"
               "    int unused;\n"
               "    return 0;\n"
               "}\n")
    return tree


def findings_vav(td, name, accepted_text=None, policy=None):
    vav = os.path.join(td, name)
    os.makedirs(vav, exist_ok=True)
    write_file(os.path.join(vav, "project.toml"),
               'name = "accepted-test"\nanalyse = ["src"]\n')
    if policy is not None:
        write_file(os.path.join(vav, "policy.toml"), policy)
    if accepted_text is not None:
        write_file(os.path.join(vav, "accepted.toml"), accepted_text)
    return vav


def run_findings(out):
    """-> the finding rows of a run's three lists, sorted by
    fingerprint."""
    rows = []
    for step in FINDINGS_STEPS:
        path = os.path.join(out, "findings", step + ".jsonl")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as fh:
            rows += [json.loads(ln) for ln in fh if ln.strip()]
    return sorted(rows, key=lambda f: f["fingerprint"])


def toml_for(rows, decisions=None, skip=(), extra=""):
    """accepted.toml text with one entry per finding row."""
    parts = []
    for i, f in enumerate(rows):
        if f["fingerprint"] in skip:
            continue
        d = (decisions or {}).get(f["fingerprint"],
                                 "false-positive")
        parts.append(entry_text(
            f["fingerprint"], f["tool"], f["rule"], f["file"], d,
            f"reason {i} for {f['rule']}"))
    return "".join(parts) + extra


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class AcceptedRunTest(EngineTestCase):
    """The run verdict with the accepted step: exit codes, the
    bracketed first line and run.json's exceptions."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)
        cls.tree = findings_tree(cls.td.name)
        # one 'all' run without accepted.toml: the findings lists the
        # list variants are built from, and the no-list verdict itself
        cls.nolist_vav = findings_vav(cls.td.name, "vav-nolist")
        cls.nolist_out = os.path.join(cls.td.name, "nolist", "out")
        cls.nolist_work = os.path.join(cls.td.name, "nolist", "work")
        cls.nolist = cls().run_engine(
            "all", "--tree", cls.tree, "--vav", cls.nolist_vav,
            "--out", cls.nolist_out, "--work", cls.nolist_work)
        cls.rows = run_findings(cls.nolist_out)
        assert cls.rows, "the warnings tree produced no findings"

    def run_all(self, key, vav):
        out = os.path.join(self.td.name, key, "out")
        work = os.path.join(self.td.name, key, "work")
        r = self.run_engine("all", "--tree", self.tree,
                            "--vav", vav, "--out", out,
                            "--work", work)
        return r, out

    def run_json(self, out):
        with open(os.path.join(out, "run.json"),
                  encoding="utf-8") as fh:
            return json.load(fh)

    def test_no_list_exit_1(self):
        """Without accepted.toml the run behaves as before: the
        accepted step is FINDINGS 'no accepted list' and the exit
        code is 1."""
        self.assertEqual(self.nolist.returncode, 1,
                         self.nolist.stderr)
        first, rows = status_rows(self.nolist_out)
        self.assertEqual(first, "OK")
        self.assertEqual(rows["accepted"][0], "FINDINGS")
        self.assertEqual(
            rows["accepted"][1],
            f"no accepted list: {len(self.rows)} findings, all new")
        self.assertEqual(rows["build"][0], "FINDINGS")
        run = self.run_json(self.nolist_out)
        self.assertEqual(run["verdict"], "FINDINGS")
        self.assertEqual(run["exit_code"], 1)
        self.assertNotIn("exceptions", run)

    def test_all_accepted_exit_0(self):
        """Every finding accepted: exit 0, the bracketed OK line,
        run.json OK with exceptions; tool rows stay FINDINGS."""
        vav = findings_vav(
            self.td.name, "vav-all",
            accepted_text=toml_for(self.rows))
        r, out = self.run_all("all-ok", vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        first, rows = status_rows(out)
        n = len(self.rows)
        self.assertEqual(
            first, f"OK (with exceptions: accepted findings {n})")
        self.assertEqual(rows["accepted"],
                         ("OK", f"new: 0, accepted: {n}, "
                                "known defects: 0, stale: 0"))
        # the findings-producing rows are the same as without the
        # list - the accepted step judges, the tools still state facts
        _, nrows = status_rows(self.nolist_out)
        for step in FINDINGS_STEPS:
            self.assertEqual(rows.get(step), nrows.get(step), step)
        run = self.run_json(out)
        self.assertEqual(run["verdict"], "OK")
        self.assertEqual(run["exit_code"], 0)
        self.assertEqual(run["exceptions"],
                         {"accepted_findings": n})

    def test_one_new_exit_1(self):
        skip = {self.rows[0]["fingerprint"]}
        vav = findings_vav(
            self.td.name, "vav-new",
            accepted_text=toml_for(self.rows, skip=skip))
        r, out = self.run_all("new", vav)
        self.assertEqual(r.returncode, 1, r.stderr)
        n = len(self.rows)
        first, rows = status_rows(out)
        self.assertEqual(
            first, f"OK (with exceptions: accepted findings {n - 1})")
        self.assertEqual(rows["accepted"][0], "FINDINGS")
        self.assertEqual(
            rows["accepted"][1],
            f"new: 1, accepted: {n - 1}, "
            "known defects: 0, stale: 0")
        run = self.run_json(out)
        self.assertEqual(run["exit_code"], 1)
        self.assertEqual(run["exceptions"],
                         {"accepted_findings": n - 1})

    def test_defect_exit_1(self):
        decisions = {self.rows[0]["fingerprint"]: "defect"}
        vav = findings_vav(
            self.td.name, "vav-defect",
            accepted_text=toml_for(self.rows, decisions=decisions))
        r, out = self.run_all("defect", vav)
        self.assertEqual(r.returncode, 1, r.stderr)
        n = len(self.rows)
        first, rows = status_rows(out)
        self.assertEqual(
            first, f"OK (with exceptions: accepted findings {n - 1})")
        self.assertEqual(rows["accepted"][1],
                         f"new: 0, accepted: {n - 1}, "
                         "known defects: 1, stale: 0")
        run = self.run_json(out)
        self.assertEqual(run["exit_code"], 1)
        self.assertEqual(run["exceptions"],
                         {"accepted_findings": n - 1})

    def test_stale_exit_1(self):
        extra = entry_text(fp("0"), tool="cppcheck",
                           rule="noSuchRule", file="src/gone.c",
                           decision="deliberate",
                           reason="demonstration stale entry")
        vav = findings_vav(
            self.td.name, "vav-stale",
            accepted_text=toml_for(self.rows, extra=extra))
        r, out = self.run_all("stale", vav)
        self.assertEqual(r.returncode, 1, r.stderr)
        n = len(self.rows)
        first, rows = status_rows(out)
        self.assertEqual(
            first, f"OK (with exceptions: accepted findings {n})")
        self.assertEqual(rows["accepted"][1],
                         f"new: 0, accepted: {n}, "
                         "known defects: 0, stale: 1")
        run = self.run_json(out)
        self.assertEqual(run["exit_code"], 1)
        self.assertEqual(run["exceptions"],
                         {"accepted_findings": n})

    def test_scope_tolerances_alone(self):
        """A tolerated file of the scope step brackets the OK line
        even with no accepted findings."""
        tree = os.path.join(self.td.name, "tree-scope")
        shutil.copytree(FIXTURE_TREE, tree)
        os.makedirs(os.path.join(tree, "tools"))
        write_file(os.path.join(tree, "tools", "helper.c"),
                   "int helper(void) { return 42; }\n")
        vav = findings_vav(
            self.td.name, "vav-scope",
            policy=''.join(
                '[[scope.%s]]\npath = "tools"\n'
                'date = 2026-12-15\nreason = "test grounds"\n' % k
                for k in ("unanalysed", "uncovered", "untested")))
        out = os.path.join(self.td.name, "scope", "out")
        work = os.path.join(self.td.name, "scope", "work")
        r = self.run_engine("all", "--tree", tree, "--vav", vav,
                            "--out", out, "--work", work)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        first, rows = status_rows(out)
        self.assertEqual(rows["accepted"], ("OK", "no findings"))
        # helper.c is tolerated as unanalysed and uncovered; it is
        # no executable, so the untested list stays empty
        self.assertEqual(first, "OK (with exceptions: scope 2)")
        run = self.run_json(out)
        self.assertEqual(run["verdict"], "OK")
        self.assertEqual(run["exceptions"], {"scope_tolerated": 2})

    def test_ingest_has_no_accepted(self):
        """An ingest run's steps are the checks plus provenance: no
        accepted row, no exceptions."""
        out = os.path.join(self.td.name, "ingest", "out")
        r = self.run_engine(
            "ingest", "--tree", INGEST_TREE, "--vav", INGEST_VAV,
            "--from", INGEST_FROM, "--out", out)
        # the fixture's static-b check ERRORs, so the run can end 2;
        # status_rows fails if no verdict was written at all
        self.assertIn(r.returncode, (0, 1, 2), r.stderr)
        _, rows = status_rows(out)
        self.assertNotIn("accepted", rows)
        run = self.run_json(out)
        self.assertNotIn("exceptions", run)


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class AcceptedInvalidateTest(EngineTestCase):
    """A rerun of a findings-producing step retires the accepted
    step's status, record and evidence."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(["cmake", "make", "gcc", "g++",
                              "cppcheck", "clang-tidy", "python3"]):
            raise unittest.SkipTest("step tools not all on PATH")

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.out = os.path.join(self.td.name, "out")
        self.work = os.path.join(self.td.name, "work")
        self.args = io_args(FIXTURE_TREE, FIXTURE_VAV,
                            self.out, self.work)
        for step in ("build", "cppcheck", "tidy", "fuzz", "accepted"):
            r = self.run_engine(step, *self.args)
            self.assertIn(r.returncode, (0, 1),
                          f"{step}: {r.stderr}")
        self.assertTrue(os.path.isfile(
            os.path.join(self.out, "records", "accepted.json")))

    def accepted_gone(self):
        self.assertFalse(os.path.exists(
            os.path.join(self.out, ".status", "accepted")))
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "records", "accepted.json")))
        self.assertFalse(os.path.exists(
            os.path.join(self.out, "logs", "accepted-summary.txt")))
        _, rows = status_rows(self.out)
        self.assertNotIn("accepted", rows)

    def test_cppcheck_rerun_invalidates(self):
        r = self.run_engine("cppcheck", *self.args)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.accepted_gone()
        r = self.run_engine("accepted", *self.args)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.assertTrue(os.path.isfile(
            os.path.join(self.out, "records", "accepted.json")))

    def test_tidy_rerun_invalidates(self):
        r = self.run_engine("tidy", *self.args)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.accepted_gone()

    def test_build_rerun_invalidates(self):
        r = self.run_engine("build", *self.args)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        self.accepted_gone()


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class AcceptedTidyOutsideTest(EngineTestCase):
    """A tidy diagnostic located outside the tree - a generated
    header under --work reported by the project pass - is a finding
    the accepted step judges like any other: new without a list,
    accepted by fingerprint with one."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)
        cls.tree = gen_header_tree(cls.td.name)
        cls.nolist_vav = findings_vav(cls.td.name, "vav-nolist")
        cls.nolist_out = os.path.join(cls.td.name, "nolist", "out")
        cls.nolist_work = os.path.join(cls.td.name, "nolist",
                                       "work")
        cls.nolist = cls().run_engine(
            "all", "--tree", cls.tree, "--vav", cls.nolist_vav,
            "--out", cls.nolist_out, "--work", cls.nolist_work)
        cls.finding = cls.tidy_finding(cls.nolist_out)

    @staticmethod
    def tidy_finding(out):
        """The single tidy finding row of a run, asserted unique."""
        path = os.path.join(out, "findings", "tidy.jsonl")
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(ln) for ln in fh if ln.strip()]
        assert len(rows) == 1, rows
        return rows[0]

    def run_all(self, key, vav):
        out = os.path.join(self.td.name, key, "out")
        work = os.path.join(self.td.name, key, "work")
        r = self.run_engine("all", "--tree", self.tree,
                            "--vav", vav, "--out", out,
                            "--work", work)
        return r, out

    def run_json(self, out):
        with open(os.path.join(out, "run.json"),
                  encoding="utf-8") as fh:
            return json.load(fh)

    def test_no_list_exit_1_lists_work_file(self):
        """Without accepted.toml the run exits 1 and the out-of-tree
        diagnostic is listed as new under its <work>/ label - the
        label the summary prints for copying into accepted.toml."""
        self.assertEqual(self.nolist.returncode, 1,
                         self.nolist.stderr)
        f = self.finding
        self.assertEqual(f["tool"], "clang-tidy")
        self.assertEqual(f["rule"], "modernize-use-nullptr")
        self.assertEqual(f["file"], "<work>/build/release/gen.h")
        _, rows = status_rows(self.nolist_out)
        self.assertEqual(rows["tidy"][0], "FINDINGS")
        self.assertEqual(rows["accepted"][0], "FINDINGS")
        self.assertIn("no accepted list: 1 findings",
                      rows["accepted"][1])
        with open(os.path.join(self.nolist_out, "logs",
                               "accepted-summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        self.assertIn("new findings:\n  " + f["fingerprint"]
                      + " clang-tidy modernize-use-nullptr "
                      + f["file"] + ":", summary)

    def test_accept_by_fingerprint_exit_0(self):
        """The same run with the finding accepted by fingerprint:
        exit 0, the bracketed OK line names the exception, and the
        fingerprint is identical under a different --work."""
        f = self.finding
        vav = findings_vav(
            self.td.name, "vav-acc",
            accepted_text=entry_text(
                f["fingerprint"], f["tool"], f["rule"], f["file"],
                "deliberate",
                "demonstration: the generated header is rebuilt "
                "from the tree on every run"))
        r, out = self.run_all("acc", vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        first, rows = status_rows(out)
        self.assertEqual(
            first, "OK (with exceptions: accepted findings 1)")
        self.assertEqual(
            rows["accepted"],
            ("OK", "new: 0, accepted: 1, known defects: 0, "
                   "stale: 0"))
        run = self.run_json(out)
        self.assertEqual(run["verdict"], "OK")
        self.assertEqual(run["exceptions"],
                         {"accepted_findings": 1})
        # machine-independent: a different --work gives the same
        # fingerprint for the same diagnostic
        f2 = self.tidy_finding(out)
        self.assertEqual(f2["fingerprint"], f["fingerprint"])
        self.assertEqual(f2["file"], f["file"])


if __name__ == "__main__":
    unittest.main()
