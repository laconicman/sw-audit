#!/usr/bin/env python3
"""CLI tests for sw-audit - subprocess-level checks of the path contract
and the provenance step. Requires bash >= 4 (the engine uses bash-4
features); skipped cleanly elsewhere."""

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ENGINE = os.path.join(ROOT, "sw-audit")
FIXTURE_TREE = os.path.join(HERE, "fixtures", "minimal", "tree")
FIXTURE_VAV = os.path.join(HERE, "fixtures", "minimal", "vav")


def bash_major():
    try:
        out = subprocess.run(["bash", "-c", "echo ${BASH_VERSINFO[0]}"],
                             capture_output=True, text=True, timeout=10)
        return int(out.stdout.strip() or 0)
    except Exception:
        return 0


def snapshot(root):
    """relpath -> sha256 for every regular file under root."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "__pycache__")]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            with open(path, "rb") as fh:
                files[rel] = hashlib.sha256(fh.read()).hexdigest()
    return files


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class CliTest(unittest.TestCase):
    def run_engine(self, *args):
        return subprocess.run([ENGINE, *args],
                              capture_output=True, text=True, timeout=300)

    def fixture_args(self, out, work):
        return ("--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)

    def test_missing_flags_exit_2(self):
        for args in (["versions"],
                     ["versions", "--tree", FIXTURE_TREE],
                     ["versions", "--tree", FIXTURE_TREE, "--vav",
                      FIXTURE_VAV],
                     ["bogus", "--tree", FIXTURE_TREE, "--vav",
                      FIXTURE_VAV, "--out", "/tmp/x"]):
            with self.subTest(args=args):
                r = self.run_engine(*args)
                self.assertEqual(r.returncode, 2, (args, r.stderr))

    def test_out_inside_tree_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(FIXTURE_TREE, "out")
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            # --work inside --vav is rejected the same way
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", os.path.join(td, "out"),
                "--work", os.path.join(FIXTURE_VAV, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            # --out equal to --work is rejected
            same = os.path.join(td, "same")
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", same, "--work", same)
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_all_requires_empty_out(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(out)
            with open(os.path.join(out, "stale.txt"), "w") as fh:
                fh.write("previous run\n")
            r = self.run_engine(
                "all", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)

    def test_provenance_run_id_and_stable_digests(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            before_tree = snapshot(FIXTURE_TREE)
            before_vav = snapshot(FIXTURE_VAV)
            before_engine = snapshot(ROOT)

            r1 = self.run_engine("provenance", *self.fixture_args(out, work))
            self.assertEqual(r1.returncode, 0, r1.stderr)

            with open(os.path.join(out, "run-id"), encoding="utf-8") as fh:
                run_id = fh.read().strip()
            self.assertRegex(run_id, r"^minimal-\d{8}T\d{6}Z$")

            prov_path = os.path.join(out, "provenance.txt")
            with open(prov_path, encoding="utf-8") as fh:
                prov1 = fh.read()
            self.assertIn("tree sha256 ", prov1)
            self.assertIn("vav sha256 ", prov1)
            digests1 = {ln.split()[0] + " " + ln.split()[1]: ln
                        for ln in prov1.splitlines()
                        if ln.startswith(("tree sha256", "vav sha256"))}

            # a second run on the same --out reuses the run id and the
            # digests are stable
            r2 = self.run_engine("provenance", *self.fixture_args(out, work))
            self.assertEqual(r2.returncode, 0, r2.stderr)
            with open(os.path.join(out, "run-id"), encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), run_id)
            with open(prov_path, encoding="utf-8") as fh:
                prov2 = fh.read()
            digests2 = {ln.split()[0] + " " + ln.split()[1]: ln
                        for ln in prov2.splitlines()
                        if ln.startswith(("tree sha256", "vav sha256"))}
            self.assertEqual(digests1, digests2)

            # the engine wrote only into --out/--work: fixtures and the
            # engine directory are unchanged
            self.assertEqual(before_tree, snapshot(FIXTURE_TREE))
            self.assertEqual(before_vav, snapshot(FIXTURE_VAV))
            self.assertEqual(before_engine, snapshot(ROOT))

    def test_provenance_git_detection(self):
        """A dir reports 'git <sha>' only when it has tracked files in
        the enclosing checkout; an untracked sibling is 'not a git
        checkout'; a dirty tracked file adds ' +modified'."""
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            vav = os.path.join(repo, "vav")
            tree = os.path.join(repo, "tree")
            os.makedirs(vav)
            os.makedirs(tree)
            pdesc = os.path.join(vav, "project.toml")
            with open(pdesc, "w", encoding="utf-8") as fh:
                fh.write('name = "gitcheck"\n')
            with open(os.path.join(tree, "hello.c"), "w",
                      encoding="utf-8") as fh:
                fh.write("int main(void) { return 0; }\n")
            subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", repo, "add", "vav/project.toml"],
                           check=True)
            subprocess.run(
                ["git", "-C", repo, "-c", "user.email=t@t.invalid",
                 "-c", "user.name=t", "commit", "-qm", "init"], check=True)

            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = ("--tree", tree, "--vav", vav,
                    "--out", out, "--work", work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            prov_path = os.path.join(out, "provenance.txt")
            with open(prov_path, encoding="utf-8") as fh:
                prov = fh.read()
            self.assertRegex(prov, r"(?m)^vav git [0-9a-f]{40}$")
            self.assertIn("tree not a git checkout", prov)

            with open(pdesc, "a", encoding="utf-8") as fh:
                fh.write("# touched\n")
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(prov_path, encoding="utf-8") as fh:
                prov = fh.read()
            self.assertRegex(prov, r"(?m)^vav git [0-9a-f]{40} \+modified$")

    def test_missing_tool_records_error_status(self):
        """versions with cppcheck absent from PATH exits 2 and status.txt
        records 'versions ERROR missing tools:'."""
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            for d in ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin",
                      "/sbin", "/usr/local/sbin"):
                if not os.path.isdir(d):
                    continue
                for name in os.listdir(d):
                    if name == "cppcheck":
                        continue
                    src = os.path.join(d, name)
                    dst = os.path.join(shim, name)
                    if os.path.exists(dst) or os.path.isdir(src):
                        continue
                    os.symlink(src, dst)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            env = dict(os.environ)
            env["PATH"] = shim
            r = subprocess.run(
                [ENGINE, "versions", "--tree", FIXTURE_TREE,
                 "--vav", FIXTURE_VAV, "--out", out, "--work", work],
                env=env, capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("versions", status)
            self.assertIn("ERROR", status)
            self.assertIn("missing tools:", status)
            self.assertIn("cppcheck", status)


if __name__ == "__main__":
    unittest.main()
