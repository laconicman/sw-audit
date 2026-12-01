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


TIDY_CANDIDATES = ["clang-tidy"] + [f"clang-tidy-{v}" for v in
                                   range(21, 13, -1)]


def tools_on_path(names):
    """True when every name is found on PATH; 'clang-tidy' accepts any
    versioned candidate like the engine does."""
    for name in names:
        if name == "clang-tidy":
            if not any(shutil.which(c) for c in TIDY_CANDIDATES):
                return False
        elif not shutil.which(name):
            return False
    return True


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
    def run_engine(self, *args, env=None, cwd=None):
        return subprocess.run([ENGINE, *args], env=env, cwd=cwd,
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

    def test_locations_pairwise_disjoint(self):
        """--out/--work must be disjoint from --tree/--vav/engine and
        each other in both directions; a defaulted --work says so."""
        with tempfile.TemporaryDirectory() as td:
            work = os.path.join(td, "work")
            tree = os.path.join(work, "probe", "src")  # inside --work
            os.makedirs(tree)
            out = os.path.join(td, "out")
            r = self.run_engine(
                "versions", "--tree", tree, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("--work", r.stderr)
            # --out inside --work is rejected the same way
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", os.path.join(work, "out"), "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            # a defaulted --work that collides names itself and --work
            with tempfile.TemporaryDirectory() as td2:
                defwork = os.path.join(td2, "sw-audit-work")
                dtree = os.path.join(defwork, "src")
                os.makedirs(dtree)
                dout = os.path.join(td2, "out")
                r = self.run_engine(
                    "versions", "--tree", dtree, "--vav", FIXTURE_VAV,
                    "--out", dout, cwd=td2)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("defaulted", r.stderr)
                self.assertIn("pass --work", r.stderr)

    def test_out_regular_file_exit_2(self):
        """--out naming a regular file fails closed at creation."""
        with tempfile.TemporaryDirectory() as td:
            outf = os.path.join(td, "out")
            with open(outf, "w", encoding="utf-8") as fh:
                fh.write("not a dir\n")
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", outf, "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot create --out", r.stderr)

    def test_verdict_rc_fails_closed(self):
        """verdict_rc returns 2 unless status.txt exists and every step
        has a status record."""
        lib = os.path.join(ROOT, "lib", "common.sh")

        def rc(out):
            r = subprocess.run(
                ["bash", "-c", f'. "{lib}"; verdict_rc; echo "rc=$?"'],
                env=dict(os.environ, OUT=out),
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return int(r.stdout.strip().rsplit("=", 1)[1])

        def make_out(td, name, records, overall):
            out = os.path.join(td, name)
            os.makedirs(os.path.join(out, ".status"))
            for step, verdict in records.items():
                with open(os.path.join(out, ".status", step), "w",
                          encoding="utf-8") as fh:
                    fh.write(f"{step}\t{verdict}\t\n")
            with open(os.path.join(out, "status.txt"), "w",
                      encoding="utf-8") as fh:
                fh.write(overall)
            return out

        steps = ("versions", "probe", "provenance")
        ok_records = {s: "OK" for s in steps}
        with tempfile.TemporaryDirectory() as td:
            # no status.txt at all
            out = os.path.join(td, "empty")
            os.makedirs(out)
            self.assertEqual(rc(out), 2)
            # status.txt but a missing step record
            partial = {s: "OK" for s in steps[:-1]}
            out = make_out(td, "partial", partial, "OK\n")
            self.assertEqual(rc(out), 2)
            # complete records, clean verdict
            out = make_out(
                td, "ok", ok_records,
                "OK\nversions   OK \nprobe      OK \nprovenance OK \n")
            self.assertEqual(rc(out), 0)
            # ERROR overall -> 2, FAIL overall -> 1
            out = make_out(
                td, "err", ok_records,
                "ERROR\nversions   ERROR x\nprobe      OK \n"
                "provenance OK \n")
            self.assertEqual(rc(out), 2)
            out = make_out(
                td, "fail", ok_records,
                "FAIL\nversions   FAIL x\nprobe      OK \n"
                "provenance OK \n")
            self.assertEqual(rc(out), 1)

    def test_log_body_strips_run_lines(self):
        """log_body drops the '$ cmd' head and '[exit N]' tail."""
        lib = os.path.join(ROOT, "lib", "common.sh")
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "run.log")
            with open(log, "w", encoding="utf-8") as fh:
                fh.write("$ tool --flag\nhit here\nnoise\n[exit 0]\n")
            r = subprocess.run(
                ["bash", "-c", f'. "{lib}"; log_body "$1"', "_", log],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "hit here\nnoise\n")
            # a missing log yields empty output, not an error message
            r = subprocess.run(
                ["bash", "-c", f'. "{lib}"; log_body "$1"', "_",
                 os.path.join(td, "absent.log")],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout, "")

    def test_provenance_cannot_write(self):
        """A read-only provenance.txt makes the step ERROR, not OK."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write read-only files")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            os.makedirs(out)
            pf = os.path.join(out, "provenance.txt")
            with open(pf, "w", encoding="utf-8") as fh:
                fh.write("stale\n")
            os.chmod(pf, 0o444)
            r = self.run_engine(
                "provenance", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("provenance", status)
            self.assertIn("ERROR", status)
            self.assertIn("cannot write", status)

    def test_dir_digest_fails_closed(self):
        """An unreadable file in --tree/--vav makes provenance ERROR."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can read unreadable files")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            with open(os.path.join(tree, "ok.c"), "w",
                      encoding="utf-8") as fh:
                fh.write("int ok;\n")
            secret = os.path.join(tree, "secret.c")
            with open(secret, "w", encoding="utf-8") as fh:
                fh.write("int secret;\n")
            os.chmod(secret, 0)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "provenance", "--tree", tree, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("cannot digest tree", status)

            # same for --vav: valid project.toml plus an unreadable file
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            with open(os.path.join(vav, "project.toml"), "w",
                      encoding="utf-8") as fh:
                fh.write('name = "digestfail"\n')
            vsecret = os.path.join(vav, "secret.txt")
            with open(vsecret, "w", encoding="utf-8") as fh:
                fh.write("hidden\n")
            os.chmod(vsecret, 0)
            out2 = os.path.join(td, "out2")
            r = self.run_engine(
                "provenance", "--tree", FIXTURE_TREE, "--vav", vav,
                "--out", out2, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(os.path.join(out2, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("cannot digest vav", status)

    def test_symlink_recorded_in_digest(self):
        """A symlink is digested by target: retargeting changes the
        tree digest; a broken symlink does not break the run."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            with open(os.path.join(tree, "a.c"), "w",
                      encoding="utf-8") as fh:
                fh.write("int a;\n")
            t1 = os.path.join(td, "t1")
            t2 = os.path.join(td, "t2")
            for t in (t1, t2):
                with open(t, "w", encoding="utf-8") as fh:
                    fh.write("x\n")
            link = os.path.join(tree, "link")
            os.symlink(t1, link)
            os.symlink(os.path.join(td, "absent"),
                       os.path.join(tree, "broken"))
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = ("--tree", tree, "--vav", FIXTURE_VAV,
                    "--out", out, "--work", work)

            def tree_digest():
                r = self.run_engine("provenance", *args)
                self.assertEqual(r.returncode, 0, r.stderr)
                with open(os.path.join(out, "provenance.txt"),
                          encoding="utf-8") as fh:
                    for ln in fh:
                        if ln.startswith("tree sha256 "):
                            return ln.split()[2]
                self.fail("no tree sha256 line")

            d1 = tree_digest()
            os.remove(link)
            os.symlink(t2, link)
            d2 = tree_digest()
            self.assertNotEqual(d1, d2)

    def test_symlink_target_normalized_to_root(self):
        """An absolute link target inside the digested dir is recorded
        as <root>/..., so identical trees at different paths digest
        identically; absolute targets outside stay literal."""
        with tempfile.TemporaryDirectory() as td:
            def make_tree(sub):
                tree = os.path.join(td, sub, "tree")
                os.makedirs(tree)
                with open(os.path.join(tree, "a.c"), "w",
                          encoding="utf-8") as fh:
                    fh.write("int a;\n")
                # absolute target inside the digested dir itself
                os.symlink(os.path.join(tree, "a.c"),
                           os.path.join(tree, "self"))
                return tree

            def tree_digest(tree):
                out = os.path.join(td, "out")
                work = os.path.join(td, "work")
                r = self.run_engine(
                    "provenance", "--tree", tree, "--vav", FIXTURE_VAV,
                    "--out", out, "--work", work)
                self.assertEqual(r.returncode, 0, r.stderr)
                with open(os.path.join(out, "provenance.txt"),
                          encoding="utf-8") as fh:
                    for ln in fh:
                        if ln.startswith("tree sha256 "):
                            return ln.split()[2]
                self.fail("no tree sha256 line")

            t1 = make_tree("one")
            t2 = make_tree("two")
            # same content, different checkout locations: the absolute
            # self-links must not leak their paths into the digest
            self.assertEqual(tree_digest(t1), tree_digest(t2))

            # outside absolute targets stay literal: same target on
            # both trees keeps them equal, a different one differs
            outside1 = os.path.join(td, "outside1")
            outside2 = os.path.join(td, "outside2")
            for p in (outside1, outside2):
                with open(p, "w", encoding="utf-8") as fh:
                    fh.write("x\n")
            for t in (t1, t2):
                os.symlink(outside1, os.path.join(t, "ext"))
            d1 = tree_digest(t1)
            self.assertEqual(d1, tree_digest(t2))
            os.remove(os.path.join(t1, "ext"))
            os.symlink(outside2, os.path.join(t1, "ext"))
            self.assertNotEqual(d1, tree_digest(t1))

            # a target that climbs out with ".." is not normalized: it
            # names different places for trees at different paths
            for t in (t1, t2):
                os.remove(os.path.join(t, "ext"))
                os.symlink(os.path.join(t, "..", "elsewhere"),
                           os.path.join(t, "up"))
            self.assertNotEqual(tree_digest(t1), tree_digest(t2))

    def test_project_toml_symlink_rejected(self):
        """project.toml must be a regular file, not a symlink."""
        with tempfile.TemporaryDirectory() as td:
            real = os.path.join(td, "real.toml")
            with open(real, "w", encoding="utf-8") as fh:
                fh.write('name = "sym"\n')
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            os.symlink(real, os.path.join(vav, "project.toml"))
            r = self.run_engine(
                "provenance", "--tree", FIXTURE_TREE, "--vav", vav,
                "--out", os.path.join(td, "out"),
                "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("regular file", r.stderr)

    def test_git_calls_are_read_only(self):
        """provenance git calls must not touch .git/index or run the
        fsmonitor hook."""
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
                fh.write('name = "gitro"\n')
            src = os.path.join(tree, "hello.c")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("int main(void) { return 0; }\n")
            subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", repo, "add", "."], check=True)
            subprocess.run(
                ["git", "-C", repo, "-c", "user.email=t@t.invalid",
                 "-c", "user.name=t", "commit", "-qm", "init"],
                check=True)

            index = os.path.join(repo, ".git", "index")
            with open(index, "rb") as fh:
                index_before = hashlib.sha256(fh.read()).hexdigest()
            # touch the tracked file's mtime: stat info is stale, which
            # is exactly what makes git status want to refresh the index
            os.utime(src, (946684800, 946684800))
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = ("--tree", tree, "--vav", vav,
                    "--out", out, "--work", work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(index, "rb") as fh:
                index_after = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(index_before, index_after)

            # an fsmonitor hook must never run during provenance
            marker = os.path.join(td, "fsmonitor-ran")
            hook = os.path.join(td, "fsmonitor-hook.sh")
            with open(hook, "w", encoding="utf-8") as fh:
                fh.write('#!/bin/sh\ntouch "%s"\n' % marker)
            os.chmod(hook, 0o755)
            subprocess.run(["git", "-C", repo, "config", "core.fsmonitor",
                            hook], check=True)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(marker))

    def test_versions_broken_tool(self):
        """A tool that prints no version makes versions ERROR while the
        log is still written."""
        if not tools_on_path(
                ["gcc", "g++", "gcov", "cmake", "make", "python3", "nm",
                 "readelf", "cppcheck", "gcovr", "clang-tidy"]):
            self.skipTest("versions tools not all on PATH")
        san_cc = os.environ.get("SAN_CC", "gcc")
        san_cxx = os.environ.get("SAN_CXX", "g++")
        if not (shutil.which(san_cc) and shutil.which(san_cxx)):
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            fake = os.path.join(shim, "cppcheck")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 1\n")
            os.chmod(fake, 0o755)
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "versions", "--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("versions", status)
            self.assertIn("ERROR", status)
            self.assertIn("no version from:", status)
            self.assertIn("cppcheck", status)
            log = os.path.join(out, "logs", "versions.txt")
            self.assertTrue(os.path.exists(log))
            with open(log, encoding="utf-8") as fh:
                self.assertIn("cppcheck", fh.read())

    def test_probe_silent_detectors(self):
        """A cppcheck that prints nothing makes its lines SILENT and the
        step ERROR; rerunning into the same --out stays SILENT (no stale
        evidence)."""
        if not tools_on_path(
                ["gcc", "cppcheck", "gcovr", "gcov", "python3", "timeout",
                 "clang-tidy"]):
            self.skipTest("probe tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            fake = os.path.join(shim, "cppcheck")
            with open(fake, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(fake, 0o755)
            env = dict(os.environ, SAN_LEAKS="1")
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = ("--tree", FIXTURE_TREE, "--vav", FIXTURE_VAV,
                    "--out", out, "--work", work)

            # a clean run first: the same --out must not let the next
            # run inherit 'fired' verdicts from stale logs
            r = self.run_engine("probe", *args)
            self.assertEqual(r.returncode, 0, r.stderr)

            r = self.run_engine("probe", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            summary_path = os.path.join(out, "logs", "probe-summary.txt")
            with open(summary_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            saw_cppcheck = False
            for ln in lines:
                parts = ln.split()
                if len(parts) < 3:
                    continue
                detector, verdict = parts[1], parts[2]
                if detector == "cppcheck":
                    saw_cppcheck = True
                    self.assertEqual(verdict, "SILENT", ln)
                elif detector == "lsan":
                    self.assertIn(verdict, ("fired", "off"), ln)
                else:
                    self.assertEqual(verdict, "fired", ln)
            self.assertTrue(saw_cppcheck)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("probe", status)
            self.assertIn("ERROR", status)
            self.assertIn("silent detectors", status)

            # a sanitizer compiler that cannot build leaves no runtime
            # log at all: the san detectors must be SILENT, not fed by
            # the previous run's logs
            badcc = os.path.join(shim, "badcc")
            with open(badcc, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 1\n")
            os.chmod(badcc, 0o755)
            env2 = dict(os.environ, SAN_LEAKS="1")
            env2["SAN_CC"] = badcc
            r = self.run_engine("probe", *args, env=env2)
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(summary_path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
            saw_san = False
            for ln in lines:
                parts = ln.split()
                if len(parts) < 3:
                    continue
                detector, verdict = parts[1], parts[2]
                if detector in ("asan", "ubsan", "lsan"):
                    saw_san = True
                    self.assertEqual(verdict, "SILENT", ln)
                else:
                    self.assertEqual(verdict, "fired", ln)
            self.assertTrue(saw_san)
            with open(os.path.join(out, "status.txt"),
                      encoding="utf-8") as fh:
                status = fh.read()
            self.assertIn("silent detectors", status)

    def test_engine_dir_via_symlink(self):
        """Invoking sw-audit through a symlinked launcher resolves the
        real engine directory."""
        with tempfile.TemporaryDirectory() as td:
            bindir = os.path.join(td, "bin")
            os.makedirs(bindir)
            link = os.path.join(bindir, "sw-audit")
            os.symlink(ENGINE, link)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = subprocess.run(
                [link, "provenance", "--tree", FIXTURE_TREE,
                 "--vav", FIXTURE_VAV, "--out", out, "--work", work],
                capture_output=True, text=True, timeout=300)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(
                os.path.exists(os.path.join(out, "provenance.txt")))


if __name__ == "__main__":
    unittest.main()
