"""Provenance step CLI tests: run id, tree/vav digests, git
detection and mid-run changes."""

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import (
    EngineTestCase, FIXTURE_TREE, FIXTURE_VAV, ROOT, VERSIONS_TOOLS,
    bash_major, io_args, make_tree, make_vav, prov_digests,
    read_provenance, read_status, san_compilers_on_path, snapshot,
    tools_on_path, write_file, write_shim)


@unittest.skipUnless(bash_major() >= 4,
    "sw-audit needs bash >= 4")
class ProvenanceTest(EngineTestCase):
    """Provenance step: run id, digests, git detection."""
    def test_provenance_run_id_and_stable_digests(self):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            before_tree = snapshot(FIXTURE_TREE)
            before_vav = snapshot(FIXTURE_VAV)
            # a fresh copy of the engine, without __pycache__ dirs, so
            # caches left by the test suite itself cannot mask a
            # bytecode write; snapshot() no longer excludes them
            eng = os.path.join(td, "engine")
            # hidden entries (version control, local tool state) are not
            # part of the engine and are left out of the copy
            shutil.copytree(ROOT, eng, symlinks=True,
                            ignore=shutil.ignore_patterns(
                                ".[!.]*", "__pycache__"))
            escript = os.path.join(eng, "sw-audit")
            before_engine = snapshot(eng)

            r1 = self.run_engine("provenance",
                                 *self.fixture_args(out, work),
                                 engine=escript)
            self.assertEqual(r1.returncode, 0, r1.stderr)

            with open(os.path.join(out, "run-id"), encoding="utf-8") as fh:
                run_id = fh.read().strip()
            self.assertRegex(run_id, r"^minimal-\d{8}T\d{6}Z$")

            prov1 = read_provenance(out)
            self.assertIn("tree sha256 ", prov1)
            self.assertIn("vav sha256 ", prov1)
            digests1 = prov_digests(out)

            # a second run on the same --out reuses the run id and the
            # digests are stable
            r2 = self.run_engine("provenance",
                                 *self.fixture_args(out, work),
                                 engine=escript)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            with open(os.path.join(out, "run-id"), encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), run_id)
            self.assertEqual(digests1, prov_digests(out))

            # cov is the one step whose helper imports an engine
            # module (check_instrumented -> compile_tus); with
            # PYTHONDONTWRITEBYTECODE exported by sw-audit the engine
            # copy must stay byte-identical
            cov_needed = ["cmake", "make", "gcc", "g++", "ctest",
                          "gcovr", "gcov", "python3"]
            if tools_on_path(cov_needed):
                out_cov = os.path.join(td, "out-cov")
                work_cov = os.path.join(td, "work-cov")
                rc = self.run_engine("cov",
                                     *self.fixture_args(out_cov,
                                                        work_cov),
                                     engine=escript)
                self.assertIn(rc.returncode, (0, 1), rc.stderr)

            # the engine wrote only into --out/--work: fixtures and the
            # engine directory are unchanged
            self.assertEqual(before_tree, snapshot(FIXTURE_TREE))
            self.assertEqual(before_vav, snapshot(FIXTURE_VAV))
            self.assertEqual(before_engine, snapshot(eng))

    def test_provenance_git_detection(self):
        """A dir reports 'git <sha>' only when it has tracked files in
        the enclosing checkout; an untracked sibling is 'not a git
        checkout'; a dirty tracked file adds ' +modified'."""
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            vav = make_vav(repo, "vav", "gitcheck")
            tree = make_tree(repo, "tree")
            subprocess.run(["git", "-C", repo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", repo, "add", "vav/project.toml"],
                           check=True)
            subprocess.run(
                ["git", "-C", repo, "-c", "user.email=t@t.invalid",
                 "-c", "user.name=t", "commit", "-qm", "init"], check=True)

            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            prov = read_provenance(out)
            self.assertRegex(prov, r"(?m)^vav git [0-9a-f]{40}$")
            self.assertIn("tree not a git checkout", prov)

            # modifying the description changes the vav digest, so the
            # next run needs a fresh --out (inputs binding)
            with open(os.path.join(vav, "project.toml"), "a",
                      encoding="utf-8") as fh:
                fh.write("# touched\n")
            out2 = os.path.join(td, "out2")
            args2 = io_args(tree, vav, out2, work)
            r = self.run_engine("provenance", *args2)
            self.assertEqual(r.returncode, 0, r.stderr)
            prov = read_provenance(out2)
            self.assertRegex(prov, r"(?m)^vav git [0-9a-f]{40} \+modified$")

    def test_provenance_detects_mid_run_change(self):
        """A tree that changes while 'all' runs is caught by the
        end-of-run digest: provenance ERROR 'changed during the run'."""
        # versions must reach its uname call for the shim to fire, so
        # its tools are required; probe may ERROR - provenance still
        # runs and detects the change either way
        if not tools_on_path(VERSIONS_TOOLS):
            self.skipTest("versions tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        real_uname = shutil.which("uname")
        if not real_uname:
            self.skipTest("uname not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree")
            target = os.path.join(tree, "hello.c")
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            # a uname shim that appends to the tree, then execs the
            # real tool: versions calls uname early in 'all', between
            # the start-of-run digest and the end-of-run check
            write_shim(shim, "uname",
                       '#!/bin/sh\necho x >> "%s"\nexec %s "$@"\n'
                       % (target, real_uname))
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "all", *io_args(tree, FIXTURE_VAV, out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            prov_line = next(
                ln for ln in status.splitlines()
                if ln.startswith("provenance"))
            self.assertIn("ERROR", prov_line)
            self.assertIn("changed during the run", prov_line)
            prov = read_provenance(out)
            self.assertIn("tree changed during the run: now sha256 ",
                          prov)

    def test_provenance_cannot_clear_evidence(self):
        """Evidence that cannot be removed makes the step ERROR rather
        than risk reading a previous run's file: provenance.txt held
        in place by an undeletable directory entry."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can write read-only files")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            pf = os.path.join(out, "provenance.txt")
            os.remove(pf)
            os.mkdir(pf)
            write_file(os.path.join(pf, "stuck"), "x\n")
            os.chmod(pf, 0o555)
            r = self.run_engine("provenance", *args)
            os.chmod(pf, 0o755)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("provenance", status)
            self.assertIn("ERROR", status)
            self.assertIn("cannot clear stale evidence", status)

    def test_dir_digest_fails_closed(self):
        """An unreadable file in --tree/--vav makes the run exit 2 with
        'cannot digest' on stderr and leaves --out empty, so a corrected
        retry can use the same --out."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can read unreadable files")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "ok.c": "int ok;\n", "secret.c": "int secret;\n"})
            os.chmod(os.path.join(tree, "secret.c"), 0)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "provenance", "--tree", tree, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot digest tree", r.stderr)
            self.assertEqual(os.listdir(out), [])
            os.chmod(os.path.join(tree, "secret.c"), 0o644)
            r = self.run_engine(
                "provenance", "--tree", tree, "--vav", FIXTURE_VAV,
                "--out", out, "--work", work)
            self.assertEqual(r.returncode, 0, r.stderr)

            # same for --vav: valid project.toml plus an unreadable file
            vav = make_vav(td, "vav2", "digestfail")
            vsecret = os.path.join(vav, "secret.txt")
            with open(vsecret, "w", encoding="utf-8") as fh:
                fh.write("hidden\n")
            os.chmod(vsecret, 0)
            out2 = os.path.join(td, "out2")
            r = self.run_engine(
                "provenance", "--tree", FIXTURE_TREE, "--vav", vav,
                "--out", out2, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot digest vav", r.stderr)
            self.assertEqual(os.listdir(out2), [])

    def test_symlink_recorded_in_digest(self):
        """A symlink is digested by target: retargeting changes the
        tree digest; a broken symlink does not break the run."""
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {"a.c": "int a;\n"})
            t1 = os.path.join(td, "t1")
            t2 = os.path.join(td, "t2")
            for t in (t1, t2):
                with open(t, "w", encoding="utf-8") as fh:
                    fh.write("x\n")
            link = os.path.join(tree, "link")
            os.symlink(t1, link)
            os.symlink(os.path.join(td, "absent"),
                       os.path.join(tree, "broken"))
            vav = FIXTURE_VAV
            work = os.path.join(td, "work")
            runs = []

            def tree_digest():
                # each run needs a fresh --out (inputs binding)
                out = os.path.join(td, "out%d" % len(runs))
                runs.append(out)
                r = self.run_engine(
                    "provenance", *io_args(tree, vav, out, work))
                self.assertEqual(r.returncode, 0, r.stderr)
                return prov_digests(out)["tree"]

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
            work = os.path.join(td, "work")
            runs = []

            def tree_digest(tree):
                out = os.path.join(td, "out%d" % len(runs))
                runs.append(out)
                r = self.run_engine(
                    "provenance", *io_args(tree, FIXTURE_VAV, out, work))
                self.assertEqual(r.returncode, 0, r.stderr)
                return prov_digests(out)["tree"]

            def tree_at(sub):
                tree = os.path.join(td, sub, "tree")
                os.makedirs(tree)
                os.makedirs(os.path.join(tree, "src"))
                write_file(os.path.join(tree, "a.c"), "int a;\n")
                # absolute target inside the digested dir itself
                os.symlink(os.path.join(tree, "a.c"),
                           os.path.join(tree, "self"))
                return tree

            t1 = tree_at("one")
            t2 = tree_at("two")
            # same content, different checkout locations: the absolute
            # self-links must not leak their paths into the digest
            self.assertEqual(tree_digest(t1), tree_digest(t2))

            # outside absolute targets stay literal: same target on
            # both trees keeps them equal, a different one differs
            outside1 = os.path.join(td, "outside1")
            outside2 = os.path.join(td, "outside2")
            for p in (outside1, outside2):
                write_file(p, "x\n")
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

    def test_git_calls_are_read_only(self):
        """provenance git calls must not touch .git/index or run the
        fsmonitor hook."""
        if not shutil.which("git"):
            self.skipTest("git not available")
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            vav = make_vav(repo, "vav", "gitro")
            tree = make_tree(repo, "tree")
            src = os.path.join(tree, "hello.c")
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
            args = io_args(tree, vav, out, work)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(index, "rb") as fh:
                index_after = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(index_before, index_after)

            # an fsmonitor hook must never run during provenance
            marker = os.path.join(td, "fsmonitor-ran")
            hook = os.path.join(td, "fsmonitor-hook.sh")
            write_file(hook, '#!/bin/sh\ntouch "%s"\n' % marker)
            os.chmod(hook, 0o755)
            subprocess.run(["git", "-C", repo, "config", "core.fsmonitor",
                            hook], check=True)
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(os.path.exists(marker))

