"""CLI tests for sw-audit: invocation, the five locations,
output binding and the verdict."""

import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from helpers import (
    ENGINE, EngineTestCase, FIXTURE_TREE, FIXTURE_VAV,
    INSTALL_TOOLS, PROBE_TOOLS, ROOT, VERSIONS_TOOLS, bash_major,
    io_args, make_tree, make_vav, path_without, read_status,
    san_compilers_on_path, snapshot, tools_on_path, write_file,
    write_shim)


@unittest.skipUnless(bash_major() >= 4,
    "sw-audit needs bash >= 4")
class CliTest(EngineTestCase):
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

    def test_trailing_newline_in_location_rejected(self):
        """A path that merely ends in a newline must not be taken for
        the directory without it."""
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "provenance",
                *io_args(FIXTURE_TREE, FIXTURE_VAV, out + "\n", work))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("--out path contains a control character",
                          r.stderr)
            self.assertFalse(os.path.exists(out))

    def test_control_char_in_location_rejected(self):
        """A control character in any location path is refused with
        exit 2 before anything is created or written."""
        with tempfile.TemporaryDirectory() as td:
            weird_tree = os.path.join(td, "tr\nee")
            os.makedirs(weird_tree)
            weird_vav = os.path.join(td, "va\nv")
            os.makedirs(weird_vav)
            write_file(os.path.join(weird_vav, "project.toml"),
                       'name = "x"\nanalyse = ["src"]\n')
            proj = os.path.join(td, "project")
            os.makedirs(proj)
            sentinel = os.path.join(proj, "keep.txt")
            write_file(sentinel, "x\n")
            weird_out = os.path.join(td, "project\naudit")
            cases = [
                ("tree", weird_tree, FIXTURE_VAV,
                 os.path.join(td, "o1"), os.path.join(td, "w1")),
                ("vav", FIXTURE_TREE, weird_vav,
                 os.path.join(td, "o2"), os.path.join(td, "w2")),
                ("out", FIXTURE_TREE, FIXTURE_VAV, weird_out,
                 os.path.join(td, "w3")),
                ("work", FIXTURE_TREE, FIXTURE_VAV,
                 os.path.join(td, "o4"), os.path.join(td, "wo\nrk")),
            ]
            for flag, tree, vav, out, work in cases:
                with self.subTest(flag=flag):
                    r = self.run_engine(
                        "versions", "--tree", tree, "--vav", vav,
                        "--out", out, "--work", work)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertIn("--%s path contains a control "
                                  "character" % flag, r.stderr)
            self.assertTrue(os.path.exists(sentinel))
            self.assertFalse(os.path.exists(weird_out))

    def test_missing_tool_records_error_status(self):
        """versions with cppcheck absent from PATH exits 2 and status.txt
        records 'versions ERROR missing tools:'."""
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            env = dict(os.environ, PATH=shim)
            r = self.run_engine(
                "versions", *self.fixture_args(os.path.join(td, "out"),
                                               os.path.join(td, "work")),
                env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(os.path.join(td, "out"))
            self.assertIn("versions", status)
            self.assertIn("ERROR", status)
            self.assertIn("missing tools:", status)
            self.assertIn("cppcheck", status)

    def test_all_missing_tool_continues(self):
        """A missing tool fails its step, not the run: under 'all' the
        remaining steps still run and provenance stays OK."""
        needed = [t for t in VERSIONS_TOOLS + PROBE_TOOLS
                  if t != "cppcheck"]
        if not tools_on_path(needed):
            self.skipTest("not all tools on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            env = dict(os.environ, PATH=shim)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "all", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            verdicts = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split()
                if len(parts) >= 2:
                    verdicts[parts[0]] = parts[1]
            self.assertEqual(verdicts.get("versions"), "ERROR")
            self.assertEqual(verdicts.get("probe"), "ERROR")
            self.assertEqual(verdicts.get("provenance"), "OK")
            self.assertTrue(
                os.path.exists(os.path.join(out, "provenance.txt")))
            self.assertTrue(os.path.exists(
                os.path.join(out, "sealed")))

    def test_out_bound_to_inputs(self):
        """An --out is bound to the tree+vav digests it was created for:
        different inputs are refused, the same inputs resume."""
        if not tools_on_path(VERSIONS_TOOLS):
            self.skipTest("versions tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree_a = make_tree(td, "tree_a")
            tree_b = make_tree(td, "tree_b", {
                "hello.c": "int main(void) { return 0; }\n",
                "extra.c": "int extra;\n"})
            vav = FIXTURE_VAV
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")

            r1 = self.run_engine(
                "versions", *io_args(tree_a, vav, out, work))
            self.assertEqual(r1.returncode, 0, r1.stderr)
            with open(os.path.join(out, "run-id"),
                      encoding="utf-8") as fh:
                run_id = fh.read().strip()
            with open(os.path.join(out, "inputs"),
                      encoding="utf-8") as fh:
                inputs = fh.read()
            self.assertRegex(inputs, r"(?m)^tree sha256 [0-9a-f]{64}$")
            self.assertRegex(inputs, r"(?m)^vav sha256 [0-9a-f]{64}$")

            # a different tree on the same --out is refused before the
            # step runs: no provenance.txt is written
            r2 = self.run_engine(
                "provenance", *io_args(tree_b, vav, out, work))
            self.assertEqual(r2.returncode, 2, r2.stderr)
            self.assertIn("different inputs", r2.stderr)
            self.assertFalse(
                os.path.exists(os.path.join(out, "provenance.txt")))

            # the bound inputs still resume fine, same run id
            r3 = self.run_engine(
                "provenance", *io_args(tree_a, vav, out, work))
            self.assertEqual(r3.returncode, 0, r3.stderr)
            with open(os.path.join(out, "run-id"),
                      encoding="utf-8") as fh:
                self.assertEqual(fh.read().strip(), run_id)
            status = read_status(out)
            self.assertIn("provenance", status)
            self.assertIn("OK", status)

    def test_losing_the_binding_race_is_refused(self):
        """Another command binds the empty --out between this command's
        emptiness check and its own write: the write must not overwrite,
        and the foreign binding must be compared and refused."""
        real_find = shutil.which("find")
        if not real_find:
            self.skipTest("find not on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            foreign = "tree sha256 %s\nvav sha256 %s\n" % ("0" * 64, "1" * 64)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            # the emptiness check is the only find call with -mindepth:
            # answer it truthfully (empty), then let the rival bind
            write_shim(shim, "find", (
                "#!/bin/sh\n"
                "case \" $* \" in\n"
                "*' -mindepth '*)\n"
                "    %s \"$@\"; rc=$?\n"
                "    printf '%%s' \"$RIVAL\" > \"$1/inputs\"\n"
                "    exit $rc ;;\n"
                "esac\n"
                "exec %s \"$@\"\n") % ((shlex.quote(real_find),) * 2))
            env = dict(os.environ, RIVAL=foreign)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            r = self.run_engine("provenance", *io_args(FIXTURE_TREE, FIXTURE_VAV, out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("different inputs", r.stderr)
            with open(os.path.join(out, "inputs"), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), foreign)
            self.assertEqual(os.listdir(out), ["inputs"])

    def test_out_evidence_without_inputs_rejected(self):
        """An --out holding evidence but no inputs binding is refused
        before anything is written to it."""
        with tempfile.TemporaryDirectory() as td:
            for variant in ("run-id", "logs"):
                out = os.path.join(td, "out-" + variant)
                if variant == "run-id":
                    write_file(os.path.join(out, "run-id"),
                               "minimal-20200101T000000Z\n")
                else:
                    write_file(os.path.join(out, "logs", "versions.txt"),
                               "stale\n")
                before = snapshot(out)
                r = self.run_engine(
                    "provenance", "--tree", FIXTURE_TREE,
                    "--vav", FIXTURE_VAV, "--out", out,
                    "--work", os.path.join(td, "work-" + variant))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("no inputs binding", r.stderr)
                self.assertEqual(before, snapshot(out))

    def test_bound_out_rejects_undigestable_tree(self):
        """On an --out that already has inputs, a tree that cannot be
        digested dies read-only: exit 2, a stderr message, and the out
        directory byte-for-byte unchanged."""
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root can read unreadable files")
        with tempfile.TemporaryDirectory() as td:
            tree_a = make_tree(td, "tree_a")
            vav = FIXTURE_VAV
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args_a = io_args(tree_a, vav, out, work)
            r = self.run_engine("provenance", *args_a)
            self.assertEqual(r.returncode, 0, r.stderr)
            before = snapshot(out)
            tree_b = make_tree(td, "tree_b", {
                "ok.c": "int ok;\n", "secret.c": "int secret;\n"})
            os.chmod(os.path.join(tree_b, "secret.c"), 0)
            r = self.run_engine(
                "provenance", *io_args(tree_b, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("cannot digest", r.stderr)
            self.assertEqual(before, snapshot(out))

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

        steps = ("versions", "probe", "build", "cppcheck", "tidy",
                 "test", "cov", "san", "fuzz", "symbols", "scope",
                 "criteria", "accepted", "provenance")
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
            # the exceptions bracket on the first line is not the
            # verdict: only its first word counts
            out = make_out(
                td, "bracket", ok_records,
                "OK (with exceptions: accepted findings 2, "
                "scope 1)\nversions   OK \nprobe      OK \n"
                "provenance OK \n")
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

    def test_project_toml_symlink_rejected(self):
        """project.toml must be a regular file, not a symlink."""
        with tempfile.TemporaryDirectory() as td:
            real = os.path.join(td, "real.toml")
            write_file(real, 'name = "sym"\n')
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            os.symlink(real, os.path.join(vav, "project.toml"))
            r = self.run_engine(
                "provenance", "--tree", FIXTURE_TREE, "--vav", vav,
                "--out", os.path.join(td, "out"),
                "--work", os.path.join(td, "work"))
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("regular file", r.stderr)

    def test_install_tools_check_lists_required(self):
        """install-tools.sh check covers exactly REQUIRED_TOOLS plus
        clang-tidy, parsed from config/tools.sh."""
        with open(os.path.join(ROOT, "config", "tools.sh"),
                  encoding="utf-8") as fh:
            cfg = fh.read()
        m = re.search(r"REQUIRED_TOOLS=\(([^)]*)\)", cfg)
        self.assertIsNotNone(m, "REQUIRED_TOOLS not found")
        expected = set(m.group(1).split()) | {"clang-tidy"}
        r = subprocess.run([INSTALL_TOOLS, "check"],
                           capture_output=True, text=True, timeout=60)
        self.assertIn(r.returncode, (0, 1), r.stderr)
        names = set()
        for ln in r.stdout.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] in ("present", "missing"):
                names.add(parts[1])
        self.assertEqual(names, expected)

    def test_install_tools_via_symlink(self):
        """install-tools.sh resolves its own path: invoked through a
        symlink it lists the same tools as a direct call."""
        with tempfile.TemporaryDirectory() as td:
            bindir = os.path.join(td, "bin")
            os.makedirs(bindir)
            link = os.path.join(bindir, "install-tools.sh")
            os.symlink(INSTALL_TOOLS, link)
            direct = subprocess.run([INSTALL_TOOLS, "check"],
                                    capture_output=True, text=True,
                                    timeout=60)
            via_link = subprocess.run([link, "check"],
                                      capture_output=True, text=True,
                                      timeout=60)
            self.assertEqual(via_link.returncode, direct.returncode)
            self.assertEqual(via_link.stdout, direct.stdout)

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

    def test_status_txt_has_no_absolute_paths(self):
        """status.txt details use <out>/..., <work>/..., <tree>/...
        labels - never the absolute paths of the run's locations."""
        with tempfile.TemporaryDirectory() as td:
            if tools_on_path(["cmake", "make", "gcc", "g++"]):
                # failure 1: work/build is a symlink out of --work
                work = os.path.join(td, "work")
                os.makedirs(work)
                escaped = os.path.join(td, "escaped")
                os.makedirs(escaped)
                os.symlink(escaped, os.path.join(work, "build"))
                out1 = os.path.join(td, "out1")
                r = self.run_engine(
                    "build", "--tree", FIXTURE_TREE, "--vav",
                    FIXTURE_VAV, "--out", out1, "--work", work)
                self.assertEqual(r.returncode, 2, r.stderr)
                status = read_status(out1)
                self.assertIn("<work>/build/release leaves --work",
                              status)
                for p in (out1, work, FIXTURE_TREE):
                    self.assertNotIn(p, status)
            if not (hasattr(os, "geteuid") and os.geteuid() == 0):
                # failure 2: evidence that cannot be cleared
                out2 = os.path.join(td, "out2")
                work2 = os.path.join(td, "work2")
                args = io_args(FIXTURE_TREE, FIXTURE_VAV, out2, work2)
                r = self.run_engine("provenance", *args)
                self.assertEqual(r.returncode, 0, r.stderr)
                pf = os.path.join(out2, "provenance.txt")
                os.remove(pf)
                os.mkdir(pf)
                write_file(os.path.join(pf, "stuck"), "x\n")
                os.chmod(pf, 0o555)
                r = self.run_engine("provenance", *args)
                os.chmod(pf, 0o755)
                self.assertEqual(r.returncode, 2, r.stderr)
                status = read_status(out2)
                self.assertIn("cannot clear stale evidence", status)
                self.assertIn("<out>/provenance.txt", status)
                for p in (out2, work2, FIXTURE_TREE):
                    self.assertNotIn(p, status)

@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class AnalyseCheckTest(unittest.TestCase):
    def test_analyse_dir_must_exist(self):
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree")
            vav = make_vav(td, "vav")
            write_file(os.path.join(vav, "project.toml"),
                       'name = "x"\nanalyse = ["nosuchdir"]\n')
            r = subprocess.run(
                [ENGINE, "versions", "--tree", tree, "--vav", vav,
                 "--out", os.path.join(td, "out"),
                 "--work", os.path.join(td, "work")],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 2)
            self.assertIn("analyse: no such directory in --tree: nosuchdir",
                          r.stderr)

if __name__ == "__main__":
    unittest.main()
