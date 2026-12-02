#!/usr/bin/env python3
"""CLI tests for sw-audit - subprocess-level checks of the path contract,
the provenance step and the probe step. Requires bash >= 4 (the engine
uses bash-4 features); skipped cleanly elsewhere."""

import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ENGINE = os.path.join(ROOT, "sw-audit")
INSTALL_TOOLS = os.path.join(ROOT, "setup", "install-tools.sh")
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

# Tool sets the steps need; clang-tidy accepts any versioned candidate.
VERSIONS_TOOLS = ["gcc", "g++", "gcov", "cmake", "ctest", "make",
                  "python3", "nm", "readelf", "cppcheck", "gcovr",
                  "clang-tidy"]
PROBE_TOOLS = ["gcc", "cppcheck", "gcovr", "gcov", "python3", "timeout",
               "clang-tidy"]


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


def san_compilers_on_path():
    defaults = {"SAN_CC": "gcc", "SAN_CXX": "g++"}
    return all(shutil.which(os.environ.get(var, defaults[var]))
               for var in defaults)


def snapshot(root):
    """relpath -> sha256 for every regular file under root."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, root)
            with open(path, "rb") as fh:
                files[rel] = hashlib.sha256(fh.read()).hexdigest()
    return files


def write_file(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def make_tree(td, sub="tree", files=None):
    """A minimal digested tree under td; returns its path. Always has
    a src/ dir so the default analyse = ["src"] exists."""
    tree = os.path.join(td, sub)
    os.makedirs(tree, exist_ok=True)
    os.makedirs(os.path.join(tree, "src"), exist_ok=True)
    for name, text in (files or {
            "hello.c": "int main(void) { return 0; }\n"}).items():
        write_file(os.path.join(tree, name), text)
    return tree


def make_vav(td, sub="vav", project="minimal"):
    """A minimal vav dir (project.toml only); returns its path."""
    vav = os.path.join(td, sub)
    os.makedirs(vav, exist_ok=True)
    write_file(os.path.join(vav, "project.toml"),
               'name = "%s"\nanalyse = ["src"]\n' % project)
    return vav


def io_args(tree, vav, out, work):
    return ("--tree", tree, "--vav", vav,
            "--out", out, "--work", work)


def read_status(out):
    with open(os.path.join(out, "status.txt"), encoding="utf-8") as fh:
        return fh.read()


def read_provenance(out):
    with open(os.path.join(out, "provenance.txt"), encoding="utf-8") as fh:
        return fh.read()


def prov_digests(out):
    """{'tree': hex, 'vav': hex} from provenance.txt."""
    digests = {}
    for ln in read_provenance(out).splitlines():
        parts = ln.split()
        if len(parts) == 3 and parts[1] == "sha256":
            digests[parts[0]] = parts[2]
    return digests


def path_without(td, exclude):
    """A shim dir holding symlinks to every PATH entry except the
    excluded names; returns the dir to place alone on PATH."""
    shim = os.path.join(td, "shim")
    os.makedirs(shim, exist_ok=True)
    seen = set()
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            if name in exclude or name in seen:
                continue
            src = os.path.join(d, name)
            if os.path.isdir(src):
                continue
            dst = os.path.join(shim, name)
            if os.path.lexists(dst):
                continue
            os.symlink(src, dst)
            seen.add(name)
    return shim


def write_shim(directory, name, body):
    path = os.path.join(directory, name)
    write_file(path, body)
    os.chmod(path, 0o755)
    return path


def write_cppcheck_shim(directory):
    """A cppcheck shim that 'analyses' every TU of compile_commands:
    it prints the 'Checking <file> ...' lines the step collects and
    writes an XML report to --output-file. When $SHIM_ERROR_PATH names
    a TU the report carries a noValidConfiguration error on it."""
    return write_shim(directory, "cppcheck", """#!/usr/bin/env bash
out="" proj=""
for a in "$@"; do
    case $a in
        --output-file=*) out=${a#--output-file=} ;;
        --project=*) proj=${a#--project=} ;;
    esac
done
[ -n "$proj" ] || exit 0
SHIM_OUT="$out" SHIM_PROJ="$proj" python3 - <<'PY'
import json, os
proj = os.environ["SHIM_PROJ"]
out = os.environ["SHIM_OUT"]
err = os.environ.get("SHIM_ERROR_PATH", "")
cc = json.load(open(proj))
with open(out, "w") as fh:
    fh.write('<?xml version="1.0"?>\\n'
             '<results version="2" cppcheck="2.19.0-shim">\\n')
    for e in cc:
        f = e.get("file")
        if not f:
            continue
        print("Checking %s ..." % f)
        if f == err:
            fh.write('<error id="noValidConfiguration" severity="error"'
                     ' msg="no valid configuration found">\\n'
                     '<location file="%s" line="1"/>\\n</error>\\n' % f)
    fh.write("</results>\\n")
PY
""")


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class CliTest(unittest.TestCase):
    def run_engine(self, *args, env=None, cwd=None, engine=None):
        return subprocess.run([engine or ENGINE, *args], env=env,
                              cwd=cwd, capture_output=True, text=True,
                              timeout=300)

    def fixture_args(self, out, work):
        return io_args(FIXTURE_TREE, FIXTURE_VAV, out, work)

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
                 "test", "cov", "san", "symbols", "provenance")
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

    def test_versions_broken_tool(self):
        """A tool that prints no version makes versions ERROR while the
        log is still written."""
        needed = [t for t in VERSIONS_TOOLS if t != "cppcheck"]
        if not tools_on_path(needed):
            self.skipTest("versions tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "cppcheck", "#!/bin/sh\nexit 1\n")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "versions", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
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
        # the first run must succeed with the real tools, cppcheck included
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "cppcheck", "#!/bin/sh\nexit 0\n")
            env = dict(os.environ, SAN_LEAKS="1")
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            summary_path = os.path.join(out, "logs", "probe-summary.txt")

            # a clean run first: the same --out must not let the next
            # run inherit 'fired' verdicts from stale logs
            r = self.run_engine("probe", *args)
            self.assertEqual(r.returncode, 0, r.stderr)

            r = self.run_engine("probe", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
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
            status = read_status(out)
            self.assertIn("probe", status)
            self.assertIn("ERROR", status)
            self.assertIn("silent detectors", status)

            # a sanitizer compiler that cannot build leaves no runtime
            # log at all: the san detectors must be SILENT, not fed by
            # the previous run's logs
            badcc = write_shim(shim, "badcc", "#!/bin/sh\nexit 1\n")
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
            self.assertIn("silent detectors", read_status(out))

    def test_probe_runs_in_work_dir(self):
        """Built probe binaries run inside --work with core dumps off:
        the caller's directory (here a copy of the tree) stays clean."""
        if not tools_on_path(PROBE_TOOLS):
            self.skipTest("probe tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            before = snapshot(tree)
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "probe", *io_args(tree, FIXTURE_VAV, out, work),
                cwd=tree)
            self.assertEqual(r.returncode, 0, r.stderr)
            # nothing was written into the caller's directory
            self.assertEqual(before, snapshot(tree))
            for dirpath, _dirnames, filenames in os.walk(tree):
                for fn in filenames:
                    self.assertFalse(fn.startswith("core"),
                                     os.path.join(dirpath, fn))
            # coverage data landed under --work
            gcda = [os.path.join(dp, fn)
                    for dp, _dn, fns in os.walk(work)
                    for fn in fns if fn.endswith(".gcda")]
            self.assertTrue(gcda, "no .gcda under --work")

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


    def test_rerun_never_reads_stale_evidence(self):
        """A step removes its evidence before running: a rerun whose
        ctest dies before writing JUnit must ERROR, not OK on the old
        unit.xml - which is deleted too."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("test", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            xml = os.path.join(out, "tests", "unit.xml")
            self.assertTrue(os.path.exists(xml))
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "ctest", "#!/bin/sh\nexit 1\n")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            r = self.run_engine("test", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("no junit report or unreadable", status)
            self.assertFalse(os.path.exists(xml))

    def test_release_build_bound_to_run(self):
        """A build directory is stamped with its run: 'test' on a
        different tree sharing --work refuses the foreign build."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree_a = os.path.join(td, "tree_a")
            shutil.copytree(FIXTURE_TREE, tree_a)
            write_file(os.path.join(tree_a, "marker_a.txt"), "a\n")
            tree_b = os.path.join(td, "tree_b")
            shutil.copytree(FIXTURE_TREE, tree_b)
            write_file(os.path.join(tree_b, "marker_b.txt"), "b\n")
            work = os.path.join(td, "work")
            out_a = os.path.join(td, "out_a")
            r = self.run_engine(
                "build", "--tree", tree_a, "--vav", FIXTURE_VAV,
                "--out", out_a, "--work", work)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            out_b = os.path.join(td, "out_b")
            r = self.run_engine(
                "test", "--tree", tree_b, "--vav", FIXTURE_VAV,
                "--out", out_b, "--work", work)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out_b)
            self.assertIn("release build belongs to another run", status)


    def test_uninstrumented_tree_errors_cov_san(self):
        """A tree that clears CMAKE_C_FLAGS after project() compiles
        without the step markers: cov and san ERROR 'not
        instrumented'."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov/san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "set(CMAKE_C_FLAGS \"\")\n"
                    "add_executable(t src/hello.c)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            for step in ("cov", "san"):
                r = self.run_engine(step, *args)
                self.assertEqual(r.returncode, 2, step + r.stderr)
            verdicts = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    verdicts[parts[0]] = (parts[1],
                                          parts[2] if len(parts) > 2 else "")
            for step in ("cov", "san"):
                self.assertEqual(verdicts[step][0], "ERROR", step)
                self.assertIn("not instrumented", verdicts[step][1])

    def test_fno_sanitize_disables_marker(self):
        """target_compile_options(-fno-sanitize=address) removes
        address from the effective sanitizer set: san ERROR 'not
        instrumented'."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/hello.c)\n"
                    "target_compile_options(t PRIVATE "
                    "-fno-sanitize=address)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "san", *io_args(tree, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("not instrumented", status)

    def test_asm_source_skipped_by_instrumentation_check(self):
        """A .S file is assembled, not instrumented: cov and san count
        it as skipped and proceed instead of ERRORing."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov/san tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        if not (shutil.which("as")
                and platform.machine() in ("x86_64", "AMD64")):
            self.skipTest("x86_64 assembler not available")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "enable_testing()\n"
                    "enable_language(ASM)\n"
                    "add_executable(t src/hello.c asm/tramp.S)\n"
                    "add_test(NAME t COMMAND t)\n",
                "src/hello.c":
                    "int asm_helper(void);\n"
                    "int main(void) { return asm_helper(); }\n",
                "asm/tramp.S":
                    "    .text\n"
                    "    .globl asm_helper\n"
                    "    .type asm_helper, @function\n"
                    "asm_helper:\n"
                    "    xorl %eax, %eax\n"
                    "    ret\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            for step in ("cov", "san"):
                r = self.run_engine(step, *args)
                self.assertEqual(r.returncode, 0,
                                 step + r.stderr + read_status(out))
                self.assertIn("skipped: 1 non-C/C++", r.stderr)
                verdicts = {}
                for ln in read_status(out).splitlines()[1:]:
                    parts = ln.split(None, 2)
                    if len(parts) >= 2:
                        verdicts[parts[0]] = parts[1]
                self.assertEqual(verdicts.get(step), "OK", step)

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

    def test_rebuild_clears_test_evidence(self):
        """A second build wipes the evidence and status of every step
        that consumes the release build (cppcheck, tidy, test,
        symbols): their files are gone and status.txt keeps only the
        build line; a following provenance run is unaffected."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "cppcheck", "nm", "readelf", "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/consumer tools not all on PATH")
        evidence = {
            "test": ["tests/unit.xml"],
            "cppcheck": ["sast/cppcheck.xml",
                         "sast/cppcheck-files.txt",
                         "logs/cppcheck-summary.txt"],
            "tidy": ["logs/tidy-summary.txt", "sast/tidy-files.txt"],
            "symbols": ["logs/symbols-summary.txt",
                        "logs/symbols"],
        }
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step in ("test", "cppcheck", "tidy", "symbols"):
                r = self.run_engine(step, *args)
                self.assertIn(r.returncode, (0, 1),
                              step + r.stderr + read_status(out))
                for rel in evidence[step]:
                    self.assertTrue(
                        os.path.exists(os.path.join(out, rel)),
                        step + ": " + rel)
            lines = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    lines[parts[0]] = parts[1]
            self.assertEqual(
                sorted(lines), ["build", "cppcheck", "symbols", "test",
                                "tidy"])
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            for step, rels in evidence.items():
                for rel in rels:
                    self.assertFalse(
                        os.path.exists(os.path.join(out, rel)),
                        step + ": " + rel)
            lines = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    lines[parts[0]] = parts[1]
            self.assertEqual(list(lines), ["build"])
            r = self.run_engine("provenance", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(
                os.path.exists(os.path.join(out, "provenance.txt")))

    def test_cppcheck_no_files_analysed_errors(self):
        """A cppcheck that exits 0 without checking anything (shim)
        leaves an empty file list: the step ERRORs 'no files
        analysed' rather than passing silently."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_shim(shim, "cppcheck", "#!/usr/bin/env bash\nexit 0\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim)
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn("no files analysed", read_status(out))

    def test_cppcheck_covers_nested_analyse_dirs(self):
        """A source in a subdirectory of an analyse dir is analysed:
        cppcheck reads every translation unit of the build, so
        cppcheck-files.txt lists it."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "cppcheck"]
        if not tools_on_path(needed):
            self.skipTest("build/cppcheck tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c src/sub/inner.c)\n",
                "src/main.c":
                    "int inner(void);\n"
                    "int main(void) { return inner(); }\n",
                "src/sub/inner.c": "int inner(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("cppcheck", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            with open(os.path.join(out, "sast", "cppcheck-files.txt"),
                      encoding="utf-8") as fh:
                files = fh.read().split()
            self.assertIn("src/main.c", files)
            self.assertIn("src/sub/inner.c", files)

    def test_cppcheck_incomplete_in_scope_errors(self):
        """The verdict comes from the tool's machine line: a
        noValidConfiguration on an in-scope TU is an ERROR even
        though cppcheck itself exited 0."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_cppcheck_shim(shim)
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c)\n",
                "src/main.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim,
                       SHIM_ERROR_PATH=os.path.join(
                           tree, "src", "main.c"))
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 2,
                             r.stderr + read_status(out))
            self.assertIn("incomplete analysis: noValidConfiguration",
                          read_status(out))

    def test_cppcheck_incomplete_outside_scope_ok(self):
        """The same id on a TU outside the analyse dirs is listed in
        the summary under its own heading but does not ERROR."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = path_without(td, {"cppcheck"})
            write_cppcheck_shim(shim)
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/main.c extra/helper.c)\n",
                "src/main.c":
                    "int helper(void);\n"
                    "int main(void) { return helper(); }\n",
                "extra/helper.c": "int helper(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            env = dict(os.environ, PATH=shim,
                       SHIM_ERROR_PATH=os.path.join(
                           tree, "extra", "helper.c"))
            r = self.run_engine("cppcheck", *args, env=env)
            self.assertEqual(r.returncode, 0,
                             r.stderr + read_status(out))
            with open(os.path.join(out, "logs",
                                   "cppcheck-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn(
                "incomplete analysis outside scope: noValidConfiguration",
                summary)
            self.assertIn("extra/helper.c:1:0 noValidConfiguration",
                          summary)

    def test_symbols_evidence_dir_per_executable(self):
        """Build-relative paths differing only by '/' vs '_'
        (module/app vs module_app) must not collide: each executable
        gets logs/symbols/<path>/{nm,hardening}.log, and the non-PIE
        one is a FINDING naming its own path."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "nm", "readelf"]
        if not tools_on_path(needed):
            self.skipTest("build/symbols tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(app module/app.c)\n"
                    "set_target_properties(app PROPERTIES "
                    "RUNTIME_OUTPUT_DIRECTORY "
                    "${CMAKE_BINARY_DIR}/module)\n"
                    "target_link_options(app PRIVATE -no-pie)\n"
                    "add_executable(module_app module_app.c)\n",
                "module/app.c": "int main(void) { return 0; }\n",
                "module_app.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("symbols", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            self.assertIn("module/app", read_status(out))
            with open(os.path.join(out, "logs", "symbols-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            self.assertIn("== module/app", summary)
            self.assertIn("== module_app", summary)
            for rel in ("module/app", "module_app"):
                for name in ("nm.log", "hardening.log"):
                    self.assertTrue(
                        os.path.exists(os.path.join(
                            out, "logs", "symbols", rel, name)),
                        rel + "/" + name)

    def test_symbols_static_pie_is_executable(self):
        """A static-PIE executable (ET_DYN, PIE flag in FLAGS_1, no
        interpreter) is an executable with pie: yes; a shared library
        beside it is not listed."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "nm", "readelf"]
        if not tools_on_path(needed):
            self.skipTest("build/symbols tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            # static PIE needs a static libc; skip cleanly without one
            probe_c = os.path.join(td, "sp.c")
            probe_out = os.path.join(td, "sp")
            write_file(probe_c, "int main(void) { return 0; }\n")
            r = subprocess.run(
                ["gcc", "-static-pie", probe_c, "-o", probe_out],
                capture_output=True, timeout=60)
            if r.returncode != 0:
                self.skipTest("toolchain cannot link -static-pie")
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_library(shared SHARED lib.c)\n"
                    "add_executable(sp main.c)\n"
                    "target_link_options(sp PRIVATE -static-pie)\n",
                "lib.c": "int shared_fn(void) { return 1; }\n",
                "main.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            r = self.run_engine("symbols", *args)
            self.assertIn(r.returncode, (0, 1),
                          r.stderr + read_status(out))
            with open(os.path.join(out, "logs", "symbols-summary.txt"),
                      encoding="utf-8") as fh:
                summary = fh.read()
            m = re.search(r"== sp\n(.*?)(?=\n== |\Z)", summary, re.S)
            self.assertIsNotNone(m, summary)
            self.assertIn("pie: yes", m.group(1))
            # the shared library is not an executable: exactly one
            # binary section, and it is sp
            self.assertEqual(
                len(re.findall(r"(?m)^== \S", summary)), 1, summary)
            self.assertNotIn("libshared", summary)

    def test_tidy_warnings_as_errors_are_findings(self):
        """WarningsAsErrors promotes a warning to an error and
        clang-tidy exits non-zero; the located diagnostics explain the
        exit, so the verdict is FINDINGS, not ERROR."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                ".clang-tidy":
                    "Checks: 'modernize-use-nullptr'\n"
                    "WarningsAsErrors: 'modernize-use-nullptr'\n",
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp":
                    "#include <cstddef>\n"
                    "int main() {\n"
                    "    int *p = NULL;\n"
                    "    return p == nullptr ? 0 : 1;\n"
                    "}\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 1,
                             r.stderr + read_status(out))
            self.assertIn("clang-tidy diagnostics", read_status(out))
            # and the promoted diagnostic is listed as a finding
            with open(os.path.join(out, "logs", "tidy-summary.txt"),
                      encoding="utf-8") as fh:
                self.assertIn("modernize-use-nullptr", fh.read())

    def test_tidy_failure_with_plain_warning_is_error(self):
        """A clang-tidy that prints an ordinary located warning and
        then fails has not finished the analysis: ERROR, not FINDINGS."""
        needed = ["cmake", "make", "gcc", "g++", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t CXX)\n"
                    "add_executable(t src/main.cpp)\n",
                "src/main.cpp": "int main() { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertEqual(r.returncode, 0, r.stderr)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            fake = write_shim(shim, "fake-tidy", (
                "#!/bin/sh\n"
                "echo \"%s/src/main.cpp:1:5: warning: something"
                " [modernize-use-nullptr]\"\n"
                "exit 2\n") % tree)
            env = dict(os.environ, CLANG_TIDY=fake)
            r = self.run_engine("tidy", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr + read_status(out))
            self.assertIn("clang-tidy exited 2", read_status(out))

    def test_tidy_config_path_with_apostrophe(self):
        """The audit --config is JSON-serialised: a tree path and an
        analyse dir containing apostrophes still give tidy OK with the
        audit run covering the TU."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3",
                  "clang-tidy"]
        if not tools_on_path(needed):
            self.skipTest("build/tidy tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            # copy the fixture under a path with an apostrophe, rename
            # its analyse dir to one with an apostrophe too
            tree = os.path.join(td, "it's", "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            os.rename(os.path.join(tree, "src"),
                      os.path.join(tree, "s'rc"))
            cm = os.path.join(tree, "CMakeLists.txt")
            with open(cm, encoding="utf-8") as fh:
                content = fh.read()
            with open(cm, "w", encoding="utf-8") as fh:
                fh.write(content.replace("src/hello.c",
                                         '"s\'rc/hello.c"'))
            vav = os.path.join(td, "vav")
            os.makedirs(vav)
            write_file(os.path.join(vav, "project.toml"),
                       'name = "apostrophe"\nanalyse = ["s\'rc"]\n')
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = io_args(tree, vav, out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            r = self.run_engine("tidy", *args)
            self.assertEqual(r.returncode, 0,
                             r.stderr + read_status(out))
            with open(os.path.join(out, "sast", "tidy-files.txt"),
                      encoding="utf-8") as fh:
                files = fh.read()
            self.assertIn("== audit", files)
            self.assertIn("s'rc/hello.c", files)

    def test_disabled_tests_error_dynamic_steps(self):
        """A project whose only test is DISABLED: test, cov and san
        must all ERROR - no tests actually ran."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("dynamic-step tools not all on PATH")
        if not san_compilers_on_path():
            self.skipTest("sanitizer compilers not on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = make_tree(td, "tree", {
                "CMakeLists.txt":
                    "cmake_minimum_required(VERSION 3.16)\n"
                    "project(t C)\n"
                    "add_executable(t src/hello.c)\n"
                    "enable_testing()\n"
                    "add_test(NAME disabled COMMAND t)\n"
                    "set_tests_properties(disabled PROPERTIES "
                    "DISABLED TRUE)\n",
                "src/hello.c": "int main(void) { return 0; }\n"})
            vav = make_vav(td, "vav")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "all", *io_args(tree, vav, out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            verdicts = {}
            for ln in read_status(out).splitlines()[1:]:
                parts = ln.split(None, 2)
                if len(parts) >= 2:
                    verdicts[parts[0]] = parts[1]
            for step in ("test", "cov", "san"):
                self.assertEqual(verdicts.get(step), "ERROR", step)

    def test_work_build_symlink_escape_refused(self):
        """work/build as a symlink out of --work: build refuses to wipe
        through it and the target's files survive."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            work = os.path.join(td, "work")
            os.makedirs(work)
            escaped = os.path.join(td, "escaped")
            os.makedirs(escaped)
            keep = os.path.join(escaped, "keep.txt")
            write_file(keep, "x\n")
            os.symlink(escaped, os.path.join(work, "build"))
            out = os.path.join(td, "out")
            r = self.run_engine("build", *self.fixture_args(out, work))
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("leaves --work", status)
            self.assertTrue(os.path.exists(keep))

    def test_colored_diagnostics_still_parse(self):
        """-fdiagnostics-color=always wraps warnings in escapes; the
        warnings summary must strip them and still report FINDINGS."""
        needed = ["cmake", "make", "gcc", "g++"]
        if not tools_on_path(needed):
            self.skipTest("build tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            shutil.copytree(FIXTURE_TREE, tree)
            write_file(os.path.join(tree, "CMakeLists.txt"),
                       "cmake_minimum_required(VERSION 3.16)\n"
                       "project(minimal C)\n"
                       "enable_testing()\n"
                       "add_compile_options(-Wall -Wextra "
                       "-fdiagnostics-color=always)\n"
                       "add_executable(hello src/hello.c)\n"
                       "add_test(NAME hello COMMAND hello)\n")
            write_file(os.path.join(tree, "src", "hello.c"),
                       "int main(void) {\n"
                       "    int unused;\n"
                       "    return 0;\n"
                       "}\n")
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "build", *io_args(tree, FIXTURE_VAV, out, work))
            self.assertEqual(r.returncode, 1, r.stderr)
            with open(os.path.join(out, "logs", "build-warnings.txt"),
                      encoding="utf-8") as fh:
                warnings = fh.read()
            self.assertIn("unused variable", warnings)
            self.assertNotIn("\x1b", warnings)

    def test_cov_summary_tool_failure_errors(self):
        """A gcovr that writes corrupt JSON makes cov ERROR 'summary
        tool failed' - a broken summary is not evidence of OK."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "gcovr",
                  "gcov", "python3"]
        if not tools_on_path(needed):
            self.skipTest("cov tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "gcovr", """#!/bin/sh
for a in "$@"; do
    case $a in --json=*) printf 'not json\\n' > "${a#--json=}";; esac
done
exit 0
""")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            r = self.run_engine(
                "cov", *self.fixture_args(out, work), env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("summary tool failed: cov_summary.py",
                          status)

    def test_test_summary_tool_failure_errors(self):
        """A ctest that writes corrupt JUnit makes test ERROR 'summary
        tool failed' - a broken summary is not evidence of OK."""
        needed = ["cmake", "make", "gcc", "g++", "ctest", "python3"]
        if not tools_on_path(needed):
            self.skipTest("build/test tools not all on PATH")
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "out")
            work = os.path.join(td, "work")
            args = self.fixture_args(out, work)
            r = self.run_engine("build", *args)
            self.assertIn(r.returncode, (0, 1), r.stderr)
            shim = os.path.join(td, "shim")
            os.makedirs(shim)
            write_shim(shim, "ctest", """#!/bin/sh
prev=
for a in "$@"; do
    if [ "$prev" = "--output-junit" ]; then printf '<x' > "$a"; fi
    prev=$a
done
exit 0
""")
            env = dict(os.environ)
            env["PATH"] = shim + os.pathsep + env["PATH"]
            r = self.run_engine("test", *args, env=env)
            self.assertEqual(r.returncode, 2, r.stderr)
            status = read_status(out)
            self.assertIn("summary tool failed: junit_summary.py",
                          status)


class CheckInstrumentedTest(unittest.TestCase):
    """tools/check_instrumented.py: every translation unit of the tree
    must carry the step's marker flags in its compile command."""

    TOOL = os.path.join(ROOT, "tools", "check_instrumented.py")

    def run_tool(self, cc, tree, *markers):
        return subprocess.run(
            ["python3", self.TOOL, cc, tree, *markers],
            capture_output=True, text=True, timeout=30)

    def write_cc(self, td, entries):
        path = os.path.join(td, "compile_commands.json")
        write_file(path, json.dumps(entries))
        return path

    def entry(self, directory, src, args):
        return {"directory": directory, "file": src,
                "arguments": args}

    def test_all_instrumented(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                # outside the tree: ignored even without markers
                self.entry("/usr", "/usr/x/b.c", ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_missing_marker_reported(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, os.path.join(tree, "b.c"),
                           ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 2", r.stderr)
            self.assertIn("b.c", r.stderr)

    def test_sanitize_combined_token(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c",
                            "-fsanitize=address,undefined"]),
            ])
            r = self.run_tool(cc, tree,
                              "-fsanitize=address", "-fsanitize=undefined")
            self.assertEqual(r.returncode, 0, r.stderr)
            r = self.run_tool(cc, tree, "-fsanitize=address")
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_unreadable_and_empty(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            r = self.run_tool(os.path.join(td, "none.json"), tree,
                              "--coverage")
            self.assertEqual(r.returncode, 1)
            cc = self.write_cc(td, [
                self.entry("/usr", "/usr/x/b.c", ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("no translation units", r.stderr)

    def test_sanitize_set_evaluated_in_order(self):
        """-fno-sanitize= removes names a -fsanitize= added, a later
        -fsanitize= re-adds them, '-fno-sanitize=all' clears the whole
        set and '-fsanitize=all' enables nothing."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cases = [
                # (compile args, markers, expected rc)
                (["cc", "-c", "a.c", "-fsanitize=address,undefined",
                  "-fno-sanitize=address"],
                 ["-fsanitize=address", "-fsanitize=undefined"], 1),
                (["cc", "-c", "a.c", "-fsanitize=address,undefined",
                  "-fno-sanitize=all"],
                 ["-fsanitize=address"], 1),
                (["cc", "-c", "a.c", "-fsanitize=all"],
                 ["-fsanitize=address"], 1),
                (["cc", "-c", "a.c", "-fno-sanitize=address",
                  "-fsanitize=address,undefined"],
                 ["-fsanitize=address", "-fsanitize=undefined"], 0),
            ]
            for i, (args, markers, rc) in enumerate(cases):
                cc = self.write_cc(td, [self.entry(
                    tree, os.path.join(tree, "a%d.c" % i), args)])
                r = self.run_tool(cc, tree, *markers)
                self.assertEqual(r.returncode, rc,
                                 (args, markers, r.stderr))

    def test_coverage_marker_alternatives(self):
        """--coverage is satisfied by a --coverage token or by both
        -fprofile-arcs and -ftest-coverage together; either alone is
        not enough."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cases = [
                (["cc", "-c", "a.c", "--coverage"], 0),
                (["cc", "-c", "a.c", "-fprofile-arcs",
                  "-ftest-coverage"], 0),
                (["cc", "-c", "a.c", "-fprofile-arcs"], 1),
                (["cc", "-c", "a.c", "-ftest-coverage"], 1),
            ]
            for i, (args, rc) in enumerate(cases):
                cc = self.write_cc(td, [self.entry(
                    tree, os.path.join(tree, "a%d.c" % i), args)])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, rc, (args, r.stderr))

    def test_non_c_cpp_sources_skipped(self):
        """Assembly and other languages are built but not checked:
        they count as 'skipped: N non-C/C++' on stdout, while a .C
        file is still a checked C++ translation unit."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.c"),
                           ["cc", "-c", "a.c", "--coverage"]),
                self.entry(tree, os.path.join(tree, "tramp.S"),
                           ["cc", "-c", "tramp.S"]),
                self.entry(tree, os.path.join(tree, "helper.s"),
                           ["cc", "-c", "helper.s"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("skipped: 2 non-C/C++", r.stdout)
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "a.C"),
                           ["c++", "-c", "a.C"]),
            ])
            r = self.run_tool(cc, tree, "--coverage")
            self.assertEqual(r.returncode, 1)
            self.assertIn("not instrumented: 1 of 1", r.stderr)

    def test_less_common_cpp_suffixes_are_checked(self):
        """.CPP and .cp are C++ translation units: instrumented ones
        pass on their own, and a bare one is not hidden by a
        well-instrumented neighbour."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            for name in ("main.CPP", "main.cp"):
                cc = self.write_cc(td, [
                    self.entry(tree, os.path.join(tree, name),
                               ["c++", "-c", name, "--coverage"]),
                ])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("skipped: 0 non-C/C++", r.stdout)
                cc = self.write_cc(td, [
                    self.entry(tree, os.path.join(tree, name),
                               ["c++", "-c", name]),
                    self.entry(tree, os.path.join(tree, "helper.cpp"),
                               ["c++", "-c", "helper.cpp", "--coverage"]),
                ])
                r = self.run_tool(cc, tree, "--coverage")
                self.assertEqual(r.returncode, 1)
                self.assertIn("not instrumented: 1 of 2", r.stderr)


class CovUnexecutedTest(unittest.TestCase):
    """tools/cov_unexecuted.py: file:line for zero-count gcovr lines."""

    TOOL = os.path.join(ROOT, "tools", "cov_unexecuted.py")

    def run_tool(self, path):
        return subprocess.run(["python3", self.TOOL, path],
                              capture_output=True, text=True, timeout=30)

    def test_zero_count_lines(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "cov.json")
            import json
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": [{
                    "file": "p_branch.c",
                    "lines": [
                        {"line_number": 10, "count": 0},
                        {"line_number": 11, "count": 3},
                        {"line_number": 12, "count": 0},
                    ]}]}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "p_branch.c:10\np_branch.c:12\n")

    def test_invalid_json_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "cov.json")
            with open(report, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())

    def test_missing_file_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            r = self.run_tool(os.path.join(td, "absent.json"))
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())


class JunitSummaryTest(unittest.TestCase):
    """tools/junit_summary.py: totals line plus per-test verdicts."""

    TOOL = os.path.join(ROOT, "tools", "junit_summary.py")

    def run_tool(self, path):
        return subprocess.run(["python3", self.TOOL, path],
                              capture_output=True, text=True, timeout=30)

    def test_totals_and_rows(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="4" failures="1" errors="0" skipped="1">
  <testcase name="b_test" time="0.1"/>
  <testcase name="a_test" time="0.2"><failure message="x"/></testcase>
  <testcase name="c_test" time="0.0"><skipped/></testcase>
  <testcase name="d_test" time="0.0"/>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0],
                "tests 4, failures 1, errors 0, skipped 1")
            self.assertEqual(
                lines[1:],
                ["a_test failed", "b_test passed",
                 "c_test skipped", "d_test passed"])

    def test_empty_suite(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, '<testsuite tests="0"></testsuite>\n')
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.splitlines()[0],
                "tests 0, failures 0, errors 0, skipped 0")

    def test_totals_flag(self):
        """--totals prints exactly the four integers on one line."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="4" failures="1" errors="0" skipped="1">
  <testcase name="a" time="0"><failure/></testcase>
  <testcase name="b" time="0"/>
  <testcase name="c" time="0"><skipped/></testcase>
  <testcase name="d" time="0"/>
</testsuite>
""")
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", xml],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "4 1 0 1\n")
            bad = os.path.join(td, "bad.xml")
            write_file(bad, "<testsuite>")
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", bad],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 1)

    def test_disabled_counts_as_skipped(self):
        """ctest marks DISABLED tests status=\"disabled\" with no
        skipped element; they did not run, so they count as skipped."""
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, """<?xml version="1.0" ?>
<testsuite tests="2" failures="0" errors="0" skipped="0" disabled="1">
  <testcase name="ran" time="0.1"/>
  <testcase name="off" time="0" status="disabled">
    <system-out>Disabled</system-out>
  </testcase>
</testsuite>
""")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 0, r.stderr)
            lines = r.stdout.splitlines()
            self.assertEqual(
                lines[0], "tests 2, failures 0, errors 0, skipped 1")
            self.assertEqual(lines[1:], ["off skipped", "ran passed"])
            r = subprocess.run(
                ["python3", self.TOOL, "--totals", xml],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout, "2 0 0 1\n")

    def test_invalid_xml_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            xml = os.path.join(td, "unit.xml")
            write_file(xml, "<testsuite>")
            r = self.run_tool(xml)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())


class CovSummaryTest(unittest.TestCase):
    """tools/cov_summary.py: per-file and total coverage figures plus
    the never-executed lists; no absolute paths or timestamps."""

    TOOL = os.path.join(ROOT, "tools", "cov_summary.py")

    def run_tool(self, json_path, *versions):
        return subprocess.run(
            ["python3", self.TOOL, json_path,
             *(versions or ("gcovr 8.8", "gcov 13.2"))],
            capture_output=True, text=True, timeout=30)

    def test_summary_content(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": [{
                    "file": "src/a.c",
                    "functions": [
                        {"name": "used_fn", "lineno": 3,
                         "execution_count": 2},
                        {"name": "dead_fn", "lineno": 9,
                         "execution_count": 0},
                    ],
                    "lines": [
                        {"line_number": 3, "count": 2},
                        {"line_number": 4, "count": 0,
                         "branches": [{"count": 0, "throw": False},
                                      {"count": 5, "throw": False}]},
                        {"line_number": 9, "count": 0},
                    ]}]}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("gcovr 8.8, gcov 13.2", out)
            self.assertIn("src/a.c", out)
            self.assertIn("functions without calls:", out)
            self.assertIn("src/a.c:9 dead_fn", out)
            self.assertIn("lines without execution:", out)
            self.assertIn("  src/a.c:4", out)
            self.assertIn("  src/a.c:9", out)
            self.assertIn("lines with untaken branches:", out)
            self.assertIn("total", out)

    def test_no_files(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            with open(report, "w", encoding="utf-8") as fh:
                json.dump({"files": []}, fh)
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("functions without calls:", r.stdout)

    def test_invalid_json_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            report = os.path.join(td, "unit.json")
            write_file(report, "{not json")
            r = self.run_tool(report)
            self.assertEqual(r.returncode, 1)
            self.assertTrue(r.stderr.strip())


SAMPLE_TREE = os.path.join(ROOT, "seeded-defects-sample", "tree")
SAMPLE_VAV = os.path.join(ROOT, "seeded-defects-sample", "vav")

# everything 'all' on the sample needs: versions+probe tools, the
# dynamic-step tools and the sanitizer compilers
SAMPLE_TOOLS = sorted(set(VERSIONS_TOOLS + PROBE_TOOLS +
                          ["ctest", "cmake", "make", "gcc", "g++",
                           "gcov", "gcovr", "python3"]))


def sample_vav_text(analyse, cmake_args=None):
    lines = ['name = "seeded-defects-sample"',
             "analyse = [%s]" % ", ".join(
                 '"%s"' % a for a in analyse)]
    if cmake_args:
        lines.append("cmake_args = [%s]" % ", ".join(
            '"%s"' % a for a in cmake_args))
    return "\n".join(lines) + "\n"


@unittest.skipUnless(bash_major() >= 4, "sw-audit needs bash >= 4")
class SampleCliTest(unittest.TestCase):
    """sw-audit all on the seeded-defects sample: overlay on -> exit 1
    with the seeded defects visible; overlay off -> cppcheck FINDINGS
    only; plus the failure modes."""

    @classmethod
    def setUpClass(cls):
        if not tools_on_path(SAMPLE_TOOLS):
            raise unittest.SkipTest("sample tools not all on PATH")
        if not san_compilers_on_path():
            raise unittest.SkipTest("sanitizer compilers not on PATH")
        cls.td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.td.cleanup)
        cls._cache = {}
        cls.tree_before = snapshot(SAMPLE_TREE)

    def run_sample(self, key, tree, vav):
        """One engine run per scenario, shared by all assertions."""
        if key in self._cache:
            return self._cache[key]
        base = os.path.join(self.td.name, key)
        out = os.path.join(base, "out")
        work = os.path.join(base, "work")
        r = subprocess.run(
            [ENGINE, "all", "--tree", tree, "--vav", vav,
             "--out", out, "--work", work],
            capture_output=True, text=True, timeout=600)
        self._cache[key] = (r, out)
        return self._cache[key]

    def status_lines(self, out):
        lines = {}
        for ln in read_status(out).splitlines()[1:]:
            parts = ln.split(None, 2)
            if len(parts) >= 2:
                lines[parts[0]] = parts[1]
        return lines

    def test_overlay_on_exit_1(self):
        r, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        self.assertEqual(r.returncode, 1, r.stderr)
        lines = self.status_lines(out)
        self.assertEqual(lines.get("build"), "FINDINGS")
        self.assertEqual(lines.get("cppcheck"), "FINDINGS")
        self.assertEqual(lines.get("tidy"), "FINDINGS")
        self.assertEqual(lines.get("test"), "OK")
        self.assertEqual(lines.get("cov"), "OK")
        self.assertEqual(lines.get("san"), "FAIL")
        self.assertEqual(lines.get("symbols"), "OK")

    def test_overlay_static_defects_visible(self):
        """Every seeded static defect (S01-S10, see
        seeded-defects-sample/DEFECTS.md) is shown by at least one of
        the detectors named for it. Which of them fires depends on the
        tool versions found, so each row lists alternatives."""
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "cppcheck-summary.txt"),
                  encoding="utf-8") as fh:
            found = fh.read()
        with open(os.path.join(out, "logs", "tidy-summary.txt"),
                  encoding="utf-8") as fh:
            found += fh.read()
        detectors = {
            "S01": ("zerodiv", "clang-analyzer-core.DivideZero"),
            "S02": ("arrayIndexOutOfBounds ",
                    "clang-analyzer-security.ArrayBound"),
            "S03": ("doubleFree", "clang-analyzer-unix.Malloc"),
            "S04": ("nullPointer", "clang-analyzer-core.NullDereference"),
            "S05": ("memleak", "clang-analyzer-unix.Malloc"),
            "S06": ("unusedFunction",),
            "S07": ("bugprone-use-after-move", "accessMoved"),
            "S08": ("bufferAccessOutOfBounds",
                    "DeprecatedOrUnsafeBufferHandling"),
            "S09": ("arrayIndexOutOfBoundsCond",),
            "S10": ("modernize-use-nullptr",),
        }
        for defect, needles in detectors.items():
            self.assertTrue(any(n in found for n in needles),
                            "%s: none of %s reported" % (defect, needles))

    def test_overlay_warnings_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "build-warnings.txt"),
                  encoding="utf-8") as fh:
            warnings = fh.read()
        self.assertIn("unused", warnings)
        self.assertIn("signedness", warnings)
        self.assertIn("fall through", warnings)

    def test_overlay_san_reports_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "logs", "san-summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        for needle in ("heap-use-after-free", "detected memory leaks",
                       "shift exponent", "signed integer overflow",
                       "defects.c"):
            self.assertIn(needle, summary)
        # the OOB read is reported either as ASan heap-buffer-overflow
        # or, when UBSan's object-size check fires first, as an
        # 'insufficient space' runtime error - both are sanitizer hits
        self.assertTrue(
            "heap-buffer-overflow" in summary
            or "insufficient space" in summary, summary)
        # no absolute paths or addresses leak into the summary
        self.assertNotIn(self.td.name, summary)
        self.assertNotIn("0x", summary.replace("0xADDR", ""))

    def test_overlay_coverage_gaps_visible(self):
        _, out = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        with open(os.path.join(out, "coverage", "summary.txt"),
                  encoding="utf-8") as fh:
            summary = fh.read()
        self.assertIn("def_cov_never_called", summary)
        self.assertIn("defects.c", summary)
        with open(os.path.join(out, "logs", "test-summary.txt"),
                  encoding="utf-8") as fh:
            self.assertIn("tests 8, failures 0", fh.read())

    def test_overlay_tree_unchanged(self):
        # the snapshot in setUpClass predates every sample run
        self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        self.assertEqual(snapshot(SAMPLE_TREE), self.tree_before)

    def test_space_in_tree_path_summaries_identical(self):
        """A tree path containing spaces yields the same summaries as
        the space-free run - sanitizer frame locations stay
        tree-relative."""
        tree = os.path.join(self.td.name, "dir with space", "tree")
        os.makedirs(os.path.dirname(tree))
        shutil.copytree(SAMPLE_TREE, tree)
        r, out = self.run_sample("space", tree, SAMPLE_VAV)
        self.assertEqual(r.returncode, 1, r.stderr)
        _, out0 = self.run_sample("overlay", SAMPLE_TREE, SAMPLE_VAV)
        for rel in ("status.txt", "logs/build-warnings.txt",
                    "logs/test-summary.txt", "coverage/summary.txt",
                    "logs/san-summary.txt", "logs/probe-summary.txt",
                    "logs/cppcheck-summary.txt",
                    "logs/tidy-summary.txt",
                    "logs/symbols-summary.txt",
                    "sast/cppcheck-files.txt", "sast/tidy-files.txt"):
            with open(os.path.join(out, rel), encoding="utf-8") as fh:
                new = fh.read()
            with open(os.path.join(out0, rel), encoding="utf-8") as fh:
                old = fh.read()
            self.assertEqual(new, old, rel)

    def test_overlay_off_clean(self):
        """Overlay off: cppcheck reads every translation unit of the
        build, so the library API's callers in tests/ and app/ are
        seen and the tree is finding-free - every step OK, exit 0."""
        vav = os.path.join(self.td.name, "vav-off")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include"]))
        r, out = self.run_sample("off", SAMPLE_TREE, vav)
        self.assertEqual(r.returncode, 0, r.stderr + read_status(out))
        for verdict in self.status_lines(out).values():
            self.assertEqual(verdict, "OK")

    def test_build_failure_errors_later_steps(self):
        tree = os.path.join(self.td.name, "tree-broken")
        shutil.copytree(SAMPLE_TREE, tree)
        locker = os.path.join(tree, "src", "locker.c")
        with open(locker, "a", encoding="utf-8") as fh:
            fh.write("\nthis is not valid c\n")
        vav = os.path.join(self.td.name, "vav-broken")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include"]))
        r, out = self.run_sample("broken", tree, vav)
        self.assertEqual(r.returncode, 2, r.stderr)
        lines = self.status_lines(out)
        self.assertEqual(lines.get("build"), "ERROR")
        for step in ("test", "cov", "san"):
            self.assertNotEqual(lines.get(step), "OK", step)

    def test_failing_test_fails_step(self):
        tree = os.path.join(self.td.name, "tree-failtest")
        shutil.copytree(SAMPLE_TREE, tree)
        test_c = os.path.join(tree, "tests", "test_locker.c")
        with open(test_c, encoding="utf-8") as fh:
            content = fh.read()
        with open(test_c, "w", encoding="utf-8") as fh:
            fh.write(content.replace("    return 0;",
                                     "    CHECK(0);\n    return 0;", 1))
        vav = os.path.join(self.td.name, "vav-failtest")
        os.makedirs(vav)
        write_file(os.path.join(vav, "project.toml"),
                   sample_vav_text(["src", "include", "defects"],
                                   ["-DLOCKER_DEFECTS=ON"]))
        # a failing test is a failed run, not a missing one: 'all'
        # exits 1, test and cov both FAIL (coverage is still measured),
        # and no step reports ERROR
        r, out = self.run_sample("failtest", tree, vav)
        self.assertEqual(r.returncode, 1, r.stderr + read_status(out))
        lines = self.status_lines(out)
        self.assertEqual(lines.get("test"), "FAIL")
        self.assertEqual(lines.get("cov"), "FAIL")
        for verdict in lines.values():
            self.assertNotEqual(verdict, "ERROR")


class CompileTusTest(unittest.TestCase):
    """tools/compile_tus.py: the C/C++ translation units of a tree
    from compile_commands.json, tree-relative, sorted, deduplicated."""

    TOOL = os.path.join(ROOT, "tools", "compile_tus.py")

    def run_tool(self, cc, tree, *prefixes):
        return subprocess.run(
            ["python3", self.TOOL, cc, tree, *prefixes],
            capture_output=True, text=True, timeout=30)

    def write_cc(self, td, entries):
        path = os.path.join(td, "compile_commands.json")
        write_file(path, json.dumps(entries))
        return path

    def entry(self, directory, src, args):
        return {"directory": directory, "file": src,
                "arguments": args}

    def test_lists_only_tree_cpp_sources(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(os.path.join(tree, "src", "sub"))
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "src", "b.cpp"),
                           ["c++", "-c", "b.cpp"]),
                self.entry(tree, os.path.join(tree, "src", "a.c"),
                           ["cc", "-c", "a.c"]),
                self.entry(tree, os.path.join(tree, "src", "sub",
                                              "deep.c"),
                           ["cc", "-c", "deep.c"]),
                # non-C/C++ and outside-tree entries are skipped
                self.entry(tree, os.path.join(tree, "src", "tramp.S"),
                           ["cc", "-c", "tramp.S"]),
                self.entry("/usr", "/usr/x/lib.c", ["cc", "-c", "lib.c"]),
            ])
            r = self.run_tool(cc, tree)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.split(),
                ["src/a.c", "src/b.cpp", "src/sub/deep.c"])

    def test_dir_prefixes_filter(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(os.path.join(tree, "src"))
            os.makedirs(os.path.join(tree, "other"))
            cc = self.write_cc(td, [
                self.entry(tree, os.path.join(tree, "src", "a.c"),
                           ["cc", "-c", "a.c"]),
                self.entry(tree, os.path.join(tree, "other", "b.c"),
                           ["cc", "-c", "b.c"]),
            ])
            r = self.run_tool(cc, tree, "src")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.split(), ["src/a.c"])

    def test_unreadable_is_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            r = self.run_tool(os.path.join(td, "none.json"), tree)
            self.assertEqual(r.returncode, 1)
            self.assertIn("cannot read none.json", r.stderr)
            self.assertNotIn(td, r.stderr)


class CppcheckSummaryTest(unittest.TestCase):
    """tools/cppcheck_summary.py: scope split, per-id grouping and the
    incomplete-analysis ids the step turns into an ERROR."""

    TOOL = os.path.join(ROOT, "tools", "cppcheck_summary.py")

    XML = """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="zerodiv" severity="error" msg="division by zero">
<location file="{tree}/src/a.c" line="5"/>
</error>
<error id="syntaxError" severity="error" msg="syntax error">
<location file="{tree}/src/bad.c" line="3"/>
</error>
<error id="noValidConfiguration" severity="error" msg="no config">
<location file="{tree}/src/bad.c" line="1"/>
</error>
<error id="unusedFunction" severity="style" msg="unused">
<location file="{tree}/src/ok.c" line="9"/>
</error>
<error id="nullPointer" severity="error" msg="null deref">
<location file="/elsewhere/x.c" line="4"/>
</error>
<error id="checkersReport" severity="information"
 msg="Active checkers: 5/975"/>
</results>
"""

    def run_tool(self, xml, tree, files, *prefixes, verdict=False):
        args = ["python3", self.TOOL]
        if verdict:
            args.append("--verdict")
        args += [xml, tree, files, *prefixes]
        return subprocess.run(args, capture_output=True, text=True,
                              timeout=30)

    def test_scope_split_and_incomplete_ids(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            scope = os.path.join(tree, "src")
            xml = os.path.join(td, "r.xml")
            write_file(xml, self.XML.format(tree=tree))
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\nsrc/bad.c\n")
            r = self.run_tool(xml, tree, files, scope + "/")
            self.assertEqual(r.returncode, 0, r.stderr)
            out = r.stdout
            self.assertIn("files analysed: 2", out)
            self.assertIn("findings in scope: 2, outside scope: 1",
                          out)
            # the in-scope analysis gaps the step turns into ERROR
            self.assertIn(
                "incomplete analysis: noValidConfiguration syntaxError",
                out)
            self.assertIn("incomplete analysis outside scope: none",
                          out)
            self.assertIn("zerodiv (error): 1", out)
            self.assertIn("src/bad.c:3:0 syntaxError", out)
            self.assertIn("src/ok.c:9:0 style unusedFunction", out)
            # --verdict: findings count + comma-separated in-scope
            # incomplete ids, sorted
            r = self.run_tool(xml, tree, files, scope + "/",
                              verdict=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(
                r.stdout.strip(),
                "2 noValidConfiguration,syntaxError")

    def test_incomplete_outside_scope_listed_not_error(self):
        """An incomplete-analysis id on a file outside the analyse
        scope is listed under its own heading and stays out of the
        --verdict error input."""
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="syntaxError" severity="error" msg="syntax error">
<location file="%s/tests/x.c" line="7"/>
</error>
<error id="zerodiv" severity="error" msg="division by zero">
<location file="%s/src/a.c" line="2"/>
</error>
</results>
""" % (tree, tree))
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\ntests/x.c\n")
            scope = os.path.join(tree, "src") + "/"
            r = self.run_tool(xml, tree, files, scope)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("incomplete analysis: none", r.stdout)
            self.assertIn(
                "incomplete analysis outside scope: syntaxError",
                r.stdout)
            self.assertIn("tests/x.c:7:0 syntaxError", r.stdout)
            # analysis gaps are not findings: only the zerodiv counts
            self.assertIn("findings in scope: 1, outside scope: 0",
                          r.stdout)
            r = self.run_tool(xml, tree, files, scope, verdict=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), "1 -")

    def test_no_gaps_says_none(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, """<?xml version="1.0"?>
<results version="2" cppcheck="2.19.0">
<error id="zerodiv" severity="error" msg="division by zero">
<location file="%s/src/a.c" line="2"/>
</error>
</results>
""" % tree)
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\n")
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("incomplete analysis: none", r.stdout)
            self.assertIn("incomplete analysis outside scope: none",
                          r.stdout)
            self.assertIn("findings in scope: 1, outside scope: 0",
                          r.stdout)
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/",
                              verdict=True)
            self.assertEqual(r.stdout.strip(), "1 -")

    def test_unreadable_xml_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            tree = os.path.join(td, "tree")
            os.makedirs(tree)
            xml = os.path.join(td, "r.xml")
            write_file(xml, "not xml at all")
            files = os.path.join(td, "files.txt")
            write_file(files, "src/a.c\n")
            r = self.run_tool(xml, tree, files,
                              os.path.join(tree, "src") + "/")
            self.assertEqual(r.returncode, 1)
            self.assertIn("cannot read r.xml", r.stderr)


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
