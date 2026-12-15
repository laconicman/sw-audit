"""Shared helpers for the sw-audit CLI tests: path constants,
filesystem and subprocess helpers, and the EngineTestCase base.
Not a test module - unittest discovery ignores it.
"""

import hashlib
import os
import shutil
import subprocess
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


def gen_header_tree(td, sub="tree"):
    """A C++ tree whose only tidy diagnostic sits under --work: the
    project .clang-tidy runs modernize-use-nullptr, file(WRITE) puts
    a generated header with a NULL return into the build dir and
    src/main.cpp includes it. The audit pass's header filter keeps
    the generated header to the analyse dirs, so the project pass
    alone reports it."""
    tree = os.path.join(td, sub)
    os.makedirs(tree, exist_ok=True)
    os.makedirs(os.path.join(tree, "src"), exist_ok=True)
    write_file(os.path.join(tree, ".clang-tidy"),
               "Checks: 'modernize-use-nullptr'\n"
               "HeaderFilterRegex: '.*'\n")
    write_file(os.path.join(tree, "CMakeLists.txt"),
               "cmake_minimum_required(VERSION 3.16)\n"
               "project(genhdr CXX)\n"
               "enable_testing()\n"
               "file(WRITE ${CMAKE_BINARY_DIR}/gen.h\n"
               "  [==[\n"
               "#pragma once\n"
               "#include <cstddef>\n"
               "inline int *gen_value() { return NULL; }\n"
               "]==])\n"
               "add_executable(hello src/main.cpp)\n"
               "target_include_directories(hello PRIVATE "
               "${CMAKE_BINARY_DIR})\n"
               "add_test(NAME hello COMMAND hello)\n")
    write_file(os.path.join(tree, "src", "main.cpp"),
               '#include "gen.h"\n'
               "int main() { (void)gen_value(); return 0; }\n")
    return tree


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
    a TU the report carries a noValidConfiguration error on it; when
    $SHIM_FINDING_PATH names one it carries two ordinary
    unreadVariable warnings on line 3, columns 5 and 9."""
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
fnd = os.environ.get("SHIM_FINDING_PATH", "")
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
        if f == fnd:
            for col in (5, 9):
                fh.write('<error id="unreadVariable" severity="warning"'
                         ' msg="unused variable">\\n'
                         '<location file="%s" line="3" column="%d"/>'
                         '\\n</error>\\n' % (f, col))
    fh.write("</results>\\n")
PY
""")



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


# the step order of status.txt and the files a reference is made of;
# test_helper_lists_match_common_sh in tests/test_reference.py keeps
# them equal to STATUS_STEPS and REFERENCE_FILES in lib/common.sh
STATUS_STEP_NAMES = ["versions", "probe", "build", "cppcheck", "tidy",
                     "test", "cov", "san", "fuzz", "symbols", "scope",
                     "criteria", "accepted", "provenance"]
REFERENCE_FILES = ["status.txt", "logs/probe-summary.txt",
                   "logs/build-warnings.txt",
                   "logs/cppcheck-summary.txt",
                   "logs/tidy-summary.txt", "logs/test-summary.txt",
                   "coverage/summary.txt", "logs/san-summary.txt",
                   "logs/fuzz-summary.txt", "logs/symbols-summary.txt",
                   "logs/scope-summary.txt", "logs/criteria-summary.txt",
                   "logs/accepted-summary.txt"]


def make_run_out(td, sub="out"):
    """Fabricate a complete finished --out: an all-OK status.txt, a
    versions.txt, inputs, provenance.txt and run-id in the real
    formats, and every reference summary file with a couple of
    lines."""
    out = os.path.join(td, sub)
    os.makedirs(os.path.join(out, "logs"))
    os.makedirs(os.path.join(out, "coverage"))
    write_file(os.path.join(out, "sealed"), "")
    write_file(os.path.join(out, "status.txt"),
               "OK\n" + "".join("%-10s OK \n" % s
                               for s in STATUS_STEP_NAMES))
    write_file(os.path.join(out, "logs", "versions.txt"), """\
2026-01-01T00:00:00Z
Linux 6.8.0-45-generic x86_64
PRETTY_NAME="Ubuntu 26.04.1 LTS"
VERSION_ID="26.04"
gcc\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0
g++\t/usr/bin/g++\tg++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0
gcov\t/usr/bin/gcov\tgcov (Ubuntu 15.2.0-16ubuntu1) 15.2.0
cmake\t/usr/bin/cmake\tcmake version 4.2.3
ctest\t/usr/bin/ctest\tctest version 4.2.3
make\t/usr/bin/make\tGNU Make 4.4.1
python3\t/usr/bin/python3\tPython 3.14.4
nm\t/usr/bin/nm\tGNU nm (GNU Binutils for Ubuntu) 2.46
readelf\t/usr/bin/readelf\tGNU readelf (GNU Binutils for Ubuntu) 2.46
cppcheck\t/usr/bin/cppcheck\tCppcheck 2.19.0
gcovr\t/usr/bin/gcovr\tgcovr 7.2
clang-tidy\t/usr/bin/clang-tidy\tUbuntu LLVM version 21.1.8
SAN_CC\t/usr/bin/gcc\tgcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0
SAN_CXX\t/usr/bin/g++\tg++ (Ubuntu 15.2.0-16ubuntu1) 15.2.0
project description:
  name = minimal
  analyse = ["src"]
verifier policy:
  unanalysed = []
  uncovered = []
  untested = []
  criteria.coverage.lines = not set
  criteria.coverage.branches = not set
  criteria.coverage.functions = not set
  criteria.fuzz.no_new_path_seconds = not set
  criteria.fuzz.stability = not set
  criteria.fuzz.growth = not set
  criteria.fuzz.growth_waived_at_lines = not set
  criteria.fuzz.required = []
  criteria.fuzz.excluded = []
  criteria.coverage.grounds = not set
  criteria.fuzz.grounds = not set
accepted findings:
  no accepted list
environment:
  JOBS=4
  SAN_CC=gcc
  SAN_CXX=g++
  SAN_LEAKS=1
  SAN_TIMEOUT=60
  SAN_FLAGS=-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
  COV_FLAGS=-O0 -g --coverage -fprofile-update=atomic
  TEST_TIMEOUT=60
  CLANG_TIDY=clang-tidy-21
  CC=
  CXX=
  CFLAGS=
  CXXFLAGS=
  CPPFLAGS=
  LDFLAGS=
  CPATH=
  C_INCLUDE_PATH=
  CPLUS_INCLUDE_PATH=
  LIBRARY_PATH=
""")
    write_file(os.path.join(out, "inputs"),
               "tree sha256 %s\nvav sha256 %s\n"
               % ("a" * 64, "b" * 64))
    write_file(os.path.join(out, "run-id"),
               "minimal-20260101T000000Z\n")
    write_file(os.path.join(out, "provenance.txt"), """\
run id minimal-20260101T000000Z
engine git %s
tree sha256 %s
vav sha256 %s
""" % ("c" * 40, "a" * 64, "b" * 64))
    summaries = {
        "logs/probe-summary.txt": "probe summary\nall detectors fired\n",
        "logs/build-warnings.txt": "build warnings\nnone\n",
        "logs/cppcheck-summary.txt":
            "cppcheck summary\nfindings in scope: 0\n",
        "logs/tidy-summary.txt": "tidy summary\n0 diagnostics\n",
        "logs/test-summary.txt": "test summary\ntests 1, failures 0\n",
        "coverage/summary.txt": "coverage summary\nline coverage 100%%\n",
        "logs/san-summary.txt": "san summary\nclean\n",
        "logs/fuzz-summary.txt":
            "fuzz summary\nno fuzz targets declared\n",
        "logs/symbols-summary.txt": "symbols summary\n9 executables\n",
        "logs/scope-summary.txt": "scope summary\ntree files: 1\n",
        "logs/criteria-summary.txt":
            "criteria summary\nno criterion set\n",
        "logs/accepted-summary.txt":
            "accepted summary\naccepted list: absent\n",
    }
    for rel, text in summaries.items():
        write_file(os.path.join(out, rel), text)
    return out


class EngineTestCase(unittest.TestCase):
    """Base for the CLI tests: engine invocation and the
    fixture arguments every step test shares."""

    def run_engine(self, *args, env=None, cwd=None, engine=None):
        return subprocess.run([engine or ENGINE, *args], env=env,
                              cwd=cwd, capture_output=True, text=True,
                              timeout=300)

    def fixture_args(self, out, work):
        return io_args(FIXTURE_TREE, FIXTURE_VAV, out, work)
