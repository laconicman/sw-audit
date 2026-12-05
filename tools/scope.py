#!/usr/bin/env python3
"""Scope-completeness check for sw-audit.

Usage: scope.py --tree DIR --out DIR --work DIR
               --analyse DIR [--analyse DIR ...]
               [--unanalysed PATH]... [--uncovered PATH]...
               [--untested PATH]... [--exe PATH]...

Compares the C/C++ files the tree holds with what the release build's
tools actually saw, bounded by the verifier policy's three lists:

- unanalysed: tree files outside every analyse directory, or not read
  by the analyser - the translation units of
  <out>/sast/cppcheck-files.txt plus every tree file named as a
  prerequisite in the compiler dependency file (*.o.d) of such a
  unit;
- uncovered: tree files with a source suffix (headers excluded)
  absent from the "files" of the gcovr report <out>/coverage/unit.json;
- untested: the ELF executables of the release build (--exe, discovered
  by the step) that are not the command[0] of a CTest test which ran -
  registered in <out>/scope/ctest-tests.json and not skipped-only in
  <out>/tests/unit.xml.

An absent input is never OK: it ends the run as ERROR "cannot check:
<what>". A policy entry tolerates the file equal to it or every file
under it as a directory; there are no globs.

Prints "<VERDICT>\t<detail>" then "<metric>\t<int>" lines - verdicts
OK or ERROR only - and writes logs/scope-summary.txt,
scope/tree-files.txt and scope/read-files.txt. Exit 0 when a verdict
was reached, 2 on bad arguments.
"""

import argparse
import json
import os
import re
import stat
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from compile_tus import C_CPP_EXTS  # noqa: E402
import junit_summary  # noqa: E402

# header suffixes counted as tree files but never as uncovered sources
HEADER_EXTS = {".h", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".inl",
               ".tcc"}


def rel_under(path, root_real, base):
    """-> path relative to root_real, or None when outside it; a
    relative path is first resolved against base. root_real is the
    physically resolved root and the candidate is realpath'd, so a
    --tree or --work reached through a symlinked component still
    matches the paths the compiler and ctest wrote - the same
    physical resolution compile_tus applies."""
    if not os.path.isabs(path):
        path = os.path.join(base, path)
    real = os.path.realpath(path)
    prefix = root_real + os.sep
    if real.startswith(prefix):
        return real[len(prefix):]
    return None


def tree_files(tree):
    """Sorted tree-relative paths of every regular C/C++ source or
    header file under tree; .git is pruned, directory symlinks are
    not followed (os.walk's default) and file symlinks are not tree
    files - every compared path is physical, so an alias is never
    inventoried next to its target."""
    out = []
    for dirpath, dirnames, filenames in os.walk(tree):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fn in filenames:
            ext = os.path.splitext(fn)[1]
            if ext not in C_CPP_EXTS and ext not in HEADER_EXTS:
                continue
            path = os.path.join(dirpath, fn)
            if stat.S_ISREG(os.lstat(path).st_mode):
                out.append(os.path.relpath(path, tree))
    return sorted(out)


def depfiles(build):
    """Sorted paths of the *.o.d compiler dependency files under the
    release build dir (link.d does not match the suffix)."""
    out = []
    for dirpath, dirnames, filenames in os.walk(build):
        dirnames.sort()
        for fn in filenames:
            if fn.endswith(".o.d"):
                out.append(os.path.join(dirpath, fn))
    return sorted(out)


def parse_depfile(path):
    """-> the prerequisite list of a Make-syntax dependency file, or
    None when unreadable. Backslash-newline continuations are joined
    first; prerequisites are whitespace-separated with '\\ ' an
    escaped space, and the first prerequisite is the source."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
    except OSError:
        return None
    text = raw.replace("\\\n", " ")
    prereqs = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        deps = line.split(":", 1)[1]
        for tok in re.split(r"(?<!\\)\s+", deps.strip()):
            if tok:
                prereqs.append(re.sub(r"\\(.)", r"\1", tok))
    return prereqs


def read_files(tree, build, tus):
    """-> (read set, first TU without a depfile or None, depfile
    count). The read set is the cppcheck translation units plus every
    tree file named as a prerequisite of the depfile of such a unit;
    depfiles of other units (generated sources, assembly) do not
    count."""
    deps = depfiles(build)
    if not deps:
        return set(), None, 0
    tree_real = os.path.realpath(tree)
    tu_set = set(tus)
    matched = set()
    read = set(tus)
    for path in deps:
        prereqs = parse_depfile(path)
        if not prereqs:
            continue
        first = rel_under(prereqs[0], tree_real, build)
        if first not in tu_set:
            continue
        matched.add(first)
        for pre in prereqs:
            rel = rel_under(pre, tree_real, build)
            if rel:
                read.add(rel)
    missing = sorted(tu_set - matched)
    return read, (missing[0] if missing else None), len(deps)


def load_json(path):
    """-> parsed JSON or raises (OSError, ValueError)."""
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def coverage_files(path, tree):
    """-> the set of tree-relative file paths of <out>/coverage/
    unit.json; gcovr --root already roots them at the tree, './' and
    absolute spellings are normalised anyway."""
    data = load_json(path)
    files = data.get("files")
    if not isinstance(files, list):
        raise ValueError("no files list")
    tree_real = os.path.realpath(tree)
    out = set()
    for entry in files:
        if not isinstance(entry, dict):
            continue
        name = entry.get("file")
        if not isinstance(name, str):
            continue
        if os.path.isabs(name):
            rel = rel_under(name, tree_real, tree)
        else:
            rel = os.path.normpath(name)
            if rel.startswith(".." + os.sep) or rel == "..":
                rel = None
        if rel:
            out.add(rel)
    return out


def test_outcomes(path):
    """-> {name: [verdict, ...]} - every JUnit case of unit.xml by
    its bare name."""
    _tests, _failures, _errors, _skipped, rows = \
        junit_summary.summarize(path)
    out = {}
    for name, verdict in rows:
        out.setdefault(name, []).append(verdict)
    return out


def tested_executables(path, build, outcomes):
    """-> build-relative paths of the command[0] of every CTest test
    that ran. outcomes is test_outcomes() of unit.xml. A name is
    credited only when it is registered exactly once in the listing
    and every JUnit case of that name ran: the report joins cases by
    bare name, so a duplicate registration or a skipped namesake
    credits nothing and its executables stay untested. command[0] is
    resolved against the test's WORKING_DIRECTORY (the build dir
    when absent); a command that is not a build-relative path - a
    wrapper script, a system tool - simply matches no executable."""
    data = load_json(path)
    tests = data.get("tests")
    if not isinstance(tests, list):
        raise ValueError("no tests list")
    counts = {}
    for test in tests:
        if isinstance(test, dict) \
                and isinstance(test.get("name"), str):
            n = test["name"]
            counts[n] = counts.get(n, 0) + 1
    build_real = os.path.realpath(build)
    out = set()
    for test in tests:
        if not isinstance(test, dict):
            continue
        name = test.get("name")
        verdicts = outcomes.get(name)
        if not isinstance(name, str) or counts.get(name) != 1 \
                or not verdicts \
                or any(v == "skipped" for v in verdicts):
            continue
        cmd = test.get("command")
        if not isinstance(cmd, list) or not cmd \
                or not isinstance(cmd[0], str):
            continue
        wd = build
        for prop in test.get("properties") or []:
            if isinstance(prop, dict) \
                    and prop.get("name") == "WORKING_DIRECTORY" \
                    and isinstance(prop.get("value"), str):
                wd = prop["value"]
        rel = rel_under(cmd[0], build_real, wd)
        if rel:
            out.add(rel)
    return out


def under_any(rel, entries):
    """-> first entry equal to rel or a directory holding it, else
    None. No substring or glob matching: 'tes' never tolerates
    'tests/x.c'."""
    for entry in entries:
        if rel == entry or rel.startswith(entry + "/"):
            return entry
    return None


def split_beyond(paths, policy):
    """-> (beyond, tolerated): beyond is the sorted list of paths no
    policy entry tolerates; tolerated is (path, entry) pairs sorted by
    path, the entry being the first policy entry that tolerates it."""
    beyond, tolerated = [], []
    for path in sorted(paths):
        entry = under_any(path, policy)
        if entry is None:
            beyond.append(path)
        else:
            tolerated.append((path, entry))
    return beyond, tolerated


def write_lines(path, lines):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("".join(line + "\n" for line in lines))


def summary_text(tree_n, sections):
    """The deterministic summary: the tree file total, then per list
    the count, the beyond-bound entries first and the tolerated ones
    each with the policy entry that tolerates it."""
    out = [f"tree files: {tree_n}", ""]
    for name, total, beyond, tolerated in sections:
        out.append(f"== {name}: {total} found, "
                   f"{len(beyond)} beyond the policy")
        out.append("beyond the policy:")
        out += [f"  {p}" for p in beyond]
        out.append("tolerated by policy:")
        out += [f"  {p} ({e})" for p, e in tolerated]
        out.append("")
    return "\n".join(out)


def main(argv):
    ap = argparse.ArgumentParser(
        prog="scope.py",
        description="Scope-completeness check for sw-audit")
    ap.add_argument("--tree", required=True, help="tree under review")
    ap.add_argument("--out", required=True,
                    help="run output holding the steps' evidence")
    ap.add_argument("--work", required=True,
                    help="work dir holding build/release")
    ap.add_argument("--analyse", action="append", default=[],
                    help="an analyse directory of project.toml, "
                         "repeatable")
    ap.add_argument("--unanalysed", action="append", default=[],
                    help="policy bound for unanalysed tree files, "
                         "repeatable")
    ap.add_argument("--uncovered", action="append", default=[],
                    help="policy bound for uncovered sources, "
                         "repeatable")
    ap.add_argument("--untested", action="append", default=[],
                    help="policy bound for untested executables, "
                         "repeatable")
    ap.add_argument("--exe", action="append", default=[],
                    help="a release-build executable, build-relative, "
                         "repeatable")
    args = ap.parse_args(argv)

    tree, out, work = args.tree, args.out, args.work
    build = os.path.join(work, "build", "release")

    # the analyser's inputs first: a missing file list or a unit
    # without a depfile means the read set cannot be proven
    cppcheck_list = os.path.join(out, "sast", "cppcheck-files.txt")
    try:
        with open(cppcheck_list, encoding="utf-8") as fh:
            tus = [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        tus = []
    if not tus:
        print("ERROR\tcannot check: cppcheck file list")
        return 0

    # units are matched by physical path: a spelling through a
    # symlinked component names the file its depfile prerequisite
    # does
    tree_real = os.path.realpath(tree)
    tus = sorted({os.path.relpath(
        os.path.realpath(os.path.join(tree, t)), tree_real)
        for t in tus})

    read, missing_tu, ndep = read_files(tree, build, tus)
    if ndep == 0:
        print("ERROR\tcannot check: dependency files")
        return 0
    if missing_tu is not None:
        print(f"ERROR\tno dependency file for {missing_tu}")
        return 0

    files = tree_files(tree)
    scope_dir = os.path.join(out, "scope")
    os.makedirs(scope_dir, exist_ok=True)
    write_lines(os.path.join(scope_dir, "tree-files.txt"), files)
    write_lines(os.path.join(scope_dir, "read-files.txt"),
                sorted(read))

    try:
        covered = coverage_files(
            os.path.join(out, "coverage", "unit.json"), tree)
    except (OSError, ValueError):
        print("ERROR\tcannot check: coverage report")
        return 0
    try:
        outcomes = test_outcomes(
            os.path.join(out, "tests", "unit.xml"))
    except (OSError, ValueError):
        print("ERROR\tcannot check: test report")
        return 0
    try:
        tested = tested_executables(
            os.path.join(scope_dir, "ctest-tests.json"), build,
            outcomes)
    except (OSError, ValueError):
        print("ERROR\tcannot check: ctest listing")
        return 0

    def under_analyse(rel):
        return any(rel == a or rel.startswith(a + "/")
                   for a in args.analyse)

    unanalysed = {f for f in files
                  if not under_analyse(f) or f not in read}
    uncovered = {f for f in files
                 if os.path.splitext(f)[1] in C_CPP_EXTS
                 and f not in covered}
    untested = set(args.exe) - tested

    lists = (
        ("unanalysed", unanalysed, args.unanalysed),
        ("uncovered", uncovered, args.uncovered),
        ("untested", untested, args.untested),
    )
    sections = []
    beyond_counts = {}
    for name, paths, policy in lists:
        beyond, tolerated = split_beyond(paths, policy)
        beyond_counts[name] = len(beyond)
        sections.append((name, len(paths), beyond, tolerated))

    summary = summary_text(len(files), sections)
    os.makedirs(os.path.join(out, "logs"), exist_ok=True)
    with open(os.path.join(out, "logs", "scope-summary.txt"),
              "w", encoding="utf-8") as fh:
        fh.write(summary)

    metrics = [
        ("unanalysed", len(unanalysed)),
        ("unanalysed_beyond", beyond_counts["unanalysed"]),
        ("uncovered", len(uncovered)),
        ("uncovered_beyond", beyond_counts["uncovered"]),
        ("untested", len(untested)),
        ("untested_beyond", beyond_counts["untested"]),
        ("tree_files", len(files)),
    ]
    total_beyond = sum(beyond_counts.values())
    if total_beyond:
        parts = [f"{beyond_counts[n]} {n}"
                 for n, _p, _pol in lists if beyond_counts[n]]
        print("ERROR\tbeyond the policy: " + ", ".join(parts))
    else:
        print("OK\tscope complete")
    for name, value in metrics:
        print(f"{name}\t{value}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
