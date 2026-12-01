#!/usr/bin/env python3
"""Verify that every C/C++ translation unit of the tree was compiled
with the instrumentation flags a step requires.

Usage: check_instrumented.py <compile_commands.json> <tree> <marker>...

Markers are command-line tokens the compile command must carry:
- '--coverage' is satisfied by a '--coverage' token or by both
  '-fprofile-arcs' and '-ftest-coverage' together;
- '-fsanitize=<name>' is satisfied when <name> is in the effective
  sanitizer set of the command: '-fsanitize=' and '-fno-sanitize='
  tokens are evaluated in order (comma lists; '-fno-sanitize=all'
  clears the set; '-fsanitize=all' enables nothing);
- any other marker must appear as a literal token.

Entries whose file lies outside <tree> are ignored, as are entries
whose source is not C or C++ (.S, .s, .asm, ... are assembled, not
instrumented). On success one line goes to stdout, e.g.
'instrumented: 4 translation units, skipped: 1 non-C/C++'. Exit 0 when
every tree C/C++ translation unit is instrumented; exit 1 with a
one-line reason on stderr otherwise.
"""

import json
import os
import shlex
import sys

# Source suffixes CMake compiles as C or C++ (its C and CXX source file
# extension lists, without the Objective-C ones). Anything else in the
# compile database - assembly, for one - is counted as skipped.
C_CPP_EXTS = {".c", ".C", ".c++", ".cc", ".cp", ".cpp", ".cxx", ".CPP",
              ".ixx", ".cppm", ".ccm", ".cxxm", ".c++m"}


def _tokens(entry):
    args = entry.get("arguments")
    if isinstance(args, list):
        return [str(a) for a in args]
    cmd = entry.get("command")
    if isinstance(cmd, str):
        try:
            return shlex.split(cmd)
        except ValueError:
            return cmd.split()
    return []


def _sanitizer_set(tokens):
    """Effective sanitizer names: -fsanitize=/-fno-sanitize= tokens in
    order; '-fno-sanitize=all' clears, '-fsanitize=all' adds nothing."""
    enabled = set()
    for tok in tokens:
        if tok.startswith("-fsanitize="):
            for name in tok.split("=", 1)[1].split(","):
                name = name.strip()
                if name and name != "all":
                    enabled.add(name)
        elif tok.startswith("-fno-sanitize="):
            names = [n.strip()
                     for n in tok.split("=", 1)[1].split(",")]
            if "all" in names:
                enabled.clear()
            for name in names:
                enabled.discard(name)
    return enabled


def _carries(tokens, marker, sanitizers):
    if marker == "--coverage":
        return ("--coverage" in tokens
                or ("-fprofile-arcs" in tokens
                    and "-ftest-coverage" in tokens))
    if marker.startswith("-fsanitize="):
        return marker.split("=", 1)[1] in sanitizers
    return marker in tokens


def _under_tree(path, tree):
    return path == tree or path.startswith(tree + os.sep)


def main(argv):
    if len(argv) < 3:
        print("usage: check_instrumented.py <compile_commands.json> "
              "<tree> <marker>...", file=sys.stderr)
        return 2
    cc_path, tree, markers = argv[0], argv[1], argv[2:]
    name = os.path.basename(cc_path)
    try:
        with open(cc_path, encoding="utf-8") as fh:
            entries = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"cannot read {name}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(entries, list):
        print(f"{name}: not a compile_commands.json list",
              file=sys.stderr)
        return 1
    tree_real = os.path.realpath(tree)
    total = bad = skipped = 0
    missing = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        directory = entry.get("directory") or ""
        src = entry.get("file") or ""
        if not src:
            continue
        path = src if os.path.isabs(src) \
            else os.path.join(directory, src)
        real = os.path.realpath(path)
        if not _under_tree(real, tree_real):
            continue
        if os.path.splitext(src)[1] not in C_CPP_EXTS:
            skipped += 1
            continue
        total += 1
        tokens = _tokens(entry)
        sanitizers = _sanitizer_set(tokens)
        if not all(_carries(tokens, m, sanitizers) for m in markers):
            bad += 1
            missing.append(os.path.relpath(real, tree_real))
    note = f", skipped: {skipped} non-C/C++"
    if total == 0:
        print(f"no translation units of the tree in {name}{note}",
              file=sys.stderr)
        return 1
    if bad:
        print(f"not instrumented: {bad} of {total} translation units"
              f"{note}", file=sys.stderr)
        for fname in missing:
            print(f"  {fname}", file=sys.stderr)
        return 1
    print(f"instrumented: {total} translation units{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
