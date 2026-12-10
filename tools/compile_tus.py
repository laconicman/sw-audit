#!/usr/bin/env python3
"""List the C/C++ translation units of a tree from a
compile_commands.json.

Usage: compile_tus.py <compile_commands.json> <tree> [dir-prefix]...

Prints the tree-relative paths of the C/C++ translation units under
<tree> - and under one of the dir-prefixes when any are given -
sorted, one per line, duplicates removed. Entries outside <tree> and
sources that are not C/C++ (assembly, for one) are skipped. Exit 1
with a reason on stderr when the database is missing or unreadable.
"""

import json
import os
import shlex
import sys

# Source suffixes CMake compiles as C or C++ (its C and CXX source file
# extension lists, without the Objective-C ones). Anything else in the
# compile database - assembly, for one - is not a C/C++ unit.
C_CPP_EXTS = {".c", ".C", ".c++", ".cc", ".cp", ".cpp", ".cxx", ".CPP",
              ".ixx", ".cppm", ".ccm", ".cxxm", ".c++m"}


def load_entries(cc_path):
    """The compile_commands.json list; raises OSError/ValueError."""
    with open(cc_path, encoding="utf-8") as fh:
        entries = json.load(fh)
    if not isinstance(entries, list):
        raise ValueError("not a compile_commands.json list")
    return entries


def _source_path(entry):
    """The absolute source path of a compile entry, or None."""
    src = entry.get("file") or ""
    if not src:
        return None
    if os.path.isabs(src):
        return src
    directory = entry.get("directory") or ""
    return os.path.join(directory, src)


def _tokens(entry):
    """The compile command as a token list."""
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


def iter_tree_entries(entries, tree):
    """Yield (index, relpath, is_cpp, tokens) for every compile entry
    whose file lies under <tree>; index is the entry's position in the
    database, is_cpp marks a C/C++ source suffix and tokens is the
    compile command."""
    tree_real = os.path.realpath(tree)
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        path = _source_path(entry)
        if path is None:
            continue
        real = os.path.realpath(path)
        if real != tree_real \
                and not real.startswith(tree_real + os.sep):
            continue
        is_cpp = os.path.splitext(path)[1] in C_CPP_EXTS
        yield idx, os.path.relpath(real, tree_real), is_cpp, \
            _tokens(entry)


def main(argv):
    if len(argv) < 2:
        print("usage: compile_tus.py <compile_commands.json> <tree> "
              "[dir-prefix]...", file=sys.stderr)
        return 2
    cc_path, tree = argv[0], argv[1]
    tree_real = os.path.realpath(tree)
    prefixes = tuple(
        os.path.realpath(os.path.join(tree, p)) for p in argv[2:])
    try:
        entries = load_entries(cc_path)
        seen = set()
        rels = []
        for _idx, rel, is_cpp, _tokens_ in iter_tree_entries(
                entries, tree):
            if not is_cpp or rel in seen:
                continue
            if prefixes:
                real = os.path.join(tree_real, rel)
                if not any(real.startswith(p + os.sep) or real == p
                           for p in prefixes):
                    continue
            seen.add(rel)
            rels.append(rel)
        for rel in sorted(rels):
            print(rel)
    except OSError as exc:
        # strerror, not str(exc): the latter embeds the absolute path
        name = os.path.basename(cc_path)
        print(f"cannot read {name}: {exc.strerror or exc}",
              file=sys.stderr)
        return 1
    except ValueError as exc:
        name = os.path.basename(cc_path)
        print(f"cannot read {name}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
