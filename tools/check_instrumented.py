#!/usr/bin/env python3
"""Verify that every translation unit of the tree was compiled with the
instrumentation flags a step requires.

Usage: check_instrumented.py <compile_commands.json> <tree> <marker>...

Markers are command-line tokens the compile command must carry, e.g.
--coverage or -fsanitize=address. For -fsanitize=<name> markers the
check looks inside the comma-separated sanitizer list of a
-fsanitize=... token, so '-fsanitize=address,undefined' satisfies both
-fsanitize=address and -fsanitize=undefined. Entries whose file lies
outside <tree> are ignored. Exit 0 when every tree translation unit is
instrumented; exit 1 with a one-line reason on stderr otherwise.
"""

import json
import os
import shlex
import sys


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


def _carries(tokens, marker):
    if marker.startswith("-fsanitize="):
        want = marker.split("=", 1)[1]
        for tok in tokens:
            if tok.startswith("-fsanitize="):
                if want in tok.split("=", 1)[1].split(","):
                    return True
        return False
    return marker in tokens


def _under_tree(path, tree):
    return path == tree or path.startswith(tree + os.sep)


def main(argv):
    if len(argv) < 3:
        print("usage: check_instrumented.py <compile_commands.json> "
              "<tree> <marker>...", file=sys.stderr)
        return 2
    cc_path, tree, markers = argv[0], argv[1], argv[2:]
    try:
        with open(cc_path, encoding="utf-8") as fh:
            entries = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"cannot read {cc_path}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(entries, list):
        print(f"{cc_path}: not a compile_commands.json list",
              file=sys.stderr)
        return 1
    tree_real = os.path.realpath(tree)
    total = bad = 0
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
        total += 1
        tokens = _tokens(entry)
        if not all(_carries(tokens, m) for m in markers):
            bad += 1
            missing.append(os.path.relpath(real, tree_real))
    if total == 0:
        print("no translation units of the tree in "
              f"{os.path.basename(cc_path)}", file=sys.stderr)
        return 1
    if bad:
        print(f"not instrumented: {bad} of {total} translation units",
              file=sys.stderr)
        for name in missing:
            print(f"  {name}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
