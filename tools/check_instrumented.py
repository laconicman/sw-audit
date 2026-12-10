#!/usr/bin/env python3
"""Verify that every C/C++ translation unit of the tree was compiled
with the instrumentation flags a step requires.

Usage: check_instrumented.py <compile_commands.json> <tree>
       [--also=DIR]... <marker>...

Markers are command-line tokens the compile command must carry:
- '--coverage' is satisfied by a '--coverage' token or by both
  '-fprofile-arcs' and '-ftest-coverage' together;
- '-fsanitize=<name>' is satisfied when <name> is in the effective
  sanitizer set of the command: '-fsanitize=' and '-fno-sanitize='
  tokens are evaluated in order (comma lists; '-fno-sanitize=all'
  clears the set; '-fsanitize=all' enables nothing);
- any other marker must appear as a literal token.

"C/C++ translation unit of the tree" is defined once, in
tools/compile_tus.py; entries outside <tree> (and the optional
--also=DIR roots, whose translation units are checked the same way)
and non-C/C++ sources (.S, .s, .asm, ...) are skipped. On success one
line goes to stdout,
e.g. 'instrumented: 4 translation units, skipped: 1 non-C/C++'.
Exit 0 when every tree C/C++ translation unit is instrumented; exit 1
with a one-line reason on stderr otherwise.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compile_tus import iter_tree_entries, load_entries  # noqa: E402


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


def main(argv):
    pos = []
    also = []
    for arg in argv:
        if arg.startswith("--also="):
            also.append(arg.split("=", 1)[1])
        else:
            pos.append(arg)
    if len(pos) < 3:
        print("usage: check_instrumented.py <compile_commands.json> "
              "<tree> [--also=DIR]... <marker>...", file=sys.stderr)
        return 2
    cc_path, tree, markers = pos[0], pos[1], pos[2:]
    name = os.path.basename(cc_path)
    try:
        entries = load_entries(cc_path)
        total = bad = skipped = 0
        missing = []
        # every compile-database entry is checked on its own: one
        # source compiled twice with different flags is two entries.
        # Overlapping roots yield the same entry again - deduplicate
        # by entry index, never by path.
        seen = set()
        for root in [tree] + also:
            root_real = os.path.realpath(root)
            for idx, rel, is_cpp, tokens in iter_tree_entries(
                    entries, root):
                if idx in seen:
                    continue
                seen.add(idx)
                if not is_cpp:
                    skipped += 1
                    continue
                total += 1
                sanitizers = _sanitizer_set(tokens)
                if not all(_carries(tokens, m, sanitizers)
                           for m in markers):
                    bad += 1
                    missing.append(rel)
    except OSError as exc:
        # strerror, not str(exc): the latter embeds the absolute path
        print(f"cannot read {name}: {exc.strerror or exc}",
              file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"cannot read {name}: {exc}", file=sys.stderr)
        return 1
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
