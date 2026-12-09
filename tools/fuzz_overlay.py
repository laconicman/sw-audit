#!/usr/bin/env python3
"""CMake overlay for the fuzz replay build.

Usage: fuzz_overlay.py <project.toml> <out-dir>

Writes <out-dir>/CMakeLists.txt: the tree under verification as a
subdirectory plus one swa-fuzz-<target> executable per [[fuzz]] entry
of project.toml, each linking the entry's CMake library target. The
three locations arrive as CMake cache variables at configure time
(-DSWA_TREE=, -DSWA_VAV=, -DSWA_DRIVER=); only validated tokens -
target names, vav-relative harness paths, the link target - are
written into the file, so no absolute path is ever generated. The
tree itself is never modified; the build is out of source under
--work.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import project_config  # noqa: E402

HEADER = """cmake_minimum_required(VERSION 3.16)
project(sw-audit-fuzz LANGUAGES C CXX)
add_subdirectory("${SWA_TREE}" tree EXCLUDE_FROM_ALL)
"""


def render(cfg):
    """The overlay CMakeLists.txt text for a loaded project config."""
    out = [HEADER]
    for e in cfg["fuzz"]:
        exe = f"swa-fuzz-{e['target']}"
        srcs = " ".join(f'"${{SWA_VAV}}/{h}"' for h in e["harness"])
        out.append(f"add_executable({exe} {srcs} \"${{SWA_DRIVER}}\")\n")
        out.append(f"target_link_libraries({exe} PRIVATE {e['link']})\n")
    return "".join(out)


def main(argv):
    ap = argparse.ArgumentParser(
        prog="fuzz_overlay.py",
        description="write the fuzz replay CMake overlay")
    ap.add_argument("project", help="project.toml file")
    ap.add_argument("out", help="directory for CMakeLists.txt")
    args = ap.parse_args(argv)

    try:
        cfg = project_config.load(args.project)
    except project_config.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "CMakeLists.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write(render(cfg))
    except OSError as exc:
        print(f"fuzz_overlay.py: cannot write {args.out}: {exc}",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
