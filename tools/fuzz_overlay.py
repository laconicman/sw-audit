#!/usr/bin/env python3
"""CMake overlay for the fuzz replay build.

Usage: fuzz_overlay.py <project.toml> <out-dir> --vav DIR

Writes <out-dir>/CMakeLists.txt: the tree under verification as a
subdirectory plus one swa-fuzz-<target> executable per [[fuzz]] entry
of project.toml, each linking the entry's CMake library target. Every
harness file and the optional AFL dictionary must be a regular,
non-symlink file whose real path lies inside the real --vav; the
first offender is printed vav-relative on
stderr and the tool exits 1. The locations arrive as CMake
cache variables at configure time (-DSWA_TREE=, -DSWA_VAV=,
-DSWA_DRIVER=, -DSWA_BUILD_TREE=); only validated tokens - target
names, vav-relative harness paths, the link target - are written
into the file, so no absolute path is ever generated.
SWA_BUILD_TREE=ON (the corpus coverage build only) drops
EXCLUDE_FROM_ALL so the tree's own targets are built too and code
no harness links still produces coverage notes; the fuzzer and
replay builds leave it unset. The tree itself is never modified;
the build is out of source under --work. On success stdout carries
one 'target<TAB>harness,harness,...' line per [[fuzz]] entry.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import project_config  # noqa: E402

HEADER = """cmake_minimum_required(VERSION 3.16)
project(sw-audit-fuzz LANGUAGES C CXX)
if(SWA_BUILD_TREE)
    add_subdirectory("${SWA_TREE}" tree)
else()
    add_subdirectory("${SWA_TREE}" tree EXCLUDE_FROM_ALL)
endif()
"""


def render(cfg):
    """The overlay CMakeLists.txt text for a loaded project config."""
    out = [HEADER]
    for e in cfg["fuzz"]:
        exe = f"swa-fuzz-{e['target']}"
        srcs = " ".join(f'"${{SWA_VAV}}/{h}"' for h in e["harness"])
        out.append(f"add_executable({exe} {srcs} \"${{SWA_DRIVER}}\")\n")
        # a plain name that is not a target would silently become a
        # linker search for an installed library: refuse it
        out.append(f"if(NOT TARGET {e['link']})\n")
        out.append(f"    message(FATAL_ERROR \"fuzz target {e['target']}: "
                   f"link '{e['link']}' is not a CMake target of the "
                   "tree\")\n")
        out.append("endif()\n")
        out.append(f"target_link_libraries({exe} PRIVATE {e['link']})\n")
        # the campaign build links the fuzzer runtime through this
        # variable; empty for the replay build
        out.append("if(SWA_LINK_OPTIONS)\n")
        out.append(f"    target_link_options({exe} PRIVATE "
                   "${SWA_LINK_OPTIONS})\n")
        out.append("endif()\n")
    return "".join(out)


def bad_harness(cfg, vav, check_dict=False):
    """-> the vav-relative name of the first fuzz file (a harness
    source, or the optional AFL dictionary when check_dict) that is
    not a regular, non-symlink file inside the real --vav, else
    None. The replay build never reads the dictionary, so only the
    campaign asks for it."""
    vav_real = os.path.realpath(vav)
    for e in cfg["fuzz"]:
        names = list(e["harness"])
        if check_dict and e["dict"] is not None:
            names.append(e["dict"])
        for h in names:
            p = os.path.join(vav_real, h)
            if os.path.islink(p) or not os.path.isfile(p) \
                    or not os.path.realpath(p).startswith(
                        vav_real + os.sep):
                return h
    return None


def main(argv):
    ap = argparse.ArgumentParser(
        prog="fuzz_overlay.py",
        description="write the fuzz replay CMake overlay")
    ap.add_argument("project", help="project.toml file")
    ap.add_argument("out", help="directory for CMakeLists.txt")
    ap.add_argument("--vav", required=True,
                    help="vav directory the harness paths live under")
    ap.add_argument("--check-dict", action="store_true",
                    help="also require each declared dictionary to be "
                         "a regular file inside --vav")
    args = ap.parse_args(argv)

    try:
        cfg = project_config.load(args.project)
    except project_config.ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    bad = bad_harness(cfg, args.vav, args.check_dict)
    if bad is not None:
        print(bad, file=sys.stderr)
        return 1
    try:
        os.makedirs(args.out, exist_ok=True)
        with open(os.path.join(args.out, "CMakeLists.txt"), "w",
                  encoding="utf-8") as fh:
            fh.write(render(cfg))
    except OSError as exc:
        print(f"fuzz_overlay.py: cannot write {args.out}: {exc}",
              file=sys.stderr)
        return 2
    for e in cfg["fuzz"]:
        sys.stdout.write(e["target"] + "\t"
                         + ",".join(e["harness"]) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
