#!/usr/bin/env python3
"""Run AFL++ on a list of fuzz targets, at most N at a time.

Usage: fuzz_campaign.py --root DIR --jobs N [--cap SECONDS]
                        [--no-new-path SECONDS] [--afl PATH] --spec FILE

The spec file holds one TSV line per target:
    target<TAB>binary<TAB>corpus-dir<TAB>dict-path-or-empty

For every target the tool copies the regular, non-empty files of
corpus-dir into <root>/<target>/seeds (AFL++ skips zero-length seeds
anyway; a target with none left is reported 'no-seeds'), wipes
<root>/<target>/afl and <root>/<target>/cwd and runs. A symlinked
<root>, target or scratch dir is reported 'work-symlink' instead:
rmtree does not follow links, so the wipe would land in a directory
this run does not own.

    afl-fuzz [-V cap] -m none -i seeds [-x dict] -o afl -- binary

with its working directory set to the fresh <root>/<target>/cwd, so a
harness writing relative paths lands there and not wherever the
caller happened to start sw-audit. The environment additions are
AFL_NO_UI=1, AFL_SKIP_CPUFREQ=1 and
AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1, plus AFL_EXIT_ON_TIME=<seconds>
when --no-new-path SECONDS is given. The fuzzer's stdout and stderr go
to <root>/<target>/afl.log. No shell is involved; the argument vector
is a list.

stdout carries one 'target<TAB>result' line per spec entry, in spec
order: the afl-fuzz exit status, 'no-seeds' when the corpus gave no
usable seed, 'spawn-error' when afl-fuzz could not be started, or
'work-symlink' when a work dir is a symlink.
"""

import argparse
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor


def _fail(msg):
    print(f"fuzz_campaign.py: {msg}", file=sys.stderr)
    return 2


def _seeds(corpus, dest):
    """Copy the regular non-empty files of corpus into dest; -> the
    number copied, or -1 when corpus cannot be listed."""
    try:
        names = os.listdir(corpus)
    except OSError:
        return -1
    os.makedirs(dest, exist_ok=True)
    n = 0
    for name in sorted(names, key=os.fsencode):
        src = os.path.join(corpus, name)
        if os.path.islink(src) or not os.path.isfile(src):
            continue
        if os.path.getsize(src) == 0:
            continue
        shutil.copyfile(src, os.path.join(dest, name))
        n += 1
    return n


def _run_target(afl, root, target, binary, corpus, dict_path, cap,
                exit_on_time):
    """-> the result string of one target."""
    tdir = os.path.join(root, target)
    seeds = os.path.join(tdir, "seeds")
    aflout = os.path.join(tdir, "afl")
    cwd = os.path.join(tdir, "cwd")
    if any(os.path.islink(p)
           for p in (root, tdir, seeds, aflout, cwd)):
        return target, "work-symlink"
    shutil.rmtree(seeds, ignore_errors=True)
    shutil.rmtree(aflout, ignore_errors=True)
    shutil.rmtree(cwd, ignore_errors=True)
    n = _seeds(corpus, seeds)
    if n <= 0:
        return target, "no-seeds"
    os.makedirs(cwd)
    args = [afl, "-m", "none", "-i", seeds, "-o", aflout]
    if cap:
        args += ["-V", str(cap)]
    if dict_path:
        args += ["-x", dict_path]
    args += ["--", binary]
    env = dict(os.environ)
    env.update({
        "AFL_NO_UI": "1",
        "AFL_SKIP_CPUFREQ": "1",
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1",
    })
    if exit_on_time:
        env["AFL_EXIT_ON_TIME"] = str(exit_on_time)
    log_path = os.path.join(tdir, "afl.log")
    try:
        with open(log_path, "wb") as log:
            proc = subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                                  stdout=log, stderr=subprocess.STDOUT,
                                  cwd=cwd)
        return target, str(proc.returncode)
    except OSError:
        return target, "spawn-error"


def _read_spec(path):
    """-> [(target, binary, corpus, dict)] or an error string."""
    rows = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                line = line.rstrip("\n")
                if not line:
                    continue
                parts = line.split("\t")
                if len(parts) != 4:
                    return None, (f"{path}:{lineno}: expected 4 "
                                  "tab-separated fields")
                rows.append(tuple(parts))
    except OSError as exc:
        return None, f"cannot read {path}: {exc}"
    if not rows:
        return None, f"{path}: no targets"
    return rows, None


def main(argv):
    ap = argparse.ArgumentParser(
        prog="fuzz_campaign.py",
        description="run AFL++ on a list of fuzz targets")
    ap.add_argument("--root", required=True,
                    help="per-target work root (<root>/<target>/...)")
    ap.add_argument("--jobs", type=int, required=True)
    ap.add_argument("--cap", type=int, default=0,
                    help="per-target wall-clock cap in seconds "
                         "(0 = none)")
    ap.add_argument("--no-new-path", type=int, default=0,
                    help="AFL_EXIT_ON_TIME in seconds (0 = unset)")
    ap.add_argument("--afl", default="afl-fuzz")
    ap.add_argument("--spec", required=True)
    args = ap.parse_args(argv)
    if args.jobs < 1:
        return _fail("--jobs must be at least 1")

    rows, err = _read_spec(args.spec)
    if err:
        return _fail(err)
    afl = shutil.which(args.afl)
    if afl is None:
        return _fail(f"{args.afl} not found")
    # the workers run with cwd=<root>/<target>/cwd: pin the resolved
    # path so a relative PATH entry cannot dangle
    if not os.path.isabs(afl):
        afl = os.path.join(os.getcwd(), afl)

    results = {}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futs = [
            pool.submit(_run_target, afl, args.root, target, binary,
                        corpus, dict_path or "", args.cap,
                        args.no_new_path)
            for target, binary, corpus, dict_path in rows
        ]
        for fut in futs:
            target, result = fut.result()
            results[target] = result
    for target, _binary, _corpus, _dict in rows:
        sys.stdout.write(f"{target}\t{results[target]}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
