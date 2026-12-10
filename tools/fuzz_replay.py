#!/usr/bin/env python3
"""Replay the corpus and stored crash inputs of one fuzz target.

Usage: fuzz_replay.py <binary> <log> <timeout-s> <workdir>
       --corpus DIR [--crashes DIR] [--hangs DIR]

Inputs are the regular files directly inside each dir - no recursion,
bytewise name order; the dir itself must not be a symlink, a
subdirectory is ignored, and a symlink, a control character in a
name, or any other non-regular entry is an error. A missing dir, or
a corpus with no files, is an error; an absent --crashes/--hangs
means the target declares no such dir, while a given one must exist
but may be empty. A binary that cannot be executed is an error of
the tool.

Each input runs as one '<binary> <file>' process with cwd <workdir>,
core dumps off and the timeout; on expiry the whole process group is
killed. The log gets one block per input in the engine convention -
'$ <kind> <name>' (kind corpus|crash|hang, the file name only), the
process output, then '[exit N]', '[signal N]' or '[timeout]'. stdout
carries one TSV row per input: 'kind<TAB>name<TAB>result' with
result ok, exit:N, signal:N or timeout. Exit 0 when every input ran,
whatever their results; 2 on the errors above.
"""

import argparse
import os
import resource
import signal
import subprocess
import sys
import tempfile
import time


def _fail(msg):
    print(f"fuzz_replay.py: {msg}", file=sys.stderr)
    return 2


class _ExecError(Exception):
    """The replay binary itself could not be executed."""


def _ctl(name):
    """A control character in a name could forge log lines."""
    return any(ord(c) < 0x20 or ord(c) == 0x7f for c in name)


def _inputs(directory, kind, required):
    """-> sorted names of the regular files directly in directory."""
    if os.path.islink(directory):
        return None, f"{kind} dir {directory}: is a symlink"
    try:
        names = os.listdir(directory)
    except OSError as exc:
        return None, f"{kind} dir {directory}: {exc.strerror or exc}"
    files = []
    for name in sorted(names, key=os.fsencode):
        path = os.path.join(directory, name)
        if os.path.islink(path):
            return None, f"{kind} {name!r}: is a symlink"
        if os.path.isdir(path):
            continue
        if _ctl(name):
            return None, f"{kind} {name!r}: control character in name"
        if not os.path.isfile(path):
            return None, f"{kind} {name!r}: not a regular file"
        files.append((name, path))
    if required and not files:
        return None, f"corpus {directory}: no input files"
    return files, None


def _child_setup():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.setsid()


def _group_alive(pgid):
    """True while the process group still has members."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _kill_group(pgid):
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _reap_children():
    """Reap every exited child without blocking. Orphans of the
    replayed inputs reparent to this process while it is a child
    subreaper; unreaped they stay zombies and keep their process
    group looking alive forever."""
    while True:
        try:
            pid, _status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def _become_subreaper():
    """Best effort: mark this process a child subreaper (Linux) so
    orphaned workers of the replayed inputs reparent here and can be
    reaped; elsewhere they go to init as before."""
    if sys.platform != "linux":
        return
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)
    except Exception:
        pass


def _run_one(binary, path, timeout, workdir):
    """-> (result, output): result ok|exit:N|signal:N|timeout.

    The child's output goes to a file, not a pipe: a descendant that
    left the process group and still holds the output open cannot
    block the replay, because nothing waits on it. A worker the code
    under test forked into the same process group is waited for: the
    input is not finished until the group empties or the timeout,
    counted from the start, expires - then the group is killed and
    the result is timeout whatever the driver's own exit status."""
    fd, out_path = tempfile.mkstemp(prefix="replay-", dir=workdir)
    try:
        with os.fdopen(fd, "wb") as out_f:
            try:
                proc = subprocess.Popen(
                    [binary, path], cwd=workdir,
                    stdin=subprocess.DEVNULL, stdout=out_f,
                    stderr=subprocess.STDOUT, preexec_fn=_child_setup)
            except OSError as exc:
                raise _ExecError(f"cannot exec {binary}: {exc}")
            deadline = time.monotonic() + timeout
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                rc = None
            if rc is None:
                _kill_group(proc.pid)
                proc.wait()
                _reap_children()
                result = "timeout"
            else:
                while True:
                    _reap_children()
                    if not _group_alive(proc.pid):
                        break
                    left = deadline - time.monotonic()
                    if left <= 0:
                        break
                    time.sleep(min(0.05, left))
                _reap_children()
                if _group_alive(proc.pid):
                    _kill_group(proc.pid)
                    _reap_children()
                    result = "timeout"
                elif rc == 0:
                    result = "ok"
                elif rc < 0:
                    result = f"signal:{-rc}"
                else:
                    result = f"exit:{rc}"
        with open(out_path, "rb") as fh:
            out = fh.read()
        return result, out
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


def _result_line(result):
    if result == "ok":
        return "[exit 0]"
    if result == "timeout":
        return "[timeout]"
    kind, _, num = result.partition(":")
    return f"[{kind} {num}]"


def main(argv):
    ap = argparse.ArgumentParser(
        prog="fuzz_replay.py",
        description="replay one fuzz target's corpus and crashes")
    ap.add_argument("binary")
    ap.add_argument("log")
    ap.add_argument("timeout", type=float)
    ap.add_argument("workdir")
    ap.add_argument("--corpus", required=True)
    ap.add_argument("--crashes")
    ap.add_argument("--hangs")
    args = ap.parse_args(argv)
    _become_subreaper()

    corpus, err = _inputs(args.corpus, "corpus", required=True)
    if err:
        return _fail(err)
    crashes = []
    if args.crashes is not None:
        crashes, err = _inputs(args.crashes, "crash", required=False)
        if err:
            return _fail(err)
    hangs = []
    if args.hangs is not None:
        hangs, err = _inputs(args.hangs, "hang", required=False)
        if err:
            return _fail(err)

    rows = []
    try:
        log = open(args.log, "w", encoding="utf-8", errors="replace")
    except OSError as exc:
        return _fail(f"cannot write {args.log}: {exc}")
    with log:
        for kind, files in (("corpus", corpus), ("crash", crashes),
                            ("hang", hangs)):
            for name, path in files:
                try:
                    result, out = _run_one(args.binary, path,
                                           args.timeout, args.workdir)
                except _ExecError as exc:
                    return _fail(str(exc))
                log.write(f"$ {kind} {name}\n")
                log.write(out.decode("utf-8", "replace"))
                if out and not out.endswith(b"\n"):
                    log.write("\n")
                log.write(_result_line(result) + "\n")
                rows.append((kind, name, result))
    for kind, name, result in rows:
        sys.stdout.write(f"{kind}\t{name}\t{result}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
