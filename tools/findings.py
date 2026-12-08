#!/usr/bin/env python3
"""The findings list of a step: one JSON Lines file per producer.

Usage: findings.py write --tool NAME --tree TREE --out FILE

stdin carries one TSV row per finding: "file<TAB>line<TAB>col<TAB>
rule<TAB>message" - file tree-relative or "-" when the finding has no
location, line and col non-negative integers (0 with file "-"), rule
the detector's id or "-". Tabs and line separators inside a message
are the producer's problem: it replaces them with a space (see
clean_message) before the row reaches this tool.

FILE is written atomically, one JSON object per line, UTF-8, compact
separators, exactly the keys "fingerprint", "tool", "rule", "file",
"line", "col", "message", sorted by (file, line, col, rule, message);
rows that are identical in all five data fields collapse to one. An
empty input writes an empty file. Any failure exits non-zero with a
reason on stderr.

Fingerprint v1: the first 32 hex digits of SHA-256 over the UTF-8
bytes of "1", tool, rule, file, text and str(ordinal) joined by NUL.
text is the source line `line` of TREE/file with every whitespace run
collapsed to one space and stripped; when file is "-", line is 0, the
file does not resolve to a regular file inside the tree (a path that
escapes through ".." or a symlink is refused, never read) or the line
is out of range, text is the message. ordinal is the 0-based index of
the finding among findings identical in (tool, rule, file, text),
ordered by (line, col, message). The column is not hashed: it
distinguishes rows and orders ordinals, nothing more. No line number
is hashed either: inserting code above a finding does not change its
fingerprint; editing the flagged line does, on purpose.

The module is also a library: tidy_rows and build_rows turn the
engine's own diagnostic lines into rows, write_findings is the write
path ingest.py uses, tree_rel/source_text are the tree-resolution
rules every producer shares.

ГОСТ Р МЭК 60880-2010, 8.2.3.1.1 «Верификация кода», п. 8.2.3.1.1.5
(paraphrase: the results of code verification are documented - the
findings list is the per-finding part of that documentation)
"""

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile

KEYS = ("fingerprint", "tool", "rule", "file", "line", "col",
        "message")

_LINE_RE = re.compile(r"[0-9]+")
# every character str.splitlines() would break a row on: the row
# format is LF-only, so producers flatten all of them to a space
_CTRL_RE = re.compile(r"[\t\n\r\v\f\x1c-\x1e\x85\u2028\u2029]")

# tidy diagnostic line shapes, the same split tidy.sh's
# tidy_located_diags/tidy_diag_lines helpers make: located is
# file:line:col: severity: message [check], everything else with
# warning:/error: is unlocated
_TIDY_LOCATED_RE = re.compile(
    r"^(.*):([0-9]+):([0-9]+): (?:warning|error): (.*)"
    r" \[([^]]+)\][ \t]*$")
# an unlocated diagnostic is a header line only: an optional single-
# token tool prefix ("clang-tidy: "), then "warning: "/"error: ".
# Excerpt lines ("17 | ... \"error: ...\""), caret lines, "note:"
# lines and the "N warnings treated as errors" trailer match nothing
_TIDY_UNLOCATED_RE = re.compile(
    r"^(?:[^\s:]+: )?(?:warning|error): (.*)$")
_TIDY_CHECK_RE = re.compile(r"^(.*?)\s*\[([^]]+)\]\s*$")


def _tidy_rule(check):
    """The check name of a [...] group: clang-tidy marks a warning
    promoted to an error 'check,-warnings-as-errors' - the marker is
    not part of the rule, so promotion must not change the
    fingerprint."""
    return check.removesuffix(",-warnings-as-errors")

# build warning lines of logs/build-warnings.txt:
# file:line[:col]: warning: message [-Wflag]; the file is already
# tree-relative (build_warnings strips the tree prefix)
_BUILD_WARN_RE = re.compile(
    r"^([^:]+):([0-9]+)(?::([0-9]+))?: warning: (.*)$")
_BUILD_FLAG_RE = re.compile(r"^(.*) \[(-W[^\]]+)\][ \t]*$")


def clean_message(text):
    """Tabs and every character str.splitlines() breaks a line on
    (VT, FF, FS/GS/RS, NEL, U+2028/U+2029 included) become spaces -
    the row format carries one line only."""
    return _CTRL_RE.sub(" ", text)


def tree_real(tree):
    return os.path.realpath(tree)


def resolve_in_tree(tree, path):
    """The resolved absolute path of `path` - read against the tree
    when relative - when it stays inside the resolved tree; None when
    it escapes through ".." or a symlink."""
    treal = tree_real(tree)
    cand = path if os.path.isabs(path) else os.path.join(treal, path)
    real = os.path.realpath(cand)
    if real == treal or not real.startswith(treal + os.sep):
        return None
    return real


def tree_rel(tree, path):
    """`path` as a tree-relative path when it resolves inside the
    tree; None otherwise. No regular-file check: listing a finding is
    about location, reading its text is source_text's job."""
    real = resolve_in_tree(tree, path)
    if real is None:
        return None
    return os.path.relpath(real, tree_real(tree))


def source_text(tree, file, line):
    """The collapsed source text of `line` (1-based) of tree/file, or
    None when there is no usable location: file "-", line 0, the file
    not resolving to a regular file inside the tree, or the line out
    of range."""
    if file == "-" or line <= 0:
        return None
    rel = tree_rel(tree, file)
    if rel is None:
        return None
    real = os.path.join(tree_real(tree), rel)
    if not os.path.isfile(real):
        return None
    try:
        with open(real, encoding="utf-8", errors="replace") as fh:
            # lines end on LF only, the way compilers count them:
            # splitlines() would also break on FF/VT/U+2028 inside a
            # line and shift every line number below it
            lines = fh.read().split("\n")
    except OSError:
        return None
    if lines and lines[-1] == "":
        lines.pop()
    lines = [ln[:-1] if ln.endswith("\r") else ln for ln in lines]
    if line > len(lines):
        return None
    return " ".join(lines[line - 1].split())


def fingerprint(tool, rule, file, text, ordinal):
    """Fingerprint v1: first 32 hex digits of SHA-256 over the
    NUL-joined UTF-8 fields "1", tool, rule, file, text, ordinal."""
    fields = ["1", tool, rule, file, text, str(ordinal)]
    return hashlib.sha256(
        "\x00".join(fields).encode("utf-8")).hexdigest()[:32]


def finding_rows(tool, tree, rows):
    """rows of (file, line, col, rule, message) -> finding dicts
    sorted by (file, line, col, rule, message), whole-tuple
    duplicates collapsed, fingerprints assigned."""
    uniq = sorted(set(rows))
    enriched = []
    groups = {}
    for file, line, col, rule, message in uniq:
        text = source_text(tree, file, line)
        if text is None:
            text = message
        enriched.append((file, line, col, rule, message, text))
        groups.setdefault((rule, file, text), []).append(
            (file, line, col, rule, message))
    ordinals = {}
    for members in groups.values():
        members.sort(key=lambda r: (r[1], r[2], r[4]))
        for i, member in enumerate(members):
            ordinals[member] = i
    out = []
    for file, line, col, rule, message, text in enriched:
        row = (file, line, col, rule, message)
        out.append({
            "fingerprint": fingerprint(
                tool, rule, file, text, ordinals[row]),
            "tool": tool,
            "rule": rule,
            "file": file,
            "line": line,
            "col": col,
            "message": message,
        })
    return out


def write_findings(tool, tree, rows, out_path):
    """Write the findings list of `rows` to out_path atomically;
    returns the number of lines written. The output directory must
    not be a symlink: writing through it would place the list
    outside --out (the same rule record.py's check_records_dir
    applies to records/)."""
    findings = finding_rows(tool, tree, rows)
    directory = os.path.dirname(out_path)
    if directory and os.path.islink(directory):
        raise ValueError(f"{directory} is a symlink")
    if directory:
        os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(
        dir=directory or ".", prefix=".findings-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            for f in findings:
                fh.write(json.dumps(f, ensure_ascii=False,
                                    separators=(",", ":")) + "\n")
        os.replace(tmp, out_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return len(findings)


def parse_rows(text):
    """TSV "file<TAB>line<TAB>col<TAB>rule<TAB>message" rows of stdin
    text -> (file, line, col, rule, message) tuples; ValueError on a
    malformed row. Rows end on LF only - the Unicode line separators
    a diagnostic message may still carry (VT, FF, U+2028, ...) are
    message text, not row boundaries; one trailing CR per row is
    dropped."""
    rows = []
    for raw in text.split("\n"):
        if raw.endswith("\r"):
            raw = raw[:-1]
        if not raw:
            continue
        parts = raw.split("\t")
        if len(parts) != 5:
            raise ValueError(f"malformed findings row: {raw!r}")
        file, line_s, col_s, rule, message = parts
        if not _LINE_RE.fullmatch(line_s):
            raise ValueError(f"bad line number {line_s!r}")
        if not _LINE_RE.fullmatch(col_s):
            raise ValueError(f"bad column {col_s!r}")
        rows.append((file, int(line_s), int(col_s), rule, message))
    return rows


def _outside_label(path, tree, work, out):
    """`path` of a located diagnostic that resolves outside the tree,
    as a machine-independent label: "<work>/<rel>" or "<out>/<rel>"
    when the resolved path sits under --work or --out (the labels
    tidy_summary prints), else the path as printed (toolchain and
    system headers)."""
    treal = tree_real(tree)
    cand = path if os.path.isabs(path) else os.path.join(treal, path)
    real = os.path.realpath(cand)
    for base, label in ((work, "<work>"), (out, "<out>")):
        breal = os.path.realpath(base)
        if real.startswith(breal + os.sep):
            return label + "/" + os.path.relpath(real, breal)
    return path


def tidy_rows(lines, tree, work, out):
    """The engine's tidy diagnostic lines (the tidy_diag_lines stream
    of both run logs) -> rows. A located diagnostic
    (file:line:col: severity: message [check]) is listed
    tree-relative when its file resolves inside the tree; outside
    the tree its file is the machine-independent _outside_label and
    its fingerprint text is the message - nothing outside the tree
    is read. A line that is an unlocated diagnostic header (optional
    tool prefix, then warning:/error:) becomes a row with file "-".
    Excerpt, caret, note and summary lines produce no row."""
    for raw in lines:
        line = raw.rstrip()
        m = _TIDY_LOCATED_RE.match(line)
        if m:
            path = m.group(1)
            rel = tree_rel(tree, path)
            if rel is None:
                rel = _outside_label(path, tree, work, out)
            yield (rel, int(m.group(2)), int(m.group(3)),
                   _tidy_rule(m.group(5)),
                   clean_message(m.group(4)))
            continue
        u = _TIDY_UNLOCATED_RE.match(line)
        if not u:
            continue
        body = u.group(1)
        chk = _TIDY_CHECK_RE.match(body)
        if chk:
            yield ("-", 0, 0, _tidy_rule(chk.group(2)),
                   clean_message(chk.group(1)))
        else:
            yield ("-", 0, 0, "-", clean_message(body))


def build_rows(lines):
    """logs/build-warnings.txt lines -> rows: the 'file:line[:col]:
    warning: message [-Wflag]' lines become (file, line, rule,
    message) with rule the -W flag or "-"; the count trailer and
    'no warnings' are skipped."""
    for raw in lines:
        line = raw.rstrip()
        m = _BUILD_WARN_RE.match(line)
        if not m:
            continue
        rule = "-"
        col = int(m.group(3)) if m.group(3) else 0
        msg = m.group(4)
        flag = _BUILD_FLAG_RE.match(msg)
        if flag:
            msg, rule = flag.group(1), flag.group(2)
        yield (m.group(1), int(m.group(2)), col, rule,
               clean_message(msg))


def cmd_write(args):
    try:
        text = sys.stdin.buffer.read().decode("utf-8", errors="replace")
        rows = parse_rows(text)
    except ValueError as exc:
        print(f"findings.py: {exc}", file=sys.stderr)
        return 1
    try:
        write_findings(args.tool, args.tree, rows, args.out)
    except Exception as exc:
        print(f"findings.py: cannot write {args.out}: {exc}",
              file=sys.stderr)
        return 1
    return 0


def main(argv):
    ap = argparse.ArgumentParser(
        prog="findings.py",
        description="write a step's findings list (JSON Lines)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write", help="TSV rows on stdin -> JSONL")
    w.add_argument("--tool", required=True)
    w.add_argument("--tree", required=True)
    w.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "write":
        return cmd_write(args)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
