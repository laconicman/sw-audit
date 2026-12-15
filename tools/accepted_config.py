#!/usr/bin/env python3
"""Verifier accepted-findings list for sw-audit from accepted.toml.

Usage: accepted_config.py <file.toml> [--show]

accepted.toml sits in --vav beside project.toml and policy.toml. It
is the verifier's record of the findings examined and accepted for
the project: each [[accepted]] entry names a finding by the
fingerprint of its findings-list row (docs/findings.md) together
with the fields the finding carries - tool, rule, file - a decision,
the reason for it and the recorded grounds of the decision: date, a
TOML local date, plus optional ref and statement validated like
policy.toml's grounds (tools/policy_config.py grounds()). It is
optional: an absent file means no finding is accepted. The key set
is closed - top level only `accepted`, each entry fingerprint, tool,
rule, file, decision, reason and date, plus optional ref and
statement; a duplicate fingerprint is invalid.

fingerprint is 32 lowercase hex digits; tool, rule and file are
non-empty strings (file may be "-"); decision is one of
false-positive, deliberate, not-applicable, defect; reason is
non-empty after stripping and carries no control characters; date
is required unless load() is called with legacy=True, which only
tools/report.py does for snapshots verified before grounds were
required.

Without --show prints nothing: the entries are data for
tools/accepted.py, not shell variables - the file is still parsed
here so an invalid one exits 2 before any step runs, exactly like an
invalid policy.toml. With --show prints the effective list for
logs/versions.txt: sorted by fingerprint, one tab-separated line
per entry of fingerprint, tool, rule, file, decision and the sha256
of the reason text cut to 12 hex digits (the reason itself is not
part of the basis), or "no accepted list" when the file is absent.
On any error prints "accepted list <file>: ..." to stderr and exits
2.
"""

import argparse
import hashlib
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import policy_config  # noqa: E402

try:
    import tomllib
except ImportError:  # Python older than 3.11 - tomllib is not in stdlib
    tomllib = None

FINGERPRINT_RE = re.compile(r"[0-9a-f]{32}")
DECISIONS = ("false-positive", "deliberate", "not-applicable",
             "defect")
ENTRY_KEYS = ("fingerprint", "tool", "rule", "file", "decision",
              "reason", "date", "ref", "statement")
REQUIRED_KEYS = ("fingerprint", "tool", "rule", "file", "decision",
                 "reason", "date")


class ConfigError(Exception):
    pass


def _err(path, msg):
    raise ConfigError(f"accepted list {path}: {msg}")


def _text(path, entry, key):
    """One required non-empty string field of an entry."""
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        _err(path, f"entry {entry.get('fingerprint', '?')}: "
                   f"{key} must be a non-empty string")
    return value


def _grounds(path, label, item, legacy):
    """policy_config.grounds under this file's error label: the
    shared validator reports 'verifier policy <file>: ...', re-label
    it 'accepted list <file>: ...'."""
    try:
        return policy_config.grounds(path, label, item, legacy)
    except policy_config.ConfigError as exc:
        text = str(exc)
        prefix = f"verifier policy {path}: "
        _err(path, text[len(prefix):]
             if text.startswith(prefix) else text)


def _entry(path, item, legacy):
    if not isinstance(item, dict):
        _err(path, "accepted: every entry must be a table")
    unknown = sorted(set(item) - set(ENTRY_KEYS))
    if unknown:
        _err(path, f"entry: unknown keys {unknown}; "
                   f"allowed: {list(ENTRY_KEYS)}")
    required = [k for k in REQUIRED_KEYS if k != "date" or not legacy]
    missing = [k for k in required if k not in item]
    if missing:
        _err(path, f"entry: missing keys {missing}")
    fp = item["fingerprint"]
    if not isinstance(fp, str) or not FINGERPRINT_RE.fullmatch(fp):
        _err(path, f"entry: fingerprint {fp!r} is not 32 lowercase "
                   "hex digits")
    decision = item["decision"]
    if decision not in DECISIONS:
        _err(path, f"entry {fp}: decision {decision!r} is not one of "
                   f"{list(DECISIONS)}")
    g = _grounds(path, f"entry {fp}", item, legacy)
    return {"fingerprint": fp,
            "tool": _text(path, item, "tool"),
            "rule": _text(path, item, "rule"),
            "file": _text(path, item, "file"),
            "decision": decision,
            "reason": g["reason"],
            "date": g["date"],
            "ref": g["ref"],
            "statement": g["statement"]}


def load(path, legacy=False):
    """The accepted entries of <file> as a list of dicts with keys
    fingerprint, tool, rule, file, decision, reason, date, ref,
    statement; [] when the file is absent. legacy=True tolerates a
    missing date (None) - snapshots verified before grounds were
    required; tools/report.py is its only user. Raises ConfigError
    on any invalid content."""
    if not os.path.lexists(path):
        return []
    try:
        with open(path, "rb") as fh:
            cfg = tomllib.load(fh)
    except OSError as exc:
        _err(path, f"cannot read: {exc}")
    except tomllib.TOMLDecodeError as exc:
        _err(path, f"cannot parse: {exc}")
    if not isinstance(cfg, dict):
        _err(path, "top level must be a table")
    unknown = sorted(set(cfg) - {"accepted"})
    if unknown:
        _err(path, f"unknown keys {unknown}; allowed: ['accepted']")
    items = cfg.get("accepted", [])
    if not isinstance(items, list):
        _err(path, "accepted: must be a list of tables")
    entries = [_entry(path, item, legacy) for item in items]
    seen = set()
    for e in entries:
        if e["fingerprint"] in seen:
            _err(path, f"duplicate fingerprint {e['fingerprint']}")
        seen.add(e["fingerprint"])
    return entries


def reason_digest(reason):
    """The first 12 hex digits of the reason text's sha256 - enough
    to show a changed reason in versions.txt without carrying the
    text itself."""
    return hashlib.sha256(reason.encode("utf-8")).hexdigest()[:12]


def show(entries, present):
    """The effective list for versions.txt: one tab-separated line
    per entry ending with the decision date ("not set" when a legacy
    snapshot recorded none)."""
    if not present:
        return "no accepted list\n"
    out = []
    for e in sorted(entries, key=lambda e: e["fingerprint"]):
        out.append("\t".join((
            e["fingerprint"], e["tool"], e["rule"], e["file"],
            e["decision"],
            "reason-sha256:" + reason_digest(e["reason"]),
            e["date"] or "not set")) + "\n")
    return "".join(out)


def main(argv):
    ap = argparse.ArgumentParser(
        prog="accepted_config.py",
        description="Verifier accepted-findings list from "
                    "accepted.toml")
    ap.add_argument("file", help="accepted.toml file (may be absent)")
    ap.add_argument("--show", action="store_true",
                    help="print the effective list for versions.txt")
    args = ap.parse_args(argv)

    if tomllib is None:
        print(f"accepted list {args.file}: Python 3.11 or newer "
              "is required - tomllib", file=sys.stderr)
        return 2

    try:
        entries = load(args.file)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    if args.show:
        sys.stdout.write(show(entries, os.path.lexists(args.file)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
