#!/usr/bin/env python3
"""Governing-documents list for sw-audit report from documents.toml.

Usage: none - tools/report.py imports load(); the run never reads
the file.

documents.toml sits in --vav beside project.toml, policy.toml and
accepted.toml. It is the verifier's record of the documents the
check was run under - the verification plan, the test specification,
the bench justification or any other governing document. Each
[[document]] entry names the document's kind, title, revision and
decision date, with an optional file (a regular file beside
documents.toml whose sha256 and size the report records) and an
optional ref. It is optional: an absent file means no documents are
listed. The key set is closed - top level only `document`, each
entry exactly kind, title, revision, date plus the optional file and
ref; a duplicate (kind, title, revision) is invalid.

kind is one of plan, test-specification, bench-justification, other;
title and revision are non-empty strings without control characters;
date is a TOML local date; file is a plain relative path validated
like policy.toml's paths and must name a regular file beside
documents.toml with no symlinked component; ref is an optional
non-empty string without control characters. On any error raises
ConfigError, which report.py reports as a refused render.
"""

import datetime
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import policy_config  # noqa: E402

try:
    import tomllib
except ImportError:  # Python older than 3.11 - tomllib is not in stdlib
    tomllib = None

KINDS = ("plan", "test-specification", "bench-justification", "other")
ENTRY_KEYS = ("kind", "title", "revision", "date", "file", "ref")
REQUIRED_KEYS = ("kind", "title", "revision", "date")


class ConfigError(Exception):
    pass


def _err(path, msg):
    raise ConfigError(f"documents {path}: {msg}")


def _text(path, label, table, key):
    """One required or present non-empty string field of an entry:
    non-empty after stripping, no control characters."""
    value = table[key]
    if not isinstance(value, str) or not value.strip():
        _err(path, f"{label}.{key}: must be a non-empty string")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        _err(path, f"{label}.{key}: contains a control character")
    return value


def _date(path, label, table):
    """The entry's date: a TOML local date only - a string, an
    integer, a bool or a datetime is rejected."""
    value = table["date"]
    if type(value) is not datetime.date:
        _err(path, f"{label}.date: must be a TOML date (YYYY-MM-DD)")
    return value.isoformat()


def _file(path, label, value):
    """The entry's file: a plain relative path like every policy
    path, resolved against the directory of documents.toml; it must
    exist there as a regular file and neither it nor any path
    component may be a symlink. A component named .git is refused:
    the directory digest skips such entries, so the file's hash
    would not be bound to the run."""
    try:
        rel = policy_config._path(path, f"{label}.file", value)
    except policy_config.ConfigError as exc:
        text = str(exc)
        prefix = f"verifier policy {path}: "
        _err(path, text[len(prefix):]
             if text.startswith(prefix) else text)
    if ".git" in rel.split("/"):
        _err(path, f"{label}.file: '{rel}' lies under .git, "
                   "which the directory digest does not cover")
    base = os.path.dirname(os.path.abspath(path))
    probe = base
    for part in rel.split("/"):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            _err(path, f"{label}.file: '{rel}' passes through "
                       "a symlink")
    if not os.path.isfile(os.path.join(base, rel)):
        _err(path, f"{label}.file: '{rel}' is not a regular "
                   "file beside the config")
    return rel


def _entry(path, item, index):
    label = f"document[{index}]"
    if not isinstance(item, dict):
        _err(path, f"{label}: must be a table")
    unknown = sorted(set(item) - set(ENTRY_KEYS))
    if unknown:
        _err(path, f"{label}: unknown keys {unknown}; "
                   f"allowed: {list(ENTRY_KEYS)}")
    missing = [k for k in REQUIRED_KEYS if k not in item]
    if missing:
        _err(path, f"{label}: missing keys {missing}")
    kind = item["kind"]
    if kind not in KINDS:
        _err(path, f"{label}: kind {kind!r} is not one of "
                   f"{list(KINDS)}")
    return {"kind": kind,
            "title": _text(path, label, item, "title"),
            "revision": _text(path, label, item, "revision"),
            "date": _date(path, label, item),
            "file": (_file(path, label, item["file"])
                     if "file" in item else None),
            "ref": (_text(path, label, item, "ref")
                    if "ref" in item else None)}


def load(path):
    """The governing documents of <file> as a list of dicts with
    keys kind, title, revision, date, file, ref in file order;
    [] when the file is absent. Raises ConfigError on any invalid
    content."""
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
    unknown = sorted(set(cfg) - {"document"})
    if unknown:
        _err(path, f"unknown keys {unknown}; allowed: ['document']")
    items = cfg.get("document", [])
    if not isinstance(items, list):
        _err(path, "document: must be a list of tables")
    entries = [_entry(path, item, i) for i, item in enumerate(items)]
    seen = set()
    for e in entries:
        key = (e["kind"], e["title"], e["revision"])
        if key in seen:
            _err(path, f"duplicate document {key[0]} "
                       f"{key[1]!r} {key[2]!r}")
        seen.add(key)
    return entries
