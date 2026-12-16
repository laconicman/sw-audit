#!/usr/bin/env python3
"""Verifier policy for sw-audit from policy.toml.

Usage: policy_config.py <file.toml> [--show | --write-excluded PATH]

policy.toml sits in --vav beside project.toml. It bounds the scope
step's three file lists (unanalysed, uncovered, untested) and carries
the criteria step's coverage thresholds. It is optional: an absent
file means every bound is empty and no criterion set. The key set is
closed - top level only [scope] and [criteria]; [scope] holds only
those three keys, each an optional array of tables
([[scope.unanalysed]] and so on) with the closed keys path, date,
reason, ref and statement: path is a plain relative path validated
exactly like project.toml's path entries
(project_config._rel_path) - an entry tolerates the file equal to it
or every file under it as a directory; there are no globs - and
date/reason/ref/statement are the recorded grounds of the decision
(grounds()): date a TOML local date, reason a non-empty string
without control characters, ref an optional non-empty string without
control characters, statement an optional plain relative path of a
regular file beside the policy with no symlinked component.
[criteria] holds only [coverage], whose lines/branches/functions keys
are optional numbers from 0 to 100 (integer or float, never a bool)
plus the same grounds keys - required together with the first
threshold - and [criteria.fuzz] for the campaign command:
no_new_path_seconds (integer >= 1), stability (0-100), growth
(>= 1), the optional growth_waived_at_lines (0-100, requires growth),
the same grounds keys - required together with the first criterion -
required, a list of fuzz target names; [[criteria.fuzz.excluded]]
entries carry target, file, line, reason, date and optional ref and
statement and name lines a verifier takes out of a target's
corpus-coverage denominators.

load(path, legacy=False) is strict: every grounds field the format
requires must be present and valid. legacy=True reads snapshots
verified before grounds were required - the old scope form, a list
of plain paths, and missing date/reason grounds are tolerated as
None; tools/report.py is its only user.

Without --show prints bash assignments (shlex-quoted values), one per
line: SCOPE_UNANALYSED, SCOPE_UNCOVERED, SCOPE_UNTESTED and the
CRIT_FUZZ_* campaign criteria. With --show prints the effective
lists, one "key = value" line each, then the criteria.coverage and
criteria.fuzz lines in fixed order ("not set" when unset).
--write-excluded PATH writes the excluded entries as TSV
(target<TAB>file<TAB>line<TAB>reason) for corpus_cov.py; the reason
is free text and never goes through shell eval.
On any error prints "verifier policy <file>: ..." to stderr and exits
2.
"""

import argparse
import datetime
import hashlib
import json
import math
import os
import shlex
import sys
from decimal import Decimal, ROUND_CEILING

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import project_config  # noqa: E402

try:
    import tomllib
except ImportError:  # Python older than 3.11 - tomllib is not in stdlib
    tomllib = None

KEYS = ("scope", "criteria")
SCOPE_KEYS = ("unanalysed", "uncovered", "untested")
# the closed key set of one [[scope.<key>]] entry: the path plus the
# four recorded-grounds fields grounds() validates
SCOPE_ENTRY_KEYS = ("path", "date", "reason", "ref", "statement")
CRITERIA_KEYS = ("coverage", "fuzz")
COVERAGE_KEYS = ("lines", "branches", "functions")
FUZZ_KEYS = ("no_new_path_seconds", "stability", "required", "growth",
             "growth_waived_at_lines", "excluded")
# the recorded-grounds keys shared by scope entries, criteria tables
# and accepted findings
GROUNDS_KEYS = ("date", "reason", "ref", "statement")
# the closed key set of one [[criteria.fuzz.excluded]] entry: five
# required keys plus the optional grounds ref and statement
EXCLUDED_KEYS = ("target", "file", "line", "reason", "date",
                 "ref", "statement")
EXCLUDED_REQUIRED = ("target", "file", "line", "reason", "date")
# a declared [[fuzz]] target name, as project_config._CHECK_NAME_RE
_TARGET_NAME_RE = project_config._CHECK_NAME_RE


class ConfigError(Exception):
    pass


def _err(path, msg):
    raise ConfigError(f"verifier policy {path}: {msg}")


def _path(path, key, item):
    """One policy path entry: project_config's plain-relative-path
    rules under this file's own error label, plus the control
    character check project.toml applies to its report paths."""
    try:
        value = project_config._rel_path(path, key, item,
                                          label="verifier policy")
    except project_config.ConfigError as exc:
        raise ConfigError(str(exc))
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        _err(path, f"{key}: '{value}' contains a control character")
    return value


def _statement(path, label, value):
    """One grounds statement: a plain relative path like every policy
    path, resolved against the directory of the config file; it must
    exist there as a regular file and neither it nor any path
    component may be a symlink. A component named .git is refused:
    the directory digest skips such entries, so the file would be
    quoted without being bound to the run."""
    rel = _path(path, f"{label}.statement", value)
    if ".git" in rel.split("/"):
        _err(path, f"{label}.statement: '{rel}' lies under .git, "
                   "which the directory digest does not cover")
    base = os.path.dirname(os.path.abspath(path))
    probe = base
    for part in rel.split("/"):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            _err(path, f"{label}.statement: '{rel}' passes through "
                       "a symlink")
    if not os.path.isfile(os.path.join(base, rel)):
        _err(path, f"{label}.statement: '{rel}' is not a regular "
                   "file beside the config")
    return rel


def grounds(path, label, table, legacy):
    """-> {"date", "reason", "ref", "statement"}: the recorded
    justification of one verifier decision. date is a TOML local
    date (datetime.date, never a datetime) stored as ISO YYYY-MM-DD;
    reason a non-empty string without control characters; ref an
    optional non-empty string without control characters;
    statement an optional plain relative path of a regular file
    beside the config with no symlinked component. legacy=True
    tolerates absent date and reason as None and a reason of spaces
    only - snapshots verified before grounds were required, when a
    fuzz exclusion needed just a non-empty reason."""
    out = {"date": None, "reason": None, "ref": None,
           "statement": None}
    if "date" in table:
        value = table["date"]
        if type(value) is not datetime.date:
            _err(path, f"{label}.date: must be a TOML date (YYYY-MM-DD)")
        out["date"] = value.isoformat()
    elif not legacy:
        _err(path, f"{label}.date: required")
    if "reason" in table:
        value = table["reason"]
        if not isinstance(value, str) or not value \
                or not (legacy or value.strip()):
            _err(path, f"{label}.reason: must be a non-empty string")
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            _err(path, f"{label}.reason: contains a control "
                       "character")
        out["reason"] = value
    elif not legacy:
        _err(path, f"{label}.reason: required")
    if "ref" in table:
        value = table["ref"]
        if not isinstance(value, str) or not value.strip():
            _err(path, f"{label}.ref: must be a non-empty string")
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            _err(path, f"{label}.ref: contains a control character")
        out["ref"] = value
    if "statement" in table:
        out["statement"] = _statement(path, label, table["statement"])
    return out


def _scope_entries(path, scope, key, legacy):
    """-> (paths, entries) of one [scope] list. Strict form: an
    array of tables with the closed keys path, date, reason, ref and
    statement; legacy=True also accepts the pre-change list of plain
    paths, whose grounds are all None."""
    value = scope.get(key, [])
    if not isinstance(value, list):
        _err(path, f"scope.{key}: must be a list of tables")
    paths, entries = [], []
    seen = set()
    for i, item in enumerate(value):
        label = f"scope.{key}[{i}]"
        if isinstance(item, str):
            if not legacy:
                _err(path, f"scope.{key}: entries must be tables "
                           "with path, date and reason")
            p = _path(path, f"scope.{key}", item)
            entries.append({"path": p, "date": None, "reason": None,
                            "ref": None, "statement": None})
        elif isinstance(item, dict):
            unknown = sorted(set(item) - set(SCOPE_ENTRY_KEYS))
            if unknown:
                _err(path, f"{label}: unknown keys {unknown}; "
                           f"allowed: {list(SCOPE_ENTRY_KEYS)}")
            if "path" not in item:
                _err(path, f"{label}: missing key 'path'")
            p = _path(path, f"{label}.path", item["path"])
            entries.append({"path": p, **grounds(path, label, item,
                                                  legacy)})
        else:
            _err(path, f"{label}: must be a table")
        if not legacy and p in seen:
            _err(path, f"scope.{key}: duplicate path '{p}'")
        seen.add(p)
        paths.append(p)
    return paths, entries


def _criterion(path, coverage, key):
    """One coverage criterion: a TOML integer or float, finite and in
    [0, 100]; an absent key gives None. A bool is not a number here."""
    if key not in coverage:
        return None
    value = coverage[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not 0 <= value <= 100:
        _err(path, f"criteria.coverage.{key}: "
                   "must be a number from 0 to 100")
    return value


def _criteria(path, criteria, legacy):
    if not isinstance(criteria, dict):
        _err(path, "criteria: must be a table")
    unknown = sorted(set(criteria) - set(CRITERIA_KEYS))
    if unknown:
        _err(path, f"criteria: unknown keys {unknown}; "
                   f"allowed: {list(CRITERIA_KEYS)}")
    coverage = criteria.get("coverage", {})
    if not isinstance(coverage, dict):
        _err(path, "criteria.coverage: must be a table")
    unknown = sorted(set(coverage)
                     - set(COVERAGE_KEYS) - set(GROUNDS_KEYS))
    if unknown:
        _err(path, f"criteria.coverage: unknown keys {unknown}; "
                   f"allowed: {list(COVERAGE_KEYS) + list(GROUNDS_KEYS)}")
    cov = {k: _criterion(path, coverage, k) for k in COVERAGE_KEYS}
    has_threshold = any(v is not None for v in cov.values())
    grounds_keys = [k for k in GROUNDS_KEYS if k in coverage]
    if grounds_keys and not has_threshold:
        _err(path, "criteria.coverage: grounds keys "
                   f"{grounds_keys} require a threshold")
    coverage_grounds = (grounds(path, "criteria.coverage", coverage,
                                legacy) if has_threshold else None)
    fuzz_tbl = criteria.get("fuzz", {})
    fuzz = _fuzz(path, fuzz_tbl, legacy)
    criterion_set = any(fuzz[k] is not None for k in
                        ("no_new_path_seconds", "stability", "growth",
                         "growth_waived_at_lines")) \
        or bool(fuzz["required"])
    grounds_keys = [k for k in GROUNDS_KEYS if k in fuzz_tbl]
    if grounds_keys and not criterion_set:
        _err(path, "criteria.fuzz: grounds keys "
                   f"{grounds_keys} require a criterion")
    fuzz_grounds = (grounds(path, "criteria.fuzz", fuzz_tbl, legacy)
                    if criterion_set else None)
    return {"coverage": cov, "coverage_grounds": coverage_grounds,
            "fuzz": fuzz, "fuzz_grounds": fuzz_grounds}


def _num_criterion(path, fuzz, key, lo, hi):
    """One numeric [criteria.fuzz] criterion: a TOML integer or
    float, finite, in [lo, hi] (hi None = unbounded); an absent key
    gives None. A bool is not a number here."""
    if key not in fuzz:
        return None
    value = fuzz[key]
    rng = f"from {lo} to {hi}" if hi is not None else f"of at least {lo}"
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not lo <= value \
            or (hi is not None and value > hi):
        _err(path, f"criteria.fuzz.{key}: must be a number {rng}")
    return value


def _excluded(path, fuzz, legacy):
    """The [[criteria.fuzz.excluded]] array: lines the verifier
    declares unreachable for a target's functions, removed from the
    corpus-coverage denominators of a campaign. Every entry names a
    target, a tree-relative file, a 1-based line, a free-text reason
    and the decision's date, plus optional ref and statement grounds;
    a repeated (target, file, line) is rejected."""
    entries = fuzz.get("excluded", [])
    if not isinstance(entries, list):
        _err(path, "criteria.fuzz.excluded: must be a list of tables")
    out = []
    seen = set()
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            _err(path, f"criteria.fuzz.excluded: entry {i} is not a "
                       "table")
        label = f"criteria.fuzz.excluded[{i}]"
        keys = set(entry)
        unknown = sorted(keys - set(EXCLUDED_KEYS))
        if unknown:
            _err(path, f"{label}: unknown keys {unknown}; "
                       f"allowed: {list(EXCLUDED_KEYS)}")
        required = [k for k in EXCLUDED_REQUIRED if k != "date"
                    or not legacy]
        missing = [k for k in required if k not in entry]
        if missing:
            _err(path, f"{label}: missing keys {missing}")
        target = entry["target"]
        if not isinstance(target, str) \
                or not _TARGET_NAME_RE.fullmatch(target):
            _err(path, f"{label}: target {target!r} is not a valid "
                       "target name")
        file = _path(path, f"{label} file", entry["file"])
        line = entry["line"]
        if isinstance(line, bool) or not isinstance(line, int) \
                or line < 1:
            _err(path, f"{label}: line must be an integer of at "
                       "least 1")
        g = grounds(path, label, entry, legacy)
        key = (target, file, line)
        if key in seen:
            _err(path, f"criteria.fuzz.excluded: duplicate entry "
                       f"{target} {file}:{line}")
        seen.add(key)
        out.append({"target": target, "file": file, "line": line,
                    **g})
    return out


def _fuzz(path, fuzz, legacy):
    """The [criteria.fuzz] table the campaign command measures
    against: an optional no-new-path stop in whole seconds, an
    optional stability percent, the corpus-growth factor with its
    optional line-coverage waiver, the optional list of fuzz targets
    the run requires and the optional excluded lines. Whether a
    required or excluded name is a declared [[fuzz]] target is
    checked by sw-audit, which knows project.toml."""
    if not isinstance(fuzz, dict):
        _err(path, "criteria.fuzz: must be a table")
    unknown = sorted(set(fuzz) - set(FUZZ_KEYS) - set(GROUNDS_KEYS))
    if unknown:
        _err(path, f"criteria.fuzz: unknown keys {unknown}; "
                   f"allowed: {list(FUZZ_KEYS) + list(GROUNDS_KEYS)}")
    out = {}
    if "no_new_path_seconds" in fuzz:
        v = fuzz["no_new_path_seconds"]
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            _err(path, "criteria.fuzz.no_new_path_seconds: "
                       "must be an integer of at least 1")
        out["no_new_path_seconds"] = v
    else:
        out["no_new_path_seconds"] = None
    out["stability"] = _num_criterion(path, fuzz, "stability", 0, 100)
    out["growth"] = _num_criterion(path, fuzz, "growth", 1, None)
    waived = _num_criterion(path, fuzz, "growth_waived_at_lines",
                            0, 100)
    if waived is not None and out["growth"] is None:
        _err(path, "criteria.fuzz.growth_waived_at_lines: requires "
                   "growth to be set")
    out["growth_waived_at_lines"] = waived
    required = fuzz.get("required", [])
    if not isinstance(required, list):
        _err(path, "criteria.fuzz.required: must be a list of "
                   "target names")
    seen = set()
    for item in required:
        if not isinstance(item, str) \
                or not _TARGET_NAME_RE.fullmatch(item):
            _err(path, f"criteria.fuzz.required: {item!r} is not a "
                       "valid target name")
        if item in seen:
            _err(path, f"criteria.fuzz.required: duplicate "
                       f"'{item}'")
        seen.add(item)
    out["required"] = required
    out["excluded"] = _excluded(path, fuzz, legacy)
    return out


def _empty():
    return {k: [] for k in SCOPE_KEYS} | {
        "scope_entries": {k: [] for k in SCOPE_KEYS},
        "criteria": {"coverage": {k: None for k in COVERAGE_KEYS},
                     "coverage_grounds": None,
                     "fuzz": {"no_new_path_seconds": None,
                              "stability": None, "required": [],
                              "growth": None,
                              "growth_waived_at_lines": None,
                              "excluded": []},
                     "fuzz_grounds": None}}


def load(path, legacy=False):
    """The effective policy: the scope path lists {"unanalysed":
    [...], "uncovered": [...], "untested": [...]}, "scope_entries"
    holding the same entries as {"path", "date", "reason", "ref",
    "statement"} dicts, and "criteria" holding {"coverage":
    {"lines": v|None, "branches": v|None, "functions": v|None},
    "coverage_grounds", "fuzz", "fuzz_grounds"} - the grounds dicts
    are None when no criterion is set. An absent file is the empty
    policy. legacy=True reads pre-grounds snapshots: the old scope
    form (a list of plain paths) and missing date/reason grounds are
    tolerated as None."""
    if not os.path.lexists(path):
        return _empty()
    try:
        with open(path, "rb") as fh:
            cfg = tomllib.load(fh)
    except OSError as exc:
        _err(path, f"cannot read: {exc}")
    except tomllib.TOMLDecodeError as exc:
        _err(path, f"cannot parse: {exc}")
    if not isinstance(cfg, dict):
        _err(path, "top level must be a table")
    unknown = sorted(set(cfg) - set(KEYS))
    if unknown:
        _err(path, f"unknown keys {unknown}; allowed: {list(KEYS)}")
    scope = cfg.get("scope", {})
    if not isinstance(scope, dict):
        _err(path, "scope: must be a table")
    unknown = sorted(set(scope) - set(SCOPE_KEYS))
    if unknown:
        _err(path, f"scope: unknown keys {unknown}; "
                   f"allowed: {list(SCOPE_KEYS)}")
    out = {}
    entries = {}
    for k in SCOPE_KEYS:
        out[k], entries[k] = _scope_entries(path, scope, k, legacy)
    out["scope_entries"] = entries
    out["criteria"] = _criteria(path, cfg.get("criteria", {}),
                                legacy)
    return out


def emit(cfg):
    out = "".join(
        f"SCOPE_{k.upper()}={project_config._array(cfg[k])}\n"
        for k in SCOPE_KEYS)
    fuzz = cfg["criteria"]["fuzz"]
    nnp = fuzz["no_new_path_seconds"]
    stb = fuzz["stability"]
    stb_bp = (_stability_bp(stb) if stb is not None else None)
    growth = fuzz["growth"]
    waived = fuzz["growth_waived_at_lines"]
    out += (f"CRIT_FUZZ_NO_NEW_PATH="
            f"{shlex.quote(str(nnp) if nnp is not None else '')}\n"
            f"CRIT_FUZZ_STABILITY="
            f"{shlex.quote(_num(stb) if stb is not None else '')}\n"
            f"CRIT_FUZZ_STABILITY_BP="
            f"{shlex.quote(str(stb_bp) if stb_bp is not None else '')}\n"
            f"CRIT_FUZZ_REQUIRED={project_config._array(fuzz['required'])}\n"
            f"CRIT_FUZZ_GROWTH="
            f"{shlex.quote(_num(growth) if growth is not None else '')}\n"
            f"CRIT_FUZZ_GROWTH_WAIVED_AT_LINES="
            f"{shlex.quote(_num(waived) if waived is not None else '')}\n"
            # the consistency check in sw-audit needs the excluded
            # targets as data; the entries themselves reach the
            # campaign through --write-excluded, never through eval
            f"CRIT_FUZZ_EXCLUDED_TARGETS={project_config._array([e['target'] for e in fuzz['excluded']])}\n")
    return out


def _stability_bp(value):
    """-> the stability threshold in basis points, rounded UP: the
    campaign compares integers, and a percent like 80.041 must not
    round down to a threshold a measured 8004 bp would pass."""
    return int((Decimal(str(value)) * 100).to_integral_value(
        rounding=ROUND_CEILING))


def _num(value):
    """Canonical print of a criterion: integers without a fraction,
    other floats by repr - 100.0 and 100 print the same."""
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return repr(value)


def _digest(text):
    """The first 12 hex digits of a text's sha256 - the same digest
    accepted_config.reason_digest prints for reasons."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _file_digest(path):
    """The first 12 hex digits of a file's bytes sha256."""
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}")


def _grounds_text(g, cfg_dir):
    """-> '<date> reason-sha256:<12>[ ref <ref>]
    [ statement-sha256:<12 of file bytes>]' for versions.txt, or
    'not set' when no grounds were recorded."""
    if g is None:
        return "not set"
    out = (f"{g['date'] or 'not set'} "
           f"reason-sha256:{_digest(g['reason'] or '')}")
    if g["ref"] is not None:
        out += f" ref {g['ref']}"
    if g["statement"] is not None:
        out += (" statement-sha256:" + _file_digest(
            os.path.join(cfg_dir, g["statement"])))
    return out


def show(cfg, path):
    out = "".join(
        f"{k} = {project_config._toml_list(cfg[k])}\n"
        for k in SCOPE_KEYS)
    cov = cfg["criteria"]["coverage"]
    for k in COVERAGE_KEYS:
        v = cov[k]
        out += (f"criteria.coverage.{k} = "
                f"{_num(v) if v is not None else 'not set'}\n")
    fuzz = cfg["criteria"]["fuzz"]
    for k in ("no_new_path_seconds", "stability", "growth",
              "growth_waived_at_lines"):
        v = fuzz[k]
        out += (f"criteria.fuzz.{k} = "
                f"{_num(v) if v is not None else 'not set'}\n")
    out += ("criteria.fuzz.required = "
            f"{project_config._toml_list(fuzz['required'])}\n")
    excluded = fuzz["excluded"]
    if not excluded:
        out += "criteria.fuzz.excluded = []\n"
    for i, e in enumerate(excluded):
        out += ("criteria.fuzz.excluded[%d] = {target = %s, file = %s, "
                "line = %d, reason = %s}\n"
                % (i, json.dumps(e["target"]), json.dumps(e["file"]),
                   e["line"], json.dumps(e["reason"] or "")))
    cfg_dir = os.path.dirname(os.path.abspath(path))
    for i, e in enumerate(excluded):
        out += (f"criteria.fuzz.excluded[{i}].grounds = "
                + _grounds_text(e, cfg_dir) + "\n")
    for k in SCOPE_KEYS:
        for e in cfg["scope_entries"][k]:
            out += (f"scope.{k}.{e['path']} = "
                    + _grounds_text(e, cfg_dir) + "\n")
    out += ("criteria.coverage.grounds = "
            + _grounds_text(cfg["criteria"]["coverage_grounds"],
                            cfg_dir) + "\n")
    out += ("criteria.fuzz.grounds = "
            + _grounds_text(cfg["criteria"]["fuzz_grounds"], cfg_dir)
            + "\n")
    return out


def write_excluded(cfg, path):
    """The [[criteria.fuzz.excluded]] entries as TSV -
    target<TAB>file<TAB>line<TAB>reason per line - for the campaign's
    corpus_cov.py. The reason is free text: it travels as file data,
    never through shell eval."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            for e in cfg["criteria"]["fuzz"]["excluded"]:
                fh.write("%s\t%s\t%d\t%s\n"
                         % (e["target"], e["file"], e["line"],
                            e["reason"]))
    except OSError as exc:
        raise ConfigError(f"cannot write {path}: {exc}")


def main(argv):
    ap = argparse.ArgumentParser(
        prog="policy_config.py",
        description="Verifier policy for sw-audit from policy.toml")
    ap.add_argument("file", help="policy.toml file (may be absent)")
    ap.add_argument("--show", action="store_true",
                    help="print the effective policy")
    ap.add_argument("--write-excluded", metavar="PATH",
                    help="write the excluded entries as TSV to PATH "
                         "(for corpus_cov.py) instead of emitting")
    args = ap.parse_args(argv)

    if tomllib is None:
        print(f"verifier policy {args.file}: Python 3.11 or newer "
              "is required - tomllib", file=sys.stderr)
        return 2

    try:
        cfg = load(args.file)
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    try:
        if args.write_excluded is not None:
            write_excluded(cfg, args.write_excluded)
        else:
            sys.stdout.write(show(cfg, args.file) if args.show
                             else emit(cfg))
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
