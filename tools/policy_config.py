#!/usr/bin/env python3
"""Verifier policy for sw-audit from policy.toml.

Usage: policy_config.py <file.toml> [--show]

policy.toml sits in --vav beside project.toml. It bounds the scope
step's three file lists (unanalysed, uncovered, untested) and carries
the criteria step's coverage thresholds. It is optional: an absent
file means every bound is empty and no criterion set. The key set is
closed - top level only [scope] and [criteria]; [scope] holds only
those three keys, each an optional list of plain relative paths
validated exactly like project.toml's path entries
(project_config._rel_path). An entry tolerates the file equal to it
or every file under it as a directory; there are no globs.
[criteria] holds only [coverage], whose lines/branches/functions keys
are optional numbers from 0 to 100 (integer or float, never a bool).

Without --show prints bash assignments (shlex-quoted values), one per
line: SCOPE_UNANALYSED, SCOPE_UNCOVERED, SCOPE_UNTESTED and the
CRIT_FUZZ_* campaign criteria. With --show prints the effective
lists, one "key = value" line each, then the criteria.coverage and
criteria.fuzz lines in fixed order ("not set" when unset).
On any error prints "verifier policy <file>: ..." to stderr and exits
2.
"""

import argparse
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
CRITERIA_KEYS = ("coverage", "fuzz")
COVERAGE_KEYS = ("lines", "branches", "functions")
FUZZ_KEYS = ("no_new_path_seconds", "stability", "required")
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


def _scope_list(path, scope, key):
    value = scope.get(key, [])
    if not isinstance(value, list):
        _err(path, f"scope.{key}: must be a list of paths")
    return [_path(path, f"scope.{key}", item) for item in value]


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


def _criteria(path, criteria):
    if not isinstance(criteria, dict):
        _err(path, "criteria: must be a table")
    unknown = sorted(set(criteria) - set(CRITERIA_KEYS))
    if unknown:
        _err(path, f"criteria: unknown keys {unknown}; "
                   f"allowed: {list(CRITERIA_KEYS)}")
    coverage = criteria.get("coverage", {})
    if not isinstance(coverage, dict):
        _err(path, "criteria.coverage: must be a table")
    unknown = sorted(set(coverage) - set(COVERAGE_KEYS))
    if unknown:
        _err(path, f"criteria.coverage: unknown keys {unknown}; "
                   f"allowed: {list(COVERAGE_KEYS)}")
    return {"coverage": {k: _criterion(path, coverage, k)
                         for k in COVERAGE_KEYS},
            "fuzz": _fuzz(path, criteria.get("fuzz", {}))}


def _fuzz(path, fuzz):
    """The [criteria.fuzz] table the campaign command measures
    against: an optional no-new-path stop in whole seconds, an
    optional stability percent and the optional list of fuzz targets
    the run requires. Whether a required name is a declared [[fuzz]]
    target is checked by sw-audit, which knows project.toml."""
    if not isinstance(fuzz, dict):
        _err(path, "criteria.fuzz: must be a table")
    unknown = sorted(set(fuzz) - set(FUZZ_KEYS))
    if unknown:
        _err(path, f"criteria.fuzz: unknown keys {unknown}; "
                   f"allowed: {list(FUZZ_KEYS)}")
    out = {}
    if "no_new_path_seconds" in fuzz:
        v = fuzz["no_new_path_seconds"]
        if isinstance(v, bool) or not isinstance(v, int) or v < 1:
            _err(path, "criteria.fuzz.no_new_path_seconds: "
                       "must be an integer of at least 1")
        out["no_new_path_seconds"] = v
    else:
        out["no_new_path_seconds"] = None
    if "stability" in fuzz:
        v = fuzz["stability"]
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v) or not 0 <= v <= 100:
            _err(path, "criteria.fuzz.stability: "
                       "must be a number from 0 to 100")
        out["stability"] = v
    else:
        out["stability"] = None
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
    return out


def _empty():
    return {k: [] for k in SCOPE_KEYS} | {
        "criteria": {"coverage": {k: None for k in COVERAGE_KEYS},
                     "fuzz": {"no_new_path_seconds": None,
                              "stability": None, "required": []}}}


def load(path):
    """The effective policy: the scope lists {"unanalysed": [...],
    "uncovered": [...], "untested": [...]} plus "criteria" holding
    {"coverage": {"lines": v|None, "branches": v|None,
    "functions": v|None}}. An absent file is the empty policy."""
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
    return {k: _scope_list(path, scope, k) for k in SCOPE_KEYS} | {
        "criteria": _criteria(path, cfg.get("criteria", {}))}


def emit(cfg):
    out = "".join(
        f"SCOPE_{k.upper()}={project_config._array(cfg[k])}\n"
        for k in SCOPE_KEYS)
    fuzz = cfg["criteria"]["fuzz"]
    nnp = fuzz["no_new_path_seconds"]
    stb = fuzz["stability"]
    stb_bp = (_stability_bp(stb) if stb is not None else None)
    out += (f"CRIT_FUZZ_NO_NEW_PATH="
            f"{shlex.quote(str(nnp) if nnp is not None else '')}\n"
            f"CRIT_FUZZ_STABILITY="
            f"{shlex.quote(_num(stb) if stb is not None else '')}\n"
            f"CRIT_FUZZ_STABILITY_BP="
            f"{shlex.quote(str(stb_bp) if stb_bp is not None else '')}\n"
            f"CRIT_FUZZ_REQUIRED={project_config._array(fuzz['required'])}\n")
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


def show(cfg):
    out = "".join(
        f"{k} = {project_config._toml_list(cfg[k])}\n"
        for k in SCOPE_KEYS)
    cov = cfg["criteria"]["coverage"]
    for k in COVERAGE_KEYS:
        v = cov[k]
        out += (f"criteria.coverage.{k} = "
                f"{_num(v) if v is not None else 'not set'}\n")
    fuzz = cfg["criteria"]["fuzz"]
    for k in ("no_new_path_seconds", "stability"):
        v = fuzz[k]
        out += (f"criteria.fuzz.{k} = "
                f"{_num(v) if v is not None else 'not set'}\n")
    out += ("criteria.fuzz.required = "
            f"{project_config._toml_list(fuzz['required'])}\n")
    return out


def main(argv):
    ap = argparse.ArgumentParser(
        prog="policy_config.py",
        description="Verifier policy for sw-audit from policy.toml")
    ap.add_argument("file", help="policy.toml file (may be absent)")
    ap.add_argument("--show", action="store_true",
                    help="print the effective policy")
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
    sys.stdout.write(show(cfg) if args.show else emit(cfg))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
