#!/usr/bin/env python3
"""Verifier policy for sw-audit from policy.toml.

Usage: policy_config.py <file.toml> [--show]

policy.toml sits in --vav beside project.toml and bounds the scope
step's three file lists (unanalysed, uncovered, untested). It is
optional: an absent file means every bound is empty. The key set is
closed - top level only [scope], inside it only those three keys, each
an optional list of plain relative paths validated exactly like
project.toml's path entries (project_config._rel_path). An entry
tolerates the file equal to it or every file under it as a directory;
there are no globs.

Without --show prints bash assignments (shlex-quoted values), one per
line: SCOPE_UNANALYSED, SCOPE_UNCOVERED, SCOPE_UNTESTED. With --show
prints the effective lists, one "key = value" line each. On any error
prints "verifier policy <file>: ..." to stderr and exits 2.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import project_config  # noqa: E402

try:
    import tomllib
except ImportError:  # Python older than 3.11 - tomllib is not in stdlib
    tomllib = None

KEYS = ("scope",)
SCOPE_KEYS = ("unanalysed", "uncovered", "untested")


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


def load(path):
    """The effective policy: {"unanalysed": [...], "uncovered": [...],
    "untested": [...]}. An absent file is the empty policy."""
    if not os.path.lexists(path):
        return {k: [] for k in SCOPE_KEYS}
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
    return {k: _scope_list(path, scope, k) for k in SCOPE_KEYS}


def emit(cfg):
    return "".join(
        f"SCOPE_{k.upper()}={project_config._array(cfg[k])}\n"
        for k in SCOPE_KEYS)


def show(cfg):
    return "".join(
        f"{k} = {project_config._toml_list(cfg[k])}\n"
        for k in SCOPE_KEYS)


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
