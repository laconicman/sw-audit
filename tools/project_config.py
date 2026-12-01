#!/usr/bin/env python3
"""Project description for sw-audit from project.toml.

Usage: project_config.py <file.toml> [--show]

Without --show prints bash assignments (shlex-quoted values), one per
line. With --show prints the effective configuration, one
"key = value" line per key. On any error prints
"project description <file>: ..." to stderr and exits 2.
"""

import argparse
import re
import shlex
import sys

try:
    import tomllib
except ImportError:  # Python older than 3.11 - tomllib is not in stdlib
    tomllib = None

KEYS = ("name",)
# A project name is path-like segments of [A-Za-z0-9_.-]; no empty
# segments, no leading/trailing slash. The ".." component is rejected
# separately below.
_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")


class ConfigError(Exception):
    pass


def _err(path, msg):
    raise ConfigError(f"project description {path}: {msg}")


def load(path):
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
    if "name" not in cfg:
        _err(path, "missing required key name")
    name = cfg["name"]
    if not isinstance(name, str):
        _err(path, "name: must be a string")
    if not _NAME_RE.fullmatch(name):
        _err(path, f"name: '{name}' is not a valid project name")
    if any(part == ".." for part in name.split("/")):
        _err(path, f"name: '{name}' contains a '..' component")
    return {"name": name}


def emit(cfg):
    return f"PROJECT_NAME={shlex.quote(cfg['name'])}\n"


def show(cfg):
    return f"name = {cfg['name']}\n"


def main(argv):
    ap = argparse.ArgumentParser(
        prog="project_config.py",
        description="Project description for sw-audit from project.toml")
    ap.add_argument("file", help="project.toml file")
    ap.add_argument("--show", action="store_true",
                    help="print the effective configuration")
    args = ap.parse_args(argv)

    if tomllib is None:
        print(f"project description {args.file}: Python 3.11 or newer "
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
