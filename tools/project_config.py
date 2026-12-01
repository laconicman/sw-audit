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

KEYS = ("name", "analyse", "cmake_args")
# A project name is path-like segments of [A-Za-z0-9_.-]; no empty
# segments, no leading/trailing slash. The ".." component is rejected
# separately below.
_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
# cmake_args entries are project options only: -D<name>[:<type>]=<value>
# with the types CMake documents. Anything else (-C, -P, -G, -U,
# --toolchain, bare words) could steer the configure away from the
# engine's instrumentation, so it is rejected.
_D_RE = re.compile(
    r"-D([A-Za-z_][A-Za-z0-9_]*)(?::(BOOL|STRING|PATH|FILEPATH|INTERNAL))?="
    r"(.*)")


class ConfigError(Exception):
    pass


def _err(path, msg):
    raise ConfigError(f"project description {path}: {msg}")


def _check_analyse(path, value):
    if not isinstance(value, list) or not value:
        _err(path, "analyse: must be a non-empty list of directory paths")
    out = []
    for item in value:
        if not isinstance(item, str):
            _err(path, f"analyse: entry {item!r} is not a string")
        if item.startswith("/"):
            _err(path, f"analyse: '{item}' is an absolute path")
        parts = item.split("/")
        if any(part in ("", ".", "..") for part in parts):
            _err(path, f"analyse: '{item}' is not a plain relative path")
        out.append(item)
    return out


def _check_cmake_args(path, value):
    if not isinstance(value, list):
        _err(path, "cmake_args: must be a list of strings")
    out = []
    for item in value:
        if not isinstance(item, str):
            _err(path, f"cmake_args: entry {item!r} is not a string")
        if "\n" in item or "\r" in item:
            _err(path, f"cmake_args: '{item}' contains a newline")
        if "$" in item or "`" in item:
            _err(path, f"cmake_args: '{item}' contains expansion syntax")
        m = _D_RE.fullmatch(item)
        if not m:
            _err(path, f"cmake_args: '{item}' is not "
                       "-D<name>[:<type>]=<value>")
        if m.group(1).startswith("CMAKE_"):
            _err(path, f"cmake_args: '{m.group(1)}' is reserved "
                       "for the engine")
        out.append(item)
    return out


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
    if "analyse" not in cfg:
        _err(path, "missing required key analyse")
    analyse = _check_analyse(path, cfg["analyse"])
    cmake_args = _check_cmake_args(path, cfg.get("cmake_args", []))
    return {"name": name, "analyse": analyse, "cmake_args": cmake_args}


def _array(values):
    return "(" + " ".join(shlex.quote(v) for v in values) + ")"


def emit(cfg):
    return (
        f"PROJECT_NAME={shlex.quote(cfg['name'])}\n"
        f"ANALYSE={_array(cfg['analyse'])}\n"
        f"CMAKE_ARGS={_array(cfg['cmake_args'])}\n"
    )


def _toml_list(values):
    import json
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def show(cfg):
    return (
        f"name = {cfg['name']}\n"
        f"analyse = {_toml_list(cfg['analyse'])}\n"
        f"cmake_args = {_toml_list(cfg['cmake_args'])}\n"
    )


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
