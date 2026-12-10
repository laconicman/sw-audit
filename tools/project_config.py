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

KEYS = ("name", "analyse", "cmake_args", "ingest", "fuzz")
INGEST_FORMATS = ("diagnostics-text", "junit", "cobertura",
                  "llvm-cov-text")
# the formats that measure coverage; only they may declare same_as
COVERAGE_FORMATS = ("cobertura", "llvm-cov-text")
# An [[ingest]] check name may not collide with an engine step or
# command; kept in sync with STATUS_STEPS in lib/common.sh by hand -
# this tool cannot read the bash arrays.
INGEST_RESERVED = frozenset(
    "versions probe build cppcheck tidy test cov san fuzz symbols scope "
    "criteria accepted provenance all record compare ingest".split())
_CHECK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]*")
# A [[fuzz]] target name has the check-name shape; it is not a step,
# so it may not collide with one but is held to the same alphabet.
# Harness entries are C/C++ source paths under --vav; link is the
# CMake library target the harness links to, written into a generated
# CMake file as data, so it is held to CMake's target-name alphabet.
# functions names the functions a campaign's corpus coverage is
# measured against: a C identifier, or C++-style qualified segments
# (scope ::, ~ for destructors) - no signature, no spaces.
_FUZZ_HARNESS_RE = re.compile(r"[A-Za-z0-9_./+-]+\.(?:c|cc|cpp|cxx)")
_FUZZ_LINK_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_.+-]*(::[A-Za-z0-9_.+-]+)*")
_FUZZ_FUNCTION_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_~][A-Za-z0-9_]*)*")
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


def _err(path, msg, label="project description"):
    raise ConfigError(f"{label} {path}: {msg}")


def _rel_path(path, key, item, label="project description"):
    """One plain relative path entry: string, not absolute, no empty,
    '.' or '..' components. label names the file kind in errors so
    tools/policy_config.py can reuse this for policy.toml."""
    if not isinstance(item, str):
        _err(path, f"{key}: entry {item!r} is not a string", label)
    if item.startswith("/"):
        _err(path, f"{key}: '{item}' is an absolute path", label)
    parts = item.split("/")
    if any(part in ("", ".", "..") for part in parts):
        _err(path, f"{key}: '{item}' is not a plain relative path",
             label)
    return item


def _check_analyse(path, value):
    if not isinstance(value, list) or not value:
        _err(path, "analyse: must be a non-empty list of directory paths")
    return [_rel_path(path, "analyse", item) for item in value]


def _check_ingest(path, value):
    """The [[ingest]] array of tables: each entry names a foreign
    check, its report format and the report's path relative to the
    foreign report folder (--from)."""
    if not isinstance(value, list):
        _err(path, "ingest: must be a list of tables")
    out = []
    seen = set()
    earlier = {}  # check -> format, for same_as targets
    for i, entry in enumerate(value):
        if not isinstance(entry, dict):
            _err(path, f"ingest: entry {i} is not a table")
        keys = set(entry)
        if not {"check", "format", "report"} <= keys \
                or not keys <= {"check", "format", "report", "tools",
                                "same_as"}:
            _err(path, f"ingest: entry {i} must have the keys check, "
                       "format, report and optional tools, same_as")
        check = entry["check"]
        if not isinstance(check, str) \
                or not _CHECK_NAME_RE.fullmatch(check):
            _err(path, f"ingest: check {check!r} is not a valid name")
        if check in INGEST_RESERVED:
            _err(path, f"ingest: check '{check}' is reserved")
        if check in seen:
            _err(path, f"ingest: duplicate check '{check}'")
        seen.add(check)
        fmt = entry["format"]
        if fmt not in INGEST_FORMATS:
            _err(path, f"ingest: format {fmt!r} is not one of "
                       f"{list(INGEST_FORMATS)}")
        report = _rel_path(path, f"ingest entry {i} report",
                           entry["report"])
        if any(ord(c) < 32 or ord(c) == 127 for c in report):
            _err(path, f"ingest: report {report!r} contains a "
                       "control character")
        tools = entry.get("tools")
        if tools is not None:
            tools = _rel_path(path, f"ingest entry {i} tools", tools)
            if any(ord(c) < 32 or ord(c) == 127 for c in tools):
                _err(path, f"ingest: tools {tools!r} contains a "
                           "control character")
        same_as = entry.get("same_as")
        if same_as is not None:
            if not isinstance(same_as, str):
                _err(path, f"ingest: entry {i} same_as {same_as!r} "
                           "is not a string")
            if fmt not in COVERAGE_FORMATS:
                _err(path, f"ingest: entry {i} same_as requires a "
                           f"coverage format, got {fmt!r}")
            if earlier.get(same_as) not in COVERAGE_FORMATS:
                _err(path, f"ingest: entry {i} same_as {same_as!r} "
                           "does not name an earlier coverage check")
        out.append({"check": check, "format": fmt, "report": report,
                    "tools": tools, "same_as": same_as})
        earlier[check] = fmt
    return out


def _check_fuzz(path, value):
    """The [[fuzz]] array of tables: verifier fuzz targets whose
    corpus and stored crash inputs the fuzz step replays under the
    sanitizers. Harness paths are relative to --vav; corpus, crashes
    and the optional AFL dictionary likewise."""
    if not isinstance(value, list):
        _err(path, "fuzz: must be a list of tables")
    out = []
    seen = set()
    for i, entry in enumerate(value):
        if not isinstance(entry, dict):
            _err(path, f"fuzz: entry {i} is not a table")
        keys = set(entry)
        if not {"target", "harness", "link", "corpus"} <= keys \
                or not keys <= {"target", "harness", "link", "corpus",
                                "crashes", "dict", "functions"}:
            _err(path, f"fuzz: entry {i} must have the keys target, "
                       "harness, link, corpus and optional crashes, "
                       "dict, functions")
        target = entry["target"]
        if not isinstance(target, str) \
                or not _CHECK_NAME_RE.fullmatch(target):
            _err(path, f"fuzz: target {target!r} is not a valid name")
        if target in seen:
            _err(path, f"fuzz: duplicate target '{target}'")
        seen.add(target)
        harness = entry["harness"]
        if not isinstance(harness, list) or not harness:
            _err(path, f"fuzz: target '{target}' harness must be a "
                       "non-empty list")
        harness = [
            _rel_path(path, f"fuzz target '{target}' harness", h)
            for h in harness]
        for h in harness:
            if not _FUZZ_HARNESS_RE.fullmatch(h):
                _err(path, f"fuzz: harness '{h}' of target '{target}' "
                           "is not a .c, .cc, .cpp or .cxx file")
        link = entry["link"]
        if not isinstance(link, str) \
                or not _FUZZ_LINK_RE.fullmatch(link):
            _err(path, f"fuzz: target '{target}' link {link!r} is not "
                       "a valid CMake target name")
        corpus = _rel_path(path, f"fuzz target '{target}' corpus",
                           entry["corpus"])
        if any(ord(c) < 32 or ord(c) == 127 for c in corpus):
            _err(path, f"fuzz: corpus {corpus!r} contains a control "
                       "character")
        crashes = entry.get("crashes")
        if crashes is not None:
            crashes = _rel_path(path, f"fuzz target '{target}' "
                                "crashes", crashes)
            if any(ord(c) < 32 or ord(c) == 127 for c in crashes):
                _err(path, f"fuzz: crashes {crashes!r} contains a "
                           "control character")
        dictionary = entry.get("dict")
        if dictionary is not None:
            dictionary = _rel_path(path, f"fuzz target '{target}' "
                                   "dict", dictionary)
            if any(ord(c) < 32 or ord(c) == 127 for c in dictionary):
                _err(path, f"fuzz: dict {dictionary!r} contains a "
                           "control character")
        functions = entry.get("functions")
        if functions is not None:
            if not isinstance(functions, list) or not functions:
                _err(path, f"fuzz: target '{target}' functions must "
                           "be a non-empty list")
            fseen = set()
            for fn in functions:
                if not isinstance(fn, str) \
                        or not _FUZZ_FUNCTION_RE.fullmatch(fn):
                    _err(path, f"fuzz: target '{target}' function "
                               f"{fn!r} is not a valid name")
                if fn in fseen:
                    _err(path, f"fuzz: target '{target}' duplicate "
                               f"function '{fn}'")
                fseen.add(fn)
        out.append({"target": target, "harness": harness,
                    "link": link, "corpus": corpus,
                    "crashes": crashes, "dict": dictionary,
                    "functions": functions})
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
        if m.group(1).startswith(("CMAKE_", "SWA_")):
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
    ingest = _check_ingest(path, cfg.get("ingest", []))
    fuzz = _check_fuzz(path, cfg.get("fuzz", []))
    return {"name": name, "analyse": analyse, "cmake_args": cmake_args,
            "ingest": ingest, "fuzz": fuzz}


def _array(values):
    return "(" + " ".join(shlex.quote(v) for v in values) + ")"


def emit(cfg):
    return (
        f"PROJECT_NAME={shlex.quote(cfg['name'])}\n"
        f"ANALYSE={_array(cfg['analyse'])}\n"
        f"CMAKE_ARGS={_array(cfg['cmake_args'])}\n"
        f"INGEST_CHECKS={_array([e['check'] for e in cfg['ingest']])}\n"
        f"INGEST_FORMATS={_array([e['format'] for e in cfg['ingest']])}\n"
        f"INGEST_REPORTS={_array([e['report'] for e in cfg['ingest']])}\n"
        f"INGEST_TOOLS={_array([e['tools'] or '' for e in cfg['ingest']])}\n"
        f"INGEST_SAME_AS={_array([e['same_as'] or '' for e in cfg['ingest']])}\n"
        f"FUZZ_TARGETS={_array([e['target'] for e in cfg['fuzz']])}\n"
        f"FUZZ_LINKS={_array([e['link'] for e in cfg['fuzz']])}\n"
        f"FUZZ_CORPORA={_array([e['corpus'] for e in cfg['fuzz']])}\n"
        f"FUZZ_CRASHES={_array([e['crashes'] or '' for e in cfg['fuzz']])}\n"
        f"FUZZ_DICTS={_array([e['dict'] or '' for e in cfg['fuzz']])}\n"
        # functions is a per-target list; it is emitted comma-joined
        # (the name alphabet has no comma) for corpus_cov.py's
        # --functions a,b,... form, '' when the target declares none
        f"FUZZ_FUNCTIONS={_array([','.join(e['functions'])
                                 if e['functions'] else ''
                                 for e in cfg['fuzz']])}\n"
    )


def _toml_list(values):
    import json
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def show(cfg):
    import json
    out = (
        f"name = {cfg['name']}\n"
        f"analyse = {_toml_list(cfg['analyse'])}\n"
        f"cmake_args = {_toml_list(cfg['cmake_args'])}\n"
    )
    for e in cfg["ingest"]:
        line = ("ingest = {check = %s, format = %s, report = %s"
                % (json.dumps(e["check"]), json.dumps(e["format"]),
                   json.dumps(e["report"])))
        if e["tools"] is not None:
            line += ", tools = %s" % json.dumps(e["tools"])
        if e["same_as"] is not None:
            line += ", same_as = %s" % json.dumps(e["same_as"])
        out += line + "}\n"
    for e in cfg["fuzz"]:
        line = ("fuzz = {target = %s, harness = %s, link = %s, "
                "corpus = %s" % (json.dumps(e["target"]),
                                 _toml_list(e["harness"]),
                                 json.dumps(e["link"]),
                                 json.dumps(e["corpus"])))
        if e["crashes"] is not None:
            line += ", crashes = %s" % json.dumps(e["crashes"])
        if e["dict"] is not None:
            line += ", dict = %s" % json.dumps(e["dict"])
        if e["functions"] is not None:
            line += ", functions = %s" % _toml_list(e["functions"])
        out += line + "}\n"
    return out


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
