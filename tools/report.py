#!/usr/bin/env python3
"""Render a Markdown draft report of one sealed 'all' run.

Usage: report.py --from RESULTS --vav SNAPSHOT --out DIR [--job FILE]

The input is an unpacked, completed 'all' results directory plus the
V&V snapshot it was bound to - never a live checkout. report_reader
proves the run internally consistent first; this tool then builds one
deterministic sw-audit.report/1 projection from the verified records
and evidence only, renders the fixed Russian template
report/REPORT.md.j2 and publishes REPORT.md and report.json into a
new --out directory. A recorded FAIL, FINDINGS or ERROR is a valid
input: the draft preserves the recorded verdict and exit code and the
command still exits 0. Nothing is re-run and no measurement is
re-evaluated; local consistency is checked, authenticity is not
proven. --job FILE optionally supplies a separately kept JSON
description of the launch (pipeline, runner, account, image); the
commits it names must equal the ids the run recorded, and the file
itself is not part of the run's evidence - only its sha256 is kept.
Rendering needs jinja2 and jsonschema - report-only
dependencies the producers never import.
"""

import argparse
import datetime
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

if __name__ == "__main__":  # leave the engine directory unchanged
    sys.dont_write_bytecode = True

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import accepted_config  # noqa: E402
import documents_config  # noqa: E402
import junit_summary  # noqa: E402
import policy_config  # noqa: E402
import record  # noqa: E402
import report_reader  # noqa: E402

try:
    import jinja2  # noqa: E402
except ImportError:
    jinja2 = None

try:
    import tomllib  # noqa: E402
except ImportError:  # Python older than 3.11
    tomllib = None

ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_DIR = os.path.join(ENGINE_DIR, "report")
TEMPLATE_NAME = "REPORT.md.j2"

# the JUnit report each dynamic step records, by step name
JUNIT_FILES = {"test": "tests/unit.xml",
               "cov": "coverage/tests.xml",
               "san": "tests/san.xml"}
# the findings list each static-analysis producer records
FINDINGS_FILES = {"build": "findings/build.jsonl",
                  "cppcheck": "findings/cppcheck.jsonl",
                  "tidy": "findings/tidy.jsonl",
                  "fuzz": "findings/fuzz.jsonl"}
FINDING_KEYS = ("fingerprint", "tool", "rule", "file", "line", "col",
                "message")
FINDING_FP = re.compile(r"[0-9a-f]{32}")
COVERAGE_KEYS = ("lines", "branches", "functions")
# the criteria step's evidence carries the per-metric verdicts its
# record metrics only count: 'coverage <key>: C/T (P.PP %),
# criterion >= T %: not met'; the threshold prints through
# policy_config._num, whose repr can be exponent form (1e-05)
CRITERIA_SUMMARY = "logs/criteria-summary.txt"
CRITERIA_UNMET_RE = re.compile(
    r"^coverage (lines|branches|functions): (\d+)/(\d+) "
    r"\([^()]*\), criterion >= "
    r"([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?) %: not met$")
# the launch facts a --job description may carry, and the commit
# bindings that tie it to the run
JOB_FACTS = ("image", "pipeline", "source", "started_by", "runner")
JOB_COMMITS = ("engine", "target", "vav")
# a recorded UTC timestamp: versions.txt's first line, nothing else
TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

_MD_ESCAPES = (("\\", "\\\\"), ("`", "\\`"), ("*", "\\*"),
               ("_", "\\_"), ("[", "\\["), ("]", "\\]"),
               ("|", "\\|"), ("~", "\\~"))


def md_escape(value):
    """One Markdown-escaping filter for every dynamic string: control
    characters and line breaks collapse to a space, HTML metacharacters
    become entities and Markdown punctuation is backslash-escaped, so
    no untrusted text can form markup, a table cell break, a code span
    or a link. A leading list/heading trigger is escaped too."""
    s = "" if value is None else str(value)
    s = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", s)
    s = html.escape(s, quote=False)
    for char, repl in _MD_ESCAPES:
        s = s.replace(char, repl)
    if s[:1] in ("-", "+", "=", "#"):
        s = "\\" + s
    else:
        m = re.match(r"^\d+[.)]", s)
        if m:
            s = s[:m.end() - 1] + "\\" + s[m.end() - 1:]
    return s


def md_code(value):
    """A Markdown code span for a dynamic string: nothing is
    backslash-escaped, because a code span shows backslashes
    literally; control characters collapse to a space and the
    delimiter is one backtick longer than any run inside."""
    s = "" if value is None else str(value)
    s = re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", s)
    fence = "`" * (max((len(m) for m in re.findall(r"`+", s)),
                       default=0) + 1)
    pad = " " if s[:1] == "`" or s[-1:] == "`" else ""
    return f"{fence}{pad}{s}{pad}{fence}"


def md_table_code(value):
    """md_code for a table cell: a pipe splits the row even inside
    a code span, and a table shows the escaped form as a pipe."""
    return md_code(value).replace("|", "\\|")


# the bound on a failed or errored case's output in report.json and
# appendix В: the first OUTPUT_MAX_LINES lines, then at most
# OUTPUT_MAX_CHARS characters
OUTPUT_MAX_LINES = 40
OUTPUT_MAX_CHARS = 4000

_ANSI_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def native_text(value):
    """Tool-reported text normalised for report.json: CRLF/CR and
    U+2028/U+2029 become LF, ANSI CSI sequences are stripped, every
    remaining control character other than LF and tab becomes a
    space, each line loses its trailing whitespace and blank edges
    are dropped."""
    s = "" if value is None else str(value)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    s = s.replace("\u2028", "\n").replace("\u2029", "\n")
    s = _ANSI_CSI.sub("", s)
    s = _CONTROL.sub(" ", s)
    lines = [line.rstrip() for line in s.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines)


def native_message(value):
    """-> native_text collapsed to one line, for a case's message."""
    return re.sub(r"\s+", " ", native_text(value)).strip()


def _bounded_output(text):
    """-> (text, truncated): the first OUTPUT_MAX_LINES lines, then
    at most OUTPUT_MAX_CHARS characters; truncated is set when
    either cut applied."""
    lines = text.split("\n")
    truncated = len(lines) > OUTPUT_MAX_LINES
    text = "\n".join(lines[:OUTPUT_MAX_LINES])
    if len(text) > OUTPUT_MAX_CHARS:
        text = text[:OUTPUT_MAX_CHARS]
        truncated = True
    return text, truncated


def _element_text(elem):
    """-> the joined text of an element's content, '' when absent."""
    return "".join(elem.itertext()) if elem is not None else ""


def md_fence(value):
    """A complete fenced code block for multi-line text: the fence is
    backticks one longer than the longest run inside (at least 3),
    no info string, the text ends with exactly one newline before
    the closing fence."""
    s = "" if value is None else str(value)
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    fence = "`" * max(3, longest + 1)
    return fence + "\n" + s.rstrip("\n") + "\n" + fence


def finding_line(finding):
    """-> one physical line 'file:line[:col]: message' of a finding
    for appendix Б; the column is omitted when 0 and every control
    character or line separator collapses to a single space."""
    col = ":%d" % finding["col"] if finding["col"] else ""
    s = "%s:%s%s: %s" % (finding["file"], finding["line"], col,
                         finding["message"])
    return re.sub(r"[\x00-\x1f\x7f\u2028\u2029]+", " ", s)


def finding_groups(findings, step):
    """-> [(rule, rows)] of one findings step for appendix Б: the
    rules sorted by name, each rule's rows sorted by (file, line,
    col, fingerprint)."""
    groups = {}
    for f in findings:
        if f["step"] == step:
            groups.setdefault(f["rule"], []).append(f)
    return [(rule, sorted(rows, key=_finding_order))
            for rule, rows in sorted(groups.items())]


def _finding_order(f):
    return (f["file"], f["line"], f["col"], f["fingerprint"])


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _junit_cases(root, path, step, source):
    """-> (cases, totals) of one parsed JUnit document, in document
    order. cases carry the suite path (the names of the enclosing
    testsuite elements), class, name, 1-based occurrence per
    (suite path, class, name) inside this step's report and the
    locator; totals are (tests, failures, errors, skipped) counted
    with the same verdict logic junit_summary uses."""
    cases = []
    occ = {}
    doc_index = 0
    totals = [0, 0, 0, 0]

    def walk(elem, suites):
        nonlocal doc_index
        path_suites = suites
        if _local(elem.tag) == "testsuite":
            path_suites = suites + [elem.get("name") or ""]
        if _local(elem.tag) == "testcase":
            doc_index += 1
            cls = elem.get("classname") or ""
            case_name = elem.get("name") or "?"
            key = (tuple(path_suites), cls, case_name)
            occ[key] = occ.get(key, 0) + 1
            verdict = junit_summary.case_verdict(elem)
            totals[0] += 1
            if verdict == "failed":
                totals[1] += 1
            elif verdict == "error":
                totals[2] += 1
            elif verdict == "skipped":
                totals[3] += 1
            case = {
                "source": source, "step": step,
                "suite": list(path_suites),
                "class": cls, "name": case_name,
                "occurrence": occ[key],
                "status": verdict,
                "path": path,
                "locator": f"{path}#testcase[{doc_index}]"}
            if verdict in ("failed", "error"):
                _case_outcome(elem, case)
            cases.append(case)
            return
        for child in elem:
            walk(child, path_suites)

    walk(root, [])
    return cases, tuple(totals)


def _case_outcome(elem, case):
    """Add the message/output keys of a failed or errored testcase:
    the message attribute of the first <failure>/<error> child in
    document order collapsed to one line, and the testcase's own
    <system-out> text - or that child's body when the case carries
    no system-out of its own - sanitised and bounded. A testsuite's
    system-out is not read."""
    outcome = None
    system_out = None
    for child in elem:
        kind = _local(child.tag)
        if outcome is None and kind in ("failure", "error"):
            outcome = child
        if system_out is None and kind == "system-out":
            system_out = child
    if outcome is not None:
        message = native_message(outcome.get("message"))
        if message:
            case["message"] = message
    out, truncated = _bounded_output(native_text(
        _element_text(system_out)))
    if not out:
        out, truncated = _bounded_output(native_text(
            _element_text(outcome)))
    if out:
        case["output"] = out
        case["output_truncated"] = truncated


def _config_file(vav, name):
    """-> the path of a snapshot config file after proving it is not
    a symlink or a non-regular file; None when absent (the optional
    configs may be absent, project.toml's name then stays unknown)."""
    path = os.path.join(vav, name)
    if os.path.islink(path):
        raise record.RecordError(f"{name} is a symlink")
    if os.path.lexists(path) and not os.path.isfile(path):
        raise record.RecordError(f"{name} is not a regular file")
    return path if os.path.isfile(path) else None


def load_configs(vav):
    """-> (project name or None, policy, accepted entries,
    documents) of the verified snapshot. project.toml gives only the
    optional name via tomllib; policy.toml, accepted.toml and
    documents.toml go through the producers' own loaders, absent
    file meaning empty."""
    if tomllib is None:
        raise record.RecordError(
            "Python 3.11 or newer is required - tomllib")
    project = None
    ppath = _config_file(vav, "project.toml")
    if ppath is not None:
        try:
            with open(ppath, "rb") as fh:
                cfg = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise record.RecordError(
                f"cannot parse project.toml: {exc}")
        name = cfg.get("name") if isinstance(cfg, dict) else None
        if isinstance(name, str) and name:
            project = name
    # the optional configs may be absent - the loaders give the empty
    # policy / no accepted list / no documents - but a symlinked or
    # non-regular one is refused before any read; legacy=True
    # because snapshots verified before grounds were required carry
    # the old forms
    _config_file(vav, "policy.toml")
    _config_file(vav, "accepted.toml")
    _config_file(vav, "documents.toml")
    try:
        policy = policy_config.load(os.path.join(vav, "policy.toml"),
                                    legacy=True)
        accepted = accepted_config.load(
            os.path.join(vav, "accepted.toml"), legacy=True)
        documents = documents_config.load(
            os.path.join(vav, "documents.toml"))
    except (policy_config.ConfigError,
            accepted_config.ConfigError,
            documents_config.ConfigError) as exc:
        raise record.RecordError(str(exc))
    return project, policy, accepted, documents


def step_records(run):
    """-> {step: record} of the run's embedded step records."""
    return {rec["step"]: rec for rec in run["steps"]}


def step_evidence(rec):
    """-> {path: entry} of one record's evidence."""
    return {e["path"]: e for e in rec["evidence"]}


def _gap(field, level, subject, state, reason, role, locator):
    return {"field": field, "level": level, "subject": subject,
            "state": state, "reason": reason, "role": role,
            "locator": locator}


def standing_gaps(passport_reason=None, documents=()):
    """The gaps every draft carries: inputs the generator was never
    given, stated as not provided - never as claims of absence. The
    approved-plan gap is emitted unless documents.toml lists both a
    plan and a test specification, the bench-justification gap
    unless it lists a bench-justification, and the tool-passports gap
    only when a recorded tool has no passport (or the run recorded
    no tools); passport_reason is its reason then, None when every
    tool has one."""
    kinds = {d["kind"] for d in documents}
    gaps = []
    if not {"plan", "test-specification"} <= kinds:
        gaps.append(_gap("document.approved_plan", "document",
                         "утверждённый план верификации и спецификация "
                         "испытаний",
                         "not_provided",
                         "не предоставлены средствам генерации "
                         "отчёта",
                         "группа верификации", None))
    gaps.append(_gap("document.test_values", "document",
                     "входные данные, ожидаемые и фактические результаты "
                     "тестов",
                     "not_provided",
                     "генератору отчёта не переданы данные о входных "
                     "значениях, ожидаемых и фактических результатах каждого "
                     "теста",
                     "верификатор", None))
    if "bench-justification" not in kinds:
        gaps.append(_gap("document.bench_justification", "document",
                         "обоснование выбора средств и стенда",
                         "not_provided",
                         "не предоставлено генератору отчёта",
                         "верификатор", None))
    if passport_reason is not None:
        gaps.append(_gap("document.tool_passports", "document",
                         "паспорта инструментов",
                         "not_provided",
                         passport_reason,
                         "верификатор", None))
    gaps.append(_gap("document.signed_conclusion", "document",
                     "подписанное заключение группы верификации",
                     "not_provided",
                     "не предоставлено генератору отчёта",
                     "группа верификации", None))
    return gaps


def recorded_utc(results, run):
    """-> the recorded UTC timestamp of logs/versions.txt, only when
    the file is evidence of the versions step and its first line is a
    valid YYYY-MM-DDTHH:MM:SSZ; None otherwise. The current time is
    never used."""
    rec = step_records(run).get("versions")
    if rec is None or rec.get("verdict") == "ERROR":
        return None
    if "logs/versions.txt" not in step_evidence(rec):
        return None
    path = os.path.join(results, "logs", "versions.txt")
    try:
        with open(path, encoding="utf-8") as fh:
            first = fh.readline().rstrip("\n")
    except OSError:
        return None
    if not TIMESTAMP_RE.fullmatch(first):
        return None
    try:
        datetime.datetime.strptime(first, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return first


TREE_GIT_RE = re.compile(
    r"tree git ([0-9a-f]{40}|[0-9a-f]{64})")
VAV_GIT_RE = re.compile(
    r"vav git ([0-9a-f]{40}|[0-9a-f]{64})")


def provenance_git(results, run):
    """-> {"tree_git": ..., "vav_git": ...}: the git object ids of
    the hash-verified provenance.txt when the provenance step is
    OK, matched as strict full lines only - a 40- or 64-hex object
    id after "tree git"/"vav git", nothing guessed, None when the
    line is absent or the step did not complete."""
    out = {"tree_git": None, "vav_git": None}
    rec = step_records(run).get("provenance")
    if rec is None or rec.get("verdict") != "OK":
        return out
    path = os.path.join(results, "provenance.txt")
    try:
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.rstrip("\r\n")
                m = TREE_GIT_RE.fullmatch(line)
                if m and out["tree_git"] is None:
                    out["tree_git"] = m.group(1)
                m = VAV_GIT_RE.fullmatch(line)
                if m and out["vav_git"] is None:
                    out["vav_git"] = m.group(1)
    except OSError as exc:
        raise record.RecordError(
            f"cannot read provenance.txt: {exc}")
    return out


def collect_cases(results, run, names):
    """-> (cases, gaps): the JUnit cases of the test/cov/san steps.
    A missing record is already a missing-step gap; an ERROR record
    is not held to a parseable detail; a detail file absent from the
    step's evidence is a gap, a malformed or contradictory one is
    invalid."""
    cases = []
    gaps = []
    recs = step_records(run)
    for step in names:
        rel = JUNIT_FILES.get(step)
        if rel is None:
            continue
        rec = recs.get(step)
        if rec is None or rec.get("verdict") == "ERROR":
            continue
        entry = step_evidence(rec).get(rel)
        if entry is None:
            gaps.append(_gap(
                "run.missing_detail", "run", step, "missing",
                f"файл {rel} не входит в свидетельства шага",
                "оператор",
                f"records/{step}.json#evidence"))
            continue
        path = os.path.join(results, rel)
        try:
            root = ET.parse(path).getroot()
        except (OSError, ET.ParseError) as exc:
            raise record.RecordError(
                f"malformed JUnit report {rel}: {exc}")
        step_cases, totals = _junit_cases(root, rel, step,
                                          run["run_id"])
        metrics = rec.get("metrics") or {}
        labels = ("tests", "failures", "errors", "skipped")
        for got, label in zip(totals, labels):
            if label in metrics and metrics[label] != got:
                raise record.RecordError(
                    f"{rel} totals disagree with record {step} "
                    f"metric {label}")
        cases.extend(step_cases)
    return cases, gaps


def _finding_row(line, rel, lineno):
    """One JSONL row of a findings file -> the validated row dict.
    Rows end on LF only - findings.py documents the same rule, a
    message may still carry VT/FF/U+2028 that splitlines() would
    break on - so the caller iterates the file object, never
    splitlines(). The row must be exactly the seven finding keys
    with a 32-hex fingerprint, string tool/rule/file/message and
    non-negative integer line/col (a bool is not an int here)."""
    try:
        row = json.loads(
            line, object_pairs_hook=report_reader.no_duplicates,
            parse_float=report_reader.no_float,
            parse_constant=report_reader.no_float)
    except (record.RecordError, json.JSONDecodeError) as exc:
        raise record.RecordError(
            f"malformed findings row {rel}:{lineno}: {exc}")
    if not isinstance(row, dict) or set(row) != set(FINDING_KEYS):
        raise record.RecordError(
            f"malformed findings row {rel}:{lineno}: "
            "keys are not exactly the finding keys")
    fp = row["fingerprint"]
    if not isinstance(fp, str) or FINDING_FP.fullmatch(fp) is None:
        raise record.RecordError(
            f"malformed findings row {rel}:{lineno}: "
            "fingerprint is not 32 lowercase hex digits")
    for key in ("tool", "rule", "file", "message"):
        if not isinstance(row[key], str):
            raise record.RecordError(
                f"malformed findings row {rel}:{lineno}: "
                f"{key} is not a string")
    for key in ("line", "col"):
        if type(row[key]) is not int or row[key] < 0:
            raise record.RecordError(
                f"malformed findings row {rel}:{lineno}: "
                f"{key} is not a non-negative integer")
    return row


def check_accepted_counts(recs, findings, counts):
    """When all four producer lists parsed and the accepted record
    reported its metrics, the bookkeeping must add up: total rows,
    rows decided a known defect, rows decided otherwise and the
    rows still new. A conflict means the inputs disagree - refuse;
    counts the record never reported are never invented."""
    if any(counts[step] is None for step in record.FINDINGS_STEPS):
        return
    rec = recs.get("accepted")
    metrics = rec.get("metrics") if rec is not None else None
    if not isinstance(metrics, dict):
        return
    need = ("findings", "known_defects", "accepted", "new")
    if any(type(metrics.get(key)) is not int for key in need):
        return
    decided = [f for f in findings if "decision" in f]
    defect = sum(1 for f in decided if f["decision"] == "defect")
    got = {"findings": len(findings),
           "known_defects": defect,
           "accepted": len(decided) - defect,
           "new": len(findings) - len(decided)}
    for key in need:
        if got[key] != metrics[key]:
            raise record.RecordError(
                f"accepted metric {key}={metrics[key]} disagrees "
                f"with the findings lists ({got[key]})")


def collect_findings(results, run, accepted_entries,
                     accepted_evaluated):
    """-> (findings, gaps, counts): the native JSONL rows of the
    findings producers, every field preserved plus
    source/step/path/locator. counts maps each producer to its row
    count, None until its verified list parsed - an absent, ERROR
    or unlisted artifact is not a zero. A recorded decision and
    reason of the verifier's frozen list is attached only on a full
    fingerprint match whose tool, rule and file agree - never a
    reclassification; a fingerprint hit on disagreeing fields is
    refused."""
    findings = []
    gaps = []
    counts = {}
    recs = step_records(run)
    by_fp = ({e["fingerprint"]: e for e in accepted_entries}
             if accepted_evaluated else {})
    for step in record.FINDINGS_STEPS:
        rel = FINDINGS_FILES[step]
        counts[step] = None
        rec = recs.get(step)
        if rec is None or rec.get("verdict") == "ERROR":
            continue
        entry = step_evidence(rec).get(rel)
        if entry is None:
            gaps.append(_gap(
                "run.missing_detail", "run", step, "missing",
                f"файл {rel} не входит в свидетельства шага",
                "оператор",
                f"records/{step}.json#evidence"))
            continue
        path = os.path.join(results, rel)
        rows = []
        try:
            with open(path, encoding="utf-8") as fh:
                for lineno, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    rows.append((lineno, _finding_row(line, rel,
                                                      lineno)))
        except OSError as exc:
            raise record.RecordError(
                f"cannot read findings {rel}: {exc}")
        metrics = rec.get("metrics") or {}
        if "findings" in metrics and metrics["findings"] != len(rows):
            raise record.RecordError(
                f"{rel} row count disagrees with record {step} "
                "metric findings")
        counts[step] = len(rows)
        for lineno, row in rows:
            item = dict(row)
            item.update({"source": run["run_id"], "step": step,
                         "path": rel,
                         "locator": f"{rel}#row[{lineno}]"})
            entry = by_fp.get(row["fingerprint"])
            if entry is not None:
                if entry["tool"] != row["tool"] \
                        or entry["rule"] != row["rule"] \
                        or entry["file"] != row["file"]:
                    raise record.RecordError(
                        f"accepted entry for fingerprint "
                        f"{row['fingerprint']} disagrees with "
                        f"{rel}:{lineno} on tool/rule/file")
                item["decision"] = entry["decision"]
                item["reason"] = entry["reason"]
                item["date"] = entry["date"]
                item["ref"] = entry["ref"]
                item["statement"] = entry["statement"]
            findings.append(item)
    check_accepted_counts(recs, findings, counts)
    return findings, gaps, counts


def criteria_unmet(results, run):
    """-> the criteria step's per-metric unmet outcomes in summary
    order: the record metrics are aggregate counts only, so the
    per-metric outcome lives in the step's own
    criteria-summary.txt, parsed for its 'not met' lines. [] when
    the step did not FAIL or the evidence carries no such line."""
    rec = step_records(run).get("criteria")
    if rec is None or rec.get("verdict") not in ("FAIL", "ERROR"):
        return []
    if CRITERIA_SUMMARY not in step_evidence(rec):
        return []
    path = os.path.join(results, CRITERIA_SUMMARY)
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError as exc:
        raise record.RecordError(
            f"cannot read criteria summary: {exc}")
    out = []
    for line in lines:
        m = CRITERIA_UNMET_RE.match(line)
        if m:
            out.append({"metric": m.group(1),
                        "covered": int(m.group(2)),
                        "total": int(m.group(3)),
                        "threshold": m.group(4)})
    return out


def collect_open_items(results, run, cases, findings):
    """-> open_items[]: what section 2 must name - JUnit cases that
    neither passed nor were skipped, known defects matched this
    run, unmet coverage criteria, scope files beyond the
    allowances and findings still without a verifier decision,
    then one generic item per recorded step whose verdict is not
    OK and per declared missing step that no specific kind already
    names. Kinds come in the fixed order test_failed, known_defect,
    criterion_unmet, scope_excess, new_findings, step_not_ok,
    step_missing; ids З-1, З-2, ... are assigned in that order.
    Every field is text-independent."""
    items = []
    for step in ("test", "cov", "san"):
        for c in cases:
            if c["step"] == step \
                    and c["status"] not in ("passed", "skipped"):
                items.append({"kind": "test_failed", "step": step,
                              "name": c["name"],
                              "status": c["status"],
                              "locator": c["locator"]})
    for f in findings:
        if f.get("decision") == "defect":
            items.append({"kind": "known_defect",
                          "tool": f["tool"], "rule": f["rule"],
                          "file": f["file"],
                          "fingerprint": f["fingerprint"],
                          "reason": f["reason"],
                          "date": f.get("date")})
    for u in criteria_unmet(results, run):
        items.append({"kind": "criterion_unmet", **u})
    recs = step_records(run)
    scope_metrics = (recs.get("scope") or {}).get("metrics")
    if isinstance(scope_metrics, dict):
        counts = {}
        for k in ("unanalysed", "uncovered", "untested"):
            v = scope_metrics.get(k + "_beyond")
            counts[k] = v if type(v) is int and v > 0 else 0
        if any(counts.values()):
            items.append({"kind": "scope_excess", **counts})
    acc_rec = recs.get("accepted")
    evaluated = acc_rec is not None \
        and acc_rec.get("verdict") in ("OK", "FINDINGS")
    new = None
    if evaluated:
        metrics = acc_rec.get("metrics") or {}
        if type(metrics.get("new")) is int:
            new = metrics["new"]
    if new is None:
        new = sum(1 for f in findings if "decision" not in f)
    if new > 0:
        items.append({"kind": "new_findings", "count": new})
    # the invariant pass: a step is covered when a specific kind
    # already names it - a failed case of test/cov/san, an unmet
    # criterion of criteria, a scope_excess of scope, or its
    # findings accounted for: a FINDINGS findings step is covered
    # when the accepted step evaluated (each finding is then
    # accepted, new or a known defect) or, without that evaluation,
    # when a new_findings item exists; an accepted FINDINGS is
    # covered by new/defect items unless stale entries remain.
    # Every other non-OK step and every missing step gets its
    # generic item.
    covered = set()
    crit_verdict = (recs.get("criteria") or {}).get("verdict")
    for it in items:
        if it["kind"] == "test_failed":
            covered.add(it["step"])
        elif it["kind"] == "criterion_unmet":
            # an ERROR verdict means some criterion could not be
            # evaluated: the unmet ones do not account for it
            if crit_verdict == "FAIL":
                covered.add("criteria")
        elif it["kind"] == "scope_excess":
            covered.add("scope")
    findings_named = any(i["kind"] in ("new_findings", "known_defect")
                         for i in items)
    findings_covered = evaluated or any(
        i["kind"] == "new_findings" for i in items)
    acc_metrics = (acc_rec or {}).get("metrics")
    stale = acc_metrics.get("stale") \
        if isinstance(acc_metrics, dict) else None
    stale_positive = type(stale) is int and stale > 0
    for rec in run["steps"]:
        step = rec.get("step")
        verdict = rec.get("verdict")
        if verdict == "OK" or step in covered:
            continue
        if step in record.FINDINGS_STEPS and verdict == "FINDINGS" \
                and findings_covered:
            continue
        if step == "accepted" and verdict == "FINDINGS" \
                and findings_named and not stale_positive:
            continue
        items.append({"kind": "step_not_ok", "step": step,
                      "verdict": verdict,
                      "detail": rec.get("detail") or None})
    for step in run["missing_steps"]:
        items.append({"kind": "step_missing", "step": step})
    for i, item in enumerate(items, 1):
        item["id"] = "З-%d" % i
    return items


def collect_evidence(run):
    """-> evidence[] of the model: one entry per distinct relative
    path with bytes, sha256 and the steps referring to it in
    producer order, sorted by path."""
    by_path = {}
    for rec in run["steps"]:
        for e in rec["evidence"]:
            ent = by_path.get(e["path"])
            if ent is None:
                by_path[e["path"]] = {
                    "path": e["path"], "bytes": e["bytes"],
                    "sha256": e["sha256"], "steps": [rec["step"]],
                    "source": run["run_id"]}
            elif rec["step"] not in ent["steps"]:
                ent["steps"].append(rec["step"])
    return [by_path[p] for p in sorted(by_path)]


def collect_coverage(run, policy):
    """-> coverage[]: the cov record's measured pairs against the
    frozen policy thresholds. A missing measurement, a zero
    denominator and an absent criterion stay distinct; no threshold
    is ever judged here."""
    recs = step_records(run)
    rec = recs.get("cov")
    metrics = rec.get("metrics") if rec is not None \
        and rec.get("verdict") != "ERROR" else None
    thresholds = policy["criteria"]["coverage"]
    out = []
    for key in COVERAGE_KEYS:
        covered = total = None
        if isinstance(metrics, dict):
            c = metrics.get(key + "_covered")
            t = metrics.get(key + "_total")
            if type(c) is int and type(t) is int:
                if c < 0 or t < 0 or c > t:
                    raise record.RecordError(
                        f"coverage metric {key}: covered {c} of "
                        f"total {t} is inconsistent")
                covered, total = c, t
        measured = covered is not None
        pct = covered * 10000 // total \
            if measured and total > 0 else None
        thr = thresholds.get(key)
        out.append({
            "name": key, "covered": covered, "total": total,
            "pct": pct, "measured": measured,
            "threshold": policy_config._num(thr)
            if thr is not None else None})
    return out


def run_gaps(run, names):
    """-> the recorded gaps: missing steps, ERROR steps and the
    detail gaps the collectors emitted, in canonical order."""
    gaps = []
    recs = step_records(run)
    missing = set(run["missing_steps"])
    for step in names:
        if step in missing:
            gaps.append(_gap(
                "run.missing_step", "run", step, "missing",
                "шаг числится в missing_steps: записи нет",
                "оператор", "run.json#missing_steps"))
    for rec in run["steps"]:
        if rec["verdict"] == "ERROR":
            step = rec["step"]
            gaps.append(_gap(
                "run.step_error", "run", step, "not_measured",
                "шаг записал verdict ERROR; его детальный протокол "
                "не разбирался",
                "оператор", f"records/{step}.json#verdict"))
    return gaps


def check_out(out, results_real, vav_real, engine_real):
    """-> the canonical --out path after proving it is a new
    directory disjoint from both inputs and the engine, with no
    symlink ancestor resolving into them."""
    out_real = os.path.realpath(out)
    for label, base in (("the results directory", results_real),
                        ("the vav snapshot", vav_real),
                        ("the engine directory", engine_real)):
        if out_real == base \
                or out_real.startswith(base + os.sep) \
                or base.startswith(out_real + os.sep):
            raise record.RecordError(
                f"--out must be disjoint from {label}")
    # the destination itself must not exist in any form - a symlink,
    # dangling or not, is refused before canonicalisation can hide it
    if os.path.lexists(out) or os.path.lexists(out_real):
        raise record.RecordError(f"--out already exists: {out}")
    parent = os.path.dirname(out_real)
    if not os.path.isdir(parent):
        raise record.RecordError(
            f"--out parent is not a directory: {parent}")
    return out_real


def publish(out_real, files):
    """Create the new --out directory and write the rendered files
    exclusively; on a write failure only the files this call created
    are removed again."""
    try:
        os.mkdir(out_real)
    except OSError as exc:
        raise record.RecordError(f"cannot create --out: {exc}")
    created = []
    try:
        for name, text in files.items():
            path = os.path.join(out_real, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o666)
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8",
                           newline="\n") as fh:
                fh.write(text)
    except BaseException:
        for path in created:
            try:
                os.unlink(path)
            except OSError:
                pass
        try:
            os.rmdir(out_real)
        except OSError:
            pass
        raise


def render(model):
    """-> the REPORT.md text of model through the fixed template."""
    if jinja2 is None:
        raise record.RecordError("jinja2 is not installed")
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(REPORT_DIR),
        undefined=jinja2.StrictUndefined,
        autoescape=False, trim_blocks=True, lstrip_blocks=True,
        keep_trailing_newline=True)
    env.filters["md"] = md_escape
    env.filters["code"] = md_code
    env.filters["tcode"] = md_table_code
    env.filters["fence"] = md_fence
    env.filters["finding_line"] = finding_line
    env.globals["finding_groups"] = finding_groups
    env.globals["OUTPUT_MAX_LINES"] = OUTPUT_MAX_LINES
    env.globals["OUTPUT_MAX_CHARS"] = OUTPUT_MAX_CHARS
    return env.get_template(TEMPLATE_NAME).render(model)


def _job_commit(data, key):
    """-> data[key]['commit'] of a --job document, None when the
    node is absent, not an object or carries no commit key."""
    node = data.get(key)
    if isinstance(node, dict) and "commit" in node:
        return node["commit"]
    return None


def load_job(path, run, source):
    """-> the model's job entry of a separately supplied launch
    description, or RecordError. The document must carry a 'job'
    object naming at least one launch fact (a present value must be
    a non-empty string) and at least one commit binding it to this
    run: engine.commit must reproduce the run's 'git <sha>' engine
    string, target.commit and vav.commit the provenance git ids -
    a commit the run does not record is refused, never guessed."""
    data = report_reader.load_json(path, "job description")
    if not isinstance(data, dict):
        raise record.RecordError(
            "job description: the top level is not an object")
    job = data.get("job")
    if job is None:
        raise record.RecordError(
            "job description names no launch facts")
    if not isinstance(job, dict):
        raise record.RecordError(
            "job description 'job' is not an object")
    facts = {}
    for key in JOB_FACTS:
        if key not in job:
            facts[key] = None
            continue
        value = job[key]
        if isinstance(value, str) and value:
            facts[key] = value
        else:
            raise record.RecordError(
                f"job description '{key}' is not a non-empty "
                "string")
    if all(value is None for value in facts.values()):
        raise record.RecordError(
            "job description names no launch facts")
    commits = {key: _job_commit(data, key) for key in JOB_COMMITS}
    for key, value in commits.items():
        if value is not None and not isinstance(value, str):
            raise record.RecordError(
                f"job description '{key}.commit' is not a string")
    named = {key: value for key, value in commits.items()
             if value is not None}
    if not named:
        raise record.RecordError(
            "job description is not bound to the run")
    recorded = {"target": source["tree_git"],
                "vav": source["vav_git"]}
    if "engine" in named:
        if run.get("engine") is None:
            raise record.RecordError(
                "job description names a commit the run does not "
                "record")
        if "git " + named["engine"] != run["engine"]:
            raise record.RecordError(
                "job description does not match this run")
    for key in ("target", "vav"):
        if key in named:
            if recorded[key] is None:
                raise record.RecordError(
                    "job description names a commit the run does "
                    "not record")
            if named[key] != recorded[key]:
                raise record.RecordError(
                    "job description does not match this run")
    sha, _size = record.hash_file(path)
    return {**facts, "sha256": sha}


STATEMENT_MAX = 16384


def statement_text(vav_real, rel):
    """-> the text of a decision's statement file inside the
    verified snapshot: a regular file with no symlinked component,
    resolving inside the snapshot, valid UTF-8, at most 16384 bytes.
    Anything else is a RecordError - the report refuses rather than
    guesses. A component named .git is refused: the snapshot digest
    skips such entries."""
    if ".git" in rel.split("/"):
        raise record.RecordError(
            f"statement {rel} lies under .git, which the snapshot "
            "digest does not cover")
    base = os.path.realpath(vav_real)
    probe = base
    for part in rel.split("/"):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            raise record.RecordError(
                f"statement {rel} has a symlinked component")
    full = os.path.join(base, rel)
    real = os.path.realpath(full)
    if not real.startswith(base + os.sep):
        raise record.RecordError(
            f"statement {rel} escapes the snapshot")
    if not os.path.isfile(real):
        raise record.RecordError(
            f"statement {rel} is not a regular file")
    try:
        size = os.path.getsize(real)
    except OSError as exc:
        raise record.RecordError(
            f"cannot stat statement {rel}: {exc}")
    if size > STATEMENT_MAX:
        raise record.RecordError(
            f"statement {rel} exceeds {STATEMENT_MAX} bytes")
    try:
        with open(real, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise record.RecordError(
            f"cannot read statement {rel}: {exc}")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise record.RecordError(
            f"statement {rel} is not valid UTF-8: {exc}")


def _snapshot_file(vav_real, rel):
    """-> True when rel names a regular non-symlink file inside the
    verified snapshot."""
    base = os.path.realpath(vav_real)
    probe = base
    for part in rel.split("/"):
        probe = os.path.join(probe, part)
        if os.path.islink(probe):
            return False
    real = os.path.realpath(os.path.join(base, rel))
    if not real.startswith(base + os.sep):
        return False
    return os.path.isfile(real)


def collect_passports(vav_real, run):
    """-> passports[]: one entry per recorded tool row, in order -
    {"tool": name, "file": "passports/<basename of the tool's
    recorded path>.md"} when that file is a regular non-symlink
    file in the snapshot, file None when it is absent."""
    out = []
    for tool in run.get("tools") or []:
        base = os.path.basename((tool.get("path") or "").rstrip("/"))
        rel = f"passports/{base}.md" if base else None
        present = rel is not None and _snapshot_file(vav_real, rel)
        out.append({"tool": tool.get("name") or "",
                    "file": rel if present else None})
    return out


def collect_documents(vav_real, entries):
    """-> documents[]: the declared governing documents in file
    order. A named file contributes its sha256 and byte size read
    from the verified snapshot; the loader already proved it a
    regular file with no symlinked component and no .git part, and
    both are checked again here before hashing."""
    out = []
    for e in entries:
        ent = dict(e)
        if e["file"] is None:
            ent["sha256"] = None
            ent["bytes"] = None
        else:
            if ".git" in e["file"].split("/"):
                raise record.RecordError(
                    f"document file {e['file']} lies under .git, "
                    "which the snapshot digest does not cover")
            if not _snapshot_file(vav_real, e["file"]):
                raise record.RecordError(
                    f"document file {e['file']} is not a regular "
                    "file in the snapshot")
            ent["sha256"], ent["bytes"] = record.hash_file(
                os.path.join(vav_real, e["file"]))
        out.append(ent)
    return out


def passport_gap_reason(run, passports):
    """-> the tool-passports gap reason, or None when every recorded
    tool has a passport: 'не переданы для: <basenames>' naming the
    tools without one in recorded order, 'не переданы генератору
    отчёта' when the run recorded no tools."""
    tools = run.get("tools") or []
    if not tools:
        return "не переданы генератору отчёта"
    missing = []
    for tool, p in zip(tools, passports):
        if p["file"] is None:
            label = os.path.basename(
                (tool.get("path") or "").rstrip("/")) \
                or (tool.get("name") or "")
            if label and label not in missing:
                missing.append(label)
    if not missing:
        return None if all(p["file"] for p in passports) \
            else "не переданы генератору отчёта"
    return "не переданы для: " + ", ".join(missing)


def build_model(results_real, vav_real, run, job_path=None):
    """-> the sw-audit.report/1 projection of a verified run, built
    only from the records report_reader proved and the evidence they
    list."""
    # present steps in recorded (canonical) order, then the declared
    # missing ones - the reader already proved both sets
    names = [s["step"] for s in run["steps"]] + run["missing_steps"]
    project, policy, accepted, documents = load_configs(vav_real)
    run_id = run["run_id"]
    source = {
        "id": run_id,
        "command": "all",
        "sha256": record.hash_file(
            os.path.join(results_real, "run.json"))[0],
        "engine": run["engine"],
        "inputs": run["inputs"],
        "recorded_utc": recorded_utc(results_real, run),
        **provenance_git(results_real, run)}
    cases, case_gaps = collect_cases(results_real, run, names)
    recs = step_records(run)
    accepted_rec = recs.get("accepted")
    accepted_evaluated = accepted_rec is not None \
        and accepted_rec.get("verdict") in ("OK", "FINDINGS")
    findings, finding_gaps, finding_counts = collect_findings(
        results_real, run, accepted, accepted_evaluated)
    for f in findings:
        if "statement" in f:
            f["statement_text"] = (
                statement_text(vav_real, f["statement"])
                if f["statement"] else None)
    scope_policy = {}
    for k in ("unanalysed", "uncovered", "untested"):
        scope_policy[k] = []
        for e in policy["scope_entries"][k]:
            ent = dict(e)
            ent["statement_text"] = (
                statement_text(vav_real, ent["statement"])
                if ent["statement"] else None)
            scope_policy[k].append(ent)
    criteria_grounds = {}
    for name in ("coverage", "fuzz"):
        g = policy["criteria"][name + "_grounds"]
        if g is not None:
            g["statement_text"] = (
                statement_text(vav_real, g["statement"])
                if g["statement"] else None)
        criteria_grounds[name] = g
    passports = collect_passports(vav_real, run)
    gaps = (standing_gaps(passport_gap_reason(run, passports),
                          documents)
            + run_gaps(run, names)
            + case_gaps + finding_gaps)
    model = {
        "schema": "sw-audit.report/1",
        "sources": [source],
        "results": [dict(run, source=source["id"])],
        "cases": cases,
        "findings": findings,
        "evidence": collect_evidence(run),
        "gaps": gaps,
        "coverage": collect_coverage(run, policy),
        "scope_policy": scope_policy,
        "criteria_grounds": criteria_grounds,
        "passports": passports,
        "documents": collect_documents(vav_real, documents),
        "open_items": collect_open_items(results_real, run,
                                         cases, findings),
        "finding_counts": finding_counts,
        "project": project,
        "job": (load_job(job_path, run, source)
                if job_path is not None else None)}
    return model


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="report.py", allow_abbrev=False,
        description="render a sealed 'all' results directory as a "
                    "report draft (REPORT.md + report.json)")
    parser.add_argument("--from", dest="results", required=True,
                        metavar="RESULTS",
                        help="unpacked results directory of a sealed "
                             "'all' run")
    parser.add_argument("--vav", required=True, metavar="VAV",
                        help="the V&V snapshot the run was bound to")
    parser.add_argument("--out", required=True, metavar="DIR",
                        help="new directory for REPORT.md and "
                             "report.json")
    parser.add_argument("--job", metavar="FILE",
                        help="optional JSON description of the "
                             "launch (pipeline, runner, account, "
                             "image); the commits it names must "
                             "match the run's recorded ids")
    args = parser.parse_args(argv)
    try:
        if jinja2 is None:
            raise record.RecordError("jinja2 is not installed")
        results_real = os.path.realpath(args.results)
        vav_real = os.path.realpath(args.vav)
        if not os.path.isdir(results_real):
            raise record.RecordError(
                f"not a results directory: {args.results}")
        if not os.path.isdir(vav_real):
            raise record.RecordError(
                f"not a vav snapshot directory: {args.vav}")
        job_real = None
        if args.job is not None:
            if os.path.islink(args.job) \
                    or not os.path.isfile(args.job):
                raise record.RecordError(
                    f"--job is not a regular file: {args.job}")
            job_real = os.path.realpath(args.job)
        engine_real = os.path.realpath(ENGINE_DIR)
        out_real = check_out(args.out, results_real, vav_real,
                             engine_real)
        run = report_reader.read_all(results_real, vav_real)
        model = build_model(results_real, vav_real, run, job_real)
        markdown = render(model)
        report_json = json.dumps(model, sort_keys=True, indent=2,
                                 ensure_ascii=False) + "\n"
        publish(out_real, {"REPORT.md": markdown,
                           "report.json": report_json})
    except record.RecordError as exc:
        print(f"report: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # no traceback on stderr
        print(f"report: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
