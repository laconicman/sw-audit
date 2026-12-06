# Ingest

`sw-audit ingest` turns a folder of reports produced by someone else's pipeline into the same records and `run.json` the engine's own steps produce. On a platform that runs the tools in its own CI jobs the engine does not run anything: it reads the reports those jobs published and judges them, so the verdict, the records and the exit code keep their usual meaning.

```sh
sw-audit ingest --tree DIR --vav DIR --from DIR --out DIR
```

`--from` is the foreign report folder: it must exist, is never written, and `--out` must be disjoint from it in both directions. `--from` must not change while `ingest` runs: the provenance step detects a change (the `from` digest differs) and ends `ERROR`, but a file swapped and swapped back in between is not detected. `--work` is not used by `ingest` (the flag is a usage error) and `--out` must be absent or empty, exactly as for `all`. `--tree` and `--vav` are still required: `project.toml` describes the run and `inputs` binds all three digests - `tree`, `vav` and `from` - so a later command on the same `--out` with different inputs is refused.

## The `[[ingest]]` entries

Which reports to read is data in `project.toml`, not code:

```toml
[[ingest]]
check = "static-a"                 # ^[a-z0-9][a-z0-9-]*$, unique, not an engine step name
format = "diagnostics-text"        # or "junit"
report = "reports/a/report.txt"    # plain path relative to --from
tools = "reports/a/tools.tsv"      # optional; plain path relative to --from
```

Each entry becomes one check of the run, in file order, followed by `provenance`; the run's `status.txt`, records and `run.json` look exactly like an `all` run's. `check` must match `^[a-z0-9][a-z0-9-]*$`, be unique within the list, and not be a reserved name: the engine's step names `versions`, `probe`, `build`, `cppcheck`, `tidy`, `test`, `cov`, `san`, `symbols`, `scope`, `criteria`, `provenance`, or the commands `all`, `record`, `compare`, `ingest`. An absent or empty `ingest` key makes the command exit 2 ("project.toml has no [[ingest]] entries").

For each entry the engine:

1. resolves `<from>/<report>`; it must be a regular file whose physical path stays inside the physical `--from` - a symlink escaping `--from` is refused (`ERROR`, "report leaves --from"), a missing or non-regular file is `ERROR` "report missing" - and continues with the next entry either way;
2. copies it to `<out>/ingest/<check>/report/<basename>` - under `report/` so a foreign file literally named `summary.txt` cannot collide with the generated one - so the evidence package is self-contained (a copy failure is `ERROR`);
3. when the entry declares `tools`, resolves, copies and parses the tool identity file under the same rules - see "Tool identity" below; any failure here is an `ERROR` of the check and the report is not judged;
4. runs `tools/ingest.py <format> <copy> --summary <out>/ingest/<check>/summary.txt`, which prints `<VERDICT>\t<detail>` then `<metric>\t<integer>` lines; a non-zero exit or malformed output is `ERROR` "cannot read report";
5. records the verdict through `set_status`, passing the metrics to the record's `metrics` object and the parsed identity lines to its `tools` array.

Before the first check, `<out>/logs/ingest-config.txt` gets the `project_config.py --show` output - what was asked for is part of the evidence.

## Formats and verdicts

**`diagnostics-text`** - the `file:line[:col]: severity: message [id]` text that `cppcheck --template=gcc`, GCC and clang-tidy print, including `fatal error` diagnostics and drive-letter paths (`C:\...`, `C:/...`). Located findings and unlocated `severity: message [id]` lines are both counted; the unlocated shape accepts every severity, with the `[id]` required except for `fatal error`. `note:` lines and everything else are context. cppcheck's `checkersReport` line is metadata, not a finding: it is excluded from the counts and lands in the summary's `active checkers:` line instead. ANSI escapes are stripped first. Verdicts:

- `ERROR` "analysis incomplete: \<ids\> (\<n\> diagnostics)" when any finding is a fatal error or its id is in the incomplete set shared with `cppcheck_summary.py` (a fatal error without an id is named `fatal-error` in the id list);
- `ERROR` "\<n\> diagnostic-like lines not understood" when a line that starts like a diagnostic header - optional `tool:`, `file:`, `line:`, `column:` parts, then `error:` or `warning:` with at most two words before it - matches neither shape, so a diagnostic is never silently dropped; `note:` headers and indented source excerpts that only quote such a word are context; when both apply the detail names the incomplete analysis first, then "; \<n\> not understood";
- else `FINDINGS` "\<n\> findings (\<m\> without a location)" when anything was found;
- else `OK` "no diagnostics".

Metrics: `findings_located`, `findings_unlocated`, `incomplete`, `unparsed`.

**`junit`** - a JUnit XML test report, parsed by `junit_summary.py`'s own logic. Verdicts:

- `ERROR` "no tests in the report" when it holds no test cases;
- `FAIL` "\<f\> failures, \<e\> errors of \<t\> tests" when any failed or errored;
- else `OK` "\<t\> tests, \<s\> skipped".

Metrics: `tests`, `failures`, `errors`, `skipped`.

An unknown format argument to `tools/ingest.py` is a usage error (exit 2); an unreadable or malformed report exits 1, which the engine turns into the check's `ERROR`.

## Tool identity

ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.1
(paraphrase: every tool is under configuration management so that it can be fully identified - name, version, variant and configuration)

An `[[ingest]]` entry may declare `tools = "<path>"`, a plain path relative to `--from` validated exactly like `report`. The file is the producer's own statement of which tools made the report, in one small neutral format - UTF-8 text, one tool per line, `name<TAB>path<TAB>version`, the shape of the tool lines in `logs/versions.txt`:

- exactly three tab-separated fields per line, each non-empty; `path` is where the tool ran from - a binary path or an image reference - and `-` when the producer does not know it (no special handling of `-`);
- `name` matches `^[A-Za-z0-9][A-Za-z0-9+._-]*$` and is unique within the file;
- no control characters in any field (tab only as the separator), no CR - a CRLF file is rejected - no empty lines, no comments, the final newline optional; at least one line; at most 64 KiB; must decode as UTF-8.

`tools-tsv` is a mode of `tools/ingest.py`, not a report format: `format = "tools-tsv"` in an entry stays invalid. The engine copies the resolved file to `<out>/ingest/<check>/tools/<basename>` - hashed as the check's evidence like the report copy - and parses the copy, never the foreign original. The identity text travels as UTF-8 bytes end to end, so the record and `run.json` hold the declared text exactly under any locale or `PYTHONIOENCODING`; a tool line whose bytes are not UTF-8 fails the record rather than record altered text. The validated lines become the check record's `tools` entries (`{name, path, version}` each), the same shape the `versions` step's record carries; `run.json`'s top-level `tools` stays the `versions` table (`[]` for ingest runs) while `steps[].tools` shows each check's.

The failures are the check's `ERROR`, judged in order and ending it before the report is read: `tool identity missing: <path>` (absent or not a regular file), `tool identity leaves --from: <path>` (the physical path escapes `--from`, symlinks included), `cannot copy tool identity: <path>`, `cannot read tool identity: <path>` (the parser's rejection). What this does not give: the identity is the producer's declaration, copied and hashed with the run and bound by the `from` digest - the engine does not check that the named tool produced the report, and the declaration carries no variant, configuration or checksum fields yet. Without `tools` a check carries no identity at all (see `docs/limitations.md`).

## What lands in `--out`

`inputs` gains a third line, `from sha256 <hex>` (the `--from` digest), and `run.json`'s `inputs` gains `from_sha256`. `provenance.txt` gains a `from sha256` line with the same mid-run drift check as tree and vav. Each check's record carries the report copy and `summary.txt` as evidence plus its `metrics`, and the `tools` copy when the entry declares one; a check whose tools were parsed also carries the `tools` array. `run.json` is written and cross-checked against `status.txt` exactly as for `all` - but **`sealed` is never written**: an ingest output is not a reference, and `record`/`compare` refuse it. For the same reason no step command or `all` may run on an ingest `--out` ("--out holds an ingest run; use a new --out"), and `ingest` itself only ever starts in an absent or empty `--out`.

## What it deliberately does not do yet

The engine judges the reports as given; it does not re-run the detectors, does not verify that the foreign pipeline ran what `project.toml` claims, and supports only the two formats above. See `docs/limitations.md`.
