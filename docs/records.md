# Records

Every step leaves a small machine-readable record, and a complete `all` run leaves one aggregate file, `run.json`, built only from those records. The text evidence (`status.txt`, the summaries, `versions.txt`) is unchanged; the records are a parallel, structured view of the same verdicts for later tooling - ingestion of foreign CI artifacts, findings, rendered reports.

## `records/<step>.json`

Written by `tools/record.py step`, called from `set_status` for every verdict a step records. `records/` must be a real directory inside `--out`: a symlink is refused and the engine never deletes through one. Fields (`schema` is `sw-audit.record/1`):

- `step`, `verdict` (`OK`, `FINDINGS`, `FAIL`, `ERROR`), `detail` - the same values `status.txt` shows;
- `evidence` - the step's evidence paths resolved inside `--out` (paths outside `--out`, missing paths and symlinks are skipped, directories expand to their regular files, `records/` and `run.json` are never listed), each as `path` relative to `--out`, `sha256` and `bytes`, sorted by path; evidence under `--work`, such as the probe build directory, is outside `--out` and never listed;
- `tools` - `{name, path, version}` entries: the `versions` step's tool lines of `logs/versions.txt`, or an ingest check's declared `tools` file parsed by `tools/ingest.py tools-tsv` (the producer's declaration, copied under `ingest/<check>/tools/`); absent otherwise;
- `metrics` - present only when the step measured numbers and reached a verdict on them; a step that could not measure (missing tool, failed build, unreadable report) records none. An object of non-negative integers; the names are a stable contract per step:

  | step | metrics |
  |---|---|
  | `probe` | `detectors`, `fired`, `off`, `silent` |
  | `build` | `warnings`, `warnings_outside`, `findings` |
  | `cppcheck` | `findings`, `findings_outside`, `files` |
  | `tidy` | `diagnostics`, `units` (translation units given to clang-tidy in this step), `findings` |
  | `test` | `tests`, `failures`, `errors`, `skipped` |
  | `cov` | `tests`, `failures`, `errors`, `skipped`, `functions_covered`, `functions_total`, `lines_covered`, `lines_total`, `branches_covered`, `branches_total` |
  | `san` | `tests`, `failures`, `errors`, `skipped`, `sanitizer_reports` |
  | `fuzz` | `targets`, `inputs`, `failing_inputs`, `sanitizer_reports`, `findings` |
  | `symbols` | `executables`, `unhardened` |
  | `scope` | `unanalysed`, `unanalysed_beyond`, `uncovered`, `uncovered_beyond`, `untested`, `untested_beyond`, `tree_files` |
  | `criteria` | `criteria_set`, `criteria_met`, `criteria_unmet` (only on `OK`/`FAIL`; an `ERROR` "cannot evaluate" records none) |
  | `accepted` | `findings`, `new`, `accepted`, `known_defects`, `stale` (only on `OK`/`FINDINGS`; an `ERROR` "cannot evaluate" records none) |
  | ingest `diagnostics-text` check | `findings_located`, `findings_unlocated`, `incomplete`, `unparsed`, `findings` (the last one only when the check's findings list was written) |
  | ingest `junit` check | `tests`, `failures`, `errors`, `skipped` |
  | ingest `cobertura` check | `lines_covered`, `lines_total`, `branches_covered`, `branches_total` (the branch pair only when the report carries it) |
  | ingest `llvm-cov-text` check | `lines_covered`, `lines_total`, `branches_covered`, `branches_total`, `functions_covered`, `functions_total`, `warnings` (the branch and function pairs only when the table has them) |

  `versions` and `provenance` carry no metrics.

  A `campaign` run is not an `all` run: its `records/` holds `versions`, `selfcheck`, one `fuzz-<target>` record per declared target and `provenance`, and `run.json` is written for it the same way as for `ingest`. The `fuzz-<target>` records carry the campaign metrics - `run_seconds`, `seconds_without_new_path`, `longest_seconds_without_new_path`, `execs`, `execs_per_second`, `corpus_seed`, `corpus_final`, `edges_found`, `edges_total`, `stability_bp`, `saved_crashes`, `saved_hangs`, `timeouts`, `crashing_execs` (only when the fuzzer's stats carried it), `findings`, `stopped_by_cap`, and the corpus coverage metrics `seed_cov_{lines,branches,functions}_{covered,total}`, `final_cov_{lines,branches,functions}_{covered,total}`, `excluded_lines`, `stale_exclusions` - measured by `tools/fuzz_stats.py`, `tools/corpus_cov.py` and the replay passes of `lib/campaign.sh`; `selfcheck` records no metrics. A campaign `--out` is never sealed: `record`/`compare` refuse it.

  `findings` counts the lines of the step's findings list (`docs/findings.md`), which can be smaller than a raw diagnostic count only when a tool reports the exact same finding twice (same file, line, column, rule and message) - `build`'s `warnings`, `tidy`'s `diagnostics` and cppcheck's verdict detail keep their own meanings.

If the record cannot be written the step does not keep its verdict: the status becomes `ERROR` with detail `cannot write step record` and any stale record of that step is removed. When a step cannot clear its stale evidence (`cannot clear stale evidence`), its ERROR record lists no evidence at all: the step never ran, so the leftovers are not its evidence.

## `run.json`

Written by `tools/record.py run` at the end of an aggregate command - `all`, `ingest` or `campaign` - before an `all` run is sealed. Fields (`schema` is `sw-audit.run/1`):

- `run_id` - the content of `run-id`;
- `engine` - the engine identity (`engine_id`);
- `inputs` - the `tree`/`vav` digests of `inputs` as `tree_sha256`/`vav_sha256`, plus `from_sha256` when the run is an `ingest` (the foreign report folder's digest);
- `verdict` - the worst step verdict (`ERROR` > `FAIL` > `FINDINGS` > `OK`), `ERROR` when any listed step has no record; in a run that has the `accepted` step a `FINDINGS` of `build`, `cppcheck`, `tidy` or `fuzz` is judged by it and does not count here (`docs/accepted.md`);
- `exit_code` - `2` for `ERROR`, `1` for `FAIL` or `FINDINGS`, `0` for `OK`; it equals the process exit code of `all`;
- `steps` - the record objects verbatim, in canonical step order, only those that exist;
- `missing_steps` - listed steps without a record;
- `tools` - the `tools` array of the `versions` record, `[]` when absent;
- `exceptions` - present only when non-empty: `{"accepted_findings": N, "scope_tolerated": T}` with only the non-zero keys, the same figures `status.txt`'s first line brackets as `OK (with exceptions: ...)` - the accepted step's `accepted` metric and the scope step's tolerated figure (listed minus beyond the policy bounds, summed over the three lists - a file tolerated in two lists counts twice).

`run.json` is written by the aggregate commands - `all`, `ingest` and `campaign`; only `all` seals. A single-step command removes it together with `sealed`, because the rerun's record would no longer describe the whole run. `record`/`compare` do not read or copy either file - they are not part of `REFERENCE_FILES`.

`run.json` is built from the step records while the verdict comes from the status records, so before sealing `all` cross-checks `exit_code` against the status verdict: on disagreement `run.json` is removed, nothing is sealed and the run exits 2.

Deliberately absent in this version: per-finding detail inside the records themselves (findings live in the steps' findings lists - `docs/findings.md` - and the text summaries) and per-step tools other than the `versions` step's list and an ingest check's declared identity.

## `tools/report_reader.py`

A read-only consumer of a finished, sealed `all` run: `python3 tools/report_reader.py --from <results> --vav <snapshot>` checks the results directory and prints the verified `run.json` on stdout - exit 0 even when the recorded verdict is `FAIL`, `FINDINGS` or `ERROR`, exit 2 with a diagnostic on stderr when the evidence does not hold together. It is a standalone CLI: no `sw-audit` dispatch, no rendering, no step is re-run and no measurement is re-evaluated.

What it checks: the control files `sealed`, `run-id`, `inputs` and `run.json` are regular files - symlinks and special files refused; the `sealed` marker is empty; the `inputs` bindings are exactly `tree` and `vav`, each a valid digest - no `from` or `command` marker; `run.json` parses; `records/` is a real directory holding exactly the expected `all` step records - the step set and the V&V digest come from `lib/common.sh` through one shell call, and the supplied `--vav` must digest to the recorded binding; every record validates against `schema/records.schema.json` with duplicate JSON keys and non-integer numbers refused; every listed evidence file is a regular file inside the results directory - no absolute, `.`/`..` or symlinked components, no special files - whose size and SHA-256 match; and `run.json` equals the aggregate rebuilt from the step records by `tools/record.py`'s `aggregate`, so a tampered verdict, a swapped record or mismatched bindings is refused. When the `provenance` step is `OK`, `provenance.txt` must be one of its evidence files and must open with the `run id` and `engine` lines followed by the `tree sha256` and `vav sha256` bindings of `inputs` (`steps/provenance.sh`'s format); an `ERROR` or missing `provenance` step is not held to this.

Limitations: the reader proves local consistency, not authenticity - a consistently forged archive passes; the inputs are read frozen and nothing inside them is written; `ingest` and `campaign` outputs are refused because they are unsealed by design and carry different step sets; `jsonschema` is a report-only dependency - producers never import it, and the reader refuses to run without it.

The JSON Schema is `schema/records.schema.json` (draft 2020-12, one self-contained file covering both); the engine does not validate at run time.

## Why not SARIF

The engine collects each tool's native output and does not produce or read SARIF. Checked on two platforms with the sample tree: GCC 15.2 and cppcheck 2.19 can emit SARIF 2.1.0, GCC 12.2 and cppcheck 2.10 cannot, and clang-tidy (14 and 21) cannot on either. The native formats exist on every platform, so they are always collected: cppcheck XML, compiler and clang-tidy diagnostics as text, JUnit XML, gcovr JSON. Handling SARIF as well would add a second code path for the same findings on the newer platforms only, with no finding gained. If a consumer ever needs SARIF, it is to be derived from the records, not collected from the tools.
