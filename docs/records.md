# Records

Every step leaves a small machine-readable record, and a complete `all` run leaves one aggregate file, `run.json`, built only from those records. The text evidence (`status.txt`, the summaries, `versions.txt`) is unchanged; the records are a parallel, structured view of the same verdicts for later tooling - ingestion of foreign CI artifacts, findings, rendered reports.

## `records/<step>.json`

Written by `tools/record.py step`, called from `set_status` for every verdict a step records. `records/` must be a real directory inside `--out`: a symlink is refused and the engine never deletes through one. Fields (`schema` is `sw-audit.record/1`):

- `step`, `verdict` (`OK`, `FINDINGS`, `FAIL`, `ERROR`), `detail` - the same values `status.txt` shows;
- `evidence` - the step's evidence paths resolved inside `--out` (paths outside `--out`, missing paths and symlinks are skipped, directories expand to their regular files, `records/` and `run.json` are never listed), each as `path` relative to `--out`, `sha256` and `bytes`, sorted by path; evidence under `--work`, such as the probe build directory, is outside `--out` and never listed;
- `tools` - present only for the `versions` step: one `{name, path, version}` entry per tool line of `logs/versions.txt`.

If the record cannot be written the step does not keep its verdict: the status becomes `ERROR` with detail `cannot write step record` and any stale record of that step is removed. When a step cannot clear its stale evidence (`cannot clear stale evidence`), its ERROR record lists no evidence at all: the step never ran, so the leftovers are not its evidence.

## `run.json`

Written by `tools/record.py run` at the end of `all`, before the run is sealed. Fields (`schema` is `sw-audit.run/1`):

- `run_id` - the content of `run-id`;
- `engine` - the engine identity (`engine_id`);
- `inputs` - the `tree`/`vav` digests of `inputs` as `tree_sha256`/`vav_sha256`;
- `verdict` - the worst step verdict (`ERROR` > `FAIL` > `FINDINGS` > `OK`), `ERROR` when any listed step has no record;
- `exit_code` - `2` for `ERROR`, `1` for `FAIL` or `FINDINGS`, `0` for `OK`; it equals the process exit code of `all`;
- `steps` - the record objects verbatim, in canonical step order, only those that exist;
- `missing_steps` - listed steps without a record;
- `tools` - the `tools` array of the `versions` record, `[]` when absent.

`run.json` exists only for a complete `all` run: any single-step command removes it together with `sealed`, because the rerun's record would no longer describe the whole run. `record`/`compare` do not read or copy either file - they are not part of `REFERENCE_FILES`.

`run.json` is built from the step records while the verdict comes from the status records, so before sealing `all` cross-checks `exit_code` against the status verdict: on disagreement `run.json` is removed, nothing is sealed and the run exits 2.

Deliberately absent in this version: findings, metrics and numbers (they still live in the text summaries), and per-step tools other than the `versions` step's list.

The JSON Schema is `schema/records.schema.json` (draft 2020-12, one self-contained file covering both); the engine does not validate at run time.
