# report - a Markdown draft of one sealed run

`sw-audit report --from RESULTS --vav SNAPSHOT --out DIR [--job FILE]`
renders one finished, sealed `all` run as a report draft: `REPORT.md`
(a fixed Russian template) plus `report.json` (the full
`sw-audit.report/1` projection the Markdown was rendered from). It is
a command of its own, dispatched before the engine's location binding
like `record` and `compare`; it takes `--from`, `--vav`, `--out` and
the optional `--job`.

## What it reads

- `RESULTS` is an unpacked results directory of a sealed `all` run -
  the same input `report_reader.py` verifies: the `sealed` marker,
  `run-id`, `inputs`, every `records/<step>.json` against the schema,
  every listed evidence file's size and SHA-256, and the rebuilt
  `run.json` aggregate. A run that fails any of these checks is
  refused before anything is rendered.
- `SNAPSHOT` is the V&V snapshot the run was bound to. The reader
  hashes every file under it for the directory digest, which must
  equal the recorded `vav` input; `project.toml` (project name
  only), `policy.toml`, `accepted.toml` and `documents.toml` are the
  only files whose *contents* are read, through the producers' own
  loaders after
  refusing symlinks and non-regular files. The loaders run in their
  legacy mode: snapshots verified before grounds were required -
  string scope lists, missing decision dates and reasons - still
  read, with the absent grounds as `null`. A `statement` file named
  by a grounds entry is read as text: a regular file inside the
  snapshot with no symlinked component, valid UTF-8, at most 16384
  bytes, or the render is refused. A `documents.toml` `file` entry
  is hashed instead: its SHA-256 and byte size are recorded, its
  content is never decoded.

Only verified sources are used: the run's records, the evidence files
they list (JUnit XML for `test`/`cov`/`san`, `findings/*.jsonl` for
`build`/`cppcheck`/`tidy`/`fuzz`, `logs/versions.txt` for the recorded
timestamp, `provenance.txt` for the recorded git ids) and the three
snapshot configs. The Markdown renders the findings as one-line
`file:line:col: message` entries (appendix Б) and, for each failed or
errored case, its message and bounded output (appendix В); every case
and finding still lands in `report.json` with a locator.

## What it writes

`--out` must be a new directory that does not exist yet, inside an
existing parent, canonically disjoint from `RESULTS`, `SNAPSHOT` and
the engine directory in both directions; a symlink at the destination
is refused, and an ancestor symlink resolving into an input makes the
path non-disjoint. The directory is created only after every check
and the render succeeded; the two files are written exclusively, and
a write failure removes only the files this call created.

`REPORT.md` ends with appendices: А - the evidence registry; Б -
every finding of the `build`/`cppcheck`/`tidy`/`fuzz` steps as
`file:line:col: message` lines grouped by check and rule, with the
verifier's decisions listed as bullets under their rule; В - for each
failed or errored JUnit case, its message and bounded output, and a
note when a test build's protocol was not parsed or no cases were
read at all.

Exit codes: `0` - the draft was delivered, whatever the recorded
verdict (a FAIL, FINDINGS or ERROR run is a valid input and its
verdict is preserved); `2` - bad invocation, unverified input,
malformed detail or a write failure, with a one-line diagnostic on
stderr and no traceback. Rendering needs `jinja2` and `jsonschema` -
report-only dependencies the producers never import - and Python
3.11+ (`tomllib`).

## The projection

`report.json` has schema `sw-audit.report/1`:

- `sources[]` - one entry per source: `id` (the run id), `command`,
  `sha256` (of `run.json`), `engine`, `inputs`, `recorded_utc` (the
  verified `logs/versions.txt` first line, only when it is a valid
  `YYYY-MM-DDTHH:MM:SSZ`; never the current time), `tree_git` and
  `vav_git` (strict full-line `tree git`/`vav git` object ids of the
  hash-verified `provenance.txt`, only when the provenance step is
  OK; 40- or 64-hex, nothing guessed).
- `results[]` - the verified `run.json` object plus its `source`.
- `cases[]` - one entry per JUnit `<testcase>` of the `test`, `cov`
  and `san` steps: source, step, `suite` (the path of enclosing
  testsuite names), class, name, 1-based occurrence per (suite path,
  class, name), observed status (the same `case_verdict` logic
  `junit_summary.py` uses, counted once for the JUnit totals) and a
  `#testcase[k]` locator. A failed or errored case also carries
  `message` (the `message` attribute of the first `<failure>` or
  `<error>` child, collapsed to one line), `output` (the case's own
  `<system-out>` text, or that child's body when the case has none -
  sanitised, the first 40 lines and at most 4000 characters) and
  `output_truncated`; passed and skipped cases carry none of the
  three. `k` in `#testcase[k]` and `#row[k]` is the 1-based record
  number in the file: `#testcase[2]` is the second testcase element
  of the XML, `#row[2]` the second JSONL row of a findings list.
  JUnit totals are cross-checked against the
  step's recorded metrics when present.
- `findings[]` - every native JSONL row of the findings producers,
  parsed LF-line by LF-line with duplicate keys, non-integer numbers
  and extra/missing keys refused; rows must carry exactly the seven
  finding fields with a 32-hex fingerprint and non-negative integer
  line/col. All fields are preserved plus source, step, path and
  `#row[k]` locator; row counts are cross-checked against the
  recorded `findings` metric. When the `accepted` step actually
  evaluated the run, a decision and reason from the frozen
  `accepted.toml` is attached by full fingerprint where tool, rule
  and file agree - a fingerprint hit on disagreeing fields is
  refused, never a reclassification; the entry's `date`, `ref` and
  `statement` come with it, and a `statement`'s text lands in
  `statement_text` (`null` when the entry names none). When all four
  lists parsed and
  the accepted record reported its metrics, the totals (all rows,
  known defects, other decisions, still new) must add up.
- `finding_counts` - per producer (`build`, `cppcheck`, `tidy`,
  `fuzz`) the parsed row count, `null` until its verified list was
  read - an absent, ERROR or unlisted artifact is not a zero.
- `scope_policy` - the frozen `policy.toml` `[scope]` allowance
  entries (`unanalysed`, `uncovered`, `untested`): each a `path`
  plus the recorded grounds `date`, `reason`, `ref`, `statement`
  (null in a legacy snapshot) and `statement_text` - configured
  allowances and their justifications, not observations of the run.
- `criteria_grounds` - `coverage` and `fuzz`: the grounds dict of
  the frozen `policy.toml` criteria (null when no criterion is set),
  with `statement_text` likewise.
- `passports` - one entry per recorded tool row, in order:
  `{"tool", "file"}` where `file` is `passports/<basename of the
  tool's recorded path>.md` when that file is a regular non-symlink
  file in the snapshot, `null` when absent.
- `documents` - the `documents.toml` `[[document]]` entries in file
  order: `kind` (`plan`, `test-specification`,
  `bench-justification`, `other`), `title`, `revision`, `date`
  (ISO), `ref`, and `file`/`sha256`/`bytes` (`null` when the entry
  names no file) - the governing documents as declared by the
  verifier, listed as given.
- `open_items[]` - what section 2 names as still open, ids `З-1`,
  `З-2`, ... in the fixed kind order: `test_failed` (one per JUnit
  case of the test/cov/san steps whose status is neither passed
  nor skipped - `step`, `name`, `status`, `locator`),
  `known_defect` (one per finding the accepted list decided
  `defect` this run - `tool`, `rule`, `file`, `fingerprint`,
  `reason`, `date`), `criterion_unmet` (one per `not met` line of
  the criteria step's `logs/criteria-summary.txt` evidence -
  `metric`, `covered`, `total`, `threshold`), `scope_excess` (one
  when the scope record's `*_beyond` metrics are positive - the
  three counts), `new_findings` (one when the accepted step's
  `new` count, or the undecided findings without an accepted
  step, is positive - `count`), then the generic kinds that keep
  the list complete: `step_not_ok` (one per recorded step whose
  verdict is not OK and that no specific kind above already names
  - `step`, `verdict`, `detail`) and `step_missing` (one per
  declared missing step - `step`). A step counts as named by a
  specific kind when a `test_failed` item is of that step, a
  `criterion_unmet` item exists for a `criteria` step that FAILed
  (on ERROR the unmet items are listed beside its generic item), a `scope_excess`
  item exists for `scope`, a FINDINGS verdict of a
  findings-producing step (`build`, `cppcheck`, `tidy`, `fuzz`)
  coincides with an evaluated `accepted` step (every finding is
  then accepted, new or a known defect) or, without that
  evaluation, with a `new_findings` item, or a FINDINGS `accepted`
  verdict coincides with a `new_findings`/`known_defect` item and
  no positive `stale` metric.
- `evidence[]` - one entry per distinct evidence path: bytes, sha256,
  the steps referring to it and source, sorted by path.
- `gaps[]` - field, level, subject, state, reason, role, locator.
  Always present: the test values and the signed conclusion are
  stated as *not provided to the generator* - not as claims of
  absence - plus every
  recorded missing step, ERROR step and missing detail file. The
  approved-plan gap is emitted unless `documents.toml` lists both a
  `plan` and a `test-specification` document, the bench
  justification gap unless it lists a `bench-justification`, and
  the tool-passports gap only when a recorded tool has no
  passport (or the run recorded no tools), its reason naming the
  passport-less basenames.
- `coverage[]` - the `cov` record's lines/branches/functions pairs
  with the frozen `policy.toml` thresholds; a missing measurement, a
  zero denominator, an absent criterion and an inconsistent pair
  (covered above total) stay distinct, percentages are truncated to
  two decimals here and shown in `REPORT.md` rounded down to a whole
  percent, and no threshold is judged here.
- `project` - `project.toml`'s `name`, or absent.
- `job` - `null`, or the separately supplied launch description: the
  five facts `image`, `pipeline`, `source`, `started_by`, `runner`
  (each a string or `null`) plus `sha256` of the file. See below.

## --job: where the run was executed

`--job FILE` takes an optional JSON document kept outside the run -
the evidence archive of a CI job carries one beside `results/`. Its
`job` object may name the launch facts `image`, `pipeline`, `source`,
`started_by` and `runner`; at least one must be present and every
present value a non-empty string. Other keys are ignored.

The file is bound to the run before anything is written: a named
`engine.commit` must reproduce the run's `git <sha>` engine string,
`target.commit` the recorded `tree_git` id and `vav.commit` the
recorded `vav_git` id; a commit the run does not record, or no commit
at all, is refused. The file must be a regular file, never a symlink,
and is parsed with the same strict JSON rules as every other input -
duplicate keys and non-integer numbers rejected. It is *not* covered
by the run's evidence hashes: only its own SHA-256 is kept in the
model, and its facts render in section 4 as a supplied description,
not a verified record.

## Limitations

The report is a *draft*: local consistency is checked, authenticity
is not proven. It preserves the recorded verdict and exit code
without re-running anything, re-judging a threshold or inferring
identities of people. Step detail that is absent from a step's
evidence is a gap; detail that is listed but malformed or
contradictory makes the whole render invalid (exit 2). Only sealed
`all` runs are accepted - `ingest` output, campaign output and
step-built outputs are refused by `report_reader`.
