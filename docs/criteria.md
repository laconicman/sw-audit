# Coverage criteria

ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.6
(paraphrase: the tests must give an extensive check of the software; among the criteria the plan includes, test coverage criteria are the most important)

ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
(paraphrase: the verification plan must define the objective evidence needed to confirm the extent of testing; for this purpose the coverage criteria chosen for the project, selected according to the project, must be justified and documented)

The `criteria` step judges the coverage totals of the `cov` step against thresholds fixed in the verifier policy before the measurement - a verdict by a criterion set in advance, distinct from a finding, a broken check or a missing report. The criteria live in `policy.toml` because the verification plan must contain them: the tests must give an extensive check of the software, and among the criteria a plan includes the coverage criteria are the most important. They are set before the run and are part of the reference basis through `versions.txt`; they are reported even when absent - "no criterion set" is stated, not passed silently - because the plan must define the objective evidence for the extent of testing and the chosen coverage criteria must be justified and documented. What the engine does not provide is the justification itself: the numbers are the verifier's, recorded and applied but never judged. For choosing them the standard points to its annex E - приложение Е (справочное) «Верификация и тестирование программного обеспечения»; the engine reads the choice, it does not make it.

The step runs after `scope` and before `provenance`, needs no external tool beyond python3, and its verdicts are `OK`, `FAIL` and `ERROR`.

## The policy

`policy.toml` in `--vav`, beside `project.toml`, is optional; an absent file or table means no criterion is set:

```toml
[criteria.coverage]
lines = 100        # minimum percent of lines covered
branches = 90.5
functions = 100
date = 2026-12-15  # the day the criteria were fixed
reason = "the verification plan's coverage targets"
# ref = "..."       # optional: where the decision is recorded
# statement = "..." # optional: a file beside policy.toml with the decision's statement
```

The key set is closed: top level only `scope` and `criteria`, inside `criteria` only `coverage` and `fuzz`, inside `coverage` only `lines`, `branches` and `functions` plus the grounds keys `date`, `reason`, `ref` and `statement` - each threshold an optional TOML integer or float from 0 to 100 (a bool, a string, a value outside the range or a non-finite number is rejected with exit 2 before any step runs, exactly like a bad `scope` entry). An unset key means the metric is measured and reported but has no criterion. When at least one threshold is set, `date` (a TOML local date) and `reason` (non-empty, no control characters) are required; `ref` is an optional non-empty string and `statement` an optional plain relative path of a regular file beside `policy.toml` with no symlinked component - the recorded justification of the chosen criteria, as in `docs/scope.md`. Grounds keys without any threshold are a config error. The effective values are written into `logs/versions.txt` between the project description and the environment blocks, so they are part of the reference basis; `policy.toml` itself is covered by the `vav` digest like everything else in `--vav`.

## The fuzz criteria

`[criteria.fuzz]` is the verifier's declaration of what a `campaign` run must show; the `criteria` step ignores it - it judges coverage only. Its keys:

```toml
[criteria.fuzz]
no_new_path_seconds = 300   # a target must not go this long without a new path
stability = 80              # percent: the share of executions that produce the same bitmap edges
required = ["exar-parse"]   # targets that must be declared in project.toml's [[fuzz]]
growth = 2.0                # the final corpus must be at least this many times the seed corpus
growth_waived_at_lines = 90 # growth is waived when the final corpus covers this percent of lines
date = 2026-12-15           # grounds of the criteria, required when any is set
reason = "the campaign's acceptance criteria from the verification plan"

[[criteria.fuzz.excluded]]  # a line the corpus provably cannot reach
target = "exar-parse"
file = "src/exar.c"
line = 212
date = 2026-12-15            # grounds of the exclusion, required
reason = "reachable only with call parameters the callers never pass"
# ref / statement: optional, as for the scope entries
```

`no_new_path_seconds` is an integer ≥ 1, `stability` a number from 0 to 100, `required` a list of names matching `[a-z0-9][a-z0-9-]*` without duplicates, `growth` a number ≥ 1, `growth_waived_at_lines` a number from 0 to 100 - every violation is rejected with exit 2 before any command runs, and `growth_waived_at_lines` without `growth` is a config error. The grounds keys are the same four as for `criteria.coverage`: when any fuzz criterion is set - a threshold present or `required` non-empty - `date` and `reason` are required and `ref`/`statement` optional; grounds without a criterion are a config error. Each `excluded` entry gains a required `date` and the optional `ref`/`statement` beside its `reason`. `--show` prints all of them ("not set" when unset; each `excluded` entry one line with its reason and one `criteria.fuzz.excluded[N].grounds` line with its date, reason digest, `ref` and statement digest) and they are emitted to `logs/versions.txt` as `CRIT_FUZZ_*`, so they are part of the reference basis; the excluded entries themselves reach the campaign as a TSV file under `--work`, their free-text reasons never through shell eval. The consistency check runs for every command: a `required` name or an `excluded.target` that is not a declared `[[fuzz]]` target in `project.toml` dies with exit 2 naming it, and a duplicate `(target, file, line)` exclusion is rejected. How a campaign applies them is in `docs/fuzzing.md`.

## What is measured

A criterion is evaluated on the totals of the coverage report over the `analyse` directories - the `lines_*`, `branches_*` and `functions_*` metrics of `<out>/records/cov.json`, the same numbers the `cov` step's summary prints. There are no per-module or per-file criteria. A tool's own threshold flag (`gcovr --fail-under-line` and the like) is not used and is not an acceptance criterion: the engine compares the report's totals with the policy's numbers itself. A `cov` verdict of `FAIL` - the tests failed in the coverage build - still carries metrics, and they are evaluated: the `cov` step's own verdict already says the tests failed.

A metric counts as measured only when the cov record's verdict is `OK` or `FAIL`, the record carries `metrics`, and it holds both `*_covered` and `*_total` of that metric as non-negative integers — the cov step records its totals and then may still ERROR ('no tests ran in the coverage build'), and those totals are not a measurement. `covered == total == 0` is a measurement of zero, not a missing one.

## Evaluation and the summary

A criterion is met exactly when `covered*100 >= target*total`, computed on `Decimal` arithmetic taken from the policy value's string form - never a float comparison, so `2/3` meets `66.66` but not `66.67`. The displayed percent is `covered*10000 // total` truncated to two decimals, so `99.999 %` never prints as `100.00`.

`<out>/logs/criteria-summary.txt` is deterministic, one line per metric in fixed order, then the counts:

```
criteria summary
coverage lines: 162/251 (64.54 %), criterion >= 60 %: met
coverage branches: 89/144 (61.80 %), criterion >= 70 %: not met
coverage functions: 25/39 (64.10 %): measurement, no criterion
criteria set: 2, met: 1, not met: 1
```

The possible line shapes are `C/T (P.PP %), criterion >= V %: met|not met`, `C/T (P.PP %): measurement, no criterion`, `no measurement, no criterion`, `no measurement, criterion >= V %: cannot evaluate` and `0/0, criterion >= V %: cannot evaluate` (`0/0` when `total` is 0). A criterion that cannot be evaluated is counted in `set` but in neither `met` nor `not met`.

## Verdicts

- `ERROR` "cannot evaluate: coverage lines, coverage branches" - the metrics that could not be evaluated, in fixed order: no cov record or a cov verdict that is not `OK`/`FAIL`, no metrics, a missing pair, or `total == 0`, each with a criterion set;
- `FAIL` "criteria not met: N of M" - at least one set criterion measured below its target;
- `OK` "criteria met: N of M" - every set criterion met;
- `OK` "no criterion set" - nothing configured; the measurements are still listed.

The step records the metrics `criteria_set`, `criteria_met` and `criteria_unmet` on `OK` and `FAIL` verdicts only; an `ERROR` "cannot evaluate" records none.

## Evidence

`<out>/logs/criteria-summary.txt` - the deterministic summary a reference compares byte for byte (`REFERENCE_FILES` in `lib/common.sh`). A rerun of `cov` invalidates the step's status, record and evidence at its start, the same mechanism `scope` uses for its inputs: criteria's verdict never outlives the coverage numbers it was computed from. In an `all` run `criteria` runs after `cov` anyway.

## What it does not prove

A criterion judges totals, not locations: a project can meet `lines = 90` while whole modules stay uncovered, and a criterion below 100 is today the only way to tolerate uncovered points - there is no exclusion register. The numbers themselves prove nothing about whether the chosen thresholds are adequate for the project; that judgement is the verifier's - the plan requires the criteria to be justified and documented, and the engine records and applies them without checking the justification. Criteria are evaluated even when the coverage-build tests failed. `ingest` runs have no `criteria` step: `ingest` has no coverage format yet. The remaining caveats are in `docs/limitations.md`.
