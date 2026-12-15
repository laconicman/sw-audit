# Accepted findings

ГОСТ Р МЭК 60880-2010, 8.1 «Процедура верификации программного обеспечения», п. 8.1.7
(paraphrase: the verification group must have the necessary grounds for formulating its conclusions - each accepted finding carries its reason)

The `accepted` step judges the findings lists of `build`, `cppcheck`, `tidy` and `fuzz` against the verifier's accepted list, `accepted.toml` in `--vav` beside `project.toml` and `policy.toml`. A finding the verifier has examined and accepted stops raising the run's verdict; every other finding still counts. This is not the reference mechanism of `docs/references.md`: a reference pins the engine's own output for regression comparison, while the accepted list is the verifier's judgement about the project's findings, recorded with a reason for each.

The file is optional; an absent `accepted.toml` means no finding is accepted. It is part of the `vav` digest like everything else in `--vav`, and its effective list is written into `logs/versions.txt` between the verifier policy and the environment blocks, so it is part of the reference basis. Changing the file therefore changes the `vav` digest: a run bound to the old description is finished, and the new list needs a fresh `--out`.

## The file

```toml
[[accepted]]
fingerprint = "37c91280869d07f788f99925c1a69862"
tool = "compiler"
rule = "-Wunused-variable"
file = "defects/defects.c"
decision = "false-positive"
date = 2026-12-15      # the day the decision was taken
reason = "the variable is written for its side effect on the hardware register"
# ref = "..."          # optional: where the decision is recorded
# statement = "..."    # optional: a file beside accepted.toml with the decision's statement
```

The key set is closed: top level only `accepted`, each entry exactly `fingerprint`, `tool`, `rule`, `file`, `decision`, `reason` and `date` plus the optional `ref` and `statement`. A file that does not parse, an entry with a missing or unknown key, a bad value or a duplicate fingerprint exits 2 before any step runs, exactly like an invalid `policy.toml`.

- `fingerprint` - the 32 lowercase hex digits of the finding's fingerprint (`docs/findings.md`);
- `tool`, `rule`, `file` - the finding's own fields; `file` may be `-` for an unlocated finding. An entry whose fields disagree with the finding its fingerprint matches is an `ERROR`, not a silent mismatch;
- `decision` - `false-positive`, `deliberate`, `not-applicable` or `defect`;
- `date` - a TOML local date: the day the decision was taken;
- `reason` - non-empty after stripping, no control characters: the grounds for the decision, kept because the conclusion must have grounds;
- `ref` - an optional non-empty string without control characters: where the decision is recorded (a discussion, a document);
- `statement` - an optional plain relative path resolved against the directory of `accepted.toml`, naming a regular file with no symlinked component: the decision's statement, quoted by the report.

`false-positive`, `deliberate` and `not-applicable` are the accepted decisions; `defect` records a finding the verifier knows is a real defect and accepts anyway - it is reported as a known defect, not silently absorbed.

## The split

The step reads `<out>/findings/{build,cppcheck,tidy,fuzz}.jsonl` and splits every finding:

- **new** - no entry carries its fingerprint;
- **accepted** - an entry matches and the decision is `false-positive`, `deliberate` or `not-applicable`;
- **known defects** - an entry matches with decision `defect`;
- **stale** - an entry matches no finding of this run.

A step's list is evaluated only when its record verdict is `OK` or `FINDINGS`; a missing or `ERROR` record, a missing list or an unreadable one gives `ERROR cannot evaluate: ...`. A stale entry usually means the finding moved or was fixed - or that the fingerprint was copied wrong.

## Verdicts and metrics

- `OK` "no findings" - no accepted list and no findings at all;
- `FINDINGS` "no accepted list: N findings, all new" - no accepted list, findings present;
- `OK` "new: 0, accepted: A, known defects: 0, stale: 0" - a list is present and nothing is new, known or stale;
- `FINDINGS` "new: N, accepted: A, known defects: K, stale: S" - anything else with a list;
- `ERROR` "cannot evaluate: ..." or "entry disagrees with its finding: ...".

On `OK` and `FINDINGS` the step records the metrics `findings` (all listed findings), `new`, `accepted`, `known_defects` and `stale`; an `ERROR` records none.

## Evidence

`<out>/logs/accepted-summary.txt` is the deterministic summary a reference compares byte for byte (`REFERENCE_FILES` in `lib/common.sh`): header counts, new findings per tool and one line per new finding as `fingerprint tool rule file:line:col` - the lines a verifier copies into `accepted.toml` - then the accepted and known-defect entries with their reasons, the stale entries, and a remark listing reason texts shared by more than one entry (a remark only, never a verdict input). A rerun of `build`, `cppcheck`, `tidy` or `fuzz` invalidates the step's status, record and evidence at its start: accepted's verdict never outlives the findings it judged.

## The run verdict

In an `all` run that has the `accepted` step, a `FINDINGS` verdict of `build`, `cppcheck`, `tidy` or `fuzz` does not count toward the run verdict - the accepted step judges those findings instead, and its own verdict counts as before. `run.json` agrees: its `verdict`/`exit_code` apply the same rule, and `check_run_agrees` keeps the two computations honest. An `ingest` run has no `accepted` step and nothing changes there.

When every step verdict is `OK` but exceptions exist, the first line of `status.txt` names them: `OK (with exceptions: accepted findings A, scope T)` - `A` the accepted step's `accepted` count, `T` the scope step's tolerated figure - entries tolerated summed over its three lists, so a file tolerated in two lists counts twice - each part printed only when non-zero. `run.json` carries the same figures in `exceptions` (`accepted_findings`, `scope_tolerated`; the object is absent when empty). The per-step rows are never rewritten: `build` still reports `FINDINGS` - the tools state facts, the accepted step states the judgement.

## Adding an entry

1. Run the engine (`all`, or the single steps `build`, `cppcheck`, `tidy`, `fuzz` on an existing `--out`).
2. Open `<out>/logs/accepted-summary.txt`; the `new findings:` lines carry `fingerprint tool rule file:line:col`.
3. Copy the fingerprint and the `tool`/`rule`/`file` fields into a `[[accepted]]` entry in `accepted.toml`, choose the decision and write the date and the reason.
4. Re-run into a fresh `--out` - the changed `accepted.toml` is a changed `--vav`.

The fingerprint survives edits elsewhere in the file and reworded messages, but not a moved finding, a renamed rule or a changed flagged line (`docs/findings.md` lists exactly what changes one); the weaknesses listed in `docs/limitations.md` apply here too.

## What it does not do

Only the findings of `build`, `cppcheck`, `tidy` and `fuzz` can be accepted: `san` and `test` report failures, not findings, and `symbols`, `scope` and `criteria` have no findings lists. An ingest run has no `accepted` step at all. The acceptance discussion - why a finding was accepted - lives in the `reason` text of `accepted.toml`; nothing else of it is exported into the run's evidence beyond that file's digest in `versions.txt`. The remaining caveats are in `docs/limitations.md`.
