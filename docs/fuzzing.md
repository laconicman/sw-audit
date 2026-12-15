# Fuzz targets, the replay step and campaigns

What the engine does with fuzzing, how, and why it is done this way. The first part covers the `fuzz` step, which replays kept inputs in every run; the second part covers the `campaign` command, which runs the fuzzer - a separate, longer activity the engine never starts from `all`.

## What the norm asks

ГОСТ Р МЭК 60880-2010, 8.2.3 «Верификация реализации»
(paraphrase: the test methods used to verify the results of the implementation phase are to be selected according to E.4.2 of annex E)

Table E.4.2.1 of that annex lists the kinds of test. Its row 3 is the test of all input variables for extreme cases (crash test); it is to be performed always, and the errors it detects are timing errors (without a guarantee), overflow and loss of significant digits. The standard does not say how to produce the extreme inputs. A fuzzer under sanitizers is one way: it generates inputs nobody thought of and the sanitizer turns a memory or arithmetic error into a visible failure.

What fuzzing does not serve, so that it is not counted for more than it is:

- rows 1 and 2 of the same table - typical cases and all explicitly specified requirements. Those tests compare results with expected ones from the specification. A fuzzer has no expected results; it only notices that the program failed;
- statistical testing (E.3 of the annex), where tests are an independent sample from a probability distribution that represents the system in operation. Fuzzer inputs follow no operational profile, so the failure-probability estimates of that section do not apply to them.

## Who owns a harness

A harness is the small function that takes a byte buffer and hands it to the code under test. It is test code, and the harness that counts for verification belongs to the verifier:

ГОСТ Р МЭК 60880-2010, 8.1 «Процедура верификации программного обеспечения», п. 8.1.1
(paraphrase: the verification group consists of persons who did not take part in creating the software)

So harnesses, their seed corpus and stored crash inputs live in `--vav`, beside `project.toml`, not in the tree. The tree is never modified to build them.

## Declaring a target

```toml
[[fuzz]]
target = "frame-parse"
harness = ["fuzz/frame-parse/harness.c"]
link = "mylib"
corpus = "fuzz/frame-parse/corpus"
crashes = "fuzz/frame-parse/crashes"
```

- `target` - a name, lowercase letters, digits and `-`;
- `harness` - the source files of the harness, relative to `--vav`. The interface is `int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)`: the one entry point libFuzzer and AFL++ both accept, so the same harness serves the replay here and a fuzzing campaign elsewhere;
- `link` - the CMake library target of the tree that holds the code under test;
- `corpus` - a directory of inputs the target must process without a failure: the seed corpus and whatever a campaign added to it;
- `crashes` - optional: a directory of inputs that once made the target fail. They are kept so that the failure is shown again on every run until the defect is fixed, and so that a fix is checked against the exact input.

One target per interface that parses outside data. What belongs to the caller and what to outside data is the harness author's decision and worth writing down: a harness that lets the fuzzer choose arguments no real caller passes will report failures no real input can cause.

## How a target is built, and why that way

The step generates a small CMake project under `--work` that adds the tree as a subdirectory and defines one executable per target: the harness files, the engine's driver (`lib/fuzz_driver.c`, a `main` that reads one file and calls the harness once) and the library named by `link`. This way:

- the harness is compiled against the tree's real build - its flags, definitions and include paths - rather than against a hand-kept list of them;
- the tree stays untouched, as every step requires;
- only validated names are written into the generated file; the locations are passed as cache variables.

The build uses the sanitizer flags of the `san` step. The sanitizers are the same; what they are attached to differs. In `san` they are a second check beside the assertions of the project's tests. In a fuzz target they are the only check there is: most memory errors do not kill a program, a read one byte past a buffer returns garbage and execution goes on, and without a sanitizer such an input would pass unnoticed.

## What the replay does

Every file of `corpus` and of `crashes` is given to the target in its own process, under the sanitizer environment and the per-test time limit (`SAN_TIMEOUT`). One process per input, because a failing input must not hide the inputs after it. No fuzzer runs, nothing is generated, so the step is deterministic and short enough for `all` and for the reference.

The replay answers two questions on every run: do the inputs that are supposed to pass still pass, and do the known failures still fail. It does not answer whether the code was fuzzed enough - that is a campaign's question, with criteria of its own.

## What counts as a finding

- a sanitizer report: one finding per kind of report and location, however many inputs trigger it. The values a report prints (operands, sizes) are not part of the finding, so two inputs that hit one place with different numbers give one finding;
- an input that exceeds the time limit;
- an input that ends abnormally without a sanitizer report.

The value a harness returns is not a result: the interface reserves it for the fuzzer, so the driver ignores it.

The findings go to `<out>/findings/fuzz.jsonl` and are judged by the `accepted` step like those of `build`, `cppcheck` and `tidy` (`docs/accepted.md`): a failure that is a known, recorded defect can be accepted with its reason, and a new one fails the run. Which inputs triggered a finding is listed in `<out>/logs/fuzz-summary.txt`.

A stored crash input that no longer fails is not an error: it is what a fix looks like. Its accepted entry then becomes stale and the `accepted` step reports it.

## Proof that the detector works

The `probe` step builds a harness with a deliberate out-of-bounds read with the same driver and flags and replays the input that triggers it. If the report does not appear, `probe` ends `ERROR`: a replay that cannot see a failure proves nothing by staying silent.

## Limits

See `docs/limitations.md`. The main ones: harnesses are read from `--vav` only; the tree must configure as a CMake subdirectory; no coverage of the corpus is measured by this step; the annex the step serves is informative, so the choice of this method and its adequacy criteria belong in the project's verification plan.

## Campaigns

A campaign is the fuzzer actually running: `sw-audit campaign` builds every declared target for AFL++, fuzzes it until a stop rule fires, keeps what the fuzzer wrote and judges it. It is a command of its own, never part of `all`: it takes minutes to hours, its output differs from run to run, and so it can be neither a step of a deterministic run nor a reference.

```sh
sw-audit campaign --tree DIR --vav DIR --out DIR [--work DIR]
```

### What happens, and why

1. **Self-check.** The fuzzer is first pointed at the engine's own probe harness, which has a deliberate defect. If it does not find it, the row `selfcheck` is `ERROR`: a campaign that reports no crashes proves something only when the same set-up was shown to find one.
2. **Two builds of the same harness.** The fuzzer build uses the instrumenting compiler (`FUZZ_CC`), so the fuzzer sees which branches an input takes, and the sanitizers, so that an error becomes a crash. The replay build uses a plain compiler with the same sanitizers and the driver of the `fuzz` step; findings are taken from it, not from the fuzzer's own bookkeeping.
3. **Fuzzing.** One AFL++ process per target, `FUZZ_JOBS` targets at a time. The seed corpus is the target's `corpus`; `dict`, when declared, gives the fuzzer the format's keywords.
4. **Evidence.** `fuzzer_stats`, `plot_data`, the final queue, the saved crashes and hangs are copied to `<out>/campaign/<target>/` as the fuzzer wrote them.
5. **Replay and findings.** Every queue entry, saved crash and saved hang is replayed on the replay build, exactly as the `fuzz` step replays inputs. Sanitizer reports become findings with the same fingerprints the `fuzz` step gives them, so a failure found by a campaign and the same failure replayed in a later `all` run are recognisably one finding.

### Core dumps: why the fuzzer build carries `lib/fuzz_nodump.c`

A fuzzer learns about a crash from the kernel, when the crashed process is gone. On many systems the kernel hands the memory image of a crashed process to a handler program (the `core_pattern` setting starts with `|`), and it does so even when the process asked for no core file. For a process under AddressSanitizer that takes far longer than a normal execution - long enough to exceed the fuzzer's execution timeout. The crash is then counted as a timeout: it does not land among the saved crashes, and the fuzzer slows down by an order of magnitude.

AFL++ warns about this and suggests changing the setting for the whole host, which needs administrator rights and affects everything else running there. The engine instead links a few lines into the fuzzer build that mark the target process as not dumpable. No host setting changes, it works inside a container, and it costs nothing when the host has no handler. Nothing is lost for analysis: findings come from the replay build, where the sanitizer prints its full report.

### When to stop

A campaign has two possible stop rules, and the run says which one ended it:

- `no_new_path_seconds` of `[criteria.fuzz]` in `policy.toml`: stop when the fuzzer has found no new path for that long. A "path" is an input that made the program behave in a way no earlier input did; when none appear for hours the fuzzer has most likely exhausted what it can reach from this corpus with this harness. This is the completion criterion;
- `FUZZ_MAX_SECONDS`: a cap on the run time. A capped run that ended before the criterion was met is `FAIL` - a short campaign on a branch is useful, but it must not look like a completed one.

The time without a new path is computed as the fuzzer's last update minus its last find. AFL++'s own `time_wo_finds` field is the longest gap of the whole run, not the time since the last find, so it is recorded but not used for the criterion.

### Reading the row of a target

| Metric | What it tells |
|---|---|
| `run_seconds`, `stopped_by_cap` | how long the fuzzer ran and whether the cap ended it |
| `seconds_without_new_path` | the completion criterion's measure |
| `corpus_seed`, `corpus_final` | inputs the fuzzer accepted at the start and holds at the end; the difference is what it discovered |
| `edges_found`, `edges_total` | branch transitions seen, of those the instrumentation knows. It steers the fuzzer and is not a code coverage figure |
| `stability_bp` | how reproducibly an input takes the same path, in hundredths of a percent. Low stability means leftover state between executions or timing-dependent code; the fuzzer then cannot tell useful mutations from noise |
| `execs`, `execs_per_second` | work done. A target far slower than its peers is usually crashing on most inputs |
| `saved_crashes`, `saved_hangs`, `crashing_execs` | inputs the fuzzer kept as failures, and how many executions failed in all. Many crashing executions with few saved crashes is one shallow defect hit over and over |
| `timeouts` | executions over the fuzzer's own time limit. A large number beside few crashes is the core dump symptom described above |
| `findings` | findings of the replay, the number the verdict uses |

The metrics are those the installed AFL++ writes. `timeouts` and `crashing_execs` come from fields AFL++ 4.09c does not have yet (4.33c does); with such a version they are absent from the record, never reported as zero.

### Verdicts

- `ERROR` - the campaign did not happen for this target: it did not build, the fuzzer did not start (an unusable seed corpus or dictionary, for one), or it left no statistics the engine understands;
- `FAIL` - a criterion of `[criteria.fuzz]` is not met;
- `FINDINGS` - the replay of saved crashes and hangs gave findings;
- `OK` - none of the above.

The first line of `status.txt` is `ERROR`, `FAIL` or `OK`, as in every run; `FINDINGS` shows in the rows and in the exit code (1) and `run.json`, so read the rows of a campaign, not only its first line.

A saved crash that does not fail on the replay build is a finding too (`not-reproduced`): something made the target fail under the fuzzer, and that needs a look.

### After a campaign

The engine never writes to `--vav`. The verifier decides what to keep: new queue entries worth having go into the target's `corpus`, crash inputs into `crashes`, and from then on every `all` run replays them. A defect that stays for now is recorded in `accepted.toml` with its reason, by the fingerprint the campaign's findings list shows.

### What experience says about harnesses and corpora

- **Seeds must not hit a known defect.** The fuzzer refuses a corpus whose inputs crash, and a campaign should show that it reaches the defect by itself.
- **A shallow defect starves the campaign.** When every second input crashes on the same line the fuzzer spends its time restarting the target. Fix it, or guard it in the harness with a note, before judging deeper code by that campaign.
- **A checksum is a wall.** A mutated input almost never carries a valid checksum, so the code behind the check is never reached. Keep one target on the raw input for the check itself and give a second one a harness that computes the checksum.
- **Arguments that belong to the caller are not fuzzer input.** Let the fuzzer choose them only among values a real caller passes.
- **Reset all state on every call.** The fuzzer runs the harness many times in one process; leftovers show as low stability.

### Corpus coverage and the growth criterion

A fuzzer that runs for hours without a crash has shown something only if it actually went through the code. Two measures say whether it did, and both are judged per target.

**Growth of the corpus.** The fuzzer starts from the seed corpus and keeps every input that behaves in a new way. `growth` in `[criteria.fuzz]` asks that the final corpus is at least that many times the seed corpus. It is a measure of discovery: a campaign that added nothing either had nothing left to find or could not get past the first check.

**Coverage by the corpus.** Growth alone misleads in both directions: a poor seed corpus makes it trivial, a thorough one makes it impossible, because nothing is left to discover. So the engine also measures which lines of the target's functions the corpus executes, and `growth_waived_at_lines` says at which share of covered lines growth is no longer required.

```toml
[criteria.fuzz]
growth = 2.0                 # final corpus at least twice the seed corpus
growth_waived_at_lines = 90  # ... unless the corpus covers 90 % of the lines
date = 2026-12-15            # grounds of the criteria, required when any is set
reason = "the campaign's acceptance criteria from the verification plan"

[[criteria.fuzz.excluded]]   # a line no valid input can reach
target = "reg-read"
file = "src/exar.c"
line = 62
date = 2026-12-15             # grounds of the exclusion, required
reason = "reachable only with call parameters the callers never pass"
```

How it is measured:

- a third build of the same harness, with coverage instrumentation and no sanitizers, runs the seed corpus and then the final queue; it builds the tree's own targets too, so that code no harness links still counts when a target declares no `functions`; the two reports are `coverage-seed.json` and `coverage-final.json` beside the target's other evidence, and `coverage-summary.txt` lists the lines the corpus did not reach;
- the denominator is the functions the target declares in `functions` of its `[[fuzz]]` entry. A harness calls one or two functions of a library; measured against the whole library any target would look bad by construction. Without `functions` the denominator is everything in the `analyse` directories;
- a line belongs to the function that starts nearest above it in the same file. The coverage tool reports where a function starts and nothing more; for C this is exact, for C++ see `docs/limitations.md`.

**This is not test coverage.** A line the corpus executed was executed without a crash; nobody compared a result with an expected one. The figures are recorded under their own names (`seed_cov_*`, `final_cov_*`), never enter the `cov` step's report or record, and `[criteria.coverage]` does not see them. Adding the two would claim tested code that was only run.

**Excluded lines.** Some lines of a target's functions cannot be reached by any input the harness may legitimately produce - the rejection of call parameters a real caller never passes, for one. Lowering the threshold for everyone would weaken it where it works. Instead the verifier lists each such line with the reason, and it leaves the denominator. The list is part of the policy, so it is declared before the run and visible in `versions.txt`. An entry that no longer fits - the line is not a line of the target's functions any more, or the corpus now covers it - is stale, and a stale entry fails the target: a list written for yesterday's code must not keep relaxing the criterion for today's. Entries name a file and a line number, so an edit above the line makes them stale and the verifier renews them.

The verdict of a target then reads, for example, `growth waived: lines 24/24 (100.00 %) >= 90 %`, or `criteria not met: corpus 34/30 (1.13x) < growth 2; lines 24/27 (88.88 %) < 90 % waiver`.
