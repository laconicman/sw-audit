# Fuzz targets and the replay step

What the engine does with fuzzing, how, and why it is done this way. This page covers the `fuzz` step, which replays kept inputs; running a fuzzer is a separate, longer activity the engine does not start from `all`.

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

TODO(lead)
