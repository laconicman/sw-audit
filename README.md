# sw-audit

A verification engine for C and C++ source trees. It is given a tree under verification, a description folder holding `project.toml`, and two output locations; it runs the configured checks, proves that its own detectors work, and writes everything a reviewer needs as evidence of one run. Work in progress; the first usable version is being assembled through pull requests. Licence: Apache-2.0.

## Quick start

```sh
sw-audit all --tree DIR --vav DIR --out DIR [--work DIR]
```

`all` runs every step in order - `versions`, `probe`, `build`, `cppcheck`, `tidy`, `test`, `cov`, `san`, `fuzz`, `symbols`, `scope`, `criteria`, `accepted`, `provenance` - then reports the overall verdict. A single step can also be run on its own (`sw-audit versions ...`, `sw-audit probe ...`, ...); it continues an existing `--out` so evidence of one run can be built up step by step. `all` requires `--out` to be absent or empty - evidence of two runs is never mixed.

The dynamic steps expect a CMake/CTest project: `build` configures and compiles the tree in Release, `test` runs its CTest suite, `cov` repeats the build with coverage flags and collects a gcovr report for the `analyse` directories, `san` repeats it under the sanitizers, and `fuzz` replays the corpus and stored crash inputs of the `[[fuzz]]` targets `project.toml` declares - each input one process under the same sanitizers, no fuzzer run (see `docs/fuzzing.md`). The static steps read the release build's `compile_commands.json`: `cppcheck` analyses every translation unit of the build - whole-program checks need the callers - and reports the findings located in the `analyse` directories, `tidy` runs clang-tidy over the tree's translation units - with the tree's own `.clang-tidy` when it has one, plus an audit run over the `analyse` directories with the engine's check set - and `symbols` lists the defined code symbols and hardening facts of every ELF executable the build produced. `scope` compares the tree's C/C++ files with what the build's tools saw - analysed, covered, tested - against the optional bounds of `policy.toml` (see `docs/scope.md`), and `criteria` judges the coverage totals of the `cov` report against the optional `[criteria.coverage]` thresholds of the same file (see `docs/criteria.md`), and `accepted` judges the findings lists of `build`, `cppcheck`, `tidy` and `fuzz` against the verifier's optional `accepted.toml` (see `docs/accepted.md`). `cppcheck`, `tidy`, `test`, `symbols` and `scope` all verify that the release build belongs to the current run before reading it, and `build` invalidates their evidence and verdicts. Each step removes its own build directory under `<work>/build/` first.

Two commands are not steps: `record` saves the deterministic summaries of a finished run as a **reference** - the engine's own regression evidence, tied to the exact tool versions, options and inputs it was recorded with - and `compare` diffs a finished run against one (see `docs/references.md`). Both take only `--out` and `--ref` and never write into `--out`.

`ingest` is the third non-step command: where the platform runs the tools in its own CI jobs, `ingest --from DIR` reads the reports those jobs published - as `project.toml`'s `[[ingest]]` entries describe them - and produces the same records and `run.json` an `all` run would, without ever sealing the output (see `docs/ingest.md`).

`campaign` is the fourth non-step command: `campaign --tree DIR --vav DIR --out DIR` runs AFL++ fuzzing on the declared `[[fuzz]]` targets, keeps the fuzzer's evidence under `<out>/campaign/<target>/` and judges each target's run against the `[criteria.fuzz]` thresholds of `policy.toml` and the `FUZZ_MAX_SECONDS` cap (see `docs/fuzzing.md`). It also measures the corpus coverage of the kept inputs on a separate coverage build - corpus coverage, not the `cov` step's test coverage - and applies the `growth`/`growth_waived_at_lines`/`excluded` criteria of the same table. Its `--out` must be absent or empty and is never sealed - `record`/`compare` refuse it, and every other command refuses an `--out` that holds a campaign run.

`report` is the fifth non-step command: `report --from RESULTS --vav DIR --out DIR` renders one finished, sealed `all` run as a Markdown draft - `REPORT.md` plus the full `report.json` projection - after the same verification `report_reader.py` performs; the recorded verdict is preserved and a negative result is a valid input (see `docs/report.md`).

## The six paths

The engine never derives one location from another:

- **engine** - the directory of the `sw-audit` script. Read-only; the engine never writes there and does not `cd` there.
- **`--tree`** - the code under verification. Must exist; never written.
- **`--vav`** - the description folder holding `project.toml`, which must be a regular file (a symlink is rejected). Must exist; never written.
- **`--out`** - evidence of this run: `status.txt`, `run-id`, `inputs`, `provenance.txt`, `logs/`, `sast/` (static-analysis reports), `coverage/`, `tests/`, `scope/` (the scope step's file lists and ctest listing), `records/` (one JSON record per step), `run.json` (the `all` run's aggregate, see `docs/records.md`), `campaign/` (a campaign run's per-target evidence) and `sealed` (marks a complete `all` output). Created if absent.
- **`--work`** - build products and caches. Default `$PWD/sw-audit-work`; created if absent. `<work>/tools/bin` is prepended to `PATH`, so user-installed tools land there.
- **`--from`** - the foreign report folder of `ingest`: must exist, never written, disjoint from `--out` in both directions. Ingest only; `--work` is not used by it.

`--out` and `--work` must be disjoint from `--tree`, `--vav` and the engine directory and from each other, in both directions - neither may equal, contain or lie inside the other (`--tree` and `--vav` are unconstrained relative to each other). All paths are resolved to absolute form before use.

Every tool's output is kept in its native format - cppcheck XML, diagnostics text, JUnit XML, gcovr JSON; `docs/records.md` says why SARIF is not among them.

An `--out` is bound to its inputs: on first use the engine digests `--tree` and `--vav` - and `--from` for `ingest` - and records them in `<out>/inputs` next to `run-id`. A later command on the same `--out` with different inputs is refused (exit 2, "use a new --out"), so evidence of one run is never mixed with another's. The digest is taken at the start of every command and confirmed again at the end by the `provenance` step, which reports `ERROR` ("changed during the run") if the tree, description folder or report folder changed mid-run.

## Verdicts and exit codes

Each step ends with a verdict recorded in `<out>/status.txt`: `OK`, `FINDINGS`, `FAIL`, `ERROR` or `SKIP`. The first line of `status.txt` is the overall verdict (`ERROR` beats `FAIL` beats `OK`; `FINDINGS`/`SKIP` do not raise it); when it is `OK` but the `accepted` or `scope` step tolerated findings or files, the line reads `OK (with exceptions: ...)` instead. Exit codes:

- `0` - clean;
- `1` - `FAIL`, or a step reported `FINDINGS` the run did not excuse - in an `all` run the `accepted` step judges the `FINDINGS` of `build`, `cppcheck` and `tidy`, so their rows alone do not raise the code;
- `2` - `ERROR`: bad invocation, missing tools, or the run did not happen.

Every command a step runs is logged with the command as the first line and `[exit N]` as the last, under `<out>/logs/`.

## Environment knobs

`config/tools.sh` holds the tool arguments and the knobs, all with defaults:

- `JOBS` - parallel jobs for builds.
- `SAN_CC`, `SAN_CXX` - compilers for the sanitizer probes (default `gcc`, `g++`).
- `SAN_LEAKS` - `0` disables LeakSanitizer for diagnostics.
- `SAN_TIMEOUT` - per-probe or per-test time limit under sanitizers (default `60`).
- `TEST_TIMEOUT` - per-test time limit in the plain unit-test run (default `300`).
- `SAN_FLAGS`, `COV_FLAGS` - compiler flags of the sanitizer and coverage builds.
- `CLANG_TIDY` - explicit clang-tidy binary; otherwise the first of `clang-tidy`, `clang-tidy-21` ... `clang-tidy-14` found on `PATH`.
- `FUZZ_CC`, `FUZZ_CXX` - compilers of the campaign's fuzzer build (default `afl-clang-fast`, `afl-clang-fast++`).
- `FUZZ_REPLAY_CC`, `FUZZ_REPLAY_CXX` - compilers of the campaign's replay build (default `clang`, `clang++`).
- `FUZZ_MAX_SECONDS` - hard cap of one target's fuzzing; empty means no cap, else an integer ≥ 1.
- `FUZZ_JOBS` - how many targets are fuzzed at a time (default `1`).

When a needed tool is missing the affected step records `ERROR` (the run exits 2; under `all` the remaining steps still run) and the engine suggests `setup/install-tools.sh` - a separate utility the engine never calls: `check` reports present/missing tools with their Debian/Ubuntu packages, `system` apt-installs them (prints the command when not root), `user --work DIR` installs gcovr into a venv under `<work>/tools` (needs network). The engine itself never touches the network.

## Offline install

On a machine without network access, install in two stages. Stage 1, on any connected Linux x86_64 host (a `debian:12` container with the Astra frozen repos works - Astra 1.8.x userland is Debian 12):

```bash
setup/install-tools.sh prepare --bundle offline-bundle --astra-version 1.8.3
```

This downloads into `offline-bundle/` everything the engine needs: `debs/` - the full `.deb` closure of every tool's package from the Astra `1.8_x86-64` frozen repositories (`sources.list` inside the bundle records which repos were used; the host's own apt sources are not touched. The lines carry `trusted=yes`, so package authenticity rests on TLS to `download.astralinux.ru` - the Astra repo signature is not checked), and `wheels/` - the latest gcovr and its dependencies for pip. `MANIFEST` lists the Astra version, tool list and package versions; `MANIFEST.sha256` covers the payload and is verified by both `--bundle` install paths before anything is installed. The prepare step needs network; `sudo` is requested only to install `python3-venv` for the pip download when the host has no python3 at all - the `.deb` download itself runs unprivileged against user-writable apt state. Prepare is meant for a disposable container: its apt runs are pinned to the Astra repos, so on a host with a newer python3 the script refuses to auto-install rather than risk a downgrade.

Stage 2, on the offline Astra target, from the unpacked repo root:

```bash
setup/install-tools.sh system --bundle offline-bundle   # apt install of debs/
setup/install-tools.sh user --work <work> --bundle offline-bundle  # gcovr wheels -> <work>/tools
```

`system --bundle` is the only step needing root (`sudo`); `user` works as the calling user. If the client insists on strictly Astra-vendored packages, skip the `user` step: the bundle's `debs/` already carry the distro `gcovr` (5.2 on Astra 1.8.x) and `cppcheck` (2.10) - note the cov step then uses gcovr 5.2, whose `--json-pretty` support should be verified on the target; the wheels path installs the latest gcovr instead.

## Layout

```
sw-audit                 entry point (bash)
lib/common.sh            shared helpers: logging, status, run id, digests
lib/fuzz_driver.c        plain-file driver of the fuzz replay build
lib/reference.sh         record/compare: references of finished runs
lib/ingest.sh            the ingest command's checks over foreign reports
lib/campaign.sh          the campaign command's AFL++ runs over [[fuzz]] targets
lib/fuzz_nodump.c        constructor marking fuzz targets non-dumpable
steps/versions.sh        record the toolchain and environment
steps/probe.sh           detector self-check: nine probes, expected hits
steps/build.sh           Release configure+build, in-tree warning list
steps/cppcheck.sh        cppcheck over every translation unit of the build
steps/tidy.sh            clang-tidy project + audit runs
steps/test.sh            CTest run of the release build, JUnit summary
steps/cov.sh             coverage build, gcovr report and summary
steps/san.sh             sanitizer build and test run, report summary
steps/fuzz.sh            fuzz-target input replay under the sanitizers
steps/symbols.sh         ELF executables: code symbols, hardening facts
steps/scope.sh           tree files vs what the tools saw, policy bounds
steps/criteria.sh        coverage criteria of the verifier policy
steps/accepted.sh        accepted findings of the run, accepted.toml
steps/provenance.sh      run id, engine and tree/vav identities
config/tools.sh          tool arguments and environment knobs
probe/p_*.c, p_move.cpp, p_fuzz.input, p_fuzz.seed  the probes
tools/fuzz_overlay.py    generated CMake overlay of the [[fuzz]] targets
tools/fuzz_replay.py      corpus/crash input replay, one process each
tools/fuzz_findings.py    sanitizer report entries -> findings rows
tools/fuzz_campaign.py    afl-fuzz over the [[fuzz]] targets, N at a time
tools/fuzz_stats.py       fuzzer_stats/plot_data -> campaign metrics
tools/corpus_cov.py       gcovr JSON -> corpus coverage metrics, growth verdict
tools/project_config.py  project.toml loader (Python >= 3.11, stdlib only)
tools/policy_config.py   policy.toml loader (Python >= 3.11, stdlib only)
tools/accepted_config.py accepted.toml loader (Python >= 3.11, stdlib only)
tools/documents_config.py documents.toml loader (Python >= 3.11, stdlib only)
tools/accepted.py        findings split: new, accepted, known defects, stale
tools/scope.py           tree files vs what the tools saw, set arithmetic
tools/criteria.py        coverage criteria vs the cov totals
tools/junit_summary.py   JUnit totals and per-test verdicts
tools/ingest.py          foreign CI report -> verdict, metrics, summary; tools-tsv -> validated tool lines
tools/cov_summary.py     gcovr JSON -> coverage summary
tools/cov_unexecuted.py  zero-count lines of a gcovr JSON report
tools/check_instrumented.py  compile_commands marker-flag check
tools/compile_tus.py     C/C++ translation units of a tree
                         (shared definition for the tools)
tools/cppcheck_summary.py  cppcheck XML -> scoped findings summary
tools/record.py           step records (records/<step>.json) and run.json
tools/report_reader.py   sealed 'all' results -> verified run.json
tools/report.py          verified run -> REPORT.md + report.json draft
tools/hardening.sh       ELF hardening facts via readelf
schema/records.schema.json  JSON Schema of the step records and run.json
seeded-defects-sample/  parcel-locker sample project with a defect overlay
setup/install-tools.sh   optional tool installer (not called by the engine)
norms/gost-r-iec-60880-2010.tsv   clause table for norm citations
tests/                   unittest suite and the minimal fixture
docs/limitations.md      known limitations
docs/references.md       what a reference is; record and compare
docs/records.md          step records and run.json
docs/report.md           the report draft command: inputs, outputs, limits
docs/ingest.md           judging foreign CI reports instead of running tools
docs/criteria.md         coverage acceptance criteria of the verifier policy
docs/accepted.md         the verifier's accepted-findings list
docs/fuzzing.md          the fuzz step: replay of declared fuzz targets
```

Target runtime: Linux, bash 5, Python >= 3.11 (stdlib only; the `report` command alone also needs `jinja2` and `jsonschema`). Tests use stdlib `unittest`.

## project.toml

```toml
name = "my-project"                  # required
analyse = ["src", "include"]         # required: dirs inside --tree for coverage/static scope
cmake_args = ["-DFOO=ON"]            # optional: extra cmake arguments, literal strings
```

`analyse` entries are plain relative directory paths (no absolute paths, no `.`/`..` components); each must exist inside `--tree`. `cmake_args` entries are project options only, `-D<name>[:<type>]=<value>` with `type` one of `BOOL`, `STRING`, `PATH`, `FILEPATH`, `INTERNAL`; names starting with `CMAKE_` or `SWA_` are rejected as the engine's namespace (it owns build type, compilers and flags, and the `SWA_` locations it passes to the overlay). Other cmake options (`-C`, `-P`, `-G`, `-U`, `--toolchain`) are rejected. Values are passed to every cmake configure verbatim - no expansion of any kind. The allow-list of option forms grows by need.

`[[fuzz]]` tables declare the verifier's fuzz targets; the `fuzz` step replays their stored inputs under the sanitizers (rationale and norm text in `docs/fuzzing.md`):

```toml
[[fuzz]]
target = "frame-parse"                  # required: [a-z0-9][a-z0-9-]*, unique
harness = ["fuzz/frame-parse/harness.c"]  # required: non-empty list of .c/.cc/.cpp/.cxx paths relative to --vav
link = "mylib"                          # required: CMake library target of the tree the harness links to
corpus = "fuzz/frame-parse/corpus"      # required: directory relative to --vav
crashes = "fuzz/frame-parse/crashes"    # optional: directory of stored crash inputs relative to --vav
dict = "fuzz/frame-parse/dict.txt"     # optional: AFL++ dictionary file relative to --vav (campaign only)
```

The key set is closed; `target` must be unique, `harness` entries plain relative paths of C/C++ sources inside `--vav`, `link` a CMake target-name token (`Foo::Bar` namespaced names allowed), `corpus`/`crashes`/`dict` plain relative paths inside `--vav` without control characters - `dict` must be a regular non-symlink file and is used by `campaign` only. The `fuzz` step builds one `swa-fuzz-<target>` executable per entry - the harness sources plus the engine's `lib/fuzz_driver.c`, linked against `link` - in an out-of-source overlay under `--work` that configures the tree as a CMake subdirectory, then runs every regular file directly inside `corpus` (and `crashes`, when declared) as one process. Inputs are not fuzzed or mutated: this step is replay only.

## policy.toml

Optional, in `--vav` beside `project.toml`; an absent file means no bounds and no criteria. The key set is closed - `scope` bounds the scope step's file lists, `criteria.coverage` sets the minimum coverage percentages the `criteria` step judges against the `cov` totals, `criteria.fuzz` declares what a `campaign` run must show. Every verifier decision records its grounds - a date and a reason, with an optional reference and statement file:

```toml
[[scope.unanalysed]]
path = "app"
date = 2026-12-15
reason = "app/ is built but lies outside analyse"

[[scope.uncovered]]
path = "app"
date = 2026-12-15
reason = "app/ is not part of the coverage build"

[[scope.untested]]
path = "locker-app"
date = 2026-12-15
reason = "the product binary no CTest test runs"

[criteria.coverage]
lines = 100        # minimum percent of lines covered
branches = 90.5
# functions unset: measured, no criterion
date = 2026-12-15  # grounds, required when a threshold is set
reason = "the verification plan's coverage targets"

[criteria.fuzz]
no_new_path_seconds = 300   # a target must not go this long without a new path
stability = 80              # percent of executions with the same bitmap edges
required = ["frame-parse"]  # targets that must be declared in project.toml
date = 2026-12-15           # grounds, required when a criterion is set
reason = "the campaign's acceptance criteria"
```

See `docs/scope.md`, `docs/criteria.md` and `docs/fuzzing.md`.

## The seeded-defects sample

`seeded-defects-sample/` holds a small fabricated C/C++ project - a parcel-locker controller - plus `seeded-defects-sample/vav/project.toml` which enables a defect overlay (`-DLOCKER_DEFECTS=ON`). `seeded-defects-sample/DEFECTS.md` lists every seeded defect, where it is and which step should report it:

```sh
sw-audit all --tree seeded-defects-sample/tree --vav seeded-defects-sample/vav --out OUT --work WORK
# exits 1: build FINDINGS (compiler warnings), cppcheck/tidy FINDINGS
# (static defects), san FAIL (sanitizer reports), fuzz FINDINGS
# (the stored D11 crash input)
```

With the overlay off (`analyse = ["src", "include"]`, no `cmake_args`) every step is OK and `all` exits 0: cppcheck reads every translation unit of the build, so the library API's callers in `tests/` and `app/` are seen and nothing is reported unused.

`seeded-defects-sample/reference/ubuntu-26.04/` holds a reference recorded on Ubuntu 26.04 with the system toolchain; `sw-audit compare --out OUT --ref seeded-defects-sample/reference/ubuntu-26.04` checks a fresh overlay-on run against it (see `docs/references.md`).
