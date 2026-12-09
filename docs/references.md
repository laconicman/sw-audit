# References

ГОСТ Р МЭК 60880-2010, 14.3.2 «Аттестация инструментальных программ», п. 14.3.2.3
(paraphrase: the tool qualification strategy takes account of testing and validation of the tool)

A **reference** is the set of deterministic summaries of one finished run of `sw-audit all`, kept under version control as the engine's own regression evidence: it answers "did the engine's output change?" for the tree and tool set it was recorded with. The directory name (e.g. `ubuntu-26.04`) is only a label; `basis.txt` is what ties the reference to its run.

## What a reference is tied to

`sw-audit record --out DIR --ref DIR` writes `basis.txt` plus the summaries themselves. The basis pins the run to:

- the tool lines of `logs/versions.txt` as `name<TAB>version` (the path column is dropped - where a tool lives is not part of what it reports);
- the `project description:`, `verifier policy:`, `accepted findings:` and `environment:` blocks of `versions.txt` verbatim, except the `JOBS=` line (parallelism must not change results and depends on the machine); the `environment:` block includes the fixed build-environment list (`BUILD_ENV_VARS` in `config/tools.sh`) and every `CMAKE_*` variable, so compiler and CMake inputs inherited from the caller's environment are part of the basis;
- the `tree`/`vav` digests recorded in the run's `inputs`.

Excluded on purpose: the date line, `uname`, the os-release lines, the run id and the engine identity - the reference is committed in the engine's repository, so its commit can never equal the commit of the run that produced it; `compare` is the check on the engine.

The compared files (`REFERENCE_FILES` in `lib/common.sh`) are `status.txt`, the probe/build-warnings/cppcheck/tidy/test/san/fuzz/symbols/scope/criteria/accepted summaries and `coverage/summary.txt` - the deterministic output of a complete run.

## Recording and comparing

```sh
sw-audit record  --out DIR --ref DIR   # DIR absent or an empty directory
sw-audit compare --out DIR --ref DIR
```

`record` refuses (exit 2) unless the run is the sealed output of one `sw-audit all` invocation - a `sealed` file at the top of `--out` is present and every step has a non-`ERROR` line in `status.txt` - its basis can be determined and every compared file exists. Only a sealed run is acceptable because a step rerun into a finished `--out` replaces a summary while `versions.txt` still describes the old options; the rerun removes the seal. The reference is built in a temporary sibling directory and renamed, so a failed record leaves nothing behind.

`compare` has three exits:

- **0** - every compared file is byte-identical; the last line prints `<n> of <total> identical`.
- **1** - at least one file `DIFFERS`; the full `diff -u` of each differing file follows its marker line.
- **2** - the run cannot be compared with this reference: no `basis.txt`, a run that is not one sealed `all` invocation, an undeterminable basis, a missing file on either side, or a different basis - "not comparable: the reference was recorded with other tools, options or inputs" with the `diff -u` of the two bases.

Neither command takes `--tree`, `--vav` or `--work`, binds inputs or writes into `--out`; `--out` and `--ref` must be disjoint in both directions. `--ref` may lie inside the engine checkout - the sample's own reference does; the read-only rule is about runs, and recording a reference is a deliberate maintainer action at a caller-named location.

`tests/test_reference.py` checks the committed reference against the committed sample on every run: it catches a changed sample in CI. A changed tool cannot be caught there, so the pre-merge run on the reference machine must end with `compare` exit 0.

## Why the basis pins exact versions

Three options were considered:

1. one reference per platform name - rejected: two machines with the same platform name can carry different tool versions, so a difference would be ambiguous;
2. a reference tied to the exact tool versions and options it was recorded with - **chosen**: a tool update gives "not comparable" rather than a false "differs";
3. comparing which seeded defects are detected instead of the output - survives tool updates but is weaker than a byte comparison; `tests/test_sample.py` already does (3) for the seeded defects on any platform.

After a tool update or a change to the sample tree the reference must be re-recorded and the diff reviewed by a person.
