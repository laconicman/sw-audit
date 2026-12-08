# Scope completeness

The `scope` step answers the question the project description cannot answer for itself: did the tools actually see every C/C++ file the tree holds? `analyse` and the build are claims; `scope` compares them with what cppcheck, the compiler's dependency files, gcovr and CTest saw, bounded by an optional verifier policy. It runs after `symbols` and before `provenance`, and its verdicts are `OK` or `ERROR` only - there is no `FINDINGS`.

## What is compared

Tree files are every regular file under `--tree` with a C/C++ source suffix or a header suffix (`.h`, `.hh`, `.hpp`, `.hxx`, `.h++`, `.ipp`, `.inl`, `.tcc`); a file symlink is not a tree file, `.git` is not descended into and directory symlinks are not followed. Every compared path is resolved physically, so a `--tree` or `--work` spelled through a symlinked component - or a unit listed through one - still matches its depfile. Three lists are computed from them, all paths tree-relative and sorted:

- **unanalysed** - tree files outside every `analyse` directory, or not read by the analyser. "Read" means a translation unit of `<out>/sast/cppcheck-files.txt`, or a file named as a prerequisite in the compiler dependency file (`*.o.d`) of such a unit under `<work>/build/release` - the include set of the release build's compilation;
- **uncovered** - tree files with a source suffix (headers excluded) absent from the `files` of `<out>/coverage/unit.json`, the gcovr report;
- **untested** - the ELF executables of the release build (the same discovery the `symbols` step uses) that are not the `command[0]` of a CTest test which ran: registered in `ctest --show-only=json-v1`, kept as `<out>/scope/ctest-tests.json`, and not skipped-only in `<out>/tests/unit.xml`.

A CTest name credits an executable only when it is registered exactly once in the listing and every JUnit case of that name ran: the report joins cases by bare name, so a duplicate registration or a skipped namesake credits nothing.

## The policy

`policy.toml` in `--vav`, beside `project.toml`, is optional; an absent file means every bound is empty:

```toml
[scope]
unanalysed = ["app", "tests"]   # tree-relative paths
uncovered  = ["app", "tests"]
untested   = ["locker-app"]     # release-build-relative executable paths
```

The key set is closed: top level only `scope`, inside it only those three keys, each an optional list of plain relative paths - the same validation `project.toml` applies (strings, not absolute, no empty, `.` or `..` components, no control characters). An entry tolerates the file equal to it or every file under it as a directory; there are no globs, and `tes` does not tolerate `tests/x.c`. An invalid policy makes `sw-audit` exit 2 before any step runs, and the effective lists are written into `logs/versions.txt` between the project description and the environment blocks, so they are part of the reference basis. `policy.toml` itself is covered by the `vav` digest like everything else in `--vav`.

Each list is split into tolerated and beyond-bound entries: a tolerated file is listed in the summary with the policy entry that tolerates it; a beyond-bound one has no such entry.

## Verdicts

- `ERROR` "cannot check: \<what\>" when an input is missing or unreadable - the cppcheck file list, the dependency files, the gcovr report, the JUnit report, the ctest listing or the release build;
- `ERROR` "no dependency file for \<unit\>" when a cppcheck translation unit has no `*.o.d` under the release build - without it the read set cannot be proven;
- `ERROR` "beyond the policy: N unanalysed, N uncovered, N untested" (only the non-zero parts are listed) when any list has entries no policy entry tolerates;
- otherwise `OK` "scope complete".

The tolerated entries also feed the run verdict's exceptions bracket: when every step is `OK` but tolerated entries exist, `status.txt`'s first line reads `OK (with exceptions: scope T)` and `run.json` carries `exceptions.scope_tolerated` - the tolerated entries summed over the three lists, so a file tolerated in two lists counts twice.

The step records the metrics `unanalysed`, `unanalysed_beyond`, `uncovered`, `uncovered_beyond`, `untested`, `untested_beyond` and `tree_files`.

## Evidence

`<out>/logs/scope-ctest.log` (the ctest listing, run through the usual logging convention), `<out>/scope/ctest-tests.json` (its JSON body), `<out>/scope/tree-files.txt`, `<out>/scope/read-files.txt` and `<out>/logs/scope-summary.txt` - the deterministic summary a reference compares byte for byte.

## What it does not prove

`scope` checks the completeness of the file lists, not correctness: a file can be analysed, covered and executed and still be wrong. The read set is the compiler's include set of the release build, which can differ from what cppcheck's own preprocessor read; clang-tidy is not checked separately; `ingest` runs have no scope step. The remaining caveats are in `docs/limitations.md`.
