# Known limitations

ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.2
(paraphrase: records of errors and limitations of tool programs are kept for as long as the tool's output can introduce a defect into the final software)

1. The run id replaces `/` in the project name with `.`, so two names differing only in `.` vs `/` yield the same prefix - callers that store runs by name must refuse such a pair.
2. The engine does not check that `name` matches the tree it is handed - that is the caller's check.
3. Only C and C++ translation units are instrumented and analysed; assembly and other languages are built but not instrumented or analysed, and generated code in the tree is not seen.
4. Results depend on the tool versions found on the machine, recorded in `logs/versions.txt`.
5. Symlinks in `--tree` and `--vav` are recorded by their target text, with absolute targets inside the digested directory recorded relative to `<root>`; a target outside the tree is not itself digested, so trees differing only inside an external symlink target give the same digest.
6. The provenance step reads git metadata of `--tree` and `--vav` with hooks and file monitors disabled, but later steps build and run the tree's own code; a tree from an untrusted source should be audited in a container or under an unprivileged account.
7. The dynamic steps cover CMake/CTest projects only: a tree without a working `CMakeLists.txt` gets `build ERROR` and the dependent steps cannot run. "Tests" means whatever the project registers with CTest - the engine does not judge their quality. JUnit output needs CMake 3.21 or newer (`ctest --output-junit`).
8. Coverage is collected for the `analyse` directories only; code compiled from elsewhere in the tree is invisible to the report, and the `cov` step has no thresholds - `OK` means the report was produced, not that coverage is sufficient.
9. The sanitizer step runs the same CTest suite under ASan/UBSan/LSan; defects that need a different harness (fuzzers, hardware, long-running scenarios) are out of scope.
10. `cmake_args` accepts project options only (`-D<name>[:<type>]=<value>`, no `CMAKE_` names); other cmake options are rejected, and the accepted forms grow by need as projects require them.
11. A location path (`--tree`, `--vav`, `--out`, `--work`) that contains a control character, a tab or a newline included, is refused.
12. Static-analysis capabilities depend on the cppcheck version found on `PATH`: the optional arguments (`--check-level=exhaustive`, `--checkers-report`) are probed and the decision is recorded in `logs/cppcheck-summary.txt`, so an older cppcheck silently runs at its default level.
13. cppcheck reads every C/C++ translation unit of `compile_commands.json` - whole-program checks need the callers - while the `analyse` directories bound what is reported: findings located outside them are counted in the summary but not listed and do not affect the verdict. Headers are reached only through inclusion, and a header that no translation unit includes is never seen. clang-tidy gets its file list from the same database, so sources the build does not compile are invisible to both steps.
14. The tidy project run covers every translation unit of the tree, but only when the tree carries its own `.clang-tidy`; without one, only the `analyse` directories are checked (with the engine's check set). Tests outside `analyse` are therefore seen by the project run alone.
15. The `symbols` step's hardening facts are a lower bound: a missing `__stack_chk_fail` or `_chk` symbol means the protection left no trace in the binary, not that it is off - there may have been nothing to harden. `pie`/`relro`/`nx` are read from the ELF headers and are exact.
16. cppcheck's cross-translation-unit checks see the whole build, but only findings located in the `analyse` directories reach the verdict: a defect whose only reportable location is outside them is counted in `logs/cppcheck-summary.txt` and otherwise invisible. Widening `analyse` subjects those files to every step, not just cppcheck.
17. A reference matches only the exact tool version lines and options it was recorded with: after a tool update or a change to the sample tree the reference must be re-recorded and the diff reviewed by a person.
18. The sanitizer summaries were byte-identical across repeated runs here, but sanitizer reports are not guaranteed deterministic in general, so a `DIFFERS` in `logs/san-summary.txt` needs a person's judgment.
19. The recorded build environment is a fixed list (`CC`, `CXX`, `CFLAGS`, `CXXFLAGS`, `CPPFLAGS`, `LDFLAGS`, `CPATH`, `C_INCLUDE_PATH`, `CPLUS_INCLUDE_PATH`, `LIBRARY_PATH`) plus every `CMAKE_*` variable; other environment influences on the compiler or the tests are not recorded.
20. Step records and `run.json` carry verdicts, evidence digests and count metrics; individual findings still live in the text summaries.
21. An ingested check carries tool identity only when its `[[ingest]]` entry declares `tools`: the declaration is the producer's own, copied and hashed with the run but not verified - nothing proves the named tools produced the report, and the declaration has no variant, configuration or checksum fields. Without `tools` the record has `metrics` but no `tools` entries.
22. With `diagnostics-text` an empty report cannot be told from an analysis that never ran or read no files: both give `OK` "no diagnostics".
23. `ingest` supports only the `diagnostics-text`, `junit`, `cobertura` and `llvm-cov-text` report formats; other pipelines' outputs need a new format in `tools/ingest.py` first.
24. `ingest` trusts the foreign report as given: nothing proves the detectors behind it fired, ran on this tree, or ran at all - the verdict judges the report's contents only.
25. `--from` must not change while `ingest` runs: the provenance step detects a change (the `from` digest differs) and ends `ERROR`, but a file swapped and swapped back in between is not detected.
26. The scope step's read set is the compiler's include set of the release build - the files the `*.o.d` dependency files name - which can differ from what cppcheck's own preprocessor read; clang-tidy is not checked separately (its audit unit list comes from the same compile database and `analyse` directories).
27. A policy entry that names a directory tolerates every file under it, including files added under it later; the tolerated files are each listed in `logs/scope-summary.txt`, so the widening is visible - but only to a reader of the reference.
28. Generators other than CMake's Makefile generator, or compilers that leave no `*.o.d` dependency files, give `scope ERROR`: without them the read set cannot be proven.
29. `ingest` runs have no `scope` step: foreign pipelines publish no file lists yet.
30. An executable run only through a wrapper script - a CTest `COMMAND` naming something other than the binary itself - counts as untested.
31. A CTest name registered more than once, or whose JUnit cases are not all non-skipped, credits no executable: the JUnit report joins cases by bare name, so `scope` cannot tell which registration a case belongs to and fails closed - the executables count as untested.
32. A file symlink in the tree is not a tree file: the inventory lists regular files only and every compared path is resolved physically, so a link whose target lies outside the tree is never checked - consistent with the symlink limitation the digests already carry.
33. Criteria are evaluated on the coverage totals over the `analyse` directories only: there are no per-module or per-file criteria.
34. There is no exclusion register for uncovered points: a criterion below 100 is the only way to tolerate them today.
35. Criteria are evaluated even when the tests failed in the coverage build - a `cov` FAIL still carries metrics, and the `cov` verdict itself reports the test failures.
36. `ingest` runs have no `criteria` step: ingested coverage checks record their totals and `same_as` can cross-check two reports of one measurement, but no threshold is applied to them - the `criteria` step is part of `all` runs only.
37. For `cobertura` the recorded totals are the root element's `lines-*`/`branches-*` attributes as the producer published them, not recomputed from the `<line>` elements: a report whose attributes disagree with its own lines is taken at its word.
38. For `llvm-cov-text` the Regions, Instantiations and MC/DC Conditions groups are parsed for column alignment but not recorded: only lines, branches and functions reach the metrics.
39. `same_as` compares the coverage totals only: two reports that agree in the lines/branches/functions totals but differ per file or per function pass the comparison.
