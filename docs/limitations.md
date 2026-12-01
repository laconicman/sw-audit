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
