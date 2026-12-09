# Deliberate defects in the sample tree

`seeded-defects-sample/tree/defects/` is compiled only with `-DLOCKER_DEFECTS=ON` (the sample `project.toml` sets it through `cmake_args`). Every defect carries a `deliberate defect: <id>` comment. Dynamic defects are exercised by dedicated CTest executables: they pass in the release and coverage builds and are reported by the sanitizers. D11 is the exception: its test calls the function with a valid buffer only, so `san` stays clean on it - the defect fires on the one stored crash input of the `fuzz` step's replay (`vav/fuzz/def-fuzz/crashes/`). Static defects sit behind carrier functions that `tests/test_static.cpp` calls with a false flag, so static analysers see the calls while no run executes the bodies.

## Identifiers

The ids are local to this sample and come from no external catalogue. The letter says how the defect is meant to be shown: `D` by building or running the code (compiler warnings, sanitizers, coverage), `S` by static analysis of the source. The number is just the order in which the defect was added. The same id appears in the `deliberate defect: <id>` comment at the defect's place in the code and in the name of the test that triggers it (`test_d04_oob`, … for the dynamic defects; the carrier calls in `test_static` for the static ones).

| id  | class                              | where                              | expected detector            | evidence                                                        |
|-----|------------------------------------|------------------------------------|------------------------------|---------------------------------------------------------------|
| D01 | unused variable                    | defects/defects.c `def_unused_var` | compiler warning             | build-warnings.txt: unused variable 'unused', defects.c:18   |
| D02 | sign compare                       | defects/defects.c `def_sign_compare` | compiler warning           | build-warnings.txt: comparison of integer expressions of different signedness, defects.c:25 |
| D03 | implicit fallthrough               | defects/defects.c `def_fallthrough` | compiler warning            | build-warnings.txt: this statement may fall through, defects.c:35 |
| D04 | heap out-of-bounds read            | defects/defects.c `def_oob_read`   | ASan / UBSan                 | san-summary.txt: load of address with insufficient space for an object of type 'int', defects.c:61 |
| D05 | heap use-after-free                | defects/defects.c `def_uaf_read`   | ASan                         | san-summary.txt: heap-use-after-free, defects.c:76            |
| D06 | memory leak                        | defects/defects.c `def_leak`       | LSan                         | san-summary.txt: detected memory leaks, defects.c              |
| D07 | shift exponent >= width            | defects/defects.c `def_shift_wide` | UBSan                        | san-summary.txt: shift exponent 33 is too large, defects.c:92 |
| D08 | signed integer overflow            | defects/defects.c `def_signed_overflow` | UBSan                   | san-summary.txt: signed integer overflow, defects.c:97        |
| D09 | uncovered branch                   | defects/defects.c `def_cov_branch` | coverage                     | coverage/summary.txt: untaken branch / line without execution in def_cov_branch |
| D10 | never-called function              | defects/defects.c `def_cov_never_called` | coverage                | coverage/summary.txt: functions without calls: def_cov_never_called, defects.c:109 |
| D11 | heap out-of-bounds read via a trusted length byte | defects/defects.c `def_fuzz_read` | ASan (fuzz replay) | fuzz-summary.txt: heap-buffer-overflow, defects.c |
| S01 | division by zero                   | defects/defects.c `def_div_zero`   | cppcheck + clang-tidy       | cppcheck-summary.txt: zerodiv, defects.c:118; tidy-summary.txt: clang-analyzer-core.DivideZero, defects.c:118 |
| S02 | constant array index out of bounds | defects/defects.c `def_const_oob`  | cppcheck + clang-tidy       | cppcheck-summary.txt: arrayIndexOutOfBounds, defects.c:124; tidy-summary.txt: clang-analyzer-security.ArrayBound, defects.c:124 |
| S03 | double free                        | defects/defects.c `def_double_free`| cppcheck + clang-tidy + GCC | cppcheck-summary.txt: doubleFree, defects.c:135; tidy-summary.txt: clang-analyzer-unix.Malloc, defects.c:135; build-warnings.txt: pointer 'p' used after 'free', defects.c:135 |
| S04 | null dereference                   | defects/defects.c `def_null_deref` | cppcheck + clang-tidy       | cppcheck-summary.txt: nullPointer, defects.c:141; tidy-summary.txt: clang-analyzer-core.NullDereference, defects.c:141 |
| S05 | leak on an error path              | defects/defects.c `def_errpath_leak` | cppcheck + clang-tidy     | cppcheck-summary.txt: memleak, defects.c:151; tidy-summary.txt: clang-analyzer-unix.Malloc, defects.c:151 |
| S06 | unused function                    | defects/defects.c `def_unused_function` | cppcheck + GCC + coverage | cppcheck-summary.txt: unusedFunction, defects.c:158; build-warnings.txt: defined but not used, defects.c:158; coverage/summary.txt: functions without calls, defects.c:158 |
| S07 | C++ use after move                 | defects/defects.cpp `def_move_uaf` | clang-tidy + cppcheck      | tidy-summary.txt: bugprone-use-after-move and clang-analyzer-cplusplus.Move, defects.cpp:16; cppcheck-summary.txt: accessMoved, defects.cpp:16 |
| S08 | copy bounded by the wrong size     | defects/defects.c `def_wrong_size_copy` | cppcheck + clang-tidy  | cppcheck-summary.txt: bufferAccessOutOfBounds, defects.c:169; tidy-summary.txt: DeprecatedOrUnsafeBufferHandling, defects.c:169 |
| S09 | index overflow past `<=` check     | defects/defects.c `def_index_offbyone` | cppcheck                 | cppcheck-summary.txt: arrayIndexOutOfBoundsCond, defects.c:182 |
| S10 | NULL used as a null pointer (C++)  | defects/defects.cpp `def_null_literal` | clang-tidy project run  | tidy-summary.txt (project): modernize-use-nullptr, defects.cpp:21 |

The evidence lines above were taken with cppcheck 2.19 and clang-tidy 21. Older versions report fewer of them: cppcheck 2.13, for one, does not report S08, which clang-tidy still shows. A defect counts as detected when at least one of its detectors reports it.

## Expected result

With the overlay on, `sw-audit all` on `seeded-defects-sample/vav` exits **1**:

```
FAIL
versions   OK 
probe      OK 
build      FINDINGS compiler warnings in tree
cppcheck   FINDINGS findings in scope: 20
tidy       FINDINGS clang-tidy diagnostics: 14
test       OK 
cov        OK 
san        FAIL test failure or sanitizer report
fuzz       FINDINGS 1 findings in 1 of 5 inputs
symbols    OK 
provenance OK 
```

`build` reports the D01-D03 warnings plus what the compiler says about the static defects (`-Wuse-after-free`, `-Wunused-function`, `-Wshift-count-overflow`). `cppcheck` reads every translation unit of the build - the `def_*` callers in `tests/` are seen, so only the functions nothing calls are `unusedFunction` - and `tidy` report the S-rows above plus further hits on the same functions. `san` fails on the D04-D08 reports. `fuzz` replays the `def-fuzz` target's four corpus inputs and one stored crash input: the crash input's lying length byte makes `def_fuzz_read` read past the buffer, and the report lands on D11. `symbols` checks the release executables and finds the toolchain's hardening facts (PIE, full RELRO, stack protector, FORTIFY, NX all present on this toolchain).

With the overlay off (`analyse = ["src", "include"]`, no `LOCKER_DEFECTS`) the same tree exits **0**:

```
OK
versions   OK 
probe      OK 
build      OK 
cppcheck   OK 
tidy       OK 
test       OK 
cov        OK 
san        OK 
symbols    OK 
provenance OK 
```

Every step is clean: cppcheck analyses all five translation units of the build and finds nothing in scope, and both tidy runs pass.

Tools may report more than what was seeded; the table lists what each defect was planted to show.
