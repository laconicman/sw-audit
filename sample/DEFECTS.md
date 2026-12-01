# Deliberate defects in the sample tree

`sample/tree/defects/` is compiled only with `-DLOCKER_DEFECTS=ON` (the sample `project.toml` sets it through `cmake_args`). Every defect carries a `deliberate defect: <id>` comment. Dynamic defects are exercised by dedicated CTest executables: they pass in the release and coverage builds and are reported by the sanitizers. Static defects sit behind carrier functions that tests call with a false flag, so static analysers see the calls while no run executes the bodies; their rows are verified when the static-analysis steps arrive.

| id  | class                              | where                              | expected detector            | evidence                                                        |
|-----|------------------------------------|------------------------------------|------------------------------|---------------------------------------------------------------|
| D01 | unused variable                    | defects/defects.c `def_unused_var` | compiler warning             | build-warnings.txt: unused variable                            |
| D02 | sign compare                       | defects/defects.c `def_sign_compare` | compiler warning           | build-warnings.txt: comparison of integer expressions         |
| D03 | implicit fallthrough               | defects/defects.c `def_fallthrough` | compiler warning            | build-warnings.txt: this statement may fall through            |
| D04 | heap out-of-bounds read            | defects/defects.c `def_oob_read`   | ASan / UBSan                 | san-summary.txt: heap-buffer-overflow or 'insufficient space' object-size report at defects.c |
| D05 | heap use-after-free                | defects/defects.c `def_uaf_read`   | ASan                         | san-summary.txt: heap-use-after-free, defects.c               |
| D06 | memory leak                        | defects/defects.c `def_leak`       | LSan                         | san-summary.txt: detected memory leaks, defects.c             |
| D07 | shift exponent >= width            | defects/defects.c `def_shift_wide` | UBSan                        | san-summary.txt: runtime error: shift exponent                |
| D08 | signed integer overflow            | defects/defects.c `def_signed_overflow` | UBSan                   | san-summary.txt: runtime error: signed integer overflow       |
| D09 | uncovered branch                   | defects/defects.c `def_cov_branch` | coverage                     | coverage/summary.txt: untaken branch / line without execution |
| D10 | never-called function              | defects/defects.c `def_cov_never_called` | coverage                | coverage/summary.txt: function without calls                 |
| S01 | division by zero                   | defects/defects.c `def_div_zero`   | static analysis              | verified when static-analysis steps arrive                    |
| S02 | constant array index out of bounds | defects/defects.c `def_const_oob`  | compiler warning / static    | verified when static-analysis steps arrive                    |
| S03 | double free                        | defects/defects.c `def_double_free`| static analysis              | verified when static-analysis steps arrive                    |
| S04 | null dereference                   | defects/defects.c `def_null_deref` | compiler warning / static    | verified when static-analysis steps arrive                    |
| S05 | leak on an error path              | defects/defects.c `def_errpath_leak` | static analysis            | verified when static-analysis steps arrive                    |
| S06 | unused function                    | defects/defects.c `def_unused_function` | compiler warning / static | verified when static-analysis steps arrive                    |
| S07 | C++ use after move                 | defects/defects.cpp `def_move_uaf` | clang-tidy                  | verified when static-analysis steps arrive                    |
| S08 | copy bounded by the wrong size     | defects/defects.c `def_wrong_size_copy` | static analysis          | verified when static-analysis steps arrive                    |
| S09 | index overflow past `<=` check     | defects/defects.c `def_index_offbyone` | static analysis         | verified when static-analysis steps arrive                    |

## Expected result

With the overlay on, `sw-audit all` on `sample/vav` exits **1**: `build` reports FINDINGS (the D01-D03 warnings plus whatever the compiler says about the static defects), `test` is OK, `cov` is OK, `san` is FAIL (the D04-D08 reports). With the overlay off the same tree is clean and `all` exits 0. Tools may report more than what was seeded; the table lists what each defect was planted to show.
