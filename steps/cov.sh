# shellcheck shell=bash disable=SC2154
# step_cov - coverage build, test run and gcovr report for the analyse dirs.
#
# ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
# (paraphrase: the verification plan must define the objective evidence needed to confirm the extent of testing - this report is that evidence)
#
# Evidence: <out>/logs/cov-configure.log, <out>/logs/cov-build.log,
# <out>/logs/cov-test.log, <out>/logs/cov-gcovr.log,
# <out>/coverage/unit.json, <out>/coverage/gcovr.txt,
# <out>/coverage/html/, <out>/coverage/summary.txt,
# <out>/coverage/tests.xml

step_cov() {
    fresh_evidence cov || return
    # scope reads this step's coverage report: its verdict is stale
    # the moment the evidence is replaced
    invalidate_steps scope
    need_tools cov cmake make gcc g++ ctest gcovr gcov python3 || return
    work_subdir build/cov >/dev/null || {
        set_status cov ERROR \
            "$(status_rel "$WORK/build/cov") leaves --work"
        return
    }
    local bd=$WORK/build/cov
    cmake_build cov cov-configure.log cov-build.log Debug \
        -DCMAKE_C_FLAGS="$COV_FLAGS" -DCMAKE_CXX_FLAGS="$COV_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON || {
        set_status cov ERROR "build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return
    }
    # the tree may override flags in its own CMakeLists - verify the
    # coverage instrumentation actually reached every translation unit
    local instr_msg
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" --coverage 2>&1) || {
        printf '%s\n' "$instr_msg" >&2
        set_status cov ERROR "${instr_msg%%$'\n'*}"
        return
    }
    printf '%s\n' "$instr_msg" >&2
    mkdir -p "$OUT/coverage/html"
    run_in "$bd" "$OUT/logs/cov-test.log" ctest --test-dir "$bd" \
        --output-on-failure --output-junit "$OUT/coverage/tests.xml"
    local filters=() a esc
    for a in "${ANALYSE[@]}"; do
        esc=$(esc_re "$TREE/$a/")
        filters+=(--filter="$esc")
    done
    run "$OUT/logs/cov-gcovr.log" gcovr --root "$TREE" "${filters[@]}" \
        --json-pretty --json="$OUT/coverage/unit.json" \
        --txt="$OUT/coverage/gcovr.txt" \
        --html-details="$OUT/coverage/html/index" "$bd"
    if ! python3 "$ENGINE_DIR/tools/cov_summary.py" \
            "$OUT/coverage/unit.json" \
            "$(gcovr --version 2>/dev/null | head -1)" \
            "$(gcov --version 2>/dev/null | head -1)" \
            > "$OUT/coverage/summary.txt" 2>&1; then
        set_status cov ERROR "summary tool failed: cov_summary.py"
        return
    fi
    # ERROR only when coverage could not be measured; a test failure in
    # the coverage build is FAIL - the run happened and produced data
    local bad=''
    [ "$(tail -1 "$OUT/logs/cov-gcovr.log")" = '[exit 0]' ] \
        || bad="$bad gcovr"
    if [ ! -s "$OUT/coverage/unit.json" ]; then
        bad="$bad data"
    fi
    if [ -n "$bad" ]; then
        set_status cov ERROR "problems:${bad}"
        return
    fi
    if ! junit_totals "$OUT/coverage/tests.xml" \
        || [ "$JUNIT_TESTS" -eq 0 ] \
        || [ "$JUNIT_SKIPPED" -eq "$JUNIT_TESTS" ]; then
        set_status cov ERROR 'no tests ran in the coverage build'
    elif [ "$(tail -1 "$OUT/logs/cov-test.log")" != '[exit 0]' ] \
        || [ "$((JUNIT_FAILURES + JUNIT_ERRORS))" -gt 0 ]; then
        set_status cov FAIL 'tests failed in the coverage build'
    else
        set_status cov OK
    fi
}
