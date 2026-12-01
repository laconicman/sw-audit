# shellcheck shell=bash disable=SC2154
# step_cov - coverage build, test run and gcovr report for the analyse dirs.
#
# ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
# (paraphrase: the verification plan must define the objective evidence needed to confirm the extent of testing - this report is that evidence)
#
# Evidence: <out>/logs/cov-configure.log, <out>/logs/cov-build.log,
# <out>/logs/cov-test.log, <out>/logs/cov-gcovr.log,
# <out>/coverage/unit.json, <out>/coverage/gcovr.txt,
# <out>/coverage/html/, <out>/coverage/summary.txt

step_cov() {
    fresh_evidence cov "$OUT/logs/cov-configure.log" \
        "$OUT/logs/cov-build.log" "$OUT/logs/cov-test.log" \
        "$OUT/logs/cov-gcovr.log" "$OUT/coverage" || return
    need_tools cov cmake make gcc g++ ctest gcovr gcov python3 || return
    local bd=$WORK/build/cov
    cmake_build cov cov-configure.log cov-build.log Debug \
        -DCMAKE_C_FLAGS="$COV_FLAGS" -DCMAKE_CXX_FLAGS="$COV_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON || {
        set_status cov ERROR "build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return
    }
    mkdir -p "$OUT/coverage/html"
    run_in "$bd" "$OUT/logs/cov-test.log" ctest --test-dir "$bd" \
        --output-on-failure
    local filters=() a esc
    for a in "${ANALYSE[@]}"; do
        esc=$(esc_re "$TREE/$a/")
        filters+=(--filter="$esc")
    done
    run "$OUT/logs/cov-gcovr.log" gcovr --root "$TREE" "${filters[@]}" \
        --json-pretty --json="$OUT/coverage/unit.json" \
        --txt="$OUT/coverage/gcovr.txt" \
        --html-details="$OUT/coverage/html/index" "$bd"
    {
        python3 "$ENGINE_DIR/tools/cov_summary.py" \
            "$OUT/coverage/unit.json" \
            "$(gcovr --version 2>/dev/null | head -1)" \
            "$(gcov --version 2>/dev/null | head -1)" 2>&1 || true
    } > "$OUT/coverage/summary.txt" || {
        set_status cov ERROR "cannot write $OUT/coverage/summary.txt"
        return
    }
    # ERROR only when coverage could not be measured; a test failure in
    # the coverage build is FAIL - the run happened and produced data
    local bad='' rc
    rc=$(tail -1 "$OUT/logs/cov-gcovr.log")
    [ "$rc" = '[exit 0]' ] || bad="$bad gcovr"
    if grep -q 'No tests were found' "$OUT/logs/cov-test.log" 2>/dev/null; then
        bad="$bad no tests"
    fi
    if [ ! -s "$OUT/coverage/summary.txt" ] \
        || [ ! -s "$OUT/coverage/unit.json" ]; then
        bad="$bad summary"
    fi
    if [ -n "$bad" ]; then
        set_status cov ERROR "problems:${bad}"
    elif [ "$(tail -1 "$OUT/logs/cov-test.log")" != '[exit 0]' ]; then
        set_status cov FAIL 'tests failed in the coverage build'
    else
        set_status cov OK
    fi
}
