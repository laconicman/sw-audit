# shellcheck shell=bash disable=SC2154
# step_test - run the CTest suite of the release build.
#
# ГОСТ Р МЭК 60880-2010, 8.2.3.1.3 «Отчет о тестированиях программного обеспечения», п. 8.2.3.1.3.1
# (paraphrase: the test report presents the verification results that show whether the software works according to the project specification)
#
# Evidence: <out>/logs/test.log, <out>/logs/test-summary.txt,
# <out>/tests/unit.xml

step_test() {
    fresh_evidence test || return
    # scope reads this step's JUnit report: its verdict is stale the
    # moment the evidence is replaced
    invalidate_steps scope
    need_tools test ctest python3 || return
    require_release_build test || return
    local bd=$WORK/build/release
    mkdir -p "$OUT/logs" "$OUT/tests"
    run_in "$bd" "$OUT/logs/test.log" ctest --test-dir "$bd" \
        --output-on-failure --timeout "$TEST_TIMEOUT" \
        --output-junit "$OUT/tests/unit.xml"
    if [ -f "$OUT/tests/unit.xml" ]; then
        if ! python3 "$ENGINE_DIR/tools/junit_summary.py" \
                "$OUT/tests/unit.xml" \
                > "$OUT/logs/test-summary.txt" 2>&1; then
            set_status test ERROR "summary tool failed: junit_summary.py"
            return
        fi
    elif ! echo 'no junit report' > "$OUT/logs/test-summary.txt"; then
        set_status test ERROR \
            "cannot write $(status_rel "$OUT/logs/test-summary.txt")"
        return
    fi
    if ! junit_totals "$OUT/tests/unit.xml"; then
        set_status test ERROR 'no junit report or unreadable'
        return
    fi
    if ! record_metrics < <(printf 'tests\t%s\nfailures\t%s\nerrors\t%s\nskipped\t%s\n' \
            "$JUNIT_TESTS" "$JUNIT_FAILURES" "$JUNIT_ERRORS" \
            "$JUNIT_SKIPPED"); then
        set_status test ERROR 'cannot record metrics'
        return
    fi
    local crc
    crc=$(tail -1 "$OUT/logs/test.log" \
        | sed -n 's/^\[exit \([0-9][0-9]*\)\]$/\1/p')
    if [ "$JUNIT_TESTS" -eq 0 ]; then
        set_status test ERROR 'no tests'
    elif [ "$((JUNIT_FAILURES + JUNIT_ERRORS))" -gt 0 ]; then
        set_status test FAIL \
            "test failures: $((JUNIT_FAILURES + JUNIT_ERRORS)) of $JUNIT_TESTS tests"
    elif [ "$JUNIT_SKIPPED" = "$JUNIT_TESTS" ]; then
        set_status test ERROR 'tests did not run'
    elif [ -n "$crc" ] && [ "$crc" != 0 ]; then
        set_status test FAIL "ctest exited $crc"
    else
        set_status test OK "$JUNIT_TESTS tests, $JUNIT_SKIPPED skipped"
    fi
}
