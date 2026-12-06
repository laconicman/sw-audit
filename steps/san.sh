# shellcheck shell=bash disable=SC2154
# step_san - sanitizer build and test run of the tree.
#
# ГОСТ Р МЭК 60880-2010, 8.2.3.1.3 «Отчет о тестированиях программного обеспечения», п. 8.2.3.1.3.1
# (paraphrase: the test report presents the verification results that show whether the software works according to the project specification - this step serves the same clause by a different method: the suite runs under sanitizers instead of plainly)
#
# Evidence: <out>/logs/san-configure.log, <out>/logs/san-build.log,
# <out>/logs/san-test.log, <out>/logs/san-summary.txt,
# <out>/tests/san.xml

step_san() {
    fresh_evidence san || return
    need_tools san cmake make "$SAN_CC" "$SAN_CXX" ctest python3 || return
    work_subdir build/san >/dev/null || {
        set_status san ERROR \
            "$(status_rel "$WORK/build/san") leaves --work"
        return
    }
    local bd=$WORK/build/san
    cmake_build san san-configure.log san-build.log Debug \
        -DCMAKE_C_COMPILER="$SAN_CC" -DCMAKE_CXX_COMPILER="$SAN_CXX" \
        -DCMAKE_C_FLAGS="$SAN_FLAGS" -DCMAKE_CXX_FLAGS="$SAN_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON || {
        set_status san ERROR "build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return
    }
    # the tree may override flags in its own CMakeLists - verify the
    # sanitizer instrumentation actually reached every translation unit
    local instr_msg
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" \
        -fsanitize=address -fsanitize=undefined 2>&1) || {
        printf '%s\n' "$instr_msg" >&2
        set_status san ERROR "${instr_msg%%$'\n'*}"
        return
    }
    printf '%s\n' "$instr_msg" >&2
    mkdir -p "$OUT/tests"
    run_in "$bd" "$OUT/logs/san-test.log" env "${SAN_ENV[@]}" \
        ctest --test-dir "$bd" --output-on-failure \
        --timeout "$SAN_TIMEOUT" --output-junit "$OUT/tests/san.xml"
    # the report entries feed both the summary and the metric count
    local san_entries sanrep
    san_entries=$(san_report_entries)
    san_summary "$san_entries" > "$OUT/logs/san-summary.txt" || {
        set_status san ERROR \
            "cannot write $(status_rel "$OUT/logs/san-summary.txt")"
        return
    }
    if ! junit_totals "$OUT/tests/san.xml"; then
        set_status san ERROR 'no junit report or unreadable'
        return
    fi
    sanrep=$(printf '%s\n' "$san_entries" \
        | grep -c '^  [^[:space:]]' || true)
    if ! record_metrics < <(printf 'tests\t%s\nfailures\t%s\nerrors\t%s\nskipped\t%s\nsanitizer_reports\t%s\n' \
            "$JUNIT_TESTS" "$JUNIT_FAILURES" "$JUNIT_ERRORS" \
            "$JUNIT_SKIPPED" "$sanrep"); then
        set_status san ERROR 'cannot record metrics'
        return
    fi
    if [ "$JUNIT_TESTS" -eq 0 ]; then
        set_status san ERROR 'no tests'
    elif [ "$JUNIT_SKIPPED" -eq "$JUNIT_TESTS" ]; then
        set_status san ERROR 'tests did not run'
    elif [ "$((JUNIT_FAILURES + JUNIT_ERRORS))" -gt 0 ] \
        || grep -qE 'Sanitizer:|runtime error:' "$OUT/logs/san-test.log"; then
        set_status san FAIL 'test failure or sanitizer report'
    else
        set_status san OK "$JUNIT_TESTS tests, $JUNIT_SKIPPED skipped"
    fi
}

# san_report_entries - the de-duplicated sanitizer reports of the san
# test log, one "  kind" (+ optional "    loc") block each; locations
# are made relative to the tree or work dir and addresses normalised,
# so the entries have no absolute paths or addresses. Shared by
# san_summary and the sanitizer_reports metric.
san_report_entries() {
    local tsed rsed
    tsed=$(esc_re "$TREE")
    rsed=$(esc_re "$WORK")
    awk -v tree="$TREE/" -v root="$WORK/" '
            function choose_loc(  i) {
                bestloc = ""
                for (i = 1; i <= nlocs; i++) {
                    if (index(locs[i], tree) == 1 || index(locs[i], root) == 1) {
                        bestloc = locs[i]
                        return
                    }
                }
                if (nlocs > 0) bestloc = locs[1]
            }
            function flush() {
                if (kind == "") return
                choose_loc()
                key = kind "\x1f" bestloc
                if (!(key in seen)) {
                    seen[key] = 1
                    print "  " kind
                    if (bestloc != "") print "    " bestloc
                }
                kind = ""; bestloc = ""; nlocs = 0; delete locs
            }
            /^SUMMARY:/ { next }
            /Sanitizer:|runtime error:/ {
                flush()
                line = $0
                sub(/^==[0-9]+==[ ]*/, "", line)
                sub(/^[A-Za-z]*ERROR: /, "", line)
                if (line ~ /runtime error:/) {
                    p = index(line, "runtime error:")
                    pre = substr(line, 1, p - 1)
                    sub(/: $/, "", pre)
                    loc = pre
                    if (loc ~ /:[0-9]+:[0-9]+$/) sub(/:[0-9]+$/, "", loc)
                    nlocs = 1; locs[1] = loc
                    kind = "runtime error:" substr(line, p + 14)
                    gsub(/0x[0-9a-fA-F]+/, "0xADDR", kind)
                } else {
                    kind = line
                    sub(/ on address.*$/, "", kind)
                    sub(/ at pc.*$/, "", kind)
                    sub(/ bp .*$/, "", kind)
                    sub(/ sp .*$/, "", kind)
                    sub(/[[:space:]]+$/, "", kind)
                }
                next
            }
            kind != "" && $0 ~ /^[ \t]*#[0-9]+[ \t]+0x[0-9a-fA-F]+[ \t]+in[ \t]/ {
                # tree/work paths may contain spaces: take the location
                # from the literal prefix to the :line[:col] at end of
                # line; fall back to the last token for other paths
                start = 0
                t = index($0, tree)
                r = index($0, root)
                if (t > 0 && (start == 0 || t < start)) start = t
                if (r > 0 && (start == 0 || r < start)) start = r
                loc = ""
                if (start > 0) {
                    cand = substr($0, start)
                    sub(/[ \t]+$/, "", cand)
                    if (cand ~ /:[0-9]+(:[0-9]+)?$/) loc = cand
                }
                if (loc == "" \
                    && match($0, /[^ \t]+:[0-9]+(:[0-9]+)?[ \t]*$/)) {
                    loc = substr($0, RSTART, RLENGTH)
                    sub(/[ \t]+$/, "", loc)
                }
                if (loc != "") {
                    if (loc ~ /:[0-9]+:[0-9]+$/) sub(/:[0-9]+$/, "", loc)
                    if (nlocs < 16) { nlocs++; locs[nlocs] = loc }
                }
                next
            }
            kind != "" && nlocs > 0 { flush() }
            END { flush() }
        ' < <(strip_ansi < "$OUT/logs/san-test.log") 2>/dev/null \
            | sed -E "s|$tsed/||g; s|$rsed/||g"
}

# san_summary <report-entries> - flags, environment, junit totals and
# the de-duplicated sanitizer reports of the san test log; locations
# are made relative to the tree or work dir and addresses normalised,
# so the summary has no absolute paths or addresses
san_summary() {
    {
        echo "flags: $SAN_FLAGS"
        printf 'environment: %s\n' "${SAN_ENV[*]}"
        if [ -f "$OUT/tests/san.xml" ]; then
            python3 "$ENGINE_DIR/tools/junit_summary.py" "$OUT/tests/san.xml" \
                2>/dev/null | head -1
        else
            echo 'tests 0, failures 0, errors 0, skipped 0'
        fi
        echo 'sanitizer reports:'
        if [ -n "$1" ]; then
            printf '%s\n' "$1"
        fi
    }
}
