# shellcheck shell=bash disable=SC2154
# step_probe - detector self-check: nine small probes, each expected to
# be caught by a specific tool.
#
# ГОСТ Р МЭК 60880-2010, 14.3.2 «Аттестация инструментальных программ», п. 14.3.2.3
# (paraphrase: the strategy for qualifying a tool takes into account, among other things, testing and validation of the tool; this step is evidence for that item)
#
# Builds under <work>/probe, logs under <out>/logs/probe/, summary at
# <out>/logs/probe-summary.txt. A detector that stays silent makes the
# step ERROR. Three of the sanitizer probes abort on purpose - exit
# 134 in logs/probe/san-<probe>.log is the detector firing, not a
# failure; run_in suppresses the shell's job-death notices so they do
# not look like an engine crash.

# Expected detector hits: <probe>|<detector>|<log>|<fixed string>, where
# <log> is the prefix of the run log under <out>/logs/probe/ the
# detector reads (cppcheck, san, gcc, tidy). Patterns are matched with
# grep -F against the tool output only (log_body: the "$ cmd" head and
# "[exit N]" tail of each run log are excluded), so a check name or flag
# that appears in the command line cannot fake a hit; bracketed forms
# ([id], [-W...], [check.name]) are the tags the tools actually print.
# The "gcovr" detector for p_branch is checked separately via the
# coverage summary.
PROBE_EXPECT=(
    'p_oob.c|cppcheck|cppcheck|[arrayIndexOutOfBounds]'
    'p_oob.c|asan|san|AddressSanitizer: global-buffer-overflow'
    'p_shift.c|cppcheck|cppcheck|[shiftTooManyBits]'
    'p_shift.c|ubsan|san|runtime error: shift exponent 40 is too large'
    'p_leak.c|fanalyzer|gcc|[-Wanalyzer-malloc-leak]'
    'p_leak.c|lsan|san|LeakSanitizer: detected memory leaks'
    'p_uaf.c|fanalyzer|gcc|[-Wanalyzer-use-after-free]'
    'p_uaf.c|asan|san|AddressSanitizer: heap-use-after-free'
    'p_voidptr.c|gcc|gcc|[-Wpointer-arith]'
    'p_unused.c|cppcheck|cppcheck|[unusedFunction]'
    'p_unused.c|cppcheck|cppcheck|[knownConditionTrueFalse]'
    'p_move.cpp|clang-tidy|tidy|[bugprone-use-after-move]'
    'p_fuzz.c|replay|fuzz|AddressSanitizer: heap-buffer-overflow'
)

step_probe() {
    # No stale evidence: a resumed --out must never supply an old hit.
    fresh_evidence probe || return
    need_tools probe gcc "$SAN_CC" cppcheck gcovr clang-tidy gcov \
        python3 timeout || return
    local PB
    PB=$(work_subdir probe) || {
        set_status probe ERROR "$(status_rel "$WORK/probe") leaves --work"
        return
    }
    mkdir -p "$PB" "$OUT/logs/probe"
    local f n

    # 1. Compile the C probes with the GCC analyzer.
    for f in "$ENGINE_DIR"/probe/p_*.c; do
        n=${f##*/}; n=${n%.c}
        run "$OUT/logs/probe/gcc-$n.log" gcc "${PROBE_CFLAGS[@]}" \
            -c "$f" -o "$PB/$n.o"
    done

    # 2. Sanitizer probes: build, then run under SAN_ENV.
    local san_probes=(p_oob p_shift p_leak p_uaf) sflags
    for n in "${san_probes[@]}"; do
        sflags=$PROBE_SAN_FLAGS
        case " ${PROBE_SAN_ADDR_ONLY[*]} " in
            *" $n "*)
                sflags='-O0 -g -fno-omit-frame-pointer -fsanitize=address -fno-sanitize-recover=all'
                ;;
        esac
        # shellcheck disable=SC2086
        run "$OUT/logs/probe/san-build-$n.log" "$SAN_CC" $sflags \
            "$ENGINE_DIR/probe/$n.c" -o "$PB/$n"
        if [ -x "$PB/$n" ]; then
            # shellcheck disable=SC2086
            run_in "$PB" "$OUT/logs/probe/san-$n.log" timeout \
                "$SAN_TIMEOUT" env "${SAN_ENV[@]}" "./$n"
        fi
    done

    # the replay probe: the harness plus the engine's plain-file
    # driver, built like the sanitizer probes and run on its stored
    # input - the same shape the fuzz step's replay takes
    sflags=$PROBE_SAN_FLAGS
    # shellcheck disable=SC2086
    run "$OUT/logs/probe/fuzz-build-p_fuzz.log" "$SAN_CC" $sflags \
        "$ENGINE_DIR/probe/p_fuzz.c" "$ENGINE_DIR/lib/fuzz_driver.c" \
        -o "$PB/p_fuzz"
    if [ -x "$PB/p_fuzz" ]; then
        cp "$ENGINE_DIR/probe/p_fuzz.input" "$PB/p_fuzz.input"
        run_in "$PB" "$OUT/logs/probe/fuzz-p_fuzz.log" timeout \
            "$SAN_TIMEOUT" env "${SAN_ENV[@]}" "./p_fuzz" p_fuzz.input
    fi

    # 3. cppcheck over the C probes, with the same effective arguments
    # the cppcheck step uses.
    cppcheck_effective_args
    for f in "$ENGINE_DIR"/probe/p_*.c; do
        n=${f##*/}; n=${n%.c}
        run "$OUT/logs/probe/cppcheck-$n.log" cppcheck \
            "${CPPCHECK_RUN_ARGS[@]}" "$f"
    done

    # 4. clang-tidy on the C++ probe: bugprone-use-after-move only.
    run "$OUT/logs/probe/tidy-p_move.log" "$(tidy_bin)" \
        --checks=bugprone-use-after-move \
        "$ENGINE_DIR/probe/p_move.cpp" -- -std=c++17

    # 5. Coverage probe: build with COV_FLAGS, run, gcovr -> list of
    # never-executed lines.
    # shellcheck disable=SC2086
    run "$OUT/logs/probe/cov-build-p_branch.log" gcc -std=c17 $COV_FLAGS \
        -c "$ENGINE_DIR/probe/p_branch.c" -o "$PB/p_branch.o"
    # shellcheck disable=SC2086
    run "$OUT/logs/probe/cov-link-p_branch.log" gcc $COV_FLAGS \
        "$PB/p_branch.o" -o "$PB/p_branch"
    run_in "$PB" "$OUT/logs/probe/cov-run-p_branch.log" ./p_branch
    run "$OUT/logs/probe/cov-gcovr.log" gcovr --root "$ENGINE_DIR" \
        --json-pretty --json="$PB/p_branch.json" "$PB"
    python3 "$ENGINE_DIR/tools/cov_unexecuted.py" "$PB/p_branch.json" \
        > "$PB/p_branch-cov.txt" 2>&1

    # 6. Summary: one line per (probe, detector) pair.
    local line_no branch_sig=''
    line_no=$(grep -n 'NEVER EXECUTED' "$ENGINE_DIR/probe/p_branch.c" \
        | head -1 | cut -d: -f1)
    branch_sig="line ${line_no:-?} never executed"
    local branch_ok=''
    if [ -n "$line_no" ] && [ -f "$PB/p_branch-cov.txt" ] \
        && grep -qE "p_branch\.c:${line_no}([^0-9]|$)" \
            "$PB/p_branch-cov.txt"; then
        branch_ok=1
    fi

    local summary=$OUT/logs/probe-summary.txt
    local -A pair_re pair_kind
    local order=() e p2 d2 k2 re2 rest key
    for e in "${PROBE_EXPECT[@]}"; do
        p2=${e%%|*}; rest=${e#*|}; d2=${rest%%|*}; rest=${rest#*|}
        k2=${rest%%|*}; re2=${rest#*|}
        key="$p2|$d2"
        pair_kind[$key]=$k2
        if [ -z "${pair_re[$key]+set}" ]; then
            order+=("$key")
            pair_re[$key]=$re2$'\n'
        else
            pair_re[$key]+=$re2$'\n'
        fi
    done

    local silent='' verdict sig found re_line base log kind
    local det_fired=0 det_off=0 det_silent=0
    {
        for key in "${order[@]}"; do
            p2=${key%%|*}; d2=${key#*|}
            base=${p2%.*}
            kind=${pair_kind[$key]:-}
            log=$OUT/logs/probe/$kind-$base.log
            verdict=1; sig=''; found=''
            while IFS= read -r re_line; do
                [ -z "$re_line" ] && continue
                found=$(log_body "$log" | grep -oF -- "$re_line" | head -1)
                if [ -n "$found" ]; then
                    sig="$sig,$found"
                else
                    verdict=0
                    sig="$sig,$re_line"
                fi
            done <<< "${pair_re[$key]}"
            sig=${sig#,}
            if [ "$verdict" = 1 ]; then
                printf '%-11s %-10s fired %s\n' "$p2" "$d2" "$sig"
                det_fired=$((det_fired + 1))
            elif [ "$d2" = lsan ] && [ "$SAN_LEAKS" = 0 ]; then
                printf '%-11s %-10s off %s\n' "$p2" "$d2" "$sig"
                det_off=$((det_off + 1))
            else
                printf '%-11s %-10s SILENT %s\n' "$p2" "$d2" "$sig"
                silent="$silent $p2/$d2"
                det_silent=$((det_silent + 1))
            fi
        done

        if [ -n "$branch_ok" ]; then
            printf '%-11s %-10s fired %s\n' 'p_branch.c' 'gcovr' "$branch_sig"
            det_fired=$((det_fired + 1))
        else
            printf '%-11s %-10s SILENT %s\n' 'p_branch.c' 'gcovr' "$branch_sig"
            silent="$silent p_branch.c/gcovr"
            det_silent=$((det_silent + 1))
        fi
    } > "$summary" || {
        set_status probe ERROR "cannot write $(status_rel "$summary")"
        return
    }

    local det=$(( ${#order[@]} + 1 ))
    if ! record_metrics < <(printf 'detectors\t%s\nfired\t%s\noff\t%s\nsilent\t%s\n' \
            "$det" "$det_fired" "$det_off" "$det_silent"); then
        set_status probe ERROR 'cannot record metrics'
        return
    fi
    if [ -n "$silent" ]; then
        set_status probe ERROR "silent detectors:$silent"
    else
        local detail="$det_fired detectors fired"
        [ "$det_off" -gt 0 ] && detail+=", $det_off off"
        set_status probe OK "$detail"
    fi
}
