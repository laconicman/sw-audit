# shellcheck shell=bash disable=SC2154
# step_probe - detector self-check: eight small probes, each expected to
# be caught by a specific tool.
#
# ГОСТ Р МЭК 60880-2010, 14.3.2 «Аттестация инструментальных программ», п. 14.3.2.3
# (paraphrase: the tool attestation strategy accounts for analysis of the tool's development process and vendor information, the adequacy of its documentation, testing and validation of the tool, its assessment in use, and experience with it)
#
# Builds under <work>/probe, logs under <out>/logs/probe/, summary at
# <out>/logs/probe-summary.txt. A detector that stays silent makes the
# step ERROR.

# Expected detector hits: <probe>|<detector>|<fixed string>. Patterns
# are matched with grep -F against the tool output only (log_body: the
# "$ cmd" head and "[exit N]" tail of each run log are excluded), so a
# check name or flag that appears in the command line cannot fake a
# hit; bracketed forms ([id], [-W...], [check.name]) are the tags the
# tools actually print. The "gcovr" detector for p_branch is checked
# separately via the coverage summary.
PROBE_EXPECT=(
    'p_oob.c|cppcheck|[arrayIndexOutOfBounds]'
    'p_oob.c|asan|AddressSanitizer: global-buffer-overflow'
    'p_shift.c|cppcheck|[shiftTooManyBits]'
    'p_shift.c|ubsan|runtime error: shift exponent 40 is too large'
    'p_leak.c|fanalyzer|[-Wanalyzer-malloc-leak]'
    'p_leak.c|lsan|LeakSanitizer: detected memory leaks'
    'p_uaf.c|fanalyzer|[-Wanalyzer-use-after-free]'
    'p_uaf.c|asan|AddressSanitizer: heap-use-after-free'
    'p_voidptr.c|gcc|[-Wpointer-arith]'
    'p_unused.c|cppcheck|[unusedFunction]'
    'p_unused.c|cppcheck|[knownConditionTrueFalse]'
    'p_move.cpp|clang-tidy|[bugprone-use-after-move]'
)

step_probe() {
    need_tools probe gcc "$SAN_CC" cppcheck gcovr clang-tidy gcov \
        python3 timeout
    local PB=$WORK/probe
    # No stale evidence: a resumed --out must never supply an old hit.
    rm -rf "$PB" "$OUT/logs/probe" "$OUT/logs/probe-summary.txt"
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
            run "$OUT/logs/probe/san-$n.log" timeout "$SAN_TIMEOUT" \
                env "${SAN_ENV[@]}" "$PB/$n"
        fi
    done

    # 3. cppcheck over the C probes.
    for f in "$ENGINE_DIR"/probe/p_*.c; do
        n=${f##*/}; n=${n%.c}
        run "$OUT/logs/probe/cppcheck-$n.log" cppcheck "${CPPCHECK_ARGS[@]}" "$f"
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
    run "$OUT/logs/probe/cov-run-p_branch.log" "$PB/p_branch"
    run "$OUT/logs/probe/cov-gcovr.log" gcovr --root "$ENGINE_DIR" \
        --json-pretty --json="$PB/p_branch.json" "$PB"
    python3 - "$PB/p_branch.json" > "$PB/p_branch-cov.txt" 2>&1 <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
except (OSError, ValueError) as exc:
    print("cannot read %s: %s" % (sys.argv[1], exc))
    sys.exit(1)
for entry in data.get("files") or []:
    name = entry.get("file") or "?"
    for ln in entry.get("lines") or []:
        if ln.get("count", 0) == 0:
            print("%s:%s" % (name, ln.get("line_number", 0)))
PY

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
    local -A pair_re
    local order=() e p2 r2 d2 re2 key
    for e in "${PROBE_EXPECT[@]}"; do
        p2=${e%%|*}; r2=${e#*|}; d2=${r2%%|*}; re2=${r2#*|}
        key="$p2|$d2"
        if [ -z "${pair_re[$key]+set}" ]; then
            order+=("$key")
            pair_re[$key]=$re2$'\n'
        else
            pair_re[$key]+=$re2$'\n'
        fi
    done

    local silent='' verdict sig found re_line base log
    {
        for key in "${order[@]}"; do
            p2=${key%%|*}; d2=${key#*|}
            base=${p2%.*}
            case $d2 in
                cppcheck) log=$OUT/logs/probe/cppcheck-$base.log ;;
                asan | ubsan | lsan) log=$OUT/logs/probe/san-$base.log ;;
                fanalyzer | gcc) log=$OUT/logs/probe/gcc-$base.log ;;
                clang-tidy) log=$OUT/logs/probe/tidy-$base.log ;;
                *) log=/dev/null ;;
            esac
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
            elif [ "$d2" = lsan ] && [ "$SAN_LEAKS" = 0 ]; then
                printf '%-11s %-10s off %s\n' "$p2" "$d2" "$sig"
            else
                printf '%-11s %-10s SILENT %s\n' "$p2" "$d2" "$sig"
                silent="$silent $p2/$d2"
            fi
        done

        if [ -n "$branch_ok" ]; then
            printf '%-11s %-10s fired %s\n' 'p_branch.c' 'gcovr' "$branch_sig"
        else
            printf '%-11s %-10s SILENT %s\n' 'p_branch.c' 'gcovr' "$branch_sig"
            silent="$silent p_branch.c/gcovr"
        fi
    } > "$summary" || {
        set_status probe ERROR "cannot write $summary"
        return
    }

    if [ -n "$silent" ]; then
        set_status probe ERROR "silent detectors:$silent"
    else
        set_status probe OK
    fi
}
