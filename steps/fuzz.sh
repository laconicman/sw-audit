# shellcheck shell=bash disable=SC2154
# step_fuzz - replay of the verifier's fuzz targets: every corpus
# input and stored crash input under the sanitizers.
#
# ГОСТ Р МЭК 60880-2010, 8.2.3 «Верификация реализации»
# (paraphrase: the test methods used to verify the results of the implementation phase are to be selected according to E.4.2 of annex E - row 3 of table E.4.2.1 there is the test of all input variables for extreme cases (crash test), to be performed always; this step replays the inputs kept for that test)
#
# Evidence: <out>/logs/fuzz-configure.log, <out>/logs/fuzz-build.log,
# <out>/logs/fuzz-replay-<target>.log, <out>/logs/fuzz-summary.txt,
# <out>/findings/fuzz.jsonl

# fuzz_outcome_rows <target> <replay-log> - the unlocated findings
# rows of one replay log: one 'timeout' row when an input timed out,
# one 'exit' row when an input ended with a non-zero exit or a signal
# without a sanitizer report in its block. Driver exit 2 was already
# an ERROR of the step, so it never reaches here.
fuzz_outcome_rows() {
    local target=$1
    strip_ansi < "$2" | awk -v t="$target" '
            function abnormal() {
                return (res ~ /^exit [1-9]/ || res ~ /^signal /) \
                    && rep == 0
            }
            function timedout() { return res == "timeout" }
            function finish() {
                if (kind == "") return
                if (timedout()) tmo = 1
                if (abnormal()) abn = 1
            }
            /^\$ / {
                finish()
                kind = $2; rep = 0; res = ""
                next
            }
            /^\[(exit [0-9]+|signal [0-9]+|timeout)\]$/ {
                res = $0; gsub(/[][]/, "", res)
                next
            }
            /Sanitizer:|runtime error:/ { rep = 1; next }
            END {
                finish()
                if (tmo) print "-\t0\t0\ttimeout\ttimeout in target " t
                if (abn) print "-\t0\t0\texit\tabnormal exit without a sanitizer report in target " t
            }
        '
}

step_fuzz() {
    fresh_evidence fuzz || return
    # accepted reads this step's findings list: its verdict is stale
    # the moment the evidence is replaced
    invalidate_steps accepted
    if [ "${#FUZZ_TARGETS[@]}" -eq 0 ]; then
        mkdir -p "$OUT/findings" "$OUT/logs" || {
            set_status fuzz ERROR \
                "cannot create $(status_rel "$OUT/logs")"
            return
        }
        : > "$OUT/findings/fuzz.jsonl"
        {
            echo "flags: $SAN_FLAGS"
            printf 'environment: %s\n' "${SAN_ENV[*]}"
            echo 'no fuzz targets declared'
        } > "$OUT/logs/fuzz-summary.txt" || {
            set_status fuzz ERROR \
                "cannot write $(status_rel "$OUT/logs/fuzz-summary.txt")"
            return
        }
        if ! record_metrics < <(printf 'targets\t0\ninputs\t0\nfailing_inputs\t0\nsanitizer_reports\t0\nfindings\t0\n'); then
            set_status fuzz ERROR 'cannot record metrics'
            return
        fi
        set_status fuzz OK 'no fuzz targets declared'
        return
    fi
    need_tools fuzz cmake make "$SAN_CC" "$SAN_CXX" python3 timeout || return
    local ov rdir bd instr_msg hf=$WORK/fuzz/harness-files.txt \
        overr=$WORK/fuzz/overlay.err ovrc badh
    ov=$(work_subdir fuzz/overlay) || {
        set_status fuzz ERROR \
            "$(status_rel "$WORK/fuzz/overlay") leaves --work"
        return
    }
    rdir=$(work_subdir fuzz/replay) || {
        set_status fuzz ERROR \
            "$(status_rel "$WORK/fuzz/replay") leaves --work"
        return
    }
    mkdir -p "$WORK/fuzz" "$ov" "$rdir" "$OUT/logs" || {
        set_status fuzz ERROR "cannot create $(status_rel "$WORK/fuzz")"
        return
    }
    # fuzz_overlay verifies every harness file is a regular,
    # non-symlink file inside --vav (exit 1 names the offender) and
    # prints the 'target<TAB>harness,...' lines the summary needs
    python3 "$ENGINE_DIR/tools/fuzz_overlay.py" "$PDESC" "$ov" \
        --vav "$VAV" > "$hf" 2> "$overr"
    ovrc=$?
    if [ "$ovrc" -eq 1 ]; then
        badh=$(cat "$overr")
        if [ -n "$badh" ]; then
            set_status fuzz ERROR \
                "harness not a regular file in --vav: $badh"
        else
            set_status fuzz ERROR 'cannot check harness files'
        fi
        return
    fi
    if [ "$ovrc" -ne 0 ]; then
        set_status fuzz ERROR 'cannot write fuzz overlay'
        return
    fi
    local -A HF=()
    local ht hl
    while IFS=$'\t' read -r ht hl; do
        HF[$ht]=$hl
    done < "$hf"
    bd=$WORK/build/fuzz-san
    cmake_build_src "$ov" fuzz-san fuzz-configure.log fuzz-build.log \
        Debug \
        -DCMAKE_C_COMPILER="$SAN_CC" -DCMAKE_CXX_COMPILER="$SAN_CXX" \
        -DCMAKE_C_FLAGS="$SAN_FLAGS" -DCMAKE_CXX_FLAGS="$SAN_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DSWA_TREE="$TREE" -DSWA_VAV="$VAV" \
        -DSWA_DRIVER="$ENGINE_DIR/lib/fuzz_driver.c" || {
        set_status fuzz ERROR "build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return
    }
    # the tree may override flags in its own CMakeLists, and the
    # harness files come from --vav: verify the sanitizer
    # instrumentation actually reached every translation unit of both
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" "--also=$VAV" \
        -fsanitize=address -fsanitize=undefined 2>&1) || {
        printf '%s\n' "$instr_msg" >&2
        set_status fuzz ERROR "${instr_msg%%$'\n'*}"
        return
    }
    printf '%s\n' "$instr_msg" >&2

    # the dirs are replayed in place: a symlinked parent must not
    # pull inputs from outside --vav
    local vav_real vreal
    vav_real=$(realpath -m "$VAV") || {
        set_status fuzz ERROR 'cannot resolve --vav'
        return
    }
    local i t corpus crashes rlog rows entries prows orows bad
    local -a rargs=()
    local findings_tsv='' sanrep=0 inputs=0 failing=0
    local n_in n_fail n_cor n_cr
    local sumb=$WORK/fuzz/summary-body.txt
    : > "$sumb"
    for i in "${!FUZZ_TARGETS[@]}"; do
        t=${FUZZ_TARGETS[$i]}
        corpus=${FUZZ_CORPORA[$i]}
        crashes=${FUZZ_CRASHES[$i]}
        vreal=$(realpath -m "$VAV/$corpus")
        case $vreal in
            "$vav_real"|"$vav_real"/*) ;;
            *) set_status fuzz ERROR "corpus leaves --vav: $corpus"
               return ;;
        esac
        if [ -n "$crashes" ]; then
            vreal=$(realpath -m "$VAV/$crashes")
            case $vreal in
                "$vav_real"|"$vav_real"/*) ;;
                *) set_status fuzz ERROR "crashes leaves --vav: $crashes"
                   return ;;
            esac
        fi
        rlog=$OUT/logs/fuzz-replay-$t.log
        rows=$WORK/fuzz/rows-$t.tsv
        rargs=(python3 "$ENGINE_DIR/tools/fuzz_replay.py" \
            "$bd/swa-fuzz-$t" "$rlog" "$SAN_TIMEOUT" "$rdir" \
            --corpus "$VAV/$corpus")
        [ -n "$crashes" ] && rargs+=(--crashes "$VAV/$crashes")
        if ! env "${SAN_ENV[@]}" "${rargs[@]}" > "$rows" \
                2> "$WORK/fuzz/replay-$t.err"; then
            set_status fuzz ERROR \
                "fuzz-replay $t: $(head -1 "$WORK/fuzz/replay-$t.err")"
            return
        fi
        # exit 2 is the driver's own failure (unreadable input), an
        # ERROR of the step, not a finding
        if awk -F'\t' '$3 == "exit:2" { f = 1 } END { exit !f }' \
                "$rows"; then
            set_status fuzz ERROR "driver exit 2 in target $t"
            return
        fi
        entries=$(san_report_entries --cols "$rlog")
        prows=$(printf '%s\n' "$entries" \
            | python3 "$ENGINE_DIR/tools/fuzz_findings.py" \
                --tree "$TREE" --target "$t")
        orows=$(fuzz_outcome_rows "$t" "$rlog")
        [ -n "$prows" ] && findings_tsv+="$prows"$'\n'
        [ -n "$orows" ] && findings_tsv+="$orows"$'\n'
        sanrep=$((sanrep + $(printf '%s\n' "$entries" \
            | grep -c '^  [^[:space:]]' || true)))
        n_in=$(wc -l < "$rows" | tr -d ' ')
        n_fail=$(awk -F'\t' '$3 != "ok"' "$rows" | wc -l | tr -d ' ')
        inputs=$((inputs + n_in))
        failing=$((failing + n_fail))
        n_cor=$(awk -F'\t' '$1 == "corpus"' "$rows" | wc -l | tr -d ' ')
        n_cr=$(awk -F'\t' '$1 == "crash"' "$rows" | wc -l | tr -d ' ')
        {
            echo "target $t"
            echo "  link: ${FUZZ_LINKS[$i]}"
            echo "  harness: ${HF[$t]//,/ }"
            echo "  corpus inputs: $n_cor"
            echo "  crash inputs: $n_cr"
            bad=$(awk -F'\t' '$3 != "ok" { print $1 " " $2 " " $3 }' \
                "$rows" | LC_ALL=C sort)
            if [ -n "$bad" ]; then
                echo '  non-ok inputs:'
                printf '%s\n' "$bad" | sed 's/^/    /'
            fi
            if [ -n "$prows" ]; then
                echo '  reports:'
                printf '%s\n' "$prows" | while IFS=$'\t' read -r rf rl rc rr _; do
                    if [ "$rf" = - ]; then
                        printf '    %s -\n' "$rr"
                    else
                        printf '    %s %s:%s:%s\n' "$rr" "$rf" "$rl" "$rc"
                    fi
                done
            fi
        } >> "$sumb"
    done

    mkdir -p "$OUT/findings"
    if ! printf '%s' "$findings_tsv" \
            | python3 "$ENGINE_DIR/tools/findings.py" write \
                --tool fuzz-replay --tree "$TREE" \
                --out "$OUT/findings/fuzz.jsonl"; then
        set_status fuzz ERROR 'cannot write findings list'
        return
    fi
    {
        echo "flags: $SAN_FLAGS"
        printf 'environment: %s\n' "${SAN_ENV[*]}"
        cat "$sumb"
    } > "$OUT/logs/fuzz-summary.txt" || {
        set_status fuzz ERROR \
            "cannot write $(status_rel "$OUT/logs/fuzz-summary.txt")"
        return
    }
    local findings_n
    findings_n=$(wc -l < "$OUT/findings/fuzz.jsonl" | tr -d ' ')
    if ! record_metrics < <(printf 'targets\t%s\ninputs\t%s\nfailing_inputs\t%s\nsanitizer_reports\t%s\nfindings\t%s\n' \
            "${#FUZZ_TARGETS[@]}" "$inputs" "$failing" "$sanrep" \
            "$findings_n"); then
        set_status fuzz ERROR 'cannot record metrics'
        return
    fi
    if [ "$findings_n" -gt 0 ]; then
        set_status fuzz FINDINGS \
            "$findings_n findings in $failing of $inputs inputs"
    else
        set_status fuzz OK "$inputs inputs of ${#FUZZ_TARGETS[@]} targets"
    fi
}
