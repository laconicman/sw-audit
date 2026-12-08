# shellcheck shell=bash disable=SC2154
# step_cppcheck - static analysis of every C/C++ translation unit of
# the release build with cppcheck; the analyse dirs bound what is
# reported, not what is read (whole-program checks need the callers).
#
# ГОСТ Р МЭК 60880-2010, 8.2.3.1.1 «Верификация кода», п. 8.2.3.1.1.1
# (paraphrase: code verification includes source-code analysis, which may be carried out with automated tools)
#
# Evidence: <out>/logs/cppcheck.log, <out>/sast/cppcheck.xml,
# <out>/sast/cppcheck-checkers.txt, <out>/sast/cppcheck-files.txt,
# <out>/logs/cppcheck-summary.txt, <out>/findings/cppcheck.jsonl

step_cppcheck() {
    fresh_evidence cppcheck || return
    # scope reads this step's file list and accepted its findings
    # list: their verdicts are stale the moment the evidence is
    # replaced
    invalidate_steps scope accepted
    need_tools cppcheck python3 || return
    require_release_build cppcheck || return
    local cc=$WORK/build/release/compile_commands.json
    [ -f "$cc" ] || {
        set_status cppcheck ERROR \
            'no compile_commands.json: run build first'
        return
    }
    cppcheck_effective_args
    local checkers_desc='checkers report: not supported'
    if cppcheck_supports --checkers-report=/dev/null; then
        checkers_desc='checkers report: yes'
    fi
    mkdir -p "$OUT/logs" "$OUT/sast"
    # Every translation unit of the build is analysed; findings are
    # scoped to the analyse dirs by the summary tool.
    local -a runargs=("${CPPCHECK_RUN_ARGS[@]}" --project="$cc"
        --xml --xml-version=2
        "--output-file=$OUT/sast/cppcheck.xml")
    [ "$checkers_desc" = 'checkers report: yes' ] \
        && runargs+=("--checkers-report=$OUT/sast/cppcheck-checkers.txt")
    run "$OUT/logs/cppcheck.log" cppcheck "${runargs[@]}"
    local crc
    crc=$(tail -1 "$OUT/logs/cppcheck.log" \
        | sed -n 's/^\[exit \([0-9][0-9]*\)\]$/\1/p')
    if [ -n "$crc" ] && [ "$crc" != 0 ]; then
        set_status cppcheck ERROR "cppcheck exited $crc"
        return
    fi
    # The analysed translation units, tree-relative, sorted unique.
    if ! log_body "$OUT/logs/cppcheck.log" \
        | sed -n 's/^Checking \(.*\) \.\.\.$/\1/p' \
        | while IFS= read -r f; do
            case $f in
                "$TREE"/*) printf '%s\n' "${f#"$TREE"/}" ;;
            esac
        done | LC_ALL=C sort -u > "$OUT/sast/cppcheck-files.txt"; then
        set_status cppcheck ERROR \
            "cannot write $(status_rel "$OUT/sast/cppcheck-files.txt")"
        return
    fi
    if [ ! -s "$OUT/sast/cppcheck-files.txt" ]; then
        set_status cppcheck ERROR 'no files analysed'
        return
    fi
    # Capability lines first, then the report summary.
    local scope=()
    local a
    for a in "${ANALYSE[@]}"; do scope+=("$TREE/$a/"); done
    if ! {
        printf '%s\n%s\n' "$CPPCHECK_LEVEL_LINE" "$checkers_desc"
        python3 "$ENGINE_DIR/tools/cppcheck_summary.py" \
            "$OUT/sast/cppcheck.xml" "$TREE" \
            "$OUT/sast/cppcheck-files.txt" "${scope[@]}"
    } > "$OUT/logs/cppcheck-summary.txt" 2>&1; then
        set_status cppcheck ERROR 'cppcheck report unreadable'
        return
    fi
    # The verdict comes from the tool's machine line, not from the
    # human summary: '<findings in scope> <incomplete ids or ->'.
    local vline n inc
    vline=$(python3 "$ENGINE_DIR/tools/cppcheck_summary.py" --verdict \
        "$OUT/sast/cppcheck.xml" "$TREE" \
        "$OUT/sast/cppcheck-files.txt" "${scope[@]}" 2>/dev/null) || {
        set_status cppcheck ERROR 'cppcheck report unreadable'
        return
    }
    if ! printf '%s\n' "$vline" \
        | grep -qE '^[0-9]+ [A-Za-z0-9_,-]+$'; then
        set_status cppcheck ERROR 'cppcheck report unreadable'
        return
    fi
    n=${vline%% *}
    inc=${vline#* }
    [ "$inc" = '-' ] && inc=''
    # the findings list is the same in-scope set collect() reports,
    # as TSV rows for findings.py
    if ! python3 "$ENGINE_DIR/tools/cppcheck_summary.py" --findings \
            "$OUT/sast/cppcheck.xml" "$TREE" \
            "$OUT/sast/cppcheck-files.txt" "${scope[@]}" 2>/dev/null \
        | python3 "$ENGINE_DIR/tools/findings.py" write \
            --tool cppcheck --tree "$TREE" \
            --out "$OUT/findings/cppcheck.jsonl"; then
        set_status cppcheck ERROR 'cannot write findings list'
        return
    fi
    # metrics from the same collect() as the verdict line
    if ! record_metrics < <(python3 "$ENGINE_DIR/tools/cppcheck_summary.py" \
            --metrics "$OUT/sast/cppcheck.xml" "$TREE" \
            "$OUT/sast/cppcheck-files.txt" "${scope[@]}" 2>/dev/null); then
        set_status cppcheck ERROR 'cppcheck report unreadable'
        return
    fi
    if [ -n "$inc" ]; then
        set_status cppcheck ERROR "incomplete analysis: $inc"
        return
    fi
    if [ -f "$OUT/sast/cppcheck-checkers.txt" ] \
        && ! grep -qi 'no critical errors' \
            "$OUT/sast/cppcheck-checkers.txt"; then
        set_status cppcheck ERROR 'cppcheck critical errors'
        return
    fi
    if [ "$n" -gt 0 ]; then
        set_status cppcheck FINDINGS "findings in scope: $n"
    else
        set_status cppcheck OK
    fi
}
