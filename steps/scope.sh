# shellcheck shell=bash disable=SC2034,SC2154
# step_scope - scope completeness: compare the C/C++ files the tree
# holds with the files the release build's tools actually saw.
#
# ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», п. 5.6.8
# (paraphrase: it must be possible to verify the completeness of the
# software products - this step lists the tree's C/C++ files and
# built executables that no tool saw, and bounds the lists by the
# verifier's policy)
#
# Evidence: <out>/logs/scope-ctest.log, <out>/logs/scope-summary.txt,
# <out>/scope/tree-files.txt, <out>/scope/read-files.txt,
# <out>/scope/ctest-tests.json

# ctest_json <build-dir> <json-out> - the registered CTest tests as
# json-v1, stdout redirected to the evidence file. The redirect lives
# inside the function so the file holds clean JSON: ctest's output has
# no trailing newline and the run() log would glue '[exit N]' to the
# last brace, breaking any extraction from the log.
ctest_json() {
    ctest --test-dir "$1" --show-only=json-v1 > "$2"
}

step_scope() {
    fresh_evidence scope || return
    need_tools scope ctest python3 readelf || return
    require_release_build scope || return
    local bd=$WORK/build/release
    mkdir -p "$OUT/logs" "$OUT/scope" || {
        set_status scope ERROR "cannot create $(status_rel "$OUT/scope")"
        return
    }
    # the registered CTest tests as json-v1: the log keeps the run()
    # convention, the function's stdout is the JSON evidence
    run_in "$bd" "$OUT/logs/scope-ctest.log" \
        ctest_json "$bd" "$OUT/scope/ctest-tests.json"
    local crc
    crc=$(tail -1 "$OUT/logs/scope-ctest.log" \
        | sed -n 's/^\[exit \([0-9][0-9]*\)\]$/\1/p')
    if [ -n "$crc" ] && [ "$crc" != 0 ]; then
        set_status scope ERROR "ctest listing failed: exit $crc"
        return
    fi
    # the release build's ELF executables, build-relative and sorted
    local -a exes=() args=() e a
    mapfile -t exes < <(elf_executables "$bd")
    args=(--tree "$TREE" --out "$OUT" --work "$WORK")
    for a in "${ANALYSE[@]}"; do args+=(--analyse "$a"); done
    for a in "${SCOPE_UNANALYSED[@]}"; do
        args+=(--unanalysed "$a")
    done
    for a in "${SCOPE_UNCOVERED[@]}"; do
        args+=(--uncovered "$a")
    done
    for a in "${SCOPE_UNTESTED[@]}"; do
        args+=(--untested "$a")
    done
    for e in "${exes[@]}"; do args+=(--exe "$e"); done
    local out vline verdict detail
    local -a lines=()
    RECORD_METRICS=()
    if ! out=$(python3 "$ENGINE_DIR/tools/scope.py" "${args[@]}"); then
        set_status scope ERROR "cannot check scope"
        return
    fi
    # stdout contract: "<VERDICT>\t<detail>" then "<metric>\t<int>"
    # lines; anything else is a broken tool, not a verdict
    mapfile -t lines <<< "$out"
    vline=${lines[0]:-}
    case $vline in
        *$'\t'*) ;;
        *) set_status scope ERROR "cannot check scope"
            return ;;
    esac
    verdict=${vline%%$'\t'*}
    detail=${vline#*$'\t'}
    case $verdict in
        OK | ERROR) ;;
        *) set_status scope ERROR "cannot check scope"
            return ;;
    esac
    if ! record_metrics < <(printf '%s\n' "${lines[@]:1}"); then
        set_status scope ERROR "cannot check scope"
        return
    fi
    # the tolerated entries - listed minus beyond the policy's bounds,
    # summed over the three lists, so a file tolerated in two lists
    # counts twice - are this step's exceptions figure for the
    # status.txt bracket
    STATUS_EXCEPTIONS=$(printf '%s\n' "${lines[@]:1}" | awk -F'\t' '
        { v[$1] = $2 }
        END { t = (v["unanalysed"] - v["unanalysed_beyond"]) + (v["uncovered"] - v["uncovered_beyond"]) + (v["untested"] - v["untested_beyond"]); print (t > 0 ? t : 0) }')
    set_status scope "$verdict" "$detail"
}
