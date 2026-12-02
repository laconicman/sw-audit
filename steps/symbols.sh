# shellcheck shell=bash disable=SC2154
# step_symbols - defined code symbols and hardening facts of every ELF
# executable the release build produced.
#
# ГОСТ Р МЭК 60880-2010, 5.7.2 «Проект защищенности», п. 5.7.2.8
# (paraphrase: verification of software must confirm the security of
# functions; this step contributes binary-level facts toward that and
# does not by itself confirm it)
#
# Evidence: <out>/logs/symbols/, <out>/logs/symbols-summary.txt

step_symbols() {
    fresh_evidence symbols || return
    need_tools symbols nm readelf || return
    require_release_build symbols || return
    local bd=$WORK/build/release
    mkdir -p "$OUT/logs/symbols"
    # ELF executables (type EXEC, or DYN with an interpreter) outside
    # CMakeFiles/, paths relative to the build dir, sorted.
    local -a bins=()
    local rel
    while IFS= read -r rel; do
        [ -n "$rel" ] && elf_executable "$bd/$rel" && bins+=("$rel")
    done < <(cd "$bd" 2>/dev/null && find . -type d -name CMakeFiles \
        -prune -o -type f -perm -u+x -print \
        | sed 's|^\./||' | LC_ALL=C sort)
    if [ ${#bins[@]} -eq 0 ]; then
        set_status symbols ERROR 'no executables in the release build'
        return
    fi
    local safe
    for rel in "${bins[@]}"; do
        safe=${rel//\//_}
        run_in "$bd" "$OUT/logs/symbols/nm-$safe.log" \
            nm -C --defined-only "$rel"
        run_in "$bd" "$OUT/logs/symbols/hardening-$safe.log" \
            "$ENGINE_DIR/tools/hardening.sh" "$rel"
    done
    symbols_summary "${bins[@]}" \
        > "$OUT/logs/symbols-summary.txt" || {
        set_status symbols ERROR \
            "cannot write $(status_rel "$OUT/logs/symbols-summary.txt")"
        return
    }
    # Verdict: a failed tool is an ERROR; a binary without pie, relro
    # or nx is a FINDING.
    local badtools='' lg crc b2 safe3 facts miss
    for b2 in "${bins[@]}"; do
        safe3=${b2//\//_}
        for lg in "$OUT/logs/symbols/nm-$safe3.log" \
            "$OUT/logs/symbols/hardening-$safe3.log"; do
            crc=$(tail -1 "$lg" \
                | sed -n 's/^\[exit \([0-9][0-9]*\)\]$/\1/p')
            if [ -n "$crc" ] && [ "$crc" != 0 ]; then
                badtools="$badtools $(basename "$lg" .log):$b2"
            fi
        done
    done
    if [ -n "$badtools" ]; then
        set_status symbols ERROR "tool failed:$badtools"
        return
    fi
    local gaps=''
    for b2 in "${bins[@]}"; do
        safe3=${b2//\//_}
        facts=$(log_body "$OUT/logs/symbols/hardening-$safe3.log" \
            | grep -E '^(pie|relro|nx): ')
        miss=''
        printf '%s\n' "$facts" | grep -q '^pie: no$' \
            && miss="$miss pie"
        printf '%s\n' "$facts" | grep -q '^relro: none$' \
            && miss="$miss relro"
        printf '%s\n' "$facts" | grep -q '^nx: no$' \
            && miss="$miss nx"
        [ -n "$miss" ] && gaps="$gaps $b2(${miss# })"
    done
    if [ -n "$gaps" ]; then
        set_status symbols FINDINGS "missing hardening:$gaps"
    else
        set_status symbols OK
    fi
}

# symbols_summary <bin>... - the summary body: the lower-bound caveat,
# then per binary the code-symbol count and list plus the hardening
# facts. Always returns 0 so the caller's 'cannot write' check sees
# only a failed redirect.
symbols_summary() {
    local b safe syms n
    echo 'note: a missing __stack_chk_fail or _chk symbol is a lower'
    echo 'bound, not proof that hardening is off - there may be'
    echo 'nothing to harden.'
    for b in "$@"; do
        safe=${b//\//_}
        echo "== $b"
        syms=$(sed -nE 's/^[0-9a-fA-F]+ ([TtWw]) (.+)$/\1 \2/p' \
            "$OUT/logs/symbols/nm-$safe.log" 2>/dev/null \
            | LC_ALL=C sort -k2)
        n=$(printf '%s\n' "$syms" | grep -c . || true)
        echo "code symbols: $n"
        if [ -n "$syms" ]; then
            printf '%s\n' "$syms" | sed 's/^/  /'
        fi
        log_body "$OUT/logs/symbols/hardening-$safe.log" \
            | grep -E '^(pie|relro|stack|fortify|nx): '
    done
    return 0
}

# elf_executable <file> -> 0 for an ELF executable: type EXEC, or DYN
# with an interpreter (PIE); shared libraries are DYN without one and
# relocatable objects are REL.
elf_executable() {
    local f=$1 etype
    etype=$(readelf -h "$f" 2>/dev/null \
        | awk '$1 == "Type:" { print $2 }')
    case $etype in
        EXEC) return 0 ;;
        DYN) readelf -lW "$f" 2>/dev/null | grep -q 'INTERP' ;;
        *) return 1 ;;
    esac
}
