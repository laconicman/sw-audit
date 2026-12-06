# shellcheck shell=bash disable=SC2154
# step_symbols - defined code symbols and hardening facts of every ELF
# executable the release build produced.
#
# ГОСТ Р МЭК 60880-2010, 5.7.2 «Проект защищенности», п. 5.7.2.8
# (paraphrase: verification of software must confirm the security of
# functions; this step contributes binary-level facts toward that and
# does not by itself confirm it)
#
# Evidence: <out>/logs/symbols/<build-relative path>/{nm,hardening}.log,
# <out>/logs/symbols-summary.txt

step_symbols() {
    fresh_evidence symbols || return
    need_tools symbols nm readelf || return
    require_release_build symbols || return
    local bd=$WORK/build/release
    mkdir -p "$OUT/logs/symbols"
    # ELF executables (lib/elf.sh classifier) outside CMakeFiles/,
    # paths relative to the build dir, sorted.
    local -a bins=()
    mapfile -t bins < <(elf_executables "$bd")
    if [ ${#bins[@]} -eq 0 ]; then
        set_status symbols ERROR 'no executables in the release build'
        return
    fi
    local d
    for rel in "${bins[@]}"; do
        # the build-relative path mirrored as a directory: injective,
        # so module/app and module_app cannot collide
        d="$OUT/logs/symbols/$rel"
        mkdir -p "$d" || {
            set_status symbols ERROR \
                "cannot create $(status_rel "$d")"
            return
        }
        run_in "$bd" "$d/nm.log" nm -C --defined-only "$rel"
        run_in "$bd" "$d/hardening.log" \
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
    local badtools='' lg crc b2 facts miss
    for b2 in "${bins[@]}"; do
        d="$OUT/logs/symbols/$b2"
        for lg in "$d/nm.log" "$d/hardening.log"; do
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
    local gaps='' unh=0
    for b2 in "${bins[@]}"; do
        facts=$(log_body "$OUT/logs/symbols/$b2/hardening.log" \
            | grep -E '^(pie|relro|nx): ')
        miss=''
        printf '%s\n' "$facts" | grep '^pie: no$' >/dev/null \
            && miss="$miss pie"
        printf '%s\n' "$facts" | grep '^relro: none$' >/dev/null \
            && miss="$miss relro"
        printf '%s\n' "$facts" | grep '^nx: no$' >/dev/null \
            && miss="$miss nx"
        if [ -n "$miss" ]; then
            gaps="$gaps $b2(${miss# })"
            unh=$((unh + 1))
        fi
    done
    if ! record_metrics < <(printf 'executables\t%s\nunhardened\t%s\n' \
            "${#bins[@]}" "$unh"); then
        set_status symbols ERROR 'cannot record metrics'
        return
    fi
    if [ -n "$gaps" ]; then
        set_status symbols FINDINGS "missing hardening:$gaps"
    else
        set_status symbols OK "${#bins[@]} executables"
    fi
}

# symbols_summary <bin>... - the summary body: the lower-bound caveat,
# then per binary the code-symbol count and list plus the hardening
# facts. Always returns 0 so the caller's 'cannot write' check sees
# only a failed redirect.
symbols_summary() {
    local b d syms n
    echo 'note: a missing __stack_chk_fail or _chk symbol is a lower'
    echo 'bound, not proof that hardening is off - there may be'
    echo 'nothing to harden.'
    for b in "$@"; do
        d="$OUT/logs/symbols/$b"
        echo "== $b"
        syms=$(sed -nE 's/^[0-9a-fA-F]+ ([TtWw]) (.+)$/\1 \2/p' \
            "$d/nm.log" 2>/dev/null \
            | LC_ALL=C sort -k2)
        n=$(printf '%s\n' "$syms" | grep -c . || true)
        echo "code symbols: $n"
        if [ -n "$syms" ]; then
            printf '%s\n' "$syms" | sed 's/^/  /'
        fi
        log_body "$d/hardening.log" \
            | grep -E '^(pie|relro|stack|fortify|nx): '
    done
    return 0
}
