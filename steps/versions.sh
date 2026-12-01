# shellcheck shell=bash disable=SC2154
# step_versions - records the toolchain and environment of this run.
#
# ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.1
# (paraphrase: every tool is under configuration management so that it can be fully identified - name, version, variant and configuration)
# ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», п. 5.6.12
# (paraphrase: all translators and all versions of tools used to produce each executable program can be identified)
#
# Evidence: <out>/logs/versions.txt

step_versions() {
    fresh_evidence versions "$OUT/logs/versions.txt" || return
    need_tools versions "${REQUIRED_TOOLS[@]}" clang-tidy \
        "$SAN_CC" "$SAN_CXX" || return
    local ct t log=$OUT/logs/versions.txt bad='' ver
    ct=$(tidy_bin || true)
    mkdir -p "$OUT/logs"
    {
        date -u '+%Y-%m-%dT%H:%M:%SZ'
        uname -srm
        if [ -r /etc/os-release ]; then
            grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release
        fi
        for t in "${REQUIRED_TOOLS[@]}"; do
            ver=$("$t" --version 2>/dev/null | head -1)
            [ -n "$ver" ] || bad="$bad $t"
            printf '%s\t%s\t%s\n' "$t" "$(command -v "$t")" "$ver"
        done
        ver=$("$ct" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad clang-tidy"
        printf 'clang-tidy\t%s\t%s\n' "$(command -v "$ct")" "$ver"
        ver=$("$SAN_CC" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad SAN_CC"
        printf 'SAN_CC\t%s\t%s\n' "$(command -v "$SAN_CC")" "$ver"
        ver=$("$SAN_CXX" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad SAN_CXX"
        printf 'SAN_CXX\t%s\t%s\n' "$(command -v "$SAN_CXX")" "$ver"
        echo 'project description:'
        python3 "$ENGINE_DIR/tools/project_config.py" "$PDESC" --show \
            | sed 's/^/  /'
        echo 'environment:'
        printf '  JOBS=%s\n' "$JOBS"
        printf '  SAN_CC=%s\n' "$SAN_CC"
        printf '  SAN_CXX=%s\n' "$SAN_CXX"
        printf '  SAN_LEAKS=%s\n' "$SAN_LEAKS"
        printf '  SAN_TIMEOUT=%s\n' "$SAN_TIMEOUT"
        printf '  SAN_FLAGS=%s\n' "$SAN_FLAGS"
        printf '  COV_FLAGS=%s\n' "$COV_FLAGS"
        printf '  TEST_TIMEOUT=%s\n' "$TEST_TIMEOUT"
        printf '  CLANG_TIDY=%s\n' "${CLANG_TIDY:-$ct}"
    } > "$log" 2>&1 || {
        set_status versions ERROR "cannot write $log"
        return
    }
    if [ -n "$bad" ]; then
        set_status versions ERROR "no version from:${bad}"
    elif [ -s "$log" ]; then
        set_status versions OK
    else
        set_status versions ERROR 'empty versions.txt'
    fi
}
