# shellcheck shell=bash disable=SC2154
# step_versions - records the toolchain and environment of this run.
#
# ГОСТ Р МЭК 60880-2010, 14.3.3 «Управление конфигурацией инструментальной программы», п. 14.3.3.1
# (paraphrase: every tool is under configuration management so that it can be fully identified - name, version, variant and configuration)
# ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», п. 5.6.12
# (paraphrase: all translators and all versions of tools used to produce each executable program can be identified)
#
# Evidence: <out>/logs/versions.txt

# env_value <name>: the variable's value as a single line - control
# characters become '?', an unset variable prints empty.
env_value() {
    local val
    val=$(printenv "$1" 2>/dev/null || true)
    printf '%s' "$val" | tr '[:cntrl:]' '?'
}

step_versions() {
    fresh_evidence versions || return
    local vtools=("${REQUIRED_TOOLS[@]}" clang-tidy \
        "$SAN_CC" "$SAN_CXX")
    # a campaign invocation additionally needs the fuzzer itself and
    # the compilers of its two builds
    if [ "${SWA_CAMPAIGN:-0}" = 1 ]; then
        vtools+=(afl-fuzz "$FUZZ_CC" "$FUZZ_CXX" \
            "$FUZZ_REPLAY_CC" "$FUZZ_REPLAY_CXX")
    fi
    need_tools versions "${vtools[@]}" || return
    local ct t log=$OUT/logs/versions.txt bad='' ver v tp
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
            tp=$(command -v "$t")
            printf '%s\t%s\t%s\n' "$t" "$tp" "$ver"
            RECORD_TOOLS+=("$t"$'\t'"$tp"$'\t'"$ver")
        done
        ver=$("$ct" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad clang-tidy"
        tp=$(command -v "$ct")
        printf 'clang-tidy\t%s\t%s\n' "$tp" "$ver"
        RECORD_TOOLS+=("clang-tidy"$'\t'"$tp"$'\t'"$ver")
        ver=$("$SAN_CC" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad SAN_CC"
        tp=$(command -v "$SAN_CC")
        printf 'SAN_CC\t%s\t%s\n' "$tp" "$ver"
        RECORD_TOOLS+=("SAN_CC"$'\t'"$tp"$'\t'"$ver")
        ver=$("$SAN_CXX" --version 2>/dev/null | head -1)
        [ -n "$ver" ] || bad="$bad SAN_CXX"
        tp=$(command -v "$SAN_CXX")
        printf 'SAN_CXX\t%s\t%s\n' "$tp" "$ver"
        RECORD_TOOLS+=("SAN_CXX"$'\t'"$tp"$'\t'"$ver")
        if [ "${SWA_CAMPAIGN:-0}" = 1 ]; then
            # the campaign toolchain: the AFL++ driver and the
            # compilers of the fuzzer and replay builds. afl-fuzz
            # has no --version: its banner line names afl-fuzz++
            local ct2
            for ct2 in FUZZ_CC FUZZ_CXX FUZZ_REPLAY_CC FUZZ_REPLAY_CXX; do
                ver=$("${!ct2}" --version 2>/dev/null | head -1)
                [ -n "$ver" ] || bad="$bad $ct2"
                tp=$(command -v "${!ct2}")
                printf '%s\t%s\t%s\n' "$ct2" "$tp" "$ver"
                RECORD_TOOLS+=("$ct2"$'\t'"$tp"$'\t'"$ver")
            done
            # the banner naming afl-fuzz++ sits on the usage-error
            # path of some AFL++ versions and in -h of others: try
            # -h first, then a bare invocation
            ver=$(afl-fuzz -h 2>&1 | grep -F 'afl-fuzz++' | head -1)
            [ -n "$ver" ] \
                || ver=$(afl-fuzz 2>&1 | grep -F 'afl-fuzz++' | head -1)
            ver=$(printf '%s' "$ver" | strip_ansi)
            [ -n "$ver" ] || bad="$bad afl-fuzz"
            tp=$(command -v afl-fuzz)
            printf 'afl-fuzz\t%s\t%s\n' "$tp" "$ver"
            RECORD_TOOLS+=("afl-fuzz"$'\t'"$tp"$'\t'"$ver")
        fi
        echo 'project description:'
        python3 "$ENGINE_DIR/tools/project_config.py" "$PDESC" --show \
            | sed 's/^/  /'
        echo 'verifier policy:'
        python3 "$ENGINE_DIR/tools/policy_config.py" "$VDESC" --show \
            | sed 's/^/  /'
        echo 'accepted findings:'
        python3 "$ENGINE_DIR/tools/accepted_config.py" "$ADESC" --show \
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
        printf '  FUZZ_CC=%s\n' "$FUZZ_CC"
        printf '  FUZZ_CXX=%s\n' "$FUZZ_CXX"
        printf '  FUZZ_REPLAY_CC=%s\n' "$FUZZ_REPLAY_CC"
        printf '  FUZZ_REPLAY_CXX=%s\n' "$FUZZ_REPLAY_CXX"
        printf '  FUZZ_MAX_SECONDS=%s\n' "$FUZZ_MAX_SECONDS"
        printf '  FUZZ_JOBS=%s\n' "$FUZZ_JOBS"
        for v in "${BUILD_ENV_VARS[@]}"; do
            printf '  %s=%s\n' "$v" "$(env_value "$v")"
        done
        while IFS= read -r v; do
            printf '  %s=%s\n' "$v" "$(env_value "$v")"
        done < <(compgen -e CMAKE_ | LC_ALL=C sort)
    } > "$log" 2>&1 || {
        set_status versions ERROR "cannot write $(status_rel "$log")"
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
