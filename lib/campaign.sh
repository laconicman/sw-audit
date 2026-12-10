# shellcheck shell=bash disable=SC2154
# lib/campaign.sh - the campaign command: run AFL++ on the declared
# [[fuzz]] targets, keep the evidence under --out/campaign and judge
# each target against policy.toml's [criteria.fuzz].
#
# ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
# (paraphrase: the criteria chosen for the extent of testing are justified and documented - [criteria.fuzz] is where the verifier declares them before the run, and this command measures against them)
#
# step_campaign is invoked by sw-audit for 'campaign'; its STATUS_STEPS
# rows are versions, selfcheck, one fuzz-<target> row per declared
# target in file order and provenance. Evidence per target:
# <out>/campaign/<target>/{fuzzer_stats,plot_data,cmdline,
# fuzzer_setup,queue/,crashes/,hangs/,afl-log.txt,replay.log,
# findings.jsonl,summary.txt}; the builds log under
# <out>/logs/campaign-*.log, the self-check under
# <out>/logs/selfcheck-*.log.

# campaign_trim_log <src> <dst> - the fuzzer log kept as evidence:
# the first 200 and the last 100 lines, ANSI sequences stripped. The
# full log stays in --work: with AFL_NO_UI it grows by hundreds of
# megabytes on fast targets.
campaign_trim_log() {
    local src=$1 dst=$2 n
    n=$(wc -l < "$src" 2>/dev/null | tr -d ' ')
    {
        if [ "${n:-0}" -gt 300 ]; then
            head -200 "$src"
            echo '[...]'
            tail -100 "$src"
        else
            cat "$src"
        fi
    } | strip_ansi > "$dst"
}

# campaign_last_log_line <log> - the last non-empty line of a fuzzer
# log, ANSI-stripped and cut to ~120 chars: the reason a fuzzer that
# did not start gives.
campaign_last_log_line() {
    strip_ansi < "$1" 2>/dev/null | grep -v '^[[:space:]]*$' \
        | tail -1 | cut -c1-120
}

# campaign_fresh_file <path> - prepare a file the campaign is about
# to (re)write under --work: refuse a symlink at the destination
# (the write would land wherever it points, outside --work), left in
# place, and otherwise remove the previous contents. -> 1 on a
# symlink.
campaign_fresh_file() {
    if [ -L "$1" ]; then
        return 1
    fi
    rm -f "$1"
}

# campaign_selfcheck - proof that the fuzzer can find a failure here:
# the p_fuzz probe built with the campaign compiler under the
# sanitizers plus -fsanitize=fuzzer, seeded with the non-triggering
# byte, run under afl-fuzz until the first crash
# (AFL_BENCH_UNTIL_CRASH) or 60 s. A saved crash is OK; no crash or a
# fuzzer that did not start is ERROR.
campaign_selfcheck() {
    local pd afld crashes last
    pd=$(work_plain campaign/selfcheck) || {
        set_status selfcheck ERROR \
            "$(status_rel "$WORK/campaign/selfcheck") is not a plain directory under --work"
        return
    }
    # a reused --work must not let a previous run's binary, seeds or
    # saved crashes pass for this invocation's
    rm -rf "$pd" || {
        set_status selfcheck ERROR \
            "cannot clear $(status_rel "$pd")"
        return
    }
    mkdir -p "$pd/in" "$OUT/logs" || {
        set_status selfcheck ERROR \
            "cannot create $(status_rel "$pd")"
        return
    }
    cp "$ENGINE_DIR/probe/p_fuzz.seed" "$pd/in/seed" || {
        set_status selfcheck ERROR 'cannot stage the selfcheck seed'
        return
    }
    # shellcheck disable=SC2086
    run "$OUT/logs/selfcheck-build.log" "$FUZZ_CC" $PROBE_SAN_FLAGS \
        -fsanitize=fuzzer \
        "$ENGINE_DIR/probe/p_fuzz.c" "$ENGINE_DIR/lib/fuzz_nodump.c" \
        -o "$pd/p_fuzz"
    if [ "$(tail -1 "$OUT/logs/selfcheck-build.log")" != '[exit 0]' ] \
            || [ ! -x "$pd/p_fuzz" ]; then
        set_status selfcheck ERROR \
            "selfcheck build failed: see $(status_rel "$OUT/logs/selfcheck-build.log")"
        return
    fi
    afld=$pd/out/default
    # AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES covers hosts whose
    # core_pattern pipes to a handler: the probe binary is
    # non-dumpable, so the pipe never runs for it anyway
    run "$pd/afl-full.log" env AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 \
        AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
        AFL_BENCH_UNTIL_CRASH=1 \
        afl-fuzz -m none -i "$pd/in" -o "$pd/out" -V 60 -- "$pd/p_fuzz"
    campaign_trim_log "$pd/afl-full.log" "$OUT/logs/selfcheck-afl.log"
    crashes=$(find "$afld/crashes" -type f ! -name README.txt \
        -print -quit 2>/dev/null)
    if [ -n "$crashes" ]; then
        set_status selfcheck OK 'fuzzer found the probe defect'
    elif [ ! -f "$afld/fuzzer_stats" ]; then
        last=$(campaign_last_log_line "$OUT/logs/selfcheck-afl.log")
        set_status selfcheck ERROR \
            "afl-fuzz did not start${last:+: $last}"
    else
        set_status selfcheck ERROR \
            'no crash saved within 60 s'
    fi
}

# campaign_builds - the two builds every target shares: the fuzzer
# build (campaign compilers, the non-dumpable driver, the fuzzer
# runtime link option) and the replay build (replay compilers, the
# plain driver). -> 0 on success; on failure CAMPAIGN_BUILD_ERR names
# the reason and every target row becomes ERROR.
campaign_builds() {
    CAMPAIGN_BUILD_ERR=''
    local ov hf overr ovrc badh bd instr_msg wf ext
    ov=$(work_plain campaign/overlay) || {
        CAMPAIGN_BUILD_ERR="$(status_rel "$WORK/campaign/overlay") is not a plain directory under --work"
        return 1
    }
    mkdir -p "$ov" "$WORK/campaign" "$OUT/logs" || {
        CAMPAIGN_BUILD_ERR="cannot create $(status_rel "$WORK/campaign")"
        return 1
    }
    hf=$WORK/campaign/harness-files.txt
    overr=$WORK/campaign/overlay.err
    for wf in "$hf" "$overr" "$ov/CMakeLists.txt"; do
        if ! campaign_fresh_file "$wf"; then
            CAMPAIGN_BUILD_ERR="work file is a symlink: $(status_rel "$wf")"
            return 1
        fi
    done
    python3 "$ENGINE_DIR/tools/fuzz_overlay.py" "$PDESC" "$ov" \
        --vav "$VAV" --check-dict > "$hf" 2> "$overr"
    ovrc=$?
    if [ "$ovrc" -eq 1 ]; then
        badh=$(cat "$overr")
        if [ -n "$badh" ]; then
            CAMPAIGN_BUILD_ERR="fuzz file not a regular file in --vav: $badh"
        else
            CAMPAIGN_BUILD_ERR='cannot check fuzz files'
        fi
        return 1
    fi
    if [ "$ovrc" -ne 0 ]; then
        CAMPAIGN_BUILD_ERR='cannot write fuzz overlay'
        return 1
    fi
    cmake_build_src "$ov" campaign-fuzz \
        campaign-fuzz-configure.log campaign-fuzz-build.log Debug \
        -DCMAKE_C_COMPILER="$FUZZ_CC" \
        -DCMAKE_CXX_COMPILER="$FUZZ_CXX" \
        -DCMAKE_C_FLAGS="$SAN_FLAGS" \
        -DCMAKE_CXX_FLAGS="$SAN_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DSWA_TREE="$TREE" -DSWA_VAV="$VAV" \
        -DSWA_DRIVER="$ENGINE_DIR/lib/fuzz_nodump.c" \
        '-DSWA_LINK_OPTIONS=-fsanitize=fuzzer' || {
        CAMPAIGN_BUILD_ERR="fuzzer build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return 1
    }
    bd=$WORK/build/campaign-fuzz
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" "--also=$VAV" \
        -fsanitize=address -fsanitize=undefined 2>&1) || {
        CAMPAIGN_BUILD_ERR="${instr_msg%%$'\n'*}"
        return 1
    }
    cmake_build_src "$ov" campaign-replay \
        campaign-replay-configure.log campaign-replay-build.log Debug \
        -DCMAKE_C_COMPILER="$FUZZ_REPLAY_CC" \
        -DCMAKE_CXX_COMPILER="$FUZZ_REPLAY_CXX" \
        -DCMAKE_C_FLAGS="$SAN_FLAGS" \
        -DCMAKE_CXX_FLAGS="$SAN_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DSWA_TREE="$TREE" -DSWA_VAV="$VAV" \
        -DSWA_DRIVER="$ENGINE_DIR/lib/fuzz_driver.c" || {
        CAMPAIGN_BUILD_ERR="replay build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return 1
    }
    bd=$WORK/build/campaign-replay
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" "--also=$VAV" \
        -fsanitize=address -fsanitize=undefined 2>&1) || {
        CAMPAIGN_BUILD_ERR="${instr_msg%%$'\n'*}"
        return 1
    }
    # the corpus-coverage build: the cov step's flags and default
    # compilers, the plain driver - no sanitizers and no fuzzer
    # runtime. SWA_BUILD_TREE makes it compile the tree's own
    # targets too, so code no harness links still counts when a
    # target declares no functions. Corpus coverage is measured on
    # every campaign, so a failed build fails every target row like
    # the other builds
    cmake_build_src "$ov" campaign-cov \
        campaign-cov-configure.log campaign-cov-build.log Debug \
        -DCMAKE_C_FLAGS="$COV_FLAGS" \
        -DCMAKE_CXX_FLAGS="$COV_FLAGS" \
        -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
        -DSWA_TREE="$TREE" -DSWA_VAV="$VAV" \
        -DSWA_DRIVER="$ENGINE_DIR/lib/fuzz_driver.c" \
        -DSWA_BUILD_TREE=ON || {
        CAMPAIGN_BUILD_ERR="coverage build failed: ${CMAKE_BUILD_BAD:-see logs}"
        return 1
    }
    bd=$WORK/build/campaign-cov
    instr_msg=$(python3 "$ENGINE_DIR/tools/check_instrumented.py" \
        "$bd/compile_commands.json" "$TREE" "--also=$VAV" \
        --coverage 2>&1) || {
        CAMPAIGN_BUILD_ERR="${instr_msg%%$'\n'*}"
        return 1
    }
    # the excluded lines reach corpus_cov.py as file data - the
    # reasons are free text and never go through shell eval
    ext=$WORK/campaign/excluded.tsv
    if ! campaign_fresh_file "$ext"; then
        CAMPAIGN_BUILD_ERR="work file is a symlink: $(status_rel "$ext")"
        return 1
    fi
    python3 "$ENGINE_DIR/tools/policy_config.py" "$VDESC" \
        --write-excluded "$ext" || {
        CAMPAIGN_BUILD_ERR='cannot write the excluded-lines list'
        return 1
    }
    # the gcovr scope is the cov step's: --root the tree, one
    # --filter per analyse directory
    CAMPAIGN_COV_FILTERS=()
    local a esc
    for a in "${ANALYSE[@]}"; do
        esc=$(esc_re "$TREE/$a/")
        CAMPAIGN_COV_FILTERS+=(--filter="$esc")
    done
    return 0
}

# campaign_run_fuzzers - write the target spec and run
# tools/fuzz_campaign.py over it. -> 0 when the tool ran (its rows are
# in $WORK/campaign/rows.tsv whatever the per-target results); 1 when
# the tool itself failed, CAMPAIGN_FUZZ_ERR naming why.
campaign_run_fuzzers() {
    CAMPAIGN_FUZZ_ERR=''
    local spec=$WORK/campaign/spec.tsv rows=$WORK/campaign/rows.tsv
    local vav_real vreal i t corpus dict wf
    vav_real=$(realpath -m "$VAV") || {
        CAMPAIGN_FUZZ_ERR='cannot resolve --vav'
        return 1
    }
    for wf in "$spec" "$rows" "$WORK/campaign/fuzz_campaign.err"; do
        if ! campaign_fresh_file "$wf"; then
            CAMPAIGN_FUZZ_ERR="work file is a symlink: $(status_rel "$wf")"
            return 1
        fi
    done
    : > "$spec" || {
        CAMPAIGN_FUZZ_ERR="cannot write $(status_rel "$spec")"
        return 1
    }
    for i in "${!FUZZ_TARGETS[@]}"; do
        t=${FUZZ_TARGETS[$i]}
        corpus=${FUZZ_CORPORA[$i]}
        dict=${FUZZ_DICTS[$i]}
        vreal=$(realpath -m "$VAV/$corpus")
        case $vreal in
            "$vav_real"|"$vav_real"/*) ;;
            *) CAMPAIGN_FUZZ_ERR="corpus leaves --vav: $corpus"
               return 1 ;;
        esac
        printf '%s\t%s\t%s\t%s\n' "$t" \
            "$WORK/build/campaign-fuzz/swa-fuzz-$t" \
            "$VAV/$corpus" "${dict:+$VAV/$dict}" >> "$spec" || {
            CAMPAIGN_FUZZ_ERR="cannot write $(status_rel "$spec")"
            return 1
        }
    done
    if ! python3 "$ENGINE_DIR/tools/fuzz_campaign.py" \
            --root "$WORK/campaign" --jobs "$FUZZ_JOBS" \
            --cap "${FUZZ_MAX_SECONDS:-0}" \
            --no-new-path "${CRIT_FUZZ_NO_NEW_PATH:-0}" \
            --spec "$spec" > "$rows" \
            2> "$WORK/campaign/fuzz_campaign.err"; then
        CAMPAIGN_FUZZ_ERR="cannot run the fuzzer: $(head -1 "$WORK/campaign/fuzz_campaign.err")"
        return 1
    fi
    return 0
}

# campaign_evidence <target> <work-target-dir> <out-target-dir> -
# copy the produced evidence: the stats files, the queue/crashes/
# hangs dirs (regular files only, AFL's README.txt left out) and the
# trimmed fuzzer log.
campaign_evidence() {
    local t=$1 src=$2 tdir=$3 f d
    local adir=$src/afl/default
    mkdir -p "$tdir" || return 1
    for f in fuzzer_stats plot_data cmdline fuzzer_setup; do
        [ -f "$adir/$f" ] && cp "$adir/$f" "$tdir/$f"
    done
    [ -f "$src/afl.log" ] \
        && campaign_trim_log "$src/afl.log" "$tdir/afl-log.txt"
    for d in queue crashes hangs; do
        mkdir -p "$tdir/$d" || return 1
        [ -d "$adir/$d" ] || continue
        for f in "$adir/$d"/*; do
            if [ ! -f "$f" ] || [ -L "$f" ]; then
                continue
            fi
            [ "${f##*/}" = README.txt ] && continue
            cp "$f" "$tdir/$d/" || return 1
        done
    done
    return 0
}

# campaign_coverage <target> <index> <tdir> <met> - the corpus
# coverage of one target, measured on the campaign-cov build: the
# .gcda counters are wiped (the library objects are shared between
# targets), the seeds then the kept queue run through
# tools/fuzz_replay.py - this build has no sanitizers, so non-ok
# results are listed, not findings - and gcovr writes
# coverage-{seed,final}.json; tools/corpus_cov.py turns them into
# the metrics, the human summary, the stale exclusions and the
# growth verdict. -> 0 on success; on failure CAMPAIGN_COV_ERR names
# the reason and the row is ERROR. Fills COVMET (the metrics
# fragment), COV_NONOK, COV_STALE and, when [criteria.fuzz] growth
# is set, COV_GSTATE/COV_GDETAIL.
campaign_coverage() {
    CAMPAIGN_COV_ERR=''
    COVMET='' COV_NONOK='' COV_STALE='' COV_GSTATE='' COV_GDETAIL=''
    local t=$1 i=$2 tdir=$3 met=$4
    local src=$WORK/campaign/$t
    local cbd=$WORK/build/campaign-cov
    local covbin=$cbd/swa-fuzz-$t covcwd=$src/covcwd
    local srows=$src/cov-seed-rows.tsv qrows=$src/cov-final-rows.tsv
    local cerr=$src/cov.err smet=$src/cov-seed.met fmet=$src/cov-final.met
    local fns=${FUZZ_FUNCTIONS[$i]:-} cargs=() gv cs cf wf
    # the function list and the exclusion TSV are the same for every
    # corpus_cov.py call of this target
    [ -n "$fns" ] && cargs+=(--functions "$fns")
    cargs+=(--excluded "$WORK/campaign/excluded.tsv" --target "$t")
    for wf in "$srows" "$cerr" "$qrows" "$smet" "$fmet"; do
        if ! campaign_fresh_file "$wf"; then
            CAMPAIGN_COV_ERR="work file is a symlink: $(status_rel "$wf")"
            return 1
        fi
    done
    find "$cbd" -type f -name '*.gcda' -delete 2>/dev/null || {
        CAMPAIGN_COV_ERR='cannot clear coverage counters'
        return 1
    }
    if ! rm -rf "$covcwd" || ! mkdir -p "$covcwd"; then
        CAMPAIGN_COV_ERR="cannot create $(status_rel "$covcwd")"
        return 1
    fi
    if ! python3 "$ENGINE_DIR/tools/fuzz_replay.py" "$covbin" \
            "$tdir/coverage-seed-replay.log" "$SAN_TIMEOUT" "$covcwd" \
            --corpus "$src/seeds" > "$srows" 2> "$cerr"; then
        CAMPAIGN_COV_ERR="seed coverage replay: $(head -1 "$cerr")"
        return 1
    fi
    run "$tdir/coverage-seed-gcovr.log" gcovr --root "$TREE" \
        "${CAMPAIGN_COV_FILTERS[@]}" --json-pretty \
        --json="$tdir/coverage-seed.json" "$cbd"
    if [ "$(tail -1 "$tdir/coverage-seed-gcovr.log")" != '[exit 0]' ] \
            || [ ! -s "$tdir/coverage-seed.json" ]; then
        CAMPAIGN_COV_ERR='gcovr failed on the seed coverage'
        return 1
    fi
    # the kept queue runs on top of the seeds' counters, so
    # coverage-final.json covers both; an empty queue means the
    # final corpus is the seeds
    if ! rm -rf "$covcwd" || ! mkdir -p "$covcwd"; then
        CAMPAIGN_COV_ERR="cannot create $(status_rel "$covcwd")"
        return 1
    fi
    : > "$qrows"
    if [ -n "$(find "$tdir/queue" -type f ! -name README.txt \
            -print -quit 2>/dev/null)" ]; then
        if ! python3 "$ENGINE_DIR/tools/fuzz_replay.py" "$covbin" \
                "$tdir/coverage-final-replay.log" "$SAN_TIMEOUT" \
                "$covcwd" --corpus "$tdir/queue" > "$qrows" \
                2>> "$cerr"; then
            CAMPAIGN_COV_ERR="final coverage replay: $(head -1 "$cerr")"
            return 1
        fi
        run "$tdir/coverage-final-gcovr.log" gcovr --root "$TREE" \
            "${CAMPAIGN_COV_FILTERS[@]}" --json-pretty \
            --json="$tdir/coverage-final.json" "$cbd"
        if [ "$(tail -1 "$tdir/coverage-final-gcovr.log")" != '[exit 0]' ] \
                || [ ! -s "$tdir/coverage-final.json" ]; then
            CAMPAIGN_COV_ERR='gcovr failed on the final coverage'
            return 1
        fi
    else
        cp "$tdir/coverage-seed.json" "$tdir/coverage-final.json" || {
            CAMPAIGN_COV_ERR='cannot copy the seed coverage report'
            return 1
        }
    fi
    if ! python3 "$ENGINE_DIR/tools/corpus_cov.py" \
            "$tdir/coverage-seed.json" "${cargs[@]}" --metrics \
            --prefix seed_cov_ > "$smet" 2>> "$cerr"; then
        CAMPAIGN_COV_ERR=$(head -1 "$cerr")
        return 1
    fi
    if ! python3 "$ENGINE_DIR/tools/corpus_cov.py" \
            "$tdir/coverage-final.json" "${cargs[@]}" --metrics \
            --prefix final_cov_ > "$fmet" 2>> "$cerr"; then
        CAMPAIGN_COV_ERR=$(head -1 "$cerr")
        return 1
    fi
    # the seed report contributes only its six prefixed metrics; the
    # final report's excluded_lines/stale_exclusions are the row's
    COVMET=$(awk -F'\t' '
        NR == FNR { if ($1 ~ /^seed_cov_/) print; next }
        $1 ~ /^final_cov_/ || $1 == "excluded_lines" \
            || $1 == "stale_exclusions" { print }
        ' "$smet" "$fmet")
    COV_NONOK=$(awk -F'\t' '$3 != "ok" { print $1 " " $2 " " $3 }' \
        "$srows" "$qrows" | LC_ALL=C sort -u)
    local hseed hfinal
    hseed=$(python3 "$ENGINE_DIR/tools/corpus_cov.py" \
        "$tdir/coverage-seed.json" "${cargs[@]}" 2>> "$cerr") || {
        CAMPAIGN_COV_ERR=$(head -1 "$cerr")
        return 1
    }
    hfinal=$(python3 "$ENGINE_DIR/tools/corpus_cov.py" \
        "$tdir/coverage-final.json" "${cargs[@]}" 2>> "$cerr") || {
        CAMPAIGN_COV_ERR=$(head -1 "$cerr")
        return 1
    }
    # the human summary a verifier reads to write excluded entries;
    # the non-ok inputs are listed here, never as findings
    {
        echo '== seed corpus =='
        printf '%s\n' "$hseed"
        echo '== final corpus =='
        printf '%s\n' "$hfinal"
        echo 'non-ok coverage inputs:'
        if [ -n "$COV_NONOK" ]; then
            printf '%s\n' "$COV_NONOK" | sed 's/^/  /'
        else
            echo '  none'
        fi
    } > "$tdir/coverage-summary.txt" || {
        CAMPAIGN_COV_ERR="cannot write $(status_rel "$tdir/coverage-summary.txt")"
        return 1
    }
    COV_STALE=$(python3 "$ENGINE_DIR/tools/corpus_cov.py" \
        "$tdir/coverage-final.json" "${cargs[@]}" --stale \
        | LC_ALL=C sort | awk 'BEGIN { ORS = "" } NR > 1 { printf "; " } { printf "%s", $0 }')
    if [ -n "$CRIT_FUZZ_GROWTH" ]; then
        cs=$(awk -F'\t' '$1 == "corpus_seed" { print $2 }' "$met")
        cf=$(awk -F'\t' '$1 == "corpus_final" { print $2 }' "$met")
        if [ -n "$CRIT_FUZZ_GROWTH_WAIVED_AT_LINES" ]; then
            gv=$(python3 "$ENGINE_DIR/tools/corpus_cov.py" \
                "$tdir/coverage-final.json" "${cargs[@]}" --growth \
                "$CRIT_FUZZ_GROWTH" --corpus-seed "$cs" \
                --corpus-final "$cf" --waived-at-lines \
                "$CRIT_FUZZ_GROWTH_WAIVED_AT_LINES" 2>> "$cerr")
        else
            gv=$(python3 "$ENGINE_DIR/tools/corpus_cov.py" \
                "$tdir/coverage-final.json" "${cargs[@]}" --growth \
                "$CRIT_FUZZ_GROWTH" --corpus-seed "$cs" \
                --corpus-final "$cf" 2>> "$cerr")
        fi
        if [ -z "$gv" ]; then
            CAMPAIGN_COV_ERR="growth verdict: $(head -1 "$cerr")"
            return 1
        fi
        COV_GSTATE=${gv%%$'\t'*}
        COV_GDETAIL=${gv#*$'\t'}
    fi
    return 0
}

# campaign_target <target> <build-err> <fuzz-err> <index> - one
# fuzz-<target> row: evidence, replay, findings, corpus coverage,
# summary, metrics, verdict.
campaign_target() {
    local t=$1 berr=$2 ferr=$3 i=$4 row="fuzz-$1"
    local tdir=$OUT/campaign/$t src=$WORK/campaign/$t
    local res adir=$src/afl/default last
    mkdir -p "$tdir" || {
        set_status "$row" ERROR \
            "cannot create $(status_rel "$tdir")"
        return
    }
    if [ -n "$berr" ]; then
        set_status "$row" ERROR "build failed: $berr"
        return
    fi
    if [ -n "$ferr" ]; then
        set_status "$row" ERROR "$ferr"
        return
    fi
    res=$(awk -F'\t' -v t="$t" '$1 == t { print $2; exit }' \
        "$WORK/campaign/rows.tsv" 2>/dev/null)
    case $res in
        no-seeds)
            set_status "$row" ERROR 'no usable seeds'
            return ;;
        work-symlink)
            set_status "$row" ERROR 'work dir is a symlink'
            return ;;
        ''|*[!0-9]*)
            campaign_evidence "$t" "$src" "$tdir" || true
            last=$(campaign_last_log_line "$tdir/afl-log.txt")
            set_status "$row" ERROR \
                "afl-fuzz did not start${last:+: $last}"
            return ;;
    esac
    campaign_evidence "$t" "$src" "$tdir" || {
        set_status "$row" ERROR \
            "cannot copy $(status_rel "$tdir")"
        return
    }
    # a non-zero afl-fuzz status is a failed run even when it left
    # parseable stats behind: the evidence stays, the row is ERROR
    if [ "$res" != 0 ]; then
        last=$(campaign_last_log_line "$tdir/afl-log.txt")
        set_status "$row" ERROR \
            "afl-fuzz exited with status $res${last:+: $last}"
        return
    fi
    # the stats are the run's own record: an unreadable or incomplete
    # fuzzer_stats/plot_data is an ERROR, never a default
    local met=$WORK/campaign/$t/metrics.tsv
    local serr=$WORK/campaign/$t/stats.err wf
    for wf in "$met" "$serr"; do
        if ! campaign_fresh_file "$wf"; then
            set_status "$row" ERROR \
                "work file is a symlink: $(status_rel "$wf")"
            return
        fi
    done
    if ! python3 "$ENGINE_DIR/tools/fuzz_stats.py" \
            "$tdir/fuzzer_stats" "$tdir/plot_data" > "$met" \
            2> "$serr"; then
        set_status "$row" ERROR \
            "fuzzer stats not understood: $(head -1 "$serr")"
        return
    fi
    # replay the kept corpus and the saved crashes and hangs on the
    # replay build, under the sanitizers
    local rlog=$tdir/replay.log rows=$WORK/campaign/$t/replay-rows.tsv
    local rerr=$WORK/campaign/$t/replay.err
    for wf in "$rows" "$rerr"; do
        if ! campaign_fresh_file "$wf"; then
            set_status "$row" ERROR \
                "work file is a symlink: $(status_rel "$wf")"
            return
        fi
    done
    if ! env "${SAN_ENV[@]}" python3 "$ENGINE_DIR/tools/fuzz_replay.py" \
            "$WORK/build/campaign-replay/swa-fuzz-$t" "$rlog" \
            "$SAN_TIMEOUT" "$WORK/campaign/$t" \
            --corpus "$tdir/queue" --crashes "$tdir/crashes" \
            --hangs "$tdir/hangs" > "$rows" 2> "$rerr"; then
        set_status "$row" ERROR \
            "replay failed: $(head -1 "$rerr")"
        return
    fi
    if awk -F'\t' '$3 == "exit:2" { f = 1 } END { exit !f }' "$rows"; then
        set_status "$row" ERROR "driver exit 2 in target $t"
        return
    fi
    fuzz_log_rows "$t" "$rlog"
    # a saved crash or hang the replay calls ok was not reproduced:
    # one unlocated findings row per target and kind
    local notrep
    notrep=$(awk -F'\t' -v t="$t" '
        $3 == "ok" && ($1 == "crash" || $1 == "hang") {
            if ($1 == "crash")
                printf "-\t0\t0\tnot-reproduced\tsaved crash not reproduced in target %s\n", t
            else
                printf "-\t0\t0\tnot-reproduced\tsaved hang not reproduced in target %s\n", t
        }' "$rows")
    local findings_tsv=''
    [ -n "$FUZZ_LOG_PROWS" ] && findings_tsv+="$FUZZ_LOG_PROWS"$'\n'
    [ -n "$FUZZ_LOG_OROWS" ] && findings_tsv+="$FUZZ_LOG_OROWS"$'\n'
    [ -n "$notrep" ] && findings_tsv+="$notrep"$'\n'
    if ! printf '%s' "$findings_tsv" \
            | python3 "$ENGINE_DIR/tools/findings.py" write \
                --tool fuzz-replay --tree "$TREE" \
                --out "$tdir/findings.jsonl"; then
        set_status "$row" ERROR 'cannot write findings list'
        return
    fi
    local findings_n nonok
    findings_n=$(wc -l < "$tdir/findings.jsonl" | tr -d ' ')
    nonok=$(awk -F'\t' '$3 != "ok" { print $1 " " $2 " " $3 }' \
        "$rows" | LC_ALL=C sort)
    # corpus coverage of the kept corpus on the campaign-cov build;
    # a target whose coverage cannot be measured is ERROR like any
    # other failed measurement
    if ! campaign_coverage "$t" "$i" "$tdir" "$met"; then
        set_status "$row" ERROR "corpus coverage: $CAMPAIGN_COV_ERR"
        return
    fi
    printf '%s\n' "$COVMET" >> "$met" || {
        set_status "$row" ERROR 'cannot record metrics'
        return
    }
    # which rule ended the run - the wall-clock cap, the no-new-path
    # criterion, or the fuzzer's own exit; the summary's "ended by"
    # line and the stopped_by_cap metric both derive from this
    local ended run_seconds swp stb stopped
    run_seconds=$(awk -F'\t' '$1 == "run_seconds" { print $2 }' "$met")
    swp=$(awk -F'\t' '$1 == "seconds_without_new_path" { print $2 }' "$met")
    stb=$(awk -F'\t' '$1 == "stability_bp" { print $2 }' "$met")
    ended='exit'
    if [ -n "$FUZZ_MAX_SECONDS" ] && [ "$run_seconds" -ge "$FUZZ_MAX_SECONDS" ]; then
        ended='cap'
    elif [ -n "$CRIT_FUZZ_NO_NEW_PATH" ] && [ "$swp" -ge "$CRIT_FUZZ_NO_NEW_PATH" ]; then
        ended='criterion'
    fi
    stopped=0
    [ "$ended" = cap ] && stopped=1
    campaign_summary "$t" "$res" "$met" "$ended" "$findings_n" "$nonok" \
        "$FUZZ_LOG_PROWS" "$tdir/summary.txt" "$COV_GSTATE" \
        "$COV_GDETAIL" "$COV_NONOK" || {
        set_status "$row" ERROR \
            "cannot write $(status_rel "$tdir/summary.txt")"
        return
    }
    # metrics: the fuzzer stats, the corpus coverage and the findings
    # count and the cap flag
    if ! record_metrics < <(cat "$met"; printf 'findings\t%s\nstopped_by_cap\t%s\n' \
            "$findings_n" "$stopped"); then
        set_status "$row" ERROR 'cannot record metrics'
        return
    fi
    # verdict, first match: ERROR cases were handled above; then the
    # set criteria, then findings, then OK. A stale exclusion fails
    # whatever else: a list that no longer matches the code must not
    # keep widening the criterion silently
    local unmet=''
    if [ -n "$CRIT_FUZZ_NO_NEW_PATH" ] \
            && [ "$swp" -lt "$CRIT_FUZZ_NO_NEW_PATH" ]; then
        unmet="no new path for ${swp}s (required ${CRIT_FUZZ_NO_NEW_PATH}s)"
    fi
    if [ -n "$CRIT_FUZZ_STABILITY_BP" ] \
            && [ "$stb" -lt "$CRIT_FUZZ_STABILITY_BP" ]; then
        unmet="${unmet:+$unmet; }stability ${stb}bp, required ${CRIT_FUZZ_STABILITY} percent"
    fi
    if [ "$COV_GSTATE" = unmet ] || [ "$COV_GSTATE" = cannot-evaluate ]; then
        unmet="${unmet:+$unmet; }$COV_GDETAIL"
    fi
    if [ -n "$COV_STALE" ]; then
        unmet="${unmet:+$unmet; }stale exclusion: $COV_STALE"
    fi
    local gnote=''
    [ "$COV_GSTATE" = waived ] && gnote="; $COV_GDETAIL"
    if [ -n "$unmet" ]; then
        [ "$findings_n" -gt 0 ] && unmet="$unmet; $findings_n findings"
        set_status "$row" FAIL "criteria not met: $unmet"
    elif [ "$findings_n" -gt 0 ]; then
        set_status "$row" FINDINGS \
            "$findings_n findings in target $t$gnote"
    else
        local cs cf
        cs=$(awk -F'\t' '$1 == "corpus_seed" { print $2 }' "$met")
        cf=$(awk -F'\t' '$1 == "corpus_final" { print $2 }' "$met")
        set_status "$row" OK \
            "${run_seconds}s, corpus $cs->$cf$gnote"
    fi
}

# campaign_summary <target> <afl-rc> <metrics-tsv> <ended> <findings-n>
# <nonok-list> <prows> <out-file> <growth-state> <growth-detail>
# <cov-nonok> - the plain-text per-target summary: the stop rule in
# force, the cap, which rule ended the run, the metrics, the
# criteria and their outcome, the corpus coverage block, the non-ok
# replay and coverage inputs and the reports. Not required to be
# deterministic.
campaign_summary() {
    local t=$1 res=$2 met=$3 ended=$4 fn=$5 nonok=$6 prows=$7 out=$8
    local gstate=$9 gdetail=${10} covnonok=${11}
    local run_seconds swp stb cs cf slc slt sbc sbt sfc sft
    local flc flt fbc fbt ffc fft exc stl covvals
    run_seconds=$(awk -F'\t' '$1 == "run_seconds" { print $2 }' "$met")
    swp=$(awk -F'\t' '$1 == "seconds_without_new_path" { print $2 }' "$met")
    stb=$(awk -F'\t' '$1 == "stability_bp" { print $2 }' "$met")
    cs=$(awk -F'\t' '$1 == "corpus_seed" { print $2 }' "$met")
    cf=$(awk -F'\t' '$1 == "corpus_final" { print $2 }' "$met")
    covvals=$(awk -F'\t' '
        { v[$1] = $2 }
        END {
            printf "%s %s %s %s %s %s %s %s %s %s %s %s %s %s",
                v["seed_cov_lines_covered"], v["seed_cov_lines_total"],
                v["seed_cov_branches_covered"], v["seed_cov_branches_total"],
                v["seed_cov_functions_covered"], v["seed_cov_functions_total"],
                v["final_cov_lines_covered"], v["final_cov_lines_total"],
                v["final_cov_branches_covered"], v["final_cov_branches_total"],
                v["final_cov_functions_covered"], v["final_cov_functions_total"],
                v["excluded_lines"], v["stale_exclusions"]
        }' "$met")
    read -r slc slt sbc sbt sfc sft flc flt fbc fbt ffc fft exc stl \
        <<< "$covvals"
    {
        echo "target $t"
        echo "afl-fuzz exit status: $res"
        printf 'stop rules: no_new_path_seconds=%s cap=%s\n' \
            "${CRIT_FUZZ_NO_NEW_PATH:-unset}" \
            "${FUZZ_MAX_SECONDS:-none}"
        case $ended in
            cap) echo 'ended by: wall-clock cap' ;;
            criterion) echo 'ended by: no-new-path criterion' ;;
            *) echo 'ended by: fuzzer exit' ;;
        esac
        echo 'metrics:'
        sed 's/^/  /' "$met"
        echo "findings: $fn"
        if [ -n "$CRIT_FUZZ_NO_NEW_PATH" ]; then
            printf 'criterion no_new_path_seconds: measured %ss without a new path, required %ss\n' \
                "$swp" "$CRIT_FUZZ_NO_NEW_PATH"
        else
            echo 'criterion no_new_path_seconds: not set'
        fi
        if [ -n "$CRIT_FUZZ_STABILITY" ]; then
            printf 'criterion stability: measured %s%%, required %s%%\n' \
                "$(awk -v b="$stb" 'BEGIN { printf "%.2f", b / 100 }')" \
                "$CRIT_FUZZ_STABILITY"
        else
            echo 'criterion stability: not set'
        fi
        echo 'non-ok replay inputs:'
        if [ -n "$nonok" ]; then
            printf '%s\n' "$nonok" | sed 's/^/  /'
        else
            echo '  none'
        fi
        # corpus coverage of the kept corpus - not the cov step's
        # test coverage; coverage-summary.txt has the per-line lists
        echo 'corpus coverage (not test coverage):'
        printf '  seed:  lines %s/%s, branches %s/%s, functions %s/%s\n' \
            "$slc" "$slt" "$sbc" "$sbt" "$sfc" "$sft"
        printf '  final: lines %s/%s, branches %s/%s, functions %s/%s\n' \
            "$flc" "$flt" "$fbc" "$fbt" "$ffc" "$fft"
        printf '  excluded lines: %s applied, %s stale\n' "$exc" "$stl"
        if [ -n "$gstate" ]; then
            printf 'criterion growth (%s): %s\n' "$gstate" "$gdetail"
        else
            echo 'criterion growth: not set'
        fi
        echo 'non-ok coverage inputs:'
        if [ -n "$covnonok" ]; then
            printf '%s\n' "$covnonok" | sed 's/^/  /'
        else
            echo '  none'
        fi
        if [ -n "$prows" ]; then
            echo 'reports:'
            printf '%s\n' "$prows" | while IFS=$'\t' read -r rf rl rc rr _; do
                if [ "$rf" = - ]; then
                    printf '  %s -\n' "$rr"
                else
                    printf '  %s %s:%s:%s\n' "$rr" "$rf" "$rl" "$rc"
                fi
            done
        fi
    } > "$out" || return 1
}

step_campaign() {
    step_versions
    campaign_selfcheck
    local berr='' ferr=''
    if campaign_builds; then
        :
    else
        berr=$CAMPAIGN_BUILD_ERR
    fi
    if [ -z "$berr" ] && campaign_run_fuzzers; then
        :
    else
        [ -z "$berr" ] && ferr=$CAMPAIGN_FUZZ_ERR
    fi
    local i t
    for i in "${!FUZZ_TARGETS[@]}"; do
        t=${FUZZ_TARGETS[$i]}
        campaign_target "$t" "$berr" "$ferr" "$i"
    done
    step_provenance
}
