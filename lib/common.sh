# shellcheck shell=bash disable=SC2034,SC2154
# Shared helpers for sw-audit, sourced by the entry point after
# ENGINE_DIR, TREE, VAV, PDESC, OUT and WORK are set. Step files are
# sourced the same way and define step_<name>() functions.

# The canonical step order, also the order of lines in status.txt.
STATUS_STEPS=(versions probe build cppcheck tidy test cov san fuzz symbols
    scope criteria accepted provenance)

# The steps whose evidence the accepted step reads - the findings
# lists of build, cppcheck, tidy and fuzz. Each of them invalidates
# accepted's status, record and evidence at its start, so a rerun
# cannot leave accepted's verdict describing findings that are gone.
ACCEPTED_INPUTS=(build cppcheck tidy fuzz)

# The steps that consume <work>/build/release: each verifies the run
# stamp before reading it, and step_build invalidates the evidence and
# the status record of all of them.
RELEASE_CONSUMERS=(cppcheck tidy test symbols scope)

# The steps whose evidence the scope step reads - its file list, the
# coverage report and the JUnit report. Each of them invalidates
# scope's status, record and evidence at its start, so a rerun cannot
# leave scope's verdict describing inputs that are gone.
SCOPE_INPUTS=(cppcheck test cov)

# The step whose record the criteria step reads - the coverage
# metrics of records/cov.json. cov invalidates criteria's status,
# record and evidence at its start, so a rerun cannot leave criteria's
# verdict describing coverage numbers that are gone.
CRITERIA_INPUTS=(cov)

# Tool lines the versions step and ingest checks collected for their
# records, one "name<TAB>path<TAB>version" element each; set_status
# turns them into --tool-line payloads of tools/record.py and empties
# the array.
RECORD_TOOLS=()

# Metric lines a step collected for its record, one
# "name<TAB>value" element each; set_status turns them into --metric
# arguments of tools/record.py and empties the array. record_metrics
# validates and fills it; only measured paths fill it.
RECORD_METRICS=()

# One-shot flag fresh_evidence sets when it cannot clear stale
# evidence: the ERROR record it then writes must list no evidence at
# all - the step never ran and hashing the leftovers would
# misattribute them. record_step consumes and resets it.
RECORD_NO_EVIDENCE=0

# One-shot exceptions count a step sets before its final set_status -
# the accepted step's matched entries, the scope step's tolerated
# files. set_status stores it as the status record's fourth field and
# write_status sums the per-step figures into the first line's
# "(with exceptions: ...)" bracket; like RECORD_METRICS it is consumed
# by the next set_status.
STATUS_EXCEPTIONS=0

if command -v sha256sum >/dev/null 2>&1; then
    SHA=(sha256sum)
else
    SHA=(shasum -a 256)
fi

# run <log> <cmd...> - engine log convention: the command as the first
# line, "[exit N]" as the last.
run() {
    local log=$1
    shift
    { printf '$ %s\n' "$*"; "$@" 2>&1; printf '[exit %d]\n' "$?"; } > "$log"
}

write_status() { # rebuild <out>/status.txt from the .status records
    mkdir -p "$OUT/.status"
    local worst=OK v vs first exc af tf
    vs=$(
        for v in "${STATUS_STEPS[@]}"; do
            [ -f "$OUT/.status/$v" ] && cut -f2 "$OUT/.status/$v"
        done | sort -u
    )
    if printf '%s\n' "$vs" | grep -qx 'ERROR'; then
        worst=ERROR
    elif printf '%s\n' "$vs" | grep -qx 'FAIL'; then
        worst=FAIL
    fi
    first=$worst
    if [ "$worst" = OK ]; then
        # the exceptions of the accepted and scope steps ride in the
        # fourth field of their status records; only a non-zero part
        # is named, accepted findings first
        af=$(cut -f4 "$OUT/.status/accepted" 2>/dev/null || true)
        tf=$(cut -f4 "$OUT/.status/scope" 2>/dev/null || true)
        case $af in '' | *[!0-9]*) af=0 ;; esac
        case $tf in '' | *[!0-9]*) tf=0 ;; esac
        exc=''
        [ "$af" -gt 0 ] && exc="accepted findings $af"
        [ "$tf" -gt 0 ] && exc="${exc:+$exc, }scope $tf"
        [ -n "$exc" ] && first="$worst (with exceptions: $exc)"
    fi
    {
        echo "$first"
        for v in "${STATUS_STEPS[@]}"; do
            [ -f "$OUT/.status/$v" ] || continue
            # field 3 alone is the detail: a fourth exceptions field
            # must not bleed into the row, and an empty detail must
            # not shift the fields - cut keeps empty fields exact
            awk -F'\t' '{ printf "%-10s %s %s\n", $1, $2, $3 }' \
                "$OUT/.status/$v"
        done
    } > "$OUT/status.txt"
}

set_status() { # <step> <verdict> [detail]
    local step=$1 verdict=$2 detail=${3:-}
    local exc=${STATUS_EXCEPTIONS:-0}
    STATUS_EXCEPTIONS=0
    case $exc in '' | *[!0-9]*) exc=0 ;; esac
    mkdir -p "$OUT/.status"
    printf '%s\t%s\t%s\t%s\n' "$step" "$verdict" "$detail" "$exc" \
        > "$OUT/.status/$step"
    if ! record_step "$step" "$verdict" "$detail"; then
        # fail closed: a step whose record cannot be written must not
        # keep a non-ERROR verdict
        printf '%s\t%s\t%s\t%s\n' "$step" ERROR \
            'cannot write step record' "$exc" > "$OUT/.status/$step"
        # never delete through a symlinked records/: it would
        # escape --out
        if [ -d "$OUT/records" ] && [ ! -L "$OUT/records" ]; then
            rm -f "$OUT/records/$step.json"
        fi
    fi
    write_status
}

clear_status() { # <step> - drop its status record, its step record
    # and rebuild status.txt, so evidence produced for an old build
    # cannot keep a stale verdict; a symlinked records/ is never
    # followed - deleting through it would escape --out
    rm -f "$OUT/.status/$1"
    if [ -d "$OUT/records" ] && [ ! -L "$OUT/records" ]; then
        rm -f "$OUT/records/$1.json"
    fi
    write_status
}

invalidate_steps() { # <step>... - drop each step's status record,
    # step record and evidence, the way step_build retires the
    # release build's consumers; a dependent's verdict must not
    # outlive the inputs it was computed from
    local c
    for c in "$@"; do
        clear_status "$c"
        fresh_evidence "$c" || true
    done
}

record_metrics() { # reads "name<TAB>non-negative-int" lines on stdin
    # and fills RECORD_METRICS for the next set_status; a malformed
    # line or a duplicate name returns 1 and leaves RECORD_METRICS
    # untouched, so the caller can ERROR without half a metric set.
    # Call it only where the numbers were actually measured, right
    # before the verdict's set_status.
    local -a mm=()
    local line name seen=' '
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [[ $line =~ ^[a-z][a-z0-9_]*$'\t'[0-9]+$ ]] || return 1
        name=${line%%$'\t'*}
        [[ $seen == *" $name "* ]] && return 1
        seen+="$name "
        mm+=("$line")
    done
    RECORD_METRICS=("${mm[@]}")
    return 0
}

record_step() { # <step> <verdict> <detail> - write the step's
    # machine-readable record through tools/record.py; the evidence
    # paths come from evidence_of (paths outside --out are skipped
    # there) and the tool lines from RECORD_TOOLS
    local step=$1 verdict=$2 detail=$3 p t m mn mv
    local -a args=()
    if [ "$RECORD_NO_EVIDENCE" = 1 ]; then
        RECORD_NO_EVIDENCE=0
    else
        evidence_of "$step"
        for p in "${EVIDENCE_PATHS[@]}"; do
            args+=(--evidence "$p")
        done
    fi
    for t in "${RECORD_TOOLS[@]}"; do
        # one payload per line: name, path and version stay data even
        # when a field looks like an option ('-', '--evidence')
        args+=("--tool-line=$t")
    done
    RECORD_TOOLS=()
    for m in "${RECORD_METRICS[@]}"; do
        mn=${m%%$'\t'*}
        mv=${m#*$'\t'}
        args+=(--metric "$mn" "$mv")
    done
    RECORD_METRICS=()
    python3 "$ENGINE_DIR/tools/record.py" step --out "$OUT" \
        --step "$step" --verdict "$verdict" --detail "$detail" \
        "${args[@]}"
}

step_rc() { # <step> -> 0/1/2; FINDINGS exits 1 like FAIL
    local v
    v=$(cut -f2 "$OUT/.status/$1" 2>/dev/null || echo ERROR)
    case $v in
        ERROR) return 2 ;;
        FAIL | FINDINGS) return 1 ;;
        *) return 0 ;;
    esac
}

verdict_rc() { # ERROR -> 2, FAIL or any FINDINGS -> 1; fails closed:
    # 2 unless status.txt exists and every step has a status record
    local s pat
    [ -s "$OUT/status.txt" ] || return 2
    for s in "${STATUS_STEPS[@]}"; do
        [ -f "$OUT/.status/$s" ] || return 2
    done
    # the first line may carry an exceptions bracket: only its first
    # word is the verdict
    case $(head -1 "$OUT/status.txt" | cut -d' ' -f1) in
        ERROR) return 2 ;;
        FAIL) return 1 ;;
    esac
    # shellcheck disable=SC2016
    pat='NR > 1 && $2 == "FINDINGS"'
    case " ${STATUS_STEPS[*]} " in
        *" accepted "*)
            # the accepted step judges the FINDINGS of the
            # findings-producing steps: in a run that has it their
            # rows do not raise the exit code (record.py's run
            # mirrors this step list)
            pat="$pat && \$1 !~ /^(build|cppcheck|tidy|fuzz)$/"
            ;;
    esac
    if awk "$pat { f = 1 } END { exit !f }" "$OUT/status.txt"; then
        return 1
    fi
    return 0
}

check_run_agrees() { # <run.json exit_code> - run.json is built from
    # the step records while the verdict comes from the status
    # records; the two must agree before --out can be sealed or
    # trusted, so a damaged file cannot ship. Returns the status
    # verdict's rc (0/1/2); on disagreement run.json is dropped and
    # 3 is returned.
    local json_rc=$1 status_rc=0
    verdict_rc || status_rc=$?
    if [ "$json_rc" != "$status_rc" ]; then
        rm -f "$OUT/run.json"
        return 3
    fi
    return "$status_rc"
}

seal_run() { # <run.json exit_code> - check_run_agrees, then write
    # the seal. Returns the status verdict's rc (0/1/2) with the seal
    # written on agreement; on disagreement nothing is sealed and 3
    # is returned; 4 when the seal itself cannot be written.
    local status_rc=0
    check_run_agrees "$1" || status_rc=$?
    if [ "$status_rc" = 3 ]; then
        return 3
    fi
    : > "$OUT/sealed" 2>/dev/null || return 4
    return "$status_rc"
}

tidy_bin() { # first clang-tidy candidate found on PATH
    local c
    for c in "${CLANG_TIDY_CANDIDATES[@]}"; do
        if command -v "$c" >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

cppcheck_supports() { # <option> -> 0 when the installed cppcheck
    # accepts the option. There is no capability query: probe by
    # running 'cppcheck <option>' with no files and reading the output -
    # 'unrecognized command line option' means unsupported, anything
    # else (e.g. 'no C or C++ source files found') means it parsed.
    # Both streams are merged: cppcheck 2.10 prints the error to stdout,
    # newer versions to stderr.
    local err
    err=$(cppcheck "$1" 2>&1) || true
    case $err in
        *unrecognized\ command\ line\ option*) return 1 ;;
    esac
    return 0
}

cppcheck_effective_args() { # fills CPPCHECK_RUN_ARGS with the
    # always-on args plus each optional one the installed cppcheck
    # accepts, and CPPCHECK_LEVEL_LINE with the decision for evidence;
    # the probe step and the cppcheck step share this so they agree
    CPPCHECK_RUN_ARGS=("${CPPCHECK_ARGS[@]}")
    CPPCHECK_LEVEL_LINE='check level: not supported by this cppcheck (default level used)'
    if cppcheck_supports --check-level=exhaustive; then
        CPPCHECK_RUN_ARGS+=("${CPPCHECK_OPT_ARGS[@]}")
        CPPCHECK_LEVEL_LINE='check level: exhaustive'
    fi
}

need_tools() { # <step> <tool>... - clang-tidy via tidy_bin; records
    # ERROR and returns 1 so the caller can stop its own step while a
    # multi-step run continues with the remaining steps
    local step=$1
    shift
    local missing='' t
    for t in "$@"; do
        if [ "$t" = clang-tidy ]; then
            tidy_bin >/dev/null 2>&1 || missing="$missing clang-tidy"
        else
            command -v "$t" >/dev/null 2>&1 || missing="$missing $t"
        fi
    done
    if [ -n "$missing" ]; then
        set_status "$step" ERROR "missing tools:${missing}"
        echo "missing tools:${missing}" >&2
        echo "see setup/install-tools.sh for installation options" >&2
        return 1
    fi
}

log_body() { # <log> - tool output only: drop the "$ cmd" head and
    # the "[exit N]" tail of a run() log, terminal colour removed
    sed '1d;$d' "$1" 2>/dev/null | strip_ansi
}

strip_ansi() { # stdin - remove terminal escape sequences (colours)
    # so patterns and summaries see plain text
    sed -e $'s/\033\[[0-9;?]*[A-Za-z]//g' \
        -e $'s/\033\][^\007\033]*\(\007\|\033\\\\\)//g'
}

esc_re() { # escape a string for use inside an ERE (sed -E, grep -E,
    # gcovr --filter); '/' stays unescaped on purpose
    printf '%s' "$1" | sed 's@[][\.*^$+?(){}|]@\\&@g'
}

status_rel() { # <path> - a status-detail-safe label for a path under
    # one of the run's locations: <out>/.., <work>/.., <tree>/..;
    # anything else is printed unchanged (it is not a location path)
    case $1 in
        "$OUT"/*) printf '<out>/%s\n' "${1#"$OUT"/}" ;;
        "$WORK"/*) printf '<work>/%s\n' "${1#"$WORK"/}" ;;
        "$TREE"/*) printf '<tree>/%s\n' "${1#"$TREE"/}" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

# The deterministic summaries a reference run is recorded with and
# compared on; every entry must name evidence a step owns
# (status.txt is engine-level, the one exception).
REFERENCE_FILES=(status.txt logs/probe-summary.txt
    logs/build-warnings.txt logs/cppcheck-summary.txt
    logs/tidy-summary.txt logs/test-summary.txt coverage/summary.txt
    logs/san-summary.txt logs/fuzz-summary.txt
    logs/symbols-summary.txt
    logs/scope-summary.txt logs/criteria-summary.txt
    logs/accepted-summary.txt)

evidence_of() { # <step> - fill EVIDENCE_PATHS with the evidence paths
    # the step owns; the step's own fresh_evidence call and build's
    # invalidation of test both read this list so they cannot drift.
    # An array, not lines: a path is data, never split on whitespace
    EVIDENCE_PATHS=()
    case $1 in
        versions) EVIDENCE_PATHS=("$OUT/logs/versions.txt") ;;
        probe) EVIDENCE_PATHS=("$WORK/probe" "$OUT/logs/probe" \
            "$OUT/logs/probe-summary.txt") ;;
        build) EVIDENCE_PATHS=("$OUT/logs/build-release-configure.log" \
            "$OUT/logs/build-release.log" \
            "$OUT/logs/build-warnings.txt" \
            "$OUT/findings/build.jsonl") ;;
        cppcheck) EVIDENCE_PATHS=("$OUT/logs/cppcheck.log" \
            "$OUT/logs/cppcheck-summary.txt" "$OUT/sast/cppcheck.xml" \
            "$OUT/sast/cppcheck-checkers.txt" \
            "$OUT/sast/cppcheck-files.txt" \
            "$OUT/findings/cppcheck.jsonl") ;;
        tidy) EVIDENCE_PATHS=("$OUT/logs/tidy-project.log" \
            "$OUT/logs/tidy-audit.log" "$OUT/logs/tidy-summary.txt" \
            "$OUT/sast/tidy-files.txt" "$OUT/findings/tidy.jsonl") ;;
        test) EVIDENCE_PATHS=("$OUT/logs/test.log" \
            "$OUT/logs/test-summary.txt" "$OUT/tests/unit.xml") ;;
        cov) EVIDENCE_PATHS=("$OUT/logs/cov-configure.log" \
            "$OUT/logs/cov-build.log" "$OUT/logs/cov-test.log" \
            "$OUT/logs/cov-gcovr.log" "$OUT/coverage") ;;
        san) EVIDENCE_PATHS=("$OUT/logs/san-configure.log" \
            "$OUT/logs/san-build.log" "$OUT/logs/san-test.log" \
            "$OUT/logs/san-summary.txt" "$OUT/tests/san.xml") ;;
        fuzz) EVIDENCE_PATHS=("$OUT/logs/fuzz-configure.log" \
            "$OUT/logs/fuzz-build.log" "$OUT/logs/fuzz-summary.txt" \
            "$OUT/findings/fuzz.jsonl")
            local t
            for t in "${FUZZ_TARGETS[@]}"; do
                EVIDENCE_PATHS+=("$OUT/logs/fuzz-replay-$t.log")
            done ;;
        symbols) EVIDENCE_PATHS=("$OUT/logs/symbols" \
            "$OUT/logs/symbols-summary.txt") ;;
        scope) EVIDENCE_PATHS=("$OUT/logs/scope-ctest.log" \
            "$OUT/logs/scope-summary.txt" "$OUT/scope") ;;
        criteria) EVIDENCE_PATHS=("$OUT/logs/criteria-summary.txt") ;;
        accepted) EVIDENCE_PATHS=("$OUT/logs/accepted-summary.txt") ;;
        provenance) EVIDENCE_PATHS=("$OUT/provenance.txt") ;;
        # the rows of a non-step command: driven by the command, not
        # by the row name - an ingest check may be named fuzz-x or
        # selfcheck and must still land under $OUT/ingest/
        *) if [ "${RUN_COMMAND:-}" = campaign ]; then
               case $1 in
                   selfcheck) EVIDENCE_PATHS=(
                       "$WORK/campaign/selfcheck"
                       "$OUT/logs/selfcheck-build.log"
                       "$OUT/logs/selfcheck-afl.log") ;;
                   fuzz-*) EVIDENCE_PATHS=(
                       "$OUT/campaign/${1#fuzz-}") ;;
                   *) EVIDENCE_PATHS=("$OUT/ingest/$1") ;;
               esac
           else
               # an ingest check owns its copied report and summary
               # under $OUT/ingest/<check>/
               EVIDENCE_PATHS=("$OUT/ingest/$1")
           fi ;;
    esac
}

# <dir> must be absent or a real directory, never a symlink: deleting
# children or writing into it through a symlink would escape --out -
# record.py's check_records_dir rule for records/, applied to
# findings/
out_subdir_real() { # <dir>
    [ ! -L "$1" ] || return 1
    [ ! -e "$1" ] || [ -d "$1" ]
}

fresh_evidence() { # <step> - remove every path evidence_of lists for
    # the step before it starts, so a rerun never reads a previous
    # invocation's files; a path that cannot be removed means stale
    # evidence would survive, so the step ERRORs instead of running
    local step=$1 p fdir=
    evidence_of "$step"
    for p in "${EVIDENCE_PATHS[@]}"; do
        case $p in
            "$OUT/findings/"*) fdir=$OUT/findings; break ;;
        esac
    done
    if [ -n "$fdir" ] && ! out_subdir_real "$fdir"; then
        RECORD_NO_EVIDENCE=1
        set_status "$step" ERROR \
            "cannot clear stale evidence: $(status_rel "$fdir")"
        return 1
    fi
    for p in "${EVIDENCE_PATHS[@]}"; do
        if ! rm -rf "$p" 2>/dev/null; then
            # the ERROR record must not hash the leftovers: the step
            # never ran, so its evidence is unknown, not stale-but-real
            RECORD_NO_EVIDENCE=1
            set_status "$step" ERROR \
                "cannot clear stale evidence: $(status_rel "$p")"
            return 1
        fi
    done
}

work_subdir() { # <relative> - print <work>/<relative> resolved
    # physically, but only when it stays inside the physical --work;
    # returns 1 for a path that would escape (e.g. through a symlink)
    # so a step can refuse instead of wiping somewhere else
    local base p
    base=${WORK_REAL:-$(realpath -m "$WORK")}
    WORK_REAL=$base
    p=$(realpath -m "$WORK/$1") || return 1
    case $p in
        "$base"/*) printf '%s\n' "$p" ;;
        *) return 1 ;;
    esac
}

work_plain() { # <relative> - like work_subdir, and additionally
    # refuses when the resolved path differs from the lexical path
    # under the physical --work: a symlink on the way (even to a
    # sibling inside --work) would redirect a wipe or a recreate into
    # a directory the run does not own
    local rel=$1 base p
    base=$(realpath -m "$WORK") || return 1
    base=${base%/}
    p=$(work_subdir "$rel") || return 1
    [ "$p" = "$base/$rel" ] || return 1
    printf '%s\n' "$p"
}

cmake_build() { # <kind> <configure-log> <build-log> <build-type>
    # [extra cmake args...] - configure and build the tree itself
    cmake_build_src "$TREE" "$@"
}

cmake_build_src() { # <src> <kind> <configure-log> <build-log>
    # <build-type> [extra cmake args...] - like cmake_build but the
    # source dir is <src> instead of $TREE; the fuzz overlay build uses
    # it with the generated overlay dir. Wipe <work>/build/<kind>,
    # configure (-DCMAKE_BUILD_TYPE plus the extras, then the project's
    # cmake_args) and build it; the logs are <out>/logs/<configure-log>
    # and <out>/logs/<build-log>. On success the directory is stamped
    # with this run's id and inputs so a later step can prove the build
    # belongs to this run. Returns 1 when either stage failed;
    # CMAKE_BUILD_BAD names the stages.
    local src=$1 kind=$2 cfglog=$3 buildlog=$4 btype=$5 bd bad=''
    shift 5
    bd=$(work_plain "build/$kind") || {
        CMAKE_BUILD_BAD="work path is not a plain directory under --work"
        return 1
    }
    rm -rf "$bd"
    mkdir -p "$bd" "$OUT/logs"
    run "$OUT/logs/$cfglog" cmake -S "$src" -B "$bd" \
        -DCMAKE_BUILD_TYPE="$btype" "$@" "${CMAKE_ARGS[@]}"
    run "$OUT/logs/$buildlog" cmake --build "$bd" --parallel "$JOBS"
    [ "$(tail -1 "$OUT/logs/$cfglog")" = '[exit 0]' ] \
        || bad="$bad configure"
    [ "$(tail -1 "$OUT/logs/$buildlog")" = '[exit 0]' ] \
        || bad="$bad build"
    CMAKE_BUILD_BAD=${bad# }
    [ -z "$CMAKE_BUILD_BAD" ] || return 1
    {
        printf '%s\n' "$RUN_ID"
        cat "$OUT/inputs"
    } > "$bd/.sw-audit-run" || return 1
}

san_report_entries() { # [--cols] <log>... - the de-duplicated
    # sanitizer reports of the given run logs, one "  kind" (+ optional
    # "    loc") block each; locations are made relative to the tree or
    # work dir and addresses normalised, so the entries have no
    # absolute paths or addresses. --cols keeps the location's column
    # (path:line:col) for consumers that need it; the default strips
    # it, as the summaries always did. Shared by san_summary, the
    # sanitizer_reports metric and the fuzz step.
    local cols=0
    [ "${1:-}" = --cols ] && { cols=1; shift; }
    [ "$#" -gt 0 ] || return 0
    local tsed rsed
    tsed=$(esc_re "$TREE")
    rsed=$(esc_re "$WORK")
    awk -v tree="$TREE/" -v root="$WORK/" -v cols="$cols" '
            function choose_loc(  i) {
                bestloc = ""
                for (i = 1; i <= nlocs; i++) {
                    if (index(locs[i], tree) == 1 || index(locs[i], root) == 1) {
                        bestloc = locs[i]
                        return
                    }
                }
                if (nlocs > 0) bestloc = locs[1]
            }
            function flush() {
                if (kind == "") return
                choose_loc()
                key = kind "\x1f" bestloc
                if (!(key in seen)) {
                    seen[key] = 1
                    print "  " kind
                    if (bestloc != "") print "    " bestloc
                }
                kind = ""; bestloc = ""; nlocs = 0; delete locs
            }
            /^SUMMARY:/ { next }
            # a LeakSanitizer report holds several leak blocks
            # ("Direct leak of", "Indirect leak of"), each with its own
            # allocation stack: every block is an entry of its own,
            # lkind keeps the kind of the report across the blank
            # lines that flush the previous block
            lkind != "" && $0 ~ /^(Direct|Indirect) leak of/ {
                if (blk) flush()
                kind = lkind; blk = 1
                next
            }
            /Sanitizer:|runtime error:/ {
                flush()
                line = $0
                sub(/^==[0-9]+==[ ]*/, "", line)
                sub(/^[A-Za-z]*ERROR: /, "", line)
                if (line ~ /runtime error:/) {
                    p = index(line, "runtime error:")
                    pre = substr(line, 1, p - 1)
                    sub(/: $/, "", pre)
                    loc = pre
                    if (cols == 0 && loc ~ /:[0-9]+:[0-9]+$/) \
                        sub(/:[0-9]+$/, "", loc)
                    nlocs = 1; locs[1] = loc
                    kind = "runtime error:" substr(line, p + 14)
                    gsub(/0x[0-9a-fA-F]+/, "0xADDR", kind)
                } else {
                    kind = line
                    sub(/ on address.*$/, "", kind)
                    sub(/ at pc.*$/, "", kind)
                    sub(/ bp .*$/, "", kind)
                    sub(/ sp .*$/, "", kind)
                    sub(/[[:space:]]+$/, "", kind)
                }
                blk = 0
                lkind = (kind ~ /^LeakSanitizer/) ? kind : ""
                next
            }
            kind != "" && $0 ~ /^[ \t]*#[0-9]+[ \t]+0x[0-9a-fA-F]+[ \t]+in[ \t]/ {
                # tree/work paths may contain spaces: take the location
                # from the literal prefix to the :line[:col] at end of
                # line; fall back to the last token for other paths
                start = 0
                t = index($0, tree)
                r = index($0, root)
                if (t > 0 && (start == 0 || t < start)) start = t
                if (r > 0 && (start == 0 || r < start)) start = r
                loc = ""
                if (start > 0) {
                    cand = substr($0, start)
                    sub(/[ \t]+$/, "", cand)
                    if (cand ~ /:[0-9]+(:[0-9]+)?$/) loc = cand
                }
                if (loc == "" \
                    && match($0, /[^ \t]+:[0-9]+(:[0-9]+)?[ \t]*$/)) {
                    loc = substr($0, RSTART, RLENGTH)
                    sub(/[ \t]+$/, "", loc)
                }
                if (loc != "") {
                    if (cols == 0 && loc ~ /:[0-9]+:[0-9]+$/) \
                        sub(/:[0-9]+$/, "", loc)
                    if (nlocs < 16) { nlocs++; locs[nlocs] = loc }
                }
                next
            }
            kind != "" && nlocs > 0 { flush() }
            END { flush() }
        ' < <(cat -- "$@" 2>/dev/null | strip_ansi) 2>/dev/null \
            | sed -E "s|$tsed/||g; s|$rsed/||g"
}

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

# fuzz_log_rows <target> <replay-log> - fill FUZZ_LOG_PROWS (the
# sanitizer findings rows), FUZZ_LOG_OROWS (the unlocated outcome
# rows) and FUZZ_LOG_ENTRIES (the count of sanitizer report entries)
# of one replay log; the fuzz step and the campaign command share
# this one implementation
fuzz_log_rows() {
    local entries
    entries=$(san_report_entries --cols "$2")
    FUZZ_LOG_ENTRIES=$(printf '%s\n' "$entries" \
        | grep -c '^  [^[:space:]]' || true)
    FUZZ_LOG_PROWS=$(printf '%s\n' "$entries" \
        | python3 "$ENGINE_DIR/tools/fuzz_findings.py" \
            --tree "$TREE" --target "$1")
    FUZZ_LOG_OROWS=$(fuzz_outcome_rows "$1" "$2")
}

build_stamp_ok() { # <kind> -> 0 when <work>/build/<kind>/.sw-audit-run
    # holds this run's id followed by exactly this run's inputs
    local f=$WORK/build/$1/.sw-audit-run
    [ -f "$f" ] || return 1
    [ "$(head -1 "$f")" = "$RUN_ID" ] || return 1
    tail -n +2 "$f" | cmp -s - "$OUT/inputs"
}

require_release_build() { # <step> -> 0 when <work>/build/release was
    # built by this run; records the step's ERROR otherwise. Shared by
    # every consumer of the release build (RELEASE_CONSUMERS).
    build_stamp_ok release && return 0
    set_status "$1" ERROR \
        'release build belongs to another run: run build first'
    return 1
}

junit_totals() { # <xml> - sets JUNIT_TESTS/JUNIT_FAILURES/JUNIT_ERRORS/
    # JUNIT_SKIPPED from junit_summary.py --totals; returns 1 on a
    # missing or malformed report, never defaulting to zero
    local out n
    local -a fields
    out=$(python3 "$ENGINE_DIR/tools/junit_summary.py" --totals "$1" \
        2>/dev/null) || return 1
    read -ra fields <<< "$out"
    [ "${#fields[@]}" -eq 4 ] || return 1
    for n in "${fields[@]}"; do
        case $n in '' | *[!0-9]*) return 1 ;; esac
    done
    JUNIT_TESTS=${fields[0]} JUNIT_FAILURES=${fields[1]}
    JUNIT_ERRORS=${fields[2]} JUNIT_SKIPPED=${fields[3]}
}

ensure_run_id() { # create $OUT/run-id when absent; set RUN_ID
    RUN_ID=$(cat "$OUT/run-id" 2>/dev/null || true)
    if [ -z "$RUN_ID" ]; then
        RUN_ID="${PROJECT_NAME//\//.}-$(date -u '+%Y%m%dT%H%M%SZ')"
        printf '%s\n' "$RUN_ID" > "$OUT/run-id"
    fi
}

bound_digest() { # <inputs-file> <tree|vav> -> stored digest or nothing
    sed -n "s/^$2 sha256 //p" "$1" 2>/dev/null | head -1
}

bind_inputs() { # an --out is bound to the tree+vav digests it was
    # created for: <out>/inputs is written once and a later command on
    # the same --out with different inputs is refused. Digests are taken
    # here, at the start of the run. Nothing is written to --out before
    # the inputs are known to be digestible and to match: a binding is
    # created only in an empty --out, without overwriting (two commands
    # racing for one empty --out cannot both bind it).
    local td tv tf='' inf=$OUT/inputs
    td=$(dir_digest "$TREE") || die "cannot digest tree"
    tv=$(dir_digest "$VAV") || die "cannot digest vav"
    # ingest runs bind the foreign report folder as a third input
    if [ -n "$FROM" ]; then
        tf=$(dir_digest "$FROM") || die "cannot digest from"
    fi
    if [ ! -f "$inf" ]; then
        if [ -n "$(find "$OUT" -mindepth 1 -print -quit 2>/dev/null)" ]; then
            die "--out has evidence but no inputs binding; use a new --out"
        fi
        (
            set -o noclobber
            {
                printf 'tree sha256 %s\nvav sha256 %s\n' "$td" "$tv"
                [ -z "$tf" ] || printf 'from sha256 %s\n' "$tf"
                # a non-step command marks its --out so no other
                # command may add to it later
                [ -z "${BIND_COMMAND:-}" ] \
                    || printf 'command %s\n' "$BIND_COMMAND"
            } > "$inf"
        ) 2>/dev/null || [ -f "$inf" ] || die "cannot write $inf"
    fi
    if [ "$(bound_digest "$inf" tree)" != "$td" ] \
        || [ "$(bound_digest "$inf" vav)" != "$tv" ] \
        || { [ -n "$tf" ] \
            && [ "$(bound_digest "$inf" from)" != "$tf" ]; }; then
        die "--out belongs to a run on different inputs (tree/vav digest differs); use a new --out"
    fi
    ensure_run_id
}

run_in() { # <dir> <log> <cmd...> - run the command in <dir> with core
    # dumps off, logged with the run() convention; for built probe/test
    # binaries that must never run in the caller's directory. The
    # subshell's stderr goes to /dev/null: a command that dies by
    # signal (the sanitizer probes abort by design) makes bash print a
    # "Aborted (core dumped)" notice on it, while the command's own
    # stderr already lands in the log through run's "$@" 2>&1.
    local dir=$1 log=$2
    shift 2
    (cd "$dir" 2>/dev/null && ulimit -c 0 && run "$log" "$@") 2>/dev/null
}

git_ro() { # read-only git: no optional locks, no fsmonitor hook, no
    # untracked cache - provenance must never mutate the checkout
    GIT_OPTIONAL_LOCKS=0 git \
        -c core.fsmonitor=false -c core.untrackedCache=false "$@"
}

git_id() { # <dir> -> "git <sha>[ +modified]", rc 1 when not a checkout
    local d=$1 sha st
    # The directory must contain files tracked by the enclosing checkout;
    # merely sitting inside one (e.g. an unpacked archive in an ignored
    # folder) does not make it a checkout of its own.
    [ -n "$(git_ro -C "$d" ls-files -- . 2>/dev/null | head -1)" ] \
        || return 1
    sha=$(git_ro -C "$d" rev-parse --verify -q HEAD 2>/dev/null) || return 1
    st=$(git_ro -C "$d" status --porcelain -- . 2>/dev/null | head -1)
    if [ -n "$st" ]; then
        printf 'git %s +modified\n' "$sha"
    else
        printf 'git %s\n' "$sha"
    fi
}

engine_id() { # engine: git commit when a checkout, else VERSION content
    local id
    if id=$(git_id "$ENGINE_DIR"); then
        printf '%s\n' "$id"
    else
        cat "$ENGINE_DIR/VERSION" 2>/dev/null || echo 'unknown'
    fi
}

dir_digest() { # <dir> -> sha256 over LC_ALL=C-sorted entry lines
    # ("<hex>  <relpath>" per file, "link  <relpath> -> <target>" per
    # symlink; an absolute target equal to or inside the digested dir is
    # recorded relative to "<root>" so the digest does not depend on
    # where the checkout lives); non-zero with no output on any
    # traversal/hash error
    local d=$1 entries f rel hex target lines root
    (
        cd "$d" 2>/dev/null || exit 1
        root=$(pwd -P)
        entries=$(find . -name .git -prune -o \
            \( -type f -o -type l \) -print) || exit 1
        lines=''
        while IFS= read -r f; do
            [ -n "$f" ] || continue
            rel=${f#./}
            if [ -L "$f" ]; then
                target=$(readlink "$f") || exit 1
                case $target in
                    "$root") target='<root>' ;;
                    */../* | */..) ;; # may leave the directory: literal
                    "$root"/*) target="<root>/${target#"$root"/}" ;;
                esac
                lines+="link  $rel -> $target"$'\n'
            else
                hex=$("${SHA[@]}" "$f" | cut -d' ' -f1)
                [ -n "$hex" ] || exit 1
                lines+="$hex  $rel"$'\n'
            fi
        done <<< "$entries"
        printf '%s' "$lines" | LC_ALL=C sort | "${SHA[@]}" | cut -d' ' -f1
    )
}
