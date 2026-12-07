# shellcheck shell=bash disable=SC2034,SC2154
# step_ingest - the 'ingest' command's checks, kept in lib/ rather
# than steps/ because ingest is a command, not one of the canonical
# steps: project.toml's [[ingest]] entries name foreign reports under
# --from; each entry is one check of this invocation's STATUS_STEPS,
# judged by tools/ingest.py, with provenance last like every other
# run.
#
# --from is never written. Each report is copied under
# <out>/ingest/<check>/ first so the evidence package is
# self-contained, then the copy - never the foreign original - is
# parsed. logs/ingest-config.txt records what was asked for.

ingest_one() { # <check> <format> <report> [<tools> [<same_as>]]
    local check=$1 format=$2 report=$3 tools=${4:-} same_as=${5:-}
    local src real dst copied out vline verdict detail frc
    local tsrc treal tdst tout tl
    local cmpout cmpres cmptext summ
    local -a lines=() fargs=()
    RECORD_METRICS=()
    RECORD_TOOLS=()
    src=$FROM/$report
    if [ ! -f "$src" ]; then
        set_status "$check" ERROR "report missing: $report"
        return
    fi
    # the report's physical path must stay inside the physical --from:
    # a symlink pointing outside is refused, one staying inside is
    # followed and its target copied
    real=$(realpath -m -- "$src" 2>/dev/null) || real=
    if [ -z "$real" ] || ! path_inside "$real" "$FROM"; then
        set_status "$check" ERROR "report leaves --from: $report"
        return
    fi
    # copy the resolved path that was validated, not $src again:
    # a symlink swapped in between cannot redirect the copy
    dst=$OUT/ingest/$check
    # the copy lives under report/ so a foreign file literally named
    # summary.txt cannot collide with the generated summary.txt
    copied=$dst/report/${report##*/}
    if ! mkdir -p "$dst/report" 2>/dev/null \
        || ! cp -- "$real" "$copied" 2>/dev/null; then
        set_status "$check" ERROR "cannot copy report: $report"
        return
    fi
    # a declared tool identity is the producer's own statement of
    # which tools made the report: copied like the report and parsed
    # by tools/ingest.py tools-tsv, its name/path/version lines feed
    # the record's tools through RECORD_TOOLS. A declaration that
    # cannot be read is a broken check, not a finding - the report is
    # not judged.
    if [ -n "$tools" ]; then
        tsrc=$FROM/$tools
        if [ ! -f "$tsrc" ]; then
            set_status "$check" ERROR "tool identity missing: $tools"
            return
        fi
        # same containment rule as the report: the physical path must
        # stay inside the physical --from
        treal=$(realpath -m -- "$tsrc" 2>/dev/null) || treal=
        if [ -z "$treal" ] || ! path_inside "$treal" "$FROM"; then
            set_status "$check" ERROR \
                "tool identity leaves --from: $tools"
            return
        fi
        tdst=$dst/tools/${tools##*/}
        if ! mkdir -p "$dst/tools" 2>/dev/null \
            || ! cp -- "$treal" "$tdst" 2>/dev/null; then
            set_status "$check" ERROR \
                "cannot copy tool identity: $tools"
            return
        fi
        if ! tout=$(python3 "$ENGINE_DIR/tools/ingest.py" tools-tsv \
                "$tdst"); then
            set_status "$check" ERROR \
                "cannot read tool identity: $tools"
            return
        fi
        while IFS= read -r tl; do
            [ -n "$tl" ] && RECORD_TOOLS+=("$tl")
        done <<< "$tout"
    fi
    # a diagnostics-text check also writes its findings list under
    # its own evidence dir; exit 3 from ingest.py means that write
    # failed, which is its own ERROR, not an unreadable report
    if [ "$format" = diagnostics-text ]; then
        fargs=(--tree "$TREE" --tool "$check" \
               --findings "$dst/findings.jsonl")
    fi
    out=$(python3 "$ENGINE_DIR/tools/ingest.py" "$format" \
            "$copied" --summary "$dst/summary.txt" "${fargs[@]}")
    frc=$?
    if [ "$frc" -ne 0 ]; then
        if [ "$frc" -eq 3 ]; then
            set_status "$check" ERROR 'cannot write findings list'
        else
            set_status "$check" ERROR "cannot read report: $report"
        fi
        return
    fi
    # stdout contract: "<VERDICT>\t<detail>" then "<metric>\t<int>"
    # lines; anything else is a broken tool, not a verdict
    mapfile -t lines <<< "$out"
    vline=${lines[0]:-}
    case $vline in
        *$'\t'*) ;;
        *) set_status "$check" ERROR "cannot read report: $report"
            return ;;
    esac
    verdict=${vline%%$'\t'*}
    detail=${vline#*$'\t'}
    case $verdict in
        OK | FINDINGS | FAIL | ERROR) ;;
        *) set_status "$check" ERROR "cannot read report: $report"
            return ;;
    esac
    if ! record_metrics < <(printf '%s\n' "${lines[@]:1}"); then
        set_status "$check" ERROR "cannot read report: $report"
        return
    fi
    # a declared same_as states that this check and an earlier
    # coverage check publish the same measurement:
    # ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.7
    # (paraphrase: the verification plan must define the objective
    # evidence needed to confirm the extent of testing - two
    # published numbers for one measurement that disagree are not
    # objective evidence of either, so the engine reports the
    # disagreement and does not pick one). Only an OK verdict is
    # compared - an ERROR check has no measurement to stand behind.
    # The metrics stay on the record either way: they were measured.
    if [ "$verdict" = OK ] && [ -n "$same_as" ]; then
        if ! cmpout=$(printf '%s\n' "${RECORD_METRICS[@]}" \
                | python3 "$ENGINE_DIR/tools/ingest.py" \
                    compare-coverage "$OUT/records/$same_as.json"); then
            verdict=ERROR
            detail="cannot compare with $same_as"
            summ=no
        else
            cmpres=${cmpout%%$'\n'*}
            cmpres=${cmpres#RESULT$'\t'}
            # TEXT is the last line and only exists for differs
            cmptext=${cmpout##*$'\n'}
            cmptext=${cmptext#TEXT$'\t'}
            case $cmpres in
                same)
                    detail="$detail; same as $same_as"
                    summ=yes ;;
                differs)
                    verdict=ERROR
                    detail="disagrees with $same_as: $cmptext"
                    summ="no - $cmptext" ;;
                nothing)
                    verdict=ERROR
                    detail="nothing to compare with $same_as"
                    summ=no ;;
                *)
                    verdict=ERROR
                    detail="cannot compare with $same_as"
                    summ=no ;;
            esac
        fi
        printf 'same as %s: %s\n' "$same_as" "$summ" \
            >> "$dst/summary.txt"
    fi
    set_status "$check" "$verdict" "$detail"
}

step_ingest() {
    local i
    mkdir -p "$OUT/logs" 2>/dev/null \
        || die "cannot create $OUT/logs"
    # what was asked for is part of the evidence; it belongs to no
    # step record
    python3 "$ENGINE_DIR/tools/project_config.py" "$PDESC" --show \
        > "$OUT/logs/ingest-config.txt" \
        || die "cannot write logs/ingest-config.txt"
    for i in "${!INGEST_CHECKS[@]}"; do
        ingest_one "${INGEST_CHECKS[$i]}" "${INGEST_FORMATS[$i]}" \
            "${INGEST_REPORTS[$i]}" "${INGEST_TOOLS[$i]}" \
            "${INGEST_SAME_AS[$i]}"
    done
    step_provenance
}
