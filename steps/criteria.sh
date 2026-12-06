# shellcheck shell=bash disable=SC2034,SC2154
# step_criteria - acceptance criteria: the verifier policy's
# [criteria.coverage] thresholds judged against the totals of the cov
# step's coverage report.
#
# ГОСТ Р МЭК 60880-2010, 8.2.1 «План верификации», п. 8.2.1.6
# (paraphrase: the tests must give an extensive check of the
# software; among the criteria the plan includes, test coverage
# criteria are the most important)
#
# Evidence: <out>/logs/criteria-summary.txt

step_criteria() {
    fresh_evidence criteria || return
    need_tools criteria python3 || return
    local out vline verdict detail
    local -a lines=()
    RECORD_METRICS=()
    if ! out=$(python3 "$ENGINE_DIR/tools/criteria.py" \
            --out "$OUT" --policy "$VDESC"); then
        set_status criteria ERROR "cannot check criteria"
        return
    fi
    # stdout contract: "<VERDICT>\t<detail>" then "<metric>\t<int>"
    # lines; anything else is a broken tool, not a verdict
    mapfile -t lines <<< "$out"
    vline=${lines[0]:-}
    case $vline in
        *$'\t'*) ;;
        *) set_status criteria ERROR "cannot check criteria"
            return ;;
    esac
    verdict=${vline%%$'\t'*}
    detail=${vline#*$'\t'}
    case $verdict in
        OK | FAIL | ERROR) ;;
        *) set_status criteria ERROR "cannot check criteria"
            return ;;
    esac
    # metrics only on a measured verdict: an ERROR "cannot evaluate"
    # records none
    if [ "$verdict" = OK ] || [ "$verdict" = FAIL ]; then
        if ! record_metrics < <(printf '%s\n' "${lines[@]:1}"); then
            set_status criteria ERROR "cannot check criteria"
            return
        fi
    fi
    set_status criteria "$verdict" "$detail"
}
