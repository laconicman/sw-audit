# shellcheck shell=bash disable=SC2034,SC2154
# step_accepted - accepted findings: the verifier's accepted.toml
# judged against the findings lists of build, cppcheck and tidy.
#
# ГОСТ Р МЭК 60880-2010, 8.1 «Процедура верификации программного обеспечения», п. 8.1.7
# (paraphrase: the verification group must have the necessary grounds
# for formulating its conclusions - each accepted finding carries its
# reason)
#
# Evidence: <out>/logs/accepted-summary.txt

step_accepted() {
    fresh_evidence accepted || return
    need_tools accepted python3 || return
    local out vline verdict detail
    local -a lines=()
    local i mn mv
    RECORD_METRICS=()
    STATUS_EXCEPTIONS=0
    if ! out=$(python3 "$ENGINE_DIR/tools/accepted.py" \
            --out "$OUT" --accepted "$ADESC"); then
        set_status accepted ERROR "cannot evaluate accepted findings"
        return
    fi
    # stdout contract: "<VERDICT>\t<detail>" then "<metric>\t<int>"
    # lines; anything else is a broken tool, not a verdict
    mapfile -t lines <<< "$out"
    vline=${lines[0]:-}
    case $vline in
        *$'\t'*) ;;
        *) set_status accepted ERROR "cannot evaluate accepted findings"
            return ;;
    esac
    verdict=${vline%%$'\t'*}
    detail=${vline#*$'\t'}
    case $verdict in
        OK | FINDINGS | ERROR) ;;
        *) set_status accepted ERROR "cannot evaluate accepted findings"
            return ;;
    esac
    # metrics only on a measured verdict: an ERROR "cannot evaluate"
    # records none
    if [ "$verdict" = OK ] || [ "$verdict" = FINDINGS ]; then
        if ! record_metrics < <(printf '%s\n' "${lines[@]:1}"); then
            set_status accepted ERROR "cannot evaluate accepted findings"
            return
        fi
        # the matched-accepted count is this step's exceptions figure
        # for the status.txt bracket
        for ((i = 1; i < ${#lines[@]}; i++)); do
            mn=${lines[i]%%$'\t'*}
            mv=${lines[i]#*$'\t'}
            [ "$mn" = accepted ] && STATUS_EXCEPTIONS=$mv
        done
    fi
    set_status accepted "$verdict" "$detail"
}
