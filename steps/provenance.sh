# shellcheck shell=bash disable=SC2154
# step_provenance - records what was verified and with which engine.
#
# ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», п. 5.6.4, 5.6.5
# (paraphrase: every created version of a software product has a unique identification, and the versions of all documentation related to it can be identified)
#
# Evidence: <out>/provenance.txt, <out>/run-id, <out>/inputs,
# <out>/status.txt

step_provenance() {
    fresh_evidence provenance || return
    local td tv pf=$OUT/provenance.txt inf=$OUT/inputs
    local ot ov of='' fd='' note='' which=''
    td=$(dir_digest "$TREE") || {
        set_status provenance ERROR 'cannot digest tree'
        return
    }
    tv=$(dir_digest "$VAV") || {
        set_status provenance ERROR 'cannot digest vav'
        return
    }
    ot=$(bound_digest "$inf" tree)
    ov=$(bound_digest "$inf" vav)
    if [ "$td" != "$ot" ]; then
        note="tree changed during the run: now sha256 $td"$'\n'
        which=tree
    fi
    if [ "$tv" != "$ov" ]; then
        note="${note}vav changed during the run: now sha256 $tv"$'\n'
        which="${which:+$which }vav"
    fi
    # ingest runs bind the foreign report folder as a third input and
    # get the same drift check; other runs keep the file's shape
    if [ -n "$FROM" ]; then
        fd=$(dir_digest "$FROM") || {
            set_status provenance ERROR 'cannot digest from'
            return
        }
        of=$(bound_digest "$inf" from)
        if [ "$fd" != "$of" ]; then
            note="${note}from changed during the run: now sha256 $fd"$'\n'
            which="${which:+$which }from"
        fi
    fi
    {
        printf 'run id %s\n' "$RUN_ID"
        printf 'engine %s\n' "$(engine_id)"
        printf 'tree %s\n' \
            "$(git_id "$TREE" || echo 'not a git checkout')"
        printf 'tree sha256 %s\n' "$ot"
        printf 'vav %s\n' \
            "$(git_id "$VAV" || echo 'not a git checkout')"
        printf 'vav sha256 %s\n' "$ov"
        [ -z "$of" ] || printf 'from sha256 %s\n' "$of"
        [ -z "$note" ] || printf '%s' "$note"
    } > "$pf" || {
        set_status provenance ERROR "cannot write $(status_rel "$pf")"
        return
    }
    if [ -n "$which" ]; then
        set_status provenance ERROR "$which changed during the run"
    else
        set_status provenance OK
    fi
}
