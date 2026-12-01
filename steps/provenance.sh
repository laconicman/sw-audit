# shellcheck shell=bash disable=SC2154
# step_provenance - records what was verified and with which engine.
#
# ГОСТ Р МЭК 60880-2010, 5.6 «Управление конфигурацией», п. 5.6.4, 5.6.5
# (paraphrase: every created version of a software product has a unique identification, and the versions of all documentation related to it can be identified)
#
# Evidence: <out>/provenance.txt, <out>/run-id, <out>/status.txt

step_provenance() {
    local td tv pf=$OUT/provenance.txt
    td=$(dir_digest "$TREE") || {
        set_status provenance ERROR 'cannot digest tree'
        return
    }
    tv=$(dir_digest "$VAV") || {
        set_status provenance ERROR 'cannot digest vav'
        return
    }
    {
        printf 'run id %s\n' "$RUN_ID"
        printf 'engine %s\n' "$(engine_id)"
        printf 'tree %s\n' \
            "$(git_id "$TREE" || echo 'not a git checkout')"
        printf 'tree sha256 %s\n' "$td"
        printf 'vav %s\n' \
            "$(git_id "$VAV" || echo 'not a git checkout')"
        printf 'vav sha256 %s\n' "$tv"
    } > "$pf" || {
        set_status provenance ERROR "cannot write $pf"
        return
    }
    set_status provenance OK
}
