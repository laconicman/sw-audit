# shellcheck shell=bash disable=SC2154
# step_tidy - clang-tidy over the tree's C/C++ translation units: a
# project run with the tree's own .clang-tidy (when it has one) and an
# audit run over the analyse dirs with the engine's check set.
#
# ГОСТ Р МЭК 60880-2010, 8.2.3.1.1 «Верификация кода», п. 8.2.3.1.1.1
# (paraphrase: code verification includes source-code analysis, which may be carried out with automated tools)
#
# Evidence: <out>/logs/tidy-project.log, <out>/logs/tidy-audit.log,
# <out>/logs/tidy-summary.txt, <out>/sast/tidy-files.txt,
# <out>/findings/tidy.jsonl

step_tidy() {
    fresh_evidence tidy || return
    # accepted reads this step's findings list: its verdict is stale
    # the moment the evidence is replaced
    invalidate_steps accepted
    need_tools tidy clang-tidy python3 || return
    require_release_build tidy || return
    local cc=$WORK/build/release/compile_commands.json
    [ -f "$cc" ] || {
        set_status tidy ERROR 'no compile_commands.json: run build first'
        return
    }
    local tb proj_list audit_list rel
    tb=$(tidy_bin)
    # The translation-unit lists come from compile_commands.json - one
    # definition of "C/C++ translation unit of the tree"
    # (tools/compile_tus.py), not from find.
    proj_list=$(python3 "$ENGINE_DIR/tools/compile_tus.py" \
        "$cc" "$TREE" 2>&1) || {
        set_status tidy ERROR \
            "cannot list translation units: $proj_list"
        return
    }
    audit_list=$(python3 "$ENGINE_DIR/tools/compile_tus.py" \
        "$cc" "$TREE" "${ANALYSE[@]}" 2>&1) || {
        set_status tidy ERROR \
            "cannot list translation units: $audit_list"
        return
    }
    local -a proj_tus=() audit_tus=()
    while IFS= read -r rel; do
        [ -n "$rel" ] && proj_tus+=("$TREE/$rel")
    done <<< "$proj_list"
    while IFS= read -r rel; do
        [ -n "$rel" ] && audit_tus+=("$TREE/$rel")
    done <<< "$audit_list"
    mkdir -p "$OUT/logs" "$OUT/sast"
    {
        echo '== project'
        [ -n "$proj_list" ] && printf '%s\n' "$proj_list"
        echo '== audit'
        [ -n "$audit_list" ] && printf '%s\n' "$audit_list"
        # the group's status must reflect the redirect, not the last
        # conditional printf (an empty audit_list would look like a
        # failed write)
        :
    } > "$OUT/sast/tidy-files.txt" || {
        set_status tidy ERROR \
            "cannot write $(status_rel "$OUT/sast/tidy-files.txt")"
        return
    }
    # Project run: only when the tree carries its own .clang-tidy.
    local skip_project=''
    if [ -f "$TREE/.clang-tidy" ]; then
        if [ ${#proj_tus[@]} -gt 0 ]; then
            # TODO: batch or parallelise for large trees (see the issue tracker)
            run "$OUT/logs/tidy-project.log" "$tb" \
                -p "$WORK/build/release" "${proj_tus[@]}"
        else
            skip_project='project run: skipped, no translation units'
        fi
    else
        skip_project='project run: skipped, the tree has no .clang-tidy'
    fi
    # Audit run: the analyse dirs' TUs with the engine's checks and a
    # header filter limited to those dirs.
    if [ ${#audit_tus[@]} -gt 0 ]; then
        local re='' esc a cfg
        for a in "${ANALYSE[@]}"; do
            esc=$(esc_re "$TREE/$a/")
            re="${re:+$re|}$esc.*"
        done
        # JSON is valid YAML: json.dumps quotes the values safely for
        # paths with apostrophes or other YAML-special characters; the
        # text stays UTF-8 (no \u escapes, which older clang-tidy
        # decodes wrongly outside the basic plane)
        cfg=$(python3 -c 'import json, sys
print(json.dumps({"Checks": sys.argv[1],
                  "HeaderFilterRegex": sys.argv[2]},
                 ensure_ascii=False))' \
            "$TIDY_AUDIT_CHECKS" "$re") || {
            set_status tidy ERROR 'cannot build clang-tidy config'
            return
        }
        # TODO: batch or parallelise for large trees (see the issue tracker)
        run "$OUT/logs/tidy-audit.log" "$tb" --config="$cfg" \
            -p "$WORK/build/release" "${audit_tus[@]}"
    fi
    {
        tidy_summary "$OUT/logs/tidy-project.log" project "$skip_project"
        tidy_summary "$OUT/logs/tidy-audit.log" audit
    } > "$OUT/logs/tidy-summary.txt" || {
        set_status tidy ERROR \
            "cannot write $(status_rel "$OUT/logs/tidy-summary.txt")"
        return
    }
    # Verdict: a clang-diagnostic-error means the analyser did not see
    # the code. A non-zero exit is a tool failure unless clang-tidy
    # itself says why: with WarningsAsErrors it finishes the analysis,
    # marks the promoted diagnostics and reports how many warnings were
    # treated as errors. An ordinary warning does not explain an exit.
    local lg crc
    for lg in "$OUT/logs/tidy-project.log" "$OUT/logs/tidy-audit.log"; do
        [ -f "$lg" ] || continue
        if log_body "$lg" | grep 'clang-diagnostic-error' >/dev/null; then
            set_status tidy ERROR \
                'clang-diagnostic-error: the analyser did not see the code'
            return
        fi
        crc=$(tail -1 "$lg" \
            | sed -n 's/^\[exit \([0-9][0-9]*\)\]$/\1/p')
        if [ -n "$crc" ] && [ "$crc" != 0 ] \
            && ! tidy_promoted_only "$lg"; then
            set_status tidy ERROR \
                "clang-tidy exited $crc: $(basename "$lg")"
            return
        fi
    done
    if [ ${#audit_tus[@]} -eq 0 ]; then
        set_status tidy ERROR 'no translation units in analyse dirs'
        return
    fi
    # w counts the diagnostic-shaped lines of both logs - the
    # diagnostics metric and the verdict detail; tidy_summary reads
    # the same tidy_diag_lines stream.
    local w=0 lg
    for lg in "$OUT/logs/tidy-project.log" "$OUT/logs/tidy-audit.log"; do
        [ -f "$lg" ] || continue
        w=$((w + $(tidy_diag_lines "$lg" | grep -c .)))
    done
    # units counts the distinct translation units clang-tidy was
    # given: the project list contains the audit list, so it is the
    # count whenever the project pass ran (skip_project stays empty)
    local units=${#audit_tus[@]}
    [ -z "$skip_project" ] && units=${#proj_tus[@]}
    # the findings list reads the same tidy_diag_lines stream, parsed
    # to rows for findings.py; work and out let tidy_rows label a
    # diagnostic located outside the tree
    if ! { tidy_diag_lines "$OUT/logs/tidy-project.log"
           tidy_diag_lines "$OUT/logs/tidy-audit.log"
         } | python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
import findings as F
for r in F.tidy_rows(sys.stdin, sys.argv[2], sys.argv[3],
                     sys.argv[4]):
    print("\t".join(map(str, r)))' "$ENGINE_DIR/tools" "$TREE" \
            "$WORK" "$OUT" \
        | python3 "$ENGINE_DIR/tools/findings.py" write \
            --tool clang-tidy --tree "$TREE" \
            --out "$OUT/findings/tidy.jsonl"; then
        set_status tidy ERROR 'cannot write findings list'
        return
    fi
    local findings_n
    findings_n=$(grep -c . "$OUT/findings/tidy.jsonl" || true)
    if ! record_metrics < <(printf 'diagnostics\t%s\nunits\t%s\nfindings\t%s\n' \
            "$w" "$units" "$findings_n"); then
        set_status tidy ERROR 'cannot record metrics'
        return
    fi
    # The verdict reads the findings list, not w: a diagnostic-shaped
    # line the list rejects (an excerpt, a note, the trailer) cannot
    # make the step FINDINGS. w still feeds the diagnostics metric
    # and the detail text. Diagnostic-shaped lines with an empty list
    # mean the parser saw nothing it understands: ERROR, fail closed.
    if [ "$w" -gt 0 ] && [ "$findings_n" -eq 0 ]; then
        set_status tidy ERROR 'diagnostics not understood'
    elif [ "$findings_n" -gt 0 ]; then
        set_status tidy FINDINGS "clang-tidy diagnostics: $w"
    else
        set_status tidy OK
    fi
}

# tidy_promoted_only <log> - 0 when a non-zero clang-tidy exit is the
# one a completed run gives for promoted warnings: located diagnostics
# tagged -warnings-as-errors and the closing "treated as error" count.
tidy_promoted_only() {
    local body
    body=$(log_body "$1")
    case $body in
        *'-warnings-as-errors]'*) ;;
        *) return 1 ;;
    esac
    case $body in
        *'warnings treated as errors'* | *'warning treated as error'*)
            return 0 ;;
    esac
    return 1
}

# tidy_diag_lines <log> - every diagnostic line of a tidy run log
# (located or not). The summary, the diagnostics metric and the
# findings list all read this one stream.
tidy_diag_lines() {
    if [ -f "$1" ]; then
        log_body "$1" | grep -E '(warning|error):' || true
    fi
}

# tidy_located_diags <log> - the located checker diagnostics of a run
# log (file:line:col severity message [check]); the verdict uses them
# to tell a diagnostics-explained non-zero exit from a tool failure.
tidy_located_diags() {
    tidy_diag_lines "$1" \
        | grep -E ':[0-9]+:[0-9]+: (warning|error): .* \[[^]]+\][[:space:]]*$' || true
}

# tidy_summary <log> <name> [note] - one run's section of
# tidy-summary.txt: diagnostic count, per-check counts, the sorted
# unique 'file:line:col check' list (tree-relative) and diagnostics
# without a location.
tidy_summary() {
    local log=$1 name=$2 note=${3:-}
    echo "== $name"
    if [ ! -f "$log" ]; then
        echo "  ${note:-no log}"
        return
    fi
    local tree_re work_re out_re diags noloc checks ndiag
    tree_re=$(esc_re "$TREE")
    work_re=$(esc_re "$WORK")
    out_re=$(esc_re "$OUT")
    # Run locations are shown relative or labelled; toolchain paths
    # (system headers) stay as the tool printed them. 'diags' is the
    # located form (file:line:col, check name); everything else with
    # warning:/error: lands in 'noloc' so no diagnostic is dropped.
    diags=$(tidy_located_diags "$log" \
        | sed -E -e "s|^$tree_re/||" \
               -e "s|^$tree_re|<tree>|" \
               -e "s|$tree_re|<tree>|g" \
               -e "s|$work_re|<work>|g" \
               -e "s|$out_re|<out>|g" \
               -e "s|^([^:]+):([0-9]+):([0-9]+): warning: .* \[([^]]+)\][[:space:]]*$|\1:\2:\3 \4|" \
               -e "s|^([^:]+):([0-9]+):([0-9]+): error: .* \[([^]]+)\][[:space:]]*$|\1:\2:\3 \4|" \
        | LC_ALL=C sort -u)
    noloc=$(tidy_diag_lines "$log" \
        | grep -vE ':[0-9]+:[0-9]+: (warning|error): .* \[[^]]+\][[:space:]]*$' \
        | sed -E -e "s|$tree_re|<tree>|g" \
               -e "s|$work_re|<work>|g" \
               -e "s|$out_re|<out>|g" \
        | LC_ALL=C sort -u)
    checks=$(printf '%s\n' "$diags" | awk 'NF { print $NF }' \
        | LC_ALL=C sort | uniq -c \
        | awk '{ printf "  %s: %s\n", $2, $1 }' | LC_ALL=C sort)
    ndiag=$(printf '%s\n' "$diags" | grep -c . || true)
    echo "  diagnostics: $ndiag"
    if [ -n "$checks" ]; then
        echo '  by check:'
        printf '%s\n' "$checks"
    fi
    echo '  diagnostics:'
    if [ -n "$diags" ]; then
        printf '%s\n' "$diags" | sed 's/^/    /'
    else
        echo '    -'
    fi
    if [ -n "$noloc" ]; then
        echo '  other diagnostics:'
        printf '%s\n' "$noloc" | sed 's/^/    /'
    fi
}
