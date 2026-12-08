# shellcheck shell=bash disable=SC2034,SC2154
# lib/reference.sh - the record and compare commands of sw-audit: a
# reference is the set of deterministic summaries of one finished run,
# tied to the tool versions, options and inputs it was recorded with.
#
# ГОСТ Р МЭК 60880-2010, 14.3.2 «Аттестация инструментальных программ», п. 14.3.2.3
# (paraphrase: the tool qualification strategy takes account of testing
# and validation of the tool)
#
# Sourced by sw-audit after lib/common.sh for 'record' and 'compare';
# the functions take the run's --out and the reference directory as
# arguments and never write into --out.

ref_basis() { # <out> -> the run's basis on stdout: the tool
    # name+version lines of logs/versions.txt (the path column is
    # dropped), the project description and environment blocks verbatim
    # (the JOBS line excluded - parallelism is machine-dependent), and
    # the tree/vav digests of <out>/inputs. The date, uname, os-release
    # lines, run id and engine identity are excluded on purpose. rc 1
    # when versions.txt or inputs is missing or a part is empty.
    local out=$1 vf=$1/logs/versions.txt inf=$1/inputs
    if [ ! -f "$vf" ] || [ ! -f "$inf" ]; then
        return 1
    fi
    local tools desc env td tv
    # tool lines are name/path/version tabs above the first block
    # marker; tab-separated content of the description blocks (the
    # accepted findings list) is not a tool line
    tools=$(awk -F'\t' '/^project description:$/{ exit } NF >= 3 {
        print $1 "\t" $3 }' "$vf")
    desc=$(sed -n '/^project description:$/,/^environment:$/p' "$vf" \
        | sed '$d')
    env=$(sed -n '/^environment:$/,$p' "$vf" | grep -v '^  JOBS=')
    td=$(bound_digest "$inf" tree)
    tv=$(bound_digest "$inf" vav)
    if [ -z "$tools" ] || [ -z "$desc" ] || [ -z "$env" ] \
        || [ -z "$td" ] || [ -z "$tv" ]; then
        return 1
    fi
    printf '%s\n' "$tools" "$desc" "$env"
    printf 'tree sha256 %s\nvav sha256 %s\n' "$td" "$tv"
}

ref_complete() { # <out> -> 0 when the run is the sealed output of
    # one 'all' invocation: status.txt lists every step of
    # STATUS_STEPS with a verdict other than ERROR; fail closed
    local out=$1 s v
    [ -s "$out/status.txt" ] || return 1
    [ -f "$out/sealed" ] || return 1
    # the first line may carry an exceptions bracket: only its first
    # word is the verdict
    [ "$(head -1 "$out/status.txt" | cut -d' ' -f1)" != ERROR ] \
        || return 1
    for s in "${STATUS_STEPS[@]}"; do
        v=$(awk -v s="$s" 'NR > 1 && $1 == s { print $2; exit }' \
            "$out/status.txt")
        if [ -z "$v" ] || [ "$v" = ERROR ]; then
            return 1
        fi
    done
}

ref_record() { # <out> <ref> -> 0 after writing the reference: the
    # run must be complete, its basis determinable and every
    # REFERENCE_FILES entry present; --ref must be absent or an empty
    # directory. The reference is built in a sibling temporary
    # directory and renamed, so a failed record leaves nothing behind.
    local out=$1 ref=$2 f tmp parent d
    ref_complete "$out" || {
        echo "record: the run is not a complete 'all' run (a step is missing or ERROR, or a step was rerun)" >&2
        return 2
    }
    ref_basis "$out" >/dev/null || {
        echo "record: cannot determine the run's basis" >&2
        return 2
    }
    for f in "${REFERENCE_FILES[@]}"; do
        [ -f "$out/$f" ] || {
            echo "record: missing $f in --out" >&2
            return 2
        }
    done
    if [ -e "$ref" ]; then
        [ -d "$ref" ] || {
            echo "record: --ref is not a directory: $ref" >&2
            return 2
        }
        [ -z "$(find "$ref" -mindepth 1 -print -quit 2>/dev/null)" ] || {
            echo "record: --ref is not empty: $ref" >&2
            return 2
        }
    fi
    parent=$(dirname "$ref")
    mkdir -p "$parent" 2>/dev/null || {
        echo "record: cannot create the parent of --ref: $parent" >&2
        return 2
    }
    tmp=$(mktemp -d "$parent/.ref.XXXXXX" 2>/dev/null) || {
        echo "record: cannot create a temporary directory next to --ref" >&2
        return 2
    }
    if ! ref_basis "$out" > "$tmp/basis.txt"; then
        rm -rf "$tmp"
        echo "record: cannot write basis.txt" >&2
        return 2
    fi
    for f in "${REFERENCE_FILES[@]}"; do
        d=$(dirname "$f")
        if ! mkdir -p "$tmp/$d" || ! cp "$out/$f" "$tmp/$f"; then
            rm -rf "$tmp"
            echo "record: cannot copy $f" >&2
            return 2
        fi
    done
    # an existing empty --ref is removed so the rename cannot leave a
    # half-written reference behind
    if [ -d "$ref" ] && ! rmdir "$ref" 2>/dev/null; then
        rm -rf "$tmp"
        echo "record: cannot clear --ref: $ref" >&2
        return 2
    fi
    mv "$tmp" "$ref" || {
        rm -rf "$tmp"
        echo "record: cannot move the reference into --ref" >&2
        return 2
    }
    printf '%s\n' "$ref"
}

ref_compare() { # <out> <ref> -> 0 when every REFERENCE_FILES entry is
    # byte-identical, 1 when any DIFFERS, 2 when the run cannot be
    # compared with this reference (no basis.txt, incomplete run,
    # undeterminable basis, a different basis, a missing file).
    local out=$1 ref=$2 f basis rb d rc same=0 differs=0
    local total=${#REFERENCE_FILES[@]}
    [ -f "$ref/basis.txt" ] || {
        echo "compare: no basis.txt in --ref: $ref" >&2
        return 2
    }
    ref_complete "$out" || {
        echo "compare: the run is not a complete 'all' run (a step is missing or ERROR, or a step was rerun)" >&2
        return 2
    }
    basis=$(ref_basis "$out") || {
        echo "compare: cannot determine the run's basis" >&2
        return 2
    }
    rb=$(cat "$ref/basis.txt")
    if [ "$basis" != "$rb" ]; then
        {
            echo "not comparable: the reference was recorded with other tools, options or inputs"
            diff -u --label reference/basis.txt --label run/basis.txt \
                <(printf '%s\n' "$rb") <(printf '%s\n' "$basis")
        } >&2
        return 2
    fi
    for f in "${REFERENCE_FILES[@]}"; do
        [ -f "$out/$f" ] || {
            echo "compare: missing $f in --out" >&2
            return 2
        }
        [ -f "$ref/$f" ] || {
            echo "compare: missing $f in --ref" >&2
            return 2
        }
    done
    for f in "${REFERENCE_FILES[@]}"; do
        if d=$(diff -u --label "reference/$f" --label "run/$f" \
            "$ref/$f" "$out/$f"); then
            rc=0
        else
            rc=$?
        fi
        if [ "$rc" -gt 1 ]; then
            echo "compare: cannot diff $f" >&2
            return 2
        fi
        if [ "$rc" -eq 0 ]; then
            printf '%-10s%s\n' same "$f"
            same=$((same + 1))
        else
            printf '%-10s%s\n' DIFFERS "$f"
            printf '%s\n' "$d"
            differs=1
        fi
    done
    printf '%d of %d identical\n' "$same" "$total"
    [ "$differs" = 0 ]
}
