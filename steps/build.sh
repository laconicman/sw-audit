# shellcheck shell=bash disable=SC2154
# step_build - configure and compile the tree in Release mode.
#
# ГОСТ Р МЭК 60880-2010, 8.2.3.1.1 «Верификация кода», п. 8.2.3.1.1.1
# (paraphrase: code verification includes source-code analysis, which may be carried out with automated tools - this step is the compiler's own analysis of the tree)
#
# Evidence: <out>/logs/build-release-configure.log, <out>/logs/build-release.log,
# <out>/logs/build-warnings.txt, <out>/findings/build.jsonl

step_build() {
    fresh_evidence build || return
    need_tools build cmake make gcc g++ || return
    work_subdir build/release >/dev/null || {
        set_status build ERROR \
            "$(status_rel "$WORK/build/release") leaves --work"
        return
    }
    # a rebuild invalidates the evidence and verdict of every step
    # that consumes the release build, and of accepted whose split
    # reads this step's findings list
    invalidate_steps "${RELEASE_CONSUMERS[@]}" accepted
    cmake_build release build-release-configure.log build-release.log \
        Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON || {
        local err
        err=$(grep -hm1 -E 'error:' \
            "$OUT/logs/build-release-configure.log" \
            "$OUT/logs/build-release.log" 2>/dev/null || true)
        err=${err#"$TREE"/}
        case $err in
            "$WORK"/*) err="<work>/${err#"$WORK"/}" ;;
            "$OUT"/*) err="<out>/${err#"$OUT"/}" ;;
        esac
        set_status build ERROR "build failed${err:+: $err}"
        return
    }
    {
        build_warnings "$OUT/logs/build-release-configure.log" \
            "$OUT/logs/build-release.log"
    } > "$OUT/logs/build-warnings.txt" || {
        set_status build ERROR \
            "cannot write $(status_rel "$OUT/logs/build-warnings.txt")"
        return
    }
    # the findings list is built from the same unique in-tree
    # warnings build_warnings counted
    if ! python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
import findings as F
for r in F.build_rows(sys.stdin):
    print("\t".join(map(str, r)))' "$ENGINE_DIR/tools" \
            < "$OUT/logs/build-warnings.txt" \
        | python3 "$ENGINE_DIR/tools/findings.py" write \
            --tool compiler --tree "$TREE" \
            --out "$OUT/findings/build.jsonl"; then
        set_status build ERROR 'cannot write findings list'
        return
    fi
    local findings_n
    findings_n=$(grep -c . "$OUT/findings/build.jsonl" || true)
    if ! record_metrics < <(printf 'warnings\t%s\nwarnings_outside\t%s\nfindings\t%s\n' \
            "$BUILD_WARN_IN" "$BUILD_WARN_OUT" "$findings_n"); then
        set_status build ERROR 'cannot record metrics'
        return
    fi
    if [ "$BUILD_WARN_IN" -gt 0 ]; then
        set_status build FINDINGS \
            "compiler warnings in tree: $BUILD_WARN_IN"
    else
        set_status build OK
    fi
}

# build_warnings <log>... - unique compiler warnings located inside the
# tree (paths relative to the tree) followed by the count of warnings
# outside it; 'no warnings' when the tree is clean. Sets BUILD_WARN_IN
# (unique in-tree warnings) and BUILD_WARN_OUT (warnings outside the
# tree) for the caller's verdict, detail and metrics.
build_warnings() {
    local line path inside='' outside=0 n
    while IFS= read -r line; do
        path=${line%%:*}
        case $path in
            "$TREE"/*) inside+="${line#"$TREE"/}"$'\n' ;;
            *) outside=$((outside + 1)) ;;
        esac
    done < <(cat "$@" 2>/dev/null | strip_ansi \
        | grep -E '^[^:]+:[0-9]+(:[0-9]+)?: warning:' \
        | LC_ALL=C sort -u)
    if [ -n "$inside" ]; then
        printf '%s' "$inside"
    else
        printf 'no warnings\n'
    fi
    n=$(printf '%s' "$inside" | grep -c . || true)
    printf 'warnings outside tree: %s (unique in-tree warnings: %s)\n' \
        "$outside" "$n"
    BUILD_WARN_IN=$n BUILD_WARN_OUT=$outside
}
