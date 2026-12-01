# shellcheck shell=bash disable=SC2034,SC2154
# Shared helpers for sw-audit, sourced by the entry point after
# ENGINE_DIR, TREE, VAV, PDESC, OUT and WORK are set. Step files are
# sourced the same way and define step_<name>() functions.

# The canonical step order, also the order of lines in status.txt.
STATUS_STEPS=(versions probe provenance)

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

set_status() { # <step> <verdict> [detail]
    local step=$1 verdict=$2 detail=${3:-}
    mkdir -p "$OUT/.status"
    printf '%s\t%s\t%s\n' "$step" "$verdict" "$detail" > "$OUT/.status/$step"
    local worst=OK v vs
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
    {
        echo "$worst"
        for v in "${STATUS_STEPS[@]}"; do
            [ -f "$OUT/.status/$v" ] || continue
            IFS=$'\t' read -r st vd dt < "$OUT/.status/$v"
            printf '%-10s %s %s\n' "$st" "$vd" "$dt"
        done
    } > "$OUT/status.txt"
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
    local s
    [ -s "$OUT/status.txt" ] || return 2
    for s in "${STATUS_STEPS[@]}"; do
        [ -f "$OUT/.status/$s" ] || return 2
    done
    case $(head -1 "$OUT/status.txt") in
        ERROR) return 2 ;;
        FAIL) return 1 ;;
    esac
    if awk 'NR > 1 && $2 == "FINDINGS" { f = 1 } END { exit !f }' \
        "$OUT/status.txt"; then
        return 1
    fi
    return 0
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
    # the "[exit N]" tail of a run() log
    sed '1d;$d' "$1" 2>/dev/null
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
    # created for: <out>/inputs is written once, next to run-id, and a
    # later command on the same --out with different inputs is refused.
    # Digests are taken here, at the start of the run. A binding is
    # created only in a completely fresh --out; on an --out that already
    # has one, start-up validation is read-only - nothing may be written
    # before the comparison succeeds.
    local td tv inf=$OUT/inputs ot ov
    if [ -f "$inf" ]; then
        td=$(dir_digest "$TREE") || die "cannot digest tree"
        tv=$(dir_digest "$VAV") || die "cannot digest vav"
        ot=$(bound_digest "$inf" tree)
        ov=$(bound_digest "$inf" vav)
        if [ "$ot" != "$td" ] || [ "$ov" != "$tv" ]; then
            die "--out belongs to a run on different inputs (tree/vav digest differs); use a new --out"
        fi
        ensure_run_id
        return 0
    fi
    if [ -n "$(find "$OUT" -mindepth 1 -print -quit 2>/dev/null)" ]; then
        die "--out has evidence but no inputs binding; use a new --out"
    fi
    ensure_run_id
    td=$(dir_digest "$TREE") || {
        set_status provenance ERROR 'cannot digest tree'
        exit 2
    }
    tv=$(dir_digest "$VAV") || {
        set_status provenance ERROR 'cannot digest vav'
        exit 2
    }
    {
        printf 'tree sha256 %s\n' "$td"
        printf 'vav sha256 %s\n' "$tv"
    } > "$inf" || die "cannot write $inf"
}

run_in() { # <dir> <log> <cmd...> - run the command in <dir> with core
    # dumps off, logged with the run() convention; for built probe/test
    # binaries that must never run in the caller's directory
    local dir=$1 log=$2
    shift 2
    (cd "$dir" 2>/dev/null && ulimit -c 0 && run "$log" "$@")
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
