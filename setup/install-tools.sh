#!/usr/bin/env bash
# install-tools.sh - optional helper to get the tools sw-audit needs.
# The engine never calls this script; it only suggests it when a tool
# is missing. It uses the network (apt / pip) - the engine itself never
# does.
#
# usage: install-tools.sh check
#        install-tools.sh system
#        install-tools.sh user --work DIR
#
#   check    report present/missing tools and the Debian/Ubuntu package
#            that provides each missing one
#   system   apt-get install the missing tools; when not root, print the
#            exact command instead of running it
#   user     install gcovr into a venv under <work>/tools (needs network);
#            nothing else is installed this way
set -uo pipefail

# The tool list is the engine's own: REQUIRED_TOOLS plus clang-tidy,
# resolved through CLANG_TIDY_CANDIDATES like the engine does. The
# script path is resolved first so a symlinked invocation finds
# config/tools.sh next to the real script, not next to the link.
case $0 in
    */*) SCRIPT_PATH=$0 ;;
    *) SCRIPT_PATH=$(command -v -- "$0" 2>/dev/null || printf '%s' "$0") ;;
esac
SCRIPT_PATH=$(realpath -- "$SCRIPT_PATH" 2>/dev/null || printf '%s' "$SCRIPT_PATH")
SCRIPT_DIR=$(CDPATH='' cd -P -- "$(dirname -- "$SCRIPT_PATH")" 2>/dev/null && pwd)
# shellcheck disable=SC1091
. "$SCRIPT_DIR/../config/tools.sh" || {
    echo "install-tools.sh: cannot source $SCRIPT_DIR/../config/tools.sh" >&2
    exit 2
}
if [ -z "${REQUIRED_TOOLS[*]:-}" ]; then
    echo "install-tools.sh: REQUIRED_TOOLS is empty in config/tools.sh" >&2
    exit 2
fi
CHECK_TOOLS=("${REQUIRED_TOOLS[@]}" clang-tidy)

pkg_for() { # Debian/Ubuntu package providing a tool
    case $1 in
        gcc) echo gcc ;;
        g++) echo g++ ;;
        gcov) echo gcc ;;
        cmake | ctest) echo cmake ;;
        make) echo make ;;
        python3) echo python3 ;;
        nm | readelf) echo binutils ;;
        cppcheck) echo cppcheck ;;
        clang-tidy) echo clang-tidy ;;
        gcovr) echo gcovr ;;
        *) echo '?' ;;
    esac
}

tool_path() { # path of the tool; any clang-tidy* candidate counts
    local t=$1 c
    if [ "$t" = clang-tidy ]; then
        for c in "${CLANG_TIDY_CANDIDATES[@]}"; do
            command -v "$c" >/dev/null 2>&1 && { command -v "$c"; return 0; }
        done
        return 1
    fi
    command -v "$t" 2>/dev/null
}

tool_present() { tool_path "$1" >/dev/null; }

missing_tools() {
    local t out=''
    for t in "${CHECK_TOOLS[@]}"; do
        tool_present "$t" || out="$out $t"
    done
    printf '%s' "${out# }"
}

cmd_check() {
    local t pkg missing=''
    for t in "${CHECK_TOOLS[@]}"; do
        if tool_present "$t"; then
            printf 'present %s (%s)\n' "$t" "$(tool_path "$t")"
        else
            pkg=$(pkg_for "$t")
            printf 'missing %s (package: %s)\n' "$t" "$pkg"
            missing="$missing $t"
        fi
    done
    if [ -n "$missing" ]; then
        echo "missing:${missing}"
        return 1
    fi
    echo 'all tools present'
    return 0
}

cmd_system() {
    local t pkgs='' seen=' '
    for t in $(missing_tools); do
        local pkg
        pkg=$(pkg_for "$t")
        case $seen in
            *" $pkg "*) ;;
            *) pkgs="$pkgs $pkg"; seen="$seen$pkg " ;;
        esac
    done
    if [ -z "$pkgs" ]; then
        echo 'all tools present'
        return 0
    fi
    # shellcheck disable=SC2086
    local cmd="apt-get install -y${pkgs}"
    if [ "$(id -u)" -eq 0 ]; then
        echo "running: $cmd"
        # shellcheck disable=SC2086
        $cmd
    else
        echo "not root - run this command yourself:"
        echo "  $cmd"
    fi
}

cmd_user() { # --work DIR: gcovr into a venv under DIR/tools
    local work=''
    while [ $# -gt 0 ]; do
        case $1 in
            --work) [ $# -ge 2 ] || { echo 'user: --work needs a value' >&2; exit 2; }
                    work=$2; shift 2 ;;
            --work=*) work=${1#--work=}; shift ;;
            *) echo "user: unknown argument $1" >&2; exit 2 ;;
        esac
    done
    [ -n "$work" ] || { echo 'user: --work DIR is required' >&2; exit 2; }
    # Absolute path: the gcovr symlink must not dangle when --work was
    # given relative to the caller's directory.
    work=$(realpath -m -- "$work")
    local venv=$work/tools/venv bindir=$work/tools/bin
    if ! python3 -m venv "$venv" >/dev/null 2>&1; then
        # Debian/Ubuntu without python3-venv: ensurepip is unavailable -
        # create the venv without pip and fetch get-pip.py.
        rm -rf "$venv"
        echo 'python3 -m venv failed - trying venv without pip + get-pip.py'
        python3 -m venv --without-pip "$venv" || exit 1
        curl -fsSL https://bootstrap.pypa.io/get-pip.py -o "$venv/get-pip.py" \
            || exit 1
        "$venv/bin/python" "$venv/get-pip.py" --quiet || exit 1
        rm -f "$venv/get-pip.py"
    fi
    "$venv/bin/pip" install --quiet --disable-pip-version-check gcovr || exit 1
    mkdir -p "$bindir"
    ln -sf "$venv/bin/gcovr" "$bindir/gcovr"
    echo "installed: $bindir/gcovr"
}

case ${1:-} in
    check) cmd_check ;;
    system) cmd_system ;;
    user) shift; cmd_user "$@" ;;
    *)
        echo 'usage: install-tools.sh check | system | user --work DIR' >&2
        exit 2
        ;;
esac
