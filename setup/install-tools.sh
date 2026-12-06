#!/usr/bin/env bash
# install-tools.sh - optional helper to get the tools sw-audit needs.
# The engine never calls this script; it only suggests it when a tool
# is missing. It uses the network (apt / pip) - the engine itself never
# does.
#
# usage: install-tools.sh check
#        install-tools.sh system [--bundle DIR]
#        install-tools.sh user --work DIR [--bundle DIR]
#        install-tools.sh prepare --bundle DIR [--astra-version VER]
#
#   check    report present/missing tools and the Debian/Ubuntu package
#            that provides each missing one
#   system   apt-get install the missing tools; when not root, print the
#            exact command instead of running it. With --bundle, install
#            every .deb from the offline bundle instead (offline target)
#   user     install gcovr into a venv under <work>/tools; with --bundle,
#            from the bundle's wheels without the network
#   prepare  stage 1 of the offline install: download the .deb closure of
#            all tools plus gcovr wheels into <bundle> (default
#            offline-bundle/ next to the repo). Needs network; apt runs
#            against the Astra frozen repos named by --astra-version
#            (default ${ASTRA_VERSION:-1.8.3}), the host's own sources
#            are not touched. sudo is needed only to install
#            python3-venv for the pip step.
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
        git) echo git ;;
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

verify_bundle() { # DIR: offline-bundle integrity before installing
    local bundle=$1
    [ -f "$bundle/MANIFEST" ] || {
        echo "not an offline bundle: $bundle/MANIFEST is missing" >&2; return 1; }
    [ -f "$bundle/MANIFEST.sha256" ] || {
        echo "warning: $bundle/MANIFEST.sha256 missing - integrity not checked" >&2
        return 0; }
    local -a SHA
    if command -v sha256sum >/dev/null 2>&1; then SHA=(sha256sum); else SHA=(shasum -a 256); fi
    ( cd "$bundle" && "${SHA[@]}" -c MANIFEST.sha256 >/dev/null ) || {
        echo "checksum mismatch in $bundle - the bundle is corrupted in transit" >&2
        return 1; }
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

cmd_system() { # [--bundle DIR]
    local bundle=''
    while [ $# -gt 0 ]; do
        case $1 in
            --bundle) [ $# -ge 2 ] || { echo 'system: --bundle needs a value' >&2; exit 2; }
                      bundle=$2; shift 2 ;;
            --bundle=*) bundle=${1#--bundle=}; shift ;;
            *) echo "system: unknown argument $1" >&2; exit 2 ;;
        esac
    done
    if [ -n "$bundle" ]; then
        # Absolute path: the printed apt command must work from any cwd.
        bundle=$(realpath -m -- "$bundle")
        verify_bundle "$bundle" || exit 1
        # Offline install: every .deb of the bundle in one transaction -
        # their interdependencies resolve locally, no repo lists needed.
        local debs=("$bundle"/debs/*.deb)
        if [ ! -e "${debs[0]}" ]; then
            echo "system: no .deb files in $bundle/debs - run prepare first" >&2
            exit 1
        fi
        if [ "$(id -u)" -eq 0 ]; then
            apt-get install -y --allow-downgrades --no-install-recommends "${debs[@]}" || exit 1
        else
            # shellcheck disable=SC2086
            echo "not root - run this command yourself:"
            echo "  apt-get install -y --allow-downgrades --no-install-recommends ${debs[*]}"
        fi
        return 0
    fi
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

cmd_user() { # --work DIR [--bundle DIR]: gcovr into a venv under DIR/tools
    local work='' bundle=''
    while [ $# -gt 0 ]; do
        case $1 in
            --work) [ $# -ge 2 ] || { echo 'user: --work needs a value' >&2; exit 2; }
                    work=$2; shift 2 ;;
            --work=*) work=${1#--work=}; shift ;;
            --bundle) [ $# -ge 2 ] || { echo 'user: --bundle needs a value' >&2; exit 2; }
                      bundle=$2; shift 2 ;;
            --bundle=*) bundle=${1#--bundle=}; shift ;;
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
    if [ -n "$bundle" ]; then
        # Offline: wheels of the bundle, no index. gcovr stays unpinned -
        # prepare downloaded the latest, like the online path does.
        bundle=$(realpath -m -- "$bundle")
        verify_bundle "$bundle" || exit 1
        "$venv/bin/pip" install --quiet --disable-pip-version-check \
            --no-index --find-links="$bundle/wheels" gcovr || exit 1
    else
        "$venv/bin/pip" install --quiet --disable-pip-version-check gcovr || exit 1
    fi
    mkdir -p "$bindir"
    ln -sf "$venv/bin/gcovr" "$bindir/gcovr"
    echo "installed: $bindir/gcovr"
}

cmd_prepare() { # --bundle DIR [--astra-version VER]: offline bundle, stage 1
    local bundle='' astra_version=${ASTRA_VERSION:-1.8.3}
    while [ $# -gt 0 ]; do
        case $1 in
            --bundle) [ $# -ge 2 ] || { echo 'prepare: --bundle needs a value' >&2; exit 2; }
                      bundle=$2; shift 2 ;;
            --bundle=*) bundle=${1#--bundle=}; shift ;;
            --astra-version) [ $# -ge 2 ] || { echo 'prepare: --astra-version needs a value' >&2; exit 2; }
                             astra_version=$2; shift 2 ;;
            --astra-version=*) astra_version=${1#--astra-version=}; shift ;;
            *) echo "prepare: unknown argument $1" >&2; exit 2 ;;
        esac
    done
    [ -n "$bundle" ] || bundle="$SCRIPT_DIR/../offline-bundle"
    bundle=$(realpath -m -- "$bundle")
    local repo_root=$SCRIPT_DIR/.. astra_repo
    astra_repo="https://download.astralinux.ru/astra/frozen/1.8_x86-64/$astra_version"
    local SUDO=''
    [ "$(id -u)" -eq 0 ] || SUDO=sudo

    # Package set: every tool the engine may call (not only the missing
    # ones - the bundle must be complete whatever this host has), plus
    # git (provenance of checkout trees) and python3-venv (the `user`
    # step's venv on the target). gcovr's deb comes along too: it is the
    # Astra-vendored fallback if the client insists on distro packages;
    # `user --bundle` still installs the newer wheel on top.
    local t pkgs='' seen=' ' pkg
    for t in "${CHECK_TOOLS[@]}" git; do
        pkg=$(pkg_for "$t")
        case $seen in
            *" $pkg "*) ;;
            *) pkgs="$pkgs $pkg"; seen="$seen$pkg " ;;
        esac
    done
    pkgs="$pkgs python3-venv"

    # Only the Astra repos named here are used; the host's own sources
    # stay untouched (SourceParts=-). Lists and cache live in a temp
    # dir, so the whole download step can run without root. The list
    # itself lives in apt_state until every check below has passed:
    # a rejected prepare must leave a previous bundle byte-identical,
    # including its sources.list (it is covered by MANIFEST.sha256).
    apt_state=$(mktemp -d) || exit 1
    trap 'rm -rf "$apt_state"' EXIT
    cat > "$apt_state/sources.list" <<EOF || exit 1
# Astra Linux $astra_version frozen repositories (written by install-tools.sh prepare).
deb [trusted=yes] $astra_repo/main-repository 1.8_x86-64 main contrib non-free
deb [trusted=yes] $astra_repo/extended-repository 1.8_x86-64 main contrib non-free non-free-firmware
EOF
    # Astra repacks base libraries (libc6 & co) with own patches and its
    # packages require exactly those builds; in a vanilla debian:12 the
    # installed Debian libc6 is "newer" and apt refuses the downgrade.
    # Pinning the repo host + --allow-downgrades converges the prepare
    # env to the Astra userland the bundle targets.
    local astra_host=${astra_repo#*://}
    astra_host=${astra_host%%/*}
    cat > "$apt_state/astra.pref" <<EOF
Package: *
Pin: origin $astra_host
Pin-Priority: 1001
EOF
    local apt_opts=(
        -o "Dir::Etc::SourceList=$apt_state/sources.list"
        -o "Dir::Etc::SourceParts=-"
        -o "Dir::Etc::Preferences=$apt_state/astra.pref"
        -o "Dir::State::Lists=$apt_state/lists"
        -o "Dir::Cache=$apt_state/cache"
    )
    mkdir -p "$apt_state/lists/partial" "$apt_state/cache/archives/partial" || exit 1
    # The _apt sandbox user must write the partial-download dirs - and
    # only those: traverse (x) on the parents, rwx on the partials.
    # Package indices stay private to this user.
    chmod 711 "$apt_state" "$apt_state/lists" "$apt_state/cache" \
        "$apt_state/cache/archives" || exit 1
    chmod 777 "$apt_state/lists/partial" \
        "$apt_state/cache/archives/partial" || exit 1

    echo "== apt: Astra $astra_version repositories"
    apt-get "${apt_opts[@]}" update -qq || exit 1

    # pip download needs a working venv; python3-venv may be absent -
    # this is the only step that asks for sudo. Done BEFORE touching the
    # bundle: a wrong interpreter must not cost the previous payload.
    local tmpv gcovr_ver='' vbin
    tmpv=$(mktemp -d) || exit 1
    if ! python3 -m venv "$tmpv/v" >/dev/null 2>&1; then
        if command -v python3 >/dev/null 2>&1; then
            # python3 exists but has no venv: python3-venv is missing.
            # Installing the Astra build here could downgrade the host's
            # interpreter - that is the user's call, not ours.
            echo 'python3 -m venv failed - install python3-venv for this python3, then rerun' >&2
            exit 1
        fi
        echo 'python3 missing - installing python3 python3-venv'
        # shellcheck disable=SC2086
        $SUDO apt-get "${apt_opts[@]}" \
            -y --allow-downgrades --no-install-recommends \
            install python3 python3-venv || exit 1
        python3 -m venv "$tmpv/v" >/dev/null 2>&1 || exit 1
    fi
    vbin="$tmpv/v/bin"
    # The wheels must fit the TARGET's python, not this host's: Astra
    # 1.8.x ships python3.11. A prepare host with another python (e.g.
    # Ubuntu 24.04's 3.12) would produce wheels the target cannot use.
    # TARGET_PYTHON overrides for other Astra branches.
    local py_ver
    py_ver=$("$vbin/python" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || echo '?')
    if [ "$py_ver" != "${TARGET_PYTHON:-3.11}" ]; then
        echo "prepare: venv python is $py_ver, target expects ${TARGET_PYTHON:-3.11} (Astra $astra_version)" >&2
        echo "  - wheels would not fit the target; run prepare in a debian:12" >&2
        echo "    container or set TARGET_PYTHON to the target's python." >&2
        exit 1
    fi

    # Fresh dirs: no stale .deb leftovers from a previous prepare - but
    # only wipe what this tool created. debs/wheels without a MANIFEST
    # may belong to whatever directory the user pointed --bundle at.
    # MANIFEST and MANIFEST.sha256 go too: a failure past this point
    # must not leave checksums describing a half-written payload.
    case $bundle in
        /|"$HOME") echo "prepare: refusing --bundle $bundle" >&2; exit 2 ;;
    esac
    # Whatever is about to be rm -rf'd must either be absent or look
    # like a previous bundle of ours: directories for the payload,
    # regular files for the manifests. A same-named file or directory
    # of another kind is not ours to delete.
    local d f
    for d in debs wheels; do
        if [ -e "$bundle/$d" ] && [ ! -d "$bundle/$d" ]; then
            echo "prepare: $bundle/$d exists and is not a directory - refusing" >&2
            exit 2
        fi
        if [ -d "$bundle/$d" ] && [ -n "$(ls -A "$bundle/$d" 2>/dev/null)" ] \
            && [ ! -f "$bundle/MANIFEST" ]; then
            echo "prepare: $bundle/$d is not empty and $bundle has no MANIFEST - refusing to wipe it" >&2
            exit 2
        fi
    done
    for f in MANIFEST MANIFEST.sha256 sources.list; do
        if [ -e "$bundle/$f" ] && [ ! -f "$bundle/$f" ]; then
            echo "prepare: $bundle/$f exists and is not a file - refusing" >&2
            exit 2
        fi
    done
    # sources.list is replaced below, BEFORE the payload wipe: if it
    # cannot be written (read-only file), prepare fails while the
    # previous bundle is still fully intact. The bundle dir itself may
    # not exist yet on a first run.
    mkdir -p "$bundle" || exit 1
    cp "$apt_state/sources.list" "$bundle/sources.list" || exit 1
    rm -rf "$bundle/debs" "$bundle/wheels" \
        "$bundle/MANIFEST" "$bundle/MANIFEST.sha256"
    mkdir -p "$bundle/debs" "$bundle/wheels"

    echo "== apt: download .deb packages (dependency closure)"
    # An empty dpkg status makes apt fetch the FULL dependency closure:
    # with the real status, packages already present on this machine
    # would be skipped - and the target may not have them.
    : > "$apt_state/status"
    # shellcheck disable=SC2086
    apt-get "${apt_opts[@]}" \
        -o "Dir::State::status=$apt_state/status" \
        -o "Dir::Cache::Archives=$bundle/debs" \
        -y --allow-downgrades --download-only --no-install-recommends \
        install $pkgs || exit 1
    rm -rf "$bundle/debs/partial"

    echo "== pip download gcovr (latest)"
    "$vbin/pip" download --quiet --disable-pip-version-check \
        gcovr -d "$bundle/wheels" || exit 1
    # The target installs exactly this way - verify the wheels now.
    "$vbin/pip" install --quiet --disable-pip-version-check \
        --no-index --find-links="$bundle/wheels" gcovr || exit 1
    gcovr_ver=$("$vbin/gcovr" --version 2>/dev/null | head -1 | awk '{print $2}')
    rm -rf "$tmpv"

    {
        echo "# sw-audit offline bundle"
        echo "prepared: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
        echo "astra_version: $astra_version"
        echo "astra_repo: $astra_repo"
        echo "engine_version: $(cat "$repo_root/VERSION" 2>/dev/null || echo '?')"
        echo "tools: ${CHECK_TOOLS[*]}"
        echo "gcovr: ${gcovr_ver:-unknown}"
        echo "packages:"
        local d
        for d in "$bundle"/debs/*.deb; do
            [ -f "$d" ] || continue
            dpkg-deb -f "$d" Package Version 2>/dev/null | paste -sd' ' - \
                | sed "s|^|  |"
        done
    } > "$bundle/MANIFEST"

    if command -v sha256sum >/dev/null 2>&1; then SHA=(sha256sum); else SHA=(shasum -a 256); fi
    ( cd "$bundle" && shopt -s nullglob && \
        "${SHA[@]}" sources.list MANIFEST debs/*.deb wheels/* \
        > MANIFEST.sha256 ) || exit 1

    # apt/python3-venv under sudo may leave root-owned files in the repo.
    $SUDO chown -R "$(id -u):$(id -g)" "$bundle" 2>/dev/null || true

    echo "== done: $bundle"
    du -sh "$bundle" 2>/dev/null || true
    echo "next: copy the directory to the target machine and run"
    echo "  setup/install-tools.sh system --bundle $bundle"
    echo "  setup/install-tools.sh user --work <work> --bundle $bundle"
}

case ${1:-} in
    check) cmd_check ;;
    system) shift; cmd_system "$@" ;;
    user) shift; cmd_user "$@" ;;
    prepare) shift; cmd_prepare "$@" ;;
    *)
        echo 'usage: install-tools.sh check | system [--bundle DIR] | user --work DIR [--bundle DIR] | prepare --bundle DIR [--astra-version VER]' >&2
        exit 2
        ;;
esac
