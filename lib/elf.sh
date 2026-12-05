# shellcheck shell=bash
# lib/elf.sh - ELF classification shared by the symbols step's
# executable scan and tools/hardening.sh. Sourced by sw-audit, never
# executed; readelf does the reading.
#
# One classifier, elf_class: an ELF executable is type EXEC, or type
# DYN carrying an interpreter (PT_INTERP) or the PIE flag in FLAGS_1
# - a static-PIE executable is DYN without an interpreter. Other DYN
# files are shared libraries.

# elf_etype <file> - prints the ELF header type or nothing
elf_etype() {
    readelf -h "$1" 2>/dev/null | awk '$1 == "Type:" { print $2 }'
}

# elf_has_interp <file> - 0 when the program headers carry INTERP.
# grep without -q reads all input, so no writer can die of SIGPIPE
# under pipefail and fake a missing match.
elf_has_interp() {
    readelf -lW "$1" 2>/dev/null | grep 'INTERP' >/dev/null
}

# elf_pie_flag <file> - 0 when a FLAGS_1 dynamic entry carries PIE
elf_pie_flag() {
    readelf -dW "$1" 2>/dev/null | grep 'FLAGS_1' \
        | grep -E '(^|[[:space:]])PIE([[:space:]]|$)' >/dev/null
}

# elf_class <file> - prints exec, pie, lib or other (unreadable or
# not an ELF executable/shared object)
elf_class() {
    case $(elf_etype "$1") in
        EXEC) echo exec ;;
        DYN)
            if elf_has_interp "$1" || elf_pie_flag "$1"; then
                echo pie
            else
                echo lib
            fi ;;
        *) echo other ;;
    esac
}

# elf_executable <file> - 0 for an ELF executable (exec or pie class)
elf_executable() {
    case $(elf_class "$1") in
        exec|pie) return 0 ;;
        *) return 1 ;;
    esac
}

# elf_executables <build-dir> - print the build-relative paths of the
# ELF executables a build produced, sorted: regular files with the
# owner execute bit outside CMakeFiles/, classified by
# elf_executable. Shared by the symbols step and the scope step.
elf_executables() {
    local bd=$1 rel
    while IFS= read -r rel; do
        [ -n "$rel" ] && elf_executable "$bd/$rel" \
            && printf '%s\n' "$rel"
    done < <(cd "$bd" 2>/dev/null && find . -type d -name CMakeFiles \
        -prune -o -type f -perm -u+x -print \
        | sed 's|^\./||' | LC_ALL=C sort)
}
