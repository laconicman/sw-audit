#!/usr/bin/env bash
# tools/hardening.sh - ELF hardening facts from readelf: PIE, RELRO,
# stack protector, FORTIFY, NX. Prints one fixed-order line per fact
# for each file. Only readelf is needed. The executable/PIE
# classification is shared with the symbols step's scan through
# lib/elf.sh (sourced below; running this file as a script prints the
# facts).
set -uo pipefail

HDIR=$(CDPATH='' cd -P -- "$(dirname -- "$0")" 2>/dev/null && pwd -P) || {
    echo "hardening.sh: cannot resolve own directory" >&2
    exit 2
}
# shellcheck disable=SC1091
. "$HDIR/../lib/elf.sh"

if [ $# -eq 0 ]; then
    echo "usage: $0 <elf>..." >&2
    exit 2
fi

for f in "$@"; do
    echo "== $f"
    if [ ! -f "$f" ]; then
        echo "no file"
        continue
    fi

    ph=$(readelf -lW "$f" 2>/dev/null)
    dyn=$(readelf -dW "$f" 2>/dev/null)
    syms=$(readelf -sW "$f" 2>/dev/null)

    # pie: a DYN executable - an interpreter or the FLAGS_1 PIE flag
    # (static PIE has no interpreter); the shared classifier decides
    if [ "$(elf_class "$f")" = pie ]; then
        pie='yes'
    else
        pie='no'
    fi

    # relro: GNU_RELRO segment; full also needs BIND_NOW
    relro='none'
    if printf '%s\n' "$ph" | grep 'GNU_RELRO' >/dev/null; then
        relro='partial'
        if printf '%s\n' "$dyn" | grep 'BIND_NOW' >/dev/null \
            || { printf '%s\n' "$dyn" | grep 'FLAGS_1' \
                | grep -E '(^|[[:space:]])NOW([[:space:]]|$)' >/dev/null; }; then
            relro='full'
        fi
    fi

    # stack: the symbol table references __stack_chk_fail
    if printf '%s\n' "$syms" \
        | grep -E '__stack_chk_fail([^_A-Za-z0-9]|$)' >/dev/null; then
        stack='yes'
    else
        stack='no'
    fi

    # fortify: the symbol table references __*_chk functions
    if printf '%s\n' "$syms" \
        | grep -E '__[A-Za-z0-9_]*_chk([^_A-Za-z0-9]|$)' >/dev/null; then
        fortify='yes'
    else
        fortify='no'
    fi

    # nx: GNU_STACK segment without the E flag
    nx='no'
    gs=$(printf '%s\n' "$ph" | grep 'GNU_STACK' | sed -n '1p')
    if [ -n "$gs" ]; then
        flg=$(printf '%s\n' "$gs" | awk '{ print $(NF - 1) }')
        case $flg in
            *E*) ;;
            *) nx='yes' ;;
        esac
    fi

    printf 'pie: %s\n' "$pie"
    printf 'relro: %s\n' "$relro"
    printf 'stack: %s\n' "$stack"
    printf 'fortify: %s\n' "$fortify"
    printf 'nx: %s\n' "$nx"
done
