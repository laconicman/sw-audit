#!/usr/bin/env bash
# tools/hardening.sh - ELF hardening facts from readelf: PIE, RELRO,
# stack protector, FORTIFY, NX. Prints one fixed-order line per fact
# for each file. Only readelf is needed.
set -uo pipefail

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

    hdr=$(readelf -h "$f" 2>/dev/null)
    ph=$(readelf -lW "$f" 2>/dev/null)
    dyn=$(readelf -dW "$f" 2>/dev/null)
    syms=$(readelf -sW "$f" 2>/dev/null)

    # pie: DYN type and an interpreter
    etype=$(printf '%s\n' "$hdr" | awk '$1 == "Type:" { print $2 }')
    interp=$(printf '%s\n' "$ph" | grep -c 'INTERP' || true)
    if [ "$etype" = "DYN" ] && [ "$interp" -gt 0 ]; then
        pie='yes'
    else
        pie='no'
    fi

    # relro: GNU_RELRO segment; full also needs BIND_NOW
    relro='none'
    if printf '%s\n' "$ph" | grep -q 'GNU_RELRO'; then
        relro='partial'
        if printf '%s\n' "$dyn" | grep -q 'BIND_NOW' \
            || { printf '%s\n' "$dyn" | grep 'FLAGS_1' | grep -qE '(^|[[:space:]])NOW([[:space:]]|$)'; }; then
            relro='full'
        fi
    fi

    # stack: the symbol table references __stack_chk_fail
    if printf '%s\n' "$syms" | grep -qE '__stack_chk_fail([^_A-Za-z0-9]|$)'; then
        stack='yes'
    else
        stack='no'
    fi

    # fortify: the symbol table references __*_chk functions
    if printf '%s\n' "$syms" | grep -qE '__[A-Za-z0-9_]*_chk([^_A-Za-z0-9]|$)'; then
        fortify='yes'
    else
        fortify='no'
    fi

    # nx: GNU_STACK segment without the E flag
    nx='no'
    gs=$(printf '%s\n' "$ph" | grep 'GNU_STACK' | head -1)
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
