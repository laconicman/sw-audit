/* Parcel-locker compartment logic - product code of the fabricated
   sample tree used to verify sw-audit. */
#include "locker/locker.h"

#include <ctype.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* strtol-based "%d" for the spec parser: skips leading whitespace,
   fails when no digits follow, range-checked to int. */
static int next_int(const char **cur, int *out) {
    char *end = NULL;
    long v = strtol(*cur, &end, 10);
    if (end == *cur || v < INT_MIN || v > INT_MAX) {
        return -1;
    }
    *out = (int)v;
    *cur = end;
    return 0;
}

int locker_parse_spec(const char *spec, locker_compartment_t *out) {
    int id = 0, rows = 0, cols = 0;
    char size_ch = 0;
    locker_size_t size;
    const char *cur;

    if (spec == NULL || out == NULL) {
        return -1;
    }
    cur = spec;
    if (next_int(&cur, &id) != 0 || *cur != ':') {
        return -1;
    }
    cur++;
    /* the size letter is exactly one char, like sscanf's %c */
    if (*cur == '\0') {
        return -1;
    }
    size_ch = *cur++;
    if (*cur != ':') {
        return -1;
    }
    cur++;
    if (next_int(&cur, &rows) != 0 || *cur != ':') {
        return -1;
    }
    cur++;
    if (next_int(&cur, &cols) != 0 || *cur != '\0') {
        return -1;
    }
    switch (size_ch) {
    case 'S':
        size = LOCKER_SIZE_S;
        break;
    case 'M':
        size = LOCKER_SIZE_M;
        break;
    case 'L':
        size = LOCKER_SIZE_L;
        break;
    default:
        return -1;
    }
    if (id < 0 || id > LOCKER_MAX_ID || rows < 1 || rows > 16
        || cols < 1 || cols > 16) {
        return -1;
    }
    out->id = id;
    out->size = size;
    out->rows = rows;
    out->cols = cols;
    out->occupied = 0;
    return 0;
}

int locker_validate_code(const char *code) {
    size_t i, len;

    if (code == NULL) {
        return -1;
    }
    len = strlen(code);
    if (len != LOCKER_CODE_LEN) {
        return -1;
    }
    if (code[0] != 'P' || code[1] != 'K' || code[2] != '-') {
        return -1;
    }
    for (i = 3; i < len; i++) {
        if (!isalnum((unsigned char)code[i])) {
            return -1;
        }
    }
    return 0;
}

int locker_find_free(const locker_compartment_t *comps, int n,
                     locker_size_t size) {
    int i, best = -1;

    if (comps == NULL || n <= 0 || size < 0 || size >= LOCKER_SIZE_CLASSES) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        const locker_compartment_t *c = &comps[i];
        if (c->occupied || (int)c->size < (int)size) {
            continue;
        }
        if (best < 0 || c->size < comps[best].size) {
            best = i;
        }
    }
    return best;
}

int locker_set_occupied(locker_compartment_t *comps, int n,
                        bool occupied, int id) {
    int i;

    if (comps == NULL || n <= 0) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (comps[i].id == id) {
            comps[i].occupied = occupied ? 1 : 0;
            return 0;
        }
    }
    return -1;
}

int locker_register_pickup(locker_pickup_t *p, const char *code,
                           int compartment_id, locker_size_t size) {
    size_t i, len;

    if (p == NULL || locker_validate_code(code) != 0) {
        return -1;
    }
    if (compartment_id < 0 || compartment_id > LOCKER_MAX_ID
        || size < 0 || size >= LOCKER_SIZE_CLASSES) {
        return -1;
    }
    len = strlen(code);
    if (len >= sizeof(p->code)) {
        return -1;
    }
    for (i = 0; i <= len; i++) {
        p->code[i] = code[i];
    }
    p->compartment_id = compartment_id;
    p->size = size;
    return 0;
}
