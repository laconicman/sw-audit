/* Deliberate-defect overlay (C): seeded defects D01-D11 and S01-S09.
   Part of the fabricated sample used to verify sw-audit; the defects
   are intentional and listed in seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    char code[16];
    int id;
} def_record_t;

/* --- dynamic defects ------------------------------------------------- */

int def_unused_var(int x) {
    /* deliberate defect: D01 - value computed but never used */
    int unused = x * 3 + 1;
    return x + 1;
}

int def_sign_compare(int idx) {
    static const int kSlots[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    /* deliberate defect: D02 - signed index vs unsigned bound */
    if (idx < sizeof(kSlots) / sizeof(kSlots[0])) {
        return kSlots[idx];
    }
    return -1;
}

int def_fallthrough(int x) {
    int r = 0;
    switch (x) {
    case 1:
        r += 1;
        /* deliberate defect: D03 - missing break */
    case 2:
        r += 2;
        break;
    case 3:
        r += 4;
        break;
    default:
        r = -1;
        break;
    }
    return r;
}

int def_oob_read(int idx) {
    int *buf = malloc(4 * sizeof(int));
    int v;
    if (buf == NULL) {
        return -1;
    }
    buf[0] = 1;
    buf[1] = 2;
    buf[2] = 3;
    buf[3] = 4;
    /* deliberate defect: D04 - read past the end of the heap buffer */
    v = buf[idx];
    free(buf);
    return v;
}

int def_uaf_read(void) {
    int *buf = malloc(2 * sizeof(int));
    int v;
    if (buf == NULL) {
        return -1;
    }
    buf[0] = 11;
    buf[1] = 22;
    free(buf);
    /* deliberate defect: D05 - read after free */
    v = buf[0];
    return v;
}

int def_leak(void) {
    char *p = malloc(64);
    if (p == NULL) {
        return -1;
    }
    p[0] = 'x';
    /* deliberate defect: D06 - allocation never released */
    return p[0];
}

unsigned def_shift_wide(unsigned x) {
    /* deliberate defect: D07 - shift count wider than the type */
    return x << 33;
}

int def_signed_overflow(int a, int b) {
    /* deliberate defect: D08 - signed addition may overflow */
    return a + b;
}

int def_cov_branch(int x) {
    /* deliberate defect: D09 - the else side is never taken by tests */
    if (x > 0) {
        return x * 2;
    } else {
        return -x;
    }
}

int def_cov_never_called(void) {
    /* deliberate defect: D10 - no caller anywhere in the tree */
    return 42;
}

int def_fuzz_read(const uint8_t *buf, size_t len) {
    size_t  n, i;
    uint8_t acc = 0;

    if (len < 1) {
        return -1;
    }
    /* deliberate defect: D11 - trusts the length byte inside the
       buffer over the real length, so a lying first byte reads past
       the end */
    n = buf[0];
    for (i = 1; i <= n; ++i) {
        acc += buf[i];
    }
    return (int)acc;
}

/* --- static defects -------------------------------------------------- */

int def_div_zero(int a, int b) {
    /* deliberate defect: S01 - division by zero when b == 0 */
    return a / b;
}

int def_const_oob(void) {
    static const int table[4] = {10, 20, 30, 40};
    /* deliberate defect: S02 - constant index past the array end */
    return table[9];
}

void def_double_free(void) {
    int *p = malloc(sizeof(int));
    if (p == NULL) {
        return;
    }
    *p = 1;
    free(p);
    /* deliberate defect: S03 - second free of the same pointer */
    free(p);
}

int def_null_deref(void) {
    int *p = NULL;
    /* deliberate defect: S04 - dereference of a null pointer */
    return *p;
}

int def_errpath_leak(int fail) {
    char *buf = malloc(32);
    if (buf == NULL) {
        return -1;
    }
    if (fail) {
        /* deliberate defect: S05 - error path returns without free */
        return -1;
    }
    free(buf);
    return 0;
}

/* deliberate defect: S06 - static function nobody calls */
static int def_unused_function(void) {
    return 7;
}

void def_wrong_size_copy(void) {
    def_record_t rec;
    char small[8];
    memset(&rec, 0, sizeof(rec));
    rec.id = 5;
    /* deliberate defect: S08 - copies the record size into a smaller
       destination buffer */
    memcpy(small, &rec, sizeof(rec));
    (void)small;
}

int def_index_offbyone(int i) {
    int vals[8];
    int k;
    for (k = 0; k < 8; k++) {
        vals[k] = k;
    }
    /* deliberate defect: S09 - '<=' lets i == 8 through, one past the
       last valid index */
    if (i >= 0 && i <= 8) {
        return vals[i];
    }
    return -1;
}

int def_carriers(int flag) {
    if (!flag) {
        return 0;
    }
    (void)def_div_zero(10, 0);
    (void)def_const_oob();
    def_double_free();
    (void)def_null_deref();
    (void)def_errpath_leak(1);
    def_wrong_size_copy();
    (void)def_index_offbyone(8);
    return 0;
}
