/* Test that triggers deliberate defect D07 (shift exponent >= width)
   under UBSan. Part of the fabricated sample; the defect is
   intentional - see seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the too-wide shift is reported by
       UBSan. */
    (void)def_shift_wide(1);
    return 0;
}
