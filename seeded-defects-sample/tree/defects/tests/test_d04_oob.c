/* Test that triggers deliberate defect D04 (heap out-of-bounds read)
   under the sanitizers. Part of the fabricated sample; the defect is
   intentional - see seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the heap out-of-bounds read is
       reported by ASan/UBSan. */
    (void)def_oob_read(9);
    return 0;
}
