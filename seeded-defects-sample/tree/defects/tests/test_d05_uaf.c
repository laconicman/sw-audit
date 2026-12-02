/* Test that triggers deliberate defect D05 (heap use-after-free)
   under ASan. Part of the fabricated sample; the defect is
   intentional - see seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the read after free is reported
       by ASan. */
    (void)def_uaf_read();
    return 0;
}
