/* Test that triggers deliberate defect D06 (memory leak) under
   LeakSanitizer. Part of the fabricated sample; the defect is
   intentional - see seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the unreleased allocation is
       reported by LeakSanitizer at exit. */
    (void)def_leak();
    return 0;
}
