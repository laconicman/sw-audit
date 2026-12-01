#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the unreleased allocation is
       reported by LeakSanitizer at exit. */
    (void)def_leak();
    return 0;
}
