#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the too-wide shift is reported by
       UBSan. */
    (void)def_shift_wide(1);
    return 0;
}
