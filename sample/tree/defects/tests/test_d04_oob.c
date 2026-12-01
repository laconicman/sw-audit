#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the heap out-of-bounds read is
       reported by ASan/UBSan. */
    (void)def_oob_read(9);
    return 0;
}
