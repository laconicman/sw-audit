#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the signed overflow is reported by
       UBSan. */
    (void)def_signed_overflow(2147483647, 1);
    return 0;
}
