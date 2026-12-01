#include "defects.h"

int main(void) {
    /* Runs clean without sanitizers; the read after free is reported
       by ASan. */
    (void)def_uaf_read();
    return 0;
}
