/* Test that exercises deliberate defect D11's function with a valid
   buffer only - the defect needs a lying length byte, which only the
   stored fuzz crash input carries. Part of the fabricated sample; the
   defect is intentional - see seeded-defects-sample/DEFECTS.md. */
#include "defects.h"

#include <stdint.h>

int main(void) {
    /* buf[0] = 2 claims two payload bytes; indices 1..2 are read, all
       inside the four-byte buffer, so the run stays clean. */
    static const uint8_t buf[] = {2, 10, 20, 30};

    (void)def_fuzz_read(buf, sizeof(buf));
    return 0;
}
