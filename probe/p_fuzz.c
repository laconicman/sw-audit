/* Detector probe: a heap out-of-bounds read past a malloc'd buffer.
 * Defect: the first input byte selects the offset read of an
 * 8-byte buffer; offsets 8..15 land in the redzone.
 * Expected: AddressSanitizer - heap-buffer-overflow (the replay
 * detector of the fuzz step).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t   n = size ? data[0] % 16 : 0;
    uint8_t *buf = malloc(8);
    uint8_t  v;

    if (buf == NULL) {
        return 0;
    }
    memset(buf, 0, 8);
    /* deliberate defect: read past the 8-byte allocation */
    v = buf[n];
    free(buf);
    return v;
}
