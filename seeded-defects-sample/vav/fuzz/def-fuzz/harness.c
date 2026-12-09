/* Fuzz harness for def_fuzz_read (deliberate defect D11): the input
 * is the buffer itself - its first byte is the claimed length the
 * function trusts. Part of the fabricated sample; see
 * seeded-defects-sample/DEFECTS.md. */
#include <stdint.h>
#include <stddef.h>

int def_fuzz_read(const uint8_t *buf, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)def_fuzz_read(data, size);
    return 0;
}
