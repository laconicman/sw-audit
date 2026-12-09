/* Fuzz harness for pool_sum: the input is a sequence of native
 * ints; their sum is computed. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int32_t pool_sum(const int32_t *values, int count);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t   count = size / sizeof(int32_t);
    int32_t *values = malloc(count * sizeof(int32_t) + 1);
    size_t   i;

    if (values == NULL) {
        return 0;
    }
    for (i = 0; i < count; ++i) {
        memcpy(&values[i], data + i * sizeof(int32_t),
               sizeof(int32_t));
    }
    pool_sum(values, (int)count);
    free(values);
    return 0;
}
