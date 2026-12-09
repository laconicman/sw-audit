/* Pool of integers: a tiny library for the minimal fixture. */
#include "pool.h"

int32_t pool_sum(const int32_t *values, int count)
{
    int32_t sum = 0;
    int     i;

    for (i = 0; i < count; ++i) {
        sum += values[i];
    }
    return sum;
}
