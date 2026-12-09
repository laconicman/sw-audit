/* Minimal fixture program for sw-audit CLI tests. */
#include <stdint.h>

#include "pool.h"

int main(void)
{
    const int32_t values[] = {1, 2, 3};

    return pool_sum(values, 3) == 6 ? 0 : 1;
}
