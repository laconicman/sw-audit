/* Detector probe: a read through a pointer after free.
 * Defect: dereferencing a pointer after the memory was freed.
 * Expected: gcc -fanalyzer - -Wanalyzer-use-after-free;
 * AddressSanitizer - heap-use-after-free.
 */
#include <stdlib.h>

int main(void) {
    int *data = malloc(sizeof(*data));
    if (data == NULL) {
        return 1;
    }
    *data = 42;
    free(data);
    volatile int sink = *data; /* read of freed memory */
    (void)sink;
    return 0;
}
