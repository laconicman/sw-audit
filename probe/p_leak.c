/* Detector probe: a memory leak on the executed error branch.
 * Defect: malloc without free when the error path is taken.
 * Expected: gcc -fanalyzer - -Wanalyzer-malloc-leak; LeakSanitizer -
 * "detected memory leaks".
 */
#include <stdlib.h>

static int process(int fail) {
    int *data = malloc(sizeof(*data));
    if (data == NULL) {
        return 1;
    }
    if (fail) {
        return 2; /* leak: data is not freed */
    }
    free(data);
    return 0;
}

int main(void) {
    return process(1);
}
