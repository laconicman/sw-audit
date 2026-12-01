/* Detector probe: arithmetic on a void * pointer.
 * Defect: addition on void *.
 * Expected: gcc -Wpedantic - -Wpointer-arith.
 */
int main(void) {
    static char buffer[16];
    void *p = buffer;
    p = p + 1; /* arithmetic on void * */
    return p != buffer;
}
