/* Detector probe: a write past the end of a global array.
 * Defect: the loop with constant bounds writes elements[N] in an
 * N-element array.
 * Expected: cppcheck - arrayIndexOutOfBounds; AddressSanitizer -
 * global-buffer-overflow.
 */
static int elements[8];

int main(void) {
    for (int i = 0; i <= 8; ++i) {
        elements[i] = i;
    }
    return elements[0];
}
