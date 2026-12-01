/* Detector probe: shifting a 32-bit value by 40 bits.
 * Defect: value << 40 for unsigned int.
 * Expected: cppcheck - shiftTooManyBits; UBSan - "shift exponent 40
 * is too large".
 */
unsigned int shift40(unsigned int value) {
    return value << 40;
}

int main(void) {
    return (int)shift40(1u);
}
