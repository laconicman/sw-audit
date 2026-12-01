/* Detector probe: an unused function and an always-false condition.
 * Defect: a function with no callers and a condition that is never
 * true.
 * Expected: cppcheck - unusedFunction and knownConditionTrueFalse.
 */
int never_called(int value) {
    return value + 1;
}

int main(void) {
    int state = 5;
    if (state == 6) { /* condition is always false */
        state = 7;
    }
    return state;
}
