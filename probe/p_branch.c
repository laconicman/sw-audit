/* Detector probe: an if branch that never executes.
 * Defect: return 42 sits on a branch that is never taken; the line
 * carries the marker comment the step looks for.
 * Expected: gcovr coverage summary - this line is reported among the
 * never-executed lines.
 */
int main(void) {
    volatile int mode = 1;
    if (mode == 0) {
        return 42; /* NEVER EXECUTED */
    }
    return 0;
}
