/* Linked into every fuzz target binary as ${SWA_DRIVER}: a constructor
 * that marks the process non-dumpable before main() runs.
 *
 * On hosts whose core_pattern pipes core dumps to a handler program
 * (a '|' entry), the kernel runs the handler on every crash even
 * when the core size limit is zero; the crash then takes far longer
 * than the fuzzer's execution timeout and is counted as a timeout
 * instead of a crash. Marking the process non-dumpable avoids that
 * without touching the host; the flag is inherited across fork, so
 * it covers the children of the fuzzer's fork server.
 */

#ifdef __linux__
#include <sys/prctl.h>

#if defined(__GNUC__) || defined(__clang__)
__attribute__((constructor))
#endif
static void sw_audit_no_dump(void)
{
    (void)prctl(PR_SET_DUMPABLE, 0);
}
#endif
