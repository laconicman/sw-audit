// Declarations of the C++ deliberate-defect overlay - part of the
// fabricated sample used to verify sw-audit; see seeded-defects-sample/DEFECTS.md.
#ifndef LOCKER_DEFECTS_HPP
#define LOCKER_DEFECTS_HPP

namespace locker {

/* C++ static defects, reachable only via def_carriers_cpp(0). */
int def_move_uaf(void);
bool def_null_literal(const char *s);
int def_carriers_cpp(int flag);

} // namespace locker

#endif
