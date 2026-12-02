#ifndef LOCKER_DEFECTS_HPP
#define LOCKER_DEFECTS_HPP

namespace locker {

/* C++ static defects, reachable only via def_carriers_cpp(0). */
int def_move_uaf(void);
int def_carriers_cpp(int flag);

} // namespace locker

#endif
