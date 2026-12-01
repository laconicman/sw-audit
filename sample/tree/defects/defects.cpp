#include "defects.hpp"

#include <string>
#include <utility>

namespace locker {

int def_move_uaf(void) {
    std::string code = "PK-00001";
    std::string moved = std::move(code);
    /* deliberate defect: S07 - 'code' is used after being moved from */
    return static_cast<int>(code.size()) + static_cast<int>(moved.size());
}

int def_carriers_cpp(int flag) {
    if (!flag) {
        return 0;
    }
    (void)def_move_uaf();
    return 0;
}

} // namespace locker
