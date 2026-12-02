// Deliberate-defect overlay (C++): seeded defects S07 and S10.
// Part of the fabricated sample used to verify sw-audit; the defects
// are intentional and listed in seeded-defects-sample/DEFECTS.md.
#include "defects.hpp"

#include <cstddef>
#include <string>
#include <utility>

namespace locker {

int def_move_uaf(void) {
    std::string code = "PK-00001";
    std::string moved = std::move(code);
    /* deliberate defect: S07 - 'code' is used after being moved from */
    return static_cast<int>(code.size()) + static_cast<int>(moved.size());
}

bool def_null_literal(const char *s) {
    /* deliberate defect: S10 - NULL used as a null pointer in C++ */
    return s == NULL;
}

int def_carriers_cpp(int flag) {
    if (!flag) {
        return 0;
    }
    (void)def_move_uaf();
    (void)def_null_literal("PK-00001");
    return 0;
}

} // namespace locker
