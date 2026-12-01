#include "check.h"
#include "defects.h"
#include "defects.hpp"

int main() {
    /* Static-defect carriers must be called with a false flag: the
       analysers see the calls, the runs skip the bodies. */
    CHECK(def_carriers(0) == 0);
    CHECK(locker::def_carriers_cpp(0) == 0);
    CHECK(def_cov_branch(5) == 10);
    return 0;
}
