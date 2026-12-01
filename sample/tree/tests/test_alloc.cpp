#include "check.h"
#include "locker/alloc.hpp"

#include <vector>

int main() {
    std::vector<locker_compartment_t> comps = {
        {1, LOCKER_SIZE_S, 4, 6, 0},
        {2, LOCKER_SIZE_M, 3, 4, 0},
        {3, LOCKER_SIZE_L, 2, 2, 0},
    };
    locker::CompartmentAllocator alloc(comps);

    CHECK(alloc.size() == 3);
    CHECK(alloc.allocate(LOCKER_SIZE_L) == 2);
    CHECK(alloc.allocate(LOCKER_SIZE_S) == 0);
    CHECK(alloc.allocate(LOCKER_SIZE_M) == 1);
    CHECK(alloc.allocate(LOCKER_SIZE_S) == -1);
    CHECK(alloc.release(2));
    CHECK(alloc.allocate(LOCKER_SIZE_S) == 1);
    CHECK(!alloc.release(99));
    CHECK(alloc.compartment(0).id == 1);
    return 0;
}
