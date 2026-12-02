// Product test of the C++ compartment allocator - part of the
// fabricated sample tree used to verify sw-audit.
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
    // only the Medium compartment is free: the Small parcel falls
    // back to the smallest compartment that still fits
    CHECK(alloc.allocate(LOCKER_SIZE_S) == 1);
    CHECK(!alloc.release(99));
    CHECK(alloc.compartment(0).id == 1);
    CHECK(alloc.release(2));
    CHECK(alloc.release(3));
    // Medium and Large are free now: a Medium parcel takes the exact
    // Medium compartment rather than the larger Large one
    CHECK(alloc.allocate(LOCKER_SIZE_M) == 1);
    // only Large is left, so a Small parcel falls back to it
    CHECK(alloc.allocate(LOCKER_SIZE_S) == 2);
    return 0;
}
