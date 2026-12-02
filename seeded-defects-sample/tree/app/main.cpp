// Demo executable of the parcel-locker sample - product code of the
// fabricated tree used to verify sw-audit.
#include <cstdio>
#include <vector>

#include "locker/alloc.hpp"
#include "locker/locker.h"

int main() {
    std::vector<locker_compartment_t> comps = {
        {1, LOCKER_SIZE_S, 4, 6, 0},
        {2, LOCKER_SIZE_M, 3, 4, 1},
        {3, LOCKER_SIZE_L, 2, 2, 0},
    };
    locker::CompartmentAllocator alloc(comps);

    locker_pickup_t pickup;
    if (locker_register_pickup(&pickup, "PK-7Q2X5", 3, LOCKER_SIZE_L) != 0) {
        std::fprintf(stderr, "pickup rejected\n");
        return 1;
    }

    int idx = alloc.allocate(LOCKER_SIZE_M);
    if (idx < 0) {
        std::fprintf(stderr, "no compartment for parcel\n");
        return 1;
    }
    const locker_compartment_t &c = alloc.compartment(idx);
    std::printf("pickup %s stored in compartment %d\n", pickup.code, c.id);
    return 0;
}
