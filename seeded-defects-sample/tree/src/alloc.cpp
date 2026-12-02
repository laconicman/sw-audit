#include "locker/alloc.hpp"

#include <utility>

namespace locker {

CompartmentAllocator::CompartmentAllocator(
    std::vector<locker_compartment_t> compartments)
    : compartments_(std::move(compartments)) {}

int CompartmentAllocator::allocate(locker_size_t size) {
    int best = -1;
    std::size_t i;

    for (i = 0; i < compartments_.size(); i++) {
        const locker_compartment_t &c = compartments_[i];
        if (c.occupied || static_cast<int>(c.size) < static_cast<int>(size)) {
            continue;
        }
        if (best < 0 || c.size < compartments_[best].size) {
            best = static_cast<int>(i);
        }
    }
    if (best >= 0) {
        compartments_[best].occupied = 1;
    }
    return best;
}

bool CompartmentAllocator::release(int compartment_id) {
    std::size_t i;

    for (i = 0; i < compartments_.size(); i++) {
        if (compartments_[i].id == compartment_id) {
            compartments_[i].occupied = 0;
            return true;
        }
    }
    return false;
}

const locker_compartment_t &
CompartmentAllocator::compartment(int index) const {
    return compartments_.at(static_cast<std::size_t>(index));
}

} // namespace locker
