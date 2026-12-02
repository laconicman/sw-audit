// Public C++ allocator API of the parcel-locker library - product
// code of the fabricated sample tree used to verify sw-audit.
#ifndef LOCKER_ALLOC_HPP
#define LOCKER_ALLOC_HPP

#include <cstddef>
#include <vector>

#include "locker/locker.h"

namespace locker {

class CompartmentAllocator {
public:
    explicit CompartmentAllocator(
        std::vector<locker_compartment_t> compartments);

    /* Index of the smallest free compartment that fits size, or -1;
       the chosen compartment is marked occupied. */
    int allocate(locker_size_t size);
    bool release(int compartment_id);
    const locker_compartment_t &compartment(int index) const;
    std::size_t size() const { return compartments_.size(); }

private:
    std::vector<locker_compartment_t> compartments_;
};

} // namespace locker

#endif
