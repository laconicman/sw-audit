/* Product test of the locker C API - part of the fabricated sample
   tree used to verify sw-audit. */
#include "check.h"
#include "locker/locker.h"

int main(void) {
    locker_compartment_t c;
    locker_compartment_t comps[4];
    locker_pickup_t p;
    int idx;

    CHECK(locker_parse_spec("7:M:2:3", &c) == 0);
    CHECK(c.id == 7);
    CHECK(c.size == LOCKER_SIZE_M);
    CHECK(c.rows == 2);
    CHECK(c.cols == 3);
    CHECK(c.occupied == 0);

    CHECK(locker_parse_spec("not-a-spec", &c) != 0);
    CHECK(locker_parse_spec("8:X:1:1", &c) != 0);
    CHECK(locker_parse_spec("9:S:0:2", &c) != 0);
    CHECK(locker_parse_spec("1000:L:1:1", &c) != 0);
    CHECK(locker_parse_spec("5:S:2:3junk", &c) != 0);

    CHECK(locker_validate_code("PK-AB123") == 0);
    CHECK(locker_validate_code("PK-7Q2X5") == 0);
    CHECK(locker_validate_code("PK-AB1") != 0);
    CHECK(locker_validate_code("XX-AB12") != 0);
    CHECK(locker_validate_code("PK-AB!CD") != 0);
    CHECK(locker_validate_code(NULL) != 0);

    comps[0] = (locker_compartment_t){1, LOCKER_SIZE_S, 4, 6, 0};
    comps[1] = (locker_compartment_t){2, LOCKER_SIZE_M, 3, 4, 0};
    comps[2] = (locker_compartment_t){3, LOCKER_SIZE_L, 2, 2, 1};
    comps[3] = (locker_compartment_t){4, LOCKER_SIZE_M, 3, 4, 0};

    idx = locker_find_free(comps, 4, LOCKER_SIZE_S);
    CHECK(idx == 0);
    idx = locker_find_free(comps, 4, LOCKER_SIZE_M);
    CHECK(idx == 1);
    idx = locker_find_free(comps, 4, LOCKER_SIZE_L);
    CHECK(idx == -1);

    CHECK(locker_set_occupied(comps, 4, 1, 2) == 0);
    CHECK(comps[1].occupied == 1);
    CHECK(locker_set_occupied(comps, 4, 1, 99) != 0);
    idx = locker_find_free(comps, 4, LOCKER_SIZE_M);
    CHECK(idx == 3);

    CHECK(locker_register_pickup(&p, "PK-AB123", 7, LOCKER_SIZE_M) == 0);
    CHECK(p.compartment_id == 7);
    CHECK(p.size == LOCKER_SIZE_M);
    CHECK(locker_register_pickup(&p, "bad", 7, LOCKER_SIZE_M) != 0);
    CHECK(locker_register_pickup(&p, "PK-AB123", -1, LOCKER_SIZE_M) != 0);

    return 0;
}
