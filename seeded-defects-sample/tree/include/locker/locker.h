/* Public C API of the parcel-locker library - product code of the
   fabricated sample tree used to verify sw-audit. */
#ifndef LOCKER_LOCKER_H
#define LOCKER_LOCKER_H

#include <stdbool.h>

#define LOCKER_MAX_ID 999
#define LOCKER_CODE_LEN 8

typedef enum {
    LOCKER_SIZE_S = 0,
    LOCKER_SIZE_M,
    LOCKER_SIZE_L,
    LOCKER_SIZE_CLASSES
} locker_size_t;

typedef struct {
    int id;
    locker_size_t size;
    int rows;
    int cols;
    int occupied;
} locker_compartment_t;

typedef struct {
    char code[LOCKER_CODE_LEN + 1];
    int compartment_id;
    locker_size_t size;
} locker_pickup_t;

#ifdef __cplusplus
extern "C" {
#endif

/* Parse "<id>:<S|M|L>:<rows>:<cols>" into a compartment record. */
int locker_parse_spec(const char *spec, locker_compartment_t *out);

/* A pickup code is "PK-" followed by LOCKER_CODE_LEN - 3 alnum chars. */
int locker_validate_code(const char *code);

/* Index of the smallest free compartment that fits size, or -1. */
int locker_find_free(const locker_compartment_t *comps, int n,
                     locker_size_t size);

/* Set the occupied flag of the compartment with the given id. */
int locker_set_occupied(locker_compartment_t *comps, int n,
                        bool occupied, int id);

/* Fill a pickup record; returns 0 on success, -1 on bad input. */
int locker_register_pickup(locker_pickup_t *p, const char *code,
                           int compartment_id, locker_size_t size);

#ifdef __cplusplus
}
#endif

#endif
