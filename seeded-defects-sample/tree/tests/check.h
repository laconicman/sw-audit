/* Minimal CHECK macro shared by the sample's product tests - part of
   the fabricated sample tree used to verify sw-audit. */
#ifndef LOCKER_CHECK_H
#define LOCKER_CHECK_H

#include <stdio.h>

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,          \
                    __LINE__, #cond);                                      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

#endif
