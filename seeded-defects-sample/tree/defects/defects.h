/* Declarations of the C deliberate-defect overlay - part of the
   fabricated sample used to verify sw-audit; see seeded-defects-sample/DEFECTS.md. */
#ifndef LOCKER_DEFECTS_H
#define LOCKER_DEFECTS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Dynamic defects: silent in release/coverage builds, reported by the
   sanitizers when the dedicated tests run them. */
int def_unused_var(int x);
int def_sign_compare(int idx);
int def_fallthrough(int x);
int def_oob_read(int idx);
int def_uaf_read(void);
int def_leak(void);
unsigned def_shift_wide(unsigned x);
int def_signed_overflow(int a, int b);
int def_cov_branch(int x);
int def_cov_never_called(void);
int def_fuzz_read(const uint8_t *buf, size_t len);

/* Static defects: bodies reachable only through the carriers below,
   which tests call with flag == 0 so analysers see the calls while the
   runs skip the bodies. */
int def_div_zero(int a, int b);
int def_const_oob(void);
void def_double_free(void);
int def_null_deref(void);
int def_errpath_leak(int fail);
void def_wrong_size_copy(void);
int def_index_offbyone(int i);

int def_carriers(int flag);

#ifdef __cplusplus
}
#endif

#endif
