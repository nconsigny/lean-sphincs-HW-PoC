#pragma once

// Stand-in for the SDK's include/os_seed.h in the unit tests: the SLIP-21 mode and a plain declaration of the
// derivation call (a static inline wrapper of a syscall in the SDK), implemented by fake_os.c.

#include "cx_fake.h"

#define HDW_NORMAL         0
#define HDW_ED25519_SLIP10 1
#define HDW_SLIP21         2

cx_err_t os_derive_bip32_with_seed_no_throw(unsigned int derivation_mode, cx_curve_t curve, const unsigned int *path,
                                            unsigned int path_len, unsigned char raw_privkey[static 64],
                                            unsigned char *chain_code, unsigned char *seed, unsigned int seed_len);
