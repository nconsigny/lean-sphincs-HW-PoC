#pragma once

// Stand-in for the SDK's lib_cxng/include/lcx_sha3.h in the unit tests: cx_keccak_256_hash, implemented by
// fake_os.c with the engine's sponge (doc/DESIGN.md 12.2).

#include "cx_fake.h"

#define CX_KECCAK_256_SIZE 32

cx_err_t cx_keccak_256_hash(const uint8_t *in, size_t in_len, uint8_t digest[static CX_KECCAK_256_SIZE]);
