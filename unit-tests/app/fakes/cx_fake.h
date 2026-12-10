#pragma once

// The few SDK types and constants the app's platform code uses, for the host build of the unit tests
// (doc/DESIGN.md 12.2). The values are the SDK's (lib_cxng/include/lcx_errors.h, include/ox_ec.h).

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t

typedef uint32_t cx_err_t;
#define CX_OK             0x00000000u
#define CX_INTERNAL_ERROR 0xFFFFFF85u

typedef enum { CX_CURVE_SECP256K1 = 0x21 } cx_curve_t;
