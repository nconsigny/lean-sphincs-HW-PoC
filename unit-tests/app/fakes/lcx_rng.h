#pragma once

// Stand-in for the SDK's lib_cxng/include/lcx_rng.h in the unit tests, implemented by fake_os.c.

#include "cx_fake.h"

void cx_rng_no_throw(uint8_t *buffer, size_t len);
