#pragma once

#include <stdint.h>  // uint*_t

/**
 * GET_SIGNATURE (doc/DESIGN.md 4.1, rule 5 of 4.4): bytes [240 i, min(240 i + 240, 5646)) of the released
 * signature, 24 chunks, in any order and again. Only in OP_RELEASING, and only a signature the engine gives out
 * (verified, approved, counted); otherwise 0xB005. The caller has checked that chunk is 0 to 23.
 *
 * @return what the io_send_* of its answer returned.
 */
int handler_get_signature(uint8_t chunk);
