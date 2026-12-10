#pragma once

#include <stdint.h>  // uint*_t

#include "crypto/lsf.h"  // LSF_MSG_BYTES

/**
 * SIGN_HASH (doc/DESIGN.md 4.1, 5.3): a raw 36-byte m, blind signing. In this order: an m of the device-derived
 * class (m[32..34) = "LS") is refused, 0xB00B; with the blind-signing setting off the answer is 0xB00A at once,
 * and then the choice screen of 9.5; then as SIGN_TX: the request is checked (op_sign_start) and the review shown,
 * the answer deferred.
 *
 * @param[in] data  the 36 bytes of m, still in the APDU buffer: copied before anything else.
 *
 * @return what the io_send_* of its answer returned; 0 when the answer is deferred.
 */
int handler_sign_hash(const uint8_t data[LSF_MSG_BYTES]);
