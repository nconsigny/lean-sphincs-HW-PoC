#pragma once

#include <stdint.h>  // uint*_t

/**
 * GENERATE_KEY (doc/DESIGN.md 4.1, 8.2). Never without a confirmation on the device: the table of 8.2 decides from
 * the key state (8.4) and P1 between a status word at once and a consent (new, resume, replace stored, destroy and
 * replace); with a consent the answer is deferred, and the key generation starts only when the user accepts.
 * A TEST build answers 0xB006: it never makes a key from a device secret.
 *
 * @param[in] p1  0: no usable key yet; 1: destroy the stored key and make a new one (flash-seed builds only). The
 *                caller has checked that it is 0 or 1.
 *
 * @return what the io_send_* of its answer returned; 0 when the answer is deferred.
 */
int handler_generate_key(uint8_t p1);
