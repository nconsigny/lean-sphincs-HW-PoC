#pragma once

#include "parser.h"  // command_t

#include "types.h"

/**
 * What the last receive took, by its packet type, G_io_rx_buffer[0] (doc/DESIGN.md 7.5): RX_EVENT for an event of
 * the secure element or of the SEPROXYHAL, RX_APDU for the three APDU types this build can receive (raw, which is
 * what Speculos sends, USB HID and WebUSB), RX_OTHER for anything else.
 */
rx_kind_e rx_kind(void);

/**
 * Checks CLA, INS, P1, P2 and Lc, and calls the handler (4.1, 4.4, 4.5). Rule 2 of 4.4 first: any command but a
 * SIGN_TX wipes a SIGN_TX reception in progress. Rule 5: a SIGN_TX first chunk, SIGN_HASH, GENERATE_KEY and
 * GET_PUBLIC_KEY with P1 = 1 wipe a released signature before anything else. Called only while no answer is owed.
 *
 * @return what the handler's io_send_* returned: zero or positive on success, negative on an I/O error.
 */
int apdu_dispatcher(const command_t *cmd);
