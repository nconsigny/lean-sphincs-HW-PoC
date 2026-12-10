#pragma once

#include "parser.h"  // command_t

/**
 * SIGN_TX (doc/DESIGN.md 4.1, 4.4, 5.1, 5.2): one chunk of the transaction. P1 is the chunk's index, P2 0x80 when
 * more follow and 0x00 for the last. Not last: answers 0x9000 with no data. Last: the payload is parsed (0x6A80 if
 * it does not parse), its display strings are made, m = Keccak-256(payload) || "LST" 0x01 is computed with the OS,
 * the reception is wiped, the request is checked (op_sign_start: 0xB007, 0xB00C, 0xB001, 0xB002 before any screen)
 * and the review is shown; the answer is deferred. Nothing is computed with the secret key before the last chunk
 * is in and the whole payload has parsed.
 *
 * @return what the io_send_* of its answer returned; 0 when the answer is deferred.
 */
int handler_sign_tx(const command_t *cmd);
