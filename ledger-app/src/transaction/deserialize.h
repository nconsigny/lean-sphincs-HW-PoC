#pragma once

#include "buffer.h"  // lib_standard_app: the one SDK header of the transaction code (doc/DESIGN.md 5.1)

#include "tx_types.h"

/**
 * Parse a transaction "LSTX version 1" (doc/DESIGN.md 5.1).
 *
 * The payload is buf->ptr[buf->offset .. buf->size). It is accepted only if it is at most MAX_TX_LEN bytes,
 * every field is there and valid, and the memo ends exactly at buf->size. Nothing is written to the payload.
 *
 * @param[in, out] buf
 *   The payload; its offset is moved past what was read.
 * @param[out]     tx
 *   The parsed transaction; all zero (NULL pointers) when the result is not PARSING_OK.
 *
 * @return PARSING_OK, or the first error found.
 */
parser_status_e transaction_deserialize(buffer_t *buf, transaction_t *tx);
