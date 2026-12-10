#pragma once

#include <stdint.h>  // uint*_t

#include "op/op.h"  // op_req_e

/**
 * The status word of an engine result (doc/DESIGN.md 4.2, "From an engine result to a status word").
 *
 * @param[in] r    a result of the engine (lsf_dev.h: LSF_ERR_*, or a value that is not an error where one was
 *                 expected: LSF_OK, LSF_MORE or LSF_WAIT after approval)
 * @param[in] req  the request it answers: REQ_SIGN_TX or REQ_SIGN_HASH (and REQ_PUBKEY), REQ_KEYGEN, or REQ_NONE
 *                 for the test commands of CLA 0xE1
 *
 * @return the status word; a result that is not an error in the table gives SW_FAULT (0xB003).
 */
uint16_t sw_of(int r, op_req_e req);
