// GET_SIGNATURE (doc/DESIGN.md 4.1, rule 5 of 4.4, 6.6 row 14).

#include <stdint.h>  // uint*_t

#include "io.h"

#include "crypto/lsf_dev.h"

#include "constants.h"
#include "get_signature.h"
#include "globals.h"
#include "op/op.h"
#include "sw.h"

int handler_get_signature(uint8_t chunk) {
    const uint8_t *sig;
    uint32_t       off = (uint32_t) chunk * SIG_CHUNK;
    uint32_t       len;

    if (chunk >= SIG_CHUNKS || off >= LSF_SIG_BYTES) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    // After the pending SIGN answered 0x9000 and until the next operation starts: nowhere else. The engine gives
    // the buffer only for a signature that verified, was approved and was counted.
    if (op_state() != OP_RELEASING) {
        return io_send_sw(SW_SEQUENCE);
    }
    sig = lsf_dev_signature(&G_dev);
    if (sig == NULL) {
        return io_send_sw(SW_SEQUENCE);
    }
    len = LSF_SIG_BYTES - off;
    return io_send_response_pointer(sig + off, len > SIG_CHUNK ? SIG_CHUNK : len, SWO_SUCCESS);
}
