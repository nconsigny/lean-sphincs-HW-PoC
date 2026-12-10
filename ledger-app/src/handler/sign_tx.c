// SIGN_TX (doc/DESIGN.md 4.1, 4.4, 5.1, 5.2, 9.5).

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy, explicit_bzero

#include "io.h"
#include "buffer.h"
#include "lcx_sha3.h"  // cx_keccak_256_hash

#include "apdu/reassembly.h"
#include "crypto/lsf.h"  // LSF_MSG_BYTES
#include "op/op.h"
#include "sign_tx.h"
#include "sw.h"
#include "transaction/deserialize.h"
#include "transaction/tx_types.h"
#include "types.h"
#include "ui/display.h"

#define TX_HASH_BYTES 32u
LSF_STATIC_ASSERT(TX_HASH_BYTES + TX_DOMAIN_WORD_LEN == LSF_MSG_BYTES && TX_HASH_BYTES == CX_KECCAK_256_SIZE,
                  m_is_the_hash_of_the_payload_and_the_domain_word);

// The message m of 5.2: m[0..32) = Keccak-256(T) with the OS, its result checked; m[32..36) = the domain word of
// LSTX version 1. The host never supplies m.
static bool derive_m(const uint8_t *T, size_t len, uint8_t m[LSF_MSG_BYTES]) {
    static const uint8_t domain[TX_DOMAIN_WORD_LEN] = TX_DOMAIN_WORD;
    if (cx_keccak_256_hash(T, len, m) != CX_OK) {
        explicit_bzero(m, LSF_MSG_BYTES);
        return false;
    }
    memcpy(m + TX_HASH_BYTES, domain, TX_DOMAIN_WORD_LEN);
    return true;
}

int handler_sign_tx(const command_t *cmd) {
    const uint8_t *T = NULL;
    size_t         len = 0;
    buffer_t       buf;
    transaction_t  tx;
    uint8_t        m[LSF_MSG_BYTES];
    bool           shown, hashed;

    // The chunk is copied out of the APDU buffer by the reception (4.4 rule 7).
    switch (rx_push(INS_SIGN_TX, cmd->p1, cmd->p2, cmd->data, cmd->lc, &T, &len)) {
        case RX_MORE:
            return io_send_sw(SWO_SUCCESS);
        case RX_ERR_P1P2:
            return io_send_sw(SWO_INCORRECT_P1_P2);
        case RX_ERR_LENGTH:
            return io_send_sw(SWO_WRONG_DATA_LENGTH);
        case RX_COMPLETE:
            break;
        default:
            rx_reset();
            return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    // The last chunk is in and the reception is closed: the whole payload, parsed.
    buf.ptr = (uint8_t *) T;  // buffer_t has no const pointer; the parser never writes the payload
    buf.size = len;
    buf.offset = 0;
    if (transaction_deserialize(&buf, &tx) != PARSING_OK) {
        rx_reset();
        return io_send_sw(SWO_INCORRECT_DATA);
    }
    // What needs the payload, before it is wiped: the display strings (tx points into it) and m.
    shown = ui_transaction_prepare(&tx);
    hashed = shown && derive_m(T, len, m);
    explicit_bzero(&tx, sizeof(tx));
    rx_reset();
    if (!shown) {
        return io_send_sw(SWO_INCORRECT_DATA);  // never a review with a part missing
    }
    if (!hashed) {
        ui_display_wipe();
        return io_send_sw(SW_FAULT);
    }
    // The request is checked and the signature begun (the seed, the key, the lifetime); an error is answered at
    // once, with no screen.
    if (op_sign_start(REQ_SIGN_TX, m) == SWO_SUCCESS) {
        ui_transaction_review();
    }
    explicit_bzero(m, sizeof(m));
    return 0;
}
