// The split reception (doc/DESIGN.md 4.4 rule 1; the idea of Ledger's app-boilerplate, src/apdu/dispatcher.c,
// with the chunk index checked, the buffer wiped on every error and closed after the last chunk). Portable: no
// SDK header.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy, memset

#include "reassembly.h"

static struct {
    uint8_t buf[MAX_TX_LEN];
    size_t  len;     // bytes received, at most MAX_TX_LEN
    uint8_t ins;     // the INS of the reception in progress
    uint8_t next;    // the index the next chunk must carry
    bool    active;  // a reception is in progress (chunk 0 came with P2 = more, the last has not come)
} G_rx;

void rx_reset(void) {
    memset(&G_rx, 0, sizeof(G_rx));
}

bool rx_active(uint8_t ins) {
    return G_rx.active && G_rx.ins == ins;
}

static rx_status_e rx_fail(rx_status_e status) {
    rx_reset();
    return status;
}

rx_status_e rx_push(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, uint8_t lc, const uint8_t **out,
                    size_t *out_len) {
    if (out != NULL) {
        *out = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (out == NULL || out_len == NULL || (data == NULL && lc != 0u)) {
        return rx_fail(RX_ERR_LENGTH);
    }
    if (p2 != RX_P2_MORE && p2 != RX_P2_LAST) {
        return rx_fail(RX_ERR_P1P2);
    }
    if (p1 == 0u) {
        // a new reception, whatever was in progress
        rx_reset();
        G_rx.ins = ins;
        G_rx.active = true;
    } else if (!G_rx.active || G_rx.ins != ins || p1 != G_rx.next) {
        return rx_fail(RX_ERR_P1P2);
    }
    if (p1 >= RX_MAX_CHUNKS) {
        return rx_fail(RX_ERR_P1P2);
    }
    if (lc == 0u && p2 == RX_P2_MORE) {
        return rx_fail(RX_ERR_LENGTH);
    }
    if (G_rx.len > MAX_TX_LEN || (size_t) lc > MAX_TX_LEN - G_rx.len) {
        return rx_fail(RX_ERR_LENGTH);
    }
    if (lc != 0u) {
        memcpy(G_rx.buf + G_rx.len, data, lc);
        G_rx.len += lc;
    }
    if (p2 == RX_P2_MORE) {
        G_rx.next = (uint8_t) (p1 + 1u);
        return RX_MORE;
    }
    // the last chunk: the reception is closed, the payload stays until rx_reset
    G_rx.active = false;
    G_rx.next = 0;
    *out = G_rx.buf;
    *out_len = G_rx.len;
    return RX_COMPLETE;
}
