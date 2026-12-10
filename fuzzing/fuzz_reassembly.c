// Fuzz target of the split reception (doc/DESIGN.md 12.5): a byte string read as a sequence of P1, P2, Lc, data
// into rx_push. Bit 0 of the P2 byte chooses the INS of the chunk (0: 0x06, SIGN_TX; 1: 0x07, another command) and
// is cleared before the call, so that a chunk of another INS arrives in the middle of a reception. Each chunk's data
// is passed from a heap block of exactly Lc bytes (Lc cut to what the input still holds), so that ASan sees any read
// past it. Beyond the sanitizers, a model of rule 1 of 4.4, written separately here, predicts every status, every
// completed payload and which INS has a reception in progress; the first difference stops the run (abort).

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "reassembly.h"

#define CHECK(c)     \
    do {             \
        if (!(c)) {  \
            abort(); \
        }            \
    } while (0)

#define INS_SIGN_TX 0x06u
#define INS_OTHER   0x07u

// The model: what rule 1 of 4.4 says, nothing shared with reassembly.c.
static struct {
    bool     active;
    uint8_t  ins;
    unsigned next;
    size_t   len;
    uint8_t  bytes[MAX_TX_LEN];
} M;

static void model_wipe(void) {
    memset(&M, 0, sizeof(M));
}

static rx_status_e model_push(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, uint8_t lc) {
    bool more = p2 == 0x80u;
    if (p2 != 0x80u && p2 != 0x00u) {
        model_wipe();
        return RX_ERR_P1P2;
    }
    if (p1 == 0u) {
        model_wipe();
        M.active = true;
        M.ins = ins;
    } else if (!M.active || ins != M.ins || p1 != M.next) {  // a chunk k > 0: the same INS, the next index
        model_wipe();
        return RX_ERR_P1P2;
    }
    if (p1 > 254u) {  // at most 255 chunks
        model_wipe();
        return RX_ERR_P1P2;
    }
    if (lc == 0u && more) {
        model_wipe();
        return RX_ERR_LENGTH;
    }
    if (M.len + lc > MAX_TX_LEN) {
        model_wipe();
        return RX_ERR_LENGTH;
    }
    memcpy(M.bytes + M.len, data, lc);
    M.len += lc;
    if (more) {
        M.next = p1 + 1u;
        return RX_MORE;
    }
    M.active = false;
    return RX_COMPLETE;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t at = 0;

    rx_reset();
    model_wipe();
    while (size - at >= 3u) {
        uint8_t        p1 = data[at], p2 = data[at + 1u] & 0xFEu, lc = data[at + 2u];
        uint8_t        ins = (data[at + 1u] & 0x01u) != 0u ? INS_OTHER : INS_SIGN_TX;
        uint8_t       *chunk;
        const uint8_t *out = (const uint8_t *) data;  // rx_push must overwrite both
        size_t         out_len = 99999;
        rx_status_e    got, want;

        at += 3u;
        if (lc > size - at) {
            lc = (uint8_t) (size - at);
        }
        chunk = malloc(lc ? lc : 1u);
        CHECK(chunk != NULL);
        if (lc != 0u) {
            memcpy(chunk, data + at, lc);
        }
        at += lc;

        want = model_push(ins, p1, p2, chunk, lc);
        got = rx_push(ins, p1, p2, chunk, lc, &out, &out_len);
        free(chunk);
        CHECK(got == want);
        CHECK(rx_active(INS_SIGN_TX) == (M.active && M.ins == INS_SIGN_TX));
        CHECK(rx_active(INS_OTHER) == (M.active && M.ins == INS_OTHER));
        CHECK(!rx_active(0x08u));
        if (got == RX_COMPLETE) {
            CHECK(out != NULL && out_len == M.len && out_len <= MAX_TX_LEN);
            CHECK(out_len == 0u || memcmp(out, M.bytes, out_len) == 0);
            model_wipe();  // the model forgets the payload, as the caller would once it has used it
        } else {
            CHECK(out == NULL && out_len == 0u);
        }
    }
    rx_reset();
    return 0;
}
