// Unit tests of the split reception (doc/DESIGN.md 4.4 rule 1, 12.2): order, repeated and skipped index, bad P2,
// empty chunk, overflow, reset by chunk 0, the 255-chunk limit, another INS, and the wipe on every error. Each
// chunk is passed from a heap block of exactly its length, so that ASan reports any read past it.
//
// reassembly.c is compiled into this file (the #include below), so that the tests see its static state: "wiped"
// is checked on every byte of it, the buffer included.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "reassembly.h"

#include "reassembly.c"  // not a separate object here: G_rx is static

#define INS_TX   0x06u
#define INS_HASH 0x07u
#define MORE     RX_P2_MORE
#define LAST     RX_P2_LAST

static const uint8_t *g_out;
static size_t         g_out_len;

static rx_status_e push(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, uint8_t lc) {
    uint8_t    *copy = NULL;
    rx_status_e s;
    if (data != NULL) {
        copy = malloc(lc ? lc : 1u);
        assert_non_null(copy);
        memcpy(copy, data, lc);
    }
    g_out = (const uint8_t *) 1;  // rx_push must set both on every return
    g_out_len = 12345;
    s = rx_push(ins, p1, p2, copy, lc, &g_out, &g_out_len);
    free(copy);
    if (s != RX_COMPLETE) {
        assert_null(g_out);
        assert_int_equal(g_out_len, 0);
    } else {
        assert_non_null(g_out);
        assert_true(g_out_len <= MAX_TX_LEN);
    }
    return s;
}

static uint8_t g_bytes[1024];

static int setup(void **state) {
    (void) state;
    for (size_t i = 0; i < sizeof(g_bytes); i++) {
        g_bytes[i] = (uint8_t) (i * 7u + 3u);
    }
    rx_reset();
    return 0;
}

// The reception is wiped: every byte of its state is zero (the buffer, the length, the INS, the next index, the
// flag), nothing is in progress for either INS, and a chunk 1 is refused.
static void assert_wiped(void) {
    static const uint8_t zero[sizeof(G_rx)];
    assert_memory_equal(&G_rx, zero, sizeof(G_rx));  // first: the refused chunk below wipes by itself
    assert_false(rx_active(INS_TX));
    assert_false(rx_active(INS_HASH));
    assert_int_equal(push(INS_TX, 1, LAST, g_bytes, 1), RX_ERR_P1P2);
}

// ---- Order ----

static void test_one_chunk(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, LAST, g_bytes, 200), RX_COMPLETE);
    assert_int_equal(g_out_len, 200);
    assert_memory_equal(g_out, g_bytes, 200);
    assert_false(rx_active(INS_TX));  // closed after the last chunk
}

static void test_in_order(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 255), RX_MORE);
    assert_true(rx_active(INS_TX));
    assert_false(rx_active(INS_HASH));
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes + 255, 100), RX_MORE);
    assert_int_equal(push(INS_TX, 2, LAST, g_bytes + 355, 155), RX_COMPLETE);
    assert_int_equal(g_out_len, 510);
    assert_memory_equal(g_out, g_bytes, 510);
    assert_false(rx_active(INS_TX));
    // closed: a further chunk of it is refused, and that refusal wipes the payload
    assert_int_equal(push(INS_TX, 3, LAST, g_bytes, 1), RX_ERR_P1P2);
    assert_wiped();
}

static void test_payload_until_reset(void **state) {
    const uint8_t *first;
    (void) state;
    assert_int_equal(push(INS_TX, 0, LAST, g_bytes, 60), RX_COMPLETE);
    first = g_out;
    assert_memory_equal(first, g_bytes, 60);
    assert_false(rx_active(INS_TX));
    rx_reset();
    {
        static const uint8_t zero[60] = {0};
        assert_memory_equal(first, zero, sizeof(zero));  // rx_reset wipes the buffer the payload was in
    }
}

// ---- Repeated and skipped index ----

static void test_repeated_index(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 10), RX_ERR_P1P2);
    assert_wiped();
}

static void test_skipped_index(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 2, LAST, g_bytes, 10), RX_ERR_P1P2);
    assert_wiped();
    // an index going back
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 2, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, LAST, g_bytes, 10), RX_ERR_P1P2);
    assert_wiped();
}

static void test_no_first_chunk(void **state) {
    (void) state;
    // k > 0 with nothing in progress, for every k
    for (unsigned k = 1; k <= 0xFFu; k++) {
        assert_int_equal(push(INS_TX, (uint8_t) k, MORE, g_bytes, 1), RX_ERR_P1P2);
        assert_int_equal(push(INS_TX, (uint8_t) k, LAST, g_bytes, 1), RX_ERR_P1P2);
        assert_wiped();
    }
}

static void test_other_ins(void **state) {
    (void) state;
    // the next index, but under another INS: refused, the reception wiped
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_HASH, 1, LAST, g_bytes, 10), RX_ERR_P1P2);
    assert_wiped();
    // chunk 0 under another INS: a new reception of that INS, the old one gone
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_HASH, 0, MORE, g_bytes + 100, 5), RX_MORE);
    assert_false(rx_active(INS_TX));
    assert_true(rx_active(INS_HASH));
    assert_int_equal(push(INS_TX, 1, LAST, g_bytes, 10), RX_ERR_P1P2);
    assert_wiped();
}

// ---- Bad P2 ----

static void test_bad_p2(void **state) {
    (void) state;
    for (unsigned p2 = 0; p2 <= 0xFFu; p2++) {
        if (p2 == MORE || p2 == LAST) {
            continue;
        }
        // as a first chunk
        assert_int_equal(push(INS_TX, 0, (uint8_t) p2, g_bytes, 10), RX_ERR_P1P2);
        assert_wiped();
        // in the middle of a reception: the reception is wiped too
        assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
        assert_int_equal(push(INS_TX, 1, (uint8_t) p2, g_bytes, 10), RX_ERR_P1P2);
        assert_wiped();
    }
}

// ---- Empty chunk ----

static void test_empty_chunk(void **state) {
    (void) state;
    // Lc = 0 with P2 = more: refused, first chunk or later
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 0), RX_ERR_LENGTH);
    assert_wiped();
    assert_int_equal(push(INS_TX, 0, MORE, NULL, 0), RX_ERR_LENGTH);
    assert_wiped();
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 0), RX_ERR_LENGTH);
    assert_wiped();
    // Lc = 0 as the last chunk is allowed by rule 1 (the parser then judges the payload)
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, LAST, NULL, 0), RX_COMPLETE);
    assert_int_equal(g_out_len, 10);
    assert_int_equal(push(INS_TX, 0, LAST, NULL, 0), RX_COMPLETE);
    assert_int_equal(g_out_len, 0);
}

// ---- Overflow ----

static void test_overflow(void **state) {
    (void) state;
    // 255 + 255 = 510: accepted; one byte more: refused and wiped
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 2, LAST, g_bytes, 1), RX_ERR_LENGTH);
    assert_wiped();
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 2, MORE, g_bytes, 1), RX_ERR_LENGTH);
    assert_wiped();
    // 510 exactly, then the last chunk empty
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes + 255, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 2, LAST, NULL, 0), RX_COMPLETE);
    assert_int_equal(g_out_len, 510);
    assert_memory_equal(g_out, g_bytes, 510);
    // 511 in two chunks: refused at the second
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 1, LAST, g_bytes, 255), RX_COMPLETE);
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 256 - 1), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes, 200), RX_MORE);
    assert_int_equal(push(INS_TX, 2, LAST, g_bytes, 56), RX_ERR_LENGTH);
    assert_wiped();
    // every total around the limit, in chunks of 100
    for (size_t total = 500; total <= 520; total++) {
        size_t      at = 0;
        uint8_t     k = 0;
        rx_status_e s = RX_MORE;
        while (s == RX_MORE) {
            size_t n = total - at > 100u ? 100u : total - at;
            s = push(INS_TX, k, (at + n < total) ? MORE : LAST, g_bytes + at, (uint8_t) n);
            at += n;
            k++;
        }
        if (total <= MAX_TX_LEN) {
            assert_int_equal(s, RX_COMPLETE);
            assert_int_equal(g_out_len, total);
            assert_memory_equal(g_out, g_bytes, total);
        } else {
            assert_int_equal(s, RX_ERR_LENGTH);
            assert_wiped();
        }
    }
}

// ---- Reset by chunk 0 ----

static void test_reset_by_chunk_0(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 200), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, g_bytes + 200, 200), RX_MORE);
    // a new chunk 0: what came before is gone, the total starts again
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes + 500, 255), RX_MORE);
    assert_int_equal(push(INS_TX, 1, LAST, g_bytes + 755, 255), RX_COMPLETE);
    assert_int_equal(g_out_len, 510);
    assert_memory_equal(g_out, g_bytes + 500, 510);
    // chunk 0 as the last one, in the middle of a reception
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 200), RX_MORE);
    assert_int_equal(push(INS_TX, 0, LAST, g_bytes + 3, 3), RX_COMPLETE);
    assert_int_equal(g_out_len, 3);
    assert_memory_equal(g_out, g_bytes + 3, 3);
}

static void test_rx_reset(void **state) {
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 200), RX_MORE);
    rx_reset();
    assert_wiped();
}

// ---- At most 255 chunks ----

static void test_255_chunks(void **state) {
    (void) state;
    // indices 0 to 254: 255 chunks, the last at index 254
    for (unsigned k = 0; k < 254u; k++) {
        assert_int_equal(push(INS_TX, (uint8_t) k, MORE, g_bytes + k, 1), RX_MORE);
    }
    assert_int_equal(push(INS_TX, 254, LAST, g_bytes + 254, 2), RX_COMPLETE);
    assert_int_equal(g_out_len, 256);
    assert_memory_equal(g_out, g_bytes, 256);
    // a 256th chunk (index 255) is refused, whatever its P2
    for (unsigned k = 0; k <= 254u; k++) {
        assert_int_equal(push(INS_TX, (uint8_t) k, MORE, g_bytes + k, 1), RX_MORE);
    }
    assert_int_equal(push(INS_TX, 255, LAST, g_bytes, 1), RX_ERR_P1P2);
    assert_wiped();
    for (unsigned k = 0; k <= 254u; k++) {
        assert_int_equal(push(INS_TX, (uint8_t) k, MORE, g_bytes + k, 1), RX_MORE);
    }
    assert_int_equal(push(INS_TX, 255, MORE, g_bytes, 1), RX_ERR_P1P2);
    assert_wiped();
}

// ---- Bad arguments ----

static void test_arguments(void **state) {
    const uint8_t *out;
    size_t         len;
    (void) state;
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(push(INS_TX, 1, MORE, NULL, 10), RX_ERR_LENGTH);  // data NULL with Lc > 0
    assert_wiped();
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(rx_push(INS_TX, 1, LAST, g_bytes, 10, NULL, &len), RX_ERR_LENGTH);
    assert_int_equal(len, 0);
    assert_wiped();
    assert_int_equal(push(INS_TX, 0, MORE, g_bytes, 10), RX_MORE);
    assert_int_equal(rx_push(INS_TX, 1, LAST, g_bytes, 10, &out, NULL), RX_ERR_LENGTH);
    assert_null(out);
    assert_wiped();
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_one_chunk, setup),           cmocka_unit_test_setup(test_in_order, setup),
        cmocka_unit_test_setup(test_payload_until_reset, setup), cmocka_unit_test_setup(test_repeated_index, setup),
        cmocka_unit_test_setup(test_skipped_index, setup),       cmocka_unit_test_setup(test_no_first_chunk, setup),
        cmocka_unit_test_setup(test_other_ins, setup),           cmocka_unit_test_setup(test_bad_p2, setup),
        cmocka_unit_test_setup(test_empty_chunk, setup),         cmocka_unit_test_setup(test_overflow, setup),
        cmocka_unit_test_setup(test_reset_by_chunk_0, setup),    cmocka_unit_test_setup(test_rx_reset, setup),
        cmocka_unit_test_setup(test_255_chunks, setup),          cmocka_unit_test_setup(test_arguments, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
