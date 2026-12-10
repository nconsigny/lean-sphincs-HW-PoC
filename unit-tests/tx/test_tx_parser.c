// Unit tests of transaction_deserialize (doc/DESIGN.md 5.1, 12.2): every field, each boundary (memo 0, 1, 455,
// 456; total 55, 510, 511), wrong version, non-printable memo, the memo's spaces, short and trailing bytes. Each
// payload is copied into a heap block of exactly its length, so that ASan reports any read past it.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "buffer.h"
#include "deserialize.h"

static const uint8_t TO[TX_ADDRESS_LEN] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9,
                                           0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3};

#define CHAIN_ID 0x0102030405060708ull
#define NONCE    0x1112131415161718ull
#define VALUE    0x2122232425262728ull
#define MAX_FEE  0x3132333435363738ull

static size_t put_u64(uint8_t *out, uint64_t v) {
    for (size_t i = 0; i < 8u; i++) {
        out[i] = (uint8_t) (v >> (56u - 8u * i));
    }
    return 8u;
}

// version || chain id || nonce || to || value || max fee || memo_field (2) || memo_len bytes of memo ('a'..'z').
static size_t build(uint8_t *out, uint8_t version, uint16_t memo_field, size_t memo_len) {
    size_t at = 0;
    out[at++] = version;
    at += put_u64(out + at, CHAIN_ID);
    at += put_u64(out + at, NONCE);
    memcpy(out + at, TO, sizeof(TO));
    at += sizeof(TO);
    at += put_u64(out + at, VALUE);
    at += put_u64(out + at, MAX_FEE);
    out[at++] = (uint8_t) (memo_field >> 8);
    out[at++] = (uint8_t) memo_field;
    for (size_t i = 0; i < memo_len; i++) {
        out[at++] = (uint8_t) ('a' + i % 26u);
    }
    return at;
}

// Parses data[0..len) from an exact heap copy; checks that the payload is not written and, on a failure, that
// the transaction is all zero. *tx_out gets the transaction (its pointers are made relative to `data`).
static parser_status_e parse(const uint8_t *data, size_t len, transaction_t *tx_out) {
    uint8_t        *copy = malloc(len ? len : 1u);
    transaction_t   tx;
    buffer_t        buf;
    parser_status_e status;

    assert_non_null(copy);
    if (len != 0u) {
        memcpy(copy, data, len);
    }
    memset(&tx, 0x5A, sizeof(tx));
    buf.ptr = copy;
    buf.size = len;
    buf.offset = 0;
    status = transaction_deserialize(&buf, &tx);
    if (len != 0u) {
        assert_memory_equal(copy, data, len);
    }
    if (status == PARSING_OK) {
        assert_int_equal(buf.offset, len);
        assert_ptr_equal(tx.to, copy + 17);
        tx.to = data + 17;
        if (tx.memo_len != 0u) {
            assert_ptr_equal(tx.memo, copy + TX_FIXED_LEN);
            tx.memo = data + TX_FIXED_LEN;
        } else {
            assert_null(tx.memo);
        }
    } else {
        transaction_t zero;
        memset(&zero, 0, sizeof(zero));
        assert_memory_equal(&tx, &zero, sizeof(tx));
    }
    free(copy);
    if (tx_out != NULL) {
        *tx_out = tx;
    }
    return status;
}

static void check_fields(const transaction_t *tx, const uint8_t *data, size_t memo_len) {
    assert_int_equal(tx->version, 1);
    assert_true(tx->chain_id == CHAIN_ID);
    assert_true(tx->nonce == NONCE);
    assert_memory_equal(tx->to, TO, sizeof(TO));
    assert_true(tx->value == VALUE);
    assert_true(tx->max_fee == MAX_FEE);
    assert_int_equal(tx->memo_len, memo_len);
    if (memo_len != 0u) {
        assert_memory_equal(tx->memo, data + TX_FIXED_LEN, memo_len);
    }
}

// ---- Every field, big-endian ----

static void test_every_field(void **state) {
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx;
    size_t        len = build(raw, 1, 12, 12);
    (void) state;
    assert_int_equal(len, 67);
    assert_int_equal(parse(raw, len, &tx), PARSING_OK);
    check_fields(&tx, raw, 12);
    assert_int_equal(tx.memo[0], 'a');
    assert_int_equal(tx.memo[11], 'l');
}

static void test_layout_offsets(void **state) {
    // One field at a time takes a value whose bytes are all distinct from the others': the parse finds each
    // where 5.1 puts it.
    uint8_t       raw[TX_FIXED_LEN];
    transaction_t tx;
    (void) state;
    memset(raw, 0, sizeof(raw));
    raw[0] = 0x01;
    raw[1] = 0xC1;  // chain id, most significant byte
    raw[8] = 0xC8;  // chain id, least significant byte
    raw[9] = 0xD1;  // nonce
    raw[16] = 0xD8;
    raw[17] = 0xE0;  // to[0]
    raw[36] = 0xE9;  // to[19]
    raw[37] = 0xF1;  // value
    raw[44] = 0xF8;
    raw[45] = 0x91;  // max fee
    raw[52] = 0x98;
    assert_int_equal(parse(raw, sizeof(raw), &tx), PARSING_OK);
    assert_true(tx.chain_id == 0xC1000000000000C8ull);
    assert_true(tx.nonce == 0xD1000000000000D8ull);
    assert_int_equal(tx.to[0], 0xE0);
    assert_int_equal(tx.to[19], 0xE9);
    assert_true(tx.value == 0xF1000000000000F8ull);
    assert_true(tx.max_fee == 0x9100000000000098ull);
    assert_int_equal(tx.memo_len, 0);
    assert_null(tx.memo);
}

// ---- The boundaries: memo 0, 1, 455, 456; total 55, 510, 511 ----

static void test_memo_and_total_boundaries(void **state) {
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx;
    size_t        len;
    (void) state;
    // memo 0: total 55, the shortest payload
    len = build(raw, 1, 0, 0);
    assert_int_equal(len, 55);
    assert_int_equal(parse(raw, len, &tx), PARSING_OK);
    check_fields(&tx, raw, 0);
    // memo 1
    len = build(raw, 1, 1, 1);
    assert_int_equal(len, 56);
    assert_int_equal(parse(raw, len, &tx), PARSING_OK);
    check_fields(&tx, raw, 1);
    // memo 454
    len = build(raw, 1, 454, 454);
    assert_int_equal(parse(raw, len, &tx), PARSING_OK);
    check_fields(&tx, raw, 454);
    // memo 455: total 510, the longest payload
    len = build(raw, 1, 455, 455);
    assert_int_equal(len, MAX_TX_LEN);
    assert_int_equal(parse(raw, len, &tx), PARSING_OK);
    check_fields(&tx, raw, 455);
    // memo 456 with its 456 bytes: total 511, refused for its length before anything is read
    len = build(raw, 1, 456, 456);
    assert_int_equal(len, MAX_TX_LEN + 1u);
    assert_int_equal(parse(raw, len, NULL), WRONG_LENGTH_ERROR);
    // memo length 456 in a payload within the total: refused for the memo length
    len = build(raw, 1, 456, 0);
    assert_int_equal(parse(raw, len, NULL), MEMO_LENGTH_ERROR);
    len = build(raw, 1, 456, 400);
    assert_int_equal(parse(raw, len, NULL), MEMO_LENGTH_ERROR);
    // the largest memo lengths: refused the same way
    len = build(raw, 1, 0xFFFF, 0);
    assert_int_equal(parse(raw, len, NULL), MEMO_LENGTH_ERROR);
    len = build(raw, 1, 0x8000, 0);
    assert_int_equal(parse(raw, len, NULL), MEMO_LENGTH_ERROR);
    // total 511 made of a valid 510-byte transaction and one more byte
    len = build(raw, 1, 455, 455);
    raw[len++] = 'x';
    assert_int_equal(parse(raw, len, NULL), WRONG_LENGTH_ERROR);
}

static void test_every_memo_length(void **state) {
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx;
    (void) state;
    for (size_t m = 0; m <= TX_MAX_MEMO_LEN; m++) {
        size_t len = build(raw, 1, (uint16_t) m, m);
        assert_int_equal(len, TX_FIXED_LEN + m);
        assert_int_equal(parse(raw, len, &tx), PARSING_OK);
        check_fields(&tx, raw, m);
        // the memo length one more than the bytes: short; one less: a trailing byte
        raw[53] = (uint8_t) ((m + 1u) >> 8);
        raw[54] = (uint8_t) (m + 1u);
        assert_int_equal(parse(raw, len, NULL), m + 1u > TX_MAX_MEMO_LEN ? MEMO_LENGTH_ERROR : MEMO_PARSING_ERROR);
        if (m > 0u) {
            raw[53] = (uint8_t) ((m - 1u) >> 8);
            raw[54] = (uint8_t) (m - 1u);
            assert_int_equal(parse(raw, len, NULL), WRONG_LENGTH_ERROR);
        }
    }
}

// ---- Wrong version ----

static void test_wrong_version(void **state) {
    uint8_t raw[MAX_TX_LEN + 16];
    size_t  len;
    (void) state;
    for (unsigned v = 0; v <= 0xFFu; v++) {
        len = build(raw, (uint8_t) v, 3, 3);
        assert_int_equal(parse(raw, len, NULL), v == 1u ? PARSING_OK : VERSION_ERROR);
    }
    // only the version byte, a wrong one
    raw[0] = 0x02;
    assert_int_equal(parse(raw, 1, NULL), VERSION_ERROR);
}

// ---- Non-printable memo ----

static void test_memo_bytes(void **state) {
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx;
    size_t        len = build(raw, 1, 5, 5);
    (void) state;
    for (unsigned b = 0; b <= 0xFFu; b++) {
        bool printable = b >= 0x20u && b <= 0x7Eu;
        // at the first, a middle and the last memo byte; a space only between two other bytes
        for (size_t at = TX_FIXED_LEN; at < len; at += 2u) {
            bool    edge = at == TX_FIXED_LEN || at == len - 1u;
            uint8_t keep = raw[at];
            raw[at] = (uint8_t) b;
            assert_int_equal(parse(raw, len, &tx),
                             printable && !(b == 0x20u && edge) ? PARSING_OK : MEMO_ENCODING_ERROR);
            raw[at] = keep;
        }
    }
    // the two ends of the printable range, a memo of each byte allowed; a memo of one space is refused
    for (unsigned b = 0x20u; b <= 0x7Eu; b++) {
        len = build(raw, 1, 1, 0);
        raw[len++] = (uint8_t) b;
        if (b == 0x20u) {
            assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
            continue;
        }
        assert_int_equal(parse(raw, len, &tx), PARSING_OK);
        assert_int_equal(tx.memo[0], b);
    }
    // a NUL in the largest memo, at its last byte
    len = build(raw, 1, 455, 455);
    raw[len - 1u] = 0x00;
    assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
}

// ---- The memo's spaces: none first, none last, no two in a row, a line break possible every 11 bytes ----

// A payload whose memo is `memo`.
static size_t with_memo(uint8_t *raw, const char *memo) {
    size_t n = strlen(memo);
    size_t len = build(raw, 1, (uint16_t) n, 0);
    memcpy(raw + len, memo, n);
    return len + n;
}

static void test_memo_spaces(void **state) {
    static const char *const accepted[] = {
        "a b",
        "rent for December",
        "a b c d e f",               // 11 bytes: one line, no break needed
        "a b c d e fg",              // 12 bytes: the break between f and g
        "ab c d e f g",              // the break between a and b
        "a b c d e fg h i j k l",    // 11 bytes on each side of the two neighbours
        "ab c d e f gh i j k l mn",  // a break at least every 11 bytes
        "x y z word a b c d ef",     // ten bytes that alternate after "word", then two neighbours
    };
    static const char *const refused[] = {
        " ",
        "  ",
        " a",
        "a ",
        " a ",
        "a  b",
        "ab  cd",
        "word  word",
        "a b c d e f ",                  // 12 bytes that alternate (and a last space)
        "a b c d e f g",                 // 13 bytes: no place for a line break in the first 12
        "ab c d e f g h",                // the 12 bytes from b on
        "a b c d e f gh",                // the first 12
        "words then x = 1 + 2 + 3 + 4",  // far from the start
        "x = 1 + 2 + 3",
    };
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx;
    size_t        len;
    (void) state;
    for (size_t i = 0; i < sizeof(accepted) / sizeof(accepted[0]); i++) {
        len = with_memo(raw, accepted[i]);
        assert_int_equal(parse(raw, len, &tx), PARSING_OK);
        assert_int_equal(tx.memo_len, strlen(accepted[i]));
        assert_memory_equal(tx.memo, accepted[i], tx.memo_len);
    }
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        len = with_memo(raw, refused[i]);
        assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
    }
    // the largest memo: a space at its first byte, at its last, two in its middle; one in its middle is accepted
    len = build(raw, 1, 455, 455);
    raw[TX_FIXED_LEN + 200u] = ' ';
    assert_int_equal(parse(raw, len, NULL), PARSING_OK);
    raw[TX_FIXED_LEN + 201u] = ' ';
    assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
    len = build(raw, 1, 455, 455);
    raw[TX_FIXED_LEN] = ' ';
    assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
    len = build(raw, 1, 455, 455);
    raw[len - 1u] = ' ';
    assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
    // twelve alternating bytes at every place of the largest memo, and eleven (accepted)
    for (size_t at = 1; at + 13u <= 455u; at += 7u) {
        len = build(raw, 1, 455, 455);
        for (size_t i = 0; i < 12u; i += 2u) {
            raw[TX_FIXED_LEN + at + i] = ' ';  // " x x x x x x" between two letters
        }
        assert_int_equal(parse(raw, len, NULL), MEMO_ENCODING_ERROR);
        raw[TX_FIXED_LEN + at + 10u] = 'q';  // " x x x x xqx": ten alternating bytes, then two neighbours
        assert_int_equal(parse(raw, len, NULL), PARSING_OK);
    }
}

// ---- Short and trailing bytes ----

static parser_status_e expected_short(size_t n) {
    if (n < 1u) return VERSION_PARSING_ERROR;
    if (n < 9u) return CHAIN_ID_PARSING_ERROR;
    if (n < 17u) return NONCE_PARSING_ERROR;
    if (n < 37u) return TO_PARSING_ERROR;
    if (n < 45u) return VALUE_PARSING_ERROR;
    if (n < 53u) return FEE_PARSING_ERROR;
    if (n < 55u) return MEMO_LENGTH_ERROR;
    return MEMO_PARSING_ERROR;
}

static void test_short(void **state) {
    uint8_t raw[MAX_TX_LEN + 16];
    (void) state;
    // every prefix of a valid payload with a memo of 7, and of the longest payload
    size_t len = build(raw, 1, 7, 7);
    for (size_t n = 0; n < len; n++) {
        assert_int_equal(parse(raw, n, NULL), expected_short(n));
    }
    len = build(raw, 1, 455, 455);
    for (size_t n = 0; n < len; n++) {
        assert_int_equal(parse(raw, n, NULL), expected_short(n));
    }
}

static void test_trailing(void **state) {
    uint8_t raw[MAX_TX_LEN + 16];
    (void) state;
    for (size_t memo = 0; memo <= TX_MAX_MEMO_LEN; memo += 5u) {
        size_t len = build(raw, 1, (uint16_t) memo, memo);
        // every number of trailing bytes up to the total limit, and the one past it
        for (size_t extra = 1; len + extra <= MAX_TX_LEN + 1u; extra++) {
            raw[len + extra - 1u] = 'z';
            assert_int_equal(parse(raw, len + extra, NULL), WRONG_LENGTH_ERROR);
        }
    }
}

// ---- Arguments, offsets, sizes ----

static void test_arguments(void **state) {
    uint8_t       raw[MAX_TX_LEN + 16];
    transaction_t tx, zero;
    buffer_t      buf;
    size_t        len = build(raw, 1, 2, 2);
    (void) state;
    memset(&zero, 0, sizeof(zero));
    // NULL transaction, NULL buffer, NULL bytes
    buf = (buffer_t) {.ptr = raw, .size = len, .offset = 0};
    assert_int_equal(transaction_deserialize(&buf, NULL), ARGUMENT_ERROR);
    memset(&tx, 0x77, sizeof(tx));
    assert_int_equal(transaction_deserialize(NULL, &tx), ARGUMENT_ERROR);
    assert_memory_equal(&tx, &zero, sizeof(tx));
    buf = (buffer_t) {.ptr = NULL, .size = len, .offset = 0};
    assert_int_equal(transaction_deserialize(&buf, &tx), ARGUMENT_ERROR);
    // an offset past the size: refused, nothing read
    buf = (buffer_t) {.ptr = raw, .size = len, .offset = len + 1u};
    assert_int_equal(transaction_deserialize(&buf, &tx), ARGUMENT_ERROR);
    buf = (buffer_t) {.ptr = raw, .size = 3, .offset = (size_t) -1};
    assert_int_equal(transaction_deserialize(&buf, &tx), ARGUMENT_ERROR);
    // the payload starts at the offset
    {
        uint8_t shifted[MAX_TX_LEN + 32];
        memset(shifted, 0xEE, 7);
        memcpy(shifted + 7, raw, len);
        buf = (buffer_t) {.ptr = shifted, .size = len + 7u, .offset = 7};
        assert_int_equal(transaction_deserialize(&buf, &tx), PARSING_OK);
        assert_ptr_equal(tx.to, shifted + 7 + 17);
        assert_int_equal(buf.offset, len + 7u);
    }
    // a size larger than MAX_TX_LEN is measured from the offset: 510 bytes after the offset parse
    {
        uint8_t shifted[MAX_TX_LEN + 32];
        size_t  full = build(shifted + 20, 1, 455, 455);
        buf = (buffer_t) {.ptr = shifted, .size = full + 20u, .offset = 20};
        assert_int_equal(transaction_deserialize(&buf, &tx), PARSING_OK);
        buf = (buffer_t) {.ptr = shifted, .size = full + 20u, .offset = 19};
        assert_int_equal(transaction_deserialize(&buf, &tx), WRONG_LENGTH_ERROR);
    }
    // an empty buffer at its end
    buf = (buffer_t) {.ptr = raw, .size = len, .offset = len};
    assert_int_equal(transaction_deserialize(&buf, &tx), VERSION_PARSING_ERROR);
}

static void test_any_bytes_any_length(void **state) {
    // Pseudo-random payloads of every length 0 to 520, with a valid head half of the time: no status other
    // than those of the list, and ASan watches every read.
    uint8_t  raw[MAX_TX_LEN + 16];
    uint32_t x = 0x12345678u;
    (void) state;
    for (int round = 0; round < 4; round++) {
        for (size_t len = 0; len <= MAX_TX_LEN + 10u && len <= sizeof(raw); len++) {
            parser_status_e s;
            for (size_t i = 0; i < len; i++) {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                raw[i] = (uint8_t) (0x20u + x % 0x60u);
            }
            if (round & 1) {
                build(raw, 1, (uint16_t) (len >= TX_FIXED_LEN ? len - TX_FIXED_LEN : 0u), 0);
            }
            s = parse(raw, len, NULL);
            assert_true(s == PARSING_OK || (s <= VERSION_PARSING_ERROR && s >= ARGUMENT_ERROR));
            if (s == PARSING_OK) {
                assert_true(len >= TX_FIXED_LEN && len <= MAX_TX_LEN);
            }
        }
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_every_field),
        cmocka_unit_test(test_layout_offsets),
        cmocka_unit_test(test_memo_and_total_boundaries),
        cmocka_unit_test(test_every_memo_length),
        cmocka_unit_test(test_wrong_version),
        cmocka_unit_test(test_memo_bytes),
        cmocka_unit_test(test_memo_spaces),
        cmocka_unit_test(test_short),
        cmocka_unit_test(test_trailing),
        cmocka_unit_test(test_arguments),
        cmocka_unit_test(test_any_bytes_any_length),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
