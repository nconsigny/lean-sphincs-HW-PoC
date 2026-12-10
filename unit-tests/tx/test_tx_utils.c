// Unit tests of the formatters (doc/DESIGN.md 9.5, 12.2): exact texts, the size each needs (that size succeeds,
// one byte less fails with an empty string, never a truncated one), NULL pointers, and the amount against the
// SDK's format_fpu64_trimmed (lib_standard_app/format.c), whose digits it must give. Each destination is a heap
// block of exactly the size passed, so that ASan reports any write past it.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "format.h"
#include "utils.h"

typedef bool (*fmt_u64_fn)(uint64_t, char *, size_t);

// Formats v with f into a heap block of dst_len bytes; returns the text (static) or NULL when f returned false,
// after checking that a failure left an empty string.
static const char *run_u64(fmt_u64_fn f, uint64_t v, size_t dst_len) {
    static char out[64];
    char       *dst = malloc(dst_len ? dst_len : 1u);
    bool        ok;
    assert_non_null(dst);
    memset(dst, 'Q', dst_len ? dst_len : 1u);
    ok = f(v, dst, dst_len);
    if (!ok) {
        if (dst_len != 0u) {
            assert_int_equal(dst[0], '\0');
        }
        free(dst);
        return NULL;
    }
    assert_true(strlen(dst) < dst_len);
    snprintf(out, sizeof(out), "%s", dst);
    free(dst);
    return out;
}

// The text of v, checking that it needs exactly strlen + 1 bytes: that size works, one less fails.
static void check_u64(fmt_u64_fn f, uint64_t v, const char *expect) {
    size_t need = strlen(expect) + 1u;
    assert_string_equal(run_u64(f, v, need), expect);
    assert_string_equal(run_u64(f, v, need + 7u), expect);
    for (size_t n = 0; n < need; n++) {
        assert_null(run_u64(f, v, n));
    }
}

// ---- tx_format_amount ----

static void test_amount_texts(void **state) {
    (void) state;
    check_u64(tx_format_amount, 0, "0 LSX");
    check_u64(tx_format_amount, 1, "0.000000001 LSX");
    check_u64(tx_format_amount, 10, "0.00000001 LSX");
    check_u64(tx_format_amount, 21000, "0.000021 LSX");
    check_u64(tx_format_amount, 100000000, "0.1 LSX");
    check_u64(tx_format_amount, 999999999, "0.999999999 LSX");
    check_u64(tx_format_amount, 1000000000, "1 LSX");
    check_u64(tx_format_amount, 1000000001, "1.000000001 LSX");
    check_u64(tx_format_amount, 1500000000, "1.5 LSX");
    check_u64(tx_format_amount, 100000000000ull, "100 LSX");
    check_u64(tx_format_amount, 123456789012ull, "123.456789012 LSX");
    check_u64(tx_format_amount, 18446744073000000000ull, "18446744073 LSX");
    check_u64(tx_format_amount, UINT64_MAX, "18446744073.709551615 LSX");
    assert_int_equal(strlen("18446744073.709551615 LSX") + 1u, TX_AMOUNT_STR_LEN);
}

static void check_amount_against_sdk(uint64_t v) {
    char sdk[64], ours[TX_AMOUNT_STR_LEN];
    // The SDK's format_fpu64 does not write the NUL after the decimals when the value has more digits than
    // decimals (format.c: strncpy of exactly `decimals` characters): its destination must be zeroed first.
    memset(sdk, 0, sizeof(sdk));
    assert_true(format_fpu64_trimmed(sdk, sizeof(sdk), v, 9));
    strcat(sdk, " LSX");
    assert_true(tx_format_amount(v, ours, sizeof(ours)));
    assert_string_equal(ours, sdk);
}

static void test_amount_against_sdk(void **state) {
    uint64_t x = 0x9E3779B97F4A7C15ull;
    (void) state;
    // powers of ten and their neighbours, every number of digits
    for (uint64_t p = 1; p != 0 && p <= 10000000000000000000ull; p *= 10u) {
        check_amount_against_sdk(p);
        check_amount_against_sdk(p - 1u);
        check_amount_against_sdk(p + 1u);
        check_amount_against_sdk(p * 7u / 3u);
        if (p == 10000000000000000000ull) {
            break;
        }
    }
    check_amount_against_sdk(0);
    check_amount_against_sdk(UINT64_MAX);
    for (int i = 0; i < 200000; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        check_amount_against_sdk(x >> (i % 64));
    }
}

// ---- tx_format_u64 ----

static void test_u64_texts(void **state) {
    (void) state;
    check_u64(tx_format_u64, 0, "0");
    check_u64(tx_format_u64, 9, "9");
    check_u64(tx_format_u64, 10, "10");
    check_u64(tx_format_u64, 11155111, "11155111");
    check_u64(tx_format_u64, 4294967296ull, "4294967296");
    check_u64(tx_format_u64, UINT64_MAX, "18446744073709551615");
    assert_int_equal(strlen("18446744073709551615") + 1u, TX_U64_STR_LEN);
}

// ---- tx_format_address ----

static void test_address(void **state) {
    uint8_t to[TX_ADDRESS_LEN];
    char   *dst;
    (void) state;
    for (size_t i = 0; i < sizeof(to); i++) {
        to[i] = (uint8_t) (0x0F + 0x11 * i);
    }
    for (size_t n = 0; n <= TX_ADDRESS_STR_LEN + 3u; n++) {
        dst = malloc(n ? n : 1u);
        assert_non_null(dst);
        memset(dst, 'Q', n ? n : 1u);
        if (n < TX_ADDRESS_STR_LEN) {
            assert_false(tx_format_address(to, dst, n));
            if (n != 0u) {
                assert_int_equal(dst[0], '\0');
            }
        } else {
            assert_true(tx_format_address(to, dst, n));
            assert_string_equal(dst, "0x0f2031425364758697a8b9cadbecfd0e1f304152");
        }
        free(dst);
    }
    assert_int_equal(TX_ADDRESS_STR_LEN, 43);
    {
        char out[TX_ADDRESS_STR_LEN];
        memset(to, 0, sizeof(to));
        assert_true(tx_format_address(to, out, sizeof(out)));
        assert_string_equal(out, "0x0000000000000000000000000000000000000000");
        memset(to, 0xFF, sizeof(to));
        assert_true(tx_format_address(to, out, sizeof(out)));
        assert_string_equal(out, "0xffffffffffffffffffffffffffffffffffffffff");
        assert_false(tx_format_address(NULL, out, sizeof(out)));
        assert_int_equal(out[0], '\0');
        assert_false(tx_format_address(to, NULL, sizeof(out)));
    }
}

// ---- tx_format_memo ----

static void test_memo(void **state) {
    uint8_t memo[TX_MAX_MEMO_LEN + 2];
    char   *dst;
    (void) state;
    for (size_t i = 0; i < sizeof(memo); i++) {
        memo[i] = (uint8_t) (0x20 + i % 95u);
    }
    // each length 0 to 455: needs len + 1 bytes exactly
    for (size_t len = 0; len <= TX_MAX_MEMO_LEN; len++) {
        for (size_t n = len; n <= len + 2u; n++) {
            dst = malloc(n ? n : 1u);
            assert_non_null(dst);
            memset(dst, 'Q', n ? n : 1u);
            if (n < len + 1u) {
                assert_false(tx_format_memo(memo, len, dst, n));
                if (n != 0u) {
                    assert_int_equal(dst[0], '\0');
                }
            } else {
                assert_true(tx_format_memo(memo, len, dst, n));
                assert_int_equal(strlen(dst), len);
                assert_memory_equal(dst, memo, len);
            }
            free(dst);
        }
    }
    {
        char out[TX_MEMO_STR_LEN + 8];
        // 456 bytes: over the format's limit, refused even with room
        assert_false(tx_format_memo(memo, TX_MAX_MEMO_LEN + 1u, out, sizeof(out)));
        assert_int_equal(out[0], '\0');
        // a byte outside 0x20 to 0x7E: refused, so a memo that did not parse is never shown
        memo[3] = 0x7F;
        assert_false(tx_format_memo(memo, 10, out, sizeof(out)));
        memo[3] = 0x1F;
        assert_false(tx_format_memo(memo, 10, out, sizeof(out)));
        memo[3] = 0x00;
        assert_false(tx_format_memo(memo, 10, out, sizeof(out)));
        assert_true(tx_format_memo(memo, 3, out, sizeof(out)));  // the bad byte outside the length
        assert_string_equal(out, " !\"");
        // NULL memo: only with length 0
        assert_true(tx_format_memo(NULL, 0, out, sizeof(out)));
        assert_string_equal(out, "");
        assert_false(tx_format_memo(NULL, 1, out, sizeof(out)));
        assert_false(tx_format_memo(memo, 0, NULL, 10));
        // TX_MEMO_STR_LEN holds the largest memo
        memset(memo, 'w', TX_MAX_MEMO_LEN);
        assert_true(tx_format_memo(memo, TX_MAX_MEMO_LEN, out, TX_MEMO_STR_LEN));
        assert_int_equal(strlen(out), TX_MAX_MEMO_LEN);
    }
}

static void test_memo_is_printable(void **state) {
    uint8_t b;
    (void) state;
    assert_true(tx_memo_is_printable(NULL, 0));
    assert_false(tx_memo_is_printable(NULL, 1));
    for (unsigned v = 0; v <= 0xFFu; v++) {
        b = (uint8_t) v;
        assert_int_equal(tx_memo_is_printable(&b, 1), v >= 0x20u && v <= 0x7Eu);
    }
}

// ---- NULL destinations and empty strings on failure, every formatter ----

static void test_null_destination(void **state) {
    uint8_t to[TX_ADDRESS_LEN] = {0};
    (void) state;
    assert_false(tx_format_amount(1, NULL, 100));
    assert_false(tx_format_u64(1, NULL, 100));
    assert_false(tx_format_address(to, NULL, 100));
    assert_false(tx_format_memo(to, 0, NULL, 100));
    // dst_len 0 with a destination: false and nothing written (ASan: the block is 1 byte, untouched check)
    {
        char c = 'Q';
        assert_false(tx_format_amount(1, &c, 0));
        assert_false(tx_format_u64(1, &c, 0));
        assert_false(tx_format_address(to, &c, 0));
        assert_false(tx_format_memo(to, 0, &c, 0));
        assert_int_equal(c, 'Q');
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_amount_texts),
        cmocka_unit_test(test_amount_against_sdk),
        cmocka_unit_test(test_u64_texts),
        cmocka_unit_test(test_address),
        cmocka_unit_test(test_memo),
        cmocka_unit_test(test_memo_is_printable),
        cmocka_unit_test(test_null_destination),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
