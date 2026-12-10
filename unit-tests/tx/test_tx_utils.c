// Unit tests of the formatters (doc/DESIGN.md 9.5, 12.2): exact texts, the size each needs (that size succeeds,
// one byte less fails with an empty string, never a truncated one), NULL pointers, and the amount against the
// SDK's format_fpu64_trimmed (lib_standard_app/format.c), whose digits it must give. Each destination is a heap
// block of exactly the size passed, so that ASan reports any write past it. The memo's rule (5.1) and its pages on
// the review: every memo of up to 20 bytes over a letter and the space, random and worst-case memos up to 455.

#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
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
        memo[i] = (uint8_t) (0x21 + i % 94u);  // every byte but the space, whose places have their own tests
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
        assert_string_equal(out, "!\"#");
        // a memo the memo's rule refuses is never formatted: a space first, last, twice, or no place for a line break
        assert_true(tx_format_memo((const uint8_t *) "a b", 3, out, sizeof(out)));
        assert_string_equal(out, "a b");
        assert_false(tx_format_memo((const uint8_t *) " ab", 3, out, sizeof(out)));
        assert_int_equal(out[0], '\0');
        assert_false(tx_format_memo((const uint8_t *) "ab ", 3, out, sizeof(out)));
        assert_false(tx_format_memo((const uint8_t *) "a  b", 4, out, sizeof(out)));
        assert_false(tx_format_memo((const uint8_t *) "a b c d e f g", 13, out, sizeof(out)));
        memo[3] = '$';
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

// ---- The memo's rule (5.1) ----

// The rule as 5.1 states it, written another way than utils.c: every byte printable; no space first or last; no
// two spaces in a row; and no 12 bytes in a row without two neighbours that are both not spaces.
static bool rule(const uint8_t *memo, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (memo[i] < 0x20u || memo[i] > 0x7Eu) {
            return false;
        }
    }
    if (len == 0u) {
        return true;
    }
    if (memo[0] == ' ' || memo[len - 1u] == ' ') {
        return false;
    }
    for (size_t i = 0; i + 1u < len; i++) {
        if (memo[i] == ' ' && memo[i + 1u] == ' ') {
            return false;
        }
    }
    for (size_t at = 0; at + 12u <= len; at++) {
        bool place = false;
        for (size_t i = at; i + 1u < at + 12u; i++) {
            place = place || (memo[i] != ' ' && memo[i + 1u] != ' ');
        }
        if (!place) {
            return false;
        }
    }
    return true;
}

static void test_memo_is_valid(void **state) {
    static const char *const good[] = {"a",           "ab",           "a b",          "rent for December",
                                       "a b c d e f", "a b c d e fg", "ab c d e f g", "~ !"};
    static const char *const bad[] = {" ",
                                      "  ",
                                      " a",
                                      "a ",
                                      "a  b",
                                      "a b c d e f ",
                                      " a b c d e f",
                                      "a b c d e f g",
                                      "ab c d e f g h",
                                      "x = 1 + 2 + 3"};
    uint8_t                  b;
    (void) state;
    assert_true(tx_memo_is_valid(NULL, 0));
    assert_false(tx_memo_is_valid(NULL, 1));
    for (unsigned v = 0; v <= 0xFFu; v++) {
        b = (uint8_t) v;
        assert_int_equal(tx_memo_is_valid(&b, 1), v > 0x20u && v <= 0x7Eu);  // a memo of one space is refused
    }
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        assert_true(tx_memo_is_valid((const uint8_t *) good[i], strlen(good[i])));
    }
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert_false(tx_memo_is_valid((const uint8_t *) bad[i], strlen(bad[i])));
    }
    // a byte that is not printable anywhere in a valid memo
    {
        uint8_t memo[] = "pay bob 3 LSX";
        for (size_t i = 0; i + 1u < sizeof(memo); i++) {
            uint8_t keep = memo[i];
            memo[i] = 0x7F;
            assert_false(tx_memo_is_valid(memo, sizeof(memo) - 1u));
            memo[i] = 0x1F;
            assert_false(tx_memo_is_valid(memo, sizeof(memo) - 1u));
            memo[i] = keep;
            assert_true(tx_memo_is_valid(memo, sizeof(memo) - 1u));
        }
    }
}

// ---- tx_format_memo_pages: the memo as the review shows it (9.5) ----

// Lays the memo out into a heap block of exactly `dst_len` bytes. Returns the number of lines, or -1 when the
// formatter refused (after checking that it left an empty string and no page). On success checks every property
// of the layout: the bytes are the memo's, in order, nothing added but one '\n' or NUL after each line; a line is
// 1 to 11 characters and neither starts nor ends with a space; a page is 1 to 3 lines, and only the last page may
// have fewer than 3; each line is the longest the rule allows.
static int layout(const uint8_t *memo, size_t len, size_t dst_len, size_t *pages_out) {
    char  *dst = malloc(dst_len ? dst_len : 1u);
    size_t pages = 77, at = 0, used = 0, lines = 0, in_page = 0, seen_pages = 0;
    bool   ok;

    assert_non_null(dst);
    memset(dst, 'Q', dst_len ? dst_len : 1u);
    ok = tx_format_memo_pages(memo, len, dst, dst_len, &pages);
    if (!ok) {
        assert_int_equal(pages, 0);
        if (dst_len != 0u) {
            assert_int_equal(dst[0], '\0');
        }
        free(dst);
        return -1;
    }
    if (len == 0u) {
        assert_int_equal(pages, 0);
        assert_int_equal(dst[0], '\0');
    }
    while (at < len) {
        size_t n = 0;
        while (used + n < dst_len && dst[used + n] != '\n' && dst[used + n] != '\0') {
            n++;
        }
        assert_true(used + n < dst_len);  // the line's end is inside the block
        assert_true(n >= 1u && n <= TX_MEMO_LINE_LEN);
        assert_true(at + n <= len);
        assert_memory_equal(dst + used, memo + at, n);
        assert_true(dst[used] != ' ' && dst[used + n - 1u] != ' ');
        if (at + n < len) {
            // not the last line: more than 11 bytes were left; it ends between two bytes that are not spaces, and
            // no later place within 11 bytes of its start would do
            assert_true(len - at > TX_MEMO_LINE_LEN);
            assert_true(memo[at + n] != ' ');
            for (size_t p = at + n + 1u; p <= at + TX_MEMO_LINE_LEN; p++) {
                assert_true(memo[p - 1u] == ' ' || memo[p] == ' ');
            }
        } else {
            assert_true(len - at <= TX_MEMO_LINE_LEN);
        }
        lines++;
        in_page++;
        at += n;
        if (dst[used + n] == '\0') {
            seen_pages++;
            assert_true(in_page <= TX_MEMO_PAGE_LINES);
            assert_true(in_page == TX_MEMO_PAGE_LINES || at == len);  // only the last page is short
            in_page = 0;
        } else {
            assert_true(in_page < TX_MEMO_PAGE_LINES && at < len);  // a '\n' is never the end of a page or of the memo
        }
        used += n + 1u;
    }
    assert_int_equal(in_page, 0);
    assert_int_equal(seen_pages, pages);
    assert_int_equal(pages, (lines + TX_MEMO_PAGE_LINES - 1u) / TX_MEMO_PAGE_LINES);
    assert_true(lines <= TX_MEMO_MAX_LINES && pages <= TX_MEMO_MAX_PAGES);
    // a line that is not the last starts at least 12 bytes before the end, and two lines in a row, when another
    // follows, hold at least 12 bytes
    assert_true(len > TX_MEMO_LINE_LEN ? lines <= 2u * ((len - 12u) / 12u) + 3u : lines <= 1u);
    assert_true(used == len + lines || (len == 0u && used == 0u));
    free(dst);
    if (pages_out != NULL) {
        *pages_out = pages;
    }
    return (int) lines;
}

// The layout with the size it needs exactly, with more, and with one byte less (refused); a memo the rule refuses
// is refused whatever the room.
static int check_layout(const uint8_t *memo, size_t len, size_t *pages_out) {
    int lines;
    if (!rule(memo, len) || len > TX_MAX_MEMO_LEN) {
        assert_false(tx_memo_is_valid(memo, len) && len <= TX_MAX_MEMO_LEN);
        assert_int_equal(layout(memo, len, TX_MEMO_PAGES_LEN + 8u, NULL), -1);
        return -1;
    }
    assert_true(tx_memo_is_valid(memo, len));
    lines = layout(memo, len, TX_MEMO_PAGES_LEN, pages_out);
    assert_true(lines >= 0);
    assert_int_equal(layout(memo, len, len + (size_t) (lines != 0 ? lines : 1), NULL), lines);
    assert_int_equal(layout(memo, len, len + (size_t) (lines != 0 ? lines : 1) - 1u, NULL), -1);
    return lines;
}

static void test_memo_pages_texts(void **state) {
    static const struct {
        const char *memo;
        size_t      pages;
        const char *text;  // the pages one after another, each ended by '|' here in place of its NUL
    } cases[] = {
        {"", 0, ""},
        {"a", 1, "a|"},
        {"rent for De", 1, "rent for De|"},
        {"rent for December", 1, "rent for De\ncember|"},
        {"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW", 1, "WWWWWWWWWWW\nWWWWWWWWWWW\nWWWWWWWWWWW|"},
        {"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW", 2, "WWWWWWWWWWW\nWWWWWWWWWWW\nWWWWWWWWWWW|W|"},
        // a break steps back from a space: never a space at the start or at the end of a line
        {"abcdefghij klmnopqrst uvw", 1, "abcdefghi\nj klmnopqrs\nt uvw|"},
        {"abcdefghijk lmnopqrstu vwx", 1, "abcdefghij\nk lmnopqrst\nu vwx|"},
        {"a b c d e fg", 1, "a b c d e f\ng|"},
        {"ab c d e f g", 1, "a\nb c d e f g|"},
        {"ab c d e f gh i j k l mn o", 2, "a\nb c d e f g\nh i j k l m|n o|"},
    };
    char out[TX_MEMO_PAGES_LEN];
    (void) state;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        size_t pages = 99, len = strlen(cases[i].memo), n = strlen(cases[i].text);
        assert_true(tx_format_memo_pages((const uint8_t *) cases[i].memo, len, out, sizeof(out), &pages));
        assert_int_equal(pages, cases[i].pages);
        for (size_t j = 0; j < n; j++) {
            assert_int_equal(out[j], cases[i].text[j] == '|' ? '\0' : cases[i].text[j]);
        }
        check_layout((const uint8_t *) cases[i].memo, len, NULL);
    }
    // NULL pointers: no destination, no page count, no memo
    {
        size_t pages = 5;
        assert_false(tx_format_memo_pages((const uint8_t *) "ab", 2, NULL, 10, &pages));
        assert_int_equal(pages, 0);
        out[0] = 'Q';
        assert_false(tx_format_memo_pages((const uint8_t *) "ab", 2, out, sizeof(out), NULL));
        assert_int_equal(out[0], '\0');
        pages = 5;
        assert_false(tx_format_memo_pages(NULL, 2, out, sizeof(out), &pages));
        assert_int_equal(pages, 0);
        assert_true(tx_format_memo_pages(NULL, 0, out, sizeof(out), &pages));
        assert_int_equal(pages, 0);
        out[0] = 'Q';
        assert_false(tx_format_memo_pages((const uint8_t *) "ab", 2, out, 0, &pages));
        assert_int_equal(out[0], 'Q');
    }
}

// Every memo of 0 to 20 bytes over one letter and the space (2,097,151 of them): the rule of utils.c is the rule
// as written above, and every accepted memo is laid out with every property of layout().
static void test_memo_pages_every_short_memo(void **state) {
    uint8_t memo[20];
    size_t  accepted = 0;
    (void) state;
    for (size_t len = 0; len <= sizeof(memo); len++) {
        for (uint32_t bits = 0; bits < (1u << len); bits++) {
            bool want;
            for (size_t i = 0; i < len; i++) {
                memo[i] = ((bits >> i) & 1u) != 0u ? ' ' : 'x';
            }
            want = rule(memo, len);
            assert_int_equal(tx_memo_is_valid(memo, len), want);
            if (want) {
                accepted++;
                assert_true(check_layout(memo, len, NULL) >= 0);
            } else if (bits % 64u == 0u) {
                assert_int_equal(check_layout(memo, len, NULL), -1);  // (a sample: each costs a heap block)
            }
        }
    }
    assert_true(accepted > 1000u);
}

static void test_memo_pages_long_memos(void **state) {
    uint8_t  memo[TX_MAX_MEMO_LEN + 1];
    uint32_t x = 0xC0FFEE11u;
    size_t   pages = 0, valid = 0;
    (void) state;
    // the worst case, "ab c d e f g" over and over: a line of one character, then eleven bytes that alternate,
    // two lines for 12 bytes; 37 times, then the 11 bytes left are the last line: 75 lines, the bound
    for (size_t i = 0; i < TX_MAX_MEMO_LEN; i++) {
        memo[i] = (i % 12u == 0u || i % 2u == 1u) ? (uint8_t) ('a' + i % 26u) : ' ';
    }
    memo[TX_MAX_MEMO_LEN - 1u] = 'z';  // (not a space at the end)
    assert_int_equal(check_layout(memo, TX_MAX_MEMO_LEN, &pages), 75);
    assert_int_equal(TX_MEMO_MAX_LINES, 75);
    assert_int_equal(pages, TX_MEMO_MAX_PAGES);
    assert_int_equal(TX_MAX_MEMO_LEN + TX_MEMO_MAX_LINES, TX_MEMO_PAGES_LEN);
    // the same pattern at every length: never more lines than the bound of its length allows (layout() checks)
    for (size_t len = 1; len <= TX_MAX_MEMO_LEN; len++) {
        uint8_t keep = memo[len - 1u];
        if (keep == ' ') {
            memo[len - 1u] = 'z';
        }
        assert_true(check_layout(memo, len, NULL) >= 1);
        memo[len - 1u] = keep;
    }
    // no space at all: lines of 11, 42 of them, 14 pages
    memset(memo, 'W', sizeof(memo));
    assert_int_equal(check_layout(memo, TX_MAX_MEMO_LEN, &pages), 42);
    assert_int_equal(pages, 14);
    // 456 bytes: over the format's limit
    assert_int_equal(layout(memo, TX_MAX_MEMO_LEN + 1u, TX_MEMO_PAGES_LEN + 8u, NULL), -1);
    // pseudo-random memos of every length class, with spaces at every density; the refused ones are refused
    for (int round = 0; round < 20000; round++) {
        size_t   len;
        uint32_t density;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        len = (round % 4 == 0) ? TX_MAX_MEMO_LEN - x % 3u : 1u + x % TX_MAX_MEMO_LEN;
        density = 2u + (x >> 9) % 12u;
        for (size_t i = 0; i < len; i++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            memo[i] = (x % density == 0u && i != 0u && i + 1u != len && memo[i - 1u] != ' ')
                          ? ' '
                          : (uint8_t) (0x21u + (x >> 8) % 94u);
        }
        if (check_layout(memo, len, NULL) >= 0) {
            valid++;
        }
    }
    assert_true(valid > 5000u);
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
        cmocka_unit_test(test_memo_is_valid),
        cmocka_unit_test(test_memo_pages_texts),
        cmocka_unit_test(test_memo_pages_every_short_memo),
        cmocka_unit_test(test_memo_pages_long_memos),
        cmocka_unit_test(test_null_destination),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
