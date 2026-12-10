// The formatters of the transaction review and the memo's byte rule (doc/DESIGN.md 5.1, 9.5). Portable: no SDK
// header. Each formatter computes the length it needs first and writes only when the destination holds it.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy

#include "utils.h"

#define TX_UNIT_SUFFIX     " LSX"
#define TX_UNIT_SUFFIX_LEN 4u
#define U64_DIGITS_MAX     20u

TX_STATIC_ASSERT(TX_DECIMALS == 9u, tx_format_amount_divides_by_10_to_the_9);

static const char HEX_DIGITS[16] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

// A failed format leaves an empty string where there is room for one.
static bool fail(char *dst, size_t dst_len) {
    if (dst != NULL && dst_len != 0u) {
        dst[0] = '\0';
    }
    return false;
}

// The decimal digits of v, most significant first, in out[0..n); returns n (1 to 20).
static size_t u64_digits(uint64_t v, char out[U64_DIGITS_MAX]) {
    char   rev[U64_DIGITS_MAX];
    size_t n = 0;
    do {
        rev[n] = (char) ('0' + (char) (v % 10u));
        v /= 10u;
        n++;
    } while (v != 0u && n < U64_DIGITS_MAX);
    for (size_t i = 0; i < n; i++) {
        out[i] = rev[n - 1u - i];
    }
    return n;
}

bool tx_memo_is_printable(const uint8_t *memo, size_t len) {
    if (len == 0u) {
        return true;
    }
    if (memo == NULL) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (memo[i] < 0x20u || memo[i] > 0x7Eu) {
            return false;
        }
    }
    return true;
}

bool tx_format_u64(uint64_t v, char *dst, size_t dst_len) {
    char   digits[U64_DIGITS_MAX];
    size_t n;

    if (dst == NULL) {
        return false;
    }
    n = u64_digits(v, digits);
    if (dst_len < n + 1u) {
        return fail(dst, dst_len);
    }
    memcpy(dst, digits, n);
    dst[n] = '\0';
    return true;
}

bool tx_format_amount(uint64_t v, char *dst, size_t dst_len) {
    char     int_digits[U64_DIGITS_MAX];
    char     frac_digits[TX_DECIMALS];
    size_t   n_int, n_frac, need, pos;
    uint64_t whole = v / 1000000000u;
    uint32_t frac = (uint32_t) (v % 1000000000u);

    if (dst == NULL) {
        return false;
    }
    n_int = u64_digits(whole, int_digits);
    // the 9 decimals, leading zeros kept, then the trailing zeros dropped
    for (size_t i = 0; i < TX_DECIMALS; i++) {
        frac_digits[TX_DECIMALS - 1u - i] = (char) ('0' + (char) (frac % 10u));
        frac /= 10u;
    }
    n_frac = TX_DECIMALS;
    while (n_frac > 0u && frac_digits[n_frac - 1u] == '0') {
        n_frac--;
    }
    need = n_int + (n_frac != 0u ? 1u + n_frac : 0u) + TX_UNIT_SUFFIX_LEN;
    if (dst_len < need + 1u) {
        return fail(dst, dst_len);
    }
    memcpy(dst, int_digits, n_int);
    pos = n_int;
    if (n_frac != 0u) {
        dst[pos] = '.';
        memcpy(dst + pos + 1u, frac_digits, n_frac);
        pos += 1u + n_frac;
    }
    memcpy(dst + pos, TX_UNIT_SUFFIX, TX_UNIT_SUFFIX_LEN);
    dst[pos + TX_UNIT_SUFFIX_LEN] = '\0';
    return true;
}

bool tx_format_address(const uint8_t to[20], char *dst, size_t dst_len) {
    if (dst == NULL) {
        return false;
    }
    if (to == NULL || dst_len < TX_ADDRESS_STR_LEN) {
        return fail(dst, dst_len);
    }
    dst[0] = '0';
    dst[1] = 'x';
    for (size_t i = 0; i < TX_ADDRESS_LEN; i++) {
        dst[2u + 2u * i] = HEX_DIGITS[to[i] >> 4];
        dst[2u + 2u * i + 1u] = HEX_DIGITS[to[i] & 0x0Fu];
    }
    dst[TX_ADDRESS_STR_LEN - 1u] = '\0';
    return true;
}

bool tx_format_memo(const uint8_t *memo, size_t len, char *dst, size_t dst_len) {
    if (dst == NULL) {
        return false;
    }
    if (len > TX_MAX_MEMO_LEN || dst_len < len + 1u || !tx_memo_is_printable(memo, len)) {
        return fail(dst, dst_len);
    }
    if (len != 0u) {
        memcpy(dst, memo, len);
    }
    dst[len] = '\0';
    return true;
}
