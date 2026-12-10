#pragma once

// The formatters of the transaction review (doc/DESIGN.md 9.5) and the memo's byte rule (5.1). Portable: no
// SDK header.
//
// Each formatter writes a NUL-terminated string and returns true, or returns false and writes nothing but an
// empty string (dst[0] = '\0' when dst_len is not 0): a destination too small, a NULL pointer, or an input
// out of its range. Nothing is ever truncated. The *_STR_LEN sizes below always suffice.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "tx_types.h"

#define TX_AMOUNT_STR_LEN  26u                              // "18446744073.709551615 LSX" and its NUL
#define TX_ADDRESS_STR_LEN (2u + 2u * TX_ADDRESS_LEN + 1u)  // "0x", 40 hexadecimal characters, NUL
#define TX_U64_STR_LEN     21u                              // "18446744073709551615" and its NUL
#define TX_MEMO_STR_LEN    (TX_MAX_MEMO_LEN + 1u)           // 455 characters and NUL

/** true if each of the len bytes is 0x20 to 0x7E (len 0: true; memo NULL with len > 0: false). */
bool tx_memo_is_printable(const uint8_t *memo, size_t len);

/** An amount in units of 10^-9 LSX: decimal, 9 decimals with the trailing zeros and a bare point removed,
    then " LSX" ("1.5 LSX", "0.000021 LSX", "0 LSX"). The same digits as the SDK's
    format_fpu64_trimmed(dst, dst_len, v, 9). */
bool tx_format_amount(uint64_t v, char *dst, size_t dst_len);

/** "0x" and the 20 bytes in lowercase hexadecimal (42 characters). */
bool tx_format_address(const uint8_t to[20], char *dst, size_t dst_len);

/** The memo as text: its len bytes, each 0x20 to 0x7E, at most TX_MAX_MEMO_LEN of them, then NUL. */
bool tx_format_memo(const uint8_t *memo, size_t len, char *dst, size_t dst_len);

/** An unsigned integer in decimal, no separator (chain id and nonce). */
bool tx_format_u64(uint64_t v, char *dst, size_t dst_len);
