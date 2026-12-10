#pragma once

// The formatters of the transaction review (doc/DESIGN.md 9.5) and the memo's rule (5.1). Portable: no
// SDK header.
//
// Each formatter writes a NUL-terminated string and returns true, or returns false and writes nothing but an
// empty string (dst[0] = '\0' when dst_len is not 0): a destination too small, a NULL pointer, or an input
// out of its range. Nothing is ever truncated. The *_STR_LEN sizes below always suffice.
//
// The memo on the review. The device cuts the memo into lines and pages itself, so that nothing is left to the
// display library's own line breaking and paging: a line holds at most TX_MEMO_LINE_LEN characters (11 of the
// widest glyph of the Nano's text font, 10 pixels, fit the 114 pixels of a line) and a page TX_MEMO_PAGE_LINES
// lines. No byte is added or dropped, and no line starts or ends with a space: the lines read one after another
// are the memo byte for byte, and every space of it is drawn between two characters. A line break is therefore
// never a space. The memo's rule (tx_memo_is_valid) is what makes this possible for every accepted memo.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "tx_types.h"

#define TX_AMOUNT_STR_LEN  26u                              // "18446744073.709551615 LSX" and its NUL
#define TX_ADDRESS_STR_LEN (2u + 2u * TX_ADDRESS_LEN + 1u)  // "0x", 40 hexadecimal characters, NUL
#define TX_U64_STR_LEN     21u                              // "18446744073709551615" and its NUL
#define TX_MEMO_STR_LEN    (TX_MAX_MEMO_LEN + 1u)           // 455 characters and NUL

#define TX_MEMO_LINE_LEN   11u  // characters of a line of the memo on the review, at most
#define TX_MEMO_PAGE_LINES 3u   // lines of a page
// Two lines in a row, when another follows them, hold at least TX_MEMO_LINE_LEN + 1 bytes (the second ends past
// the last place where the first could have ended), and a line that is not the last starts at least that many
// bytes before the memo's end: at most 75 lines, 25 pages, for 455 bytes ("ab c d e f g" over and over is that
// case; without a space it is 42 lines on 14 pages).
#define TX_MEMO_MAX_LINES (2u * ((TX_MAX_MEMO_LEN - (TX_MEMO_LINE_LEN + 1u)) / (TX_MEMO_LINE_LEN + 1u)) + 3u)
#define TX_MEMO_MAX_PAGES ((TX_MEMO_MAX_LINES + TX_MEMO_PAGE_LINES - 1u) / TX_MEMO_PAGE_LINES)
#define TX_MEMO_PAGES_LEN (TX_MAX_MEMO_LEN + TX_MEMO_MAX_LINES)  // every byte, and a '\n' or a NUL after each line
TX_STATIC_ASSERT(TX_MEMO_MAX_LINES == 75u && TX_MEMO_MAX_PAGES == 25u && TX_MEMO_PAGES_LEN == 530u,
                 the_largest_memo_is_at_most_75_lines_on_25_pages);

/** true if each of the len bytes is 0x20 to 0x7E (len 0: true; memo NULL with len > 0: false). */
bool tx_memo_is_printable(const uint8_t *memo, size_t len);

/** The memo's rule (doc/DESIGN.md 5.1): true if each byte is 0x20 to 0x7E, the memo neither starts nor ends with
    a space, holds no two spaces in a row, and holds no TX_MEMO_LINE_LEN + 1 bytes in a row without two
    neighbours that are both not spaces (twelve bytes that alternate one character and one space: a line could
    not be broken there without a space at its edge). len 0: true. */
bool tx_memo_is_valid(const uint8_t *memo, size_t len);

/** An amount in units of 10^-9 LSX: decimal, 9 decimals with the trailing zeros and a bare point removed,
    then " LSX" ("1.5 LSX", "0.000021 LSX", "0 LSX"). The same digits as the SDK's
    format_fpu64_trimmed(dst, dst_len, v, 9). */
bool tx_format_amount(uint64_t v, char *dst, size_t dst_len);

/** "0x" and the 20 bytes in lowercase hexadecimal (42 characters). */
bool tx_format_address(const uint8_t to[20], char *dst, size_t dst_len);

/** The memo as text: its len bytes, at most TX_MAX_MEMO_LEN of them, then NUL. A memo that tx_memo_is_valid
    refuses is refused. */
bool tx_format_memo(const uint8_t *memo, size_t len, char *dst, size_t dst_len);

/** The memo as the review shows it: *pages strings one after another in dst, each NUL-terminated, each one page:
    at most TX_MEMO_PAGE_LINES lines of at most TX_MEMO_LINE_LEN characters, separated by '\n'. Each line is the
    longest that ends at the memo's end or between two bytes that are not spaces. Without the '\n' and the NULs
    the bytes written are the memo's. len 0: no page, an empty string. TX_MEMO_PAGES_LEN bytes always suffice.
    A memo over TX_MAX_MEMO_LEN, or one that tx_memo_is_valid refuses, is refused. */
bool tx_format_memo_pages(const uint8_t *memo, size_t len, char *dst, size_t dst_len, size_t *pages);

/** An unsigned integer in decimal, no separator (chain id and nonce). */
bool tx_format_u64(uint64_t v, char *dst, size_t dst_len);
