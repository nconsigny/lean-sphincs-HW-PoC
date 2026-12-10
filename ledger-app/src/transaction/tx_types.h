#pragma once

// The transaction "LSTX version 1" (doc/DESIGN.md 5.1, doc/TRANSACTION.md): a demonstration format with what
// a review must show. Integers are big-endian, every field has one encoding:
//
//   offset  bytes  field
//   0       1      version         must be 0x01
//   1       8      chain id        any
//   9       8      nonce           any
//   17      20     to              any 20 bytes
//   37      8      value           in units of 10^-9 LSX
//   45      8      max fee         same unit
//   53      2      memo length L   0 to 455
//   55      L      memo            every byte 0x20 to 0x7E; no space first, last or after a space; no
//                                  twelve bytes in a row that alternate one character and one space
//
// Portable: no SDK header, so that the unit tests and the fuzz targets build it for the host.

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t

#define MAX_TX_LEN 510u  // the largest payload of SIGN_TX (and the size of the reception buffer)

#define TX_VERSION      0x01u
#define TX_ADDRESS_LEN  20u
#define TX_FIXED_LEN    55u                          // every field before the memo
#define TX_MAX_MEMO_LEN (MAX_TX_LEN - TX_FIXED_LEN)  // 455
#define TX_DECIMALS     9u                           // value and max fee are in units of 10^-9 LSX

// m[32..36) of a SIGN_TX (doc/DESIGN.md 5.2): "LST" and the format version. An initializer, for
// `static const uint8_t w[TX_DOMAIN_WORD_LEN] = TX_DOMAIN_WORD;`.
#define TX_DOMAIN_WORD_LEN 4u
#define TX_DOMAIN_WORD     {0x4Cu, 0x53u, 0x54u, 0x01u}

// A compile-time check that also holds in gnu99 (the device build's standard), as LSF_STATIC_ASSERT of lsf.h.
#define TX_STATIC_ASSERT(cond, name) typedef char tx_static_assert_##name[(cond) ? 1 : -1]
TX_STATIC_ASSERT(TX_FIXED_LEN + TX_MAX_MEMO_LEN == MAX_TX_LEN, the_largest_memo_fills_the_payload);
TX_STATIC_ASSERT(TX_MAX_MEMO_LEN == 455u, the_memo_is_0_to_455_bytes);

// What transaction_deserialize returns. PARSING_OK is the only success; the dispatcher answers every other
// value with 0x6A80 (doc/DESIGN.md 5.1).
typedef enum {
    PARSING_OK = 1,
    VERSION_PARSING_ERROR = -1,   // no version byte
    VERSION_ERROR = -2,           // a version other than 0x01
    CHAIN_ID_PARSING_ERROR = -3,  // short chain id
    NONCE_PARSING_ERROR = -4,     // short nonce
    TO_PARSING_ERROR = -5,        // short destination
    VALUE_PARSING_ERROR = -6,     // short value
    FEE_PARSING_ERROR = -7,       // short max fee
    MEMO_LENGTH_ERROR = -8,       // short memo length, or a memo length over 455
    MEMO_PARSING_ERROR = -9,      // fewer memo bytes than the memo length says
    MEMO_ENCODING_ERROR = -10,    // a memo that breaks the memo's rule (a byte outside 0x20 to 0x7E, a space...)
    WRONG_LENGTH_ERROR = -11,     // more than MAX_TX_LEN bytes, or bytes after the memo
    ARGUMENT_ERROR = -12          // a NULL pointer, or a buffer whose offset is past its size
} parser_status_e;

// A parsed transaction. `to` and `memo` point into the buffer that was parsed: they are valid while that
// buffer holds the payload (for SIGN_TX: until rx_reset()). After a failed parse every field is zero and
// both pointers are NULL.
typedef struct {
    uint64_t       chain_id;  // any
    uint64_t       nonce;     // any
    uint64_t       value;     // units of 10^-9 LSX
    uint64_t       max_fee;   // units of 10^-9 LSX
    const uint8_t *to;        // TX_ADDRESS_LEN bytes
    const uint8_t *memo;      // memo_len bytes that keep the memo's rule; NULL when memo_len is 0
    uint16_t       memo_len;  // 0 to TX_MAX_MEMO_LEN
    uint8_t        version;   // TX_VERSION
} transaction_t;
