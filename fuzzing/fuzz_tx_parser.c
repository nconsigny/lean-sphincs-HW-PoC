// Fuzz target of the transaction parser (doc/DESIGN.md 12.5): transaction_deserialize on any byte string and, on
// success, every formatter. Beyond the sanitizers it checks what the parser promises, and stops (abort) at the
// first broken promise:
//   - a success is a payload of 55 to 510 bytes, consumed exactly, whose fields serialize back to the same bytes
//     (one encoding), and whose memo is printable;
//   - a failure leaves the transaction all zero;
//   - each formatter succeeds with its *_STR_LEN destination and with one of exactly its text's length plus one,
//     fails with an empty string one byte short, and the amount's digits are those of the SDK's
//     format_fpu64_trimmed.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "buffer.h"
#include "deserialize.h"
#include "format.h"
#include "utils.h"

#define CHECK(c)     \
    do {             \
        if (!(c)) {  \
            abort(); \
        }            \
    } while (0)

static void put_u64(uint8_t *out, uint64_t v) {
    for (size_t i = 0; i < 8u; i++) {
        out[i] = (uint8_t) (v >> (56u - 8u * i));
    }
}

typedef bool (*fmt_fn)(const void *arg, char *dst, size_t dst_len);

// The text f gives with a roomy destination, then the same in heap blocks of exactly len + 1 (true) and len
// (false, an empty string), so that ASan sees any write past them.
static void check_sizes(fmt_fn f, const void *arg, size_t max_len, char *text) {
    char  *dst;
    size_t len;

    CHECK(f(arg, text, max_len));
    len = strlen(text);
    CHECK(len + 1u <= max_len);
    dst = malloc(len + 1u);
    CHECK(dst != NULL);
    CHECK(f(arg, dst, len + 1u));
    CHECK(strcmp(dst, text) == 0);
    free(dst);
    dst = malloc(len ? len : 1u);
    CHECK(dst != NULL);
    dst[0] = 'Q';
    CHECK(!f(arg, dst, len));
    CHECK(len == 0u || dst[0] == '\0');
    free(dst);
}

static bool f_amount(const void *arg, char *dst, size_t dst_len) {
    return tx_format_amount(*(const uint64_t *) arg, dst, dst_len);
}
static bool f_u64(const void *arg, char *dst, size_t dst_len) {
    return tx_format_u64(*(const uint64_t *) arg, dst, dst_len);
}
static bool f_address(const void *arg, char *dst, size_t dst_len) {
    return tx_format_address((const uint8_t *) arg, dst, dst_len);
}
static const transaction_t *g_tx;
static bool                 f_memo(const void *arg, char *dst, size_t dst_len) {
    (void) arg;
    return tx_format_memo(g_tx->memo, g_tx->memo_len, dst, dst_len);
}

static void check_amount(uint64_t v) {
    char text[TX_AMOUNT_STR_LEN], sdk[64];
    check_sizes(f_amount, &v, sizeof(text), text);
    memset(sdk, 0, sizeof(sdk));  // format_fpu64 may leave the NUL to the caller
    CHECK(format_fpu64_trimmed(sdk, sizeof(sdk), v, TX_DECIMALS));
    CHECK(strlen(sdk) + 4u == strlen(text) && memcmp(sdk, text, strlen(sdk)) == 0);
    CHECK(strcmp(text + strlen(sdk), " LSX") == 0);
}

static void check_u64(uint64_t v) {
    char text[TX_U64_STR_LEN], sdk[TX_U64_STR_LEN];
    check_sizes(f_u64, &v, sizeof(text), text);
    CHECK(format_u64(sdk, sizeof(sdk), v));
    CHECK(strcmp(sdk, text) == 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    transaction_t   tx;
    buffer_t        buf = {.ptr = (uint8_t *) data, .size = size, .offset = 0};
    parser_status_e status;

    memset(&tx, 0xA5, sizeof(tx));
    status = transaction_deserialize(&buf, &tx);
    if (status != PARSING_OK) {
        static const transaction_t zero;
        CHECK(status <= VERSION_PARSING_ERROR && status >= ARGUMENT_ERROR);
        CHECK(memcmp(&tx, &zero, sizeof(tx)) == 0);
    } else {
        uint8_t again[MAX_TX_LEN];
        char    text[TX_MEMO_STR_LEN];

        CHECK(size >= TX_FIXED_LEN && size <= MAX_TX_LEN);
        CHECK(buf.offset == size);
        CHECK(tx.version == TX_VERSION && tx.memo_len <= TX_MAX_MEMO_LEN);
        CHECK(size == TX_FIXED_LEN + tx.memo_len);
        CHECK(tx.to == data + 17);
        CHECK(tx.memo_len == 0u ? tx.memo == NULL : tx.memo == data + TX_FIXED_LEN);
        for (size_t i = TX_FIXED_LEN; i < size; i++) {
            CHECK(data[i] >= 0x20u && data[i] <= 0x7Eu);  // the memo rule, checked here on its own
        }
        // one encoding: the fields give back the bytes
        again[0] = tx.version;
        put_u64(again + 1, tx.chain_id);
        put_u64(again + 9, tx.nonce);
        memcpy(again + 17, tx.to, TX_ADDRESS_LEN);
        put_u64(again + 37, tx.value);
        put_u64(again + 45, tx.max_fee);
        again[53] = (uint8_t) (tx.memo_len >> 8);
        again[54] = (uint8_t) tx.memo_len;
        if (tx.memo_len != 0u) {
            memcpy(again + TX_FIXED_LEN, tx.memo, tx.memo_len);
        }
        CHECK(memcmp(again, data, size) == 0);
        // every formatter of the review
        check_amount(tx.value);
        check_amount(tx.max_fee);
        check_u64(tx.chain_id);
        check_u64(tx.nonce);
        check_sizes(f_address, tx.to, TX_ADDRESS_STR_LEN, text);
        CHECK(strlen(text) == 42u && text[0] == '0' && text[1] == 'x');
        g_tx = &tx;
        check_sizes(f_memo, NULL, TX_MEMO_STR_LEN, text);
        CHECK(strlen(text) == tx.memo_len);
        CHECK(tx.memo_len == 0u || memcmp(text, tx.memo, tx.memo_len) == 0);
    }
    // the formatters on any value, whether or not the bytes parsed
    if (size >= 8u) {
        uint64_t v = 0;
        for (size_t i = 0; i < 8u; i++) {
            v = (v << 8) | data[size - 8u + i];
        }
        check_amount(v);
        check_u64(v);
    }
    if (size >= TX_ADDRESS_LEN) {
        char text[TX_ADDRESS_STR_LEN];
        check_sizes(f_address, data, sizeof(text), text);
    }
    {
        // the memo formatter on any bytes: accepted exactly when printable and at most 455
        size_t len = size > TX_MAX_MEMO_LEN + 1u ? TX_MAX_MEMO_LEN + 1u : size;
        char   text[TX_MEMO_STR_LEN + 1];
        bool   ok = tx_format_memo(data, len, text, sizeof(text));
        bool   printable = true;
        for (size_t i = 0; i < len; i++) {
            printable = printable && data[i] >= 0x20u && data[i] <= 0x7Eu;
        }
        CHECK(ok == (len <= TX_MAX_MEMO_LEN && printable));
        CHECK(tx_memo_is_printable(data, len) == printable);
        CHECK(ok ? (strlen(text) == len && (len == 0u || memcmp(text, data, len) == 0)) : text[0] == '\0');
    }
    return 0;
}
