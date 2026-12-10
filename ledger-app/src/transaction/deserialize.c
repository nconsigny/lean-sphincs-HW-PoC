// The parser of "LSTX version 1" (doc/DESIGN.md 5.1), on the structure of Ledger's app-boilerplate
// (src/transaction/deserialize.c). Every read goes through the bounds-checked readers of lib_standard_app's
// buffer.h; no SDK header other than buffer.h, so that the unit tests and the fuzz targets build it for the host.

#include <stdint.h>  // uint*_t
#include <string.h>  // memset

#include "buffer.h"

#include "deserialize.h"
#include "utils.h"

static parser_status_e parse(buffer_t *buf, transaction_t *tx) {
    // version
    if (!buffer_read_u8(buf, &tx->version)) {
        return VERSION_PARSING_ERROR;
    }
    if (tx->version != TX_VERSION) {
        return VERSION_ERROR;
    }
    // chain id, nonce
    if (!buffer_read_u64(buf, &tx->chain_id, BE)) {
        return CHAIN_ID_PARSING_ERROR;
    }
    if (!buffer_read_u64(buf, &tx->nonce, BE)) {
        return NONCE_PARSING_ERROR;
    }
    // to: 20 bytes, kept in place
    if (!buffer_can_read(buf, TX_ADDRESS_LEN)) {
        return TO_PARSING_ERROR;
    }
    tx->to = buf->ptr + buf->offset;
    if (!buffer_seek_cur(buf, TX_ADDRESS_LEN)) {
        return TO_PARSING_ERROR;
    }
    // value, max fee
    if (!buffer_read_u64(buf, &tx->value, BE)) {
        return VALUE_PARSING_ERROR;
    }
    if (!buffer_read_u64(buf, &tx->max_fee, BE)) {
        return FEE_PARSING_ERROR;
    }
    // memo length, then the memo, kept in place
    if (!buffer_read_u16(buf, &tx->memo_len, BE) || tx->memo_len > TX_MAX_MEMO_LEN) {
        return MEMO_LENGTH_ERROR;
    }
    if (!buffer_can_read(buf, tx->memo_len)) {
        return MEMO_PARSING_ERROR;
    }
    if (tx->memo_len != 0u) {
        tx->memo = buf->ptr + buf->offset;
    }
    if (!buffer_seek_cur(buf, tx->memo_len)) {
        return MEMO_PARSING_ERROR;
    }
    if (!tx_memo_is_printable(tx->memo, tx->memo_len)) {
        return MEMO_ENCODING_ERROR;
    }
    // consumed exactly
    return (buf->offset == buf->size) ? PARSING_OK : WRONG_LENGTH_ERROR;
}

parser_status_e transaction_deserialize(buffer_t *buf, transaction_t *tx) {
    parser_status_e status;

    if (tx == NULL) {
        return ARGUMENT_ERROR;
    }
    memset(tx, 0, sizeof(*tx));
    if (buf == NULL || buf->ptr == NULL || buf->offset > buf->size) {
        return ARGUMENT_ERROR;
    }
    if (buf->size - buf->offset > MAX_TX_LEN) {
        return WRONG_LENGTH_ERROR;
    }
    status = parse(buf, tx);
    if (status != PARSING_OK) {
        memset(tx, 0, sizeof(*tx));
    }
    return status;
}
