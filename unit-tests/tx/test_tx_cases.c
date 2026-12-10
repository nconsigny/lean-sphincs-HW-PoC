// The cases of doc/TRANSACTION.md (tx_cases.h, written by tx_cases.py) through the app's code: each payload is
// received in chunks of at most 255 bytes as a host sends it (rx_push), parsed (transaction_deserialize), and
// formatted (tx_format_*); its m is Keccak-256 of the payload, computed with the signing engine's sponge (lsf.c),
// followed by the domain word. Each refused payload gives its status.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "buffer.h"
#include "deserialize.h"
#include "lsf.h"
#include "reassembly.h"
#include "utils.h"

#include "tx_cases.h"

#define INS_SIGN_TX 0x06u

// Sends data in chunks of at most `chunk` bytes; returns the status of the last push.
static rx_status_e receive(const uint8_t *data, size_t len, size_t chunk, const uint8_t **out, size_t *out_len) {
    size_t      at = 0;
    uint8_t     k = 0;
    rx_status_e s;
    do {
        size_t n = len - at > chunk ? chunk : len - at;
        s = rx_push(INS_SIGN_TX, k, (at + n < len) ? RX_P2_MORE : RX_P2_LAST, data + at, (uint8_t) n, out, out_len);
        at += n;
        k++;
    } while (s == RX_MORE);
    return s;
}

static void message_of(const uint8_t *T, size_t len, uint8_t m[36]) {
    static const uint8_t word[TX_DOMAIN_WORD_LEN] = TX_DOMAIN_WORD;
    lsf_sponge_t         c;
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, T, (uint32_t) len);
    lsf_sponge_final(&c, 0x01, m, 32);  // Keccak-256: the original Keccak padding byte
    memcpy(m + 32, word, sizeof(word));
}

static void test_accepted(void **state) {
    (void) state;
    for (size_t i = 0; i < sizeof(TX_CASES) / sizeof(TX_CASES[0]); i++) {
        const tx_case_t    *c = &TX_CASES[i];
        static const size_t chunks[] = {255, 100, 3};  // 3: 170 chunks for 510 bytes (at most 255)
        for (size_t j = 0; j < sizeof(chunks) / sizeof(chunks[0]); j++) {
            const uint8_t *T;
            size_t         len;
            transaction_t  tx;
            buffer_t       buf;
            uint8_t        m[36];
            char           amount[TX_AMOUNT_STR_LEN], fee[TX_AMOUNT_STR_LEN], to[TX_ADDRESS_STR_LEN];
            char           chain[TX_U64_STR_LEN], nonce[TX_U64_STR_LEN], memo[TX_MEMO_STR_LEN];

            print_message("case %s, chunks of %zu\n", c->name, chunks[j]);
            assert_int_equal(receive(c->bytes, c->len, chunks[j], &T, &len), RX_COMPLETE);
            assert_int_equal(len, c->len);
            assert_memory_equal(T, c->bytes, len);
            buf = (buffer_t) {.ptr = (uint8_t *) T, .size = len, .offset = 0};
            assert_int_equal(transaction_deserialize(&buf, &tx), PARSING_OK);
            assert_true(tx.chain_id == c->chain_id);
            assert_true(tx.nonce == c->nonce);
            assert_true(tx.value == c->value);
            assert_true(tx.max_fee == c->max_fee);
            assert_memory_equal(tx.to, c->to, TX_ADDRESS_LEN);
            assert_int_equal(tx.memo_len, c->memo_len);

            assert_true(tx_format_amount(tx.value, amount, sizeof(amount)));
            assert_string_equal(amount, c->amount);
            assert_true(tx_format_address(tx.to, to, sizeof(to)));
            assert_string_equal(to, c->address);
            assert_true(tx_format_amount(tx.max_fee, fee, sizeof(fee)));
            assert_string_equal(fee, c->max_fees);
            assert_true(tx_format_u64(tx.chain_id, chain, sizeof(chain)));
            assert_string_equal(chain, c->chain_id_text);
            assert_true(tx_format_u64(tx.nonce, nonce, sizeof(nonce)));
            assert_string_equal(nonce, c->nonce_text);
            assert_true(tx_format_memo(tx.memo, tx.memo_len, memo, sizeof(memo)));
            assert_string_equal(memo, c->memo_text);
            // the memo's pages on the review: as many as the case says, each its text
            {
                char        paged[TX_MEMO_PAGES_LEN];
                size_t      pages = 99, joined = 0;
                const char *page = paged;
                assert_true(tx_format_memo_pages(tx.memo, tx.memo_len, paged, sizeof(paged), &pages));
                assert_int_equal(pages, c->memo_pages);
                for (size_t k = 0; k < pages; k++) {
                    assert_string_equal(page, c->memo_page[k]);
                    // without its line breaks, the page is the next bytes of the memo
                    for (const char *ch = page; *ch != '\0'; ch++) {
                        if (*ch != '\n') {
                            assert_int_equal(*ch, c->memo_text[joined]);
                            joined++;
                        }
                    }
                    page += strlen(page) + 1u;
                }
                assert_int_equal(joined, c->memo_len);
            }

            message_of(T, len, m);
            assert_memory_equal(m, c->m, sizeof(m));
            rx_reset();
        }
    }
}

static void test_rejected(void **state) {
    (void) state;
    for (size_t i = 0; i < sizeof(TX_REJECTED) / sizeof(TX_REJECTED[0]); i++) {
        const tx_rejected_t *r = &TX_REJECTED[i];
        transaction_t        tx;
        buffer_t             buf;
        const uint8_t       *T;
        size_t               len;
        rx_status_e          s;

        print_message("refused case %s\n", r->name);
        // the parser alone
        buf = (buffer_t) {.ptr = (uint8_t *) r->bytes, .size = r->len, .offset = 0};
        assert_int_equal(transaction_deserialize(&buf, &tx), r->status);
        // through the reception, as SIGN_TX sees it
        s = receive(r->bytes, r->len, 255, &T, &len);
        if (r->sw == 0x6A87u) {
            assert_int_equal(s, RX_ERR_LENGTH);
            assert_false(rx_active(INS_SIGN_TX));
        } else {
            assert_int_equal(r->sw, 0x6A80u);
            assert_int_equal(s, RX_COMPLETE);
            buf = (buffer_t) {.ptr = (uint8_t *) T, .size = len, .offset = 0};
            assert_int_equal(transaction_deserialize(&buf, &tx), r->status);
        }
        rx_reset();
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_accepted),
        cmocka_unit_test(test_rejected),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
