// The reviews of what is signed (doc/DESIGN.md 9.5): SIGN_TX's transaction, SIGN_HASH's raw message behind the
// blind-signing setting, and the choice shown when that setting is off. The device computes the signature while a
// review is on screen (the pump, op/op.c); the pages do not depend on it (7.6).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <string.h>   // explicit_bzero

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"

#include "action/validate.h"
#include "display.h"
#include "menu.h"
#include "transaction/utils.h"

// The display strings of a transaction (transaction/utils.h gives their sizes) ...
static char g_amount[TX_AMOUNT_STR_LEN];
static char g_to[TX_ADDRESS_STR_LEN];
static char g_fee[TX_AMOUNT_STR_LEN];
static char g_chain_id[TX_U64_STR_LEN];
static char g_nonce[TX_U64_STR_LEN];
static char g_memo[TX_MEMO_STR_LEN];
// ... and of a raw message: "0x" and 64 hexadecimal characters, "0x" and 8.
#define HASH_BYTES   32u
#define DOMAIN_BYTES (LSF_MSG_BYTES - HASH_BYTES)
static char g_hash[2u + 2u * HASH_BYTES + 1u];
static char g_domain[2u + 2u * DOMAIN_BYTES + 1u];

#define PAIRS_MAX 6u
static nbgl_contentTagValue_t     pairs[PAIRS_MAX];
static nbgl_contentTagValueList_t pairList;

void ui_transaction_wipe(void) {
    explicit_bzero(g_amount, sizeof(g_amount));
    explicit_bzero(g_to, sizeof(g_to));
    explicit_bzero(g_fee, sizeof(g_fee));
    explicit_bzero(g_chain_id, sizeof(g_chain_id));
    explicit_bzero(g_nonce, sizeof(g_nonce));
    explicit_bzero(g_memo, sizeof(g_memo));
    explicit_bzero(g_hash, sizeof(g_hash));
    explicit_bzero(g_domain, sizeof(g_domain));
    explicit_bzero(pairs, sizeof(pairs));
    explicit_bzero(&pairList, sizeof(pairList));
}

static void add_pair(const char *item, const char *value) {
    if (pairList.nbPairs < PAIRS_MAX) {
        pairs[pairList.nbPairs].item = item;
        pairs[pairList.nbPairs].value = value;
        pairList.nbPairs++;
    }
}

// The user's choice on a signature's review: recorded; on approval the spinner (9.6). Nothing else (7.1).
static void review_choice(bool confirm) {
    if (validate_choice(confirm)) {
        ui_progress_signing();
    }
}

bool ui_transaction_prepare(const transaction_t *tx) {
    ui_transaction_wipe();
    if (tx == NULL || !tx_format_amount(tx->value, g_amount, sizeof(g_amount))
        || !tx_format_address(tx->to, g_to, sizeof(g_to)) || !tx_format_amount(tx->max_fee, g_fee, sizeof(g_fee))
        || !tx_format_u64(tx->chain_id, g_chain_id, sizeof(g_chain_id))
        || !tx_format_u64(tx->nonce, g_nonce, sizeof(g_nonce))
        || !tx_format_memo(tx->memo, tx->memo_len, g_memo, sizeof(g_memo))) {
        ui_transaction_wipe();
        return false;
    }
    // Every field of the payload is shown, or is a constant (the version): nothing signed is hidden.
    pairList.pairs = pairs;
    pairList.wrapping = true;
    add_pair("Amount", g_amount);
    add_pair("To", g_to);
    add_pair("Max fees", g_fee);
    add_pair("Chain ID", g_chain_id);
    add_pair("Nonce", g_nonce);
    if (tx->memo_len != 0) {
        add_pair("Memo", g_memo);
    }
    return true;
}

void ui_transaction_review(void) {
    // The SDK's default wording on the last pages ("Sign transaction", "Reject transaction"): finishTitle is NULL.
    nbgl_useCaseReview(TYPE_TRANSACTION, &pairList, &ICON_APP, "Review transaction\nto send LSX", NULL, NULL,
                       review_choice);
}

void ui_message_prepare(const uint8_t m[LSF_MSG_BYTES]) {
    ui_transaction_wipe();
    // All 36 bytes, no truncation.
    (void) ui_format_hex(m, HASH_BYTES, g_hash, sizeof(g_hash));
    (void) ui_format_hex(m + HASH_BYTES, DOMAIN_BYTES, g_domain, sizeof(g_domain));
    pairList.pairs = pairs;
    pairList.wrapping = true;
    add_pair("Hash", g_hash);
    add_pair("Domain", g_domain);
}

void ui_message_review(void) {
    // The SDK adds the "Blind signing ahead" warning before the review.
    nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, &pairList, &ICON_APP, "Review message", NULL, NULL, NULL,
                                   review_choice);
}

// "Go to settings" opens the settings page; the other choice the home screen. No operation is pending here: the
// request was answered (0xB00A) before this screen (4.1).
static void blind_disabled_choice(bool confirm) {
    if (confirm) {
        ui_menu_settings();
    } else {
        ui_menu_main();
    }
}

void ui_blind_signing_disabled(void) {
    nbgl_useCaseChoice(&ICON_APP_WARNING, "This message cannot\nbe clear-signed",
                       "Enable blind signing\nin the settings to\nsign it.", "Go to settings", "Reject message",
                       blind_disabled_choice);
}
