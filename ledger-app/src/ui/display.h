#pragma once

// The screens of the operations (doc/DESIGN.md 9.3 to 9.6): Ledger's NBGL use cases, unchanged. A review, a consent
// or a public key is put on screen by the handler that starts the operation; its callback only records the user's
// choice (ui/action/validate.h) and, on the approval of a signature, shows the spinner. Everything after the choice
// (progress, the answer's status screen) is shown by the pump (op/op.c) through the functions of nbgl_progress.c.
// Tag-value pairs and display strings are filled in RAM at run time: no pointer is kept in const data.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "crypto/lsf.h"  // LSF_MSG_BYTES, LSF_PK_BYTES
#include "op/op.h"       // op_req_e, keygen_kind_e
#include "transaction/tx_types.h"

// The icons of the screens. Nano S Plus only in this round; the other families need their own.
#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_APP         C_leansphincs_14px
#define ICON_APP_HOME    C_home_leansphincs_14px
#define ICON_APP_WARNING C_icon_warning
#else
#error "only the Nano S Plus (and the Nano X) have the app's icons"
#endif

// ---- nbgl_display_transaction.c: SIGN_TX and SIGN_HASH (9.5) ----

/**
 * Formats the pairs of a transaction's review (Amount, To, Max fees, Chain ID, Nonce, and Memo when there is one)
 * from the parsed transaction, whose pointers must still be valid.
 *
 * @return false, with every display string wiped, if a formatter refuses (nothing is ever shown truncated).
 */
bool ui_transaction_prepare(const transaction_t *tx);
/** nbgl_useCaseReview(TYPE_TRANSACTION, ...) on the pairs of ui_transaction_prepare. */
void ui_transaction_review(void);
/** Formats the pairs of a raw message's review: "Hash" = m[0..32), "Domain" = m[32..36), all 36 bytes in hexadecimal.
 */
void ui_message_prepare(const uint8_t m[LSF_MSG_BYTES]);
/** nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, ...) on the pairs of ui_message_prepare. */
void ui_message_review(void);
/** The choice shown after SIGN_HASH was refused because the setting is off: to the settings, or home. */
void ui_blind_signing_disabled(void);
/** Wipes the display strings and the pairs of both reviews. */
void ui_transaction_wipe(void);

// ---- nbgl_display_address.c: the public key (9.3) ----

/** "0x" and the bytes in lowercase hexadecimal; false, and an empty string, if dst is too small. */
bool ui_format_hex(const uint8_t *in, size_t len, char *dst, size_t dst_len);
/** nbgl_useCaseAddressReview on "0x" and the 72 hexadecimal characters of P || root. */
void ui_public_key_review(const uint8_t pk[LSF_PK_BYTES]);
/** Wipes the display string of the public key. */
void ui_public_key_wipe(void);

// ---- nbgl_display_keygen.c: the consent of a key generation (9.4) ----

/** nbgl_useCaseChoice with the wording of the consent's kind (new, resume, replace stored, destroy and replace). */
void ui_keygen_consent(keygen_kind_e kind);

// ---- nbgl_progress.c: after the choice (9.4, 9.6) ----

/** The spinner "Signing" (shown by the review's callback on approval). */
void ui_progress_signing(void);
/** The spinner "Signing NN%". */
void ui_progress_signing_percent(uint32_t percent);
/** The spinner "Generating key". */
void ui_progress_keygen(void);
/** The spinner "Generating key NN%". */
void ui_progress_keygen_percent(uint32_t percent);
/** After the answer of a released signature: "Transaction signed" or "Message signed", then home. */
void ui_op_signed(op_req_e req);
/** After a rejection: the "rejected" status of the request kind; home for a key generation. */
void ui_op_rejected(op_req_e req);
/** After an error: "Signing failed", "Key generation failed"; home for a public key. */
void ui_op_failed(op_req_e req);
/** After the public key was confirmed and sent: the SDK's "Address verified", then home. */
void ui_op_public_key_verified(void);
/** After a key generation: "Key ready", then home. */
void ui_op_key_ready(void);
/** Wipes every display string of the operations' screens (part of op_wipe). */
void ui_display_wipe(void);
