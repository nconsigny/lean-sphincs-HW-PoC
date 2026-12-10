// The public key shown for verification (doc/DESIGN.md 5.4, 9.3): the SDK's address review on "0x" and the 72
// hexadecimal characters of P || root. The key is sent only after Confirm (the pump, op/op.c).

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t
#include <string.h>   // explicit_bzero

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"

#include "action/validate.h"
#include "display.h"

static char g_pubkey_hex[2u + 2u * LSF_PK_BYTES + 1u];

// Lowercase, as the destination of a transaction is shown (transaction/utils.c).
static const char HEX_DIGITS[16] = {'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

bool ui_format_hex(const uint8_t *in, size_t len, char *dst, size_t dst_len) {
    if (dst == NULL || dst_len == 0) {
        return false;
    }
    if (in == NULL || dst_len < 2u + 2u * len + 1u) {
        dst[0] = '\0';
        return false;
    }
    dst[0] = '0';
    dst[1] = 'x';
    for (size_t i = 0; i < len; i++) {
        dst[2u + 2u * i] = HEX_DIGITS[in[i] >> 4];
        dst[2u + 2u * i + 1u] = HEX_DIGITS[in[i] & 0x0Fu];
    }
    dst[2u + 2u * len] = '\0';
    return true;
}

void ui_public_key_wipe(void) {
    explicit_bzero(g_pubkey_hex, sizeof(g_pubkey_hex));
}

// The user's choice: recorded, nothing else (7.1). The pump answers and shows the status.
static void review_choice(bool confirm) {
    (void) validate_choice(confirm);
}

void ui_public_key_review(const uint8_t pk[LSF_PK_BYTES]) {
    (void) ui_format_hex(pk, LSF_PK_BYTES, g_pubkey_hex, sizeof(g_pubkey_hex));
    nbgl_useCaseAddressReview(g_pubkey_hex, NULL, &ICON_APP, "Verify leanSPHINCS\npublic key", NULL, review_choice);
}
