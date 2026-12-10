// After the user's choice (doc/DESIGN.md 9.4, 9.6): the progress screens of a signature and of a key generation,
// and the status screen that ends an operation. Called by the pump (op/op.c), from the main loop; a status screen
// comes after the answer is sent, so "signed" can only appear after release.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <stdio.h>    // snprintf

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"

#include "display.h"
#include "menu.h"

// A progress text is drawn from two static buffers used in turn: the screen keeps the pointer it was given, and a
// page is redrawn only for another pointer on some devices.
#define PROGRESS_LEN 24u
static char    g_progress[2][PROGRESS_LEN];
static uint8_t g_progress_next;

static void progress(const char *what, uint32_t percent) {
    char *text = g_progress[g_progress_next & 1u];
    g_progress_next ^= 1u;
    snprintf(text, PROGRESS_LEN, "%s\n%u%%", what, (unsigned) (percent > 100u ? 100u : percent));
    nbgl_useCaseSpinner(text);
}

void ui_progress_signing(void) {
    nbgl_useCaseSpinner("Signing");
}

void ui_progress_signing_percent(uint32_t percent) {
    progress("Signing", percent);
}

void ui_progress_keygen(void) {
    nbgl_useCaseSpinner("Generating key");
}

void ui_progress_keygen_percent(uint32_t percent) {
    progress("Generating key", percent);
}

void ui_op_signed(op_req_e req) {
    nbgl_useCaseReviewStatus(req == REQ_SIGN_HASH ? STATUS_TYPE_MESSAGE_SIGNED : STATUS_TYPE_TRANSACTION_SIGNED,
                             ui_menu_main);
}

void ui_op_rejected(op_req_e req) {
    switch (req) {
        case REQ_SIGN_TX:
            nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, ui_menu_main);
            break;
        case REQ_SIGN_HASH:
            nbgl_useCaseReviewStatus(STATUS_TYPE_MESSAGE_REJECTED, ui_menu_main);
            break;
        case REQ_PUBKEY:
            nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_REJECTED, ui_menu_main);
            break;
        default:  // REQ_KEYGEN: the consent refused, nothing was written
            ui_menu_main();
            break;
    }
}

void ui_op_failed(op_req_e req) {
    switch (req) {
        case REQ_SIGN_TX:
        case REQ_SIGN_HASH:
            nbgl_useCaseStatus("Signing failed", false, ui_menu_main);
            break;
        case REQ_KEYGEN:
            nbgl_useCaseStatus("Key generation failed", false, ui_menu_main);
            break;
        default:  // REQ_PUBKEY
            ui_menu_main();
            break;
    }
}

void ui_op_public_key_verified(void) {
    nbgl_useCaseReviewStatus(STATUS_TYPE_ADDRESS_VERIFIED, ui_menu_main);
}

void ui_op_key_ready(void) {
    nbgl_useCaseStatus("Key ready", true, ui_menu_main);
}

void ui_display_wipe(void) {
    ui_transaction_wipe();
    ui_public_key_wipe();
}
