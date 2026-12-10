// SIGN_HASH (doc/DESIGN.md 4.1, 5.3, 9.5).

#include <stdint.h>  // uint*_t
#include <string.h>  // memcpy, explicit_bzero

#include "io.h"

#include "op/op.h"
#include "platform/store.h"
#include "sign_hash.h"
#include "sw.h"
#include "ui/display.h"

// Every domain word the device derives itself, now and in later formats, starts with "LS" (5.2, 5.3).
#define DOMAIN_OFF    32u
#define DOMAIN_BYTE_0 0x4Cu
#define DOMAIN_BYTE_1 0x53u

int handler_sign_hash(const uint8_t data[LSF_MSG_BYTES]) {
    uint8_t m[LSF_MSG_BYTES];
    int     sent;

    // Out of the APDU buffer first: the SDK writes its own refusals into it while the answer is owed (4.4 rule 7).
    memcpy(m, data, sizeof(m));
    // The reserved class: a blind-signed m can never be the m of a clear-signable transaction.
    if (m[DOMAIN_OFF] == DOMAIN_BYTE_0 && m[DOMAIN_OFF + 1u] == DOMAIN_BYTE_1) {
        explicit_bzero(m, sizeof(m));
        return io_send_sw(SW_RESERVED_DOMAIN);
    }
    if (!settings_blind_signing()) {
        // Answered at once; no answer is owed while the choice screen is up (the state is OP_IDLE).
        explicit_bzero(m, sizeof(m));
        sent = io_send_sw(SW_BLIND_DISABLED);
        if (sent >= 0) {
            ui_blind_signing_disabled();
        }
        return sent;
    }
    ui_message_prepare(m);
    if (op_sign_start(REQ_SIGN_HASH, m) == SWO_SUCCESS) {
        ui_message_review();
    }
    explicit_bzero(m, sizeof(m));
    return 0;
}
