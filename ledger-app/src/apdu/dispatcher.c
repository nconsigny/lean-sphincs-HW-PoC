// The dispatcher: CLA, INS, P1, P2 and length checks, the sequencing rules of doc/DESIGN.md 4.4, then the handlers.
// It runs only while no answer is owed: while one is, the SDK refuses every APDU itself (0x6901).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "io.h"
#include "os_io.h"  // G_io_rx_buffer, OS_IO_PACKET_TYPE_*

#include "constants.h"
#include "dispatcher.h"
#include "reassembly.h"
#include "sw.h"
#include "crypto/lsf.h"  // LSF_MSG_BYTES
#include "handler/generate_key.h"
#include "handler/get_app_name.h"
#include "handler/get_key_info.h"
#include "handler/get_public_key.h"
#include "handler/get_signature.h"
#include "handler/get_version.h"
#include "handler/sign_hash.h"
#include "handler/sign_tx.h"
#if LSF_TEST_MODE
#include "handler/test_cmds.h"
#endif
#include "op/op.h"

rx_kind_e rx_kind(void) {
    switch (G_io_rx_buffer[0]) {
        case OS_IO_PACKET_TYPE_SE_EVT:
        case OS_IO_PACKET_TYPE_SEPH:
            return RX_EVENT;
        case OS_IO_PACKET_TYPE_RAW_APDU:
        case OS_IO_PACKET_TYPE_USB_HID_APDU:
        case OS_IO_PACKET_TYPE_USB_WEBUSB_APDU:
            return RX_APDU;
        default:
            return RX_OTHER;
    }
}

// P1 and P2 as given (else 0x6A86), then Lc as given (else 0x6A87). Returns true if they are; otherwise the status
// word has been sent and *sent holds what io_send_sw returned.
static bool params_ok(const command_t *cmd, uint8_t p1, uint8_t p2, uint8_t lc, int *sent) {
    if (cmd->p1 != p1 || cmd->p2 != p2) {
        *sent = io_send_sw(SWO_INCORRECT_P1_P2);
        return false;
    }
    if (cmd->lc != lc) {
        *sent = io_send_sw(SWO_WRONG_DATA_LENGTH);
        return false;
    }
    return true;
}

int apdu_dispatcher(const command_t *cmd) {
    int sent = 0;

    if (cmd == NULL) {
        return io_send_sw(SWO_WRONG_DATA_LENGTH);
    }
    // Rule 2 of 4.4: a command other than the expected next chunk wipes the reception, then is handled normally.
    if (rx_active(INS_SIGN_TX) && !(cmd->cla == CLA && cmd->ins == INS_SIGN_TX)) {
        rx_reset();
    }
    if (cmd->cla == CLA_TEST) {
#if LSF_TEST_MODE
        return lsf_test_dispatch(cmd);
#else
        return io_send_sw(SWO_INVALID_CLA);
#endif
    }
    if (cmd->cla != CLA) {
        return io_send_sw(SWO_INVALID_CLA);
    }
    // Rule 5 of 4.4: a SIGN_TX first chunk, SIGN_HASH, GENERATE_KEY and GET_PUBLIC_KEY with P1 = 1 wipe a released
    // signature before they do anything else, also when they are then refused. (The test commands that start an
    // operation do the same, handler/test_cmds.c.) Rule 6: the other commands never change the signing state.
    switch (cmd->ins) {
        case INS_GET_VERSION:
            if (!params_ok(cmd, 0, 0, 0, &sent)) {
                return sent;
            }
            return handler_get_version();
        case INS_GET_APP_NAME:
            if (!params_ok(cmd, 0, 0, 0, &sent)) {
                return sent;
            }
            return handler_get_app_name();
        case INS_GET_PUBLIC_KEY:
            if (cmd->p1 == 1) {
                op_wipe();
            }
            if (cmd->p1 > 1) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            if (!params_ok(cmd, cmd->p1, 0, 0, &sent)) {
                return sent;
            }
            return handler_get_public_key(cmd->p1 == 1);
        case INS_SIGN_TX:
            // P1 (the chunk index), P2 (more or last) and the lengths are the reception's to check (rule 1).
            if (cmd->p1 == 0) {
                op_wipe();
            }
            return handler_sign_tx(cmd);
        case INS_SIGN_HASH:
            op_wipe();
            if (!params_ok(cmd, 0, 0, LSF_MSG_BYTES, &sent)) {
                return sent;
            }
            return handler_sign_hash(cmd->data);
        case INS_GET_SIGNATURE:
            if (cmd->p1 >= SIG_CHUNKS) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            if (!params_ok(cmd, cmd->p1, 0, 0, &sent)) {
                return sent;
            }
            return handler_get_signature(cmd->p1);
        case INS_GENERATE_KEY:
            op_wipe();
            if (cmd->p1 > 1) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            if (!params_ok(cmd, cmd->p1, 0, 0, &sent)) {
                return sent;
            }
            return handler_generate_key(cmd->p1);
        case INS_GET_KEY_INFO:
            if (!params_ok(cmd, 0, 0, 0, &sent)) {
                return sent;
            }
            return handler_get_key_info();
        default:
            return io_send_sw(SWO_INVALID_INS);
    }
}
