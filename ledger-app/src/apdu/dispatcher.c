// The dispatcher: CLA, INS, P1, P2 and length checks, then the handlers (doc/DESIGN.md 4).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "io.h"
#include "os_io.h"  // G_io_rx_buffer, OS_IO_PACKET_TYPE_*

#include "constants.h"
#include "dispatcher.h"
#include "reassembly.h"
#include "sw.h"
#include "handler/get_app_name.h"
#include "handler/get_version.h"
#if LSF_TEST_MODE
#include "handler/test_cmds.h"
#endif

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

// A command without parameters and without data: P1 = P2 = 0 (else 0x6A86), Lc = 0 (else 0x6A87). Returns true if
// it is one; otherwise the status word has been sent and *sent holds what io_send_sw returned.
static bool plain_command(const command_t *cmd, int *sent) {
    if (cmd->p1 != 0 || cmd->p2 != 0) {
        *sent = io_send_sw(SWO_INCORRECT_P1_P2);
        return false;
    }
    if (cmd->lc != 0) {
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
    switch (cmd->ins) {
        case INS_GET_VERSION:
            if (!plain_command(cmd, &sent)) {
                return sent;
            }
            return handler_get_version();
        case INS_GET_APP_NAME:
            if (!plain_command(cmd, &sent)) {
                return sent;
            }
            return handler_get_app_name();
        default:
            return io_send_sw(SWO_INVALID_INS);
    }
}
