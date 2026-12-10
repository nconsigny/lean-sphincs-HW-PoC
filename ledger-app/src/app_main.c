// leanSPHINCS: the Ledger Nano S Plus signer of leanSphincs as lean-sphincs commit 898685d defines it, standard
// users' profile (src/crypto/lsf.h: hypertree 18 + 5 + 5, n = 18 bytes, FORS 16 x 10, signature 5,646 bytes, public
// key 36), with the fault countermeasures of src/crypto/lsf_dev.h. The design is doc/DESIGN.md; the commands are
// doc/APDU.md.
//
// The entry point and the main loop (doc/DESIGN.md 7.1), the ticker hook and the app's own exit (6.7 row 12).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <string.h>   // explicit_bzero

#include "os.h"
#include "io.h"
#include "parser.h"

#include "crypto/keccak.h"
#include "crypto/lsf_dev.h"

#include "apdu/dispatcher.h"
#include "apdu/reassembly.h"
#include "globals.h"
#include "sw.h"
#include "ui/menu.h"

#if LSF_FAULT_HOOK && !LSF_TEST_MODE
#error "the fault injector exists in TEST builds only"
#endif

lsf_dev_t   G_dev;
key_state_e G_key_state;

// The ticker (every 100 ms): only a flag, read by the main loop (7.1).
static volatile bool G_tick;

void app_ticker_event_callback(void) {
    G_tick = true;
}

// The key state from the store alone (8.4): what lsf_dev_init loaded. This build obtains no seed, so the two
// states that need one (3, a stored key of another seed; 5, the seed cannot be obtained) do not occur here.
void key_state_refresh(void) {
    if (G_dev.load_error == LSF_LOAD_RING) {
        G_key_state = KEY_NO_COUNTER;
    } else if (G_dev.load_error == LSF_LOAD_RING_SIGNED) {
        G_key_state = KEY_COUNTER_LOST;
    } else if (G_dev.load_error == LSF_LOAD_TREE || G_dev.load_error == LSF_LOAD_MODE) {
        G_key_state = KEY_DAMAGED;
    } else if (G_dev.key_status == LSF_KEY_READY) {
        G_key_state = KEY_READY;
    } else if (G_dev.key_status == LSF_KEY_KEYGEN) {
        G_key_state = KEY_INTERRUPTED;
    } else {
        G_key_state = KEY_NONE;
    }
}

NORETURN void app_exit(void) {
    lsf_dev_wipe(&G_dev);
    rx_reset();
    G_key_state = KEY_NONE;
#ifndef USE_OS_IO_STACK
    os_io_stop();
#endif
    os_sched_exit(-1);
}

void app_main(void) {
    command_t cmd;
    int       len;

    keccak_setup();
    lsf_dev_init(&G_dev);
    key_state_refresh();
    io_init();
    ui_menu_main();
    for (;;) {
        len = io_recv_command();
        if (len < 0) {
            app_exit();
        }
        switch (rx_kind()) {
            case RX_EVENT:
                continue;
            case RX_APDU:
                break;
            default:
                // Not an APDU this build receives: answered (the SDK has armed its latch for it), never parsed.
                if (io_send_sw(SWO_COMMAND_NOT_ACCEPTED) < 0) {
                    app_exit();
                }
                continue;
        }
        explicit_bzero(&cmd, sizeof(cmd));
        if (!apdu_parser(&cmd, G_io_apdu_buffer, (size_t) len)) {
            if (io_send_sw(SWO_WRONG_DATA_LENGTH) < 0) {
                app_exit();
            }
            continue;
        }
        if (apdu_dispatcher(&cmd) < 0) {
            app_exit();
        }
    }
}
