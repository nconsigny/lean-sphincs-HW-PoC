// leanSPHINCS: the Ledger Nano S Plus signer of leanSphincs as lean-sphincs commit 898685d defines it, standard
// users' profile (src/crypto/lsf.h: hypertree 18 + 5 + 5, n = 18 bytes, FORS 16 x 10, signature 5,646 bytes, public
// key 36), with the fault countermeasures of src/crypto/lsf_dev.h. The design is doc/DESIGN.md; the commands are
// doc/APDU.md.
//
// The entry point and the main loop (doc/DESIGN.md 7.1), the ticker hook and the app's own exit (6.7 row 12).
//
// The loop has two modes. While no answer is owed it is the standard loop: receive a command, dispatch it. While an
// answer is owed (a review, a consent or a progress screen is up: op_busy()) the loop itself receives the events,
// one at a time, and calls the pump once per ticker event, and at once when the user has chosen: the device signs
// while the user reviews. The SDK answers every APDU that arrives meanwhile (0x6901); the app does not see it.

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
#include "op/op.h"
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
    G_tick = true; /* nothing else */
}

// The app's own exit (the SDK's is weak): Quit from home, an I/O error, and an exception, which the SDK's
// standalone_app_main catches before it calls this. The operation, its display strings and the reception are
// wiped, then all of the engine's RAM.
NORETURN void app_exit(void) {
    op_wipe();
    lsf_dev_wipe(&G_dev);
    explicit_bzero(&G_op, sizeof(G_op));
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
    op_init();
    lsf_dev_init(&G_dev);
    key_state_refresh(); /* section 8.4: seed_get, lsf_dev_seed_check, wipe */
    io_init();
    ui_menu_main();
    for (;;) {
        if (!op_busy()) { /* no answer owed */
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
                    // It is not the next chunk of a reception either (rule 2 of 4.4).
                    rx_reset();
                    if (io_send_sw(SWO_COMMAND_NOT_ACCEPTED) < 0) {
                        app_exit();
                    }
                    continue;
            }
            explicit_bzero(&cmd, sizeof(cmd));
            if (!apdu_parser(&cmd, G_io_apdu_buffer, (size_t) len)) {
                // Not the expected next chunk either: a reception in progress is wiped (rule 2 of 4.4), as the
                // dispatcher does for a command that parses.
                rx_reset();
                if (io_send_sw(SWO_WRONG_DATA_LENGTH) < 0) {
                    app_exit();
                }
                continue;
            }
            if (apdu_dispatcher(&cmd) < 0) {
                app_exit();
            }
            // An operation that starts now runs its first slice at the next tick, not on one seen while idle.
            G_tick = false;
            continue;
        }
        // An answer is owed. One event: buttons and ticks go to the SDK's io_event(), which runs the screen's
        // callback or the ticker hook above. A packet that reaches the app all the same never ends a review (7.5).
        if (io_legacy_apdu_rx(1) > 0 && rx_kind() != RX_EVENT) {
            op_unexpected_packet();
            continue;
        }
        if (G_tick || op_choice_pending()) {
#if LSF_TEST_MODE
            if (G_tick) {
                op_tick();
            }
#endif
            G_tick = false;
            op_pump(); /* at most one slice */
        }
    }
}
