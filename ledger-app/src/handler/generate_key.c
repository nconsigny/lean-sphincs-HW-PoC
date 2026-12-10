// GENERATE_KEY (doc/DESIGN.md 4.1, 8.2, 9.4).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "io.h"

#include "generate_key.h"
#include "globals.h"
#include "op/op.h"
#include "sw.h"
#include "ui/display.h"

int handler_generate_key(uint8_t p1) {
#if LSF_TEST_MODE
    // A TEST build never makes a key from a device secret: the host gives the seed through CLA 0xE1.
    (void) p1;
    return io_send_sw(SW_NOT_AVAILABLE);
#else
    // The table of 8.2. "Destroy and replace" exists only where the seed is the device generator's: with the seed of
    // the recovery phrase the same seed gives the same key, with the same counter and tags.
    const bool    destroy = p1 == 1;
    keygen_kind_e kind;

    switch (key_state_get()) {
        case KEY_NONE:
        case KEY_DAMAGED:
        case KEY_NO_COUNTER:
            if (destroy) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            kind = KG_NEW;
            break;
        case KEY_INTERRUPTED:
            if (destroy) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            kind = KG_RESUME;
            break;
        case KEY_OTHER_SEED:
            if (destroy) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            kind = KG_REPLACE_STORED;
            break;
        case KEY_READY:
#if LSF_SEED_STORED
            if (destroy) {
                kind = KG_DESTROY;
                break;
            }
#endif
            return io_send_sw(SW_KEY_EXISTS);
        case KEY_COUNTER_LOST:
            // The key has signed and its counter is lost: making it again cannot give it a counter (no consent).
#if LSF_SEED_STORED
            if (destroy) {
                kind = KG_DESTROY;  // a new random key
                break;
            }
#endif
            return io_send_sw(SW_STORE);
        case KEY_NO_SEED:
            return io_send_sw(SW_SEED);
        default:
            return io_send_sw(SW_FAULT);  // not a key state
    }
    // The consent comes before anything is written; the answer is owed from here on.
    op_keygen_start(kind);
    ui_keygen_consent(kind);
    return 0;
#endif
}
