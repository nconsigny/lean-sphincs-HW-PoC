// GET_PUBLIC_KEY (doc/DESIGN.md 4.1, 5.4, 9.3).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "io.h"

#include "crypto/lsf_dev.h"

#include "get_public_key.h"
#include "globals.h"
#include "op/op.h"
#include "sw.h"
#include "ui/display.h"

int handler_get_public_key(bool display) {
    uint8_t     pk[LSF_PK_BYTES];
    key_state_e state = key_state_get();

    if (state == KEY_NO_SEED) {
        return io_send_sw(SW_SEED);
    }
    // KEY_READY: the stored key is ready and the current seed derives its P (8.4). Any other state: no usable key.
    if (state != KEY_READY || !lsf_dev_public_key(&G_dev, pk)) {
        return io_send_sw(SW_NO_KEY);
    }
    if (!display) {
        return io_send_response_pointer(pk, sizeof(pk), SWO_SUCCESS);
    }
    op_pubkey_start();
    ui_public_key_review(pk);
    return 0;
}
