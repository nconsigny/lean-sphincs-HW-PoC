// GET_KEY_INFO (doc/DESIGN.md 4.1, 8.5).

#include <stdint.h>  // uint*_t

#include "io.h"

#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

#include "get_key_info.h"
#include "globals.h"
#include "op/op.h"
#include "platform/store.h"
#include "sw.h"

#define KEY_INFO_BYTES 13u

#define INFO_FLAG_TEST_BUILD  0x01u  // a TEST build
#define INFO_FLAG_SEED_STORED 0x02u  // the seed is kept in flash (TEST and flash-seed builds)
#define INFO_FLAG_BLIND       0x04u  // blind signing is enabled
#define INFO_FLAG_SIGNATURE   0x08u  // a released signature can be read
#define INFO_FLAG_FAULT_BUILD 0x80u  // the fault-injection build (emulator only)

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

int handler_get_key_info(void) {
    uint8_t     out[KEY_INFO_BYTES];
    key_state_e state = key_state_get();
    uint32_t    count = 0, per_mille = 0;
    uint8_t     flags = 0;

    // A stored key that belongs to another seed is reported as no key, with a count of 0 and no progress: the host
    // learns nothing about other recovery phrases or passphrases (8.5). The device's own screens say it.
    if (state == KEY_OTHER_SEED) {
        state = KEY_NONE;
    }
    // This installation's count; the progress of a key generation only for the current seed's key.
    if (state == KEY_READY) {
        count = G_dev.count;
        per_mille = 1000u;
    } else if (state == KEY_INTERRUPTED) {
        per_mille = lsf_dev_keygen_progress(&G_dev);
    }
#if LSF_TEST_MODE
    flags |= INFO_FLAG_TEST_BUILD;
#endif
#if LSF_SEED_STORED
    flags |= INFO_FLAG_SEED_STORED;
#endif
#if LSF_FAULT_HOOK
    flags |= INFO_FLAG_FAULT_BUILD;
#endif
    if (settings_blind_signing()) {
        flags |= INFO_FLAG_BLIND;
    }
    if (op_state() == OP_RELEASING && lsf_dev_signature(&G_dev) != NULL) {
        flags |= INFO_FLAG_SIGNATURE;
    }
    out[0] = (uint8_t) state;
    put_be32(out + 1, count);
    put_be32(out + 5, LSF_LIFETIME);
    out[9] = flags;
    out[10] = (uint8_t) LSF_CM_FLAGS;
    out[11] = (uint8_t) (per_mille >> 8);
    out[12] = (uint8_t) per_mille;
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}
