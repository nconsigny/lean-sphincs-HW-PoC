// Never part of a device build. From the engine's change of interface (doc/DESIGN.md 15, WP1) until the
// application shell is replaced, ledger-app/src/main.c does not compile against ledger-app/src/crypto. For
// `make ENABLE_SDK_WERROR=1 scan-build`, a scratch copy of ledger-app/ takes this file in place of its
// src/main.c: the two store functions as the app gives them (bounded to the store), and each entry of
// lsf_dev.h called once, so that the analyser walks the engine.
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "os.h"

#include "crypto/keccak.h"
#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

const uint8_t N_nvm_real[LSF_STORE_BYTES + LSF_PAGE];
#define N_store ((const uint8_t *) PIC(N_nvm_real))

static lsf_dev_t G_dev;

static bool store_range_ok(uint32_t off, uint32_t len) {
    return len <= LSF_PAGE && off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off;
}

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (len > LSF_PAGE) {
        return;
    }
    if (!store_range_ok(off, len)) {
        memset(dst, 0, len);
        return;
    }
    memcpy(dst, N_store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (!store_range_ok(off, len)) {
        return;
    }
    nvm_write((void *) (N_store + off), (void *) src, len);  // src == NULL writes zeros
}

void app_main(void) {
    static const uint8_t seed[LSF_SEED_BYTES] = {1};
    static const uint8_t m[LSF_MSG_BYTES] = {2};
    uint8_t              out[LSF_SEED_BYTES], pk[LSF_PK_BYTES];
    int                  r;
    keccak_setup();
    lsf_dev_init(&G_dev);
    (void) lsf_dev_seed_check(&G_dev, seed);
    (void) lsf_dev_stored_seed(&G_dev, out);
    (void) lsf_dev_public_key(&G_dev, pk);
    r = G_dev.key_status == LSF_KEY_KEYGEN ? lsf_dev_keygen_resume(&G_dev, seed) : lsf_dev_keygen_begin(&G_dev, seed);
    while (r == LSF_MORE && lsf_dev_keygen_progress(&G_dev) <= 1000u) {
        r = lsf_dev_keygen_step(&G_dev, 1150);
    }
    r = lsf_dev_sign_begin(&G_dev, seed, m);
    while (r == LSF_MORE && lsf_dev_sign_progress(&G_dev) <= 1000u) {
        r = lsf_dev_sign_step(&G_dev, 570);
    }
    if (r == LSF_WAIT && lsf_dev_sign_approve(&G_dev, LSF_APPROVE_TOKEN, m) == LSF_OK) {
        do {
            r = lsf_dev_sign_step(&G_dev, 570);
        } while (r == LSF_MORE);
    }
    (void) lsf_dev_signature(&G_dev);
    lsf_dev_abort(&G_dev);
#if LSF_TEST_MODE
    lsf_dev_reset(&G_dev);
#endif
    lsf_dev_wipe(&G_dev);
    lsf_wipe(out, sizeof(out));
}
