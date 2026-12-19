// What key generation and a signature cost, in Keccak permutations and page writes, for the profile it is built
// with; with -DLSF_TEST_HARNESS=1 -DLSF_CM_TOP_TAGS=0 the same without the top-layer tags (flash.sh).
#include <stdio.h>
#include <string.h>

#include "keccak.h"
#include "lsf_dev.h"

static uint8_t   flash[LSF_STORE_BYTES], seed[32];
static unsigned  writes;
static lsf_dev_t dev;

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) { memcpy(dst, flash + off, len); }
void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (src) memcpy(flash + off, src, len); else memset(flash + off, 0, len);
    writes++;
}

int main(void) {
    uint8_t  pk[LSF_PK_BYTES];
    unsigned n[3] = {0, 0, 0};
    uint64_t perms[3] = {0, 0, 0}, pre[3] = {0, 0, 0};
    int      rc;
    keccak_setup();
    for (unsigned i = 0; i < 32; i++) seed[i] = (uint8_t) (7u * i + 1u);
    lsf_dev_init(&dev);
    g_lsf_perms = 0;
    rc = lsf_dev_keygen_begin(&dev, seed);
    while (rc == LSF_MORE) rc = lsf_dev_keygen_step(&dev, 1700);
    if (rc != LSF_OK || !lsf_dev_public_key(&dev, pk)) return 1;
    printf("n=%u tags=%d store %u bytes: key generation %u permutations, %u writes\n", LSF_N, LSF_CM_TOP_TAGS,
           LSF_STORE_BYTES, g_lsf_perms, writes);
    for (unsigned t = 0; t < 400; t++) {
        uint8_t  m[LSF_MSG_BYTES] = {0};
        uint32_t before;
        m[0] = (uint8_t) t;
        m[1] = (uint8_t) (t >> 8);
        writes = 0;
        g_lsf_perms = 0;
        rc = lsf_dev_sign_begin(&dev, seed, m);
        while (rc == LSF_MORE) rc = lsf_dev_sign_step(&dev, 500);
        before = g_lsf_perms;
        if (rc != LSF_WAIT || lsf_dev_sign_approve(&dev, LSF_APPROVE_TOKEN, m) != LSF_OK) return 1;
        do rc = lsf_dev_sign_step(&dev, 1700); while (rc == LSF_MORE);
        if (rc != LSF_OK || !lsf_verify(pk, m, lsf_dev_signature(&dev)) || writes > 2) return 1;
        n[writes]++;
        perms[writes] += g_lsf_perms;
        pre[writes] += before;
    }
    for (unsigned w = 1; w <= 2; w++) {
        if (n[w]) {
            printf("  %3u signatures with %u write%s: %llu permutations each on average, %llu of them before approval\n", n[w], w,
                   w == 1 ? "" : "s", (unsigned long long) (perms[w] / n[w]), (unsigned long long) (pre[w] / n[w]));
        }
    }
    return 0;
}
