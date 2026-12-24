// The top-layer tags of the smaller store (the compact record: lsf_dev.h, LSF_TAG_COMPACT) against injected
// faults. A test harness build of the app's engine with the fault injector (tagfault.sh); never a device build.
//
// A top leaf's one-time key must sign one middle root only: the tag, written at the leaf's first signature, is
// what sees a middle tree that came out different. So:
//   - a fault in the middle tree's signing key, at a signature under a leaf that has signed: refused, nothing
//     written, nothing readable (points 17 and 26 give a signature that would verify: only the tag stops it);
//   - the same faults at a leaf's first signature: this profile builds the middle tree once, so a fault that
//     gives a verifying signature is released once, the tag records it, and the leaf then signs nothing else;
//   - a tag whose check, kind or zero byte is damaged: that leaf refuses; put back, it signs.
// Built with -DTAG_MUTANT (tagfault.sh changes the engine so that any tag matches) the first group must RELEASE a
// signature that verifies: the test then prints MUTANT RELEASED and exits 3. That is the proof that it bites.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "lsf_dev.h"

#if !LSF_TAG_COMPACT || !LSF_FAULT_HOOK
#error "the compact tags, with the fault injector"
#endif

static uint8_t   flash[LSF_STORE_BYTES], before_b[LSF_STORE_BYTES], seed[32], pk[LSF_PK_BYTES];
static unsigned  writes;
static lsf_dev_t dev;

#define CHECK(c)                                                         \
    do {                                                                 \
        if (!(c)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
            exit(1);                                                     \
        }                                                                \
    } while (0)

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) { memcpy(dst, flash + off, len); }
void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (src) memcpy(flash + off, src, len); else memset(flash + off, 0, len);
    writes++;
}

static void message(unsigned t, uint8_t m[LSF_MSG_BYTES]) {
    memset(m, 0, LSF_MSG_BYTES);
    m[0] = (uint8_t) t;
    m[1] = (uint8_t) (t >> 8);
    m[2] = 0x5A;
}

// LSF_OK with a verified signature, or the refusal; `fault` is armed before the begin.
static int sign(unsigned t, uint32_t fault) {
    uint8_t m[LSF_MSG_BYTES];
    int     rc;
    message(t, m);
    writes = 0;
    g_lsf_fault = fault;
    rc = lsf_dev_sign_begin(&dev, seed, m);
    while (rc == LSF_MORE) rc = lsf_dev_sign_step(&dev, 500);
    if (rc == LSF_WAIT) {
        CHECK(lsf_dev_signature(&dev) == NULL);
        rc = lsf_dev_sign_approve(&dev, LSF_APPROVE_TOKEN, m) == LSF_OK ? LSF_MORE : LSF_ERR_FAULT;
        while (rc == LSF_MORE) rc = lsf_dev_sign_step(&dev, 1700);
    }
    if (rc == LSF_OK) {
        CHECK(lsf_dev_signature(&dev) && lsf_verify(pk, m, lsf_dev_signature(&dev)));
    } else {
        CHECK(rc < 0 && lsf_dev_signature(&dev) == NULL);
    }
    return rc;
}

static void restart(const uint8_t *image) {
    memcpy(flash, image, sizeof(flash));
    lsf_dev_init(&dev);
    CHECK(dev.key_status == LSF_KEY_READY && dev.load_error == LSF_LOAD_OK);
}

int main(void) {
    static const uint32_t faults[] = {LSF_FP_MIDDLE_ROOT, LSF_FP_MIDDLE_SECRETS, LSF_FP_MIDDLE_ABSORB};
    unsigned              b = 0, fresh = 0;
    uint32_t              count;
    int                   rc;
    keccak_setup();
    for (unsigned i = 0; i < 32; i++) seed[i] = (uint8_t) (0x30u + 3u * i);
    lsf_dev_init(&dev);
    rc = lsf_dev_keygen_begin(&dev, seed);
    while (rc == LSF_MORE) rc = lsf_dev_keygen_step(&dev, 1700);
    CHECK(rc == LSF_OK && lsf_dev_public_key(&dev, pk));

    // Messages until one lands on a top leaf that has signed (one write: the counter alone): message b.
    for (unsigned t = 0; t < 400 && !b; t++) {
        memcpy(before_b, flash, sizeof(flash));
        CHECK(sign(t, LSF_FP_NONE) == LSF_OK && (writes == 1 || writes == 2));
        if (writes == 1) b = t;
    }
    CHECK(b != 0);
    restart(before_b);
    count = dev.count;
    printf("message %u lands on a top leaf that has signed (counter %u)\n", b, count);

    // A leaf that has signed: the faulted middle tree is refused by the tag.
    for (unsigned i = 0; i < 3; i++) {
        restart(before_b);
        rc = sign(b, faults[i]);
#ifdef TAG_MUTANT
        if (rc == LSF_OK && g_lsf_fault == LSF_FP_NONE && faults[i] != LSF_FP_MIDDLE_ROOT) {
            printf("MUTANT RELEASED a signature that verifies under fault %u\n", faults[i]);
            return 3;
        }
        continue;
#endif
        CHECK(rc == LSF_ERR_FAULT && g_lsf_fault == LSF_FP_NONE && writes == 0 && dev.count == count);
        CHECK(!memcmp(flash, before_b, sizeof(flash)));
        printf("PASS fault %u under a leaf that has signed: refused (FAULT), nothing written\n", faults[i]);
    }
#ifdef TAG_MUTANT
    printf("the mutant released nothing\n");
    return 1;
#endif
    restart(before_b);
    CHECK(sign(b, LSF_FP_NONE) == LSF_OK && writes == 1 && dev.count == count + 1u);
    printf("PASS without a fault the same message signs under its leaf's tag\n");

    // A leaf's first signature. This profile builds the middle tree once (lsf_dev.h), so a fault there that gives
    // a signature that verifies is released, and the tag records what was signed. From then on the leaf's key
    // signs nothing else: the same message without the fault is refused.
    for (unsigned t = 1000; t < 1400 && !fresh; t++) {
        restart(before_b);
        if (sign(t, LSF_FP_NONE) == LSF_OK && writes == 2) fresh = t;
    }
    CHECK(fresh != 0);
    for (unsigned i = 0; i < 3; i++) {
        restart(before_b);
        rc = sign(fresh, faults[i]);
        CHECK(g_lsf_fault == LSF_FP_NONE);
        CHECK(rc == LSF_OK && writes == 2 && dev.count == count + 1u);
        rc = sign(fresh, LSF_FP_NONE);
        CHECK(rc == LSF_ERR_FAULT && writes == 0 && dev.count == count + 1u);
        printf("PASS fault %u at a leaf's first signature: released once (it verifies), the tag holds what was signed, "
               "and the leaf then refuses the unfaulted signature (FAULT)\n", faults[i]);
    }

    // Damaged records. Every tag's check, then its kind, then its zero byte; then every empty record's check.
    for (unsigned how = 0; how < 4; how++) {
        unsigned hit = 0;
        restart(before_b);
        for (uint32_t leaf = 0; leaf < LSF_KEPT; leaf++) {
            uint8_t *r = flash + LSF_TAG_OFF + leaf / LSF_TAGS_PER_PG * LSF_PAGE + leaf % LSF_TAGS_PER_PG * LSF_TAG_SLOT;
            if (r[8] == (how == 3 ? 0xE5u : 0x7Au)) {
                r[how == 3 ? 0u : how == 0 ? 3u : 7u + how] ^= 0x10u;
                hit++;
            }
        }
        CHECK(hit > 0);
        lsf_dev_init(&dev);
        rc = sign(how == 3 ? fresh : b, LSF_FP_NONE);
        CHECK(rc == (how == 0 ? LSF_ERR_FAULT : LSF_ERR_STORE) && writes == 0 && dev.count == count);
        printf("PASS %u %s records with one bit of the %s flipped: refused (%s), nothing written\n", hit,
               how == 3 ? "empty" : "tag", how == 0 || how == 3 ? "check" : how == 1 ? "kind" : "zero byte",
               rc == LSF_ERR_FAULT ? "FAULT" : "STORE");
    }
    restart(before_b);
    CHECK(sign(b, LSF_FP_NONE) == LSF_OK && sign(fresh, LSF_FP_NONE) == LSF_OK && dev.count == count + 2u);
    printf("PASS the records put back: both messages sign\nPASS tagfault n=%u\n", LSF_N);
    return 0;
}
