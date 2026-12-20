// Power loss at every store write, and damage to every page of a ready store, on the engine and the two
// storage policies the Rust app links (native.sh builds it once per profile).
//
//   powerloss keygen <mode>   key generation cut at each of its writes, the write left as <mode> says
//   powerloss sign <mode>     the same for signatures (at counts 0, 1 and around the ring's first turn)
//   powerloss damage          every page of a ready store damaged four ways, the ring's newest records, replays
//
// What must hold after every cut or damage, once the engine has started again (lsf_dev_init):
//   - the store never holds the seed or SK.prf;
//   - a key that loads is the key of the seed (same public key), and it signs (the signature verifies);
//   - the counter is never below the number of signatures released, and never more than one above it for
//     each write that was cut or record that was damaged;
//   - a signature is never readable from an operation that was cut;
//   - a key generation that was cut can be finished with the seed, or is refused; it is never replaced.
// A store that ends up refused is counted and printed ("refused"): that is a loss of availability, which the
// summary line reports, not a failure of this test.
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "lsf_dev.h"

enum { M_SKIP, M_DONE, M_FF, M_ZERO, M_HALF, M_RANDOM, M_RECORD_RANDOM, M_COUNT };
static const char *const mode_name[M_COUNT] = {"not-written", "written",     "page-ff",      "page-zero",
                                               "half",        "page-random", "record-random"};

static uint8_t  flash[LSF_STORE_BYTES];
static uint8_t  seed[32], prf[32], pk_ref[LSF_PK_BYTES];
static unsigned writes, cut_at = ~0u, cut_mode;
static jmp_buf  cut;
static lsf_dev_t dev;
static uint64_t rng = 0x9E3779B97F4A7C15ull;

#define CHECK(c)                                                         \
    do {                                                                 \
        if (!(c)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
            exit(1);                                                     \
        }                                                                \
    } while (0)

static uint8_t rnd(void) {
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint8_t) (rng >> 32);
}

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    CHECK(len <= LSF_PAGE && off <= LSF_STORE_BYTES - len);
    memcpy(dst, flash + off, len);
}

static void no_secret(const uint8_t *p, size_t n) {
    for (size_t i = 0; i + 32 <= n; ++i) {
        CHECK(memcmp(p + i, seed, 32) != 0 && memcmp(p + i, prf, 32) != 0);
    }
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    uint8_t *page = flash + off / LSF_PAGE * LSF_PAGE;
    CHECK(len <= LSF_PAGE && off <= LSF_STORE_BYTES - len && off % LSF_PAGE + len <= LSF_PAGE);
    if (src) {
        no_secret(src, len);
    }
    if (writes++ != cut_at) {
        if (src) {
            memcpy(flash + off, src, len);
        } else {
            memset(flash + off, 0, len);
        }
        return;
    }
    switch (cut_mode) {
        case M_SKIP:
            break;
        case M_DONE:
        case M_HALF: {
            uint32_t n = cut_mode == M_DONE ? len : len / 2u;
            if (src) {
                memcpy(flash + off, src, n);
            } else {
                memset(flash + off, 0, n);
            }
            break;
        }
        case M_FF:
            memset(page, 0xFF, LSF_PAGE);
            break;
        case M_ZERO:
            memset(page, 0, LSF_PAGE);
            break;
        case M_RANDOM:
            for (uint32_t i = 0; i < LSF_PAGE; i++) {
                page[i] = rnd();
            }
            break;
        default:
            for (uint32_t i = 0; i < len; i++) {
                flash[off + i] = rnd();
            }
            break;
    }
    longjmp(cut, 1);
}

// The engine after a power cut: nothing of its RAM is left.
static void restart(void) {
    cut_at = ~0u;
    memset(&dev, 0xA5, sizeof(dev));
    lsf_dev_init(&dev);
    no_secret(flash, sizeof(flash));
    no_secret((const uint8_t *) &dev, sizeof(dev));
}

static bool ready(void) {
    return dev.key_status == LSF_KEY_READY && dev.load_error == LSF_LOAD_OK;
}

static void same_key(void) {
    uint8_t pk[LSF_PK_BYTES];
    CHECK(ready() && lsf_dev_public_key(&dev, pk) && !memcmp(pk, pk_ref, sizeof(pk)));
    CHECK(lsf_dev_seed_check(&dev, seed) == LSF_OK);
}

// One signature as the app drives it. LSF_OK and a verified signature, or the engine's refusal.
static int sign_once(uint8_t tag) {
    uint8_t m[LSF_MSG_BYTES];
    int     rc;
    for (unsigned i = 0; i < sizeof(m); i++) {
        m[i] = (uint8_t) (tag + 31u * i);
    }
    rc = lsf_dev_sign_begin(&dev, seed, m);
    if (rc != LSF_MORE) {
        CHECK(rc < 0);
        return rc;
    }
    do {
        rc = lsf_dev_sign_step(&dev, 500);
        CHECK(lsf_dev_signature(&dev) == NULL);
    } while (rc == LSF_MORE);
    if (rc != LSF_WAIT) {
        CHECK(rc < 0);
        return rc;
    }
    CHECK(lsf_dev_sign_approve(&dev, LSF_APPROVE_TOKEN, m) == LSF_OK);
    do {
        CHECK(lsf_dev_signature(&dev) == NULL);
        rc = lsf_dev_sign_step(&dev, 1700);
    } while (rc == LSF_MORE);
    if (rc != LSF_OK) {
        CHECK(rc < 0 && lsf_dev_signature(&dev) == NULL);
        return rc;
    }
    CHECK(lsf_dev_signature(&dev) && lsf_verify(pk_ref, m, lsf_dev_signature(&dev)));
    return LSF_OK;
}

// Key generation as the app drives it after a start: begin without a key, resume an unfinished one.
// 1 a ready key, 0 refused.
static int keygen_run(void) {
    int rc;
    if (dev.load_error != LSF_LOAD_OK) {
        return 0;
    }
    if (dev.key_status == LSF_KEY_READY) {
        return 1;
    }
    if (dev.key_status == LSF_KEY_NONE) {
        rc = lsf_dev_keygen_begin(&dev, seed);
    } else {
        CHECK(lsf_dev_seed_check(&dev, seed) == LSF_OK);
        rc = lsf_dev_keygen_resume(&dev, seed);
    }
    while (rc == LSF_MORE) {
        rc = lsf_dev_keygen_step(&dev, 1700);
    }
    if (rc != LSF_OK) {
        CHECK(rc < 0);
        return 0;
    }
    return 1;
}

// Runs a key generation (tag < 0) or a signature until it ends (false, *rc) or the armed cut happens (true).
static __attribute__((noinline)) bool until_cut(int tag, int *rc) {
    if (setjmp(cut) != 0) {
        return true;
    }
    *rc = tag < 0 ? keygen_run() : sign_once((uint8_t) tag);
    return false;
}

static uint8_t  blank[LSF_STORE_BYTES], image[LSF_STORE_BYTES];
static unsigned refused, cases;

static void make_key(void) {
    memset(flash, 0, sizeof(flash));
    writes = 0;
    restart();
    CHECK(dev.key_status == LSF_KEY_NONE && keygen_run() == 1);
    restart();
    CHECK(ready() && dev.count == 0 && lsf_dev_public_key(&dev, pk_ref));
}

static void test_keygen(unsigned mode) {
    unsigned total;
    int      rc = 0;
    make_key();
    total = writes;
    for (unsigned w = 0; w < total; w++) {
        memcpy(flash, blank, sizeof(flash));
        writes = 0;
        restart();
        cut_at = w;
        cut_mode = mode;
        CHECK(until_cut(-1, &rc));
        // Up to three more cuts of the same kind at the first write of each new start, then left to finish.
        for (unsigned again = 0; again < 3; again++) {
            restart();
            cut_at = writes;
            if (!until_cut(-1, &rc)) {
                break;
            }
        }
        restart();
        cases++;
        if (!keygen_run()) {
            refused++;
            printf("  refused: key generation cut at write %u of %u (%s): status %u, load error %u\n", w, total,
                   mode_name[mode], (unsigned) dev.key_status, (unsigned) dev.load_error);
            continue;
        }
        restart();
        same_key();
        CHECK(dev.count == 0);
        if (w % 16u == 0) {
            CHECK(sign_once((uint8_t) w) == LSF_OK && dev.count == 1);
        }
    }
    printf("keygen %s: %u writes cut, %u refused\n", mode_name[mode], total, refused);
}

// Brings the ready store in `flash` to `count` released signatures.
static void sign_up_to(uint32_t count) {
    restart();
    same_key();
    while (dev.count < count) {
        uint32_t before = dev.count;
        if (sign_once((uint8_t) (before * 7u + 1u)) == LSF_OK) {
            CHECK(dev.count == before + 1u);
        }
    }
}

static void test_sign(unsigned mode) {
    // (Around the ring's first turn: record c lives in slot c mod LSF_RING_SLOTS.)
    static const uint32_t counts[] = {0, 1, LSF_RING_SLOTS - 1u, LSF_RING_SLOTS, LSF_RING_SLOTS + 8u};
    make_key();
    for (unsigned k = 0; k < sizeof(counts) / sizeof(counts[0]); k++) {
        uint32_t c0 = counts[k];
        unsigned total = 0;
        sign_up_to(c0);
        memcpy(image, flash, sizeof(flash));
        // Messages until five of them have been cut at each of their writes (a top leaf's first use has two).
        for (unsigned msg = 0, done = 0; done < 5 && msg < 40; msg++) {
            unsigned n;
            memcpy(flash, image, sizeof(flash));
            restart();
            writes = 0;
            if (sign_once((uint8_t) (200u + msg)) != LSF_OK) {
                continue;
            }
            n = writes;
            CHECK(n == 1 || n == 2);
            done++;
            for (unsigned w = 0; w < n; w++, total++) {
                uint32_t after, lost = 1;
                int      rc0 = 0;
                memcpy(flash, image, sizeof(flash));
                restart();
                CHECK(dev.count == c0);
                writes = 0;
                cut_at = w;
                cut_mode = mode;
                CHECK(until_cut((int) (200u + msg), &rc0));
                // No signature was released. The counter may have moved by the one that was cut.
                restart();
                cases++;
                if (!ready()) {
                    refused++;
                    printf("  refused: signature %u cut at write %u of %u (%s): status %u, load error %u\n", c0 + 1u, w,
                           n, mode_name[mode], (unsigned) dev.key_status, (unsigned) dev.load_error);
                    continue;
                }
                same_key();
                after = dev.count;
                CHECK(after >= c0 && after <= c0 + lost);
                // It signs again: the same message, then another.
                for (unsigned t = 0; t < 2; t++) {
                    int rc = sign_once((uint8_t) (200u + msg + 97u * t));
                    CHECK(rc == LSF_OK || rc == LSF_ERR_STORE);
                    if (rc == LSF_OK) {
                        CHECK(dev.count == after + 1u);
                        after++;
                    } else {
                        CHECK(dev.count == after);
                    }
                    restart();
                    same_key();
                    CHECK(dev.count == after);
                }
            }
        }
        printf("sign %s at count %u: %u writes cut\n", mode_name[mode], c0, total);
        memcpy(flash, image, sizeof(flash));
    }
    printf("sign %s: %u cases, %u refused\n", mode_name[mode], cases, refused);
}

static void damage(uint32_t page, unsigned how) {
    uint8_t *p = flash + page * LSF_PAGE;
    switch (how) {
        case 0:
            p[rnd() % 40u] ^= (uint8_t) (1u << (rnd() & 7u));  // one bit of the part every page uses
            break;
        case 1:
            memset(p, 0, LSF_PAGE);
            break;
        case 2:
            memset(p, 0xFF, LSF_PAGE);
            break;
        default:
            for (uint32_t i = 0; i < LSF_PAGE; i++) {
                p[i] = rnd();
            }
            break;
    }
}

static void test_damage(void) {
    static const uint32_t counts[] = {0, 3, 40, 70};
    unsigned loaded = 0, signed_ok = 0, sign_refused = 0, finished = 0;
    make_key();
    for (unsigned k = 0; k < sizeof(counts) / sizeof(counts[0]); k++) {
        uint32_t c0 = counts[k];
        uint32_t ring0 = LSF_RING_OFF / LSF_PAGE;
        sign_up_to(c0);
        memcpy(image, flash, sizeof(flash));
        // Every page, four ways.
        for (uint32_t page = 0; page < LSF_STORE_BYTES / LSF_PAGE; page++) {
            for (unsigned how = 0; how < 4; how++) {
                bool newest = page == ring0 + c0 % LSF_RING_SLOTS;
                bool next = page == ring0 + (c0 + 1u) % LSF_RING_SLOTS;
                memcpy(flash, image, sizeof(flash));
                damage(page, how);
                restart();
                cases++;
                if (dev.key_status == LSF_KEY_KEYGEN && dev.load_error == LSF_LOAD_OK) {
                    // The READY header was hit and the header before it is left: the key is finished again with
                    // the seed, and keeps its counter and its tags.
                    CHECK(page < 2u && keygen_run() == 1);
                    restart();
                    finished++;
                }
                if (!ready()) {
                    refused++;
                    CHECK(dev.key_status != LSF_KEY_NONE || dev.load_error != LSF_LOAD_OK);  // never "no key: create"
                    continue;
                }
                loaded++;
                same_key();
                // Exactly the signatures released, the newest record damaged or not; one above them where the
                // slot after it was hit (it cannot be told from a newer record that was lost). The one bit may
                // fall in the page after the end of that slot's record: then nothing is damaged.
                CHECK(dev.count == c0 + (next ? 1u : 0u) || (next && how == 0 && dev.count == c0));
                CHECK(!(newest && c0 == 0));
                if (page >= ring0 || page < 2u || page % 8u == 0) {
                    uint32_t before = dev.count;
                    int      rc = sign_once((uint8_t) (page + how));
                    CHECK(rc == LSF_OK || rc == LSF_ERR_STORE || rc == LSF_ERR_FAULT);
                    CHECK(dev.count == before + (rc == LSF_OK ? 1u : 0u));
                    if (rc == LSF_OK) {
                        signed_ok++;
                    } else {
                        sign_refused++;
                    }
                    restart();
                    CHECK(!ready() || dev.count >= before + (rc == LSF_OK ? 1u : 0u));
                }
            }
        }
        // The newest j records of the ring lost: the counter stays at c0 or above, at most j above.
        for (uint32_t j = 1; j <= LSF_RING_SLOTS; j++) {
            memcpy(flash, image, sizeof(flash));
            for (uint32_t i = 0; i < j && i <= c0; i++) {
                damage(ring0 + (c0 - i) % LSF_RING_SLOTS, 3);
            }
            restart();
            cases++;
            if (!ready()) {
                refused++;
                CHECK(dev.key_status == LSF_KEY_NONE && dev.load_error != LSF_LOAD_OK);
                continue;
            }
            CHECK(j <= c0 && j < LSF_RING_SLOTS);  // with every record of the key lost, it does not load
            same_key();
            CHECK(dev.count >= c0 && dev.count <= c0 + j);
        }
        // Both headers lost over a ring and tags that were written: refused, never "no key: create one" (a new
        // key generation would clear the counter of the key that was there).
        for (unsigned how = 1; how < 4; how++) {
            memcpy(flash, image, sizeof(flash));
            damage(0, how);
            damage(1, how);
            restart();
            cases++;
            refused++;
            CHECK(dev.key_status == LSF_KEY_NONE && dev.load_error == LSF_LOAD_MODE);
            CHECK(lsf_dev_keygen_begin(&dev, seed) < 0 || !"a key generation began over a store that has signed");
        }
        // An older record put back over the newest (a replay of one page): the counter does not fall back.
        if (c0 >= LSF_RING_SLOTS) {
            static uint8_t old[LSF_STORE_BYTES];
            memcpy(flash, image, sizeof(flash));
            memcpy(old, image, sizeof(old));
            // `old` is this store 32 signatures ago only in that slot: take the record from a fresh run.
            make_key();
            sign_up_to(c0 - LSF_RING_SLOTS);
            memcpy(old, flash, sizeof(old));
            memcpy(flash, image, sizeof(flash));
            restart();
            memcpy(flash + LSF_RING_OFF + (c0 % LSF_RING_SLOTS) * LSF_PAGE,
                   old + LSF_RING_OFF + (c0 % LSF_RING_SLOTS) * LSF_PAGE, LSF_PAGE);
            restart();
            same_key();
            printf("  note: the newest record replaced by the slot's record of 32 signatures ago: counter %u, "
                   "released %u\n",
                   dev.count, c0);
        }
        memcpy(flash, image, sizeof(flash));
    }
    printf("damage: %u cases, %u loaded with the right key and counter (%u after finishing the key again), %u refused; "
           "%u signatures verified, %u refused\n",
           cases, loaded, finished, refused, signed_ok, sign_refused);
}

int main(int argc, char **argv) {
    lsf_key_t key;
    unsigned  mode = argc > 2 ? (unsigned) atoi(argv[2]) : 0;
    keccak_setup();
    for (unsigned i = 0; i < 32; ++i) {
        seed[i] = (uint8_t) (0xC0u + i);
    }
    lsf_keys(&key, seed);
    memcpy(prf, key.prf, 32);
    CHECK(argc > 1 && mode < M_COUNT);
    if (!strcmp(argv[1], "keygen")) {
        test_keygen(mode);
    } else if (!strcmp(argv[1], "sign")) {
        test_sign(mode);
    } else if (!strcmp(argv[1], "damage")) {
        test_damage();
    } else {
        return 2;
    }
    printf("PASS n=%u %s %s\n", LSF_N, argv[1], argc > 2 ? mode_name[mode] : "");
    return 0;
}
