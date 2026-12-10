// What the unit tests of the signing engine share (doc/DESIGN.md 12.2): the engine itself, included as source
// so that its static helpers can be called, over a byte array for a store, and a key that is not a generated
// one (a key generation is 568,025 permutations): P comes from a seed (SEED, which the tests hand to each
// operation, as the application does), the root is arbitrary, the tag records are written empty for it; the key
// in D holds no secret, as lsf_dev_init leaves it. That is all a signature needs up to its top one-time key: the walk,
// the FORS trees, the counter searches, the lower trees and the walk run again do not read the kept subtree.
//
// Included once by each test file, after cmocka's headers.

#undef fail  // cmocka's macro; the engine has a function of that name

#include "lsf_dev.c"

static uint8_t   store[LSF_STORE_BYTES];
static uint32_t  store_calls;  // calls of lsf_store_write
static bool      store_lose;   // a test's switch: writes are lost
static lsf_dev_t D;

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    assert_true(off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off);
    memcpy(dst, store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    assert_true(off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off);
    store_calls++;
    if (store_lose) {
        return;  // the write is lost
    }
    if (src == NULL) {
        memset(store + off, 0, len);
    } else {
        memcpy(store + off, src, len);
    }
}

// ---- Helpers ----

static const uint8_t SEED[LSF_SEED_BYTES] = {'u', 'n', 'i', 't', ' ', 't', 'e', 's', 't'};
static uint8_t       M[LSF_MSG_BYTES];  // a message whose walk has at least 40 misses under the test key
static uint32_t      M_MISSES;

// The test key with its secrets (the seed and SK.prf), which D does not hold: for the tests' own computations.
static void secret_key(lsf_key_t *k) {
    lsf_keys(k, SEED);
    memcpy(k->root, D.key.root, LSF_N);
}

static uint32_t walk_misses(const uint8_t m[LSF_MSG_BYTES]) {
    lsf_digest_t dg;
    lsf_key_t    k;
    uint8_t      R[LSF_N];
    uint16_t     leaves[LSF_K];
    uint32_t     idx = 0, n = 0;
    secret_key(&k);
    lsf_rand_init(&k, m, R);
    lsf_digest_init(&dg, D.key.P, D.key.root, m);
    for (;;) {
        lsf_digest(&dg, R, &idx, leaves);
        if (lsf_index_kept(idx)) {
            return n;
        }
        lsf_rand_next(R);
        n++;
    }
}

// A ready key in D, over a store that holds its empty tag records and nothing else.
static int setup(void **state) {
    lsf_key_t k;
    (void) state;
    memset(store, 0, sizeof(store));
    store_lose = false;
    memset(&D, 0, sizeof(D));
    lsf_keys(&k, SEED);
    memcpy(D.key.P, k.P, LSF_N);  // P only: no secret in D outside an operation
    count_set(&D, 0);
    for (uint32_t i = 0; i < LSF_N; i++) {
        D.key.root[i] = (uint8_t) (0xA0u + i);
    }
#if LSF_CM_TOP_TAGS
    for (uint32_t p = 0; p < LSF_TAG_PAGES; p++) {
        tag_page_put(&D, p);  // it uses the page buffer of key generation: before any signature
    }
#endif
    memset(&D.u, 0, sizeof(D.u));
    D.key_status = LSF_KEY_READY;
    if (M_MISSES == 0) {
        for (uint32_t i = 0; i < 256 && M_MISSES < 40; i++) {
            M[0] = (uint8_t) i;
            M_MISSES = walk_misses(M);
        }
        assert_true(M_MISSES >= 40);
    }
    return 0;
}

static bool all_zero(const void *p, size_t len) {
    const uint8_t *b = p;
    uint8_t        any = 0;
    for (size_t i = 0; i < len; i++) {
        any |= b[i];
    }
    return any == 0;
}

// One step; *perms is what it did.
static __attribute__((unused)) int step(uint32_t budget, uint32_t *perms) {
    uint32_t before = g_lsf_perms;
    int      r = lsf_dev_sign_step(&D, budget);
    *perms = g_lsf_perms - before;
    return r;
}

// Begins a signature of M and runs its walk and nothing more: one digest a step (a larger budget would go on
// into the first FORS tree in the step of the landing).
static __attribute__((unused)) void to_fors(void) {
    uint32_t perms;
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    while (D.u.s.phase == LSF_PH_GRIND) {
        assert_int_equal(step(1, &perms), LSF_MORE);
    }
    assert_int_equal(D.u.s.phase, LSF_PH_FORS);
    assert_int_equal(D.u.s.fors_on, 0);
}
