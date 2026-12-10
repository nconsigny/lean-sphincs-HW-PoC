// Unit tests of the seed (doc/DESIGN.md 8.3, 8.4, 12.2): ledger-app/src/platform/seed.c with fakes of the OS calls
// (fakes/fake_os.c) and of the two engine functions it calls (below). Built three times, as the three kinds of
// build have it (CMakeLists.txt):
//   test_seed_slip21  LSF_SEED_STORED=0: the default build, label "LEANSPHINCS", the seed from the recovery phrase
//   test_seed_flash   LSF_SEED_STORED=1: the flash-seed build, the seed kept in the header, a new one from the RNG
//   test_seed_test    LSF_SEED_STORED=1 LSF_TEST_MODE=1: the TEST builds, the host's seed, the probe of 4.5
//
// The known answers are those of 8.3, which unit-tests/app/seed_kat.py prints from the recovery phrases with
// hashlib, hmac and the Keccak-256 of tests/signer/ref.py (no code of seed.c).

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "fake_os.h"
#include "os_seed.h"  // HDW_SLIP21: the fake of the SDK header

#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"
#include "globals.h"
#include "platform/seed.h"

// ---- The engine as seed.c sees it: G_dev, and fakes of lsf_dev_stored_seed and lsf_dev_seed_check ----

lsf_dev_t   G_dev;
key_state_e G_key_state;

static struct {
    bool           stored_ok;               // lsf_dev_stored_seed: whether a seed is there
    uint8_t        stored[LSF_SEED_BYTES];  // ... and which
    uint32_t       stored_calls;
    int            check_result;             // lsf_dev_seed_check's answer
    uint8_t        checked[LSF_SEED_BYTES];  // the seed it was given
    uint32_t       check_calls;
    const uint8_t *checked_ptr;
} E;

bool lsf_dev_stored_seed(const lsf_dev_t *d, uint8_t out[LSF_SEED_BYTES]) {
    assert_ptr_equal(d, &G_dev);
    E.stored_calls++;
    if (!E.stored_ok) {
        memset(out, 0, LSF_SEED_BYTES);
        return false;
    }
    memcpy(out, E.stored, LSF_SEED_BYTES);
    return true;
}

int lsf_dev_seed_check(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    assert_ptr_equal(d, &G_dev);
    E.check_calls++;
    E.checked_ptr = seed;
    memcpy(E.checked, seed, LSF_SEED_BYTES);
    return E.check_result;
}

// ---- Known answers (8.3) ----

static const uint8_t PREFIX_82[SEED_KDF_PREFIX] = {
    0x4c, 0x53, 0x46, 0x2d, 0x53, 0x45, 0x45, 0x44, 0x2d, 0x4b, 0x44, 0x46, 0x2d, 0x30, 0x30, 0x31,  // LSF-SEED-KDF-001
    0x89, 0x86, 0x85, 0xd6,                                                                          // the scheme word
    0x00, 0x28, 0x6c, 0x65, 0x61, 0x6e, 0x53, 0x50, 0x48, 0x49, 0x4e, 0x43, 0x53, 0x3a, 0x6e, 0x31,  // the frame
    0x38, 0x3a, 0x68, 0x35, 0x2e, 0x35, 0x2e, 0x31, 0x38, 0x3a, 0x6b, 0x31, 0x36, 0x61, 0x31, 0x30,
    0x77, 0x31, 0x36, 0x76, 0x33, 0x36, 0x54, 0x33, 0x34, 0x30,                                      //
    0x12, 0x12, 0x05, 0x05, 0x10, 0x0a, 0x24, 0x10, 0x01, 0x54, 0x0a, 0x24, 0x20, 0x20, 0x00, 0x00,  // parameters
    0x00, 0x00, 0x00, 0x00,                                                                          // key index 0
};

typedef struct {
    const char *name;
    uint8_t     k[32];
    uint8_t     sk_seed[32];
} kat_t;

// k = node[32..64) and SK.seed of the three phrases of 8.3's table (seed_kat.py).
static const kat_t KAT[3] = {
    {"Speculos' default phrase",
     {0xd0, 0x88, 0xc5, 0x68, 0x49, 0x9b, 0xbb, 0xca, 0x29, 0x5b, 0xca, 0x0a, 0x13, 0x4e, 0x22, 0xa8,
      0x69, 0xed, 0xb3, 0xc4, 0x2c, 0x6a, 0x8a, 0xa4, 0x99, 0xd1, 0xd3, 0xc7, 0x72, 0x7c, 0x35, 0x48},
     {0x48, 0x1b, 0xb1, 0xac, 0x5b, 0x77, 0x5d, 0x74, 0x94, 0xa4, 0x28, 0x6f, 0xb4, 0x30, 0xfe, 0x5e,
      0xb0, 0xc6, 0x69, 0x33, 0xf8, 0xa2, 0x2a, 0xe5, 0x8b, 0xf9, 0xb7, 0x62, 0x40, 0xe5, 0xb1, 0xbc}},
    {"all x 12",
     {0xcb, 0x8e, 0xe8, 0x82, 0xa8, 0xe5, 0xd7, 0xbb, 0x16, 0x47, 0x6d, 0x17, 0x22, 0xbe, 0x37, 0xaf,
      0xe6, 0xd5, 0xc1, 0x46, 0x67, 0x46, 0xcf, 0x3b, 0x8f, 0x39, 0x53, 0x36, 0xa7, 0x5f, 0xbf, 0xee},
     {0xcf, 0x0a, 0xec, 0x6c, 0x17, 0x9d, 0x48, 0xae, 0xd1, 0xab, 0xca, 0xa9, 0x6f, 0x19, 0x8f, 0xdd,
      0x97, 0xab, 0x0a, 0x65, 0xa9, 0x3d, 0xf3, 0x8f, 0xdf, 0x28, 0xd9, 0x41, 0x45, 0xfd, 0x09, 0x40}},
    {"Speculos' default phrase, passphrase TREZOR",
     {0x6d, 0x18, 0x52, 0x53, 0xe3, 0xa9, 0x12, 0x38, 0xa3, 0x4e, 0x25, 0x46, 0xaf, 0x0a, 0x51, 0x5f,
      0x72, 0x30, 0x90, 0xef, 0x29, 0x0d, 0x96, 0x57, 0xe8, 0x0a, 0xf6, 0x83, 0xa9, 0xa8, 0xc6, 0x84},
     {0x37, 0x6d, 0xf2, 0xe5, 0x7c, 0x59, 0x5f, 0x95, 0xe8, 0x6c, 0x49, 0xfd, 0xcc, 0x0c, 0x05, 0x10,
      0xdc, 0xf5, 0xd4, 0x21, 0x3a, 0x06, 0xcb, 0xa5, 0x77, 0x26, 0x20, 0xfb, 0x3f, 0x4f, 0xf1, 0x8a}},
};

// node[0..32) of Speculos' default phrase (seed_kat.py): the half that must NOT be hashed.
static const uint8_t NODE_LO_DEFAULT[32] = {0xa0, 0xda, 0x6b, 0x76, 0x16, 0x61, 0xa2, 0x22, 0x0a, 0xf6, 0x0e,
                                            0x98, 0x34, 0x1e, 0xd8, 0xe8, 0xac, 0x16, 0x65, 0x63, 0xd5, 0xe4,
                                            0x4b, 0x4e, 0x3b, 0x0b, 0x4a, 0x7b, 0xee, 0xf3, 0x7e, 0x5b};

static bool all_zero(const uint8_t *p, size_t n) {
    uint8_t any = 0;
    for (size_t i = 0; i < n; i++) {
        any |= p[i];
    }
    return any == 0;
}

static int setup(void **state) {
    (void) state;
    fake_reset();
    memset(&E, 0, sizeof(E));
    memset(&G_dev, 0, sizeof(G_dev));
    G_key_state = KEY_NONE;
    g_lsf_perms = 0;
    return 0;
}

// The fake derivation answers like the OS: out64[0..32) = k, out64[32..64) = whatever else (here node[0..32), the
// half that is not the key).
static void fake_node_of(const kat_t *kat, const uint8_t other_half[32]) {
    memcpy(g_fake_derive.out64, kat->k, 32);
    memcpy(g_fake_derive.out64 + 32, other_half, 32);
}

// ---- seed_kdf: stage 1's last step, in every build ----

static void test_seed_kdf_known_answers(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    for (uint32_t i = 0; i < 3u; i++) {
        memset(out, 0xAA, sizeof(out));
        assert_true(seed_kdf(KAT[i].k, 0, out));
        assert_memory_equal(out, KAT[i].sk_seed, 32);
        // One call of the OS's Keccak-256, on the 114 bytes: the fixed 82 of 8.3, then k.
        assert_int_equal(g_fake_keccak.calls, i + 1u);
        assert_int_equal(g_fake_keccak.in_len, SEED_KDF_BYTES);
        assert_memory_equal(g_fake_keccak.in, PREFIX_82, SEED_KDF_PREFIX);
        assert_memory_equal(g_fake_keccak.in + SEED_KDF_PREFIX, KAT[i].k, 32);
        // The input is wiped afterwards.
        assert_true(fake_wiped(g_fake_keccak.in_ptr, SEED_KDF_BYTES, 0));
    }
    // The wrong half, node[0..32), gives another seed.
    assert_true(seed_kdf(NODE_LO_DEFAULT, 0, out));
    assert_memory_not_equal(out, KAT[0].sk_seed, 32);
}

static void test_seed_kdf_key_index(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    assert_true(seed_kdf(KAT[0].k, 0x01020304u, out));
    assert_memory_equal(g_fake_keccak.in, PREFIX_82, SEED_KDF_PREFIX - 4u);
    assert_int_equal(g_fake_keccak.in[78], 0x01);
    assert_int_equal(g_fake_keccak.in[79], 0x02);
    assert_int_equal(g_fake_keccak.in[80], 0x03);
    assert_int_equal(g_fake_keccak.in[81], 0x04);
    assert_memory_not_equal(out, KAT[0].sk_seed, 32);
}

static void test_seed_kdf_hash_failure(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    g_fake_keccak.result = CX_INTERNAL_ERROR;
    memset(out, 0xAA, sizeof(out));
    assert_false(seed_kdf(KAT[0].k, 0, out));
    assert_true(all_zero(out, sizeof(out)));
    assert_true(fake_wiped(g_fake_keccak.in_ptr, SEED_KDF_BYTES, 0));
}

#if !LSF_SEED_STORED
// ---- seed_get and seed_new: the SLIP-21 build ----

static void test_seed_get_slip21(void **state) {
    uint8_t  out[LSF_SEED_BYTES];
    uint8_t  path_bytes[4u * 16u];
    uint32_t i;
    (void) state;
    fake_node_of(&KAT[0], NODE_LO_DEFAULT);
    memset(out, 0xAA, sizeof(out));
    assert_true(seed_get(out));
    assert_memory_equal(out, KAT[0].sk_seed, 32);
    // One call: mode SLIP-21, the curve argument of 8.3, path_len 12 = 1 + strlen("LEANSPHINCS"), a word-aligned
    // path buffer holding 0x00 || "LEANSPHINCS" and zeros to its 16th word, no chain code, no seed key.
    assert_int_equal(g_fake_derive.calls, 1);
    assert_int_equal(g_fake_derive.mode, HDW_SLIP21);
    assert_int_equal(g_fake_derive.curve, CX_CURVE_SECP256K1);
    assert_int_equal(g_fake_derive.path_len, 12);
    assert_int_equal(g_fake_derive.path_align, 0);
    assert_null(g_fake_derive.chain_code);
    assert_null(g_fake_derive.seed);
    assert_int_equal(g_fake_derive.seed_len, 0);
    memcpy(path_bytes, g_fake_derive.path_words, sizeof(path_bytes));
    assert_int_equal(path_bytes[0], 0x00);
    assert_memory_equal(path_bytes + 1, "LEANSPHINCS", 11);
    for (i = 12; i < sizeof(path_bytes); i++) {
        assert_int_equal(path_bytes[i], 0);
    }
    // k = out64[0..32) went into the hash, then out64 (all 64 bytes) was wiped after the call.
    assert_memory_equal(g_fake_keccak.in + SEED_KDF_PREFIX, KAT[0].k, 32);
    assert_true(fake_wiped(g_fake_derive.out_ptr, SEED_SLIP21_NODE, 1));
    // Each phrase of the table, through seed_get.
    for (i = 1; i < 3u; i++) {
        fake_node_of(&KAT[i], NODE_LO_DEFAULT);
        assert_true(seed_get(out));
        assert_memory_equal(out, KAT[i].sk_seed, 32);
    }
}

static void test_seed_get_slip21_failures(void **state) {
    // Every failure of the call: false, a zeroed seed, out64 wiped, no hash made. Also when the call (wrongly) leaves
    // bytes in its buffer.
    static const cx_err_t errors[] = {CX_INTERNAL_ERROR, 0x550Bu, 0x4215u, 0x4210u, 0x420Eu, 0x6982u, 1u, 0xFFFFFFFFu};
    uint8_t               out[LSF_SEED_BYTES];
    (void) state;
    for (uint32_t i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        for (uint32_t w = 0; w < 2u; w++) {
            fake_reset();
            fake_node_of(&KAT[0], NODE_LO_DEFAULT);
            g_fake_derive.result = errors[i];
            g_fake_derive.write_on_error = w != 0;
            memset(out, 0xAA, sizeof(out));
            assert_false(seed_get(out));
            assert_true(all_zero(out, sizeof(out)));
            assert_int_equal(g_fake_keccak.calls, 0);
            assert_true(fake_wiped(g_fake_derive.out_ptr, SEED_SLIP21_NODE, 1));
            memset(out, 0xAA, sizeof(out));
            assert_false(seed_new(out));
            assert_true(all_zero(out, sizeof(out)));
        }
    }
    // The hash fails after a good derivation: false, zeroed, out64 wiped.
    fake_reset();
    fake_node_of(&KAT[0], NODE_LO_DEFAULT);
    g_fake_keccak.result = CX_INTERNAL_ERROR;
    memset(out, 0xAA, sizeof(out));
    assert_false(seed_get(out));
    assert_true(all_zero(out, sizeof(out)));
    assert_true(fake_wiped(g_fake_derive.out_ptr, SEED_SLIP21_NODE, 1));
}

// A key k of 32 zero bytes with "success" is refused (8.3): a call that returned CX_OK without writing leaves the
// zeroed buffer, and the seed made of it would be the hash of 114 public bytes.
static void test_seed_get_slip21_zero_key(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    for (uint32_t how = 0; how < 3u; how++) {
        fake_reset();
        g_fake_derive.result = CX_OK;
        if (how == 0u) {
            g_fake_derive.write_nothing = true;  // success, the buffer untouched
        } else {
            memset(g_fake_derive.out64, 0, sizeof(g_fake_derive.out64));  // success, 64 zero bytes written
            if (how == 2u) {
                memset(g_fake_derive.out64 + 32, 0x5A, 32);  // k = out64[0..32) is what counts, not the other half
            }
        }
        memset(out, 0xAA, sizeof(out));
        assert_false(seed_get(out));
        assert_true(all_zero(out, sizeof(out)));
        assert_int_equal(g_fake_derive.calls, 1);
        assert_int_equal(g_fake_keccak.calls, 0);  // nothing was hashed
        assert_true(fake_wiped(g_fake_derive.out_ptr, SEED_SLIP21_NODE, 1));
        memset(out, 0xAA, sizeof(out));
        assert_false(seed_new(out));
        assert_true(all_zero(out, sizeof(out)));
        assert_int_equal(g_fake_keccak.calls, 0);
    }
    // One byte of k that is not zero, anywhere, is a key: the seed is its seed_kdf.
    for (uint32_t i = 0; i < SEED_SLIP21_KEY; i++) {
        uint8_t k[SEED_SLIP21_KEY] = {0}, want[LSF_SEED_BYTES];
        k[i] = 0x80;
        assert_true(seed_kdf(k, 0, want));
        fake_reset();
        memset(g_fake_derive.out64, 0, sizeof(g_fake_derive.out64));
        g_fake_derive.out64[i] = 0x80;
        assert_true(seed_get(out));
        assert_memory_equal(out, want, sizeof(want));
    }
    // The key state with such an answer and a stored key: "the seed cannot be obtained", the check never asked.
    fake_reset();
    memset(&E, 0, sizeof(E));
    g_fake_derive.write_nothing = true;
    G_dev.key_status = LSF_KEY_READY;
    G_dev.load_error = LSF_LOAD_OK;
    E.check_result = LSF_OK;
    key_state_refresh();
    assert_int_equal(G_key_state, KEY_NO_SEED);
    assert_int_equal(E.check_calls, 0);
}

static void test_seed_new_slip21(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    // A new key of the SLIP-21 build is the key of the recovery phrase: the same derivation, no RNG.
    fake_node_of(&KAT[1], NODE_LO_DEFAULT);
    assert_true(seed_new(out));
    assert_memory_equal(out, KAT[1].sk_seed, 32);
    assert_int_equal(g_fake_derive.calls, 1);
    assert_int_equal(g_fake_rng.calls, 0);
    // Nothing of the engine's store is asked for.
    assert_true(seed_get(out));
    assert_int_equal(E.stored_calls, 0);
}
#else
// ---- seed_get: the builds that keep the seed in the header ----

static void test_seed_get_stored(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    E.stored_ok = true;
    memcpy(E.stored, KAT[2].sk_seed, 32);
    assert_true(seed_get(out));
    assert_memory_equal(out, KAT[2].sk_seed, 32);
    assert_int_equal(E.stored_calls, 1);
    assert_int_equal(g_fake_derive.calls, 0);  // no derivation: the TEST and flash-seed builds use the stored seed
    E.stored_ok = false;
    memset(out, 0xAA, sizeof(out));
    assert_false(seed_get(out));
    assert_true(all_zero(out, sizeof(out)));
}

#if LSF_TEST_MODE
static void test_seed_new_test(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    // A TEST build never makes a key from a device secret.
    memset(out, 0xAA, sizeof(out));
    assert_false(seed_new(out));
    assert_true(all_zero(out, sizeof(out)));
    assert_int_equal(g_fake_rng.calls, 0);
    assert_int_equal(g_fake_derive.calls, 0);
}

static void test_seed_probe(void **state) {
    static const cx_err_t codes[] = {CX_OK, CX_INTERNAL_ERROR, 0x550Bu, 0x4215u};
    uint8_t               path_bytes[4u * 17u];
    (void) state;
    for (uint32_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        fake_reset();
        g_fake_derive.result = codes[i];
        g_fake_derive.write_on_error = true;
        assert_int_equal(seed_probe(), codes[i]);
        // The TEST build's own label: path_len 17, 0x00 || "LEANSPHINCS-TEST"; the OS reads 17 words.
        assert_int_equal(g_fake_derive.calls, 1);
        assert_int_equal(g_fake_derive.mode, HDW_SLIP21);
        assert_int_equal(g_fake_derive.curve, CX_CURVE_SECP256K1);
        assert_int_equal(g_fake_derive.path_len, 17);
        assert_int_equal(g_fake_derive.path_align, 0);
        memcpy(path_bytes, g_fake_derive.path_words, sizeof(path_bytes));
        assert_int_equal(path_bytes[0], 0x00);
        assert_memory_equal(path_bytes + 1, "LEANSPHINCS-TEST", 16);
        for (uint32_t j = 17; j < sizeof(path_bytes); j++) {
            assert_int_equal(path_bytes[j], 0);
        }
        // out64 wiped; nothing hashed, nothing kept.
        assert_true(fake_wiped(g_fake_derive.out_ptr, SEED_SLIP21_NODE, 1));
        assert_int_equal(g_fake_keccak.calls, 0);
    }
}
#else
static void test_seed_new_flash(void **state) {
    uint8_t out[LSF_SEED_BYTES];
    (void) state;
    // The device's generator, 32 bytes.
    assert_true(seed_new(out));
    assert_int_equal(g_fake_rng.calls, 1);
    assert_int_equal(g_fake_rng.len, 32);
    assert_memory_equal(out, g_fake_rng.fill, 32);
    assert_int_equal(g_fake_derive.calls, 0);
    // 32 zero bytes: a generator that did not run.
    memset(g_fake_rng.fill, 0, sizeof(g_fake_rng.fill));
    memset(out, 0xAA, sizeof(out));
    assert_false(seed_new(out));
    assert_true(all_zero(out, sizeof(out)));
    // One nonzero byte anywhere is enough.
    for (uint32_t i = 0; i < 32u; i++) {
        memset(g_fake_rng.fill, 0, sizeof(g_fake_rng.fill));
        g_fake_rng.fill[i] = 0x01;
        assert_true(seed_new(out));
        assert_int_equal(out[i], 0x01);
    }
}
#endif
#endif

// ---- key_state_refresh (8.4) ----

typedef struct {
    uint8_t     key_status;
    uint8_t     load_error;
    key_state_e from_store;  // the state when no seed is asked for, or the seed is this key's
    bool        has_header;  // a P to compare: the SLIP-21 build asks for the seed
} store_case_t;

static const store_case_t CASES[] = {
    {LSF_KEY_NONE, LSF_LOAD_OK, KEY_NONE, false},
    {LSF_KEY_NONE, LSF_LOAD_MODE, KEY_DAMAGED, false},
    {LSF_KEY_NONE, LSF_LOAD_TREE, KEY_DAMAGED, true},
    {LSF_KEY_NONE, LSF_LOAD_RING, KEY_NO_COUNTER, true},
    {LSF_KEY_NONE, LSF_LOAD_RING_SIGNED, KEY_COUNTER_LOST, true},
    {LSF_KEY_KEYGEN, LSF_LOAD_OK, KEY_INTERRUPTED, true},
    {LSF_KEY_READY, LSF_LOAD_OK, KEY_READY, true},
};

static void test_key_state_refresh(void **state) {
    (void) state;
    for (uint32_t i = 0; i < sizeof(CASES) / sizeof(CASES[0]); i++) {
        const store_case_t *c = &CASES[i];
        // The builds that keep the seed take it only for a key that is ready or being made (lsf_dev_stored_seed).
        bool asks =
            c->has_header && (!LSF_SEED_STORED || c->key_status == LSF_KEY_READY || c->key_status == LSF_KEY_KEYGEN);
        // 1. This seed's key (or nothing to compare).
        setup(NULL);
        G_dev.key_status = c->key_status;
        G_dev.load_error = c->load_error;
        E.stored_ok = true;
        memcpy(E.stored, KAT[0].sk_seed, 32);
        fake_node_of(&KAT[0], NODE_LO_DEFAULT);
        E.check_result = LSF_OK;
        key_state_refresh();
        assert_int_equal(G_key_state, c->from_store);
        assert_int_equal(E.check_calls, asks ? 1 : 0);
        if (asks) {
            // The seed checked is SK.seed, and the local copy is wiped after the check.
            assert_memory_equal(E.checked, KAT[0].sk_seed, 32);
            assert_true(fake_wiped(E.checked_ptr, LSF_SEED_BYTES, 0));
        }
        // 2. A stored key of another seed: state 3 whatever the condition of its counter or subtree.
        setup(NULL);
        G_dev.key_status = c->key_status;
        G_dev.load_error = c->load_error;
        E.stored_ok = true;
        fake_node_of(&KAT[1], NODE_LO_DEFAULT);
        E.check_result = LSF_ERR_SEED;
        key_state_refresh();
        assert_int_equal(G_key_state, asks ? KEY_OTHER_SEED : c->from_store);
        // 3. The seed cannot be obtained: state 5 wherever a P could be compared.
        setup(NULL);
        G_dev.key_status = c->key_status;
        G_dev.load_error = c->load_error;
        E.stored_ok = false;
        g_fake_derive.result = 0x550Bu;  // "PIN must be validated"
        E.check_result = LSF_OK;
        key_state_refresh();
        assert_int_equal(G_key_state, asks ? KEY_NO_SEED : c->from_store);
        assert_int_equal(E.check_calls, 0);
        // 4. The check gives an answer that is neither "this seed" nor "another seed" (the engine's "no header",
        // which cannot be its answer here, or a disturbed word): nothing is established about the stored key. It is
        // not taken for this seed's (no public key, no count), nor for no key: state 5, looked at again later.
        {
            static const int others[] = {
                LSF_ERR_NO_KEY, LSF_ERR_FAULT, LSF_ERR_STORE, LSF_ERR_SEQUENCE, LSF_MORE, LSF_WAIT, 3, 0x7FFF};
            for (uint32_t j = 0; j < sizeof(others) / sizeof(others[0]); j++) {
                assert_true(others[j] != LSF_OK && others[j] != LSF_ERR_SEED);
                setup(NULL);
                G_dev.key_status = c->key_status;
                G_dev.load_error = c->load_error;
                E.stored_ok = true;
                memcpy(E.stored, KAT[0].sk_seed, 32);
                fake_node_of(&KAT[0], NODE_LO_DEFAULT);
                E.check_result = others[j];
                key_state_refresh();
                assert_int_equal(G_key_state, asks ? KEY_NO_SEED : c->from_store);
                assert_int_equal(E.check_calls, asks ? 1 : 0);
                if (asks) {
                    assert_true(fake_wiped(E.checked_ptr, LSF_SEED_BYTES, 0));
                }
            }
        }
    }
}

// key_state_get (8.4): the build that derives its seed looks at the stored key again at every call (the seed can
// change at an unlock); the builds that keep the seed look again only from state 5.
static void test_key_state_get(void **state) {
    (void) state;
    G_dev.key_status = LSF_KEY_READY;
    G_dev.load_error = LSF_LOAD_OK;
    E.stored_ok = true;
    memcpy(E.stored, KAT[0].sk_seed, 32);
    fake_node_of(&KAT[0], NODE_LO_DEFAULT);
    E.check_result = LSF_OK;
    key_state_refresh();
    assert_int_equal(G_key_state, KEY_READY);
    assert_int_equal(E.check_calls, 1);
    assert_int_equal(key_state_get(), KEY_READY);
    assert_int_equal(E.check_calls, LSF_SEED_STORED ? 1 : 2);
    // another recovery phrase now (the OS derives another key): the stored key is not this seed's any more
    fake_node_of(&KAT[1], NODE_LO_DEFAULT);
    E.check_result = LSF_ERR_SEED;
    assert_int_equal(key_state_get(), LSF_SEED_STORED ? KEY_READY : KEY_OTHER_SEED);
    assert_int_equal(E.check_calls, LSF_SEED_STORED ? 1 : 3);
#if !LSF_SEED_STORED
    assert_memory_equal(E.checked, KAT[1].sk_seed, 32);  // the seed checked is the one derived now
    // ... and back
    fake_node_of(&KAT[0], NODE_LO_DEFAULT);
    E.check_result = LSF_OK;
    assert_int_equal(key_state_get(), KEY_READY);
#endif
    // state 5 is looked at again in every build
    G_key_state = KEY_NO_SEED;
    E.check_result = LSF_OK;
    {
        uint32_t before = E.check_calls;
        assert_int_equal(key_state_get(), KEY_READY);
        assert_int_equal(E.check_calls, before + 1u);
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_seed_kdf_known_answers, setup),
        cmocka_unit_test_setup(test_seed_kdf_key_index, setup),
        cmocka_unit_test_setup(test_seed_kdf_hash_failure, setup),
#if !LSF_SEED_STORED
        cmocka_unit_test_setup(test_seed_get_slip21, setup),
        cmocka_unit_test_setup(test_seed_get_slip21_failures, setup),
        cmocka_unit_test_setup(test_seed_get_slip21_zero_key, setup),
        cmocka_unit_test_setup(test_seed_new_slip21, setup),
#else
        cmocka_unit_test_setup(test_seed_get_stored, setup),
#if LSF_TEST_MODE
        cmocka_unit_test_setup(test_seed_new_test, setup),
        cmocka_unit_test_setup(test_seed_probe, setup),
#else
        cmocka_unit_test_setup(test_seed_new_flash, setup),
#endif
#endif
        cmocka_unit_test_setup(test_key_state_refresh, setup),
        cmocka_unit_test_setup(test_key_state_get, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
