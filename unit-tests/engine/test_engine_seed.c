// Unit tests of the signing engine: the seed with each operation (doc/DESIGN.md 6.1 item 7, 6.2, 6.8, 12.2).
// The seed is handed to each operation and checked against the stored P; it is in the state for the operation
// only; SK.prf is never in the state; lsf_dev_init loads no secret and zeroes a header of an older app.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "engine_fixture.h"

static void other_seed(uint8_t out[LSF_SEED_BYTES], uint32_t bit) {
    memcpy(out, SEED, LSF_SEED_BYTES);
    out[bit / 8u] ^= (uint8_t) (1u << (bit % 8u));
}

// ---- The begin takes the seed ----

static void test_begin_checks_the_seed(void **state) {
    uint8_t   other[LSF_SEED_BYTES];
    lsf_dev_t before;
    uint32_t  perms, calls = store_calls;
    (void) state;
    // Another seed (one bit of it, at a few places): refused, 1 permutation, nothing of D changed.
    for (uint32_t bit = 0; bit < 8u * LSF_SEED_BYTES; bit += 37u) {
        other_seed(other, bit);
        before = D;
        assert_int_equal(lsf_dev_sign_begin(&D, other, M), LSF_ERR_SEED);
        assert_int_equal(g_lsf_perms, 1);
        assert_memory_equal(&D, &before, sizeof(D));
    }
    // The key's seed: begun, 2 permutations; the seed is in the state for the operation, SK.prf is not.
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    assert_int_equal(g_lsf_perms, 2);
    assert_memory_equal(D.key.seed, SEED, sizeof(SEED));
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    // A begin with another seed in the middle of a signature: refused, the signature goes on untouched.
    assert_int_equal(step(700, &perms), LSF_MORE);
    other_seed(other, 200);
    before = D;
    assert_int_equal(lsf_dev_sign_begin(&D, other, M), LSF_ERR_SEED);
    assert_memory_equal(&D, &before, sizeof(D));
    // Without a ready key, at the lifetime: refused before the seed is looked at (no permutation).
    D.key_status = LSF_KEY_NONE;
    g_lsf_perms = 0;
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_NO_KEY);
    D.key_status = LSF_KEY_READY;
    count_set(&D, LSF_LIFETIME);
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_LIFETIME);
    assert_int_equal(g_lsf_perms, 0);
    // Whatever were in the key's secret fields (the engine never puts SK.prf there), an abort zeroes both.
    memset(D.key.seed, 0xEE, sizeof(D.key.seed));
    memset(D.key.prf, 0xEE, sizeof(D.key.prf));
    lsf_dev_abort(&D);
    assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    assert_int_equal(store_calls, calls);
}

// ---- SK.prf is never in the state ----

static void test_no_prf_in_the_state(void **state) {
    lsf_key_t k;
    uint32_t  perms;
    int       r;
    (void) state;
    secret_key(&k);
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    // At every step up to LSF_WAIT, then with the approval up to the landing of the walk run again: no window of
    // 8 bytes of SK.prf anywhere in D.
    do {
        const uint8_t *ram = (const uint8_t *) &D;
        r = step(997, &perms);
        for (size_t i = 0; i + 8u <= sizeof(D); i++) {
            for (uint32_t w = 0; w + 8u <= LSF_PRF_BYTES; w += 8u) {
                assert_false(memcmp(ram + i, k.prf + w, 8u) == 0);
            }
        }
    } while (r == LSF_MORE);
    assert_int_equal(r, LSF_WAIT);
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_OK);
    assert_int_equal(step(1, &perms), LSF_MORE);  // R_OPEN's derivation: SK.prf and the base again
    assert_int_equal(perms, 2);
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    {
        const uint8_t *ram = (const uint8_t *) &D;
        for (size_t i = 0; i + 8u <= sizeof(D); i++) {
            assert_false(memcmp(ram + i, k.prf, 8u) == 0);
        }
    }
    lsf_wipe(&k, sizeof(k));
}

// ---- lsf_dev_seed_check, lsf_dev_stored_seed, lsf_dev_public_key ----

static void test_seed_check(void **state) {
    uint8_t   other[LSF_SEED_BYTES], out[LSF_SEED_BYTES], pk[LSF_PK_BYTES];
    lsf_dev_t before;
    uint32_t  calls = store_calls;
    (void) state;
    before = D;
    g_lsf_perms = 0;
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_OK);
    assert_int_equal(g_lsf_perms, 1);
    other_seed(other, 255);
    assert_int_equal(lsf_dev_seed_check(&D, other), LSF_ERR_SEED);
    assert_memory_equal(&D, &before, sizeof(D));  // nothing kept
    // A key being made and a key whose subtree failed its check have a header: the seed can be compared.
    D.key_status = LSF_KEY_KEYGEN;
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_OK);
    D.key_status = LSF_KEY_NONE;
    D.load_error = LSF_LOAD_TREE;
    assert_int_equal(lsf_dev_seed_check(&D, other), LSF_ERR_SEED);
    // No header: no key (a header of the other mode is none either).
    D.load_error = LSF_LOAD_OK;
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_ERR_NO_KEY);
    D.load_error = LSF_LOAD_MODE;
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_ERR_NO_KEY);
    // The hand-made key has no header in the store: no stored seed, whatever the build, and out zeroed.
    D = before;
    memset(out, 0xA5, sizeof(out));
    assert_false(lsf_dev_stored_seed(&D, out));
    assert_true(all_zero(out, sizeof(out)));
    // The public key of a ready key, and none otherwise (zeros).
    assert_true(lsf_dev_public_key(&D, pk));
    assert_memory_equal(pk, D.key.P, LSF_N);
    assert_memory_equal(pk + LSF_N, D.key.root, LSF_N);
    D.key_status = LSF_KEY_KEYGEN;
    assert_false(lsf_dev_public_key(&D, pk));
    assert_true(all_zero(pk, sizeof(pk)));
    assert_int_equal(store_calls, calls);
}

// ---- The header of version 4, and lsf_dev_init ----

static void test_header_and_init(void **state) {
    uint8_t  out[LSF_SEED_BYTES], h[HDR_BYTES];
    uint32_t calls;
    (void) state;
    // A header written for the key (key generation's first header, by hand: the seed of the operation in D).
    memcpy(D.key.seed, SEED, LSF_SEED_BYTES);
    D.key_status = LSF_KEY_KEYGEN;
    D.kg_pages = 3;
    hdr_write(&D);
    memcpy(h, store + LSF_HDR_OFF + (D.seq & 1u) * LSF_PAGE, HDR_BYTES);
    assert_int_equal(h[4], 4);
    assert_int_equal(h[5], LSF_TEST_MODE ? 'T' : (LSF_SEED_STORED ? 'D' : 'S'));
    assert_true(all_zero(h + 70, 32));  // the field of SK.prf until version 3
    if (LSF_SEED_STORED) {
        assert_memory_equal(h + HDR_SEED, SEED, LSF_SEED_BYTES);
    } else {
        assert_true(all_zero(h + HDR_SEED, LSF_SEED_BYTES));
    }
    // lsf_dev_init: the key being made, no secret loaded, nothing resumed by itself.
    lsf_dev_init(&D);
    assert_int_equal(D.key_status, LSF_KEY_KEYGEN);
    assert_int_equal(D.kg_pages, 3);
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    assert_int_equal(lsf_dev_keygen_step(&D, 1), LSF_ERR_SEQUENCE);
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_OK);
    assert_int_equal(lsf_dev_stored_seed(&D, out), LSF_SEED_STORED == 1);
    if (LSF_SEED_STORED) {
        assert_memory_equal(out, SEED, LSF_SEED_BYTES);
        // The stored header damaged after init: the seed is not handed out from it.
        store[LSF_HDR_OFF + (D.seq & 1u) * LSF_PAGE + HDR_SEED] ^= 1u;
        assert_false(lsf_dev_stored_seed(&D, out));
        assert_true(all_zero(out, sizeof(out)));
        store[LSF_HDR_OFF + (D.seq & 1u) * LSF_PAGE + HDR_SEED] ^= 1u;
    }
    // A header of version 1, 2 or 3 in the other slot (the page full of bytes): zeroed whole by lsf_dev_init,
    // the key of this version still found. Versions 0 and 5: left as they are.
    for (uint8_t v = 0; v <= 5u; v++) {
        uint32_t other = (D.seq & 1u) ^ 1u;
        uint8_t *pg = store + LSF_HDR_OFF + other * LSF_PAGE;
        memset(pg, 0x5C, LSF_PAGE);
        put_le32(pg, HDR_MAGIC);
        pg[4] = v;
        calls = store_calls;
        lsf_dev_init(&D);
        assert_int_equal(D.key_status, LSF_KEY_KEYGEN);  // (a version 4 that fails its check is no header either)
        if (v >= 1u && v <= 3u) {
            assert_true(all_zero(pg, LSF_PAGE));
            assert_int_equal(store_calls, calls + 1u);
        } else {
            assert_false(all_zero(pg, LSF_PAGE));
            assert_int_equal(store_calls, calls);
        }
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_begin_checks_the_seed, setup),
        cmocka_unit_test_setup(test_no_prf_in_the_state, setup),
        cmocka_unit_test_setup(test_seed_check, setup),
        cmocka_unit_test_setup(test_header_and_init, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
