// Unit tests of the signing engine: key generation by leaves and sub-steps, the counter record of 0, a key whose
// counter record is lost (doc/DESIGN.md 6.1 item 5, 8.2, 12.2). A whole key generation is 568,025 permutations;
// these tests make one page of it by leaves, and the last unit (about 12,000) over 36 pages of leaves that are
// not one-time keys but sealed as the engine seals them: the last unit reads the leaves from the store, so it
// computes a subtree, a root and a key of its own, which is all these tests need.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "engine_fixture.h"

static uint8_t store_36[LSF_STORE_BYTES];  // the store after the 36 pages: the last unit's start

// D and the store as a key generation of SEED leaves them after its 36 pages of leaves (status KEYGEN, 36 pages),
// over an erased store, with the operation resumed: the next step runs the last unit.
static int setup_36(void **state) {
    lsf_key_t k;
    (void) state;
    memset(store, 0, sizeof(store));
    store_lose = false;
    memset(&D, 0, sizeof(D));
    lsf_keys(&k, SEED);
    memcpy(D.key.P, k.P, LSF_N);
    lsf_wipe(&k, sizeof(k));
    memcpy(D.key.seed, SEED, LSF_SEED_BYTES);
    for (uint32_t p = 0; p < LSF_LEAF_PAGES; p++) {
        for (uint32_t i = 0; i < LSF_NODES_PER_PG * LSF_N; i++) {
            D.u.page[i] = (uint8_t) (p * 7u + i);
        }
        page_seal_write(&D, p);
    }
    D.key_status = LSF_KEY_KEYGEN;
    D.kg_pages = LSF_LEAF_PAGES;
    hdr_write(&D);
    hdr_write(&D);  // both slots
    memset(&D.u, 0, sizeof(D.u));
    D.op = LSF_OP_KEYGEN;
    memcpy(store_36, store, sizeof(store));
    return 0;
}

// One step of the key generation in progress; *units is what it did (a write LSF_WRITE_COST).
static int kg_step(uint32_t budget, uint32_t *units) {
    uint32_t p0 = g_lsf_perms, c0 = store_calls;
    int      r = lsf_dev_keygen_step(&D, budget);
    *units = (g_lsf_perms - p0) + LSF_WRITE_COST * (store_calls - c0);
    return r;
}

static uint32_t kg_bound(uint32_t budget) {
    uint32_t b = (budget == 0 ? 1u : budget) + LSF_KG_OVER;
    return b > LSF_ATOM_KEYGEN ? b : LSF_ATOM_KEYGEN;
}

// ---- A page, leaf by leaf ----

static void test_page_by_leaves(void **state) {
    uint32_t units, calls;
    uint8_t  page[LSF_NODES_PER_PG * LSF_N];
    (void) state;
    memset(store, 0, sizeof(store));
    memset(&D, 0, sizeof(D));
    assert_int_equal(lsf_dev_keygen_begin(&D, SEED), LSF_MORE);
    // At budget 1: one leaf a step, 551 permutations; the 28th also seals and writes the page and the header (588).
    for (uint32_t s = 0; s < LSF_NODES_PER_PG; s++) {
        calls = store_calls;
        assert_int_equal(kg_step(1, &units), LSF_MORE);
        assert_int_equal(units, s + 1u < LSF_NODES_PER_PG ? LSF_PERMS_LEAF : LSF_ATOM_KEYGEN);
        assert_int_equal(store_calls - calls, s + 1u < LSF_NODES_PER_PG ? 0u : 2u);
        assert_int_equal(D.kg_pages, s + 1u < LSF_NODES_PER_PG ? 0u : 1u);
    }
    memcpy(page, store + page_off(0), sizeof(page));
    // Two leaves fit 1,150 (551 + 551), not three; an abort after them wipes the progress with the page buffer,
    // and the resumed page starts again at its first leaf: the same page.
    assert_int_equal(kg_step(1150, &units), LSF_MORE);
    assert_int_equal(units, 2u * LSF_PERMS_LEAF);
    assert_int_equal(D.kg_leaf, 2);
    lsf_dev_abort(&D);
    assert_int_equal(D.kg_leaf | D.kg_sub | D.kg_item | D.kg_flags, 0);
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_int_equal(lsf_dev_keygen_step(&D, 1), LSF_ERR_SEQUENCE);
    assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_MORE);
    assert_int_equal(D.kg_pages, 1);
    assert_int_equal(D.kg_leaf, 0);
    // Page 0 made again from a restart (the header says 0 pages): byte for byte the same.
    lsf_dev_init(&D);
    assert_int_equal(D.key_status, LSF_KEY_KEYGEN);
    assert_int_equal(D.kg_pages, 1);
    memset(store + page_off(0), 0, LSF_PAGE);
    D.kg_pages = 0;  // (as a header that says 0 pages)
    assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_MORE);
    assert_int_equal(kg_step(16000, &units), LSF_MORE);
    assert_int_equal(units, 15465u);  // a page whole at 16,000, and no leaf of the next
    assert_memory_equal(store + page_off(0), page, sizeof(page));
    lsf_dev_abort(&D);
}

// ---- The last unit, at several budgets ----

static void test_last_unit_budgets(void **state) {
    static uint8_t        first[LSF_STORE_BYTES];
    static const uint32_t BUDGETS[] = {16000, 0, 1, 31, 588, 1150, 5000};
    uint32_t              perms0 = 0;
    (void) state;
    for (size_t b = 0; b < sizeof(BUDGETS) / sizeof(BUDGETS[0]); b++) {
        uint32_t units, steps = 0, p0, c0;
        int      r;
        setup_36(NULL);
        p0 = g_lsf_perms;
        c0 = store_calls;
        do {
            r = kg_step(BUDGETS[b], &units);
            assert_true(units <= kg_bound(BUDGETS[b]));
            steps++;
        } while (r == LSF_MORE);
        assert_int_equal(r, LSF_OK);
        assert_int_equal(D.key_status, LSF_KEY_READY);
        assert_int_equal(D.op, LSF_OP_NONE);
        assert_int_equal(D.count, 0);
        assert_int_equal(D.count_n, 0xFFFFFFFFu);
        assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
        assert_int_equal(D.kg_leaf | D.kg_sub | D.kg_item | D.kg_flags, 0);
        // 136 writes (38 subtree pages, 32 ring pages, the record of 0, 64 tag pages, the READY header), and the
        // permutations of 8.2: 12,361 with the tags (without: 2,048 fewer).
        assert_int_equal(store_calls - c0, 136u);
        assert_int_equal(g_lsf_perms - p0, LSF_CM_TOP_TAGS ? 12361u : 12361u - 2u * LSF_KEPT);
        if (b == 0) {
            assert_int_equal(steps, 1);  // 16,000: one step, at most 15,457 units
            perms0 = g_lsf_perms - p0;
            memcpy(first, store, sizeof(store));
        } else {
            assert_int_equal(g_lsf_perms - p0, perms0);
            assert_memory_equal(store, first, sizeof(store));  // the same store, whatever the budget
        }
    }
    // The counter record of 0, and nothing else in the ring; the key loads with it.
    {
        uint32_t c = 7;
        assert_true(ring_read(&D, 0, &c));
        assert_int_equal(c, 0);
        assert_true(all_zero(store + LSF_RING_OFF + LSF_PAGE, (LSF_RING_SLOTS - 1u) * LSF_PAGE));
        lsf_dev_init(&D);
        assert_int_equal(D.key_status, LSF_KEY_READY);
        assert_int_equal(D.load_error, LSF_LOAD_OK);
        assert_int_equal(D.count, 0);
    }
}

// ---- A key whose counter record is lost ----

static void test_counter_lost(void **state) {
    static uint8_t ready[LSF_STORE_BYTES];
    uint32_t       units;
    int            r;
    (void) state;
    // The key made (from the 36 pages), then a tag of it: what its first signature under top leaf 3 writes.
    do {
        r = kg_step(16000, &units);
    } while (r == LSF_MORE);
    assert_int_equal(r, LSF_OK);
    memcpy(ready, store, sizeof(store));
    // The ring erased, no tag: LSF_LOAD_RING; P and the root loaded, no key; the seed still compared; no signature.
    memset(store + LSF_RING_OFF, 0, LSF_RING_SLOTS * LSF_PAGE);
    lsf_dev_init(&D);
    assert_int_equal(D.key_status, LSF_KEY_NONE);
    assert_int_equal(D.load_error, LSF_LOAD_RING);
    assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_OK);
    g_lsf_perms = 0;
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_STORE);
    assert_int_equal(g_lsf_perms, 0);
#if LSF_CM_TOP_TAGS
    {
        static const uint8_t mid[LSF_N] = {1, 2, 3};
        static uint8_t       at5[LSF_STORE_BYTES];
        uint32_t             c0;
        memcpy(store, ready, sizeof(store));
        lsf_dev_init(&D);
        assert_int_equal(D.key_status, LSF_KEY_READY);
        assert_true(tag_write(&D, 3, mid, 77));
        memcpy(ready, store, sizeof(store));
        // The ring erased, a tag of the key: LSF_LOAD_RING_SIGNED (the tags scanned: a check for each "tag").
        memset(store + LSF_RING_OFF, 0, LSF_RING_SLOTS * LSF_PAGE);
        lsf_dev_init(&D);
        assert_int_equal(D.key_status, LSF_KEY_NONE);
        assert_int_equal(D.load_error, LSF_LOAD_RING_SIGNED);
        assert_int_equal(lsf_dev_seed_check(&D, SEED), LSF_OK);
        assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_STORE);
        // Its last unit (the 36 pages, the ring erased, that tag): sub-step 5 refuses, nothing written from its start.
        memcpy(store, store_36, sizeof(store));
        memcpy(store + LSF_TAG_OFF, ready + LSF_TAG_OFF, LSF_STORE_BYTES - LSF_TAG_OFF);
        lsf_dev_init(&D);
        assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_MORE);
        do {
            r = kg_step(1, &units);
        } while (r == LSF_MORE && !(D.kg_pages == LSF_LEAF_PAGES && D.kg_sub == LSF_KG_SIGNED));
        assert_int_equal(r, LSF_MORE);
        memcpy(at5, store, sizeof(store));
        c0 = store_calls;
        assert_int_equal(kg_step(1, &units), LSF_ERR_STORE);
        assert_int_equal(store_calls, c0);
        assert_memory_equal(store, at5, sizeof(store));
        assert_int_equal(D.op, LSF_OP_NONE);
        assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
        // With its ring (a record above 0, as a released signature writes it): the key is made again, its ring and
        // tags kept, its counter back.
        memcpy(store + LSF_RING_OFF, ready + LSF_RING_OFF, LSF_RING_SLOTS * LSF_PAGE);
        ring_put(&D, 1);
        memcpy(at5, store, sizeof(store));
        lsf_dev_init(&D);
        assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_MORE);
        do {
            r = kg_step(600, &units);
        } while (r == LSF_MORE);
        assert_int_equal(r, LSF_OK);
        assert_int_equal(D.count, 1);
        assert_memory_equal(store + LSF_RING_OFF, at5 + LSF_RING_OFF, LSF_STORE_BYTES - LSF_RING_OFF);
    }
#endif
    // The ring and the tags erased: LSF_LOAD_RING (nothing shows that the key has signed); made again, a record of 0.
    memcpy(store, ready, sizeof(store));
    memset(store + LSF_RING_OFF, 0, LSF_STORE_BYTES - LSF_RING_OFF);
    lsf_dev_init(&D);
    assert_int_equal(D.load_error, LSF_LOAD_RING);
}

// ---- A disturbed progress number ----

static void test_disturbed_progress(void **state) {
    uint32_t units, c0;
    (void) state;
    // In each place, refused (FAULT) before any permutation, nothing written, the operation wiped.
    for (uint32_t i = 0; i < 6u; i++) {
        setup_36(NULL);
        switch (i) {
            case 0:  // a sub-step that does not exist
                D.kg_sub = LSF_KG_N;
                break;
            case 1:
                D.kg_sub = 0xFFFFFFFFu;
                break;
            case 2:  // a leaf of sub-step 1 beyond its 16
                D.kg_leaf = 16;
                break;
            case 3:  // a node below the first above the leaves, and one beyond the last
                D.kg_sub = LSF_KG_NODES;
                D.kg_item = LSF_KEPT - 1u;
                break;
            case 4:
                D.kg_sub = LSF_KG_NODES;
                D.kg_item = LSF_NODES;
                break;
            default:  // a ring slot beyond the ring
                D.kg_sub = LSF_KG_RING;
                D.kg_item = LSF_RING_SLOTS;
                break;
        }
        c0 = store_calls;
        assert_int_equal(kg_step(16000, &units), LSF_ERR_FAULT);
        assert_int_equal(units, 0);
        assert_int_equal(store_calls, c0);
        assert_int_equal(D.op, LSF_OP_NONE);
        assert_int_equal(D.kg_leaf | D.kg_sub | D.kg_item | D.kg_flags, 0);
    }
    // A leaf of a page beyond its 28.
    setup_36(NULL);
    D.kg_pages = 5;
    D.kg_leaf = LSF_NODES_PER_PG;
    assert_int_equal(kg_step(16000, &units), LSF_ERR_FAULT);
    assert_int_equal(units, 0);
}

// ---- The progress of a key generation (lsf_dev_keygen_progress), sub-step 5's decision, the headers' numbers ----

static void test_keygen_progress(void **state) {
    uint32_t units, last, now;
    int      r;
    (void) state;
    // After the 36 pages: the begin and 36 pages of the 571,160 units, 974; then never lower, step by step through the
    // last unit; 1,000 once the key is ready, never before.
    last = lsf_dev_keygen_progress(&D);
    assert_int_equal(last, (19u + 36u * 15465u) * 1000u / 571160u);
    do {
        r = kg_step(1, &units);
        now = lsf_dev_keygen_progress(&D);
        assert_true(now >= last);
        assert_true(r == LSF_OK ? now == 1000u : now < 1000u);
        last = now;
    } while (r == LSF_MORE);
    assert_int_equal(r, LSF_OK);
    // No key generation, no key: 0. Disturbed numbers: in range, below 1,000.
    D.key_status = LSF_KEY_NONE;
    assert_int_equal(lsf_dev_keygen_progress(&D), 0);
    D.key_status = LSF_KEY_KEYGEN;
    D.op = LSF_OP_KEYGEN;
    for (uint32_t i = 0; i < 32u; i++) {
        D.kg_pages = i % 2u ? 0xFFFFFFFFu : i;
        D.kg_leaf = D.kg_item = 0xFFFFFFFFu >> i;
        D.kg_sub = i % 3u ? 1u << i : 0xFFFFFFFFu;
        assert_true(lsf_dev_keygen_progress(&D) < 1000u);
    }
}

static void test_decision_of_sub_step_5(void **state) {
    uint32_t units, c0;
    (void) state;
    // Up to the start of sub-step 5 of the last unit; then sub-step 6, 7 or 8 reached without the decision that the
    // key has not signed: refused before any write.
    for (uint32_t sub = LSF_KG_RING; sub <= LSF_KG_TAGS; sub++) {
        setup_36(NULL);
        while (D.kg_sub != LSF_KG_SIGNED) {
            assert_int_equal(kg_step(1, &units), LSF_MORE);
        }
        D.kg_sub = sub;
        c0 = store_calls;
        assert_int_equal(kg_step(16000, &units), LSF_ERR_FAULT);
        assert_int_equal(store_calls, c0);
        assert_int_equal(D.kg_check, 0);  // wiped with the operation
    }
    // A scan that read all its items, of a key that has not signed: the decision word, and the sub-steps go on.
    setup_36(NULL);
    while (D.kg_sub != LSF_KG_RING) {
        assert_int_equal(kg_step(1, &units), LSF_MORE);
    }
    assert_int_equal(D.kg_check, LSF_KG_CLEAR);
    // The header's sequence numbers, compared modulo 2^32.
    assert_true(seq_newer(5u, 4u) && !seq_newer(4u, 5u) && !seq_newer(7u, 7u));
    assert_true(seq_newer(0u, 0xFFFFFFFFu) && !seq_newer(0xFFFFFFFFu, 0u) && seq_newer(1u, 0xFFFFFFFEu));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_keygen_progress, setup_36),
        cmocka_unit_test_setup(test_decision_of_sub_step_5, setup_36),
        cmocka_unit_test_setup(test_page_by_leaves, setup),
        cmocka_unit_test_setup(test_last_unit_budgets, setup_36),
        cmocka_unit_test_setup(test_counter_lost, setup_36),
        cmocka_unit_test_setup(test_disturbed_progress, setup_36),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
