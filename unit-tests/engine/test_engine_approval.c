// Unit tests of the signing engine's approval (doc/DESIGN.md 6.2, 6.4, 6.6, 12.2): the two encodings of the
// check bits and the helpers of the release gate; LSF_WAIT and what is held back; lsf_dev_sign_approve with its
// token and its message; R_OPEN, the randomizer walk run again; the tests of the approval word at the heads of
// the sub-steps that follow; lsf_dev_abort and lsf_dev_wipe; the bit of the counter's read-back and the reading
// of the signature.
//
// The engine is included as source (engine_fixture.h, with the store and the key of these tests). That key has
// no kept subtree, so nothing here runs the top one-time key or the verification to their end: the whole
// signature, its release gate and its writes are tested natively by tests/signer (slices.py, faults.py and
// their mutants).

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "engine_fixture.h"

// ---- Helpers ----

// The signature of M at LSF_WAIT: computed once (133,000 permutations), then copied.
static lsf_dev_t AT_WAIT;
static bool      have_wait;
static uint32_t  wait_perms, wait_store_calls;

static void to_wait(void) {
    if (!have_wait) {
        uint32_t perms, calls = store_calls;
        int      r;
        assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
        do {
            r = step(3000, &perms);
        } while (r == LSF_MORE);
        assert_int_equal(r, LSF_WAIT);
        AT_WAIT = D;
        wait_perms = g_lsf_perms;
        wait_store_calls = store_calls - calls;
        have_wait = true;
    }
    D = AT_WAIT;
    g_lsf_perms = wait_perms;
}

static void approve(void) {
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_OK);
}

// The operation is gone and nothing of it is left: the buffer, the union, the approval word, the seed, SK.prf.
static void assert_wiped(void) {
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_true(all_zero(&D.u, sizeof(D.u)));
    assert_true(all_zero(D.sig, sizeof(D.sig)));
    assert_int_equal(D.approved, 0);
    assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    assert_null(lsf_dev_signature(&D));
}

// What lsf_dev_init loaded is as in `before`: P, the root and the rest (the seed is the operation's).
static void assert_key_kept(const lsf_dev_t *before) {
    assert_memory_equal(D.key.P, before->key.P, sizeof(D.key.P));
    assert_memory_equal(D.key.root, before->key.root, sizeof(D.key.root));
    assert_memory_equal(D.sur, before->sur, sizeof(D.sur));
    assert_int_equal(D.key_status, before->key_status);
    assert_int_equal(D.load_error, before->load_error);
    assert_int_equal(D.seq, before->seq);
    assert_int_equal(D.kg_pages, before->kg_pages);
    assert_int_equal(D.count, before->count);
}

// The step after a disturbance of the state in D: refused with `expect`, at no permutation, everything wiped.
static void expect_refused(int expect) {
    uint32_t  perms, calls = store_calls;
    lsf_dev_t before = D;
    assert_int_equal(step(1000, &perms), expect);
    assert_int_equal(perms, 0);
    assert_int_equal(store_calls, calls);
    assert_wiped();
    assert_key_kept(&before);
}

// ---- The check bits, in two encodings ----

static void test_check_bits_two_encodings(void **state) {
    (void) state;
    memset(&D, 0, sizeof(D));
    // A wiped state is not a set of check bits: both words zero do not agree.
    assert_false(checks_have(&D, 0));
    D.u.s.checks_n = 0xFFFFFFFFu;  // as the begin leaves them: no check has passed
    assert_true(checks_have(&D, 0));
    assert_false(checks_have(&D, LSF_CK_FORS));
    checks_set(&D, LSF_CK_FORS);
    assert_int_equal(D.u.s.checks, LSF_CK_FORS);
    assert_true(D.u.s.checks_n == ~LSF_CK_FORS);
    assert_true(checks_have(&D, LSF_CK_FORS));
    assert_true(checks_have(&D, 0));
    assert_false(checks_have(&D, LSF_CK_FORS | LSF_CK_BOTTOM));
    checks_set(&D, LSF_CK_FORS);  // twice is once
    assert_true(D.u.s.checks == LSF_CK_FORS && D.u.s.checks_n == ~LSF_CK_FORS);
    checks_set(&D, LSF_CK_COUNTER0 << 2 | LSF_CK_COUNTED);
    assert_true(checks_have(&D, LSF_CK_FORS | LSF_CK_COUNTER0 << 2 | LSF_CK_COUNTED));
    assert_false(checks_have(&D, LSF_CK_APPROVED));
    // One bit of either word disturbed: they no longer agree, and no test of any bit passes, not even of none.
    for (uint32_t bit = 0; bit < 32; bit++) {
        D.u.s.checks ^= 1u << bit;
        assert_false(checks_have(&D, 0));
        assert_false(checks_have(&D, LSF_CK_FORS));
        D.u.s.checks ^= 1u << bit;
        D.u.s.checks_n ^= 1u << bit;
        assert_false(checks_have(&D, 0));
        assert_false(checks_have(&D, 1u << bit));
        D.u.s.checks_n ^= 1u << bit;
        assert_true(checks_have(&D, LSF_CK_FORS));
    }
    // Every bit, one at a time.
    D.u.s.checks = 0;
    D.u.s.checks_n = 0xFFFFFFFFu;
    for (uint32_t bit = 0; bit < 32; bit++) {
        assert_false(checks_have(&D, 1u << bit));
        checks_set(&D, 1u << bit);
        assert_true(checks_have(&D, 1u << bit));
        assert_true((D.u.s.checks ^ D.u.s.checks_n) == 0xFFFFFFFFu);
    }
    assert_true(D.u.s.checks == 0xFFFFFFFFu && D.u.s.checks_n == 0);
}

static void test_the_constants(void **state) {
    (void) state;
    // The token and the word the engine keeps are two values of mixed bits; a rejection's word (every bit of
    // the token inverted) is neither.
    assert_true(LSF_APPROVE_TOKEN == 0x3CA5C35Au && LSF_APPROVED == 0x5AC3963Cu);
    assert_true(LSF_APPROVE_TOKEN != LSF_APPROVED && ~LSF_APPROVE_TOKEN != LSF_APPROVED);
    assert_int_equal(__builtin_popcount(LSF_APPROVE_TOKEN), 16);
    assert_int_equal(__builtin_popcount(LSF_APPROVED), 16);
    assert_true(__builtin_popcount(LSF_APPROVE_TOKEN ^ LSF_APPROVED) >= 8);
    assert_true((LSF_CK_APPROVED | LSF_CK_WALK | LSF_CK_COUNTED) == 0x380u);
    assert_true(((LSF_CK_FORS | LSF_CK_BOTTOM | LSF_CK_MIDDLE | LSF_CK_COUNTER0 * 7u | LSF_CK_TOP_LEAF) & 0x380u) == 0);
    assert_int_equal(LSF_WAIT, 2);
    assert_int_equal(LSF_CM_FLAGS & 0x20u, LSF_CM_WALK_RECHECK ? 0x20u : 0u);
}

// ---- The begin, the landing, LSF_WAIT ----

static void test_begin_and_landing_hold_r_back(void **state) {
    uint8_t  R0[LSF_N];
    uint32_t perms;
    (void) state;
    D.approved = LSF_APPROVED;  // what an earlier operation left
    memset(D.sig, 0x5A, sizeof(D.sig));
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    assert_int_equal(D.approved, 0);  // nothing is approved
    assert_true(all_zero(D.sig, sizeof(D.sig)));
    assert_true(D.u.s.checks == 0 && D.u.s.checks_n == 0xFFFFFFFFu);
    assert_int_equal(D.u.s.walk2_on, 0);
    {
        lsf_key_t k;
        secret_key(&k);
        lsf_rand_init(&k, M, R0);
    }
    assert_memory_equal(D.u.s.R, R0, LSF_N);              // the walk's randomizer, while it walks
    assert_memory_equal(D.key.seed, SEED, sizeof(SEED));  // the seed, for the operation
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));  // SK.prf: not in the state
    while (D.u.s.phase == LSF_PH_GRIND) {
        assert_false(all_zero(D.u.s.R, LSF_N));
        assert_int_equal(step(1, &perms), LSF_MORE);
    }
    // The landing: the randomizer is wiped and is not in the buffer; the count of misses and the indices stay.
    assert_true(all_zero(D.u.s.R, LSF_N));
    assert_true(all_zero(D.sig, sizeof(D.sig)));
    assert_int_equal(D.u.s.attempts, M_MISSES);
    assert_true(lsf_index_kept(D.u.s.idx));
}

static void test_wait(void **state) {
    uint32_t  perms, calls;
    lsf_dev_t before;
    (void) state;
    to_wait();
    assert_int_equal(wait_store_calls, 0);  // nothing was written before the approval
    assert_int_equal(D.op, LSF_OP_SIGN);
    assert_int_equal(D.u.s.phase, LSF_PH_R_OPEN);
    assert_int_equal(D.approved, 0);
    assert_null(lsf_dev_signature(&D));
    // What is held back is not there: the randomizer, and the top layer after its counter.
    assert_true(all_zero(D.sig, LSF_N));
    assert_true(all_zero(D.u.s.R, LSF_N));
    assert_true(all_zero(D.sig + LSF_OFF_LAYER2 + 4u, LSF_SIG_BYTES - LSF_OFF_LAYER2 - 4u));
    assert_false(all_zero(D.sig + LSF_OFF_FORS, LSF_FORS_BYTES));
    assert_false(all_zero(D.sig + LSF_OFF_LAYER0, LSF_LAYER_BYTES(LSF_H0)));
    assert_false(all_zero(D.sig + LSF_OFF_LAYER1, LSF_LAYER_BYTES(LSF_H1)));
    // The checks of what ran before approval, and none of what runs after it.
    assert_true(checks_have(&D, CHECKS_PRE | CHECK_MIDDLE));
    assert_int_equal(D.u.s.checks & (LSF_CK_APPROVED | LSF_CK_WALK | LSF_CK_COUNTED | LSF_CK_TOP_LEAF), 0);
    // Calling again is a no-op: LSF_WAIT, no permutation, no write, the state as it was.
    before = D;
    calls = store_calls;
    for (uint32_t budget = 0; budget < 2000; budget += 333) {
        assert_int_equal(step(budget, &perms), LSF_WAIT);
        assert_int_equal(perms, 0);
    }
    assert_int_equal(step(0xFFFFFFFFu, &perms), LSF_WAIT);
    assert_int_equal(perms, 0);
    assert_int_equal(store_calls, calls);
    assert_memory_equal(&D, &before, sizeof(D));
}

// ---- lsf_dev_sign_approve ----

static void test_approve(void **state) {
    lsf_dev_t before;
    uint8_t   other[LSF_MSG_BYTES];
    uint32_t  calls, perms = 0;
    (void) state;
    // No signature in progress: LSF_ERR_SEQUENCE, nothing changed.
    before = D;
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_ERR_SEQUENCE);
    assert_memory_equal(&D, &before, sizeof(D));
    D.op = LSF_OP_SIG_READY;
    before = D;
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_ERR_SEQUENCE);
    assert_memory_equal(&D, &before, sizeof(D));
    D.op = LSF_OP_KEYGEN;
    before = D;
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_ERR_SEQUENCE);
    assert_memory_equal(&D, &before, sizeof(D));

    // The token and the message: accepted. RAM only: no permutation, no write; the approval word, the approval
    // bit in both encodings, and nothing else of the state.
    to_wait();
    before = D;
    calls = store_calls;
    perms = g_lsf_perms;
    approve();
    assert_true(D.approved == LSF_APPROVED);
    assert_true(checks_have(&D, LSF_CK_APPROVED));
    assert_int_equal(D.u.s.checks, before.u.s.checks | LSF_CK_APPROVED);
    assert_int_equal(g_lsf_perms, perms);
    assert_int_equal(store_calls, calls);
    before.approved = D.approved;
    before.u.s.checks = D.u.s.checks;
    before.u.s.checks_n = D.u.s.checks_n;
    assert_memory_equal(&D, &before, sizeof(D));
    approve();  // again: the same
    assert_memory_equal(&D, &before, sizeof(D));
    assert_null(lsf_dev_signature(&D));  // approved is not released

    // Another token: LSF_ERR_FAULT, and the operation is wiped as by lsf_dev_abort.
    {
        static const uint32_t tokens[] = {~LSF_APPROVE_TOKEN, 0u, 1u, 0xFFFFFFFFu, LSF_APPROVED, LSF_CK_APPROVED};
        for (uint32_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
            to_wait();
            before = D;
            assert_int_equal(lsf_dev_sign_approve(&D, tokens[i], M), LSF_ERR_FAULT);
            assert_wiped();
            assert_key_kept(&before);
        }
        for (uint32_t bit = 0; bit < 32; bit++) {
            to_wait();
            assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN ^ (1u << bit), M), LSF_ERR_FAULT);
            assert_wiped();
        }
    }
    // Another message, in any one bit: the same.
    for (uint32_t bit = 0; bit < 8u * LSF_MSG_BYTES; bit++) {
        to_wait();
        memcpy(other, M, sizeof(other));
        other[bit / 8u] ^= (uint8_t) (1u << (bit % 8u));
        assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, other), LSF_ERR_FAULT);
        assert_wiped();
    }
    assert_int_equal(store_calls, calls);
    // Before the first step, and in the middle of a FORS tree: valid at any time of the operation.
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    approve();
    assert_true(D.approved == LSF_APPROVED && checks_have(&D, LSF_CK_APPROVED));
    to_fors();
    assert_int_equal(step(300, &perms), LSF_MORE);
    approve();
    assert_int_equal(D.u.s.fors_on, 1);
    assert_int_equal(step(300, &perms), LSF_MORE);  // and the tree goes on
    assert_true(perms >= 300);
    // A new begin takes the approval back.
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    assert_int_equal(D.approved, 0);
    assert_false(checks_have(&D, LSF_CK_APPROVED));
}

// ---- R_OPEN ----

#if LSF_CM_WALK_RECHECK
static void test_r_open_walks_again(void **state) {
    uint8_t  R0[LSF_N], R[LSF_N], buf[LSF_SIG_BYTES];
    uint32_t perms, calls, before, idx = 0;
    uint16_t leaves[LSF_K];
#if LSF_STATS
    uint32_t walk_column;
#endif
    lsf_digest_t dg;
    (void) state;
    to_wait();
    {
        lsf_key_t k;
        secret_key(&k);
        lsf_rand_init(&k, M, R0);
    }
    memcpy(R, R0, LSF_N);
    lsf_rand_add(R, M_MISSES);  // where the walk lands
    memcpy(buf, D.sig, sizeof(buf));
    // R_OPEN does not read SK.prf from the state (which holds none: zero): it derives it again from the seed.
    assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
    memset(D.key.prf, 0xEE, sizeof(D.key.prf));
    approve();
    calls = store_calls;
    before = g_lsf_perms;
#if LSF_STATS
    walk_column = D.perms_phase[LSF_PH_GRIND];
#endif
    // The first sub-step: the key derivation and the base, 2 permutations, whatever the budget allows after.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 2);
    assert_int_equal(D.u.s.walk2_on, 1);
    assert_int_equal(D.u.s.attempts2, 0);
    assert_memory_equal(D.u.s.R, R0, LSF_N);
    assert_true(all_zero(D.sig, LSF_N));  // not yet in the buffer
    // Runs of digests stop at their limit.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 1);
    assert_int_equal(step(0, &perms), LSF_MORE);
    assert_int_equal(perms, 1);
    assert_int_equal(step(9, &perms), LSF_MORE);
    assert_int_equal(perms, 9);
    assert_int_equal(D.u.s.attempts2, 11);
    assert_int_equal(D.u.s.phase, LSF_PH_R_OPEN);
    assert_int_equal(D.u.s.checks & LSF_CK_WALK, 0);
    // The misses that are left, and not the landing.
    assert_int_equal(step(M_MISSES - 11u, &perms), LSF_MORE);
    assert_int_equal(perms, M_MISSES - 11u);
    assert_int_equal(D.u.s.attempts2, M_MISSES);
    assert_int_equal(D.u.s.phase, LSF_PH_R_OPEN);
    assert_true(all_zero(D.sig, LSF_N));
    // The landing: one digest (no tag is read again). R enters the buffer, its working copy is wiped, the
    // check bit is set; nothing else of the buffer changes.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 1);
    assert_int_equal(D.u.s.phase, LSF_PH_TOP);
    assert_int_equal(D.u.s.walk2_on, 0);
    assert_true(checks_have(&D, LSF_CK_WALK | LSF_CK_APPROVED));
    assert_memory_equal(D.sig, R, LSF_N);
    assert_true(all_zero(D.u.s.R, LSF_N));
    assert_memory_equal(D.sig + LSF_N, buf + LSF_N, LSF_SIG_BYTES - LSF_N);
    assert_int_equal(g_lsf_perms - before, 2u + M_MISSES + 1u);
    assert_int_equal(store_calls, calls);
#if LSF_STATS
    assert_int_equal(D.perms_phase[LSF_PH_GRIND] - walk_column, 2u + M_MISSES + 1u);  // counted in the walk's column
    assert_int_equal(D.perms_total - AT_WAIT.perms_total, 2u + M_MISSES + 1u);
#endif
    // It is the randomizer of the signature's indices.
    lsf_digest_init(&dg, D.key.P, D.key.root, M);
    lsf_digest(&dg, D.sig, &idx, leaves);
    assert_int_equal(idx, D.u.s.idx);
    assert_memory_equal(leaves, D.u.s.leaves, sizeof(leaves));

    // In one step of a budget that ends with the landing: the same bytes, the same permutations.
    to_wait();
    approve();
    before = g_lsf_perms;
    assert_int_equal(step(2u + M_MISSES + 1u, &perms), LSF_MORE);
    assert_int_equal(perms, 2u + M_MISSES + 1u);
    assert_int_equal(D.u.s.phase, LSF_PH_TOP);
    assert_memory_equal(D.sig, R, LSF_N);
}

// A second walk that does not land where the first did, and a state that R_OPEN must not go on with.
static void test_r_open_refuses(void **state) {
    uint32_t  perms;
    lsf_dev_t t;
    (void) state;
    // The count of misses one more: the second walk lands one digest too early.
    to_wait();
    approve();
    D.u.s.attempts++;
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 2u + M_MISSES + 1u);
    assert_wiped();
    // One less: no landing where the first walk is said to have landed. Not one digest more is made.
    to_wait();
    approve();
    D.u.s.attempts--;
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 2u + M_MISSES);
    assert_wiped();
    // The index, or any of the 16 FORS indices, is not the one of the landing: refused at the landing, in a
    // step whose budget ends there (a larger one would go on to the top key, which this key does not have).
    to_wait();
    approve();
    D.u.s.idx ^= 1u;
    assert_int_equal(step(2u + M_MISSES + 1u, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 2u + M_MISSES + 1u);
    assert_wiped();
    to_wait();
    approve();
    D.u.s.idx ^= 1u << 27;
    assert_int_equal(step(2u + M_MISSES + 1u, &perms), LSF_ERR_FAULT);
    assert_wiped();
    for (uint32_t c = 0; c < LSF_K; c++) {
        to_wait();
        approve();
        D.u.s.leaves[c] ^= (uint16_t) (1u << (c % LSF_A));
        assert_int_equal(step(2u + M_MISSES + 1u, &perms), LSF_ERR_FAULT);
        assert_int_equal(perms, 2u + M_MISSES + 1u);
        assert_wiped();
    }
    // The undisturbed state lands in that step.
    to_wait();
    approve();
    assert_int_equal(step(2u + M_MISSES + 1u, &perms), LSF_MORE);
    assert_int_equal(D.u.s.phase, LSF_PH_TOP);
    // The seed disturbed: the P of the derivation is not the key's. Refused after the 2 permutations.
    to_wait();
    approve();
    D.key.seed[5] ^= 0x10u;
    t = D;
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 2);
    assert_wiped();
    assert_key_kept(&t);
    // The base of the second walk disturbed after it was derived, and the count of its misses.
    to_wait();
    approve();
    assert_int_equal(step(1, &perms), LSF_MORE);
    D.u.s.R[LSF_N - 1u] ^= 1u;
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_true(perms <= M_MISSES + 1u);
    assert_wiped();
    to_wait();
    approve();
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(step(5, &perms), LSF_MORE);
    D.u.s.attempts2 += 2u;
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_true(perms <= M_MISSES + 1u);
    assert_wiped();
    to_wait();
    approve();
    assert_int_equal(step(1, &perms), LSF_MORE);
    D.u.s.attempts2 = D.u.s.attempts + 1u;  // above the first walk's count: one digest at most, then refused
    assert_int_equal(step(100000, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 1);
    assert_wiped();

    // The approval word lost while the second walk goes on, and the flag of the second walk set without an
    // approval: refused, not LSF_WAIT.
    to_wait();
    approve();
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(step(3, &perms), LSF_MORE);
    D.approved ^= 0x40000u;
    expect_refused(LSF_ERR_FAULT);
    to_wait();
    D.u.s.walk2_on = 1;
    expect_refused(LSF_ERR_FAULT);
}
#endif  // LSF_CM_WALK_RECHECK

// What R_OPEN asks of the state before anything is derived: the checks of what ran before approval, in bits
// that agree with their complement.
static void test_r_open_asks_for_the_checks(void **state) {
    static const uint32_t pre[] = {LSF_CK_FORS,     LSF_CK_BOTTOM,        LSF_CK_MIDDLE,
                                   LSF_CK_COUNTER0, LSF_CK_COUNTER0 << 1, LSF_CK_COUNTER0 << 2};
    uint32_t              perms;
    (void) state;
    for (uint32_t i = 0; i < sizeof(pre) / sizeof(pre[0]); i++) {
        if (((CHECKS_PRE | CHECK_MIDDLE) & pre[i]) == 0) {
            continue;  // a build without that countermeasure
        }
        // The bit missing in both encodings (a second computation that was not made), in one, in the other.
        to_wait();
        approve();
        D.u.s.checks &= ~pre[i];
        D.u.s.checks_n |= pre[i];
        expect_refused(LSF_ERR_FAULT);
        to_wait();
        approve();
        D.u.s.checks &= ~pre[i];
        expect_refused(LSF_ERR_FAULT);
        to_wait();
        approve();
        D.u.s.checks_n |= pre[i];
        expect_refused(LSF_ERR_FAULT);
    }
    // A bit that nothing has set yet, set in one encoding.
    to_wait();
    approve();
    D.u.s.checks |= LSF_CK_COUNTED;
    expect_refused(LSF_ERR_FAULT);
    to_wait();
    approve();
    D.u.s.checks_n ^= 0x80000000u;
    expect_refused(LSF_ERR_FAULT);
    // The layer is not the top one.
    to_wait();
    approve();
    D.u.s.layer = 1;
    expect_refused(LSF_ERR_FAULT);
    // Without the approval none of this is looked at: LSF_WAIT, whatever the bits.
    to_wait();
    D.u.s.checks = 0;
    assert_int_equal(step(1000, &perms), LSF_WAIT);
    assert_int_equal(perms, 0);
    // An approval word that is not the constant is no approval: one bit off, the token itself. Without the
    // approval bit (nothing was approved): LSF_WAIT.
    to_wait();
    for (uint32_t bit = 0; bit < 32; bit++) {
        D.approved = LSF_APPROVED ^ (1u << bit);
        assert_int_equal(step(1000, &perms), LSF_WAIT);
        assert_int_equal(perms, 0);
    }
    D.approved = LSF_APPROVE_TOKEN;
    assert_int_equal(step(1000, &perms), LSF_WAIT);
    D.approved = 1;
    assert_int_equal(step(1000, &perms), LSF_WAIT);
    D.approved = 0xFFFFFFFFu;
    assert_int_equal(step(1000, &perms), LSF_WAIT);
    assert_int_equal(D.u.s.phase, LSF_PH_R_OPEN);
    assert_true(all_zero(D.sig, LSF_N));
    // The same words once the approval was given (its bit is set): the word was lost, refused before any
    // permutation. And the bit alone, in either encoding, without the word: refused too.
    for (uint32_t bit = 0; bit < 35; bit++) {
        to_wait();
        approve();
        D.approved = bit < 32    ? LSF_APPROVED ^ (1u << bit)
                     : bit == 32 ? LSF_APPROVE_TOKEN
                     : bit == 33 ? 0u
                                 : 0xFFFFFFFFu;
        expect_refused(LSF_ERR_FAULT);
    }
    to_wait();
    D.u.s.checks |= LSF_CK_APPROVED;
    expect_refused(LSF_ERR_FAULT);
    to_wait();
    D.u.s.checks_n &= ~LSF_CK_APPROVED;
    expect_refused(LSF_ERR_FAULT);
}

// ---- TOP and VERIFY: the approval word at their heads ----

static void test_top_and_verify_need_the_approval(void **state) {
    (void) state;
    // The state of a signature that R_OPEN has left, with an approval word that is no longer the constant.
    for (uint32_t phase = LSF_PH_TOP; phase <= LSF_PH_VERIFY; phase++) {
        for (uint32_t bit = 0; bit < 33; bit++) {
            to_wait();
            approve();
            checks_set(&D, LSF_CK_WALK | (phase == LSF_PH_VERIFY ? LSF_CK_TOP_LEAF : 0u));
            D.u.s.phase = phase;
            D.approved = bit < 32 ? LSF_APPROVED ^ (1u << bit) : 0u;
            expect_refused(LSF_ERR_FAULT);  // before any permutation
        }
    }
}

// ---- lsf_dev_abort, lsf_dev_wipe ----

static void test_abort(void **state) {
    lsf_dev_t before;
    uint32_t  perms, calls;
    (void) state;
    // Nothing runs: nothing changes.
    before = D;
    calls = store_calls;
    lsf_dev_abort(&D);
    assert_memory_equal(&D, &before, sizeof(D));
    // In the walk.
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    assert_int_equal(step(5, &perms), LSF_MORE);
    assert_false(all_zero(D.u.s.R, LSF_N));
    lsf_dev_abort(&D);
    assert_wiped();
    assert_key_kept(&before);
    // In the middle of a FORS tree: the carried SHAKE256 state with the rest.
    to_fors();
    assert_int_equal(step(700, &perms), LSF_MORE);
    assert_int_equal(D.u.s.fors_on, 1);
    assert_false(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    lsf_dev_abort(&D);
    assert_wiped();
    assert_true(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_key_kept(&before);
    assert_int_equal(step(700, &perms), LSF_ERR_SEQUENCE);  // no signature in progress
    assert_int_equal(perms, 0);
    // At LSF_WAIT, not approved and approved.
    to_wait();
    lsf_dev_abort(&D);
    assert_wiped();
    assert_key_kept(&before);
    to_wait();
    approve();
    lsf_dev_abort(&D);
    assert_wiped();
    assert_int_equal(lsf_dev_sign_approve(&D, LSF_APPROVE_TOKEN, M), LSF_ERR_SEQUENCE);
#if LSF_CM_WALK_RECHECK
    // In the walk run again: its randomizer with the rest.
    to_wait();
    approve();
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(step(4, &perms), LSF_MORE);
    assert_false(all_zero(D.u.s.R, LSF_N));
    lsf_dev_abort(&D);
    assert_wiped();
    assert_key_kept(&before);
#endif
    // A released signature (its state made by hand): the buffer, the approval word and the check bits go.
    to_wait();
    approve();
    checks_set(&D, LSF_CK_COUNTED);
    D.op = LSF_OP_SIG_READY;
    assert_non_null(lsf_dev_signature(&D));
    lsf_dev_abort(&D);
    assert_wiped();
    // A key generation in progress (made by hand): its page buffer goes, what the store's header says stays,
    // and no step runs until the store is read again.
    D = before;
    D.key_status = LSF_KEY_KEYGEN;
    D.kg_pages = 7;
    D.op = LSF_OP_KEYGEN;
    memset(D.u.page, 0xA5, sizeof(D.u.page));
    lsf_dev_abort(&D);
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_true(all_zero(&D.u, sizeof(D.u)));
    assert_int_equal(D.key_status, LSF_KEY_KEYGEN);
    assert_int_equal(D.kg_pages, 7);
    assert_memory_equal(&D.key, &before.key, sizeof(D.key));
    assert_int_equal(lsf_dev_keygen_step(&D, 1), LSF_ERR_SEQUENCE);
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_NO_KEY);
    // It resumes with the seed (lsf_dev_keygen_resume): not with another, and not twice.
    {
        uint8_t other[LSF_SEED_BYTES];
        memcpy(other, SEED, sizeof(other));
        other[31] ^= 0x01u;
        assert_int_equal(lsf_dev_keygen_resume(&D, other), LSF_ERR_SEED);
        assert_int_equal(D.op, LSF_OP_NONE);
        assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
        assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_MORE);
        assert_int_equal(D.op, LSF_OP_KEYGEN);
        assert_memory_equal(D.key.seed, SEED, sizeof(SEED));
        assert_true(all_zero(D.key.prf, sizeof(D.key.prf)));
        assert_int_equal(lsf_dev_keygen_resume(&D, SEED), LSF_ERR_SEQUENCE);
        lsf_dev_abort(&D);
        assert_true(all_zero(D.key.seed, sizeof(D.key.seed)));
        assert_int_equal(D.kg_pages, 7);
    }
    // Never a write.
    assert_int_equal(store_calls, calls);
}

static void test_wipe(void **state) {
    uint32_t perms, calls = store_calls;
    (void) state;
    to_fors();
    assert_int_equal(step(700, &perms), LSF_MORE);
    lsf_dev_wipe(&D);
    assert_true(all_zero(&D, sizeof(D)));  // the key with the rest
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_ERR_NO_KEY);
    assert_int_equal(step(1, &perms), LSF_ERR_SEQUENCE);
    assert_null(lsf_dev_signature(&D));
    to_wait();
    approve();
    lsf_dev_wipe(&D);
    assert_true(all_zero(&D, sizeof(D)));
    lsf_dev_wipe(&D);  // and when there is nothing
    assert_true(all_zero(&D, sizeof(D)));
    assert_int_equal(store_calls, calls);
}

// ---- The counted release and the reading of the signature ----

static void test_counter_read_back_sets_its_bit(void **state) {
    uint32_t count = 0, calls;
    (void) state;
    to_wait();
    calls = store_calls;
    assert_false(checks_have(&D, LSF_CK_COUNTED));
    // A write that is lost: the read-back does not agree, and the bit stays clear.
    store_lose = true;
    assert_false(ring_write(&D, 1));
    assert_int_equal(store_calls, calls + 1u);
    assert_false(checks_have(&D, LSF_CK_COUNTED));
    assert_true(checks_have(&D, 0));
    // The record of another count in the slot: the same.
    store_lose = false;
    ring_put(&D, 33);  // the slot of count 1
    store_lose = true;
    assert_false(ring_write(&D, 1));
    assert_false(checks_have(&D, LSF_CK_COUNTED));
    // Written and read back: the bit, in both encodings.
    store_lose = false;
    assert_true(ring_write(&D, 1));
    assert_true(checks_have(&D, LSF_CK_COUNTED));
    assert_true(ring_read(&D, 1, &count));
    assert_int_equal(count, 1);
    // ring_put by itself (what key generation will use for its record) touches no check bit.
    to_wait();
    ring_put(&D, 2);
    assert_memory_equal(&D, &AT_WAIT, sizeof(D));
    assert_true(ring_read(&D, 2, &count) && count == 2);
}

static void test_signature_is_read_only_when_released(void **state) {
    (void) state;
    // The state of a released signature, made by hand.
    to_wait();
    approve();
    checks_set(&D, LSF_CK_WALK | LSF_CK_TOP_LEAF | LSF_CK_COUNTED);
    D.op = LSF_OP_SIG_READY;
    assert_ptr_equal(lsf_dev_signature(&D), D.sig);
    // Any other state of the operation.
    for (uint32_t op = 0; op < 8; op++) {
        D.op = (uint8_t) op;
        assert_true((lsf_dev_signature(&D) != NULL) == (op == LSF_OP_SIG_READY));
    }
    D.op = LSF_OP_SIG_READY;
    // The approval word, one bit off; zero; the token.
    for (uint32_t bit = 0; bit < 32; bit++) {
        D.approved = LSF_APPROVED ^ (1u << bit);
        assert_null(lsf_dev_signature(&D));
    }
    D.approved = 0;
    assert_null(lsf_dev_signature(&D));
    D.approved = LSF_APPROVE_TOKEN;
    assert_null(lsf_dev_signature(&D));
    D.approved = LSF_APPROVED;
    assert_non_null(lsf_dev_signature(&D));
    // The check bits: one bit of either word flipped (they disagree), the approval bit or the bit of the
    // counter's read-back missing in both.
    for (uint32_t bit = 0; bit < 32; bit++) {
        D.u.s.checks ^= 1u << bit;
        assert_null(lsf_dev_signature(&D));
        D.u.s.checks ^= 1u << bit;
        D.u.s.checks_n ^= 1u << bit;
        assert_null(lsf_dev_signature(&D));
        D.u.s.checks_n ^= 1u << bit;
    }
    assert_non_null(lsf_dev_signature(&D));
    D.u.s.checks ^= LSF_CK_COUNTED;
    D.u.s.checks_n ^= LSF_CK_COUNTED;
    assert_null(lsf_dev_signature(&D));
    D.u.s.checks ^= LSF_CK_COUNTED | LSF_CK_APPROVED;
    D.u.s.checks_n ^= LSF_CK_COUNTED | LSF_CK_APPROVED;
    assert_null(lsf_dev_signature(&D));
    D.u.s.checks ^= LSF_CK_APPROVED;
    D.u.s.checks_n ^= LSF_CK_APPROVED;
    assert_non_null(lsf_dev_signature(&D));
    // At LSF_WAIT, approved or not, in any phase: nothing to read.
    to_wait();
    assert_null(lsf_dev_signature(&D));
    approve();
    assert_null(lsf_dev_signature(&D));
}

// ---- The progress of a signature (lsf_dev_sign_progress) ----

static void test_sign_progress(void **state) {
    uint32_t perms, last, now;
    int      r;
    (void) state;
    // No signature: 0. From the begin to LSF_WAIT, step by step: never lower, below 1,000; at LSF_WAIT the value of
    // the state it has reached, whatever the steps (here 137, and 3,000 in to_wait()).
    assert_int_equal(lsf_dev_sign_progress(&D), 0);
    assert_int_equal(lsf_dev_sign_begin(&D, SEED, M), LSF_MORE);
    last = lsf_dev_sign_progress(&D);
    do {
        r = step(137, &perms);
        now = lsf_dev_sign_progress(&D);
        assert_true(now >= last && now < 1000u);
        last = now;
    } while (r == LSF_MORE);
    assert_int_equal(r, LSF_WAIT);
    to_wait();
    assert_int_equal(lsf_dev_sign_progress(&D), last);
    // Approved: the walk run again, up to the top one-time key (this key's subtree is not a real one).
    approve();
    while (D.u.s.phase == LSF_PH_R_OPEN) {
        assert_int_equal(step(1, &perms), LSF_MORE);
        now = lsf_dev_sign_progress(&D);
        assert_true(now >= last && now < 1000u);
        last = now;
    }
    assert_int_equal(D.u.s.phase, LSF_PH_TOP);
    // A released signature that cannot be read (its bit of the counter's read-back missing): not 1,000.
    D.op = LSF_OP_SIG_READY;
    assert_int_equal(lsf_dev_sign_progress(&D), 0);
    // Disturbed words: a value in range, below 1,000.
    D.op = LSF_OP_SIGN;
    for (uint32_t i = 0; i < 32u; i++) {
        lsf_dev_t keep = D;
        D.u.s.phase = i % 3u == 0 ? 0xFFFFFFFFu : i;
        D.u.s.c = 1u << i;
        D.u.s.layer = 0xFFFFFFFFu >> i;
        D.u.s.th.next = 0xFFFFFFFFu;
        D.u.s.fors_on = 1;
        D.u.s.attempts = D.u.s.attempts2 = D.u.s.counter = D.u.s.counter2 = 0xFFFFFFFFu;
        D.u.s.walk2_on = 1;
        assert_true(lsf_dev_sign_progress(&D) < 1000u);
        D = keep;
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_sign_progress, setup),
        cmocka_unit_test(test_check_bits_two_encodings),
        cmocka_unit_test(test_the_constants),
        cmocka_unit_test_setup(test_begin_and_landing_hold_r_back, setup),
        cmocka_unit_test_setup(test_wait, setup),
        cmocka_unit_test_setup(test_approve, setup),
#if LSF_CM_WALK_RECHECK
        cmocka_unit_test_setup(test_r_open_walks_again, setup),
        cmocka_unit_test_setup(test_r_open_refuses, setup),
#endif
        cmocka_unit_test_setup(test_r_open_asks_for_the_checks, setup),
        cmocka_unit_test_setup(test_top_and_verify_need_the_approval, setup),
        cmocka_unit_test_setup(test_abort, setup),
        cmocka_unit_test_setup(test_wipe, setup),
        cmocka_unit_test_setup(test_counter_read_back_sets_its_bit, setup),
        cmocka_unit_test_setup(test_signature_is_read_only_when_released, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
