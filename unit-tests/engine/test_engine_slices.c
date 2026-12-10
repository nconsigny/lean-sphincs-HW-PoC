// Unit tests of the signing engine's slices (doc/DESIGN.md 6.2, 6.3, 12.2): the slice rule (runs stop at their
// limit, a whole sub-step does not start when it does not fit, a `done` above the budget gives the limit 1 and
// never a wrapped value) and the FORS tree made in runs, with the consistency test of its carried state.
//
// The engine is included as source, so the static helpers are called directly. The key is not a generated
// one (a key generation is 568,022 permutations): P and SK.prf come from a seed, the root is arbitrary, the
// tag records are written empty for it. That is all a signature needs up to its top layer, where the test
// stops: the walk, the FORS trees, the counter searches and the lower trees do not read the kept subtree.

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#undef fail  // cmocka's macro; the engine has a function of that name

#include "lsf_dev.c"

static uint8_t   store[LSF_STORE_BYTES];
static lsf_dev_t D;

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    assert_true(off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off);
    memcpy(dst, store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    assert_true(off <= LSF_STORE_BYTES && len <= LSF_STORE_BYTES - off);
    if (src == NULL) {
        memset(store + off, 0, len);
    } else {
        memcpy(store + off, src, len);
    }
}

// ---- Helpers ----

static uint8_t  M[LSF_MSG_BYTES];  // a message whose walk has at least 40 misses under the test key
static uint32_t M_MISSES;

static uint32_t walk_misses(const uint8_t m[LSF_MSG_BYTES]) {
    lsf_digest_t dg;
    uint8_t      R[LSF_N];
    uint16_t     leaves[LSF_K];
    uint32_t     idx = 0, n = 0;
    lsf_rand_init(&D.key, m, R);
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
    static const uint8_t seed[LSF_SEED_BYTES] = {'u', 'n', 'i', 't', ' ', 't', 'e', 's', 't'};
    (void) state;
    memset(store, 0, sizeof(store));
    memset(&D, 0, sizeof(D));
    lsf_keys(&D.key, seed);
    for (uint32_t i = 0; i < LSF_N; i++) {
        D.key.root[i] = (uint8_t) (0xA0u + i);
    }
#if LSF_CM_TOP_TAGS
    assert_true(tags_arm(&D));  // it uses the page buffer of key generation: before any signature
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
static int step(uint32_t budget, uint32_t *perms) {
    uint32_t before = g_lsf_perms;
    int      r = lsf_dev_sign_step(&D, budget);
    *perms = g_lsf_perms - before;
    return r;
}

// Begins a signature of M and runs its walk and nothing more: one digest a step (a larger budget would go on
// into the first FORS tree in the step of the landing).
static void to_fors(void) {
    uint32_t perms;
    assert_int_equal(lsf_dev_sign_begin(&D, M), LSF_MORE);
    while (D.u.s.phase == LSF_PH_GRIND) {
        assert_int_equal(step(1, &perms), LSF_MORE);
    }
    assert_int_equal(D.u.s.phase, LSF_PH_FORS);
    assert_int_equal(D.u.s.fors_on, 0);
}

// The permutations of leaf j of a FORS tree: its hash, the nodes it completes, a squeeze when its secret
// begins a new 136-byte block of the call's output; the first leaf also the call's absorb.
static uint32_t leaf_cost(uint32_t j) {
    uint32_t first = LSF_N * j, last = first + LSF_N - 1u, cost = 1;
    cost += j == 0 ? 1u + last / LSF_RATE : last / LSF_RATE - (first - 1u) / LSF_RATE;
    for (uint32_t k = j + 1u; k % 2u == 0; k /= 2u) {
        cost++;
    }
    return cost;
}

// ---- The rule's arithmetic ----

static void test_limit_saturates(void **state) {
    (void) state;
    assert_int_equal(slice_limit(100, 0), 100);
    assert_int_equal(slice_limit(100, 99), 1);
    assert_int_equal(slice_limit(100, 100), 1);
    assert_int_equal(slice_limit(100, 101), 1);  // not 0xFFFFFFFF
    assert_int_equal(slice_limit(5, 6), 1);
    assert_int_equal(slice_limit(1, 0xFFFFFFFFu), 1);
    assert_int_equal(slice_limit(0, 0), 1);
    assert_int_equal(slice_limit(0, 7), 1);
    assert_true(slice_limit(0xFFFFFFFFu, 0) == 0xFFFFFFFFu);
    assert_true(slice_limit(0xFFFFFFFFu, 0xFFFFFFFEu) == 1u);
    for (uint32_t budget = 0; budget < 40; budget++) {
        for (uint32_t done = 0; done < 80; done++) {
            uint32_t limit = slice_limit(budget, done);
            assert_true(limit >= 1u && limit <= (budget > 1u ? budget : 1u));
            assert_true(done >= budget || limit == budget - done);
        }
    }
}

static void test_whole_fits(void **state) {
    (void) state;
    assert_true(slice_fits(1, 0, LSF_ATOM_POST));      // the first sub-step of a call always starts
    assert_true(slice_fits(1107, 551, LSF_ATOM_PRE));  // done + size == budget
    assert_false(slice_fits(1106, 551, LSF_ATOM_PRE));
    assert_false(slice_fits(500, 500, 1));
    assert_false(slice_fits(500, 501, 1));  // done above the budget
    assert_false(slice_fits(500, 501, 0xFFFFFFFFu));
    assert_false(slice_fits(0xFFFFFFFFu, 0xFFFFFFF0u, 0x20u));  // the sum would wrap to 0x10
    assert_true(slice_fits(0xFFFFFFFFu, 0xFFFFFFF0u, 0x0Fu));
    assert_false(slice_fits(10, 1, 0xFFFFFFFFu));  // the sum would wrap to 0
}

static void test_clock(void **state) {
    slice_t sl;
    (void) state;
    g_lsf_perms = 0xFFFFFFF0u;  // the clock may wrap inside a call: differences only
    slice_begin(&sl, 0);
    assert_int_equal(sl.budget, 1);  // a budget of 0 is taken as 1
    assert_int_equal(slice_done(&sl), 0);
    g_lsf_perms += 0x27u;
    assert_int_equal(slice_done(&sl), 0x27);
    store_write(LSF_HDR_OFF, NULL, 1);
    store_write(LSF_HDR_OFF, NULL, 1);
    assert_int_equal(slice_done(&sl), 0x27 + 2 * LSF_WRITE_COST);  // a write to the store is LSF_WRITE_COST units
    slice_begin(&sl, 0xFFFFFFFFu);
    assert_true(sl.budget == 0xFFFFFFFFu && slice_done(&sl) == 0);
    g_lsf_perms = 0;
}

static void test_sizes_of_whole_sub_steps(void **state) {
    (void) state;
    assert_int_equal(sign_whole_size(LSF_PH_GRIND), 0);
    assert_int_equal(sign_whole_size(LSF_PH_FORS), 0);
    assert_int_equal(sign_whole_size(LSF_PH_FORS2), 0);
    assert_int_equal(sign_whole_size(LSF_PH_COUNTER), 0);
    assert_int_equal(sign_whole_size(LSF_PH_RECHECK), 0);
    assert_int_equal(sign_whole_size(LSF_PH_TREE), 556);
    assert_int_equal(sign_whole_size(LSF_PH_TREE2), 556);
    assert_int_equal(sign_whole_size(LSF_PH_TOP), 551);
    assert_int_equal(sign_whole_size(LSF_PH_VERIFY), 865);
    assert_int_equal(sign_whole_size(LSF_PH_N), 0);
}

// ---- Runs stop at their limit ----

static void test_walk_runs(void **state) {
    uint32_t perms, left = M_MISSES;
    (void) state;
    assert_int_equal(lsf_dev_sign_begin(&D, M), LSF_MORE);
    assert_int_equal(g_lsf_perms, 1);  // the randomizer's base
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 1);
    assert_int_equal(step(0, &perms), LSF_MORE);  // a budget of 0 is taken as 1
    assert_int_equal(perms, 1);
    assert_int_equal(step(7, &perms), LSF_MORE);
    assert_int_equal(perms, 7);
    assert_int_equal(step(19, &perms), LSF_MORE);
    assert_int_equal(perms, 19);
    left -= 1 + 1 + 7 + 19;
    assert_int_equal(D.u.s.attempts, M_MISSES - left);
    assert_int_equal(D.u.s.phase, LSF_PH_GRIND);
    // The misses that are left, and not the landing: the walk is still not over.
    assert_int_equal(step(left, &perms), LSF_MORE);
    assert_int_equal(perms, left);
    assert_int_equal(D.u.s.phase, LSF_PH_GRIND);
    assert_int_equal(D.u.s.attempts, M_MISSES);
    // The landing: one digest, and the read of the top leaf's tag when there are tags.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 1 + (LSF_CM_TOP_TAGS ? 1 : 0));
    assert_int_equal(D.u.s.phase, LSF_PH_FORS);
    assert_true(lsf_index_kept(D.u.s.idx));
    assert_int_equal(D.u.s.fors_on, 0);
    assert_true(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
#if LSF_STATS
    assert_int_equal(D.perms_total, g_lsf_perms);
    assert_int_equal(D.perms_phase[LSF_PH_GRIND], g_lsf_perms);
#endif
}

static void test_fors_runs(void **state) {
    uint32_t perms, next = 0, c = 0, sum;
    uint32_t walk;
    (void) state;
    to_fors();
    walk = g_lsf_perms;
    // One leaf a step at budget 1: the first is the call's absorb and the leaf, the second a leaf and a node.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 2);
    assert_int_equal(D.u.s.th.next, 1);
    assert_int_equal(D.u.s.fors_on, 1);
    assert_false(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_int_equal(D.u.s.fs.left, ((1u << LSF_A) - 1u) * LSF_N);
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 2);
    assert_int_equal(D.u.s.th.next, 2);
    next = 2;
    // Runs of other limits: each stops with the first leaf that reaches its limit, and goes on into the next
    // tree when its tree ends before. What a step did is exactly what the leaves cost.
    for (uint32_t budget = 3; c < 3; budget = budget * 2u + 1u) {
        assert_int_equal(step(budget, &perms), LSF_MORE);
        for (sum = 0; sum < budget;) {
            sum += leaf_cost(next);
            if (++next == (1u << LSF_A)) {
                next = 0;
                c++;
            }
        }
        assert_int_equal(perms, sum);
        assert_true(perms >= budget && perms < budget + LSF_RUN_OVER);
        assert_int_equal(D.u.s.c, c);
        assert_int_equal(D.u.s.th.next, next == 0 ? (1u << LSF_A) : next);
        assert_int_equal(D.u.s.fors_on, next != 0);
        assert_int_equal(D.u.s.phase, LSF_PH_FORS);
    }
    // The trees that are complete cost 2,183 each; the leaves of the tree in progress are the rest.
    for (sum = 0, next = 0; next < D.u.s.th.next && D.u.s.fors_on; next++) {
        sum += leaf_cost(next);
    }
    assert_int_equal(g_lsf_perms - walk, c * LSF_PERMS_FORS_TREE + sum);
#if LSF_STATS
    assert_int_equal(D.perms_phase[LSF_PH_FORS], g_lsf_perms - walk);
    assert_int_equal(D.perms_total, g_lsf_perms);
#endif
}

static void test_fors_tree_ends_wiped(void **state) {
    uint32_t perms;
    (void) state;
    to_fors();
    for (uint32_t j = 0; j < (1u << LSF_A) - 1u; j++) {
        assert_int_equal(step(1, &perms), LSF_MORE);
        assert_int_equal(perms, leaf_cost(j));
    }
    // Before the last leaf the state of the secrets call is there; with the last leaf it is wiped.
    assert_int_equal(D.u.s.th.next, (1u << LSF_A) - 1u);
    assert_int_equal(D.u.s.fors_on, 1);
    assert_int_equal(D.u.s.fs.left, LSF_N);
    assert_false(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, leaf_cost((1u << LSF_A) - 1u));
    assert_int_equal(D.u.s.c, 1);
    assert_int_equal(D.u.s.fors_on, 0);
    assert_true(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_memory_equal(D.u.s.roots, D.u.s.th.node[0], LSF_N);
    assert_false(all_zero(D.u.s.roots, LSF_N));
}

// The first two FORS trees, their openings in the signature and their permutations do not depend on how the
// steps cut them.
static void test_fors_same_for_every_slicing(void **state) {
    static const uint32_t budgets[] = {1, 5, 137, 2183, 100000};
    uint8_t               roots[2 * LSF_N], open[2 * LSF_FORS_TREE_BYTES];
    uint32_t              perms, walk;
    (void) state;
    for (uint32_t i = 0; i < sizeof(budgets) / sizeof(budgets[0]); i++) {
        uint32_t in_trees = 0;
        to_fors();
        walk = g_lsf_perms;
        while (D.u.s.c < 2) {
            // never past the second tree: the budget is cut to what the two trees still need
            uint32_t left = 2u * LSF_PERMS_FORS_TREE - in_trees;
            assert_int_equal(step(budgets[i] < left ? budgets[i] : left, &perms), LSF_MORE);
            in_trees += perms;
        }
        assert_int_equal(g_lsf_perms - walk, 2u * LSF_PERMS_FORS_TREE);
        assert_int_equal(D.u.s.fors_on, 0);
        if (i == 0) {
            memcpy(roots, D.u.s.roots, sizeof(roots));
            memcpy(open, D.sig + LSF_OFF_FORS, sizeof(open));
            assert_false(all_zero(open, sizeof(open)));
        } else {
            assert_memory_equal(roots, D.u.s.roots, sizeof(roots));
            assert_memory_equal(open, D.sig + LSF_OFF_FORS, sizeof(open));
        }
    }
}

// ---- The consistency test of the carried state ----

static void expect_refused_at_once(const lsf_dev_t *disturbed) {
    uint32_t perms;
    D = *disturbed;
    assert_int_equal(step(1000, &perms), LSF_ERR_FAULT);
    assert_int_equal(perms, 0);  // refused before any secret is read into the tree
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_true(all_zero(&D.u, sizeof(D.u)));  // the carried state with the rest
    assert_true(all_zero(D.sig, sizeof(D.sig)));
}

static void test_fors_state_consistency(void **state) {
    lsf_dev_t good, t;
    uint32_t  perms;
    (void) state;
    to_fors();
    assert_int_equal(step(700, &perms), LSF_MORE);
    assert_int_equal(D.u.s.fors_on, 1);
    assert_true(D.u.s.th.next > 100 && D.u.s.th.next < 900);
    assert_int_equal(D.u.s.fs.left, ((1u << LSF_A) - D.u.s.th.next) * LSF_N);
    good = D;

    t = good;
    t.u.s.th.height ^= 1u;
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.height = LSF_H0;  // the state of a lower tree
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.next += 1u;  // a leaf skipped
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.next -= 1u;  // a leaf twice
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.next = 1u << LSF_A;  // a complete tree taken for one in progress
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.next ^= 1u << 20;
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.base ^= 1u;  // the state of another tree
    expect_refused_at_once(&t);
    t = good;
    t.u.s.th.target ^= 1u;  // another leaf opened
    expect_refused_at_once(&t);
    t = good;
    t.u.s.c = 1;  // the tree's number changed under its state
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.left -= LSF_N;  // a secret skipped
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.left += LSF_N;
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.left ^= 1u;
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.left = 0;
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.pos ^= 1u;  // the secrets would be read one byte off
    expect_refused_at_once(&t);
    t = good;
    t.u.s.fs.pos = LSF_RATE + 1u;
    expect_refused_at_once(&t);
    t = good;
    lsf_secrets_wipe(&t.u.s.fs);  // the flag without the state
    expect_refused_at_once(&t);
    t = good;
    t.u.s.c = LSF_K;  // no such tree
    expect_refused_at_once(&t);

    // The flag set where no tree is in progress: the tree-hash state is not a FORS tree's (before tree 0), or
    // is a complete one's (between two trees).
    to_fors();
    D.u.s.fors_on = 1;
    t = D;
    expect_refused_at_once(&t);
    to_fors();
    assert_int_equal(step(LSF_PERMS_FORS_TREE, &perms), LSF_MORE);
    assert_true(D.u.s.c == 1 && D.u.s.fors_on == 0);
    D.u.s.fors_on = 1;
    t = D;
    expect_refused_at_once(&t);

    // The flag lost in the middle of a tree: the tree is begun again from its own secrets call, never gone on
    // with from another state. Its root is the one of the undisturbed run.
    D = good;
    while (D.u.s.c == 0) {
        assert_int_equal(step(500, &perms), LSF_MORE);
    }
    memcpy(t.u.s.roots, D.u.s.roots, LSF_N);
    D = good;
    D.u.s.fors_on = 0;
    while (D.u.s.c == 0) {
        assert_int_equal(step(500, &perms), LSF_MORE);
    }
    assert_memory_equal(t.u.s.roots, D.u.s.roots, LSF_N);

    // The undisturbed state goes on.
    D = good;
    assert_int_equal(step(1000, &perms), LSF_MORE);
    assert_true(perms >= 1000);
}

// A new begin over a signature that holds a carried state wipes it.
static void test_begin_wipes_the_carried_state(void **state) {
    uint32_t perms;
    (void) state;
    to_fors();
    assert_int_equal(step(300, &perms), LSF_MORE);
    assert_int_equal(D.u.s.fors_on, 1);
    assert_false(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_int_equal(lsf_dev_sign_begin(&D, M), LSF_MORE);
    assert_int_equal(D.u.s.fors_on, 0);
    assert_true(all_zero(&D.u.s.fs, sizeof(D.u.s.fs)));
    assert_true(all_zero(&D.u.s.th, sizeof(D.u.s.th)));
    // And so does an error in any phase: here a tree-hash state disturbed in the walk's phase is not looked
    // at, the phase is.
    assert_int_equal(step(300 + M_MISSES, &perms), LSF_MORE);
    assert_int_equal(D.u.s.fors_on, 1);
    D.u.s.phase = LSF_PH_N;
    assert_int_equal(step(1, &perms), LSF_ERR_SEQUENCE);
    assert_int_equal(D.op, LSF_OP_NONE);
    assert_true(all_zero(&D.u, sizeof(D.u)));
    assert_int_equal(step(1, &perms), LSF_ERR_SEQUENCE);  // no signature in progress
    assert_int_equal(perms, 0);
}

// ---- Counter searches (runs) and one-time keys (whole) ----

// Puts the signature in D at the counter search of layer 0 for the value `msg`, as the second FORS
// computation leaves it; returns the least counter of msg, at least `at_least` (msg is changed until it is).
static uint32_t to_counter(uint8_t msg[LSF_N], uint32_t at_least) {
    uint32_t tree, leaf, counter;
    uint8_t  x[LSF_V];
    to_fors();
    for (;;) {
        counter = 0;
        lsf_position(D.u.s.idx, 0, &tree, &leaf);
        assert_true(lsf_wots_counter(D.key.P, 0, tree, leaf, msg, &counter, 1u << 20, x));
        if (counter >= at_least) {
            break;
        }
        msg[0]++;
    }
    memcpy(D.u.s.msg, msg, LSF_N);
    D.u.s.layer = 0;
    D.u.s.counter = 0;
    D.u.s.c = 0;
    D.u.s.phase = LSF_PH_COUNTER;
    return counter;
}

static void test_counter_runs(void **state) {
    uint8_t  msg[LSF_N] = {1, 2, 3};
    uint32_t perms, least;
    (void) state;
    least = to_counter(msg, 60);
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, 1);
    assert_int_equal(step(9, &perms), LSF_MORE);
    assert_int_equal(perms, 9);
    assert_int_equal(D.u.s.counter, 10);
    assert_int_equal(D.u.s.phase, LSF_PH_COUNTER);
    // The rest of the search and not one counter more: the search ends with the budget.
    assert_int_equal(step(least + 1u - 10u, &perms), LSF_MORE);
    assert_int_equal(perms, least + 1u - 10u);
    assert_int_equal(D.u.s.counter, least);
#if LSF_CM_COUNTER_RECHECK
    assert_int_equal(D.u.s.phase, LSF_PH_RECHECK);
    assert_int_equal(D.u.s.counter2, 0);
    assert_int_equal(step(5, &perms), LSF_MORE);
    assert_int_equal(perms, 5);
    assert_int_equal(D.u.s.counter2, 5);
    assert_int_equal(D.u.s.checks & LSF_CK_COUNTER0, 0);
    assert_int_equal(step(least + 1u - 5u, &perms), LSF_MORE);
    assert_int_equal(perms, least + 1u - 5u);
    assert_int_equal(D.u.s.checks & LSF_CK_COUNTER0, LSF_CK_COUNTER0);
#endif
    assert_int_equal(D.u.s.phase, LSF_PH_TREE);
    assert_int_equal(D.u.s.th.next, 0);
}

static void test_whole_sub_steps(void **state) {
    uint8_t  msg[LSF_N] = {4, 5, 6};
    uint32_t perms, least;
    (void) state;
    least = to_counter(msg, 0);
    // The search and its second run in one step whose budget ends with them: the first one-time key is not
    // begun, it would not fit.
    assert_int_equal(step((LSF_CM_COUNTER_RECHECK ? 2u : 1u) * (least + 1u), &perms), LSF_MORE);
    assert_int_equal(D.u.s.phase, LSF_PH_TREE);
    assert_int_equal(D.u.s.th.next, 0);
    // A whole sub-step is the first of its call whatever the budget: leaf 0, 551 permutations, no node.
    assert_int_equal(step(1, &perms), LSF_MORE);
    assert_int_equal(perms, LSF_PERMS_LEAF);
    assert_int_equal(D.u.s.th.next, 1);
    // Leaf 1 (552: it completes a node), then leaf 2 does not fit: 552 + 556 is one more than the budget.
    assert_int_equal(step(LSF_PERMS_LEAF + 1u + LSF_ATOM_PRE - 1u, &perms), LSF_MORE);
    assert_int_equal(perms, LSF_PERMS_LEAF + 1u);
    assert_int_equal(D.u.s.th.next, 2);
    // Leaf 2 (551), then leaf 3 fits exactly (551 + 556 == the budget) and costs 553; leaf 4 does not fit.
    assert_int_equal(step(LSF_PERMS_LEAF + LSF_ATOM_PRE, &perms), LSF_MORE);
    assert_int_equal(perms, 2u * LSF_PERMS_LEAF + 2u);
    assert_int_equal(D.u.s.th.next, 4);
    // A budget that a run uses up leaves no room: after the 4 leaves that fit 2,300 (551, 552, 551, 554 with
    // leaf 7's three nodes: 2,208), the fifth is not begun.
    assert_int_equal(step(2300, &perms), LSF_MORE);
    assert_int_equal(perms, 4u * LSF_PERMS_LEAF + 4u);
    assert_int_equal(D.u.s.th.next, 8);
    assert_int_equal(D.u.s.phase, LSF_PH_TREE);
#if LSF_STATS
    assert_int_equal(D.perms_phase[LSF_PH_TREE], 8u * LSF_PERMS_LEAF + 7u);
#endif
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_limit_saturates),
        cmocka_unit_test(test_whole_fits),
        cmocka_unit_test(test_clock),
        cmocka_unit_test(test_sizes_of_whole_sub_steps),
        cmocka_unit_test_setup(test_walk_runs, setup),
        cmocka_unit_test_setup(test_fors_runs, setup),
        cmocka_unit_test_setup(test_fors_tree_ends_wiped, setup),
        cmocka_unit_test_setup(test_fors_same_for_every_slicing, setup),
        cmocka_unit_test_setup(test_fors_state_consistency, setup),
        cmocka_unit_test_setup(test_begin_wipes_the_carried_state, setup),
        cmocka_unit_test_setup(test_counter_runs, setup),
        cmocka_unit_test_setup(test_whole_sub_steps, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
