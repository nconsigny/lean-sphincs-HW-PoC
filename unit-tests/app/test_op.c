// Unit tests of the operation state machine and of the pump (doc/DESIGN.md 6.5, 7.2, 7.4, 7.5, 7.7, 8.2, 12.2) with
// a fake engine, fake I/O and fake NBGL: each transition; the latched failure; a rejection at each state; the choice
// word; the lock; the credit; the unexpected packet; the public key and the key generation.

#include "app_harness.h"

#include "../tx/tx_cases.h"

#define C0 (&TX_CASES[0])
#define E  g_fake_engine

// A SIGN_TX of case 0, its last chunk in: the review is on screen and the answer is owed.
static void start_tx(void) {
    uint32_t answers = h_answers();
    h_sign_tx(C0->bytes, C0->len, 255);
    assert_int_equal(h_answers(), answers);  // no answer: it is owed
    assert_true(op_busy());
    assert_int_equal(g_fake_nbgl.now.kind, UC_REVIEW);
}

// The review screen is still the one the handler drew: nothing was drawn since.
#define assert_review_unchanged(screens)                   \
    do {                                                   \
        assert_int_equal(g_fake_nbgl.n, (screens));        \
        assert_int_equal(g_fake_nbgl.now.kind, UC_REVIEW); \
    } while (0)

// Everything of the operation is wiped: the engine holds none and no seed, the application context is zero (but
// the credit), the display strings are empty, the reception is closed.
static void assert_wiped(void) {
    op_ctx_t zero;
    memset(&zero, 0, sizeof(zero));
    zero.credit = G_op.credit;
    assert_memory_equal(&G_op, &zero, sizeof(zero));
    assert_int_equal(G_dev.op, LSF_OP_NONE);
    assert_true(h_zero(G_dev.key.seed, sizeof(G_dev.key.seed)));
    assert_true(h_zero(G_dev.sig, sizeof(G_dev.sig)));
    assert_true(h_zero(&G_dev.u, sizeof(G_dev.u)));
    assert_int_equal(G_dev.approved, 0);
    assert_null(lsf_dev_signature(&G_dev));
    assert_false(rx_active(INS_SIGN_TX));
    assert_false(op_busy());
    assert_false(op_choice_pending());
    assert_int_equal(op_state(), OP_IDLE);
}

static void assert_nothing_readable(void) {
    for (uint8_t i = 0; i < 24; i++) {
        h_apdu(CLA, INS_GET_SIGNATURE, i, 0, NULL, 0);
        assert_int_equal(h_sw(), SW_SEQUENCE);
    }
}

#if LSF_PRECOMPUTE
// The whole path: slices during the review, LSF_WAIT, the approval, the finishing slices, the release.
static void test_sign_while_the_user_reviews(void **state) {
    (void) state;
    uint32_t screens;
    h_ready_key(41);
    start_tx();
    assert_int_equal(op_state(), OP_COMPUTING);
    screens = g_fake_nbgl.n;
    // the begin: the seed of the recovery phrase and the m of the payload; the handler's copy of the seed is wiped
    assert_int_equal(E.begin_calls, 1);
    assert_memory_equal(E.begin_seed, H_SEED, LSF_SEED_BYTES);
    assert_memory_equal(E.begin_m, C0->m, LSF_MSG_BYTES);
    assert_true(fake_wiped(E.begin_seed_ptr, LSF_SEED_BYTES, 0));
    assert_int_equal(E.step_calls, 0);  // no slice in the handler
    // one slice per call of the pump, with the review budget; the screen does not depend on it (7.6)
    for (uint32_t i = 1; i <= 3; i++) {
        op_pump();
        assert_int_equal(E.step_calls, i);
        assert_int_equal(E.last_budget, SCHED_SLICE_REVIEW);
        assert_int_equal(op_state(), OP_COMPUTING);
        assert_review_unchanged(screens);
    }
    op_pump();  // the engine answers LSF_WAIT
    assert_int_equal(op_state(), OP_PREPARED);
    assert_int_equal(E.step_calls, 4);
    h_pump(50);  // prepared: nothing on a tick
    assert_int_equal(E.step_calls, 4);
    assert_int_equal(E.approve_calls, 0);
    assert_review_unchanged(screens);
    assert_int_equal(h_answers(), 0);
    assert_null(lsf_dev_signature(&G_dev));

    // the approval: the callback only records the word and shows the spinner
    fake_press(true);
    assert_int_equal(op_state(), OP_PREPARED);
    assert_true(op_choice_pending());
    assert_int_equal(G_op.choice, OP_CHOICE_APPROVE);
    assert_int_equal(E.approve_calls, 0);
    assert_int_equal(E.step_calls, 4);
    assert_int_equal(h_answers(), 0);
    assert_int_equal(g_fake_nbgl.now.kind, UC_SPINNER);
    assert_string_equal(g_fake_nbgl.now.text, "Signing");
    // the pump: OP_APPROVED, the engine's approval with the stored word and the stored m, and the first finishing
    // slice in the same turn
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    assert_false(op_choice_pending());
    assert_int_equal(E.begin_calls, 1);  // the engine held the signature: no second begin
    assert_int_equal(E.approve_calls, 1);
    assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
    assert_ptr_equal(E.approve_m_ptr, G_op.m);
    assert_memory_equal(E.approve_m, C0->m, LSF_MSG_BYTES);
    assert_int_equal(E.step_calls, 5);
    assert_int_equal(E.last_budget, SCHED_SLICE_FINISH);
    assert_int_equal(g_fake_nbgl.now.kind, UC_SPINNER);
    assert_string_equal(g_fake_nbgl.now.text, "Signing\n60%");  // from the engine's progress: 4 of 6 slices
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    assert_string_equal(g_fake_nbgl.now.text, "Signing\n80%");
    assert_int_equal(h_answers(), 0);
    assert_null(lsf_dev_signature(&G_dev));
    // LSF_OK: the answer m || length, the credit, the status screen after the answer, OP_RELEASING
    op_pump();
    assert_int_equal(op_state(), OP_RELEASING);
    assert_false(op_busy());
    assert_int_equal(E.step_calls, 7);
    assert_int_equal(h_answers(), 1);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->len, 38);
    assert_memory_equal(fake_last_answer()->data, C0->m, 36);
    assert_int_equal(fake_last_answer()->data[36], 0x16);
    assert_int_equal(fake_last_answer()->data[37], 0x0E);
    assert_true(fake_last_answer()->seq > E.seq_ok);  // nothing was sent before the engine answered LSF_OK
    assert_int_equal(g_fake_nbgl.now.kind, UC_STATUS);
    assert_string_equal(g_fake_nbgl.now.text, "Transaction signed");
    assert_true(g_fake_nbgl.now.seq > fake_last_answer()->seq);  // "signed" only after the release
    assert_int_equal(G_op.credit, OP_PRECOMPUTE_CREDIT);
    assert_int_equal(G_op.choice, OP_CHOICE_NONE);
    assert_int_equal(G_dev.count, 42);
    assert_string_equal(fake_pair(0), "");  // the display strings are wiped
    // released: nothing more on a tick; the status screen ends at home
    h_pump(5);
    assert_int_equal(E.step_calls, 7);
    fake_quit();
    assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
    assert_int_equal(op_state(), OP_RELEASING);
    h_apdu(CLA, INS_GET_SIGNATURE, 23, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->len, 126);
}

// An approval while the engine still computes, and one whose finishing is a single slice.
static void test_approval_during_the_computation_and_at_wait(void **state) {
    (void) state;
    h_ready_key(0);
    start_tx();
    h_pump(2);
    assert_int_equal(op_state(), OP_COMPUTING);
    fake_press(true);
    op_pump();  // served at once: the approval, and one slice (not two) in this turn
    assert_int_equal(op_state(), OP_FINISHING);
    assert_int_equal(E.approve_calls, 1);
    assert_int_equal(E.step_calls, 3);
    h_pump(2);
    assert_int_equal(op_state(), OP_FINISHING);
    op_pump();
    assert_int_equal(op_state(), OP_RELEASING);
    assert_int_equal(E.step_calls, 6);  // the same six slices as without an early approval

    // at LSF_WAIT, with what is held back fitting one slice: the answer in the turn of the approval
    h_setup(NULL);
    h_ready_key(0);
    E.post_slices = 0;
    start_tx();
    h_pump(4);
    assert_int_equal(op_state(), OP_PREPARED);
    fake_press(true);
    op_pump();
    assert_int_equal(op_state(), OP_RELEASING);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(E.step_calls, 5);
}

// An error met before the user's choice is latched and reported at the choice (7.6).
static void test_latched_failure(void **state) {
    (void) state;
    static const struct {
        int      result;
        uint16_t sw;
    } errors[] = {{LSF_ERR_FAULT, SW_FAULT},       {LSF_ERR_STORE, SW_STORE},   {LSF_ERR_CEILING, SW_CEILING},
                  {LSF_ERR_SEQUENCE, SW_SEQUENCE}, {LSF_ERR_NO_KEY, SW_NO_KEY}, {LSF_ERR_LIFETIME, SW_LIFETIME}};
    for (size_t i = 0; i < ARRAY_LEN(errors); i++) {
        for (int approve = 0; approve <= 1; approve++) {
            uint32_t screens, aborts;
            h_setup(NULL);
            h_ready_key(7);
            E.fail_at_slice = 2;
            E.fail_result = errors[i].result;
            start_tx();
            screens = g_fake_nbgl.n;
            h_pump(2);
            // latched: no answer, the review unchanged, the engine wiped, nothing more on a tick
            assert_int_equal(op_state(), OP_FAILED_LATCHED);
            assert_true(op_busy());
            assert_int_equal(G_op.latched_sw, errors[i].sw);
            assert_int_equal(h_answers(), 0);
            assert_review_unchanged(screens);
            assert_int_equal(G_dev.op, LSF_OP_NONE);
            assert_true(h_zero(G_dev.key.seed, sizeof(G_dev.key.seed)));
            aborts = E.abort_calls;
            h_pump(20);
            assert_int_equal(E.step_calls, 2);
            assert_int_equal(E.begin_calls, 1);
            assert_int_equal(h_answers(), 0);
            assert_review_unchanged(screens);
            assert_int_equal(E.abort_calls, aborts);
            // the user's choice: approve gives the kept status word and "Signing failed", reject gives 0x6985
            fake_press(approve != 0);
            op_pump();
            assert_int_equal(h_answers(), 1);
            assert_int_equal(h_sw(), approve ? errors[i].sw : SWO_CONDITIONS_NOT_SATISFIED);
            assert_int_equal(g_fake_nbgl.now.kind, UC_STATUS);
            assert_string_equal(g_fake_nbgl.now.text, approve ? "Signing failed" : "Transaction rejected");
            assert_true(g_fake_nbgl.now.seq > fake_last_answer()->seq);
            assert_wiped();
            assert_int_equal(E.approve_calls, 0);  // the engine was never told of an approval
            assert_int_equal(E.begin_calls, 1);
            assert_int_equal(G_dev.count, 7);
            assert_nothing_readable();
        }
    }
}

// A result that cannot come before the approval is a failure too: nothing of it can be read.
static void test_a_result_that_cannot_come_before_approval(void **state) {
    (void) state;
    static const int results[] = {LSF_ERR_SEED, 3, -99};
    for (size_t i = 0; i < ARRAY_LEN(results); i++) {
        h_setup(NULL);
        h_ready_key(0);
        start_tx();
        E.step_result = results[i];
        op_pump();
        assert_int_equal(op_state(), OP_FAILED_LATCHED);
        assert_int_equal(G_dev.op, LSF_OP_NONE);  // aborted by the pump
        assert_int_equal(h_answers(), 0);
        E.step_result = 0;
        fake_press(true);
        op_pump();
        assert_int_equal(h_sw(), results[i] == LSF_ERR_SEED ? SW_NO_KEY : SW_FAULT);
        assert_wiped();
    }
}
#endif  // LSF_PRECOMPUTE

// A rejection at each of the four review states (6.7 row 1): 0x6985, everything wiped, nothing written or counted.
static void test_reject_at_each_review_state(void **state) {
    (void) state;
    static const op_state_e at[] = {OP_COMPUTING, OP_PREPARED, OP_DEFERRED, OP_FAILED_LATCHED};
    for (size_t i = 0; i < ARRAY_LEN(at); i++) {
        for (int hash = 0; hash <= 1; hash++) {
            uint8_t m[LSF_MSG_BYTES] = {1, 2, 3};
            h_setup(NULL);
            h_ready_key(3);
            settings_set_blind_signing(true);
            if (at[i] == OP_DEFERRED) {
                G_op.credit = 0;
            }
            if (hash) {
                h_apdu(CLA, INS_SIGN_HASH, 0, 0, m, sizeof(m));
            } else {
                start_tx();
            }
#if LSF_PRECOMPUTE
            if (at[i] == OP_COMPUTING) {
                h_pump(1);
            } else if (at[i] == OP_PREPARED) {
                h_pump(4);
            } else if (at[i] == OP_FAILED_LATCHED) {
                E.fail_at_slice = 1;
                E.fail_result = LSF_ERR_FAULT;
                h_pump(1);
            }
            assert_int_equal(op_state(), at[i]);
#else
            if (at[i] == OP_FAILED_LATCHED) {
                op_unexpected_packet();
                assert_int_equal(op_state(), OP_FAILED_LATCHED);
            } else {
                assert_int_equal(op_state(), OP_DEFERRED);
            }
#endif
            fake_press(false);
            assert_int_equal(G_op.choice, OP_CHOICE_REJECT);
            assert_int_equal(h_answers(), 0);  // the callback sends nothing
            op_pump();
            assert_int_equal(h_answers(), 1);
            assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
            assert_int_equal(fake_last_answer()->len, 0);
            assert_int_equal(g_fake_nbgl.now.kind, UC_STATUS);
            assert_string_equal(g_fake_nbgl.now.text, hash ? "Message rejected" : "Transaction rejected");
            assert_wiped();
            assert_string_equal(fake_pair(0), "");
            assert_int_equal(E.approve_calls, 0);
            assert_int_equal(G_dev.count, 3);
            assert_int_equal(g_fake_nvm.writes, 1);  // the settings record of this test, nothing else
            assert_nothing_readable();
            // the same request starts again afterwards
            if (!hash) {
                start_tx();
                assert_memory_equal(E.begin_m, C0->m, LSF_MSG_BYTES);
            }
        }
    }
}

// Errors behind the progress screen end the operation at once.
static void test_failure_after_the_approval(void **state) {
    (void) state;
    static const struct {
        int      result;
        uint16_t sw;
    } errors[] = {{LSF_ERR_FAULT, SW_FAULT},
                  {LSF_ERR_STORE, SW_STORE},
                  {LSF_ERR_LIFETIME, SW_LIFETIME},
                  {LSF_WAIT, SW_FAULT},
                  {-42, SW_FAULT}};
    for (size_t i = 0; i < ARRAY_LEN(errors); i++) {
        h_setup(NULL);
        h_ready_key(0);
        E.pre_slices = 1;
        E.post_slices = 3;
        E.fail_at_slice = 3;
        E.fail_result = errors[i].result;
        start_tx();
        fake_press(true);
        h_pump(2);
        assert_int_equal(op_state(), OP_FINISHING);
        assert_int_equal(h_answers(), 0);
        if (errors[i].result > 0) {
            E.step_result = errors[i].result;  // a result that is not an error, after the approval
        }
        op_pump();
        assert_int_equal(h_answers(), 1);
        assert_int_equal(h_sw(), errors[i].sw);
        assert_string_equal(g_fake_nbgl.now.text, "Signing failed");
        assert_wiped();
        E.step_result = 0;
        assert_nothing_readable();
    }
    // the engine refuses the approval itself (another token or another m)
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    E.approve_result = LSF_ERR_FAULT;
    fake_press(true);
    op_pump();
    assert_int_equal(h_sw(), SW_FAULT);
    assert_string_equal(g_fake_nbgl.now.text, "Signing failed");
    assert_wiped();
    // LSF_OK without a signature that the engine gives out: nothing is released
    h_setup(NULL);
    h_ready_key(0);
    E.pre_slices = 0;
    E.post_slices = 0;
    E.ok_unreadable = true;
    start_tx();
    fake_press(true);
    op_pump();
    assert_int_equal(h_sw(), SW_FAULT);
    assert_int_equal(op_state(), OP_IDLE);
    assert_nothing_readable();
}

// The choice word (6.6, 7.2): two constants; anything else is a rejection; the engine gets the stored word and m.
static void test_the_choice_word(void **state) {
    (void) state;
    static const uint32_t words[] = {
        OP_CHOICE_REJECT,      1u, 0xFFFFFFFFu, OP_CHOICE_APPROVE ^ 1u, OP_CHOICE_APPROVE ^ 0x80000000u, LSF_APPROVED,
        ~OP_CHOICE_REJECT + 1u};
    assert_int_equal(OP_CHOICE_APPROVE, 0x3CA5C35Au);
    assert_int_equal(OP_CHOICE_REJECT, 0xC35A3CA5u);
    assert_int_equal(OP_CHOICE_APPROVE ^ OP_CHOICE_REJECT, 0xFFFFFFFFu);
    // a word that is neither constant is a rejection
    for (size_t i = 0; i < ARRAY_LEN(words); i++) {
        h_setup(NULL);
        h_ready_key(0);
        start_tx();
        op_user_choice(words[i]);
        assert_true(op_choice_pending());
        assert_int_equal(G_op.choice, OP_CHOICE_REJECT);
        op_pump();
        assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
        assert_int_equal(E.approve_calls, 0);
        assert_wiped();
    }
    // a word disturbed after it was stored is a rejection too, whatever its value
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    fake_press(true);
    G_op.choice ^= 0x00010000u;
    op_pump();
    assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    assert_int_equal(E.approve_calls, 0);
    // a second word can only turn the stored one into a rejection
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    op_user_choice(OP_CHOICE_REJECT);
    op_user_choice(OP_CHOICE_APPROVE);
    assert_int_equal(G_op.choice, OP_CHOICE_REJECT);
    op_pump();
    assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    op_user_choice(OP_CHOICE_APPROVE);
    op_user_choice(OP_CHOICE_APPROVE);
    assert_int_equal(G_op.choice, OP_CHOICE_REJECT);
    // no word is recorded where no choice is on screen
    h_setup(NULL);
    op_user_choice(OP_CHOICE_APPROVE);
    assert_int_equal(G_op.choice, OP_CHOICE_NONE);
    assert_false(op_choice_pending());
    h_ready_key(0);
    E.post_slices = 5;
    start_tx();
    fake_press(true);
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    op_user_choice(OP_CHOICE_REJECT);  // behind the spinner: the token stays
    assert_int_equal(G_op.choice, OP_CHOICE_APPROVE);
    assert_false(op_choice_pending());

    // the m of the review is kept with its complement: an m that changed in RAM after the review was shown is
    // refused before the engine is begun again or told of the approval
    for (int which = 0; which <= 1; which++) {
        h_setup(NULL);
        h_ready_key(0);
        start_tx();
        if (which == 0) {
            G_op.m[5] ^= 0x01;
        } else {
            G_op.m_n[35] ^= 0x80;
        }
        fake_press(true);
        op_pump();
        assert_int_equal(E.approve_calls, 0);
        assert_int_equal(E.begin_calls, 1);
        assert_int_equal(h_sw(), SW_FAULT);
        assert_string_equal(g_fake_nbgl.now.text, "Signing failed");
        assert_wiped();
        assert_nothing_readable();
    }
    // the token and the m handed to the engine are the stored ones. With both encodings of the stored m changed
    // alike, the engine, which compares the approved m with the m of its begin, is what refuses ...
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    G_op.m[5] ^= 0x01;
    G_op.m_n[5] ^= 0x01;
    fake_press(true);
    op_pump();
    assert_int_equal(E.approve_calls, 1);
    assert_ptr_equal(E.approve_m_ptr, G_op.m);
    assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
#if LSF_PRECOMPUTE
    assert_int_equal(h_sw(), SW_FAULT);
    assert_wiped();
    assert_nothing_readable();
#else
    // ... but only if it holds a signature begun before the approval: with no slice before approval (7.7) the
    // engine is begun with the stored m, and the two encodings are all that guards it.
    assert_int_equal(op_state(), OP_FINISHING);
    assert_int_equal(E.begin_calls, 2);
#endif

    // the token is the stored word itself, not a constant of the pump: after a lock the signature is begun again
    // and approved with the kept word; a kept word that changed meanwhile is refused by the engine
    for (int disturbed = 0; disturbed <= 1; disturbed++) {
        h_setup(NULL);
        h_ready_key(0);
        E.post_slices = 4;
        start_tx();
        fake_press(true);
        h_pump(2);
        assert_int_equal(op_state(), OP_FINISHING);
        g_fake_lock.validated = false;
        op_pump();
        assert_int_equal(op_state(), OP_APPROVED);
        assert_int_equal(G_op.choice, OP_CHOICE_APPROVE);
        if (disturbed) {
            G_op.choice ^= 0x00000400u;
        }
        g_fake_lock.validated = true;
        op_pump();
        assert_int_equal(E.approve_calls, 2);
        assert_int_equal(E.approve_token, G_op.choice != 0 ? G_op.choice : E.approve_token);
        if (disturbed) {
            assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN ^ 0x00000400u);
            assert_int_equal(h_sw(), SW_FAULT);
            assert_wiped();
            assert_nothing_readable();
        } else {
            assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
            assert_int_equal(op_state(), OP_FINISHING);
        }
    }

    // validate_choice: the bool of the SDK's callback, as a word
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    assert_true(validate_choice(true));
    assert_int_equal(G_op.choice, OP_CHOICE_APPROVE);
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    assert_false(validate_choice(false));
    assert_int_equal(G_op.choice, OP_CHOICE_REJECT);
}

// The lock (7.4): no slice, no begin, no seed and no release while locked; the engine aborted, the request kept;
// the signature begun again after the unlock.
static void test_the_lock_during_a_signature(void **state) {
    (void) state;
    static const op_state_e at[] = {OP_COMPUTING, OP_PREPARED, OP_FINISHING};
    for (size_t i = 0; i < ARRAY_LEN(at); i++) {
        uint32_t begins, steps, derives, approves, screens;
        h_setup(NULL);
        h_ready_key(10);
        E.post_slices = 3;
        start_tx();
#if LSF_PRECOMPUTE
        h_pump(at[i] == OP_COMPUTING ? 2 : 4);
        if (at[i] == OP_FINISHING) {
            fake_press(true);
            h_pump(2);
        }
        assert_int_equal(op_state(), at[i]);
        assert_false(h_zero(G_dev.key.seed, LSF_SEED_BYTES));  // the seed is in the engine's RAM
#else
        if (at[i] != OP_FINISHING) {
            continue;  // without precomputation the review states hold nothing to wipe
        }
        fake_press(true);
        h_pump(2);
        assert_int_equal(op_state(), OP_FINISHING);
#endif
        begins = E.begin_calls;
        steps = E.step_calls;
        approves = E.approve_calls;
        derives = g_fake_derive.calls;
        screens = g_fake_nbgl.n;
        // the device locks
        g_fake_lock.validated = false;
        op_pump();
        assert_int_equal(op_state(), at[i] == OP_FINISHING ? OP_APPROVED : OP_DEFERRED);
        assert_int_equal(G_dev.op, LSF_OP_NONE);  // the engine aborted: no seed, no carried state, no buffer
        assert_true(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
        assert_true(h_zero(G_dev.sig, sizeof(G_dev.sig)));
        assert_true(op_busy());  // the request is kept
        assert_memory_equal(G_op.m, C0->m, LSF_MSG_BYTES);
        assert_int_equal(G_op.req, REQ_SIGN_TX);
        h_pump(30);  // ticks while locked: nothing at all
        assert_int_equal(E.begin_calls, begins);
        assert_int_equal(E.step_calls, steps);
        assert_int_equal(E.approve_calls, approves);
        assert_int_equal(E.calls_while_locked, 0);
        assert_int_equal(g_fake_derive.calls, derives);
        assert_int_equal(h_answers(), 0);
        assert_int_equal(g_fake_nbgl.n, screens);
        // the device is unlocked
        g_fake_lock.validated = true;
        if (at[i] == OP_FINISHING) {
            // the pump begins the signature again, approves it with the kept word and m, and finishes it
            op_pump();
            assert_int_equal(op_state(), OP_FINISHING);
            assert_int_equal(E.begin_calls, begins + 1);
            assert_memory_equal(E.begin_seed, H_SEED, LSF_SEED_BYTES);
            assert_memory_equal(E.begin_m, C0->m, LSF_MSG_BYTES);
            assert_int_equal(E.approve_calls, approves + 1);
            assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
            assert_ptr_equal(E.approve_m_ptr, G_op.m);
            assert_int_equal(E.step_calls, steps + 1);
        } else {
            // the review is on screen again; nothing is computed until the approval (7.7)
            h_pump(10);
            assert_int_equal(op_state(), OP_DEFERRED);
            assert_int_equal(E.begin_calls, begins);
            assert_int_equal(E.step_calls, steps);
            fake_press(true);
            op_pump();
            assert_int_equal(op_state(), OP_FINISHING);
            assert_int_equal(E.begin_calls, begins + 1);
            assert_int_equal(E.approve_calls, 1);
        }
        h_pump(20);
        assert_int_equal(op_state(), OP_RELEASING);
        assert_int_equal(h_sw(), SWO_SUCCESS);
        assert_memory_equal(fake_last_answer()->data, C0->m, 36);
        assert_false(fake_last_answer()->locked);
        assert_false(E.ok_while_locked);
        assert_int_equal(E.calls_while_locked, 0);
        assert_int_equal(G_dev.count, 11);
    }
}

// A choice recorded just before the lock: a rejection is still answered; an approval waits for the unlock.
static void test_the_lock_and_the_choice(void **state) {
    (void) state;
    h_ready_key(0);
    start_tx();
    fake_press(false);
    g_fake_lock.validated = false;
    op_pump();
    assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    assert_wiped();
    assert_int_equal(E.calls_while_locked, 0);

    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    fake_press(true);
    g_fake_lock.validated = false;
    h_pump(10);
    assert_int_equal(op_state(), OP_DEFERRED);  // the engine is wiped; the approval is not taken while locked
    assert_true(op_choice_pending());
    assert_int_equal(E.approve_calls, 0);
    assert_int_equal(E.calls_while_locked, 0);
    assert_int_equal(h_answers(), 0);
    g_fake_lock.validated = true;
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    assert_int_equal(E.approve_calls, 1);
    assert_int_equal(E.approve_token, LSF_APPROVE_TOKEN);
    h_pump(10);
    assert_int_equal(op_state(), OP_RELEASING);

    // a device without a PIN is never "locked"
    h_setup(NULL);
    h_ready_key(0);
    g_fake_lock.pin_set = false;
    g_fake_lock.validated = false;
    start_tx();
    fake_press(true);
    h_pump(10);
    assert_int_equal(op_state(), OP_RELEASING);

    // a latched failure approved while locked waits too; rejected, it is answered
    h_setup(NULL);
    h_ready_key(0);
    start_tx();
    op_unexpected_packet();
    assert_int_equal(op_state(), OP_FAILED_LATCHED);
    fake_press(true);
    g_fake_lock.validated = false;
    h_pump(3);
    assert_int_equal(h_answers(), 0);
    g_fake_lock.validated = true;
    op_pump();
    assert_int_equal(h_sw(), SW_SEQUENCE);
}

#if LSF_PRECOMPUTE
// The credit (7.7): at most two signing operations compute before approval between two released signatures.
static void test_the_credit(void **state) {
    (void) state;
    uint32_t steps;
    h_ready_key(0);
    assert_int_equal(G_op.credit, OP_PRECOMPUTE_CREDIT);
    for (int i = 0; i < 2; i++) {
        start_tx();
        assert_int_equal(op_state(), OP_COMPUTING);
        assert_int_equal(G_op.credit, 1 - i);
        steps = E.step_calls;
        h_pump(2);
        assert_int_equal(E.step_calls, steps + 2);
        fake_press(false);
        op_pump();
        assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    }
    // the third start in a row computes no slice until an approval completes
    for (int i = 0; i < 3; i++) {
        uint32_t begins = E.begin_calls, aborts = E.abort_calls;
        start_tx();
        assert_int_equal(op_state(), OP_DEFERRED);
        assert_int_equal(G_op.credit, 0);
        assert_int_equal(E.begin_calls, begins + 1);  // the begin ran once, to check the request ...
        assert_true(E.abort_calls > aborts);          // ... and the engine was wiped right after it
        assert_int_equal(G_dev.op, LSF_OP_NONE);
        assert_true(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
        steps = E.step_calls;
        h_pump(40);
        assert_int_equal(E.step_calls, steps);
        assert_int_equal(E.begin_calls, begins + 1);
        assert_int_equal(op_state(), OP_DEFERRED);
        if (i < 2) {
            fake_press(false);  // a rejection gives no credit back
            op_pump();
            assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
            assert_int_equal(G_op.credit, 0);
        }
    }
    // approved: the signature is begun again and everything runs behind the progress screen
    steps = E.step_calls;
    fake_press(true);
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    assert_int_equal(E.step_calls, steps + 1);
    assert_int_equal(E.last_budget, SCHED_SLICE_FINISH);
    h_pump(5);
    assert_int_equal(op_state(), OP_RELEASING);
    assert_int_equal(E.step_calls, steps + 6);
    // a released signature restores the credit
    assert_int_equal(G_op.credit, OP_PRECOMPUTE_CREDIT);
    start_tx();
    assert_int_equal(op_state(), OP_COMPUTING);
    // a start that is refused takes no credit
    fake_press(false);
    op_pump();
    assert_int_equal(G_op.credit, 1);
    E.begin_result = LSF_ERR_LIFETIME;
    h_sign_tx(C0->bytes, C0->len, 255);
    assert_int_equal(h_sw(), SW_LIFETIME);
    assert_int_equal(G_op.credit, 1);
    E.begin_result = 0;
    // op_wipe and a public key's review keep it
    op_wipe();
    assert_int_equal(G_op.credit, 1);
    // a credit that is neither 1 nor 2 is none
    G_op.credit = 3;
    start_tx();
    assert_int_equal(op_state(), OP_DEFERRED);
    op_wipe();
    G_op.credit = 0xFFFFFFFFu;
    start_tx();
    assert_int_equal(op_state(), OP_DEFERRED);
}
#else
// LSF_PRECOMPUTE=0 (7.7): never a slice before approval; the same states and the same bytes after it.
static void test_no_precomputation(void **state) {
    (void) state;
    h_ready_key(0);
    for (int i = 0; i < 4; i++) {
        start_tx();
        assert_int_equal(op_state(), OP_DEFERRED);
        assert_int_equal(G_dev.op, LSF_OP_NONE);
        assert_true(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
        h_pump(50);
        assert_int_equal(E.step_calls, 0);
        assert_int_equal(op_state(), OP_DEFERRED);
        fake_press(false);
        op_pump();
        assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    }
    start_tx();
    fake_press(true);
    op_pump();
    assert_int_equal(op_state(), OP_FINISHING);
    assert_int_equal(E.begin_calls, 6);  // five checks of the request, and the begin that signs
    assert_int_equal(E.step_calls, 1);
    assert_int_equal(E.last_budget, SCHED_SLICE_FINISH);
    h_pump(5);
    assert_int_equal(op_state(), OP_RELEASING);
    assert_memory_equal(fake_last_answer()->data, C0->m, 36);
}
#endif

// The unexpected packet (7.5): from no state does it lead to home without the user's choice or approval.
static void test_the_unexpected_packet(void **state) {
    (void) state;
    // (a) with a choice on screen: the engine is wiped, the failure is latched, the screen stays
    static const op_state_e review[] = {OP_COMPUTING, OP_PREPARED, OP_DEFERRED, OP_FAILED_LATCHED};
    for (size_t i = 0; i < ARRAY_LEN(review); i++) {
        for (int approve = 0; approve <= 1; approve++) {
            uint32_t screens;
            uint16_t want = SW_SEQUENCE;
            h_setup(NULL);
            h_ready_key(0);
            if (review[i] == OP_DEFERRED) {
                G_op.credit = 0;
            }
            start_tx();
#if LSF_PRECOMPUTE
            if (review[i] == OP_COMPUTING) {
                h_pump(1);
            } else if (review[i] == OP_PREPARED) {
                h_pump(4);
            } else if (review[i] == OP_FAILED_LATCHED) {
                E.fail_at_slice = 1;
                E.fail_result = LSF_ERR_STORE;
                h_pump(1);
                want = SW_STORE;  // the first failure stands
            }
            assert_int_equal(op_state(), review[i]);
#endif
            screens = g_fake_nbgl.n;
            for (int k = 0; k < 10; k++) {  // a host that keeps sending
                op_unexpected_packet();
                assert_int_equal(op_state(), OP_FAILED_LATCHED);
                assert_true(op_busy());
                assert_int_equal(h_answers(), 0);  // the packet gets no answer of its own
                assert_review_unchanged(screens);  // never back to home by the host's doing
                assert_int_equal(G_dev.op, LSF_OP_NONE);
                assert_true(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
                h_pump(3);
                assert_int_equal(h_answers(), 0);
            }
            assert_int_equal(G_op.latched_sw, want);
            fake_press(approve != 0);
            op_pump();
            assert_int_equal(h_answers(), 1);
            assert_int_equal(h_sw(), approve ? want : SWO_CONDITIONS_NOT_SATISFIED);
            assert_string_equal(g_fake_nbgl.now.text, approve ? "Signing failed" : "Transaction rejected");
            assert_wiped();
            assert_int_equal(E.approve_calls, 0);
        }
    }
    // (b) behind a progress screen (the user has approved): the operation ends now with 0xB005
    for (int locked = 0; locked <= 1; locked++) {
        h_setup(NULL);
        h_ready_key(5);
        E.post_slices = 4;
        start_tx();
        fake_press(true);
        h_pump(2);
        assert_int_equal(op_state(), OP_FINISHING);
        if (locked) {
            g_fake_lock.validated = false;
            op_pump();
            assert_int_equal(op_state(), OP_APPROVED);
        }
        op_unexpected_packet();
        assert_int_equal(h_answers(), 1);
        assert_int_equal(h_sw(), SW_SEQUENCE);
        assert_string_equal(g_fake_nbgl.now.text, "Signing failed");
        assert_wiped();
        assert_int_equal(G_dev.count, 5);
        g_fake_lock.validated = true;
        assert_nothing_readable();
    }
    // (c) with no answer owed it is not called; if it were, it would change nothing
    h_setup(NULL);
    op_unexpected_packet();
    assert_int_equal(h_answers(), 0);
    assert_int_equal(E.abort_calls, 0);
    assert_int_equal(op_state(), OP_IDLE);
}

// The public key's review (5.4, 9.3).
static void test_the_public_key_review(void **state) {
    (void) state;
    uint8_t pk[LSF_PK_BYTES];
    char    hex[2 + 72 + 1];
    fake_engine_pk(H_SEED, pk);
    assert_true(ui_format_hex(pk, sizeof(pk), hex, sizeof(hex)));
    assert_int_equal(strlen(hex), 74);
    for (int choice = 0; choice <= 2; choice++) {
        h_setup(NULL);
        h_ready_key(0);
        // silent: the key at once, no screen, no state
        h_apdu(CLA, INS_GET_PUBLIC_KEY, 0, 0, NULL, 0);
        assert_int_equal(h_sw(), SWO_SUCCESS);
        assert_int_equal(fake_last_answer()->len, 36);
        assert_memory_equal(fake_last_answer()->data, pk, 36);
        assert_int_equal(g_fake_nbgl.n, 0);
        assert_int_equal(op_state(), OP_IDLE);
        // shown: nothing is answered before the user's choice
        h_apdu(CLA, INS_GET_PUBLIC_KEY, 1, 0, NULL, 0);
        assert_int_equal(h_answers(), 1);
        assert_int_equal(op_state(), OP_PUBKEY_REVIEW);
        assert_true(op_busy());
        assert_int_equal(g_fake_nbgl.now.kind, UC_ADDRESS);
        assert_string_equal(g_fake_nbgl.now.address, hex);
        assert_string_equal(g_fake_nbgl.now.title, "Verify leanSPHINCS\npublic key");
        assert_ptr_equal(g_fake_nbgl.now.icon, &C_leansphincs_14px);
        h_pump(10);
        assert_int_equal(h_answers(), 1);
        assert_int_equal(E.step_calls + E.begin_calls, 0);
        if (choice == 2) {
            op_unexpected_packet();
            assert_int_equal(op_state(), OP_FAILED_LATCHED);
            assert_int_equal(g_fake_nbgl.now.kind, UC_ADDRESS);
            fake_press(true);
            op_pump();
            assert_int_equal(h_sw(), SW_SEQUENCE);
            assert_int_equal(fake_last_answer()->len, 0);
            assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
        } else {
            fake_press(choice == 1);
            assert_int_equal(h_answers(), 1);
            assert_int_equal(g_fake_nbgl.now.kind, UC_ADDRESS);  // the callback only records
            op_pump();
            assert_int_equal(h_answers(), 2);
            if (choice == 1) {
                assert_int_equal(h_sw(), SWO_SUCCESS);
                assert_memory_equal(fake_last_answer()->data, pk, 36);
                assert_string_equal(g_fake_nbgl.now.text, "Address verified");
            } else {
                assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
                assert_int_equal(fake_last_answer()->len, 0);
                assert_string_equal(g_fake_nbgl.now.text, "Address verification cancelled");
            }
            assert_true(g_fake_nbgl.now.seq > fake_last_answer()->seq);
        }
        assert_wiped();
    }
    assert_false(ui_format_hex(pk, sizeof(pk), hex, sizeof(hex) - 1));
    assert_string_equal(hex, "");
}

#if !LSF_TEST_MODE
// The key generation as a user flow (8.2): consent, begin at the first tick, one slice per tick, progress, the
// answer; a refusal; an error; the seed that cannot be obtained.
static void test_key_generation(void **state) {
    (void) state;
    uint8_t  pk[LSF_PK_BYTES];
    uint32_t n;
    E.kg_slices = 39;
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(op_state(), OP_KEYGEN_CONSENT);
    // refused: 0x6985, home, nothing written or derived
    fake_press(false);
    op_pump();
    assert_int_equal(h_sw(), SWO_CONDITIONS_NOT_SATISFIED);
    assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
    assert_int_equal(E.kg_begin_calls, 0);
    assert_int_equal(g_fake_derive.calls + g_fake_rng.calls, 0);
    assert_wiped();
    // accepted: the spinner; the begin and the first slice at the next tick
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    assert_int_equal(op_state(), OP_KEYGEN_CONSENT);
    op_pump();
    assert_int_equal(op_state(), OP_KEYGEN_RUNNING);
    assert_int_equal(G_op.choice, OP_CHOICE_NONE);
    assert_false(op_choice_pending());
    assert_int_equal(g_fake_nbgl.now.kind, UC_SPINNER);
    assert_string_equal(g_fake_nbgl.now.text, "Generating key");
    assert_int_equal(E.kg_begin_calls, 0);
    op_pump();
    assert_int_equal(E.kg_begin_calls, 1);
    assert_int_equal(E.kg_resume_calls, 0);
    assert_int_equal(E.kg_step_calls, 1);
    assert_int_equal(E.last_budget, SCHED_SLICE_KEYGEN);
    assert_true(fake_wiped(E.begin_seed_ptr, LSF_SEED_BYTES, 0));  // the pump's copy of the seed
#if LSF_SEED_STORED
    assert_int_equal(g_fake_rng.calls, 1);  // a new key's seed from the device generator
    assert_int_equal(g_fake_derive.calls, 0);
    memcpy(H_SEED, E.begin_seed, LSF_SEED_BYTES);
#else
    assert_int_equal(g_fake_derive.calls, 1);  // the seed of the recovery phrase
    assert_int_equal(g_fake_rng.calls, 0);
    assert_memory_equal(E.begin_seed, H_SEED, LSF_SEED_BYTES);
#endif
    assert_string_equal(g_fake_nbgl.now.text, "Generating key\n0%");
    n = g_fake_nbgl.n;
    // one slice per tick; the text changes with the 5% bucket of the engine's progress, from two buffers in turn
    {
        const char *last_ptr = g_fake_nbgl.now.text_ptr;
        uint32_t    percent = 0;
        for (uint32_t i = 2; i <= 39; i++) {
            uint32_t want = 5u * ((i * 1000u / 40u) / 50u);
            char     text[32];
            op_pump();
            assert_int_equal(E.kg_step_calls, i);
            assert_int_equal(op_state(), OP_KEYGEN_RUNNING);
            assert_int_equal(h_answers(), 1);
            snprintf(text, sizeof(text), "Generating key\n%u%%", (unsigned) want);
            assert_string_equal(g_fake_nbgl.now.text, text);
            if (want != percent) {
                assert_int_equal(g_fake_nbgl.n, ++n);
                assert_ptr_not_equal(g_fake_nbgl.now.text_ptr, last_ptr);
                last_ptr = g_fake_nbgl.now.text_ptr;
                percent = want;
            } else {
                assert_int_equal(g_fake_nbgl.n, n);
            }
        }
        assert_int_equal(percent, 95);
    }
    assert_int_equal(E.kg_begin_calls, 1);
    // LSF_OK: the answer P || root, "Key ready", the key state refreshed
    op_pump();
    fake_engine_pk(H_SEED, pk);
    assert_int_equal(h_answers(), 2);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->len, 36);
    assert_memory_equal(fake_last_answer()->data, pk, 36);
    assert_string_equal(g_fake_nbgl.now.text, "Key ready");
    assert_true(g_fake_nbgl.now.is_success);
    assert_int_equal(G_key_state, KEY_READY);
    assert_wiped();
    fake_quit();
    assert_int_equal(g_fake_nbgl.now.kind, UC_HOME);
    assert_null(g_fake_nbgl.now.tagline);
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SW_KEY_EXISTS);
}

static void test_key_generation_resumed_and_locked(void **state) {
    (void) state;
    uint8_t pk[LSF_PK_BYTES];
    // an interrupted key generation of this seed: the consent "resume", then the resume (not a begin)
    E.kg_slices = 6;
    h_key_state(KEY_INTERRUPTED);
    E.kg_done = 2;
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(G_op.kg_kind, KG_RESUME);
    fake_press(true);
    h_pump(2);
    assert_int_equal(E.kg_begin_calls, 0);
    assert_int_equal(E.kg_resume_calls, 1);
    assert_memory_equal(E.begin_seed, H_SEED, LSF_SEED_BYTES);
    assert_int_equal(g_fake_rng.calls, 0);
    assert_int_equal(E.kg_step_calls, 1);
    // the device locks: the engine is aborted, the operation stays; no slice and no seed while locked
    g_fake_lock.validated = false;
    {
        uint32_t derives = g_fake_derive.calls, stored = E.stored_seed_calls;
        h_pump(20);
        assert_int_equal(op_state(), OP_KEYGEN_RUNNING);
        assert_int_equal(G_dev.op, LSF_OP_NONE);
        assert_true(h_zero(G_dev.key.seed, LSF_SEED_BYTES));
        assert_int_equal(E.kg_step_calls, 1);
        assert_int_equal(E.kg_resume_calls, 1);
        assert_int_equal(E.calls_while_locked, 0);
        assert_int_equal(g_fake_derive.calls, derives);
        assert_int_equal(E.stored_seed_calls, stored);
        assert_int_equal(h_answers(), 0);
    }
    // unlocked: the seed again, the resume, and on to the same key
    g_fake_lock.validated = true;
    op_pump();
    assert_int_equal(E.kg_resume_calls, 2);
    assert_int_equal(E.kg_begin_calls, 0);
    assert_int_equal(E.kg_step_calls, 2);
    h_pump(10);
    fake_engine_pk(H_SEED, pk);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_memory_equal(fake_last_answer()->data, pk, 36);
    assert_false(fake_last_answer()->locked);
    assert_int_equal(E.calls_while_locked, 0);

    // a new key whose generation is interrupted by a lock: the begin once, then the resume
    h_setup(NULL);
    E.kg_slices = 6;
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    h_pump(3);
    assert_int_equal(E.kg_begin_calls, 1);
    assert_int_equal(E.kg_step_calls, 2);
    g_fake_lock.validated = false;
    h_pump(3);
    g_fake_lock.validated = true;
    h_pump(1);
    assert_int_equal(E.kg_begin_calls, 1);  // never a second begin: it would start the key again
    assert_int_equal(E.kg_resume_calls, 1);
    assert_int_equal(E.kg_step_calls, 3);
    h_pump(10);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(G_key_state, KEY_READY);

    // a packet that reaches the app while it is locked ends the key generation (7.5), and still no seed is derived
    // (7.4): the key state is looked at again at the next command, which comes only unlocked
    h_setup(NULL);
    E.kg_slices = 6;
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    h_pump(3);
    assert_int_equal(E.kg_begin_calls, 1);
    g_fake_lock.validated = false;
    {
        uint32_t derives = g_fake_derive.calls;
        op_pump();
        op_unexpected_packet();
        assert_int_equal(h_answers(), 1);
        assert_int_equal(h_sw(), SW_SEQUENCE);
        assert_string_equal(g_fake_nbgl.now.text, "Key generation failed");
        assert_int_equal(op_state(), OP_IDLE);
        assert_int_equal(g_fake_derive.calls, derives);
#if !LSF_SEED_STORED
        assert_int_equal(E.calls_while_locked, 0);
        assert_int_equal(G_key_state, KEY_NO_SEED);
#else
        // a stored seed is read, not derived: the state is looked at now (its seed check is the one call)
        assert_int_equal(E.calls_while_locked, 1);
        assert_int_equal(G_key_state, KEY_INTERRUPTED);
#endif
    }
    g_fake_lock.validated = true;
    h_apdu(CLA, INS_GET_KEY_INFO, 0, 0, NULL, 0);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_int_equal(fake_last_answer()->data[0], KEY_INTERRUPTED);
    assert_int_equal(G_key_state, KEY_INTERRUPTED);
}

static void test_key_generation_failures(void **state) {
    (void) state;
    static const struct {
        int      result;
        uint16_t sw;
    } errors[] = {{LSF_ERR_STORE, SW_STORE},       {LSF_ERR_FAULT, SW_FAULT},     {LSF_ERR_SEED, SW_FAULT},
                  {LSF_ERR_SEQUENCE, SW_SEQUENCE}, {LSF_ERR_NO_KEY, SW_SEQUENCE}, {LSF_WAIT, SW_FAULT}};
    for (size_t i = 0; i < ARRAY_LEN(errors); i++) {
        h_setup(NULL);
        E.kg_fail_at_slice = 3;
        E.kg_fail_result = errors[i].result;
        h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
        fake_press(true);
        h_pump(3);
        assert_int_equal(h_answers(), 0);
        op_pump();
        assert_int_equal(h_answers(), 1);
        assert_int_equal(h_sw(), errors[i].sw);
        assert_string_equal(g_fake_nbgl.now.text, "Key generation failed");
        assert_false(g_fake_nbgl.now.is_success);
        assert_wiped();
        assert_int_equal(G_key_state, KEY_INTERRUPTED);  // the store holds a key generation in progress
        fake_quit();
        assert_string_equal(g_fake_nbgl.now.tagline, "Key generation\nnot finished.");
    }
    // the resume refuses the seed (the stored key generation is another seed's): a fault, the table excluded it
    h_setup(NULL);
    h_key_state(KEY_INTERRUPTED);
    E.kg_resume_result = LSF_ERR_SEED;
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    h_pump(2);
    assert_int_equal(h_sw(), SW_FAULT);
    assert_int_equal(E.kg_step_calls, 0);
    // the seed cannot be obtained when the key generation starts: 0xB00C, nothing written
    h_setup(NULL);
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    op_pump();
#if LSF_SEED_STORED
    memset(g_fake_rng.fill, 0, sizeof(g_fake_rng.fill));  // a generator that did not run
#else
    g_fake_derive.result = CX_INTERNAL_ERROR;
#endif
    op_pump();
    assert_int_equal(h_sw(), SW_SEED);
    assert_int_equal(E.kg_begin_calls, 0);
    assert_string_equal(g_fake_nbgl.now.text, "Key generation failed");
    assert_wiped();
    // an unexpected packet: latched at the consent, the end of the operation behind the progress screen
    h_setup(NULL);
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    op_unexpected_packet();
    assert_int_equal(op_state(), OP_FAILED_LATCHED);
    assert_int_equal(g_fake_nbgl.now.kind, UC_CHOICE);
    assert_int_equal(h_answers(), 0);
    fake_press(true);
    op_pump();
    assert_int_equal(h_sw(), SW_SEQUENCE);
    assert_string_equal(g_fake_nbgl.now.text, "Key generation failed");
    assert_int_equal(E.kg_begin_calls, 0);
    h_setup(NULL);
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    fake_press(true);
    h_pump(3);
    op_unexpected_packet();
    assert_int_equal(h_sw(), SW_SEQUENCE);
    assert_string_equal(g_fake_nbgl.now.text, "Key generation failed");
    assert_wiped();
    assert_int_equal(G_key_state, KEY_INTERRUPTED);
}

#if !LSF_SEED_STORED
// A stored key of another recovery phrase is replaced: a begin with the current seed.
static void test_key_generation_replaces_another_seeds_key(void **state) {
    (void) state;
    uint8_t pk[LSF_PK_BYTES];
    h_key_state(KEY_OTHER_SEED);
    h_apdu(CLA, INS_GENERATE_KEY, 0, 0, NULL, 0);
    assert_int_equal(G_op.kg_kind, KG_REPLACE_STORED);
    fake_press(true);
    h_pump(2);
    assert_int_equal(E.kg_begin_calls, 1);
    assert_int_equal(E.kg_resume_calls, 0);
    assert_memory_equal(E.begin_seed, H_SEED, LSF_SEED_BYTES);
    h_pump(10);
    fake_engine_pk(H_SEED, pk);
    assert_int_equal(h_sw(), SWO_SUCCESS);
    assert_memory_equal(fake_last_answer()->data, pk, 36);
    assert_int_equal(G_key_state, KEY_READY);
}
#endif
#endif  // !LSF_TEST_MODE

// An answer that cannot be sent ends the app through app_exit (7.5), which wipes.
static void pump_once(void) {
    op_pump();
}

static void test_io_error_on_the_owed_answer(void **state) {
    (void) state;
    h_ready_key(0);
    start_tx();
    fake_press(false);
    g_fake_io.fail_at = 1;
    assert_int_equal(h_run(pump_once), FAKE_JMP_EXIT);
    assert_int_equal(g_fake_exit_code, -1);
    assert_int_equal(E.wipe_calls, 1);
    assert_true(h_zero(&G_dev, sizeof(G_dev)));
    assert_true(h_zero(&G_op, sizeof(G_op)));
}

int run_op_tests(void) {
    const struct CMUnitTest tests[] = {
#if LSF_PRECOMPUTE
        cmocka_unit_test_setup(test_sign_while_the_user_reviews, h_setup),
        cmocka_unit_test_setup(test_approval_during_the_computation_and_at_wait, h_setup),
        cmocka_unit_test_setup(test_latched_failure, h_setup),
        cmocka_unit_test_setup(test_a_result_that_cannot_come_before_approval, h_setup),
        cmocka_unit_test_setup(test_the_credit, h_setup),
#else
        cmocka_unit_test_setup(test_no_precomputation, h_setup),
#endif
        cmocka_unit_test_setup(test_reject_at_each_review_state, h_setup),
        cmocka_unit_test_setup(test_failure_after_the_approval, h_setup),
        cmocka_unit_test_setup(test_the_choice_word, h_setup),
        cmocka_unit_test_setup(test_the_lock_during_a_signature, h_setup),
        cmocka_unit_test_setup(test_the_lock_and_the_choice, h_setup),
        cmocka_unit_test_setup(test_the_unexpected_packet, h_setup),
        cmocka_unit_test_setup(test_the_public_key_review, h_setup),
#if !LSF_TEST_MODE
        cmocka_unit_test_setup(test_key_generation, h_setup),
        cmocka_unit_test_setup(test_key_generation_resumed_and_locked, h_setup),
        cmocka_unit_test_setup(test_key_generation_failures, h_setup),
#if !LSF_SEED_STORED
        cmocka_unit_test_setup(test_key_generation_replaces_another_seeds_key, h_setup),
#endif
#endif
        cmocka_unit_test_setup(test_io_error_on_the_owed_answer, h_setup),
    };
    return cmocka_run_group_tests_name("op", tests, NULL, NULL);
}
