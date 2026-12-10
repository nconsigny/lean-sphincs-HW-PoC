// The one pending operation: the state machine of doc/DESIGN.md 6.5 and the pump of 7.2 (the scheduler).
//
// While an answer is owed the main loop (app_main.c) receives events and calls op_pump() at most once per ticker
// event, and at once when the user has chosen. One call runs AT MOST ONE slice of the engine. The NBGL callbacks only
// record the user's choice (op_user_choice); slices, the engine's approval, the answer and the status screens
// happen here, outside every callback.
//
//   - Nothing depends on progress before the user's choice (7.6): an error met during a review is latched
//     (OP_FAILED_LATCHED) and reported when the user chooses.
//   - The approval reaches the engine as the stored word itself, with the m that was displayed (6.6): the pump
//     enters OP_APPROVED only for the word OP_CHOICE_APPROVE, and lsf_dev_sign_approve compares the word and m.
//   - While the device is locked (7.4): no slice, no seed, no approval; the engine is wiped, the request is kept.
//   - At most OP_PRECOMPUTE_CREDIT signing operations compute before approval between two released signatures (7.7).
//   - Every answer of a pending operation is sent here, once; an I/O error ends the app through app_exit (7.5).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy, explicit_bzero

#include "os.h"  // os_perso_is_pin_set, os_global_pin_is_validated, BOLOS_TRUE
#include "io.h"  // io_send_sw, io_send_response_pointer

#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

#include "apdu/reassembly.h"
#include "constants.h"
#include "globals.h"
#include "helper/send_response.h"
#include "op.h"
#include "platform/seed.h"
#include "sw.h"
#include "ui/display.h"

#ifndef LSF_PRECOMPUTE
#error "LSF_PRECOMPUTE is set by the Makefile (1: slices during the review, 0: none before approval)"
#endif

LSF_STATIC_ASSERT(OP_IDLE == 0 && OP_CHOICE_NONE == 0u && REQ_NONE == 0, a_zeroed_context_is_idle_with_no_choice);
LSF_STATIC_ASSERT(OP_CHOICE_APPROVE == LSF_APPROVE_TOKEN && (OP_CHOICE_APPROVE ^ OP_CHOICE_REJECT) == 0xFFFFFFFFu,
                  the_approval_is_the_engines_token_and_every_bit_of_the_rejection_differs);
LSF_STATIC_ASSERT(SCHED_SLICE_REVIEW >= 1u && SCHED_SLICE_FINISH >= 1u && SCHED_SLICE_KEYGEN >= 1u, slices_of_7_3);

op_ctx_t G_op;

// No progress text on screen yet: the first slice behind a progress screen draws one.
#define BUCKET_NONE 0xFFu

// ---- The slices (7.3), and in a TEST build their statistics (4.5) ----

#if LSF_TEST_MODE
static struct {
    uint32_t         review;  // the budgets, which SET_SLICE changes
    uint32_t         finish;
    op_sched_stats_t stats;
} G_sched;
#define SLICE_REVIEW G_sched.review
#define SLICE_FINISH G_sched.finish

const op_sched_stats_t *op_sched_stats(void) {
    return &G_sched.stats;
}

bool op_set_slices(uint32_t review, uint32_t finish) {
    if (review < OP_SLICE_MIN || review > OP_SLICE_MAX || finish < OP_SLICE_MIN || finish > OP_SLICE_MAX) {
        return false;
    }
    G_sched.review = review;
    G_sched.finish = finish;
    return true;
}

static bool before_approval(void) {
    return G_op.state == OP_COMPUTING || G_op.state == OP_PREPARED || G_op.state == OP_DEFERRED
           || G_op.state == OP_FAILED_LATCHED;
}

void op_tick(void) {
    if (before_approval()) {
        G_sched.stats.ticks_pre++;
    } else if (op_busy()) {
        G_sched.stats.ticks_post++;
    }
}

static void stats_reset(void) {
    explicit_bzero(&G_sched.stats, sizeof(G_sched.stats));
}

// What an engine call did: its perms, and whether it was a slice (the begin is not one).
static void stats_add(bool approved, uint32_t perms, bool slice) {
    uint32_t *slices = approved ? &G_sched.stats.slices_post : &G_sched.stats.slices_pre;
    uint32_t *total = approved ? &G_sched.stats.perms_post : &G_sched.stats.perms_pre;
    uint32_t *largest = approved ? &G_sched.stats.max_post : &G_sched.stats.max_pre;
    *total += perms;
    if (slice) {
        *slices += 1u;
        if (perms > *largest) {
            *largest = perms;
        }
    }
}
#define STATS_CLOCK()                     uint32_t stats_clock = g_lsf_perms
#define STATS_ADD(approved, slice)        stats_add(approved, g_lsf_perms - stats_clock, slice)
#define STATS_ADD_BEGIN(approved, result) stats_add(approved, (result) == LSF_MORE ? g_lsf_perms : 0u, false)
#define STATS_RESET()                     stats_reset()
#else
#define SLICE_REVIEW SCHED_SLICE_REVIEW
#define SLICE_FINISH SCHED_SLICE_FINISH
#define STATS_CLOCK()
#define STATS_ADD(approved, slice)
#define STATS_ADD_BEGIN(approved, result)
#define STATS_RESET()
#endif

// ---- Helpers ----

// "Locked": the SDK's own test (io_legacy/src/os_io_legacy.c, where it answers 0x5515).
static bool device_locked(void) {
    return os_perso_is_pin_set() == BOLOS_TRUE && os_global_pin_is_validated() != BOLOS_TRUE;
}

// The states with a choice on screen: the four review states of a signature, the public key, the consent.
static bool awaits_choice(op_state_e s) {
    return s == OP_COMPUTING || s == OP_PREPARED || s == OP_DEFERRED || s == OP_FAILED_LATCHED || s == OP_PUBKEY_REVIEW
           || s == OP_KEYGEN_CONSENT;
}

// The one answer of the pending operation.
static void answer_sw(uint16_t sw) {
    if (io_send_sw(sw) < 0) {
        app_exit();
    }
}

static void answer_data(const uint8_t *data, size_t len) {
    if (io_send_response_pointer(data, len, SWO_SUCCESS) < 0) {
        app_exit();
    }
}

// The context of an operation, zeroed; the credit of 7.7 lives across operations.
static void ctx_clear(void) {
    uint32_t credit = G_op.credit;
    explicit_bzero(&G_op, sizeof(G_op));
    G_op.credit = credit;
}

// The message of the signature is kept with its complement from the start of the review on (as the engine keeps
// its check bits and its counter). When no slice ran before the approval, the engine holds no copy of m to compare
// the approved one with (7.7): then this is what stops a signature of an m that changed in RAM during the review.
static void m_set(const uint8_t m[LSF_MSG_BYTES]) {
    for (uint32_t i = 0; i < LSF_MSG_BYTES; i++) {
        G_op.m[i] = m[i];
        G_op.m_n[i] = (uint8_t) ~m[i];
    }
}

static bool m_intact(void) {
    uint8_t diff = 0;
    for (uint32_t i = 0; i < LSF_MSG_BYTES; i++) {
        diff |= (uint8_t) (G_op.m[i] ^ G_op.m_n[i] ^ 0xFFu);
    }
    return diff == 0;
}

// An error met while a choice is on screen: kept for the user's choice; the first one stands (7.6).
static void latch(uint16_t sw) {
    if (G_op.state != OP_FAILED_LATCHED) {
        G_op.latched_sw = sw;
        G_op.state = OP_FAILED_LATCHED;
    }
}

// The key state after a key generation ended (8.4). While the device is locked no seed is derived (7.4): the
// SLIP-21 build then takes state 5, which key_state_get() refreshes at the next command (commands reach the app only
// unlocked). A stored seed is read from RAM, not derived.
static void key_state_after_keygen(void) {
#if !LSF_SEED_STORED
    if (device_locked()) {
        G_key_state = KEY_NO_SEED;
        return;
    }
#endif
    key_state_refresh();
}

// The operation ends now with a status word and the failure screen of its kind (behind a progress screen, or at
// the user's approval of a latched failure).
static void op_fail(uint16_t sw) {
    op_req_e req = G_op.req;
    op_wipe();
    if (req == REQ_KEYGEN) {
        // The store may hold a key generation in progress now: the home text and the next GENERATE_KEY follow it.
        // (A packet that reaches the app while it is locked ends a key generation here.)
        key_state_after_keygen();
    }
    answer_sw(sw);
    ui_op_failed(req);
}

// ---- The interface of 7.2 ----

void op_init(void) {
    explicit_bzero(&G_op, sizeof(G_op));
    G_op.credit = OP_PRECOMPUTE_CREDIT;
#if LSF_TEST_MODE
    explicit_bzero(&G_sched, sizeof(G_sched));
    G_sched.review = SCHED_SLICE_REVIEW;
    G_sched.finish = SCHED_SLICE_FINISH;
#endif
}

op_state_e op_state(void) {
    if (G_op.state == OP_IDLE && rx_active(INS_SIGN_TX)) {
        return OP_RECEIVING;
    }
    return G_op.state;
}

bool op_busy(void) {
    return G_op.state != OP_IDLE && G_op.state != OP_RECEIVING && G_op.state != OP_RELEASING;
}

bool op_choice_pending(void) {
    return awaits_choice(G_op.state) && G_op.choice != OP_CHOICE_NONE;
}

void op_wipe(void) {
    lsf_dev_abort(&G_dev);
    rx_reset();
    ui_display_wipe();
    ctx_clear();
}

uint16_t op_sign_start(op_req_e req, const uint8_t m[LSF_MSG_BYTES]) {
    uint8_t  mm[LSF_MSG_BYTES];
    uint8_t  seed[LSF_SEED_BYTES];
    uint16_t sw = SWO_SUCCESS;

    memcpy(mm, m, sizeof(mm));
    // A released signature is wiped, and with it whatever an operation left.
    lsf_dev_abort(&G_dev);
    ctx_clear();
    STATS_RESET();

    if (req != REQ_SIGN_TX && req != REQ_SIGN_HASH) {
        sw = SW_SEQUENCE;
    } else {
        // What needs no computation is answered before any screen (7.6): the key state of 8.4 first.
        switch (key_state_get()) {
            case KEY_READY:
                break;
            case KEY_NO_SEED:
                sw = SW_SEED;
                break;
            case KEY_NO_COUNTER:
            case KEY_COUNTER_LOST:
                sw = SW_STORE;
                break;
            default:  // none, interrupted, another seed's, damaged
                sw = SW_NO_KEY;
                break;
        }
    }
    if (sw == SWO_SUCCESS) {
        if (!seed_get(seed)) {
            sw = SW_SEED;
        } else {
            // The begin checks the request: a ready key, its lifetime, and that this seed derives the stored P.
            int r = lsf_dev_sign_begin(&G_dev, seed, mm);
            STATS_ADD_BEGIN(false, r);
            if (r != LSF_MORE) {
                sw = sw_of(r, req);
            }
        }
        explicit_bzero(seed, sizeof(seed));
    }
    if (sw != SWO_SUCCESS) {
        explicit_bzero(mm, sizeof(mm));
        op_wipe();
        answer_sw(sw);
        return sw;
    }
    G_op.req = req;
    m_set(mm);
    explicit_bzero(mm, sizeof(mm));
#if LSF_PRECOMPUTE
    // A credit that is neither 1 nor 2 (a disturbed counter) is none.
    if (G_op.credit >= 1u && G_op.credit <= OP_PRECOMPUTE_CREDIT) {
        G_op.credit--;
        G_op.state = OP_COMPUTING;
        return SWO_SUCCESS;
    }
#endif
    // Nothing is computed before approval (7.7): the engine holds no operation and no secret during the review;
    // the signature is begun again after the approval.
    lsf_dev_abort(&G_dev);
    G_op.state = OP_DEFERRED;
    return SWO_SUCCESS;
}

void op_pubkey_start(void) {
    lsf_dev_abort(&G_dev);
    ctx_clear();
    STATS_RESET();
    G_op.req = REQ_PUBKEY;
    G_op.state = OP_PUBKEY_REVIEW;
}

void op_keygen_start(keygen_kind_e kind) {
    lsf_dev_abort(&G_dev);
    ctx_clear();
    STATS_RESET();
    G_op.req = REQ_KEYGEN;
    G_op.kg_kind = kind;
    G_op.state = OP_KEYGEN_CONSENT;
}

void op_user_choice(uint32_t choice) {
    if (!awaits_choice(G_op.state)) {
        return;  // no choice is on screen: nothing to record (and the token of an approved signature stays)
    }
    if (G_op.choice == OP_CHOICE_NONE && choice == OP_CHOICE_APPROVE) {
        G_op.choice = OP_CHOICE_APPROVE;
    } else {
        G_op.choice = OP_CHOICE_REJECT;
    }
}

void op_unexpected_packet(void) {
    if (!op_busy()) {
        return;
    }
    // The engine is wiped at once. The packet gets no answer of its own: one answer is owed, one is sent.
    lsf_dev_abort(&G_dev);
    if (awaits_choice(G_op.state)) {
        // A choice is on screen: the screen stays, and the owed answer goes out at the user's choice. Never back
        // to home by the host's doing.
        latch(SW_SEQUENCE);
        return;
    }
    // A progress screen is up (the user has approved): the operation ends now.
    op_fail(SW_SEQUENCE);
}

// ---- The pump ----

// The user rejected: nothing was written; the answer is 0x6985 whatever the state held.
static void serve_reject(void) {
    op_req_e req = G_op.req;
    op_wipe();
    answer_sw(SWO_CONDITIONS_NOT_SATISFIED);
    ui_op_rejected(req);
}

// The user approved (the word OP_CHOICE_APPROVE, and no other). Returns true if the state's work follows in the
// same turn (a signature: OP_APPROVED).
static bool serve_approve(void) {
    switch (G_op.state) {
        case OP_COMPUTING:
        case OP_PREPARED:
        case OP_DEFERRED:
            // The word stays where it is: it is the token the engine is handed.
            G_op.state = OP_APPROVED;
            return true;
        case OP_FAILED_LATCHED: {
            uint16_t sw = G_op.latched_sw;
            // The kept status word is an error's, whatever happened to it.
            op_fail((sw == 0u || sw == SWO_SUCCESS) ? SW_FAULT : sw);
            return false;
        }
        case OP_PUBKEY_REVIEW: {
            uint8_t pk[LSF_PK_BYTES];
            bool    have = lsf_dev_public_key(&G_dev, pk);
            op_wipe();
            if (!have) {
                answer_sw(SW_NO_KEY);
                ui_op_failed(REQ_PUBKEY);
            } else {
                answer_data(pk, sizeof(pk));
                ui_op_public_key_verified();
            }
            return false;
        }
        case OP_KEYGEN_CONSENT:
            ui_progress_keygen();
            G_op.choice = OP_CHOICE_NONE;
            G_op.bucket = BUCKET_NONE;
            G_op.state = OP_KEYGEN_RUNNING;
            return false;  // the first slice at the next tick
        default:
            return false;
    }
}

// OP_COMPUTING: one slice of what may run before approval.
static void work_computing(void) {
    int r;
    STATS_CLOCK();
    r = lsf_dev_sign_step(&G_dev, SLICE_REVIEW);
    STATS_ADD(false, g_lsf_perms != stats_clock);
    if (r == LSF_MORE) {
        return;
    }
    if (r == LSF_WAIT) {
        G_op.state = OP_PREPARED;
        return;
    }
    // An error (the engine has wiped itself), or a result that cannot come before the approval: nothing of it can
    // be read, and it is reported when the user chooses.
    lsf_dev_abort(&G_dev);
    latch(sw_of(r, G_op.req));
}

// The signature is released: the answer m || length, then the status screen (9.6). Only here does the state
// become OP_RELEASING, where GET_SIGNATURE reads.
static void release(void) {
    uint8_t  out[LSF_MSG_BYTES + 2u];
    op_req_e req = G_op.req;

    if (lsf_dev_signature(&G_dev) == NULL) {
        op_fail(SW_FAULT);  // LSF_OK without a signature that can be read: nothing is released
        return;
    }
    memcpy(out, G_op.m, LSF_MSG_BYTES);
    out[LSF_MSG_BYTES] = (uint8_t) (LSF_SIG_BYTES >> 8);
    out[LSF_MSG_BYTES + 1u] = (uint8_t) (LSF_SIG_BYTES & 0xFFu);
    ui_display_wipe();
    ctx_clear();
    G_op.credit = OP_PRECOMPUTE_CREDIT;
    G_op.state = OP_RELEASING;
    answer_data(out, sizeof(out));
    ui_op_signed(req);
}

// OP_FINISHING: one slice of an approved signature.
static void work_finishing(void) {
    int r;
    STATS_CLOCK();
    r = lsf_dev_sign_step(&G_dev, SLICE_FINISH);
    STATS_ADD(true, g_lsf_perms != stats_clock);
    if (r == LSF_MORE) {
        // The text comes from the engine's state, not from a count of slices.
        uint8_t bucket = (uint8_t) (lsf_dev_sign_progress(&G_dev) / 100u);
        if (bucket != G_op.bucket) {
            G_op.bucket = bucket;
            ui_progress_signing_percent(10u * bucket);
        }
        return;
    }
    if (r == LSF_OK) {
        release();
        return;
    }
    op_fail(sw_of(r, G_op.req));  // an error, or LSF_WAIT after approval (cannot happen)
}

// OP_APPROVED: the begin if the engine holds no signature (a deferred operation, or one wiped by a lock), the
// engine's approval, then OP_FINISHING and its slice in the same turn.
static void work_approved(void) {
    int r;
    if (!m_intact()) {
        op_fail(SW_FAULT);  // the m kept since the review was shown is not what it was
        return;
    }
    if (G_dev.op != LSF_OP_SIGN) {
        uint8_t seed[LSF_SEED_BYTES];
        bool    ok = seed_get(seed);
        r = LSF_ERR_FAULT;
        if (ok) {
            r = lsf_dev_sign_begin(&G_dev, seed, G_op.m);
            STATS_ADD_BEGIN(true, r);
        }
        explicit_bzero(seed, sizeof(seed));
        if (!ok) {
            op_fail(SW_SEED);
            return;
        }
        if (r != LSF_MORE) {
            op_fail(sw_of(r, G_op.req));
            return;
        }
    }
    // The stored word itself is the token, with the m that was displayed: the engine compares both (6.6 row 0).
    r = lsf_dev_sign_approve(&G_dev, G_op.choice, G_op.m);
    if (r != LSF_OK) {
        op_fail(sw_of(r, G_op.req));
        return;
    }
    G_op.bucket = BUCKET_NONE;
    G_op.state = OP_FINISHING;
    work_finishing();
}

// OP_KEYGEN_RUNNING (8.2 step 4): the begin or the resume if the engine holds no key generation (the first tick,
// or the first after a lock), then one slice.
static void work_keygen(void) {
    int r;
    if (G_dev.op != LSF_OP_KEYGEN) {
        uint8_t seed[LSF_SEED_BYTES];
        bool    ok;
        r = LSF_ERR_FAULT;
        if (!G_op.kg_begun && G_op.kg_kind != KG_RESUME) {
            // The first start of a new key: its seed (the recovery phrase's; a flash-seed build draws one).
            ok = seed_new(seed);
            if (ok) {
                r = lsf_dev_keygen_begin(&G_dev, seed);  // writes the header "key generation, 0 pages"
                G_op.kg_begun = true;
            }
        } else {
            ok = seed_get(seed);
            if (ok) {
                r = lsf_dev_keygen_resume(&G_dev, seed);
            }
        }
        explicit_bzero(seed, sizeof(seed));
        if (!ok) {
            op_fail(SW_SEED);
            return;
        }
        if (r != LSF_MORE) {
            op_fail(sw_of(r, REQ_KEYGEN));
            return;
        }
    }
    {
        STATS_CLOCK();
        r = lsf_dev_keygen_step(&G_dev, SCHED_SLICE_KEYGEN);
        STATS_ADD(true, true);
    }
    if (r == LSF_MORE) {
        uint8_t bucket = (uint8_t) (lsf_dev_keygen_progress(&G_dev) / 50u);
        if (bucket != G_op.bucket) {
            G_op.bucket = bucket;
            ui_progress_keygen_percent(5u * bucket);
        }
        return;
    }
    if (r == LSF_OK) {
        uint8_t pk[LSF_PK_BYTES];
        bool    have = lsf_dev_public_key(&G_dev, pk);
        op_wipe();
        key_state_after_keygen();
        if (!have) {
            answer_sw(SW_FAULT);
            ui_op_failed(REQ_KEYGEN);
            return;
        }
        answer_data(pk, sizeof(pk));
        ui_op_key_ready();
        return;
    }
    op_fail(sw_of(r, REQ_KEYGEN));
}

void op_pump(void) {
    bool locked = device_locked();

    // 1. The lock (7.4): the engine's secrets are wiped, the request is kept. A signature is computed again from
    // its begin after the approval; a key generation resumes from its last page.
    if (locked) {
        if (G_dev.op != LSF_OP_NONE) {
            lsf_dev_abort(&G_dev);
        }
        if (G_op.state == OP_COMPUTING || G_op.state == OP_PREPARED) {
            G_op.state = OP_DEFERRED;
        } else if (G_op.state == OP_FINISHING) {
            G_op.state = OP_APPROVED;
        }
    }
    // 2. A recorded choice. A word that is not OP_CHOICE_APPROVE is a rejection, whatever its value, and is served
    // whether the device is locked or not; an approval is taken only once the device is unlocked.
    if (op_choice_pending()) {
        if (G_op.choice != OP_CHOICE_APPROVE) {
            serve_reject();
            return;
        }
        if (locked || !serve_approve()) {
            return;
        }
    }
    // 3. The state's work, only while the device is unlocked.
    if (locked) {
        return;
    }
    switch (G_op.state) {
        case OP_COMPUTING:
            work_computing();
            break;
        case OP_APPROVED:
            work_approved();
            break;
        case OP_FINISHING:
            work_finishing();
            break;
        case OP_KEYGEN_RUNNING:
            work_keygen();
            break;
        default:  // OP_PREPARED, OP_DEFERRED, OP_FAILED_LATCHED, OP_PUBKEY_REVIEW, OP_KEYGEN_CONSENT: nothing
            break;
    }
}
