#pragma once

// The one pending operation: its states, its request kinds, the user's choice, and the pump that runs it from the
// main loop: the scheduler (doc/DESIGN.md 4.3, 6.5, 7). One list of states serves the host's view (4.3), the
// screens (6.5) and the pump (7.2).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "crypto/lsf_dev.h"  // LSF_APPROVE_TOKEN, LSF_MSG_BYTES

typedef enum {
    OP_IDLE = 0,
    OP_RECEIVING,
    OP_COMPUTING,
    OP_PREPARED,
    OP_DEFERRED,
    OP_FAILED_LATCHED,
    OP_APPROVED,
    OP_FINISHING,
    OP_RELEASING,
    OP_PUBKEY_REVIEW,
    OP_KEYGEN_CONSENT,
    OP_KEYGEN_RUNNING
} op_state_e; /* section 6.5 */
// REQ_NONE is also the column of the test commands, CLA 0xE1, in sw_of (4.2): they have no request of the screen.
typedef enum { REQ_NONE = 0, REQ_SIGN_TX, REQ_SIGN_HASH, REQ_PUBKEY, REQ_KEYGEN } op_req_e;
typedef enum { KG_NEW = 0, KG_RESUME, KG_REPLACE_STORED, KG_DESTROY } keygen_kind_e; /* section 8.2 */

/* The user's choice, as the callbacks store it: two constants whose every bit differs. */
#define OP_CHOICE_NONE    0u
#define OP_CHOICE_APPROVE LSF_APPROVE_TOKEN    /* 0x3CA5C35A */
#define OP_CHOICE_REJECT  (~LSF_APPROVE_TOKEN) /* 0xC35A3CA5 */
/* Signing operations that may compute before approval between two released signatures (7.7). */
#define OP_PRECOMPUTE_CREDIT 2u

// The application's context of the pending operation. What it holds is public (the request, m, the user's
// choice); the secrets of an operation are the engine's (G_dev). The display strings of a review are the screens'
// (ui/). op_wipe() zeroes all of it but the credit.
typedef struct {
    op_state_e    state;               // never OP_RECEIVING: op_state() reports that one (below)
    op_req_e      req;                 // what the host asked for
    keygen_kind_e kg_kind;             // REQ_KEYGEN: which consent was given (8.2)
    bool          kg_begun;            // REQ_KEYGEN: this run has written its first header; from then on: resume
    uint8_t       bucket;              // the progress on screen, in steps of 10% (signing) or 5% (key generation)
    uint16_t      latched_sw;          // OP_FAILED_LATCHED: the status word kept for the user's choice (7.6)
    uint32_t      choice;              // OP_CHOICE_*: the word a callback stored; once approved, the engine's token
    uint32_t      credit;              // 7.7: OP_PRECOMPUTE_CREDIT at start and after every released signature
    uint8_t       m[LSF_MSG_BYTES];    // the message of the signature: the one displayed, the one approved
    uint8_t       m_n[LSF_MSG_BYTES];  // its complement, set with it: the two must agree when the engine is handed m
} op_ctx_t;
extern op_ctx_t G_op;

/** At the start of the app: no operation, the credit of 7.7 (and, in a TEST build, the slices of constants.h). */
void op_init(void);

/**
 * The state (6.5). OP_RECEIVING is not stored: it is reported while the machine is idle and a SIGN_TX reception is
 * in progress (apdu/reassembly), so that the two cannot disagree.
 */
op_state_e op_state(void);

bool op_busy(void);           /* an answer is owed: every state but OP_IDLE, OP_RECEIVING, OP_RELEASING */
bool op_choice_pending(void); /* the choice word is not OP_CHOICE_NONE and the pump has not taken it */

/* Starts a signature of m. Wipes a released signature. seed_get(), lsf_dev_sign_begin(), the local
   seed wiped. On an error sends its status word (4.2) and returns it; the state is OP_IDLE. On
   success no answer is sent and SWO_SUCCESS is returned; the state is OP_COMPUTING if this
   operation may compute before approval (LSF_PRECOMPUTE is 1 and the credit is not 0: the credit
   then loses 1), else lsf_dev_abort() is called and the state is OP_DEFERRED (7.7).
   Before the seed, the key state (8.4) decides: without a usable key the answer is 0xB007, 0xB00C or 0xB002 and
   nothing is derived. The display strings of the review are the caller's: an error wipes them (op_wipe), a
   success leaves them for the review the caller then shows. */
uint16_t op_sign_start(op_req_e req, const uint8_t m[LSF_MSG_BYTES]);
void     op_pubkey_start(void);               /* wipes a released signature; OP_PUBKEY_REVIEW        */
void     op_keygen_start(keygen_kind_e kind); /* wipes a released signature; OP_KEYGEN_CONSENT       */
/* From NBGL callbacks: stores the word, nothing else. Only while a choice is on screen and none is stored; a
   second word can only turn the stored one into a rejection. */
void op_user_choice(uint32_t choice);
void op_pump(void);              /* from app_main only                                  */
void op_unexpected_packet(void); /* section 7.5                                         */
void op_wipe(void);              /* lsf_dev_abort + application context + the choice word; no I/O; OP_IDLE */

#if LSF_TEST_MODE
// TEST builds (4.5): the statistics of the last operation driven by the screen (GET_SCHED_STATS) and the slice
// budgets that SET_SLICE changes in RAM.
typedef struct {
    uint32_t ticks_pre;   // ticks seen before approval (the review states)
    uint32_t slices_pre;  // slices run before approval
    uint32_t perms_pre;   // perms done before approval (the begin's with them)
    uint32_t ticks_post;  // the same after approval (and for a key generation, after its consent)
    uint32_t slices_post;
    uint32_t perms_post;
    uint32_t max_pre;   // the largest slice before approval, in perms
    uint32_t max_post;  // the largest slice after approval
} op_sched_stats_t;
#define OP_SLICE_MIN 50u
#define OP_SLICE_MAX 2500u

const op_sched_stats_t *op_sched_stats(void);
/** The review and finish budgets, each OP_SLICE_MIN to OP_SLICE_MAX perms; false, and nothing changed, otherwise. */
bool op_set_slices(uint32_t review, uint32_t finish);
/** A ticker event seen while an answer is owed (from app_main, before the pump). */
void op_tick(void);
#endif
