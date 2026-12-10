#pragma once

// The one pending operation: its states, its request kinds and the user's choice (doc/DESIGN.md 6.5, 7.2).
// The state machine and the pump (op.c) come with the operations; this header holds the types they share with
// the status words (helper/send_response.h) already.

#include "crypto/lsf_dev.h"  // LSF_APPROVE_TOKEN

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
