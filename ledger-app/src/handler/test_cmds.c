// The TEST builds' command set under CLA 0xE1 (doc/DESIGN.md 4.5): app 0.7.0's command set (its main.c) bit for bit,
// the same INS numbers, data, answers and status words, on the engine of 0.8.0. NOT for a real key: the host gives
// the seed, the answers carry permutation counts, and the host may choose a step budget up to the cap.
//
//   01 INFO        -> version (3) | n, layers 18 5 5, k, a, v, chain, T (2), kept bits | key status |
//                     signatures made (4) | flags | key-generation pages done | countermeasures
//                     (bit 0 top tags, 1 double middle, 2 double bottom, 3 double FORS, 4 counter re-check,
//                     5 the walk run twice; bit 7: a fault-injection build, never loaded on a device)
//   02 KEYGEN      P1 = 0 begin, seed (32), and a first step; 1 step [budget (4)]; after a restart the first
//                  step resumes the interrupted key generation with the stored seed
//                  -> 1 more / 0 done | permutations of this APDU (4) | total (4)
//   03 GET_PUBKEY  -> P (18) | root (18)
//   04 SIGN        P1 = 0 begin, message (36), self-approved at once (headless), and a first step; 1 step
//                  [budget (4)] -> 1 more / 0 ready | permutations of this APDU (4) | total (4)
//   05 GET_SIG     P1 = chunk i -> signature bytes [240 i, 240 i + 240): 24 chunks, the last of 126 bytes
//   06 GET_STATS   permutations of the last operation, total and per phase (grinding, FORS, counters, lower
//                  trees, top key, verification, FORS again, trees again, counters again)
//   08 NOP
//   0A RESET       data "RESET": erase the key, the subtree, the counter and the tags
//   0B FAULT       only with LSF_FAULT_HOOK=1 (emulator only): P1 = the point where the next signature, or the next
//                  key generation, is disturbed
//   0C GET_SCHED_STATS (new in 0.8.0) for the last operation driven by the screen (a SIGN_TX or SIGN_HASH of CLA
//                  0xE0): ticks seen, slices run and permutations done before approval; ticks, slices and
//                  permutations after approval; the largest slice in permutations before and after approval
//                  -> 8 x 4 bytes
//   0D SET_SLICE   (new in 0.8.0) data = review budget (4) | finish budget (4), each 50 to 2,500 permutations, else
//                  0xB008; RAM only, until the app exits
//   0E DERIVE_PROBE (new in 0.8.0) one SLIP-21 derivation for this build's own label "LEANSPHINCS-TEST", as the
//                  default build derives its seed (doc/DESIGN.md 8.3); the output is wiped at once, nothing is kept
//                  -> the call's result code (4, big-endian; 0 = accepted)
//
// What differs from 0.7.0 behind the same bytes: SIGN passes the stored seed to the begin and approves at once with
// the token and the same message (the engine has no entry that skips approval); KEYGEN with P1 = 1 after a restart
// resumes with the stored seed; INFO's flags gain 0x04 (no valid counter record) and its countermeasures 0x20.
// KEYGEN with P1 = 0, SIGN with P1 = 0 and RESET start an operation: each wipes a released signature and the
// application's context before it does anything else, also when it is then refused for its P2, its length or its
// data (rule 5 of 4.4).

#if LSF_TEST_MODE

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy, memcmp, explicit_bzero

#include "io.h"
#include "os.h"

#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

#include "constants.h"
#include "globals.h"
#include "helper/send_response.h"
#include "op/op.h"
#include "platform/seed.h"
#include "sw.h"
#include "test_cmds.h"

enum {
    TINS_INFO = 0x01,
    TINS_KEYGEN = 0x02,
    TINS_GET_PUBKEY = 0x03,
    TINS_SIGN = 0x04,
    TINS_GET_SIG = 0x05,
    TINS_GET_STATS = 0x06,
    TINS_NOP = 0x08,
    TINS_RESET = 0x0A,
#if LSF_FAULT_HOOK
    TINS_FAULT = 0x0B,
#endif
    TINS_GET_SCHED_STATS = 0x0C,
    TINS_SET_SLICE = 0x0D,
    TINS_DERIVE_PROBE = 0x0E,
};

// A step budget of the host: at most 230,000 permutations. One step then does at most the budget and one run's
// overshoot, LSF_KG_OVER (30) in key generation, LSF_RUN_OVER (14) in signing, or a whole sub-step of at most
// LSF_ATOM_POST (865) (the slice rule, lsf_dev.h): 230,030 x 174 us (a permutation of a key-generation slice
// measured with the P99r app) = 40.0 s.
#define STEP_BUDGET_MAX 230000u
LSF_STATIC_ASSERT(LSF_SLICE <= STEP_BUDGET_MAX, the_apps_own_slice_is_under_the_cap);
LSF_STATIC_ASSERT(STEP_BUDGET_MAX + LSF_KG_OVER <= 245500u && LSF_RUN_OVER <= LSF_KG_OVER
                      && LSF_ATOM_POST <= STEP_BUDGET_MAX && LSF_ATOM_KEYGEN <= STEP_BUDGET_MAX,
                  one_apdu_is_at_most_245500_permutations);

#define FLAG_TEST_MODE   0x01
#define FLAG_NO_COUNTER  0x04  // a READY key without a valid counter record: not loaded (LSF_LOAD_RING, _SIGNED)
#define FLAG_KEYGEN_RUNS 0x08
#define FLAG_SIGN_RUNS   0x10
#define FLAG_SIG_READY   0x20
#define FLAG_OTHER_MODE  0x40  // the stored key was made by another build mode: not loaded
#define FLAG_BAD_TREE    0x80  // the stored subtree failed its check at load: not loaded

#define INFO_BYTES 22u

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | p[3];
}

// The budget of a step: the app's own slice, or 4 bytes of data, 1 to STEP_BUDGET_MAX (a larger one is refused, not
// clamped). Returns SWO_SUCCESS or the status word to send.
static uint16_t step_budget(const command_t *cmd, uint32_t *budget) {
    *budget = LSF_SLICE;
    if (cmd->lc == 0) {
        return SWO_SUCCESS;
    }
    if (cmd->lc == 4 && read_be32(cmd->data) != 0) {
        if (read_be32(cmd->data) > STEP_BUDGET_MAX) {
            return SW_OVER_CAP;
        }
        *budget = read_be32(cmd->data);
        return SWO_SUCCESS;
    }
    return SWO_WRONG_LENGTH;
}

// P1 and P2 as given, no data. Otherwise the status word is sent (into *sent) and false returned.
static bool plain_command(const command_t *cmd, uint8_t p1, uint8_t p2, int *sent) {
    if (cmd->p1 != p1 || cmd->p2 != p2) {
        *sent = io_send_sw(SWO_INCORRECT_P1_P2);
        return false;
    }
    if (cmd->lc != 0) {
        *sent = io_send_sw(SWO_WRONG_LENGTH);
        return false;
    }
    return true;
}

// 1 more / 0 done, the permutations of this APDU and of the operation.
static int send_progress(int result, uint32_t apdu_perms) {
    uint8_t out[9];
    if (result != LSF_OK && result != LSF_MORE) {
        return io_send_sw(sw_of(result, REQ_NONE));
    }
    out[0] = (uint8_t) result;
    put_be32(out + 1, apdu_perms);
    put_be32(out + 5, G_dev.perms_total);
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

// The key state refreshed (its seed check costs permutations of its own), then the answer with the permutations of
// the step alone, as app 0.7.0 counted them.
static int refresh_and_send(int result, uint32_t apdu_perms) {
    key_state_refresh();
    return send_progress(result, apdu_perms);
}

static uint8_t info_flags(void) {
    uint8_t f = FLAG_TEST_MODE;
    if (G_dev.load_error == LSF_LOAD_RING || G_dev.load_error == LSF_LOAD_RING_SIGNED) {
        f |= FLAG_NO_COUNTER;
    }
    if (G_dev.op == LSF_OP_KEYGEN) {
        f |= FLAG_KEYGEN_RUNS;
    }
    if (G_dev.op == LSF_OP_SIGN) {
        f |= FLAG_SIGN_RUNS;
    }
    if (G_dev.op == LSF_OP_SIG_READY) {
        f |= FLAG_SIG_READY;
    }
    if (G_dev.load_error == LSF_LOAD_MODE) {
        f |= FLAG_OTHER_MODE;
    }
    if (G_dev.load_error == LSF_LOAD_TREE) {
        f |= FLAG_BAD_TREE;
    }
    return f;
}

static int handle_info(void) {
    static const uint8_t params[11] = {LSF_N, LSF_HTOP,  LSF_H1,     LSF_H0,       LSF_K,     LSF_A,
                                       LSF_V, LSF_CHAIN, LSF_T >> 8, LSF_T & 0xFF, LSF_KEPT_B};
    uint8_t              out[INFO_BYTES];
    out[0] = MAJOR_VERSION;
    out[1] = MINOR_VERSION;
    out[2] = PATCH_VERSION;
    memcpy(out + 3, params, sizeof(params));
    out[14] = G_dev.key_status;
    put_be32(out + 15, G_dev.key_status == LSF_KEY_READY ? G_dev.count : 0);
    out[19] = info_flags();
    out[20] = (uint8_t) G_dev.kg_pages;
    out[21] = (uint8_t) LSF_CM_FLAGS;
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

static int handle_keygen(const command_t *cmd) {
    uint32_t before = g_lsf_perms, budget;
    int      result;
    uint16_t sw;
    uint8_t  seed[LSF_SEED_BYTES];
    if (cmd->p1 == 0) {
        op_wipe();  // a command that starts an operation (rule 5 of 4.4): first, whatever is then refused
    }
    if (cmd->p2 != 0) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    if (cmd->p1 == 0) {
        if (cmd->lc != LSF_SEED_BYTES) {
            // A TEST build never makes a key from a device secret.
            return io_send_sw(cmd->lc == 0 ? SW_NOT_AVAILABLE : SWO_WRONG_LENGTH);
        }
        memcpy(seed, cmd->data, LSF_SEED_BYTES);
        result = lsf_dev_keygen_begin(&G_dev, seed);
        explicit_bzero(seed, sizeof(seed));
        before = 0;  // the begin restarts the count
        if (result == LSF_MORE) {
            result = lsf_dev_keygen_step(&G_dev, LSF_SLICE);
        }
        return refresh_and_send(result, g_lsf_perms - before);
    }
    if (cmd->p1 != 1) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    sw = step_budget(cmd, &budget);
    if (sw != SWO_SUCCESS) {
        return io_send_sw(sw);
    }
    result = LSF_MORE;
    if (G_dev.op != LSF_OP_KEYGEN && G_dev.key_status == LSF_KEY_KEYGEN) {
        // An interrupted key generation (after a restart): resumed with the stored seed.
        if (lsf_dev_stored_seed(&G_dev, seed)) {
            result = lsf_dev_keygen_resume(&G_dev, seed);
        } else {
            result = LSF_ERR_STORE;
        }
        explicit_bzero(seed, sizeof(seed));
    }
    if (result == LSF_MORE) {
        result = lsf_dev_keygen_step(&G_dev, budget);
    }
    return refresh_and_send(result, g_lsf_perms - before);
}

static int handle_sign(const command_t *cmd) {
    uint32_t before = g_lsf_perms, budget;
    int      result;
    if (cmd->p1 == 0) {
        op_wipe();  // a command that starts an operation (rule 5 of 4.4): first, whatever is then refused
    }
    if (cmd->p2 != 0 || cmd->p1 > 1) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    if (cmd->p1 == 0) {
        uint8_t m[LSF_MSG_BYTES];
        uint8_t seed[LSF_SEED_BYTES];
        if (cmd->lc != LSF_MSG_BYTES) {
            return io_send_sw(SWO_WRONG_LENGTH);
        }
        memcpy(m, cmd->data, LSF_MSG_BYTES);
        // The stored seed (a TEST build keeps the host's seed in the header); without a key the begin refuses
        // before it looks at the seed.
        (void) lsf_dev_stored_seed(&G_dev, seed);
        result = lsf_dev_sign_begin(&G_dev, seed, m);
        explicit_bzero(seed, sizeof(seed));
        before = 0;  // the begin restarts the count
        if (result == LSF_MORE) {
            // Headless and self-approved: the token and the same message, at once (4.5).
            result = lsf_dev_sign_approve(&G_dev, LSF_APPROVE_TOKEN, m);
            if (result == LSF_OK) {
                result = lsf_dev_sign_step(&G_dev, LSF_SLICE);
            }
        }
        explicit_bzero(m, sizeof(m));
    } else {
        uint16_t sw = step_budget(cmd, &budget);
        if (sw != SWO_SUCCESS) {
            return io_send_sw(sw);
        }
        result = lsf_dev_sign_step(&G_dev, budget);
    }
    return refresh_and_send(result, g_lsf_perms - before);
}

static int handle_get_sig(const command_t *cmd) {
    // Only a signature that passed verification, the approval and the counted release can be read.
    const uint8_t *sig = lsf_dev_signature(&G_dev);
    uint32_t       off = (uint32_t) cmd->p1 * SIG_CHUNK;
    uint32_t       len;
    if (off >= LSF_SIG_BYTES || cmd->p2 != 0) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    if (cmd->lc != 0) {
        return io_send_sw(SWO_WRONG_LENGTH);
    }
    if (sig == NULL) {
        return io_send_sw(SW_SEQUENCE);
    }
    len = LSF_SIG_BYTES - off;
    return io_send_response_pointer(sig + off, len > SIG_CHUNK ? SIG_CHUNK : len, SWO_SUCCESS);
}

static int handle_stats(void) {
    uint8_t out[4 + 4 * LSF_PH_N];
    put_be32(out, G_dev.perms_total);
    for (uint32_t i = 0; i < LSF_PH_N; i++) {
        put_be32(out + 4 + 4 * i, G_dev.perms_phase[i]);
    }
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

// The scheduler's statistics of the last operation driven by the screen (op/op.c).
static int handle_sched_stats(void) {
    const op_sched_stats_t *st = op_sched_stats();
    const uint32_t          v[8] = {st->ticks_pre,   st->slices_pre, st->perms_pre, st->ticks_post,
                                    st->slices_post, st->perms_post, st->max_pre,   st->max_post};
    uint8_t                 out[4 * 8];
    for (uint32_t i = 0; i < 8u; i++) {
        put_be32(out + 4 * i, v[i]);
    }
    return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
}

// The review and finish budgets of the scheduler, in RAM (the calibration of doc/DESIGN.md 7.3 without a rebuild).
static int handle_set_slice(const command_t *cmd) {
    if (cmd->p1 != 0 || cmd->p2 != 0) {
        return io_send_sw(SWO_INCORRECT_P1_P2);
    }
    if (cmd->lc != 8) {
        return io_send_sw(SWO_WRONG_LENGTH);
    }
    if (!op_set_slices(read_be32(cmd->data), read_be32(cmd->data + 4))) {
        return io_send_sw(SW_OVER_CAP);
    }
    return io_send_sw(SWO_SUCCESS);
}

int lsf_test_dispatch(const command_t *cmd) {
    int sent = 0;
    switch (cmd->ins) {
        case TINS_INFO:
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            return handle_info();
        case TINS_NOP:
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            return io_send_sw(SWO_SUCCESS);
        case TINS_KEYGEN:
            return handle_keygen(cmd);
        case TINS_GET_PUBKEY: {
            uint8_t pk[LSF_PK_BYTES];
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            if (!lsf_dev_public_key(&G_dev, pk)) {
                return io_send_sw(SWO_CONDITIONS_NOT_SATISFIED);
            }
            return io_send_response_pointer(pk, sizeof(pk), SWO_SUCCESS);
        }
        case TINS_SIGN:
            return handle_sign(cmd);
        case TINS_GET_SIG:
            return handle_get_sig(cmd);
        case TINS_GET_STATS:
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            return handle_stats();
        case TINS_RESET:
            op_wipe();  // a command that starts an operation (rule 5 of 4.4): first, whatever is then refused
            if (cmd->p1 != 0 || cmd->p2 != 0) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            if (cmd->lc != 5 || memcmp(cmd->data, "RESET", 5) != 0) {
                return io_send_sw(SWO_WRONG_LENGTH);
            }
            lsf_dev_reset(&G_dev);
            key_state_refresh();
            return io_send_sw(SWO_SUCCESS);
        case TINS_GET_SCHED_STATS:
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            return handle_sched_stats();
        case TINS_SET_SLICE:
            return handle_set_slice(cmd);
        case TINS_DERIVE_PROBE: {
            uint8_t out[4];
            if (!plain_command(cmd, 0, 0, &sent)) {
                return sent;
            }
            put_be32(out, seed_probe());
            return io_send_response_pointer(out, sizeof(out), SWO_SUCCESS);
        }
#if LSF_FAULT_HOOK
        case TINS_FAULT:
            // Emulator only: arms the test fault injector for the next signature or key generation (lsf_dev.h,
            // LSF_FP_*).
            if (cmd->p2 != 0 || cmd->p1 >= LSF_FP_N) {
                return io_send_sw(SWO_INCORRECT_P1_P2);
            }
            if (cmd->lc != 0) {
                return io_send_sw(SWO_WRONG_LENGTH);
            }
            g_lsf_fault = cmd->p1;
            return io_send_sw(SWO_SUCCESS);
#endif
        default:
            return io_send_sw(SWO_INVALID_INS);
    }
}

#endif  // LSF_TEST_MODE
