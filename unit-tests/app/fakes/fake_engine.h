#pragma once

// A fake of the signing engine for the tests of the application shell (doc/DESIGN.md 12.2): every entry of
// ledger-app/src/crypto/lsf_dev.h, with the results a test scripts, recording what the shell hands over (the
// seed, the message, the token, the budgets) and whether it called while the device was locked. It keeps the
// public fields of lsf_dev_t as the engine does (op, key_status, load_error, count, the approval word), so that
// what the shell reads of them is as on the device. It computes nothing; "permutations" are counted as the
// engine's clock g_lsf_perms would, by the numbers a test scripts.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "crypto/lsf_dev.h"

typedef struct {
    // ---- the stored key (what lsf_dev_init loads) ----
    uint8_t  init_key_status;  // LSF_KEY_*
    uint8_t  init_load_error;  // LSF_LOAD_*
    uint32_t init_count;
    uint8_t  key_seed[LSF_SEED_BYTES];  // the seed that derives the stored P (lsf_dev_seed_check, the begins)
    bool     stored_seed_ok;            // lsf_dev_stored_seed: the header's seed can be read (stored-seed builds)
    // ---- a signature, scripted ----
    uint32_t pre_slices;     // slices that answer LSF_MORE before LSF_WAIT (default 3)
    uint32_t post_slices;    // slices that answer LSF_MORE after approval, before LSF_OK (default 2)
    uint32_t fail_at_slice;  // the n-th working slice of the signature answers fail_result (0: none)
    int      fail_result;
    int      begin_result;    // 0: as the engine decides; else this result, with nothing begun
    int      approve_result;  // 0: as the engine decides; else this result
    int      step_result;     // 0: as scripted above; else every step answers this (and nothing changes)
    bool     ok_unreadable;   // LSF_OK without a signature that can be read (a disturbed engine)
    // ---- a key generation, scripted ----
    uint32_t kg_slices;         // slices that answer LSF_MORE before LSF_OK (default 4)
    uint32_t kg_fail_at_slice;  // the n-th slice of this run answers kg_fail_result (0: none)
    int      kg_fail_result;
    int      kg_resume_result;  // 0: as the engine decides; else this result
    // ---- recorded ----
    uint32_t       init_calls, wipe_calls, abort_calls, seed_check_calls, stored_seed_calls;
    uint32_t       begin_calls, step_calls, approve_calls, signature_calls;
    uint32_t       kg_begin_calls, kg_resume_calls, kg_step_calls;
    uint32_t       working_slices;      // steps of the current signature that did work
    uint32_t       kg_done;             // slices of the key generation done (kept across an abort, as pages in flash)
    uint32_t       calls_while_locked;  // begins, steps, approvals and seed checks made while the device was locked
    uint8_t        begin_seed[LSF_SEED_BYTES];  // the seed of the last begin (signature or key generation) or resume
    const uint8_t *begin_seed_ptr;
    uint8_t        begin_m[LSF_MSG_BYTES];
    uint32_t       approve_token;
    uint8_t        approve_m[LSF_MSG_BYTES];
    const uint8_t *approve_m_ptr;
    uint32_t       last_budget;      // the budget of the last step (signature or key generation)
    uint32_t       seq_ok;           // g_fake_seq when a step answered LSF_OK
    bool           ok_while_locked;  // a step answered LSF_OK while the device was locked
} fake_engine_t;
extern fake_engine_t g_fake_engine;

/** Clears the records and the script; no key in the store. */
void fake_engine_reset(void);
/** A ready key of `seed` with `count` signatures in the store (and loaded into G_dev). */
void fake_engine_ready_key(const uint8_t seed[LSF_SEED_BYTES], uint32_t count);
/** The public key the fake gives for a seed: P = seed[0..18) xor 0xA5, root = seed[14..32) xor 0x5A. */
void fake_engine_pk(const uint8_t seed[LSF_SEED_BYTES], uint8_t pk[LSF_PK_BYTES]);
/** The byte i of the signature the fake releases for a message. */
uint8_t fake_engine_sig_byte(const uint8_t m[LSF_MSG_BYTES], uint32_t i);
