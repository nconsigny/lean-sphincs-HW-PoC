// A fake of the signing engine (fake_engine.h): the interface of ledger-app/src/crypto/lsf_dev.h, scripted.

#include <string.h>  // memcpy, memcmp, memset

#include "fake_engine.h"
#include "fake_sdk.h"

#include "crypto/lsf.h"
#include "globals.h"  // G_dev

fake_engine_t g_fake_engine;
#define E g_fake_engine

void fake_engine_pk(const uint8_t seed[LSF_SEED_BYTES], uint8_t pk[LSF_PK_BYTES]) {
    for (uint32_t i = 0; i < LSF_N; i++) {
        pk[i] = (uint8_t) (seed[i] ^ 0xA5u);
        pk[LSF_N + i] = (uint8_t) (seed[LSF_SEED_BYTES - LSF_N + i] ^ 0x5Au);
    }
}

uint8_t fake_engine_sig_byte(const uint8_t m[LSF_MSG_BYTES], uint32_t i) {
    return (uint8_t) (m[i % LSF_MSG_BYTES] + 7u * i + (i >> 8));
}

void fake_engine_reset(void) {
    memset(&E, 0, sizeof(E));
    E.pre_slices = 3;
    E.post_slices = 2;
    E.kg_slices = 4;
    E.stored_seed_ok = true;
}

void fake_engine_ready_key(const uint8_t seed[LSF_SEED_BYTES], uint32_t count) {
    memcpy(E.key_seed, seed, LSF_SEED_BYTES);
    E.init_key_status = LSF_KEY_READY;
    E.init_load_error = LSF_LOAD_OK;
    E.init_count = count;
    lsf_dev_init(&G_dev);
    E.init_calls = 0;
}

static void note_lock(void) {
    if (fake_locked()) {
        E.calls_while_locked++;
    }
}

// What the engine's op_wipe does: the signature buffer, the operation state, the approval word, the seed.
static void op_clear(lsf_dev_t *d) {
    memset(d->sig, 0, sizeof(d->sig));
    memset(&d->u, 0, sizeof(d->u));
    d->approved = 0;
    memset(d->key.seed, 0, sizeof(d->key.seed));
    d->op = LSF_OP_NONE;
}

static bool has_header(const lsf_dev_t *d) {
    return d->key_status == LSF_KEY_READY || d->key_status == LSF_KEY_KEYGEN || d->load_error == LSF_LOAD_TREE
           || d->load_error == LSF_LOAD_RING || d->load_error == LSF_LOAD_RING_SIGNED;
}

void lsf_dev_init(lsf_dev_t *d) {
    uint8_t pk[LSF_PK_BYTES];
    E.init_calls++;
    memset(d, 0, sizeof(*d));
    d->key_status = E.init_key_status;
    d->load_error = E.init_load_error;
    if (d->load_error == LSF_LOAD_TREE || d->load_error == LSF_LOAD_RING || d->load_error == LSF_LOAD_RING_SIGNED) {
        d->key_status = LSF_KEY_NONE;
    }
    if (has_header(d)) {
        fake_engine_pk(E.key_seed, pk);
        memcpy(d->key.P, pk, LSF_N);
        memcpy(d->key.root, pk + LSF_N, LSF_N);
    }
    if (d->key_status == LSF_KEY_READY) {
        d->count = E.init_count;
        d->count_n = ~E.init_count;
    }
}

void lsf_dev_wipe(lsf_dev_t *d) {
    E.wipe_calls++;
    memset(d, 0, sizeof(*d));
}

void lsf_dev_abort(lsf_dev_t *d) {
    E.abort_calls++;
    op_clear(d);
}

int lsf_dev_seed_check(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    E.seed_check_calls++;
    note_lock();
    if (!has_header(d)) {
        return LSF_ERR_NO_KEY;
    }
    return memcmp(seed, E.key_seed, LSF_SEED_BYTES) == 0 ? LSF_OK : LSF_ERR_SEED;
}

bool lsf_dev_stored_seed(const lsf_dev_t *d, uint8_t out[LSF_SEED_BYTES]) {
    E.stored_seed_calls++;
#if LSF_SEED_STORED
    if (E.stored_seed_ok && (d->key_status == LSF_KEY_READY || d->key_status == LSF_KEY_KEYGEN)) {
        memcpy(out, E.key_seed, LSF_SEED_BYTES);
        return true;
    }
#else
    (void) d;
#endif
    memset(out, 0, LSF_SEED_BYTES);
    return false;
}

bool lsf_dev_public_key(const lsf_dev_t *d, uint8_t pk[LSF_PK_BYTES]) {
    if (d->key_status != LSF_KEY_READY) {
        memset(pk, 0, LSF_PK_BYTES);
        return false;
    }
    memcpy(pk, d->key.P, LSF_N);
    memcpy(pk + LSF_N, d->key.root, LSF_N);
    return true;
}

// ---- key generation ----

int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    uint8_t pk[LSF_PK_BYTES];
    E.kg_begin_calls++;
    note_lock();
    E.begin_seed_ptr = seed;
    memcpy(E.begin_seed, seed, LSF_SEED_BYTES);
    g_lsf_perms = 1;
    // A new header "key generation, 0 pages": the stored key is this seed's from now on.
    memcpy(E.key_seed, seed, LSF_SEED_BYTES);
    memset(d, 0, sizeof(*d));
    fake_engine_pk(seed, pk);
    memcpy(d->key.P, pk, LSF_N);
    memcpy(d->key.seed, seed, LSF_SEED_BYTES);
    d->key_status = LSF_KEY_KEYGEN;
    d->op = LSF_OP_KEYGEN;
    E.kg_done = 0;
    E.init_key_status = LSF_KEY_KEYGEN;  // what a restart would load
    E.init_load_error = LSF_LOAD_OK;
    return LSF_MORE;
}

int lsf_dev_keygen_resume(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    E.kg_resume_calls++;
    note_lock();
    E.begin_seed_ptr = seed;
    memcpy(E.begin_seed, seed, LSF_SEED_BYTES);
    if (E.kg_resume_result != 0) {
        return E.kg_resume_result;
    }
    if (d->key_status != LSF_KEY_KEYGEN || d->op != LSF_OP_NONE) {
        return LSF_ERR_SEQUENCE;
    }
    if (memcmp(seed, E.key_seed, LSF_SEED_BYTES) != 0) {
        return LSF_ERR_SEED;
    }
    op_clear(d);
    memcpy(d->key.seed, seed, LSF_SEED_BYTES);
    d->op = LSF_OP_KEYGEN;
    return LSF_MORE;
}

int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget) {
    uint8_t pk[LSF_PK_BYTES];
    E.kg_step_calls++;
    E.last_budget = budget;
    note_lock();
    if (d->op != LSF_OP_KEYGEN || d->key_status != LSF_KEY_KEYGEN) {
        if (lsf_dev_signature(d) == NULL) {
            op_clear(d);
        }
        return LSF_ERR_SEQUENCE;
    }
    g_lsf_perms += budget;
    if (E.kg_fail_at_slice != 0 && E.kg_step_calls == E.kg_fail_at_slice) {
        op_clear(d);  // an error wipes the seed and the page buffer; the header stays "key generation"
        return E.kg_fail_result;
    }
    if (E.kg_done < E.kg_slices) {
        E.kg_done++;
        d->kg_pages = E.kg_done;
        return LSF_MORE;
    }
    op_clear(d);
    fake_engine_pk(E.key_seed, pk);
    memcpy(d->key.root, pk + LSF_N, LSF_N);
    d->key_status = LSF_KEY_READY;
    d->count = 0;
    d->count_n = ~0u;
    E.init_key_status = LSF_KEY_READY;
    E.init_count = 0;
    return LSF_OK;
}

uint32_t lsf_dev_keygen_progress(const lsf_dev_t *d) {
    uint32_t p;
    if (d->key_status == LSF_KEY_READY) {
        return 1000;
    }
    if (d->key_status != LSF_KEY_KEYGEN) {
        return 0;
    }
    p = E.kg_done * 1000u / (E.kg_slices + 1u);
    return p > 999u ? 999u : p;
}

// ---- signing ----

int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES], const uint8_t m[LSF_MSG_BYTES]) {
    uint8_t s[LSF_SEED_BYTES], mm[LSF_MSG_BYTES];
    E.begin_calls++;
    note_lock();
    E.begin_seed_ptr = seed;
    memcpy(E.begin_seed, seed, LSF_SEED_BYTES);
    memcpy(E.begin_m, m, LSF_MSG_BYTES);
    if (E.begin_result != 0) {
        return E.begin_result;
    }
    if (d->load_error == LSF_LOAD_RING || d->load_error == LSF_LOAD_RING_SIGNED) {
        return LSF_ERR_STORE;
    }
    if (d->key_status != LSF_KEY_READY || d->op == LSF_OP_KEYGEN) {
        return LSF_ERR_NO_KEY;
    }
    if (d->count >= LSF_LIFETIME) {
        return LSF_ERR_LIFETIME;
    }
    if (memcmp(seed, E.key_seed, LSF_SEED_BYTES) != 0) {
        return LSF_ERR_SEED;
    }
    memcpy(s, seed, sizeof(s));
    memcpy(mm, m, sizeof(mm));
    op_clear(d);
    memcpy(d->key.seed, s, LSF_SEED_BYTES);
    memcpy(d->u.s.m, mm, LSF_MSG_BYTES);
    d->op = LSF_OP_SIGN;
    g_lsf_perms = 2;
    E.working_slices = 0;
    return LSF_MORE;
}

int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget) {
    uint32_t total = E.pre_slices + E.post_slices;
    E.step_calls++;
    E.last_budget = budget;
    note_lock();
    if (E.step_result != 0) {
        return E.step_result;
    }
    if (d->op != LSF_OP_SIGN) {
        if (lsf_dev_signature(d) == NULL) {
            op_clear(d);
        }
        return LSF_ERR_SEQUENCE;
    }
    if (d->approved != LSF_APPROVED && E.working_slices >= E.pre_slices) {
        return LSF_WAIT;  // a no-op: no permutation
    }
    E.working_slices++;
    g_lsf_perms += budget;
    if (E.fail_at_slice != 0 && E.working_slices == E.fail_at_slice) {
        op_clear(d);  // an error wipes everything of the operation
        return E.fail_result;
    }
    if (E.working_slices <= total) {
        return LSF_MORE;
    }
    // Verified, approved, counted: the signature can be read; the seed and the working values are wiped.
    for (uint32_t i = 0; i < LSF_SIG_BYTES; i++) {
        d->sig[i] = fake_engine_sig_byte(d->u.s.m, i);
    }
    memset(d->key.seed, 0, sizeof(d->key.seed));
    memset(&d->u, 0, sizeof(d->u));
    d->count++;
    d->count_n = ~d->count;
    E.init_count = d->count;
    d->op = LSF_OP_SIG_READY;
    if (E.ok_unreadable) {
        d->approved = 0;
    }
    E.seq_ok = g_fake_seq;
    if (fake_locked()) {
        E.ok_while_locked = true;
    }
    return LSF_OK;
}

int lsf_dev_sign_approve(lsf_dev_t *d, uint32_t token, const uint8_t m[LSF_MSG_BYTES]) {
    E.approve_calls++;
    note_lock();
    E.approve_token = token;
    E.approve_m_ptr = m;
    memcpy(E.approve_m, m, LSF_MSG_BYTES);
    if (E.approve_result != 0) {
        return E.approve_result;
    }
    if (d->op != LSF_OP_SIGN) {
        return LSF_ERR_SEQUENCE;
    }
    if (token != LSF_APPROVE_TOKEN || memcmp(m, d->u.s.m, LSF_MSG_BYTES) != 0) {
        op_clear(d);
        return LSF_ERR_FAULT;
    }
    d->approved = token ^ (LSF_APPROVE_TOKEN ^ LSF_APPROVED);
    return LSF_OK;
}

uint32_t lsf_dev_sign_progress(const lsf_dev_t *d) {
    uint32_t p;
    if (d->op == LSF_OP_SIG_READY && lsf_dev_signature(d) != NULL) {
        return 1000;
    }
    if (d->op != LSF_OP_SIGN) {
        return 0;
    }
    p = E.working_slices * 1000u / (E.pre_slices + E.post_slices + 1u);
    return p > 999u ? 999u : p;
}

const uint8_t *lsf_dev_signature(const lsf_dev_t *d) {
    E.signature_calls++;
    if (d->op != LSF_OP_SIG_READY || d->approved != LSF_APPROVED) {
        return NULL;
    }
    return d->sig;
}

#if LSF_TEST_MODE
void lsf_dev_reset(lsf_dev_t *d) {
    memset(d, 0, sizeof(*d));
    E.init_key_status = LSF_KEY_NONE;
    E.init_load_error = LSF_LOAD_OK;
    E.init_count = 0;
    E.kg_done = 0;
}
#endif

// The two store functions the engine asks of the platform are the app's own (platform/store.c), over the fake NVM.
