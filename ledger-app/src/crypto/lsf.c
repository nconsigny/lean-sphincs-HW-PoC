// leanSphincs as lean-sphincs commit 898685d defines it: hashes, scheme pieces and the verifier (lsf.h).
// Every function computes what tests/signer/ref.py computes (that commit's evm/sphincs.py, verbatim);
// tests/signer/kat.py checks each against it.

#include <string.h>

#include "keccak.h"
#include "lsf.h"

uint32_t g_lsf_perms;

// The frame FIPS 205 puts before a message signed under a context: 0x00 || len(context) || context. The
// context names the parameter set.
static const uint8_t FRAME[LSF_FRAME_BYTES] = {0x00, 0x28, 'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S', ':',
                                               'n',  '1',  '8', ':', 'h', '5', '.', '5', '.', '1', '8', ':', 'k', '1',
                                               '6',  'a',  '1', '0', 'w', '1', '6', 'v', '3', '6', 'T', '3', '4', '0'};

#define PAD_KECCAK 0x01u
#define PAD_SHAKE  0x1Fu

const uint8_t *lsf_frame(void) {
    return FRAME;
}

// Word-wise wipe of secrets left in buffers (volatile: not removed by the compiler).
static void wipe_words(uint32_t *p, uint32_t n) {
    volatile uint32_t *v = p;
    while (n-- > 0) {
        *v++ = 0;
    }
}

// Zeroes `bytes` of stack below the caller's frame: what the hashes of a step left there (states,
// secrets, chain values). Called by lsf_dev at the end of every operation step.
__attribute__((noinline)) void lsf_stack_scrub(void) {
    uint32_t pad[LSF_SCRUB_BYTES / 4];
    wipe_words(pad, LSF_SCRUB_BYTES / 4);
}

void lsf_wipe(void *p, uint32_t len) {
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (len-- > 0) {
        *v++ = 0;
    }
}

static void copy_bytes(uint8_t *dst, const uint8_t *src, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
}

static void zero_words(uint32_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        p[i] = 0;
    }
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

// ADRS: layer (1) | tree (8) | type (1) | key pair (4) | word2 (4) | word3 (4), big-endian.
void lsf_adrs(uint8_t out[LSF_ADRS_BYTES], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair,
              uint32_t word2, uint32_t word3) {
    out[0] = (uint8_t) layer;
    put_be32(out + 1, 0);  // the high 4 bytes of the 8-byte tree field
    put_be32(out + 5, tree);
    out[9] = (uint8_t) type;
    put_be32(out + 10, keypair);
    put_be32(out + 14, word2);
    put_be32(out + 18, word3);
}

// ---- Templates: one-block hashes with a fixed head ----
//
// The block of a Th is P (bytes 0 .. 17) | layer (18) | tree (19 .. 26) | type (27) | key pair (28 .. 31) |
// word2 (32 .. 35) | word3 (36 .. 39) | x (40 ..). Bytes 0 .. 31 are four whole lanes, the template's; a call
// fills the words from TPL_W0 on.
#define TPL_HEAD 32u  // bytes of the block a template fixes
#define TPL_W0   (TPL_HEAD / 4u)  // the first word of a call
LSF_STATIC_ASSERT(TPL_HEAD == LSF_N + 14u && TPL_HEAD % 8u == 0u && TPL_HEAD + 8u == LSF_HEAD_BYTES,
                  a_template_is_p_and_the_address_up_to_the_key_pair);

// The state of a block whose words [w0, w0 + nw) are left zero (the caller's), `blk` the other bytes with
// their padding.
static void tpl_from_block(lsf_tpl_t *t, uint32_t blk[34], uint32_t w0, uint32_t nw) {
    zero_words(blk + w0, nw);
    zero_words(t->s, 50);
    keccak_absorb(t->s, blk, 34);
}

// XORs var into words [w0, w0 + nw) (zero in the template; w0 and nw even), permutes from the template,
// clears those words again and writes out_len <= 32 bytes of output.
static void tpl_run(lsf_tpl_t *t, uint32_t w0, const uint32_t *var, uint32_t nw, uint8_t *out, uint32_t out_len) {
    uint32_t st[50];
    uint32_t o[8];
    keccak_absorb(t->s + w0, var, nw);
    keccak_permute_from(st, t->s);
    g_lsf_perms++;
    zero_words(t->s + w0, nw);
    keccak_squeeze(o, st, ((out_len + 3u) / 4u + 1u) & ~1u);
    copy_bytes(out, (const uint8_t *) o, out_len);
    // st and o are not wiped here: lsf_dev scrubs the stack after every step (lsf_stack_scrub).
}

void lsf_tpl_init(lsf_tpl_t *t, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type,
                  uint32_t keypair) {
    uint32_t blk[34];
    uint8_t *b = (uint8_t *) blk;
    uint8_t  adrs[LSF_ADRS_BYTES];
    zero_words(blk, 34);
    lsf_adrs(adrs, layer, tree, type, keypair, 0, 0);
    copy_bytes(b, P, LSF_N);
    copy_bytes(b + LSF_N, adrs, TPL_HEAD - LSF_N);  // bytes 18 .. 31: layer, tree, type, key pair
    b[135] ^= 0x80;
    tpl_from_block(t, blk, TPL_W0, 32u - TPL_W0);  // words 8 .. 31; the padding bit is in word 33
}

// The words of a call: word2 | word3 | x | 0x01, x_len 18 or 36 (8 or 12 words).
void lsf_th1(lsf_tpl_t *t, uint32_t word2, uint32_t word3, const uint8_t x[LSF_N], uint8_t out[LSF_N]) {
    uint32_t var[8];
    uint8_t *v = (uint8_t *) var;
    zero_words(var, 8);
    put_be32(v, word2);
    put_be32(v + 4, word3);
    copy_bytes(v + 8, x, LSF_N);
    v[8 + LSF_N] = PAD_KECCAK;
    tpl_run(t, TPL_W0, var, 8, out, LSF_N);
}

void lsf_th2(lsf_tpl_t *t, uint32_t word2, uint32_t word3, const uint8_t x[2 * LSF_N], uint8_t out[LSF_N]) {
    uint32_t var[12];
    uint8_t *v = (uint8_t *) var;
    zero_words(var, 12);
    put_be32(v, word2);
    put_be32(v + 4, word3);
    copy_bytes(v + 8, x, 2 * LSF_N);
    v[8 + 2 * LSF_N] = PAD_KECCAK;
    tpl_run(t, TPL_W0, var, 12, out, LSF_N);
}

// ---- The sponge, for longer inputs ----

void lsf_sponge_init(lsf_sponge_t *c) {
    zero_words(c->s, 50);
    zero_words(c->blk, 34);
    c->used = 0;
}

void lsf_sponge_absorb(lsf_sponge_t *c, const uint8_t *in, uint32_t len) {
    uint8_t *b = (uint8_t *) c->blk;
    if (c->used >= LSF_RATE) {
        return;  // not a sponge lsf_sponge_init made; never write outside the block
    }
    while (len > 0) {
        uint32_t take = LSF_RATE - c->used;
        if (take > len) {
            take = len;
        }
        copy_bytes(b + c->used, in, take);
        c->used += take;
        in += take;
        len -= take;
        if (c->used == LSF_RATE) {
            keccak_absorb(c->s, c->blk, 34);
            keccak_permute(c->s);
            g_lsf_perms++;
            zero_words(c->blk, 34);
            c->used = 0;
        }
    }
}

void lsf_sponge_final(lsf_sponge_t *c, uint8_t pad, uint8_t *out, uint32_t out_len) {
    uint8_t *b = (uint8_t *) c->blk;
    uint32_t o[34];
    if (out_len > LSF_RATE) {
        out_len = LSF_RATE;
    }
    if (c->used < LSF_RATE) {
        b[c->used] ^= pad;
    }
    b[135] ^= 0x80;
    keccak_absorb(c->s, c->blk, 34);
    keccak_permute(c->s);
    g_lsf_perms++;
    keccak_squeeze(o, c->s, ((out_len + 3u) / 4u + 1u) & ~1u);
    copy_bytes(out, (const uint8_t *) o, out_len);
    wipe_words(o, 34);
    wipe_words(c->s, 50);
    wipe_words(c->blk, 34);
    c->used = 0;
}

void lsf_sponge_adrs(lsf_sponge_t *c, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type,
                     uint32_t keypair, uint32_t word2, uint32_t word3) {
    uint8_t adrs[LSF_ADRS_BYTES];
    lsf_sponge_init(c);
    lsf_sponge_absorb(c, P, LSF_N);
    lsf_adrs(adrs, layer, tree, type, keypair, word2, word3);
    lsf_sponge_absorb(c, adrs, LSF_ADRS_BYTES);
}

// ---- Secrets: SHAKE256(head || ADRS || seed), read over several blocks ----

#if LSF_FAULT_HOOK
uint32_t g_lsf_fault_secrets;  // test only (lsf.h)
uint32_t g_lsf_fault_absorb;   // test only (lsf.h)
#endif

// Absorbs the 72 bytes (one block, with SHAKE256's padding) and permutes: `bytes` of output can then be
// read. `head` is P, or the tag of the key derivation in P's place.
static void xof_begin(lsf_secrets_t *x, const uint8_t head[LSF_N], const uint8_t seed[LSF_SEED_BYTES], uint32_t layer,
                      uint32_t tree, uint32_t type, uint32_t keypair, uint32_t word2, uint32_t word3, uint32_t bytes) {
    uint32_t blk[34];
    uint8_t *b = (uint8_t *) blk;
    zero_words(blk, 34);
    copy_bytes(b, head, LSF_N);
    lsf_adrs(b + LSF_N, layer, tree, type, keypair, word2, word3);
    copy_bytes(b + LSF_HEAD_BYTES, seed, LSF_SEED_BYTES);
    b[LSF_HEAD_BYTES + LSF_SEED_BYTES] = PAD_SHAKE;
    b[135] ^= 0x80;
#if LSF_FAULT_HOOK
    if (g_lsf_fault_absorb != 0 && --g_lsf_fault_absorb == 0) {
        b[LSF_HEAD_BYTES] ^= 1u;  // one bit of the seed in the block this call absorbs
    }
#endif
    zero_words(x->s, 50);
    keccak_absorb(x->s, blk, 34);
    keccak_permute(x->s);
    g_lsf_perms++;
    wipe_words(blk, 34);
    x->pos = 0;
    x->left = bytes;
}

// The next len bytes of the output: a permutation whenever a block is used up. The caller has checked
// x->pos <= 136 and len <= x->left.
static void xof_read(lsf_secrets_t *x, uint8_t *out, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        if (x->pos == LSF_RATE) {
            keccak_permute(x->s);
            g_lsf_perms++;
            x->pos = 0;
        }
        out[i] = (uint8_t) keccak_get_byte(x->s, x->pos);
        x->pos++;
    }
    x->left -= len;
}

void lsf_secrets_wipe(lsf_secrets_t *x) {
    wipe_words(x->s, 50);
    x->pos = 0;
    x->left = 0;
}

void lsf_secrets_init(lsf_secrets_t *x, const uint8_t P[LSF_N], const uint8_t seed[LSF_SEED_BYTES], uint32_t layer,
                      uint32_t tree, uint32_t type, uint32_t keypair, uint32_t word2, uint32_t word3, uint32_t count) {
    xof_begin(x, P, seed, layer, tree, type, keypair, word2, word3, count <= LSF_SECRETS_MAX ? count * LSF_N : 0);
}

void lsf_wots_secrets(lsf_secrets_t *x, const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf) {
    lsf_secrets_init(x, k->P, k->seed, layer, tree, LSF_AT_WOTS_PRF, leaf, 0, 0, LSF_V);
}

void lsf_fors_secrets(lsf_secrets_t *x, const lsf_key_t *k, uint32_t tree, uint32_t leaf, uint32_t c) {
    lsf_secrets_init(x, k->P, k->seed, 0, tree, LSF_AT_FORS_PRF, leaf, 0, c << LSF_A, 1u << LSF_A);
}

bool lsf_secrets_next(lsf_secrets_t *x, uint8_t out[LSF_N]) {
    if (x->pos > LSF_RATE || x->left < LSF_N || x->left > LSF_SECRETS_MAX * LSF_N) {
        lsf_secrets_wipe(x);
        lsf_wipe(out, LSF_N);
        return false;
    }
#if LSF_FAULT_HOOK
    if (g_lsf_fault_secrets != 0 && --g_lsf_fault_secrets == 0) {
        x->s[0] ^= 1u;  // bit 0 of byte 0 of the block, in either representation of the state (keccak.h)
    }
#endif
    xof_read(x, out, LSF_N);
    if (x->left == 0) {
        lsf_secrets_wipe(x);  // the last secret: nothing of the call stays
    }
    return true;
}

// ---- Keys ----

void lsf_keys(lsf_key_t *k, const uint8_t seed[LSF_SEED_BYTES]) {
    // "leanSPHINCS", six zero bytes, the profile: in P's place
    static const uint8_t tag[LSF_N] = {'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N',
                                       'C', 'S', 0,   0,   0,   0,   0,   0,   LSF_KEPT_B};
    lsf_secrets_t        x;
    copy_bytes(k->seed, seed, LSF_SEED_BYTES);
    xof_begin(&x, tag, seed, 0, 0, LSF_AT_KEYS, 0, 0, 0, LSF_N + LSF_PRF_BYTES);
    xof_read(&x, k->P, LSF_N);
    xof_read(&x, k->prf, LSF_PRF_BYTES);
    lsf_secrets_wipe(&x);
}

void lsf_surrogates(const lsf_key_t *k, uint8_t out[LSF_SURROGATES * LSF_N]) {
    lsf_secrets_t x;
    lsf_secrets_init(&x, k->P, k->seed, LSF_LAYERS - 1u, 0, LSF_AT_SURROGATE, 0, 0, 0, LSF_SURROGATES);
    for (uint32_t j = 0; j < LSF_SURROGATES; j++) {
        lsf_secrets_next(&x, out + j * LSF_N);
    }
    lsf_secrets_wipe(&x);
}

void lsf_top_root(const uint8_t P[LSF_N], const uint8_t kept_root[LSF_N], const uint8_t sur[LSF_SURROGATES * LSF_N],
                  uint8_t root[LSF_N]) {
    lsf_tpl_t t;
    uint8_t   lr[2 * LSF_N];
    lsf_tpl_init(&t, P, LSF_LAYERS - 1u, 0, LSF_AT_TREE, 0);
    copy_bytes(lr, kept_root, LSF_N);
    // The kept subtree starts at leaf 0: at every level above it, it is the left child, node 0.
    for (uint32_t j = 0; j < LSF_SURROGATES; j++) {
        copy_bytes(lr + LSF_N, sur + j * LSF_N, LSF_N);
        lsf_th2(&t, LSF_KEPT_B + j + 1u, 0, lr, lr);
    }
    copy_bytes(root, lr, LSF_N);
}

// ---- WOTS+C ----

uint32_t lsf_digits(const uint8_t h[LSF_N], uint8_t x[LSF_V]) {
    uint32_t sum = 0;
    for (uint32_t j = 0; j < LSF_N; j++) {
        x[2 * j] = (uint8_t) (h[j] >> 4);
        x[2 * j + 1] = (uint8_t) (h[j] & 15u);
        sum += (uint32_t) x[2 * j] + x[2 * j + 1];
    }
    return sum;
}

// The words of an encoding: word2 = 0 | word3 = 0 | msg (18) | counter (4) | 0x01, 31 bytes.
#define ENC_WORDS 8u
static void enc_words(uint32_t var[ENC_WORDS], const uint8_t msg[LSF_N]) {
    uint8_t *v = (uint8_t *) var;
    zero_words(var, ENC_WORDS);
    copy_bytes(v + 8, msg, LSF_N);
    v[8 + LSF_N + 4] = PAD_KECCAK;
}

static uint32_t enc_digits(lsf_tpl_t *t_enc, uint32_t var[ENC_WORDS], uint32_t counter, uint8_t x[LSF_V]) {
    uint8_t h[LSF_N];
    put_be32((uint8_t *) var + 8 + LSF_N, counter);
    tpl_run(t_enc, TPL_W0, var, ENC_WORDS, h, LSF_N);
    return lsf_digits(h, x);
}

uint32_t lsf_wots_digits(lsf_tpl_t *t_enc, const uint8_t msg[LSF_N], uint32_t counter, uint8_t x[LSF_V]) {
    uint32_t var[ENC_WORDS];
    enc_words(var, msg);
    return enc_digits(t_enc, var, counter, x);
}

bool lsf_wots_counter(const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t msg[LSF_N],
                      uint32_t *counter, uint32_t limit, uint8_t x[LSF_V]) {
    lsf_tpl_t t;
    uint32_t  var[ENC_WORDS];
    lsf_tpl_init(&t, P, layer, tree, LSF_AT_ENCODING, leaf);
    enc_words(var, msg);
    for (uint32_t n = 0; n < limit; n++) {
        if (enc_digits(&t, var, *counter, x) == LSF_T) {
            return true;
        }
        if (*counter == 0xFFFFFFFFu) {
            return false;  // every counter was tried
        }
        (*counter)++;
    }
    return false;
}

// The hot loop (chain steps are 97% of the permutations of a key generation and 39% to 46% of a signature's):
// the words of a step (chain, position, value, pad) are kept as the 8 words the template takes; only the
// position and the value change from step to step.
void lsf_chain(lsf_tpl_t *t, uint32_t i, uint32_t start, uint32_t steps, uint8_t value[LSF_N]) {
    uint32_t var[8], st[50], o[6];
    uint8_t *v = (uint8_t *) var;
    if (start >= LSF_CHAIN - 1u) {
        return;
    }
    if (steps > LSF_CHAIN - 1u - start) {
        steps = LSF_CHAIN - 1u - start;
    }
    if (steps == 0) {
        return;
    }
    zero_words(var, 8);
    put_be32(v, i);
    copy_bytes(v + 8, value, LSF_N);
    v[8 + LSF_N] = PAD_KECCAK;
    for (uint32_t j = start; j < start + steps; j++) {
        put_be32(v + 4, j);
        keccak_absorb(t->s + TPL_W0, var, 8);
        keccak_permute_from(st, t->s);
        g_lsf_perms++;
        zero_words(t->s + TPL_W0, 8);
        keccak_squeeze(o, st, 6);
        copy_bytes(v + 8, (const uint8_t *) o, LSF_N);
    }
    copy_bytes(value, v + 8, LSF_N);
}

void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,
                   uint8_t out[LSF_N]) {
    lsf_secrets_t sec;
    lsf_tpl_t     t_chain;
    lsf_sponge_t  pk;
    uint8_t       v[LSF_N];
    lsf_wots_secrets(&sec, k, layer, tree, leaf);
    lsf_tpl_init(&t_chain, k->P, layer, tree, LSF_AT_CHAIN, leaf);
    lsf_sponge_adrs(&pk, k->P, layer, tree, LSF_AT_WOTS_PK, leaf, 0, 0);
    for (uint32_t i = 0; i < LSF_V; i++) {
        lsf_secrets_next(&sec, v);  // 36 were asked for: there is one
        if (x != NULL) {
            uint32_t xi = x[i] < LSF_CHAIN ? x[i] : LSF_CHAIN - 1u;  // a digit is 0 .. 15
            lsf_chain(&t_chain, i, 0, xi, v);
            copy_bytes(chains + LSF_N * i, v, LSF_N);
            lsf_chain(&t_chain, i, xi, LSF_CHAIN - 1u - xi, v);
        } else {
            lsf_chain(&t_chain, i, 0, LSF_CHAIN - 1u, v);
        }
        lsf_sponge_absorb(&pk, v, LSF_N);
    }
    lsf_sponge_final(&pk, PAD_KECCAK, out, LSF_N);
    lsf_secrets_wipe(&sec);
    lsf_wipe(v, sizeof(v));
}

// ---- Merkle trees ----

void lsf_treehash_init(lsf_treehash_t *th, uint32_t height, uint32_t target, uint32_t base) {
    th->sp = 0;
    th->next = 0;
    th->target = target;
    th->height = height < LSF_TREEHASH_NODES ? height : LSF_TREEHASH_NODES - 1u;
    th->base = base;
}

void lsf_treehash_push(lsf_treehash_t *th, lsf_tpl_t *t_node, const uint8_t leaf[LSF_N], uint8_t *path) {
    uint32_t j = th->next;
    uint32_t level = 0;
    // Cannot happen in a tree made by lsf_treehash_init and pushed 2^height times; never write outside the
    // stack, never a level above the root.
    if (th->height >= LSF_TREEHASH_NODES || j >= (1u << th->height) || th->sp >= LSF_TREEHASH_NODES) {
        return;
    }
    th->next = j + 1u;
    copy_bytes(th->node[th->sp], leaf, LSF_N);
    th->level[th->sp] = 0;
    th->sp++;
    if (path != NULL && th->height > 0 && j == (th->target ^ 1u)) {
        copy_bytes(path, leaf, LSF_N);
    }
    while (th->sp >= 2 && th->level[th->sp - 1] == th->level[th->sp - 2] && th->level[th->sp - 1] < th->height) {
        uint8_t  lr[2 * LSF_N];
        uint32_t idx;
        level = th->level[th->sp - 1] + 1u;
        idx = j >> level;
        copy_bytes(lr, th->node[th->sp - 2], LSF_N);
        copy_bytes(lr + LSF_N, th->node[th->sp - 1], LSF_N);
        th->sp--;
        lsf_th2(t_node, level, (th->base << (th->height - level)) + idx, lr, th->node[th->sp - 1]);
        th->level[th->sp - 1] = (uint8_t) level;
        if (path != NULL && level < th->height && idx == ((th->target >> level) ^ 1u)) {
            copy_bytes(path + LSF_N * level, th->node[th->sp - 1], LSF_N);
        }
    }
}

// ---- FORS ----

void lsf_fors_key(const uint8_t P[LSF_N], uint32_t tree, uint32_t leaf, const uint8_t roots[LSF_K * LSF_N],
                  uint8_t out[LSF_N]) {
    lsf_sponge_t c;
    lsf_sponge_adrs(&c, P, 0, tree, LSF_AT_FORS_ROOTS, leaf, 0, 0);
    lsf_sponge_absorb(&c, roots, LSF_K * LSF_N);
    lsf_sponge_final(&c, PAD_KECCAK, out, LSF_N);
}

// ---- The randomizer and the digest ----

void lsf_rand_init(const lsf_key_t *k, const uint8_t m[LSF_MSG_BYTES], uint8_t R0[LSF_N]) {
    lsf_sponge_t c;
    uint8_t      out[32];
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, k->prf, LSF_PRF_BYTES);
    lsf_sponge_absorb(&c, k->P, LSF_N);
    lsf_sponge_absorb(&c, FRAME, sizeof(FRAME));
    lsf_sponge_absorb(&c, m, LSF_MSG_BYTES);
    lsf_sponge_final(&c, PAD_KECCAK, out, 32);
    copy_bytes(R0, out, LSF_N);
    lsf_wipe(out, sizeof(out));
}

void lsf_rand_next(uint8_t R[LSF_N]) {
    for (uint32_t i = LSF_N; i-- > 0;) {
        R[i] = (uint8_t) (R[i] + 1u);
        if (R[i] != 0) {
            return;
        }
    }
}

void lsf_rand_add(uint8_t R[LSF_N], uint32_t n) {
    uint32_t carry = 0;
    for (uint32_t i = LSF_N; i-- > 0;) {
        // a byte of R, a byte of n (its four low bytes; zero above) and the carry: at most 255 + 255 + 1
        uint32_t sum = (uint32_t) R[i] + (n & 0xFFu) + carry;
        R[i] = (uint8_t) sum;
        carry = sum >> 8;
        n >>= 8;
    }
}

// The block R (18) | P (18) | root (18) | FRAME (42) | m (36), 132 bytes: words 0 .. 5 (R and P's first 6
// bytes) are the attempt's.
void lsf_digest_init(lsf_digest_t *d, const uint8_t P[LSF_N], const uint8_t root[LSF_N],
                     const uint8_t m[LSF_MSG_BYTES]) {
    uint32_t blk[34];
    uint8_t *b = (uint8_t *) blk;
    zero_words(blk, 34);
    copy_bytes(b + LSF_N, P, LSF_N);
    copy_bytes(b + 2 * LSF_N, root, LSF_N);
    copy_bytes(b + 3 * LSF_N, FRAME, sizeof(FRAME));
    copy_bytes(b + 3 * LSF_N + sizeof(FRAME), m, LSF_MSG_BYTES);
    b[3 * LSF_N + sizeof(FRAME) + LSF_MSG_BYTES] ^= PAD_KECCAK;
    b[135] ^= 0x80;
    copy_bytes(d->P6, P, 6);
    tpl_from_block(&d->t, blk, 0, 6);
}

void lsf_digest(lsf_digest_t *d, const uint8_t R[LSF_N], uint32_t *index, uint16_t indices[LSF_K]) {
    uint32_t var[6];
    uint8_t *v = (uint8_t *) var;
    uint8_t  D[32];
    uint32_t tree = 0, leaf = 0;
    copy_bytes(v, R, LSF_N);
    copy_bytes(v + LSF_N, d->P6, 6);
    tpl_run(&d->t, 0, var, 6, D, 32);
    // The 16 FORS indices: 10 bits each of bytes 0 .. 19, most significant first.
    for (uint32_t c = 0; c < LSF_K; c++) {
        uint32_t bit = LSF_A * c;
        uint32_t w = ((uint32_t) D[bit / 8] << 8) | D[bit / 8 + 1];
        indices[c] = (uint16_t) ((w >> (16u - (bit % 8u) - LSF_A)) & ((1u << LSF_A) - 1u));
    }
    // The index: bytes 20 .. 22 modulo 2^23 (the tree of the bottom layer), byte 23 modulo 2^5 (its leaf).
    for (uint32_t i = 0; i < LSF_DIGEST_TB; i++) {
        tree = (tree << 8) | D[LSF_DIGEST_FORS_BYTES + i];
    }
    tree &= (1u << (LSF_H - LSF_H0)) - 1u;
    for (uint32_t i = 0; i < LSF_DIGEST_LB; i++) {
        leaf = (leaf << 8) | D[LSF_DIGEST_FORS_BYTES + LSF_DIGEST_TB + i];
    }
    leaf &= (1u << LSF_H0) - 1u;
    *index = (tree << LSF_H0) | leaf;
}

static const uint8_t HEIGHTS[LSF_LAYERS] = {LSF_H0, LSF_H1, LSF_HTOP};

void lsf_position(uint32_t index, uint32_t layer, uint32_t *tree, uint32_t *leaf) {
    uint32_t e = index & ((1u << LSF_H) - 1u), h;
    if (layer >= LSF_LAYERS) {
        layer = LSF_LAYERS - 1u;
    }
    for (uint32_t i = 0; i < layer; i++) {
        e >>= HEIGHTS[i];
    }
    h = HEIGHTS[layer];
    *tree = e >> h;
    *leaf = e & ((1u << h) - 1u);
}

// ---- The verifier ----

bool lsf_verify_top(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES],
                    uint32_t *index_out, uint8_t top_msg[LSF_N]) {
    const uint8_t *P = pk, *root = pk + LSF_N;
    lsf_digest_t   d;
    lsf_tpl_t      t;
    lsf_sponge_t   c;
    uint32_t       index, tree, leaf, at = LSF_OFF_FORS;
    uint16_t       indices[LSF_K];
    uint8_t        msg[LSF_N], node[LSF_N], lr[2 * LSF_N];

    lsf_digest_init(&d, P, root, m);
    lsf_digest(&d, sig, &index, indices);
    if (index_out != NULL) {
        *index_out = index;
    }

    // FORS: each tree's root from its opened secret and its 10 siblings, then the key.
    lsf_position(index, 0, &tree, &leaf);
    lsf_tpl_init(&t, P, 0, tree, LSF_AT_FORS_TREE, leaf);
    lsf_sponge_adrs(&c, P, 0, tree, LSF_AT_FORS_ROOTS, leaf, 0, 0);
    for (uint32_t k = 0; k < LSF_K; k++) {
        uint32_t s = indices[k];
        lsf_th1(&t, 0, (k << LSF_A) + s, sig + at, node);
        for (uint32_t z = 1; z <= LSF_A; z++) {
            const uint8_t *sib = sig + at + LSF_N * z;
            if (((s >> (z - 1)) & 1u) == 0) {
                memcpy(lr, node, LSF_N);
                memcpy(lr + LSF_N, sib, LSF_N);
            } else {
                memcpy(lr, sib, LSF_N);
                memcpy(lr + LSF_N, node, LSF_N);
            }
            lsf_th2(&t, z, (k << (LSF_A - z)) + (s >> z), lr, node);
        }
        lsf_sponge_absorb(&c, node, LSF_N);
        at += LSF_FORS_TREE_BYTES;
    }
    lsf_sponge_final(&c, PAD_KECCAK, msg, LSF_N);

    // The layers, bottom up: the one-time public key from the signature of msg, then the root of its tree.
    for (uint32_t layer = 0; layer < LSF_LAYERS; layer++) {
        uint32_t h = HEIGHTS[layer];
        uint32_t counter =
            ((uint32_t) sig[at] << 24) | ((uint32_t) sig[at + 1] << 16) | ((uint32_t) sig[at + 2] << 8) | sig[at + 3];
        uint8_t x[LSF_V];
        lsf_position(index, layer, &tree, &leaf);
        if (layer == LSF_LAYERS - 1u && top_msg != NULL) {
            memcpy(top_msg, msg, LSF_N);  // what the top one-time key signs
        }
        // The digits at exactly this counter must sum to T.
        lsf_tpl_init(&t, P, layer, tree, LSF_AT_ENCODING, leaf);
        if (lsf_wots_digits(&t, msg, counter, x) != LSF_T) {
            return false;
        }
        at += 4;
        lsf_tpl_init(&t, P, layer, tree, LSF_AT_CHAIN, leaf);
        lsf_sponge_adrs(&c, P, layer, tree, LSF_AT_WOTS_PK, leaf, 0, 0);
        for (uint32_t i = 0; i < LSF_V; i++) {
            memcpy(node, sig + at, LSF_N);
            lsf_chain(&t, i, x[i], LSF_CHAIN - 1u - x[i], node);
            lsf_sponge_absorb(&c, node, LSF_N);
            at += LSF_N;
        }
        lsf_sponge_final(&c, PAD_KECCAK, node, LSF_N);
        lsf_tpl_init(&t, P, layer, tree, LSF_AT_TREE, 0);
        for (uint32_t level = 0; level < h; level++) {
            const uint8_t *sib = sig + at;
            if (((leaf >> level) & 1u) == 0) {
                memcpy(lr, node, LSF_N);
                memcpy(lr + LSF_N, sib, LSF_N);
            } else {
                memcpy(lr, sib, LSF_N);
                memcpy(lr + LSF_N, node, LSF_N);
            }
            lsf_th2(&t, level + 1u, leaf >> (level + 1u), lr, node);
            at += LSF_N;
        }
        memcpy(msg, node, LSF_N);
    }
    {
        uint8_t diff = 0;
        for (uint32_t i = 0; i < LSF_N; i++) {
            diff |= (uint8_t) (msg[i] ^ root[i]);
        }
        return diff == 0 && at == LSF_SIG_BYTES;
    }
}

bool lsf_verify(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES]) {
    return lsf_verify_top(pk, m, sig, NULL, NULL);
}
