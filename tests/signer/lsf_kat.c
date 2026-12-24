// Native harness of the scheme layer alone (rust/engine/scheme-144/lsf.c; no lsf_dev.c, no store): every
// primitive of lsf.h on given inputs, the verifier, and a straight-line key generation and signer built from
// the primitives the way lsf.h says to use them (the kept subtree in RAM, no countermeasure, no steps: the
// device's signer is lsf_dev.c). tests/signer/kat.py drives it against tests/signer/vectors.json.
//
// One command per line on stdin, one line of answer each; numbers decimal, bytes hexadecimal; "perms N" is the
// number of Keccak-f permutations the command made (g_lsf_perms).
//   params                          the parameters, sizes and offsets of lsf.h, and the frame
//   sizes                           sizeof of the structures of lsf.h
//   setkey P SEED PRF ROOT          the key the commands below work under
//   keys SEED                       -> "keys P PRF"                       lsf_keys
//   th L TREE TYPE KP W2 W3 X       -> "th OUT perms N M"                 lsf_th1 / lsf_th2 (X of 18 / 36 bytes) and the
//                                      same through lsf_sponge_adrs (any X): N and M their permutations
//   secrets L TREE TYPE KP W2 W3 COUNT -> "secrets HEX perms N extra E wiped W"   lsf_secrets_init / _next, one
//                                      secret at a time; E: one more secret was given (must be 0); W: the state
//                                      is zero after the last secret (must be 1)
//   surrogates                      -> "surrogates HEX perms N"           lsf_surrogates
//   toproot KEPTROOT SUR            -> "toproot ROOT perms N"             lsf_top_root
//   chain L TREE LEAF I START STEPS VALUE -> "chain OUT perms N"          lsf_chain
//   wotspk L TREE LEAF              -> "wotspk PK perms N"                lsf_wots_leaf
//   digits L TREE LEAF M COUNTER    -> "digits X sum S perms N"           lsf_wots_digits (X: 36 hex digits)
//   counter L TREE LEAF M START LIMIT -> "counter FOUND COUNTER X perms N"   lsf_wots_counter
//   wotssign L TREE LEAF M          -> "wotssign SIG PK perms N"          lsf_wots_counter from 0, lsf_wots_leaf
//   forstree TREE LEAF C S          -> "forstree ROOT OPENING perms N"    one FORS tree, its secrets streamed
//   forskey TREE LEAF ROOTS         -> "forskey KEY perms N"              lsf_fors_key
//   fors TREE LEAF I0,I1,...,I15    -> "fors KEY SIG perms N"             the 16 trees and the key
//   tree L TREE LEAF                -> "tree ROOT PATH perms N"           a lower tree (L 0 or 1) and a leaf's path
//   digest R ROOT M                 -> "digest INDEX F0,..,F15 T0,L0,T1,L1,T2,L2 kept K perms N"
//   rand M                          -> "rand R0 perms N"                  lsf_rand_init
//   next R                          -> "next R"                           lsf_rand_next
//   add R N                         -> "add R' R''"                       lsf_rand_add(R, N), and N times lsf_rand_next
//                                                                         (R'' is "-" when N is above 2^20)
//   walk R0 ROOT M                  -> "walk R STEPS INDEX perms N"       the randomizer walk from R0
//   verify PK M SIG                 -> "verify OK perms N index I top TOPMSG"   lsf_verify and lsf_verify_top
//   keygen SEED                     -> "keygen PK KEPTROOT LEAF0 LEAFLAST KEPTKECCAK SUR perms N"
//   sign M                          -> "sign SIG walk W index I perms N"  under the key of the last keygen
//   guards                          -> "guards PASS" or "guards FAIL ..." the bounds of the interfaces (under the key of setkey)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "lsf.h"

#define NODES (2u * LSF_KEPT - 1u)  // the kept subtree: 2,047 nodes, level by level, leaves first

static lsf_key_t K;                 // the key of setkey / keygen
static uint8_t   kept[NODES][LSF_N];
static uint8_t   sur[LSF_SURROGATES * LSF_N];
static int       have_kept;
static uint8_t   sig[LSF_SIG_BYTES];
static char      line[40000];

static uint32_t node_index(uint32_t level, uint32_t j) {
    return (2u * LSF_KEPT - (2u * LSF_KEPT >> level)) + j;
}

static int unhex(const char *s, uint8_t *out, size_t len) {
    if (s == NULL || strlen(s) != 2 * len) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t) v;
    }
    return 0;
}

static void hex(const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", p[i]);
    }
}

static uint32_t num(const char *s) {
    return s == NULL ? 0 : (uint32_t) strtoul(s, NULL, 10);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

// ---- The compositions of lsf.h's primitives (what lsf_dev.c does in resumable units) ----

// One FORS tree, tree c under the bottom leaf (tree, leaf): its 1,024 secrets come one at a time from one
// SHAKE256 call and are never held together. The opening of secret s (the secret, then its 10 siblings) to
// `opening`, the root to `root`. 2,183 permutations.
static bool fors_tree(const lsf_key_t *k, uint32_t tree, uint32_t leaf, uint32_t c, uint32_t s,
                      uint8_t opening[LSF_FORS_TREE_BYTES], uint8_t root[LSF_N]) {
    lsf_secrets_t  sec;
    lsf_tpl_t      t;
    lsf_treehash_t th;
    uint8_t        secret[LSF_N], lf[LSF_N];
    bool           ok = true;
    lsf_fors_secrets(&sec, k, tree, leaf, c);
    lsf_tpl_init(&t, k->P, 0, tree, LSF_AT_FORS_TREE, leaf);
    lsf_treehash_init(&th, LSF_A, s, c);
    for (uint32_t j = 0; j < (1u << LSF_A); j++) {
        ok = lsf_secrets_next(&sec, secret) && ok;
        if (j == s) {
            memcpy(opening, secret, LSF_N);
        }
        lsf_th1(&t, 0, (c << LSF_A) + j, secret, lf);
        lsf_treehash_push(&th, &t, lf, opening + LSF_N);
    }
    memcpy(root, th.node[0], LSF_N);
    lsf_wipe(secret, sizeof(secret));
    lsf_secrets_wipe(&sec);
    return ok;
}

// The 16 FORS trees at `indices` and the FORS key: the FORS part of a signature (3,168 bytes) and what the
// bottom one-time key signs. 16 x 2,183 + 3 permutations.
static bool fors_sign(const lsf_key_t *k, uint32_t tree, uint32_t leaf, const uint16_t indices[LSF_K], uint8_t *out,
                      uint8_t key[LSF_N]) {
    uint8_t roots[LSF_K * LSF_N];
    bool    ok = true;
    for (uint32_t c = 0; c < LSF_K; c++) {
        ok = fors_tree(k, tree, leaf, c, indices[c], out + c * LSF_FORS_TREE_BYTES, roots + c * LSF_N) && ok;
    }
    lsf_fors_key(k->P, tree, leaf, roots, key);
    return ok;
}

// A lower tree (layer 0 or 1) rebuilt: its root, the path of `leaf` (5 siblings) and, if x is not NULL, the
// one-time signature of the digits x by the key of `leaf` (36 chain values). 32 x 551 + 31 permutations.
static void lower_tree(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,
                       uint8_t *path, uint8_t root[LSF_N]) {
    lsf_tpl_t      t;
    lsf_treehash_t th;
    uint8_t        lf[LSF_N];
    uint32_t       height = layer == 0 ? LSF_H0 : LSF_H1;
    lsf_tpl_init(&t, k->P, layer, tree, LSF_AT_TREE, 0);
    lsf_treehash_init(&th, height, leaf, 0);
    for (uint32_t j = 0; j < (1u << height); j++) {
        lsf_wots_leaf(k, layer, tree, j, (x != NULL && j == leaf) ? x : NULL, chains, lf);
        lsf_treehash_push(&th, &t, lf, path);
    }
    memcpy(root, th.node[0], LSF_N);
}

// Key generation: P and SK.prf, the 1,024 one-time keys of the kept top leaves, the 1,023 nodes above them,
// the surrogates and the root. 565,258 permutations.
static void keygen(const uint8_t seed[LSF_SEED_BYTES]) {
    lsf_tpl_t t;
    uint8_t   lr[2 * LSF_N];
    lsf_keys(&K, seed);
    for (uint32_t j = 0; j < LSF_KEPT; j++) {
        lsf_wots_leaf(&K, LSF_LAYERS - 1u, 0, j, NULL, NULL, kept[j]);
    }
    lsf_tpl_init(&t, K.P, LSF_LAYERS - 1u, 0, LSF_AT_TREE, 0);
    for (uint32_t level = 1; level <= LSF_KEPT_B; level++) {
        for (uint32_t i = 0; i < (LSF_KEPT >> level); i++) {
            memcpy(lr, kept[node_index(level - 1u, 2u * i)], LSF_N);
            memcpy(lr + LSF_N, kept[node_index(level - 1u, 2u * i + 1u)], LSF_N);
            lsf_th2(&t, level, i, lr, kept[node_index(level, i)]);
        }
    }
    lsf_surrogates(&K, sur);
    lsf_top_root(K.P, kept[NODES - 1u], sur, K.root);
    have_kept = 1;
}

// A signature of m under the key of keygen. Returns the steps of the randomizer walk, or -1.
static long sign(const uint8_t m[LSF_MSG_BYTES], uint32_t *index_out) {
    lsf_digest_t dg;
    uint8_t      R[LSF_N], msg[LSF_N], x[LSF_V], lf[LSF_N];
    uint16_t     indices[LSF_K];
    uint32_t     index = 0, tree, leaf, counter;
    long         steps = 0;
    static const uint32_t off[LSF_LAYERS] = {LSF_OFF_LAYER0, LSF_OFF_LAYER1, LSF_OFF_LAYER2};

    // The randomizer: the first of R0, R0 + 1, ... whose index is at a kept top leaf.
    lsf_rand_init(&K, m, R);
    lsf_digest_init(&dg, K.P, K.root, m);
    for (;; steps++) {
        lsf_digest(&dg, R, &index, indices);
        if (lsf_index_kept(index)) {
            break;
        }
        lsf_rand_next(R);
    }
    memcpy(sig, R, LSF_N);
    *index_out = index;
    // FORS under the bottom leaf.
    lsf_position(index, 0, &tree, &leaf);
    if (!fors_sign(&K, tree, leaf, indices, sig + LSF_OFF_FORS, msg)) {
        return -1;
    }
    // The two lower layers: the least counter, then the tree rebuilt (the signing key's chains on the way).
    for (uint32_t layer = 0; layer < LSF_LAYERS - 1u; layer++) {
        uint8_t *base = sig + off[layer];
        lsf_position(index, layer, &tree, &leaf);
        counter = 0;
        if (!lsf_wots_counter(K.P, layer, tree, leaf, msg, &counter, 0xFFFFFFFFu, x)) {
            return -1;
        }
        put_be32(base, counter);
        lower_tree(&K, layer, tree, leaf, x, base + 4, base + LSF_WOTS_BYTES, msg);
    }
    // The top layer: the one-time key of the kept leaf (it must be the cached leaf), the path from the kept
    // subtree, then the surrogates.
    lsf_position(index, LSF_LAYERS - 1u, &tree, &leaf);
    counter = 0;
    if (tree != 0 || leaf >= LSF_KEPT || !lsf_wots_counter(K.P, LSF_LAYERS - 1u, 0, leaf, msg, &counter, 0xFFFFFFFFu, x)) {
        return -1;
    }
    put_be32(sig + LSF_OFF_LAYER2, counter);
    lsf_wots_leaf(&K, LSF_LAYERS - 1u, 0, leaf, x, sig + LSF_OFF_LAYER2 + 4, lf);
    if (memcmp(lf, kept[leaf], LSF_N) != 0) {
        return -1;
    }
    for (uint32_t z = 0; z < LSF_KEPT_B; z++) {
        memcpy(sig + LSF_OFF_TOP_PATH + z * LSF_N, kept[node_index(z, (leaf >> z) ^ 1u)], LSF_N);
    }
    memcpy(sig + LSF_OFF_SURROGATES, sur, sizeof(sur));
    return steps;
}

// ---- The bounds of the interfaces: what a caller with a disturbed state gets (never a write or a read
// outside a buffer; under ASan and UBSan this is checked by the tools too) ----

static int guards(int *first_line) {
    int            first = 0;
    lsf_secrets_t  sec;
    lsf_treehash_t th;
    lsf_tpl_t      t;
    lsf_sponge_t   sp;
    uint8_t        v[LSF_N], w[LSF_N], zero[LSF_N] = {0}, big[200], path[LSF_A * LSF_N];
    uint32_t       before, tree, leaf, counter;
    uint8_t        x[LSF_V];
    int            fails = 0;
#define GUARD(cond)                      \
    do {                                 \
        if (!(cond)) {                   \
            if (fails == 0) {            \
                first = __LINE__;        \
            }                            \
            fails++;                     \
        }                                \
    } while (0)
    // Secrets: none after the last, none from a structure of arbitrary bytes, none when too many are asked for.
    memset(&sec, 0xFF, sizeof(sec));
    memset(v, 0xAA, sizeof(v));
    before = g_lsf_perms;
    GUARD(!lsf_secrets_next(&sec, v) && memcmp(v, zero, LSF_N) == 0 && g_lsf_perms == before && sec.left == 0);
    lsf_secrets_init(&sec, K.P, K.seed, 0, 0, LSF_AT_FORS_PRF, 0, 0, 0, LSF_SECRETS_MAX + 1u);
    GUARD(!lsf_secrets_next(&sec, v));
    lsf_secrets_init(&sec, K.P, K.seed, 0, 0, LSF_AT_FORS_PRF, 0, 0, 0, 0);
    GUARD(!lsf_secrets_next(&sec, v));
    lsf_secrets_init(&sec, K.P, K.seed, 0, 0, LSF_AT_FORS_PRF, 0, 0, 0, 2);
    GUARD(lsf_secrets_next(&sec, v) && sec.left == LSF_N);
    lsf_secrets_wipe(&sec);  // stopped early
    GUARD(!lsf_secrets_next(&sec, v) && memcmp(v, zero, LSF_N) == 0);
    for (uint32_t i = 0; i < 50; i++) {
        GUARD(sec.s[i] == 0);
    }
    // A chain: no step beyond position 14, whatever is asked for.
    lsf_tpl_init(&t, K.P, 1, 2, LSF_AT_CHAIN, 3);
    memset(v, 0x33, sizeof(v));
    memcpy(w, v, sizeof(w));
    before = g_lsf_perms;
    lsf_chain(&t, 4, 10, 0xFFFFFFFFu, v);
    GUARD(g_lsf_perms - before == 5);
    lsf_chain(&t, 4, 10, 5, w);
    GUARD(memcmp(v, w, LSF_N) == 0);
    before = g_lsf_perms;
    lsf_chain(&t, 4, 15, 1, v);
    lsf_chain(&t, 4, 0xFFFFFFFFu, 0xFFFFFFFFu, v);
    lsf_chain(&t, 4, 3, 0, v);
    GUARD(g_lsf_perms == before && memcmp(v, w, LSF_N) == 0);
    // A one-time key signing digits out of range: taken as 15, nothing read or written elsewhere.
    memset(x, 0xFF, sizeof(x));
    lsf_wots_leaf(&K, 1, 2, 3, x, sig, v);
    lsf_wots_leaf(&K, 1, 2, 3, NULL, NULL, w);
    GUARD(memcmp(v, w, LSF_N) == 0);
    // A tree: leaves after the last are ignored, a height above 10 is cut, no path when none is asked for.
    lsf_tpl_init(&t, K.P, 0, 0, LSF_AT_TREE, 0);
    lsf_treehash_init(&th, 2, 1, 0);
    memset(v, 0x55, sizeof(v));
    before = g_lsf_perms;
    for (uint32_t j = 0; j < 4; j++) {
        lsf_treehash_push(&th, &t, v, path);
    }
    memcpy(w, th.node[0], LSF_N);
    GUARD(g_lsf_perms - before == 3 && th.sp == 1 && th.next == 4);
    for (uint32_t j = 0; j < 40; j++) {
        lsf_treehash_push(&th, &t, v, NULL);
    }
    GUARD(g_lsf_perms - before == 3 && th.sp == 1 && th.next == 4 && memcmp(w, th.node[0], LSF_N) == 0);
    lsf_treehash_init(&th, 1000, 0xFFFFFFFFu, 0xFFFFFFFFu);
    GUARD(th.height == LSF_A);
    for (uint32_t j = 0; j < 3000; j++) {
        lsf_treehash_push(&th, &t, v, path);
    }
    GUARD(th.sp == 1 && th.next == (1u << LSF_A));
    memset(&th, 0xFF, sizeof(th));  // a structure of arbitrary bytes: nothing is done
    before = g_lsf_perms;
    lsf_treehash_push(&th, &t, v, path);
    GUARD(g_lsf_perms == before);
    // The sponge: an output cut to one block, and a structure of arbitrary bytes that absorbs nothing.
    memset(big, 0xEE, sizeof(big));
    lsf_sponge_init(&sp);
    lsf_sponge_absorb(&sp, v, LSF_N);
    lsf_sponge_final(&sp, 0x01, big, sizeof(big));
    GUARD(big[LSF_RATE] == 0xEE && big[sizeof(big) - 1] == 0xEE);
    memset(&sp, 0xFF, sizeof(sp));
    before = g_lsf_perms;
    lsf_sponge_absorb(&sp, big, sizeof(big));
    GUARD(g_lsf_perms == before);
    // Positions: a layer above the top is the top; bits above the index's 28 are ignored.
    lsf_position(0xFFFFFFFFu, 7, &tree, &leaf);
    GUARD(tree == 0 && leaf == (1u << LSF_HTOP) - 1u);
    lsf_position(0xF0000000u | (5u << 10) | (7u << 5) | 9u, 0, &tree, &leaf);
    GUARD(tree == ((5u << 5) | 7u) && leaf == 9);
    GUARD(lsf_index_kept((1023u << 10) | 1023u) && !lsf_index_kept(1024u << 10));
    // The counter search: after the last counter it is over, and the counter does not wrap.
    counter = 0xFFFFFFFEu;
    memset(v, 0x77, sizeof(v));
    before = g_lsf_perms;
    if (!lsf_wots_counter(K.P, 0, 1, 2, v, &counter, 10, x)) {
        GUARD(counter == 0xFFFFFFFFu && g_lsf_perms - before == 2);
    }
#undef GUARD
    *first_line = first;
    return fails;
}

int main(void) {
    static const uint8_t heights[LSF_LAYERS] = {LSF_H0, LSF_H1, LSF_HTOP};
    setvbuf(stdout, NULL, _IOLBF, 0);
    keccak_setup();  // the round constants to RAM (device code path); a no-op on the host
    while (fgets(line, sizeof(line), stdin)) {
        char    *a[10] = {0};
        char    *cmd = strtok(line, " \r\n");
        uint32_t before, perms;
        if (cmd == NULL) {
            continue;
        }
        for (int i = 0; i < 10; i++) {
            a[i] = strtok(NULL, " \r\n");
        }
        before = g_lsf_perms;
        if (strcmp(cmd, "params") == 0) {
            printf("params scheme %08x n %u layers %u,%u,%u h %u k %u a %u v %u w %u T %u msg %u pk %u sig %u b %u kept %u sur %u "
                   "lifetime %u fors %u wots %u off %u,%u,%u,%u,%u,%u frame ",
                   LSF_SCHEME_ID, LSF_N, LSF_H0, LSF_H1, LSF_HTOP, LSF_H, LSF_K, LSF_A, LSF_V, LSF_CHAIN, LSF_T, LSF_MSG_BYTES, LSF_PK_BYTES,
                   LSF_SIG_BYTES, LSF_KEPT_B, LSF_KEPT, LSF_SURROGATES, (unsigned) LSF_LIFETIME, LSF_FORS_BYTES, LSF_WOTS_BYTES,
                   LSF_OFF_FORS, LSF_OFF_LAYER0, LSF_OFF_LAYER1, LSF_OFF_LAYER2, LSF_OFF_TOP_PATH, LSF_OFF_SURROGATES);
            hex(lsf_frame(), LSF_FRAME_BYTES);
            printf(" perms leaf %u forstree %u tree %u verify %u keygen %u\n", LSF_PERMS_LEAF, LSF_PERMS_FORS_TREE,
                   LSF_PERMS_TREE(LSF_H0), LSF_PERMS_VERIFY, LSF_PERMS_KEYGEN);
        } else if (strcmp(cmd, "sizes") == 0) {
            printf("sizes key %u tpl %u sponge %u secrets %u treehash %u digest %u\n", (unsigned) sizeof(lsf_key_t),
                   (unsigned) sizeof(lsf_tpl_t), (unsigned) sizeof(lsf_sponge_t), (unsigned) sizeof(lsf_secrets_t),
                   (unsigned) sizeof(lsf_treehash_t), (unsigned) sizeof(lsf_digest_t));
        } else if (strcmp(cmd, "setkey") == 0) {
            if (unhex(a[0], K.P, LSF_N) || unhex(a[1], K.seed, LSF_SEED_BYTES) || unhex(a[2], K.prf, LSF_PRF_BYTES)
                || unhex(a[3], K.root, LSF_N)) {
                printf("err args\n");
                continue;
            }
            have_kept = 0;
            printf("ok\n");
        } else if (strcmp(cmd, "keys") == 0) {
            lsf_key_t k;
            uint8_t   seed[LSF_SEED_BYTES];
            if (unhex(a[0], seed, sizeof(seed))) {
                printf("err args\n");
                continue;
            }
            memset(&k, 0, sizeof(k));
            lsf_keys(&k, seed);
            perms = g_lsf_perms - before;
            printf("keys ");
            hex(k.P, LSF_N);
            printf(" ");
            hex(k.prf, LSF_PRF_BYTES);
            printf(" perms %u seedkept %d\n", perms, memcmp(k.seed, seed, sizeof(seed)) == 0);
        } else if (strcmp(cmd, "th") == 0) {
            static uint8_t x[1024];
            lsf_sponge_t   c;
            lsf_tpl_t      t;
            uint8_t        o1[LSF_N], o2[LSF_N];
            size_t         len = a[6] == NULL ? 0 : strlen(a[6]) / 2;
            uint32_t       p1 = 0, p2;
            if (a[6] == NULL || len > sizeof(x) || unhex(a[6], x, len)) {
                printf("err args\n");
                continue;
            }
            lsf_sponge_adrs(&c, K.P, num(a[0]), num(a[1]), num(a[2]), num(a[3]), num(a[4]), num(a[5]));
            lsf_sponge_absorb(&c, x, (uint32_t) len);
            lsf_sponge_final(&c, 0x01, o2, LSF_N);
            p2 = g_lsf_perms - before;
            if (len == LSF_N || len == 2 * LSF_N) {
                before = g_lsf_perms;
                lsf_tpl_init(&t, K.P, num(a[0]), num(a[1]), num(a[2]), num(a[3]));
                if (len == LSF_N) {
                    lsf_th1(&t, num(a[4]), num(a[5]), x, o1);
                    lsf_th1(&t, num(a[4]) + 1u, num(a[5]), x, o1);  // the template serves again after a call
                    lsf_th1(&t, num(a[4]), num(a[5]), x, o1);
                } else {
                    lsf_th2(&t, num(a[4]), num(a[5]), x, o1);
                    lsf_th2(&t, num(a[4]), num(a[5]) + 1u, x, o1);
                    lsf_th2(&t, num(a[4]), num(a[5]), x, o1);
                }
                p1 = (g_lsf_perms - before) / 3u;
                if (memcmp(o1, o2, LSF_N) != 0) {
                    printf("err the template and the sponge differ\n");
                    continue;
                }
            }
            printf("th ");
            hex(o2, LSF_N);
            printf(" perms %u %u\n", p1, p2);
        } else if (strcmp(cmd, "secrets") == 0) {
            lsf_secrets_t sec;
            uint8_t       v[LSF_N];
            uint32_t      count = num(a[6]), extra, wiped = 1;
            lsf_secrets_init(&sec, K.P, K.seed, num(a[0]), num(a[1]), num(a[2]), num(a[3]), num(a[4]), num(a[5]), count);
            printf("secrets ");
            for (uint32_t j = 0; j < count; j++) {
                if (!lsf_secrets_next(&sec, v)) {
                    printf("MISSING");
                    break;
                }
                hex(v, LSF_N);
            }
            perms = g_lsf_perms - before;
            for (uint32_t i = 0; i < 50; i++) {
                wiped &= sec.s[i] == 0;
            }
            extra = lsf_secrets_next(&sec, v);
            printf(" perms %u extra %u wiped %u\n", perms, extra, wiped);
        } else if (strcmp(cmd, "surrogates") == 0) {
            uint8_t s8[LSF_SURROGATES * LSF_N];
            lsf_surrogates(&K, s8);
            printf("surrogates ");
            hex(s8, sizeof(s8));
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "toproot") == 0) {
            uint8_t kr[LSF_N], s8[LSF_SURROGATES * LSF_N], root[LSF_N];
            if (unhex(a[0], kr, sizeof(kr)) || unhex(a[1], s8, sizeof(s8))) {
                printf("err args\n");
                continue;
            }
            lsf_top_root(K.P, kr, s8, root);
            printf("toproot ");
            hex(root, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "chain") == 0) {
            lsf_tpl_t t;
            uint8_t   v[LSF_N];
            if (unhex(a[6], v, sizeof(v))) {
                printf("err args\n");
                continue;
            }
            lsf_tpl_init(&t, K.P, num(a[0]), num(a[1]), LSF_AT_CHAIN, num(a[2]));
            lsf_chain(&t, num(a[3]), num(a[4]), num(a[5]), v);
            printf("chain ");
            hex(v, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "wotspk") == 0) {
            uint8_t pk[LSF_N];
            lsf_wots_leaf(&K, num(a[0]), num(a[1]), num(a[2]), NULL, NULL, pk);
            printf("wotspk ");
            hex(pk, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "digits") == 0) {
            lsf_tpl_t t;
            uint8_t   m[LSF_N], x[LSF_V];
            uint32_t  sum;
            if (unhex(a[3], m, sizeof(m))) {
                printf("err args\n");
                continue;
            }
            lsf_tpl_init(&t, K.P, num(a[0]), num(a[1]), LSF_AT_ENCODING, num(a[2]));
            before = g_lsf_perms;
            sum = lsf_wots_digits(&t, m, num(a[4]), x);
            printf("digits ");
            for (uint32_t i = 0; i < LSF_V; i++) {
                printf("%x", x[i]);
            }
            printf(" sum %u perms %u\n", sum, g_lsf_perms - before);
        } else if (strcmp(cmd, "counter") == 0) {
            uint8_t  m[LSF_N], x[LSF_V];
            uint32_t counter = num(a[4]);
            bool     found;
            if (unhex(a[3], m, sizeof(m))) {
                printf("err args\n");
                continue;
            }
            found = lsf_wots_counter(K.P, num(a[0]), num(a[1]), num(a[2]), m, &counter, num(a[5]), x);
            printf("counter %d %u ", found, counter);
            for (uint32_t i = 0; i < LSF_V; i++) {
                printf("%x", x[i]);
            }
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "wotssign") == 0) {
            uint8_t  m[LSF_N], x[LSF_V], out[LSF_WOTS_BYTES], pk[LSF_N];
            uint32_t counter = 0;
            if (unhex(a[3], m, sizeof(m)) || !lsf_wots_counter(K.P, num(a[0]), num(a[1]), num(a[2]), m, &counter, 0xFFFFFFFFu, x)) {
                printf("err args\n");
                continue;
            }
            put_be32(out, counter);
            lsf_wots_leaf(&K, num(a[0]), num(a[1]), num(a[2]), x, out + 4, pk);
            printf("wotssign ");
            hex(out, sizeof(out));
            printf(" ");
            hex(pk, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "forstree") == 0) {
            uint8_t opening[LSF_FORS_TREE_BYTES], root[LSF_N];
            if (num(a[2]) >= LSF_K || num(a[3]) >= (1u << LSF_A) || !fors_tree(&K, num(a[0]), num(a[1]), num(a[2]), num(a[3]), opening, root)) {
                printf("err args\n");
                continue;
            }
            printf("forstree ");
            hex(root, LSF_N);
            printf(" ");
            hex(opening, sizeof(opening));
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "forskey") == 0) {
            uint8_t roots[LSF_K * LSF_N], key[LSF_N];
            if (unhex(a[2], roots, sizeof(roots))) {
                printf("err args\n");
                continue;
            }
            lsf_fors_key(K.P, num(a[0]), num(a[1]), roots, key);
            printf("forskey ");
            hex(key, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "fors") == 0) {
            uint16_t indices[LSF_K];
            uint8_t  key[LSF_N];
            char    *p = a[2];
            int      bad = p == NULL;
            for (uint32_t c = 0; c < LSF_K && !bad; c++) {
                unsigned long v = strtoul(p, &p, 10);
                bad = v >= (1u << LSF_A) || (c + 1 < LSF_K ? *p++ != ',' : *p != 0);
                indices[c] = (uint16_t) v;
            }
            if (bad || !fors_sign(&K, num(a[0]), num(a[1]), indices, sig, key)) {
                printf("err args\n");
                continue;
            }
            printf("fors ");
            hex(key, LSF_N);
            printf(" ");
            hex(sig, LSF_FORS_BYTES);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "tree") == 0) {
            uint8_t path[LSF_A * LSF_N], root[LSF_N];
            if (num(a[0]) >= LSF_LAYERS - 1u || num(a[2]) >= (1u << heights[num(a[0])])) {
                printf("err args\n");
                continue;
            }
            lower_tree(&K, num(a[0]), num(a[1]), num(a[2]), NULL, NULL, path, root);
            printf("tree ");
            hex(root, LSF_N);
            printf(" ");
            hex(path, heights[num(a[0])] * LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "digest") == 0) {
            lsf_digest_t dg;
            uint8_t      R[LSF_N], root[LSF_N], m[LSF_MSG_BYTES];
            uint16_t     indices[LSF_K];
            uint32_t     index = 0;
            if (unhex(a[0], R, sizeof(R)) || unhex(a[1], root, sizeof(root)) || unhex(a[2], m, sizeof(m))) {
                printf("err args\n");
                continue;
            }
            lsf_digest_init(&dg, K.P, root, m);
            before = g_lsf_perms;
            lsf_digest(&dg, R, &index, indices);
            perms = g_lsf_perms - before;
            printf("digest %u ", index);
            for (uint32_t c = 0; c < LSF_K; c++) {
                printf("%u%s", indices[c], c + 1 < LSF_K ? "," : " ");
            }
            for (uint32_t layer = 0; layer < LSF_LAYERS; layer++) {
                uint32_t tree, leaf;
                lsf_position(index, layer, &tree, &leaf);
                printf("%u,%u%s", tree, leaf, layer + 1 < LSF_LAYERS ? "," : " ");
            }
            printf("kept %d perms %u\n", lsf_index_kept(index), perms);
        } else if (strcmp(cmd, "rand") == 0) {
            uint8_t m[LSF_MSG_BYTES], R[LSF_N];
            if (unhex(a[0], m, sizeof(m))) {
                printf("err args\n");
                continue;
            }
            lsf_rand_init(&K, m, R);
            printf("rand ");
            hex(R, LSF_N);
            printf(" perms %u\n", g_lsf_perms - before);
        } else if (strcmp(cmd, "next") == 0) {
            uint8_t R[LSF_N];
            if (unhex(a[0], R, sizeof(R))) {
                printf("err args\n");
                continue;
            }
            lsf_rand_next(R);
            printf("next ");
            hex(R, LSF_N);
            printf("\n");
        } else if (strcmp(cmd, "add") == 0) {
            uint8_t  R[LSF_N], R2[LSF_N];
            uint32_t count = num(a[1]);
            if (unhex(a[0], R, sizeof(R))) {
                printf("err args\n");
                continue;
            }
            memcpy(R2, R, LSF_N);
            lsf_rand_add(R, count);
            printf("add ");
            hex(R, LSF_N);
            printf(" ");
            if (count <= (1u << 20)) {
                for (uint32_t i = 0; i < count; i++) {
                    lsf_rand_next(R2);
                }
                hex(R2, LSF_N);
            } else {
                printf("-");
            }
            printf("\n");
        } else if (strcmp(cmd, "walk") == 0) {
            lsf_digest_t dg;
            uint8_t      R[LSF_N], root[LSF_N], m[LSF_MSG_BYTES];
            uint16_t     indices[LSF_K];
            uint32_t     index = 0, steps = 0;
            if (unhex(a[0], R, sizeof(R)) || unhex(a[1], root, sizeof(root)) || unhex(a[2], m, sizeof(m))) {
                printf("err args\n");
                continue;
            }
            lsf_digest_init(&dg, K.P, root, m);
            before = g_lsf_perms;
            for (;; steps++) {
                lsf_digest(&dg, R, &index, indices);
                if (lsf_index_kept(index) || steps >= (1u << 24)) {
                    break;
                }
                lsf_rand_next(R);
            }
            printf("walk ");
            hex(R, LSF_N);
            printf(" %u %u perms %u\n", steps, index, g_lsf_perms - before);
        } else if (strcmp(cmd, "verify") == 0) {
            static uint8_t s[LSF_SIG_BYTES];
            uint8_t        pk[LSF_PK_BYTES], m[LSF_MSG_BYTES], top[LSF_N];
            uint32_t       index = 0;
            bool           ok, ok2;
            if (unhex(a[0], pk, sizeof(pk)) || unhex(a[1], m, sizeof(m)) || unhex(a[2], s, sizeof(s))) {
                printf("err args\n");
                continue;
            }
            ok = lsf_verify(pk, m, s);
            perms = g_lsf_perms - before;
            memset(top, 0, sizeof(top));
            ok2 = lsf_verify_top(pk, m, s, &index, top);
            if (ok != ok2) {
                printf("err lsf_verify and lsf_verify_top differ\n");
                continue;
            }
            printf("verify %d perms %u index %u top ", ok, perms, index);
            hex(top, LSF_N);
            printf("\n");
        } else if (strcmp(cmd, "keygen") == 0) {
            lsf_sponge_t c;
            uint8_t      seed[LSF_SEED_BYTES], h[32];
            if (unhex(a[0], seed, sizeof(seed))) {
                printf("err args\n");
                continue;
            }
            keygen(seed);
            perms = g_lsf_perms - before;
            lsf_sponge_init(&c);  // Keccak-256 of the 2,047 nodes, to compare the whole subtree
            lsf_sponge_absorb(&c, &kept[0][0], sizeof(kept));
            lsf_sponge_final(&c, 0x01, h, 32);
            printf("keygen ");
            hex(K.P, LSF_N);
            hex(K.root, LSF_N);
            printf(" ");
            hex(kept[NODES - 1u], LSF_N);
            printf(" ");
            hex(kept[0], LSF_N);
            printf(" ");
            hex(kept[LSF_KEPT - 1u], LSF_N);
            printf(" ");
            hex(h, 32);
            printf(" ");
            hex(sur, sizeof(sur));
            printf(" perms %u\n", perms);
        } else if (strcmp(cmd, "sign") == 0) {
            uint8_t  m[LSF_MSG_BYTES];
            uint32_t index = 0;
            long     steps;
            if (!have_kept || unhex(a[0], m, sizeof(m))) {
                printf("err no key or args\n");
                continue;
            }
            memset(sig, 0, sizeof(sig));
            steps = sign(m, &index);
            perms = g_lsf_perms - before;
            if (steps < 0) {
                printf("err sign\n");
                continue;
            }
            printf("sign ");
            hex(sig, LSF_SIG_BYTES);
            printf(" walk %ld index %u perms %u\n", steps, index, perms);
        } else if (strcmp(cmd, "guards") == 0) {
            int first = 0, fails = guards(&first);
            if (fails == 0) {
                printf("guards PASS\n");
            } else {
                printf("guards FAIL %d checks, the first at lsf_kat.c line %d\n", fails, first);
            }
        } else {
            printf("err unknown\n");
        }
        fflush(stdout);
    }
    return 0;
}
