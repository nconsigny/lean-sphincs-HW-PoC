#pragma once

// leanSphincs as lean-sphincs commit 1acb541 defines it (1acb541383da6de87ed53ce2c2ce89dc409c7e2e; its Python
// implementation evm/sphincs.py is tests/signer/ref.py, copied verbatim), for the "standard users" profile:
// the scheme layer of the app. Hashes, addresses, secrets, WOTS+C, FORS, tree hashing, the key derivation,
// surrogates, the randomizer, the digest and the verifier. The signer of a hardware wallet over them is
// lsf_dev.{c,h}.
//
//   n = 20 bytes; hypertree of 3 layers, heights 5, 5, 20 (bottom first), h = 30;
//   FORS 17 trees of height 10; WOTS+C 40 chains of 16 positions (4-bit digits), target sum 375, 4-byte counter;
//   ADRS = FIPS 205's 22-byte compressed address: layer (1) | tree (8) | type (1) | key pair (4) | word2 (4)
//          | word3 (4), big-endian;
//   Th(P, ADRS, x) = Keccak-256(P || ADRS || x)[0..20);
//   secrets = SHAKE256(P || ADRS || SK.seed), ONE call read over several 136-byte blocks: the 40 chain starts of
//          a one-time key (800 bytes), the 1,024 leaf secrets of a FORS tree (20,480 bytes), the 10 surrogates of
//          the top tree (200 bytes);
//   signature 6,772 bytes, public key P || root 40 bytes, message 40 bytes;
//   standard profile: the signer keeps the first 2^10 leaves of the top tree, the nodes above them are
//          surrogates; the profile (b = 10) is part of the key derivation, so it is part of the key.
//
// One build is one parameter set: everything below is derived from the parameters and asserted.
//
// No SDK dependency and no malloc. Every hash goes through keccak.h's permutation (the assembly on the
// device); g_lsf_perms counts the permutations. The functions leave working values (hash states, chain
// values) on the stack: the caller scrubs it (lsf_stack_scrub), as lsf_dev does at the end of every entry
// point. What a function leaves in the buffers it is given is said at each function.

#include <stdbool.h>
#include <stdint.h>

// ---- Parameters (tests/signer/ref.py: N, LAYERS, K, A, V, W, T, MSG_LEN, STANDARD) ----

#define LSF_N          20u   // bytes of a hash value
#define LSF_SEED_BYTES 32u
#define LSF_PRF_BYTES  32u
#define LSF_MSG_BYTES  40u
#define LSF_PK_BYTES   (2u * LSF_N)
#define LSF_LAYERS     3u
#define LSF_H0         5u    // bottom layer
#define LSF_H1         5u    // middle layer
#define LSF_HTOP       20u   // top layer
#define LSF_H          (LSF_H0 + LSF_H1 + LSF_HTOP)
#define LSF_K          17u   // FORS trees
#define LSF_A          10u   // their height
#define LSF_V          40u   // WOTS+C chains
#define LSF_CHAIN      16u   // positions of a chain (W)
#define LSF_T          375u  // the sum of the digits of a codeword
#define LSF_KEPT_B     10u   // the profile: the signer keeps the top leaves 0 .. 2^10 - 1
#define LSF_KEPT       (1u << LSF_KEPT_B)
#define LSF_SURROGATES (LSF_HTOP - LSF_KEPT_B)  // 10: one per level of the top tree from the kept subtree's root up
// Signatures per key: the limit lean-sphincs commit 1acb541 proves in Lean for this profile at 159 bits
// (its scripts/scheme.py, LIMITS[10]; formal/Scheme/Spec.lean, Profile.limit). A test build may lower it.
#ifndef LSF_LIFETIME
#define LSF_LIFETIME   130687u
#endif

#define LSF_STATIC_ASSERT(cond, name) typedef char lsf_static_assert_##name[(cond) ? 1 : -1]

// The revision of the scheme this file implements: the first 32 bits of lean-sphincs commit 1acb541. Anything
// kept by one revision or parameter set (lsf_dev's store) must not be read by another: change this number with
// any change to a parameter above or to what a hash below takes, and tie the store's format version to it.
#define LSF_SCHEME_ID 0x1ACB5413u

// ---- Hash inputs ----

#define LSF_RATE        136u  // bytes Keccak-256 and SHAKE256 absorb or give per permutation
#define LSF_ADRS_BYTES  22u
#define LSF_HEAD_BYTES  (LSF_N + LSF_ADRS_BYTES)  // 42: P || ADRS, the start of every hash but two
#define LSF_FRAME_BYTES 20u   // 0x00 || 0x12 || "leanSPHINCS:160-v1"
// The permutations of a hash of `len` bytes: len / 136 + 1.
#define LSF_HASH_PERMS(len) ((len) / LSF_RATE + 1u)

LSF_STATIC_ASSERT(LSF_HEAD_BYTES == 42u, the_head_of_a_hash_is_42_bytes);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + LSF_N == 62u && LSF_HASH_PERMS(62u) == 1u, a_chain_step_is_62_bytes_one_block);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + 2u * LSF_N == 82u && LSF_HASH_PERMS(82u) == 1u, a_tree_node_is_82_bytes_one_block);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + LSF_N + 4u == 66u && LSF_HASH_PERMS(66u) == 1u, an_encoding_is_66_bytes_one_block);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + LSF_V * LSF_N == 842u && LSF_HASH_PERMS(842u) == 7u, a_one_time_public_key_is_842_bytes_7_blocks);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + LSF_K * LSF_N == 382u && LSF_HASH_PERMS(382u) == 3u, a_fors_key_is_382_bytes_3_blocks);
LSF_STATIC_ASSERT(LSF_HEAD_BYTES + LSF_SEED_BYTES == 74u && LSF_HASH_PERMS(74u) == 1u, a_secrets_call_absorbs_74_bytes_one_block);
LSF_STATIC_ASSERT(LSF_PRF_BYTES + LSF_N + LSF_FRAME_BYTES + LSF_MSG_BYTES == 112u && LSF_HASH_PERMS(112u) == 1u,
                  the_randomizer_hashes_112_bytes_one_block);
LSF_STATIC_ASSERT(3u * LSF_N + LSF_FRAME_BYTES + LSF_MSG_BYTES == 120u && LSF_HASH_PERMS(120u) == 1u,
                  the_digest_hashes_120_bytes_one_block);
LSF_STATIC_ASSERT(4u * LSF_V == 8u * LSF_N && LSF_CHAIN == 16u, the_digits_are_the_160_bits_of_a_hash_value);
LSF_STATIC_ASSERT(LSF_T <= LSF_V * (LSF_CHAIN - 1u), the_target_sum_can_be_reached);

// ---- The signature: R | FORS | layer 0 | layer 1 | layer 2 ----
//
// Byte offsets (all paths run from leaf to root)
//     0   R, 20 bytes
//    20   FORS, 17 openings of 220 bytes
//  3760   bottom layer, 804-byte WOTS+C and 5 siblings
//  4664   middle layer, 804-byte WOTS+C and 5 siblings
//  5568   top layer, 804-byte WOTS+C followed by the path at 6372
//  6572   last 10 siblings (surrogates), ending at 6772
#define LSF_FORS_TREE_BYTES ((LSF_A + 1u) * LSF_N)          // 220
#define LSF_FORS_BYTES      (LSF_K * LSF_FORS_TREE_BYTES)   // 3,740
#define LSF_WOTS_BYTES      (4u + LSF_V * LSF_N)            // 804: a counter and 40 chain values
#define LSF_LAYER_BYTES(h)  (LSF_WOTS_BYTES + (h) * LSF_N)
#define LSF_SIG_BYTES       (LSF_N + LSF_FORS_BYTES + LSF_LAYER_BYTES(LSF_H0) + LSF_LAYER_BYTES(LSF_H1) + LSF_LAYER_BYTES(LSF_HTOP))
#define LSF_OFF_FORS        LSF_N
#define LSF_OFF_LAYER0      (LSF_OFF_FORS + LSF_FORS_BYTES)
#define LSF_OFF_LAYER1      (LSF_OFF_LAYER0 + LSF_LAYER_BYTES(LSF_H0))
#define LSF_OFF_LAYER2      (LSF_OFF_LAYER1 + LSF_LAYER_BYTES(LSF_H1))
#define LSF_OFF_TOP_PATH    (LSF_OFF_LAYER2 + LSF_WOTS_BYTES)             // the kept subtree's 10 siblings
#define LSF_OFF_SURROGATES  (LSF_OFF_TOP_PATH + LSF_KEPT_B * LSF_N)       // the 10 surrogates

LSF_STATIC_ASSERT(LSF_SIG_BYTES == 6772u, signature_is_6772_bytes);
LSF_STATIC_ASSERT(LSF_PK_BYTES == 40u && LSF_MSG_BYTES == 40u && LSF_H == 30u, key_message_and_height);
LSF_STATIC_ASSERT(LSF_FORS_TREE_BYTES == 220u && LSF_FORS_BYTES == 3740u && LSF_WOTS_BYTES == 804u, fors_and_wots_sizes);
LSF_STATIC_ASSERT(LSF_LAYER_BYTES(LSF_H0) == 904u && LSF_LAYER_BYTES(LSF_H1) == 904u && LSF_LAYER_BYTES(LSF_HTOP) == 1204u, layer_sizes);
LSF_STATIC_ASSERT(LSF_OFF_FORS == 20u && LSF_OFF_LAYER0 == 3760u && LSF_OFF_LAYER1 == 4664u && LSF_OFF_LAYER2 == 5568u,
                  signature_offsets);
LSF_STATIC_ASSERT(LSF_OFF_TOP_PATH == 6372u && LSF_OFF_SURROGATES == 6572u
                      && LSF_OFF_SURROGATES + LSF_SURROGATES * LSF_N == LSF_SIG_BYTES,
                  the_surrogates_end_the_signature);
LSF_STATIC_ASSERT(LSF_HTOP > LSF_KEPT_B && LSF_KEPT == 1024u && LSF_SURROGATES == 10u, the_kept_subtree_and_its_surrogates);

// The first 170 bits of the digest select FORS leaves. Skip the remaining
// six bits of byte 21. Bytes 22..25 give the low 25 tree bits, byte 26 the low 5 leaf bits.
#define LSF_DIGEST_FORS_BYTES ((LSF_K * LSF_A + 7u) / 8u)
#define LSF_DIGEST_TB         ((LSF_H - LSF_H0 + 7u) / 8u)      // 4 bytes of tree
#define LSF_DIGEST_LB         ((LSF_H0 + 7u) / 8u)              // 1 byte of leaf
LSF_STATIC_ASSERT(LSF_K * LSF_A == 170u && LSF_DIGEST_FORS_BYTES == 22u, the_fors_indices_take_22_bytes);
LSF_STATIC_ASSERT(LSF_DIGEST_TB == 4u && LSF_DIGEST_LB == 1u, digest_index_is_4_and_1_bytes);
LSF_STATIC_ASSERT(LSF_DIGEST_FORS_BYTES + LSF_DIGEST_TB + LSF_DIGEST_LB <= 32u, digest_fields_fit_32_bytes);
LSF_STATIC_ASSERT(LSF_H < 32u && LSF_A <= 16u, an_index_fits_32_bits_and_a_fors_index_16);

// ---- Permutation counts that follow from the lengths (lean-sphincs' cost model, scripts/scheme.py) ----

// One secrets call read to its end: the absorb gives the first block, each further block is one more.
#define LSF_SECRETS_PERMS(count) (((count) * LSF_N + LSF_RATE - 1u) / LSF_RATE)
#define LSF_PERMS_WOTS_SECRETS   LSF_SECRETS_PERMS(LSF_V)                 // 6
#define LSF_PERMS_FORS_SECRETS   LSF_SECRETS_PERMS(1u << LSF_A)           // 151
#define LSF_PERMS_SURROGATES     LSF_SECRETS_PERMS(LSF_SURROGATES)        // 2
#define LSF_PERMS_WOTS_PK        LSF_HASH_PERMS(LSF_HEAD_BYTES + LSF_V * LSF_N)   // 7
#define LSF_PERMS_FORS_KEY       LSF_HASH_PERMS(LSF_HEAD_BYTES + LSF_K * LSF_N)   // 3
// A one-time key (a leaf of a tree): its secrets, 40 chains of 15 steps, its public key.
#define LSF_PERMS_LEAF           (LSF_PERMS_WOTS_SECRETS + LSF_V * (LSF_CHAIN - 1u) + LSF_PERMS_WOTS_PK)   // 613
// A FORS tree: its secrets, 1,024 leaves, 1,023 nodes.
#define LSF_PERMS_FORS_TREE      (LSF_PERMS_FORS_SECRETS + (1u << LSF_A) + ((1u << LSF_A) - 1u))          // 2,198
// A lower tree of height h, rebuilt: its leaves and its nodes.
#define LSF_PERMS_TREE(h)        ((1u << (h)) * LSF_PERMS_LEAF + ((1u << (h)) - 1u))                       // 19,647
// The verifier: the digest, FORS (17 x (a leaf and 10 nodes), the key), per layer an encoding, the chain steps
// left (600 - 375), the one-time public key, and a node per level.
#define LSF_PERMS_VERIFY                                                                             \
    (1u + LSF_K * (LSF_A + 1u) + LSF_PERMS_FORS_KEY                                                  \
     + LSF_LAYERS * (1u + LSF_V * (LSF_CHAIN - 1u) - LSF_T + LSF_PERMS_WOTS_PK) + LSF_H)             // 920
// Key generation without what the store adds: P and SK.prf, 1,024 one-time keys, 1,023 nodes, the
// surrogates, a node per surrogate.
#define LSF_PERMS_KEYGEN (1u + LSF_KEPT * LSF_PERMS_LEAF + (LSF_KEPT - 1u) + LSF_PERMS_SURROGATES + LSF_SURROGATES)  // 628,748

LSF_STATIC_ASSERT(LSF_PERMS_WOTS_SECRETS == 6u && LSF_PERMS_FORS_SECRETS == 151u && LSF_PERMS_SURROGATES == 2u,
                  secrets_take_6_151_and_2_permutations);
LSF_STATIC_ASSERT(LSF_V * LSF_N == 800u && (1u << LSF_A) * LSF_N == 20480u && LSF_SURROGATES * LSF_N == 200u,
                  secrets_are_800_20480_and_200_bytes);
LSF_STATIC_ASSERT(LSF_PERMS_WOTS_PK == 7u && LSF_PERMS_FORS_KEY == 3u && LSF_PERMS_LEAF == 613u, a_one_time_key_is_613_permutations);
LSF_STATIC_ASSERT(LSF_PERMS_FORS_TREE == 2198u && LSF_PERMS_TREE(LSF_H0) == 19647u && LSF_PERMS_TREE(LSF_H1) == 19647u,
                  a_fors_tree_and_a_lower_tree);
LSF_STATIC_ASSERT(LSF_PERMS_VERIFY == 920u && LSF_PERMS_KEYGEN == 628748u, verification_and_key_generation);

// Address types (ref.py: 0 to 6 are FIPS 205's).
enum {
    LSF_AT_CHAIN = 0,       // a chain step: key pair = the leaf, word2 = the chain, word3 = the position
    LSF_AT_WOTS_PK = 1,     // a one-time public key: key pair = the leaf
    LSF_AT_TREE = 2,        // a tree node: word2 = its height, word3 = its index
    LSF_AT_FORS_TREE = 3,   // a FORS leaf or node: key pair = the bottom leaf, word2 = height, word3 = index
    LSF_AT_FORS_ROOTS = 4,  // the FORS key: key pair = the bottom leaf
    LSF_AT_WOTS_PRF = 5,    // the secrets of a one-time key: key pair = the leaf
    LSF_AT_FORS_PRF = 6,    // the secrets of a FORS tree: key pair = the bottom leaf, word3 = c << 10
    LSF_AT_ENCODING = 7,    // the digits a one-time key signs: key pair = the leaf
    LSF_AT_SURROGATE = 8,   // the surrogates: layer 2, tree 0
    LSF_AT_KEYS = 9,        // P and SK.prf
};

extern uint32_t g_lsf_perms;

// The secrets and public values of a key.
typedef struct {
    uint8_t seed[LSF_SEED_BYTES];
    uint8_t P[LSF_N];
    uint8_t prf[LSF_PRF_BYTES];
    uint8_t root[LSF_N];
} lsf_key_t;

// ADRS(layer, tree, type, keypair, word2, word3), 22 bytes. A tree index is under 2^25, so the tree's four
// high bytes are zero; layer and type are one byte.
void lsf_adrs(uint8_t out[LSF_ADRS_BYTES], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair, uint32_t word2,
              uint32_t word3);

// The frame of a message, 20 bytes: 0x00 || 0x12 || the context. (For tests and reports; the hashes that use
// it are inside.)
const uint8_t *lsf_frame(void);

// ---- Th of one block ----

// Four whole lanes hold P and the first 12 address bytes. The last two
// key-pair bytes are prepended to the variable part of each hash.
typedef struct {
    uint32_t s[50];
    uint8_t  pair_tail[2];
} lsf_tpl_t;

void lsf_tpl_init(lsf_tpl_t *t, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair);

// Th(P, ADRS(t's layer, tree, type, key pair, word2, word3), x) for x of one hash value (62 bytes hashed: a
// FORS leaf) and of two (82 bytes: a tree node, a FORS node). One permutation each.
void lsf_th1(lsf_tpl_t *t, uint32_t word2, uint32_t word3, const uint8_t x[LSF_N], uint8_t out[LSF_N]);
void lsf_th2(lsf_tpl_t *t, uint32_t word2, uint32_t word3, const uint8_t x[2 * LSF_N], uint8_t out[LSF_N]);

// ---- The sponge, for the hashes of several blocks and the ones without an address ----

// An incremental Keccak sponge (rate 136). 340 bytes.
typedef struct {
    uint32_t s[50];
    uint32_t blk[34];
    uint32_t used;
} lsf_sponge_t;

void lsf_sponge_init(lsf_sponge_t *c);
void lsf_sponge_absorb(lsf_sponge_t *c, const uint8_t *in, uint32_t len);
// Pads (pad: 0x01 Keccak-256), permutes, writes out_len <= 136 bytes (more is cut to 136) and wipes c.
void lsf_sponge_final(lsf_sponge_t *c, uint8_t pad, uint8_t *out, uint32_t out_len);
// lsf_sponge_init, then P || ADRS(layer, tree, type, keypair, word2, word3) absorbed: the start of a Th of any
// length. Then lsf_sponge_absorb(x ...) and lsf_sponge_final(c, 0x01, out, LSF_N).
void lsf_sponge_adrs(lsf_sponge_t *c, const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t type, uint32_t keypair,
                     uint32_t word2, uint32_t word3);

// ---- Secrets: one SHAKE256 call, read secret by secret ----
//
// SHAKE256(P || ADRS || SK.seed) gives `count` secrets of 20 bytes, in order. The whole output is never held:
// the state of the sponge is kept and a secret is read from it when asked for, one permutation whenever a
// 136-byte block of output is used up. So the 20,480 bytes of a FORS tree's secrets cost 208 bytes of RAM (this
// structure), and so do the 800 bytes of a one-time key's.
//
//   lsf_secrets_t sec;                          // the caller's: on its stack, or in its state
//   lsf_fors_secrets(&sec, key, tree, leaf, c); // 1 permutation (the absorb): the first block is there
//   for (j = 0; j < 1024; j++) {
//       lsf_secrets_next(&sec, secret);         // secret j; a permutation when it crosses into a new block
//       ...                                     // use it; the caller wipes `secret`
//   }                                           // 151 permutations in all; the state is wiped with the last secret
//   lsf_secrets_wipe(&sec);                     // needed only if the loop can stop early; harmless otherwise
//
// The state is SECRET while secrets are left: it gives every secret of the call, also those already read.
// lsf_secrets_next wipes it when it gives the last secret; a caller that stops before must call
// lsf_secrets_wipe. Secrets come in order only; to start again, call the init function again.
typedef struct {
    uint32_t s[50];  // SHAKE256's state
    uint32_t pos;    // bytes of the current output block already given, 0 .. 136
    uint32_t left;   // bytes not yet given, of the count * 20 asked for
} lsf_secrets_t;

#define LSF_SECRETS_MAX (1u << LSF_A)  // the most secrets one call gives: a FORS tree's 1,024

// A test-only fault injector (LSF_FAULT_HOOK=1: the native fault tests and the emulator's fault-injection build,
// which is never in dist/; lsf_dev.h has the injector of the signer). g_lsf_fault_secrets = n disturbs the n-th
// next call of lsf_secrets_next: one bit of the sponge's state is flipped before the secret is read (bit 0 of
// the first byte of the block being read), so that the block's first secret, if not read yet, and every later
// block of the call are others: a transient fault in a squeeze. g_lsf_fault_absorb = n disturbs the n-th next
// secrets call as it begins (the key derivation counts as one): one bit of the seed is flipped in the block
// the call absorbs, so that every secret of the call is another: a transient fault in an absorb. A second
// computation that made no call of its own, and read on from the first one's absorbed state, would agree
// with a first computation disturbed this way. 0: nothing. No other build has this code.
#ifndef LSF_FAULT_HOOK
#define LSF_FAULT_HOOK 0
#endif
#if LSF_FAULT_HOOK
extern uint32_t g_lsf_fault_secrets;
extern uint32_t g_lsf_fault_absorb;
#endif

// The call SHAKE256(P || ADRS(layer, tree, type, keypair, word2, word3) || seed), to be read to `count`
// secrets (more than LSF_SECRETS_MAX: none). One permutation.
void lsf_secrets_init(lsf_secrets_t *x, const uint8_t P[LSF_N], const uint8_t seed[LSF_SEED_BYTES], uint32_t layer, uint32_t tree,
                      uint32_t type, uint32_t keypair, uint32_t word2, uint32_t word3, uint32_t count);
// The 40 chain starts of the one-time key (layer, tree, leaf): ADRS(layer, tree, WOTS_PRF, leaf). 6
// permutations when read to the end (this call 1, lsf_secrets_next 5).
void lsf_wots_secrets(lsf_secrets_t *x, const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf);
// The 1,024 leaf secrets of FORS tree c under the bottom leaf (tree, leaf): ADRS(0, tree, FORS_PRF, leaf, 0,
// c << 10). 151 permutations when read to the end (this call 1, lsf_secrets_next 150).
void lsf_fors_secrets(lsf_secrets_t *x, const lsf_key_t *k, uint32_t tree, uint32_t leaf, uint32_t c);
// The next secret into out. False, with out zeroed and the state wiped, when none is left (or the structure
// is not one that an init function made): a caller must not use out then.
bool lsf_secrets_next(lsf_secrets_t *x, uint8_t out[LSF_N]);
void lsf_secrets_wipe(lsf_secrets_t *x);

// ---- Keys ----

// The seed, P and SK.prf of a key: SHAKE256("leanSPHINCS" || eight zero bytes || b || ADRS(0, 0, KEYS) || seed)
// read to 52 bytes, b = LSF_KEPT_B = 10 (the profile is part of the key). k->root is not written: it is
// lsf_top_root's, once the kept subtree is built. One permutation. k->seed and k->prf are SECRET.
void lsf_keys(lsf_key_t *k, const uint8_t seed[LSF_SEED_BYTES]);

// The 10 surrogates of the top tree, 10 x 20 bytes in the order of the call: SHAKE256(P || ADRS(2, 0, SURROGATE)
// || seed) read to 200 bytes. Surrogate j stands for the sibling at height 10 + j of the path of every kept
// leaf: they are public, and the last 200 bytes of every signature. 2 permutations.
void lsf_surrogates(const lsf_key_t *k, uint8_t out[LSF_SURROGATES * LSF_N]);

// The root of the key from the root of its kept subtree (the node at height 10, index 0, of the top tree):
// root <- Th(P, ADRS(2, 0, TREE, 0, z, 0), root || surrogate[z - 11]) for z = 11 .. 20. 10 permutations.
void lsf_top_root(const uint8_t P[LSF_N], const uint8_t kept_root[LSF_N], const uint8_t sur[LSF_SURROGATES * LSF_N],
                  uint8_t root[LSF_N]);

// ---- WOTS+C ----

// The 40 digits of the first 20 bytes of an encoding hash, 4 bits each, most significant first; returns
// their sum.
uint32_t lsf_digits(const uint8_t h[LSF_N], uint8_t x[LSF_V]);

// The digits of Keccak-256(P || ADRS(layer, tree, ENCODING, leaf) || msg || counter) into x; returns their
// sum (a codeword if it is LSF_T). t_enc is the template of (layer, tree, LSF_AT_ENCODING, leaf). One
// permutation.
uint32_t lsf_wots_digits(lsf_tpl_t *t_enc, const uint8_t msg[LSF_N], uint32_t counter, uint8_t x[LSF_V]);

// The least counter, from *counter on, whose digits sum to LSF_T: at most `limit` attempts, one permutation
// each. True with the digits in x and *counter the counter found; false if the limit was reached, *counter
// then being the next counter to try. A counter is 4 bytes: after 0xFFFFFFFF the search is over (false, and
// *counter stays), as the specification's signer stops after 2^32 attempts.
bool lsf_wots_counter(const uint8_t P[LSF_N], uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t msg[LSF_N],
                      uint32_t *counter, uint32_t limit, uint8_t x[LSF_V]);

// value <- `steps` chain steps from position `start` of chain i. t is the template of (layer, tree,
// LSF_AT_CHAIN, leaf). A chain has 15 steps, positions 0 to 14: steps beyond the chain's end are not made.
// One permutation a step. A value below the one a signature shows is SECRET (it is in `value` on the way).
void lsf_chain(lsf_tpl_t *t, uint32_t i, uint32_t start, uint32_t steps, uint8_t value[LSF_N]);

// The one-time public key (a tree leaf) of (layer, tree, leaf): its 40 secrets, 40 chains of 15 steps, Th of
// the 40 chain ends. If x is not NULL (40 digits, each 0 .. 15), the chain values at positions x[i] are also
// written to chains (40 x 20 bytes): the one-time signature of x. 613 permutations either way. Nothing
// secret is left in the outputs.
void lsf_wots_leaf(const lsf_key_t *k, uint32_t layer, uint32_t tree, uint32_t leaf, const uint8_t *x, uint8_t *chains,
                   uint8_t out[LSF_N]);

// ---- Merkle trees ----

// A tree built leaf by leaf (a stack of at most height + 1 nodes), which collects the authentication path of
// one leaf. The node hash is Th(P, ADRS(t's layer, tree, type, key pair, level, (base << (height - level)) +
// index), left || right): base 0 for the hypertree's trees (template of (layer, tree, LSF_AT_TREE, 0)), c for
// FORS tree c (template of (0, tree, LSF_AT_FORS_TREE, the bottom leaf)). 232 bytes; not secret.
#define LSF_TREEHASH_NODES (LSF_A + 1u)  // 11: the tallest tree built this way is a FORS tree
LSF_STATIC_ASSERT(LSF_H0 <= LSF_A && LSF_H1 <= LSF_A, the_treehash_stack_holds_every_tree_built_with_it);
typedef struct {
    uint8_t  node[LSF_TREEHASH_NODES][LSF_N];
    uint8_t  level[LSF_TREEHASH_NODES];
    uint32_t sp;
    uint32_t next;     // the next leaf to push
    uint32_t target;   // the leaf whose path is collected
    uint32_t height;
    uint32_t base;
} lsf_treehash_t;

// height <= 10 (more is cut to 10).
void lsf_treehash_init(lsf_treehash_t *th, uint32_t height, uint32_t target, uint32_t base);
// Pushes leaf th->next; the siblings of the target's path go to path[level * 20] (height x 20 bytes; NULL:
// no path is collected). When the last leaf (2^height - 1) is pushed, the root is th->node[0]; further
// leaves are ignored. A push makes as many permutations as it completes nodes: 2^height - 1 for a tree.
void lsf_treehash_push(lsf_treehash_t *th, lsf_tpl_t *t_node, const uint8_t leaf[LSF_N], uint8_t *path);

// ---- FORS ----

// The FORS key of the bottom leaf (tree, leaf): Th(P, ADRS(0, tree, FORS_ROOTS, leaf), the 17 roots), what the
// bottom one-time key signs. 3 permutations.
void lsf_fors_key(const uint8_t P[LSF_N], uint32_t tree, uint32_t leaf, const uint8_t roots[LSF_K * LSF_N], uint8_t out[LSF_N]);

// ---- The randomizer and the digest ----

// The base of the randomizer of m: the first 20 bytes of Keccak-256(SK.prf || P || FRAME || m). One permutation.
void lsf_rand_init(const lsf_key_t *k, const uint8_t m[LSF_MSG_BYTES], uint8_t R0[LSF_N]);
// R <- R + 1 modulo 2^160, R a big-endian number: the next randomizer of the walk.
void lsf_rand_add(uint8_t R[LSF_N], uint32_t n);
void lsf_rand_next(uint8_t R[LSF_N]);

// The digest Keccak-256(R || P || root || FRAME || m): its index (30 bits) and the 17 FORS indices (10 bits
// each). A context holds the fixed part of the block, so that an attempt of the walk is one permutation.
// 208 bytes; not secret.
typedef struct {
    lsf_tpl_t t;
    uint8_t   P4[4];  // P's first 4 bytes, which share the attempt's words with R
} lsf_digest_t;
void lsf_digest_init(lsf_digest_t *d, const uint8_t P[LSF_N], const uint8_t root[LSF_N], const uint8_t m[LSF_MSG_BYTES]);
void lsf_digest(lsf_digest_t *d, const uint8_t R[LSF_N], uint32_t *index, uint16_t indices[LSF_K]);

// (tree, leaf) of an index at a layer (0 bottom, 1 middle, 2 top; more is taken as 2): layer 0 (index >> 5,
// index & 31), layer 1 (index >> 10, (index >> 5) & 31), layer 2 (0, index >> 10).
void lsf_position(uint32_t index, uint32_t layer, uint32_t *tree, uint32_t *leaf);
// True if the index's leaf of the top tree is one the signer keeps (0 .. 1,023): where the walk stops.
static inline bool lsf_index_kept(uint32_t index) {
    return (index >> (LSF_H0 + LSF_H1)) < LSF_KEPT;
}

// ---- The verifier ----

// True if sig is a signature of m under pk (P || root). It is the scheme's verifier: it accepts a signature
// at any leaf of the top tree (a signature of a key of the other profile too), not only at the leaves this
// signer keeps. 920 permutations for a signature it accepts.
bool lsf_verify(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES]);

// The same, and what the verifier itself derived from the signature: its index (30 bits) and the value its top
// one-time key signs (the root of the middle tree, recomputed from the signature's lower layers). The signer
// records and compares these, not its own working values (lsf_dev.h). Either pointer may be NULL. *index_out
// is written before anything is checked; top_msg only if the two lower layers' sums are right.
bool lsf_verify_top(const uint8_t pk[LSF_PK_BYTES], const uint8_t m[LSF_MSG_BYTES], const uint8_t sig[LSF_SIG_BYTES],
                    uint32_t *index_out, uint8_t top_msg[LSF_N]);

void lsf_wipe(void *p, uint32_t len);

// lsf_stack_scrub zeroes LSF_SCRUB_BYTES below its caller's frame, which lsf_dev's entry points call last.
#define LSF_SCRUB_BYTES 3072u
void lsf_stack_scrub(void);
