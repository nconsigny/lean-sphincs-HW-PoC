#pragma once

// The hardware-wallet signer of leanSphincs (lean-sphincs commit 898685d, standard users' profile: lsf.h): key
// generation and signing as resumable state machines over a small flash store, a signature counter, fault
// checks.
//
// Profile (standard users, b = 10): the key keeps the first 2^10 leaves of the top tree; the 8 levels above
// them (18 - 10) are surrogates; the two lower trees and the FORS trees are rebuilt at every signature. The
// whole kept subtree (2,047 nodes) is cached in flash. The randomizer walk lands in the kept subtree after
// 2^(18 - 10) = 256 attempts expected. The key signs at most LSF_LIFETIME = 287,700 messages, the limit
// lean-sphincs proves for this profile (lsf.h).
//
// Store (offsets in bytes; 172 pages of 512):
//   0, 512       the key header, two slots written alternately (a sequence number picks the newest valid
//                one, so a torn header write leaves the previous one). Format version 3: it names the
//                scheme revision (LSF_SCHEME_ID) and holds 8 surrogates. A header of version 1 (app 0.5.0,
//                h = 34, 13 surrogates) or 2 (app 0.6.0, 16 + 6 + 6, 7 surrogates) is not a header for
//                this app: such a store has no key.
//   1,024        the kept subtree: 74 pages of 28 nodes (level by level, leaves first) and a check
//   38,912       the signature counter: a ring of 32 one-record pages; the newest valid record counts
//   55,296       the top-layer tags: 64 pages of 16 records of 32 bytes, one record per kept top leaf
//   88,064       end (LSF_STORE_BYTES)
// The ring and the tags are bound to the key (its P and root). The last unit of a key generation sets
// them up for the key it has computed: the counter at zero, every tag empty. If they are already that
// key's and show that it has signed (its READY header was lost and the key generation is resumed from
// the header before it, or the key is made again from its seed), they are kept: a key's counter and
// tags are never cleared by generating that key.
//
// Fault countermeasures (each a compile-time flag, 1 by default; README.md, "Fault countermeasures").
// In this profile one-time keys sign more than once: a kept top key signs the root of its middle tree
// about 281 times over the lifetime (287,700 / 2^10), a middle key the root of its bottom tree about 9
// times (287,700 / 2^15), a bottom key its FORS key whenever its leaf is drawn again (2^20 leaves). One
// transient fault in the value such a key signs, or in its least-counter search, would make it sign a
// second codeword in a signature that verifies, which verification before release cannot see. So:
//   LSF_CM_TOP_TAGS           trust on first use for the top layer. Every kept top leaf has a record
//                             in flash, written "empty" at key generation; the first signature under
//                             a leaf writes into it what the leaf's key signed (the middle root and
//                             the counter, both as the verifier recomputes them from the signature),
//                             read back before release. Later signatures under that leaf are released
//                             only if they sign the same. A record is never overwritten; a record
//                             that fails its check (damaged, torn, or erased: zeros are not "empty")
//                             refuses that leaf for good (fail closed).
//   LSF_CM_DOUBLE_MIDDLE      the middle tree is built twice when its top leaf has no tag yet (with
//                             LSF_CM_TOP_TAGS=0: at every signature), the roots compared. With tags
//                             this is for availability only: without it a fault at a leaf's first
//                             use is recorded and that leaf then refuses every honest signature.
//   LSF_CM_DOUBLE_BOTTOM      the bottom tree is built twice at every signature, the roots compared
//   LSF_CM_DOUBLE_FORS        the FORS key is computed twice at every signature, the two compared
//   LSF_CM_COUNTER_RECHECK    each layer's least-counter search is run a second time from 0: it must
//                             stop at the same counter with the same digits
// A second computation starts from the seed again: the secrets of a FORS tree or of a one-time key are one
// SHAKE256 call (lsf.h), made anew for it; nothing of the first computation is read but the value compared.
// Every check that passes sets a bit; a signature is released only with all of them set, after it
// verified. The checks see ONE transient fault. They do not see the same fault twice (both
// computations wrong alike), a fault in a computation together with a skip of its comparison, or
// a rollback of the flash. Nor do they see a fault in the randomizer walk: the signature made at
// another randomizer is valid and is released (no one-time key signs a second value by it, and the
// counter counts it; README.md, "What this does not cover").
// Always there, without a flag: the verification of the whole signature before release; the top one-time
// key compared with the cached leaf; and, at key generation, the surrogates and the root above the kept
// subtree computed twice (10 permutations more; the kept subtree itself is computed once).
//
// The platform gives lsf_store_read / lsf_store_write (bounded to the store) and nothing else; the
// device backs them with NVM, the native tests with a byte array.

#include <stdbool.h>
#include <stdint.h>

#include "lsf.h"

#ifndef LSF_TEST_MODE
#define LSF_TEST_MODE 0
#endif

#define LSF_PAGE         512u
#define LSF_HDR_OFF      0u
#define LSF_TREE_OFF     (2u * LSF_PAGE)
#define LSF_NODES        (2u * LSF_KEPT - 1u)  // 2,047
#define LSF_NODES_PER_PG 28u
#define LSF_TREE_PAGES   ((LSF_NODES + LSF_NODES_PER_PG - 1u) / LSF_NODES_PER_PG)  // 74
#define LSF_LEAF_PAGES   (LSF_KEPT / LSF_NODES_PER_PG)                             // 36 pages of leaves only
#define LSF_RING_OFF     (LSF_TREE_OFF + LSF_TREE_PAGES * LSF_PAGE)
#define LSF_RING_SLOTS   32u
#define LSF_TAG_OFF      (LSF_RING_OFF + LSF_RING_SLOTS * LSF_PAGE)
#define LSF_TAG_SLOT     32u
#define LSF_TAGS_PER_PG  (LSF_PAGE / LSF_TAG_SLOT)     // 16
#define LSF_TAG_PAGES    (LSF_KEPT / LSF_TAGS_PER_PG)  // 64
#define LSF_STORE_BYTES  (LSF_TAG_OFF + LSF_TAG_PAGES * LSF_PAGE)

LSF_STATIC_ASSERT(LSF_NODES == 2047u && LSF_TREE_PAGES == 74u && LSF_LEAF_PAGES == 36u && LSF_TAG_PAGES == 64u,
                  store_pages);
LSF_STATIC_ASSERT(LSF_RING_OFF == 38912u && LSF_TAG_OFF == 55296u && LSF_STORE_BYTES == 88064u, store_layout);
LSF_STATIC_ASSERT(LSF_NODES_PER_PG *LSF_N + 8u <= LSF_PAGE && LSF_KEPT % LSF_TAGS_PER_PG == 0u, store_pages_fit);

#ifndef LSF_CM_TOP_TAGS
#define LSF_CM_TOP_TAGS 1
#endif
#ifndef LSF_CM_DOUBLE_MIDDLE
#define LSF_CM_DOUBLE_MIDDLE 1
#endif
#ifndef LSF_CM_DOUBLE_BOTTOM
#define LSF_CM_DOUBLE_BOTTOM 1
#endif
#ifndef LSF_CM_DOUBLE_FORS
#define LSF_CM_DOUBLE_FORS 1
#endif
#ifndef LSF_CM_COUNTER_RECHECK
#define LSF_CM_COUNTER_RECHECK 1
#endif

// A test-only fault injector (LSF_FAULT_HOOK, lsf.h: the native tests, and an emulator-only build of the app
// that is never in dist/: scripts/build.sh fault). When the signer reaches point g_lsf_fault it injects one
// transient fault, then disarms.
//   Points 1 to 8 and 10 are of the kind verification cannot see: the tree points flip a bit in the leaf next
//   to the opened one, so the tree, its root and the released path stay consistent with each other; the
//   counter points skip the least counter once (a larger valid counter is used).
//   Points 11 and 12 flip a bit of the top authentication path as it is copied into the signature (a node of
//   the kept subtree, a surrogate): the verification before release must refuse it.
//   Points 13 to 19 disturb the squeeze of a SHAKE256 call that gives secrets (lsf.h, g_lsf_fault_secrets:
//   one bit of the sponge's state, so the call's first secret and those of every later block are others):
//   the leaf secrets of a FORS tree, and the chain starts of the one-time key that signs in the bottom
//   tree, in the middle tree and in the top tree. In a lower tree the wrong key's signature and its leaf
//   agree, so that tree's root changes and the signature still verifies: the second computations and the
//   tag must refuse it. In the top tree the one-time key differs from the cached leaf.
//   Points 20 and 21 disturb the squeeze of the surrogates at key generation (first and second computation).
//   Points 22 to 27 disturb the absorb of a secrets call (lsf.h, g_lsf_fault_absorb: one bit of the seed in
//   the block, so every secret of the call is another): FORS tree 0 and the signing key of each lower tree,
//   in the first and in the second computation. They tell a second computation that makes its own call from
//   one that would read on from the first call's absorbed state.
//   Points 28 to 33 are faults on control flow: a second computation is not made at all (the FORS key, the
//   bottom tree, the middle tree at a top leaf's first signature, a layer's counter search). Its check bit
//   then stays clear: the release gate (LSF_CK_*) must refuse the signature.
//   Point 34 is NOT covered by any check (README.md, "What this does not cover"): the base of the randomizer
//   walk is disturbed. The signature is released: it is valid, under another randomizer.
enum {
    LSF_FP_NONE = 0,
    LSF_FP_FORS_KEY = 1,          // FORS tree 0, first computation: the FORS key changes
    LSF_FP_BOTTOM_ROOT = 2,       // the bottom tree, first computation: its root changes
    LSF_FP_MIDDLE_ROOT = 3,       // the middle tree, first computation: likewise
    LSF_FP_COUNTER0 = 4,          // the least counter of layer 0 (then 5: layer 1, 6: the top layer) is skipped
    LSF_FP_FORS_KEY2 = 7,         // FORS tree 0, second computation
    LSF_FP_BOTTOM_ROOT2 = 8,      // the bottom tree, second computation
    LSF_FP_CUT_AFTER_TAG = 9,     // not a fault: signing stops right after the tag write (a power cut there)
    LSF_FP_MIDDLE_ROOT2 = 10,     // the middle tree, second computation (at a top leaf's first signature)
    LSF_FP_TOP_SIBLING = 11,      // the top path's first node (height 0, from the kept subtree), in the signature
    LSF_FP_SURROGATE = 12,        // the top path's last node (the last surrogate), in the signature
    LSF_FP_FORS_SECRETS = 13,     // the squeeze of FORS tree 0's secrets, first computation
    LSF_FP_FORS_SECRETS2 = 14,    // the same, second computation
    LSF_FP_BOTTOM_SECRETS = 15,   // the squeeze of the chain starts of the bottom tree's signing key, first build
    LSF_FP_BOTTOM_SECRETS2 = 16,  // the same key, second build
    LSF_FP_MIDDLE_SECRETS = 17,   // the squeeze of the chain starts of the middle tree's signing key, first build
    LSF_FP_MIDDLE_SECRETS2 = 18,  // the same key, second build (at a top leaf's first signature)
    LSF_FP_TOP_SECRETS = 19,      // the squeeze of the chain starts of the top one-time key
    LSF_FP_KG_SURROGATES = 20,    // key generation: the squeeze of the surrogates, first computation
    LSF_FP_KG_SURROGATES2 = 21,   // key generation: the same, second computation
    LSF_FP_FORS_ABSORB = 22,      // the absorb of the call for FORS tree 0's secrets, first computation
    LSF_FP_FORS_ABSORB2 = 23,     // the same, second computation
    LSF_FP_BOTTOM_ABSORB = 24,    // the absorb of the call for the bottom tree's signing key, first build
    LSF_FP_BOTTOM_ABSORB2 = 25,   // the same key, second build
    LSF_FP_MIDDLE_ABSORB = 26,    // the absorb of the call for the middle tree's signing key, first build
    LSF_FP_MIDDLE_ABSORB2 = 27,   // the same key, second build (at a top leaf's first signature)
    LSF_FP_SKIP_FORS2 = 28,       // the second computation of the FORS key is not made
    LSF_FP_SKIP_BOTTOM2 = 29,     // the second build of the bottom tree is not made
    LSF_FP_SKIP_MIDDLE2 = 30,     // the second build of the middle tree is not made (a top leaf's first signature)
    LSF_FP_SKIP_RECHECK0 =
        31,            // the second counter search of layer 0 (then 32: layer 1, 33: the top layer) is not made
    LSF_FP_WALK = 34,  // the base of the randomizer walk, one bit (not covered: a valid signature is released)
    LSF_FP_N
};
#if LSF_FAULT_HOOK
extern uint32_t g_lsf_fault;
#endif

// Statistics for the tests (the totals and the nine phase columns that a TEST build's GET_STATS answers): 1
// in TEST builds and in the native tests, 0 in the default build, whose lsf_dev_t does not have the fields.
#ifndef LSF_STATS
#define LSF_STATS LSF_TEST_MODE
#endif

// A budget counts perms, and LSF_WRITE_COST for each page write ("units").
#define LSF_WRITE_COST  15u   // a page write was measured at about 2.5 ms (README.md)
#define LSF_RUN_OVER    14u   // a run passes its limit by at most this: the last FORS leaf, FORS key
#define LSF_ATOM_PRE    556u  // largest whole sub-step before the top layer: a lower-tree leaf, 5 nodes
#define LSF_ATOM_POST   865u  // from the top layer on: verification and commit at a first use, two writes
#define LSF_ATOM_KEYGEN 588u  // key generation: a leaf, its page's check, the header's, two writes
#define LSF_KG_OVER     30u  // a run of key generation's last unit: a page of tag records, a write
LSF_STATIC_ASSERT(LSF_RUN_OVER == 1u + LSF_A + LSF_PERMS_FORS_KEY,
                  a_run_ends_with_a_leaf_its_10_nodes_and_the_fors_key);
LSF_STATIC_ASSERT(LSF_ATOM_PRE == LSF_PERMS_LEAF + LSF_H0 && LSF_ATOM_PRE == LSF_PERMS_LEAF + LSF_H1,
                  a_lower_tree_leaf_completes_at_most_5_nodes);

// THE SLICE RULE of lsf_dev_sign_step. A call runs sub-steps (below) and counts what they do in `done`
// (units). A RUN (walk digests, counters, FORS leaves) is given the limit
//     budget > done ? budget - done : 1          (a saturating subtraction: it cannot wrap)
// and stops at it. A WHOLE sub-step (a one-time key, TOP, VERIFY) is started only as the first sub-step of
// the call, or if done + its size <= budget. The call ends with LSF_MORE as soon as done >= budget or the
// next whole sub-step does not fit. A budget of 0 is taken as 1. Hence one call does at most
//     max(budget + LSF_RUN_OVER, LSF_ATOM_PRE)    units if it runs neither TOP nor VERIFY,
//     max(budget + LSF_RUN_OVER, LSF_ATOM_POST)   units in any case.
// No state of a secrets call is derived again when a run resumes: NOTHING COMPUTED, AND NO PERM COUNT,
// DEPENDS ON THE BUDGETS. The stack is scrubbed (LSF_SCRUB_BYTES) at the end of every call.
//
// The sub-steps of a signature, in the order they run (the enumeration LSF_PH_* is not in that order):
//   GRIND            run     the digests of the randomizer walk, 1 perm each; the landing also reads the top
//                            leaf's tag (1). At most LSF_GRIND_UNIT digests in one run.
//   FORS, FORS2      run     leaves of the current FORS tree: a leaf is 1 to 12 perms (its hash, the nodes it
//                            completes, a squeeze when a 136-byte block of secrets is used up; the first leaf
//                            also the absorb of the tree's secrets call); the 16th tree's last leaf also the
//                            FORS key (3). A tree is 2,183 perms (2,186). Between two calls the tree-hash state
//                            and the SHAKE256 state of the tree's secrets call (SECRET, 208 bytes) stay in
//                            lsf_dev_t; the state is wiped when its tree ends and on every way out of the
//                            signature.
//   COUNTER, RECHECK run     counters of a layer's search and of its second run, 1 perm each
//   TREE, TREE2      whole   a one-time key of a lower tree and the 0 to 5 nodes it completes: 551 to 556 perms
//                            (taken as LSF_ATOM_PRE when the rule asks whether it fits)
//   TOP              whole   the top one-time key, the cached leaf, the path: 551 perms
//   VERIFY           whole   the verification, the tag, the gate, the two writes: 832 or 835 perms and 1 or 2
//                            page writes (taken as LSF_ATOM_POST)
// The order: GRIND, FORS x 16, FORS2 x 16, then for layers 0 and 1 COUNTER, RECHECK, TREE x 32, TREE2 x 32 (the
// middle tree's only at a top leaf's first signature), then for the top layer COUNTER, RECHECK, TOP, VERIFY.
//
// lsf_dev_keygen_step does whole units and ends with the first unit that reaches its budget (so it always does
// one unit, and passes the budget by less than one unit): a page of 28 leaves (LSF_UNIT_MAX = 15,435
// permutations: 28 one-time keys of 551, the page's check, the header's) or the last unit.
//
// LSF_SLICE: the budget of one step of the app's commands, about 10 s at 5,800/s.
#define LSF_SLICE    60000u
#define LSF_UNIT_MAX (LSF_NODES_PER_PG * LSF_PERMS_LEAF + 7u)
LSF_STATIC_ASSERT(LSF_UNIT_MAX == 15435u, the_largest_unit_is_a_page_of_28_one_time_keys);
// Digests of the randomizer walk in one run (one permutation each): the cap of a run, whatever its limit. An
// option for the tests only (tests/signer/run.sh): the walk takes 256 digests expected, so of the test
// vectors only the one made for it (long_walk, 4,450 attempts) reaches a second run of 4,096; with a small cap
// every walk is resumed, also inside one step. The app's builds use the default.
#ifndef LSF_GRIND_UNIT
#define LSF_GRIND_UNIT 4096u
#endif
LSF_STATIC_ASSERT(LSF_GRIND_UNIT >= 1u && LSF_GRIND_UNIT <= 4096u, a_grinding_unit_is_1_to_4096_attempts);
// The ceiling of the walk and of a counter search: 2^24 attempts, then the signature is refused. (The
// specification's signer stops after 2^32; this one refuses earlier, which fails closed. The walk passes
// 2^24 attempts with probability about e^-65536.)
#define LSF_MAX_GRIND (1u << 24)

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len);
void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len);

enum {
    LSF_OK = 0,
    LSF_MORE = 1,
    LSF_ERR_NO_KEY = -1,
    LSF_ERR_LIFETIME = -2,  // the counter is at LSF_LIFETIME
    LSF_ERR_STORE = -3,     // a stored page failed its check
    LSF_ERR_FAULT = -4,     // a fault check failed, nothing released
    LSF_ERR_CEILING = -5,
    LSF_ERR_SEQUENCE = -6,
};

enum { LSF_KEY_NONE = 0, LSF_KEY_KEYGEN = 1, LSF_KEY_READY = 2 };
enum { LSF_OP_NONE = 0, LSF_OP_KEYGEN = 1, LSF_OP_SIGN = 2, LSF_OP_SIG_READY = 3 };
enum { LSF_LOAD_OK = 0, LSF_LOAD_MODE = 1, LSF_LOAD_TREE = 2 };
// The phases of signing; the last three are the countermeasures' second computations.
enum {
    LSF_PH_GRIND,
    LSF_PH_FORS,
    LSF_PH_COUNTER,
    LSF_PH_TREE,
    LSF_PH_TOP,
    LSF_PH_VERIFY,
    LSF_PH_FORS2,
    LSF_PH_TREE2,
    LSF_PH_RECHECK,
    LSF_PH_N
};
enum { LSF_TAG_OFF_STATE = 0, LSF_TAG_EMPTY = 1, LSF_TAG_VALID = 2 };
// The checks a signature must have passed before it is released (lsf_dev_t.u.s.checks).
#define LSF_CK_FORS     0x01u  // the FORS key computed twice, equal
#define LSF_CK_BOTTOM   0x02u  // the bottom tree built twice, equal
#define LSF_CK_MIDDLE   0x04u  // the middle tree built twice, equal
#define LSF_CK_COUNTER0 0x08u  // the least counter of layer 0 found twice (0x10: layer 1, 0x20: the top layer)
#define LSF_CK_TOP_LEAF 0x40u  // the top one-time key equals the cached leaf
// The countermeasures compiled in, as INFO reports them.
#define LSF_CM_FLAGS                                                                                            \
    ((LSF_CM_TOP_TAGS ? 0x01u : 0u) | (LSF_CM_DOUBLE_MIDDLE ? 0x02u : 0u) | (LSF_CM_DOUBLE_BOTTOM ? 0x04u : 0u) \
     | (LSF_CM_DOUBLE_FORS ? 0x08u : 0u) | (LSF_CM_COUNTER_RECHECK ? 0x10u : 0u) | (LSF_FAULT_HOOK ? 0x80u : 0u))

typedef struct {
    // The key (from the header).
    lsf_key_t key;
    uint8_t   sur[LSF_SURROGATES * LSF_N];  // the 8 surrogates, in the order of their call (flat: lsf.h)
    uint8_t   key_status;
    uint8_t   load_error;
    uint8_t   op;
    uint32_t  seq;
    uint32_t  kg_pages;  // pages of leaves done (0 .. 36) while the key is being made
    uint32_t  count;     // signatures released (the counter ring)
#if LSF_STATS
    uint32_t perms_total;
    uint32_t perms_phase[LSF_PH_N];
#endif
    union {
        uint8_t page[LSF_PAGE];  // key generation's page being filled
        struct {
            uint8_t        m[LSF_MSG_BYTES];
            uint8_t        R[LSF_N];
            uint8_t        msg[LSF_N];
            uint8_t        x[LSF_V];
            uint16_t       leaves[LSF_K];
            uint8_t        roots[LSF_K * LSF_N];   // the 16 FORS roots
            uint8_t        roots2[LSF_K * LSF_N];  // the FORS roots computed again
            uint8_t        x2[LSF_V];              // the digits of the counter search run again
            uint8_t        tag_root[LSF_N];        // the top leaf's tag: what its key signed first
            uint32_t       idx;                    // the index of the digest, 28 bits
            uint32_t       attempts;
            uint32_t       phase, c, layer, counter, counter2;
            uint32_t       tag_state, tag_counter;  // the tag as read when the walk ended
            uint32_t       checks;                  // LSF_CK_*
            lsf_treehash_t th;
            // The FORS tree in progress (LSF_PH_FORS, LSF_PH_FORS2), kept from one step to the next: whether
            // one is, and the SHAKE256 state of its secrets call. SECRET while the tree is in progress: it
            // gives every secret of the tree, also those already read (lsf.h). Zero outside a tree.
            uint32_t      fors_on;
            lsf_secrets_t fs;
        } s;
    } u;
    uint8_t sig[LSF_SIG_BYTES];
} lsf_dev_t;

// Reads the key, checks it and the subtree, reads the counter. (The tags are checked when used.)
void lsf_dev_init(lsf_dev_t *d);

// Key generation from a 32-byte seed; then steps until LSF_OK. A key generation interrupted
// (a reset) resumes at its last page: lsf_dev_init finds it, lsf_dev_keygen_step continues.
int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget);

// Signing of a 36-byte message; then steps (the slice rule above) until LSF_OK, when the signature can be read.
// An error ends the signature: its buffer and its working state, the carried SHAKE256 state of a FORS tree
// among them, are wiped, and so they are by a new lsf_dev_sign_begin.
int            lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t m[LSF_MSG_BYTES]);
int            lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget);
const uint8_t *lsf_dev_signature(const lsf_dev_t *d);

// Erases the key, the subtree, the counter and the tags.
void lsf_dev_reset(lsf_dev_t *d);
