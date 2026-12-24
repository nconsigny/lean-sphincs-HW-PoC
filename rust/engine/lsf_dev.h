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
//                one, so a torn header write leaves the previous one). Format version 4: it names the
//                scheme revision (LSF_SCHEME_ID), holds P, the root and 8 surrogates, and the seed only in
//                the builds that keep it (LSF_SEED_STORED); never SK.prf. A header of version 1 (app 0.5.0,
//                h = 34, 13 surrogates), 2 (app 0.6.0, 16 + 6 + 6, 7 surrogates) or 3 (app 0.7.0, this
//                scheme, the seed and SK.prf in clear) is not a header for this app: such a store has no key,
//                and lsf_dev_init zeroes the page of such a header whole.
//   1,024        the kept subtree: 74 pages of 28 nodes (level by level, leaves first) and a check
//   38,912       the signature counter: a ring of 32 one-record pages; the newest valid record counts
//   55,296       the top-layer tags: 64 pages of 16 records of 32 bytes, one record per kept top leaf
//   88,064       end (LSF_STORE_BYTES)
// The ring and the tags are bound to the key (its P and root). The last unit of a key generation sets
// them up for the key it has computed: a counter record of 0, every tag empty. If they are already that
// key's and show that it has signed (its READY header was lost and the key generation is resumed from
// the header before it, or the key is made again from its seed), they are kept: a key's counter and
// tags are never cleared by generating that key. A READY header promises a counter record: a key whose
// ring holds no valid record of it does not load (LSF_LOAD_RING, or LSF_LOAD_RING_SIGNED when a tag of it
// shows that it has signed), and a key generation of a key that has signed and whose ring holds no valid
// record of it is refused before anything is written (LSF_ERR_STORE): making it again cannot give it a
// counter.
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
//   LSF_CM_WALK_RECHECK       the randomizer walk is run a second time, after the approval (R_OPEN, below):
//                             SK.prf and the base of the randomizer are derived again from the seed, then the
//                             digests are made again; the second walk must land after the same number of
//                             misses, on the same index and the same 16 FORS indices. Only then does the
//                             randomizer enter the signature. A fault in the base, in a step, in SK.prf or in
//                             the count of misses makes the two walks land differently; a landing missed in
//                             the first walk makes the second land earlier; a false landing makes it walk
//                             past: each is refused, and nothing is released under another randomizer.
// A second computation starts from the seed again: the secrets of a FORS tree or of a one-time key are one
// SHAKE256 call (lsf.h), made anew for it; nothing of the first computation is read but the value compared.
// Every check that passes sets a bit, kept in two encodings (the bits and their complement, set together);
// a signature is released only with all of them set, after it verified. The checks see ONE transient
// fault. They do not see the same fault twice (both computations wrong alike), a fault in a computation
// together with a skip of its comparison, or a rollback of the flash.
// Always there, without a flag: the verification of the whole signature before release; the top one-time
// key compared with the cached leaf; the user's approval and the counted release (below); and, at key
// generation, the surrogates and the root above the kept subtree computed twice (10 permutations more; the
// kept subtree itself is computed once).
//
// THE APPROVAL AND WHAT IS HELD BACK. A signature is computed while the user reviews what is signed, and is
// released only with the user's approval, which the application hands over with lsf_dev_sign_approve: a
// constant word together with the message. Before the approval the signer computes everything but the top
// layer, and lsf_dev_sign_step then answers LSF_WAIT. At that point the signature buffer holds bytes 18 to
// 4,673 (the 16 FORS openings, the two lower layers, the top layer's 4-byte counter) and does NOT hold
//   - the randomizer R (bytes 0 to 17): it is wiped where the walk ends and is nowhere in lsf_dev_t until,
//     after the approval, R_OPEN walks to it again;
//   - the top layer's 36 chain values and 18 path nodes (bytes 4,674 to 5,645);
// and nothing has been verified or written to the store. Without R the buffer is not a signature of
// anything. After the approval, in this order: R_OPEN, TOP, VERIFY; the two writes of a signature (the tag
// of a top leaf's first signature, then the counter) come last, after the verification and the release gate,
// each behind a test of the approval word of its own. The approval is held in two encodings (the word
// lsf_dev_t.approved and the check bit LSF_CK_APPROVED) and tested at seven places; the read-back of the
// counter record sets LSF_CK_COUNTED, without which no signature can be read: every release is counted.
// The limit of this: it is about what the device has computed and holds, not about what it could compute.
// The seed is in RAM during the whole operation.
//
// THE SEED. The engine is handed the 32-byte seed (SK.seed) with each operation: lsf_dev_keygen_begin,
// lsf_dev_keygen_resume, lsf_dev_sign_begin. From it it derives P, SK.prf, every secret and the public key as
// lean-sphincs commit 898685d defines, nothing added; where the 32 bytes come from is not its business. A begin
// whose seed does not derive the stored P is refused (LSF_ERR_SEED). The seed is in lsf_dev_t from such a begin
// to the end of the operation (LSF_OK, an error, lsf_dev_abort) and nowhere else; SK.prf only inside its two
// derivations (the base of the randomizer at the begin, and again in R_OPEN), in a local copy wiped at once.
// lsf_dev_init loads no secret.
//
// The platform gives lsf_store_read / lsf_store_write (bounded to the store) and nothing else; the
// device backs them with NVM, the native tests with a byte array.

#include <stdbool.h>
#include <stdint.h>

#include "lsf.h"  // the scheme: scheme/ (160-bit hashes, the app's), or scheme-144/ (the earlier one, for tests)

#ifndef LSF_TEST_MODE
#define LSF_TEST_MODE 0
#endif
#ifndef LSF_SEED_STORED    // 1: the header keeps the seed (TEST and flash-seed builds, native tests)
#define LSF_SEED_STORED 1  // 0: never (the SLIP-21 build): the store holds no secret
#endif

#define LSF_PAGE         512u
#define LSF_HDR_OFF      0u
#define LSF_TREE_OFF     (2u * LSF_PAGE)
#define LSF_NODES        (2u * LSF_KEPT - 1u)  // 2,047
// The scheme of lean-sphincs commit 1acb541 (LSF_N = 20) has a smaller store: 25 nodes a page, a counter ring of 8
// pages, and a tag record of 10 bytes (its check, its kind, a zero) in place of the root, the counter and those.
#if LSF_N == 20u
#define LSF_NODES_PER_PG 25u
#define LSF_RING_SLOTS   8u
#define LSF_TAG_COMPACT  1
#define LSF_TAG_SLOT     10u
#else
#define LSF_NODES_PER_PG 28u
#define LSF_RING_SLOTS   32u
#define LSF_TAG_COMPACT  0
#define LSF_TAG_SLOT     (LSF_N + 14u)
#endif
#define LSF_TREE_PAGES   ((LSF_NODES + LSF_NODES_PER_PG - 1u) / LSF_NODES_PER_PG)  // 74
#define LSF_LEAF_PAGES   (LSF_KEPT / LSF_NODES_PER_PG)                             // 36 pages of leaves only
#define LSF_RING_OFF     (LSF_TREE_OFF + LSF_TREE_PAGES * LSF_PAGE)
#define LSF_TAG_OFF      (LSF_RING_OFF + LSF_RING_SLOTS * LSF_PAGE)
#define LSF_TAGS_PER_PG  (LSF_PAGE / LSF_TAG_SLOT)     // 16
#define LSF_TAG_PAGES    ((LSF_KEPT + LSF_TAGS_PER_PG - 1u) / LSF_TAGS_PER_PG)
#define LSF_STORE_BYTES  (LSF_TAG_OFF + LSF_TAG_PAGES * LSF_PAGE)

#if LSF_N == 20u
LSF_STATIC_ASSERT(LSF_TREE_PAGES == 82u && LSF_LEAF_PAGES == 40u && LSF_TAGS_PER_PG == 51u && LSF_TAG_PAGES == 21u &&
                  LSF_RING_OFF == 43008u && LSF_TAG_OFF == 47104u && LSF_STORE_BYTES == 57856u &&
                  LSF_NODES_PER_PG * LSF_N + 8u <= LSF_PAGE, store_layout);
// The counter ring's endurance: a page is written once every LSF_RING_SLOTS signatures.
LSF_STATIC_ASSERT(LSF_LIFETIME / LSF_RING_SLOTS < 20000u, ring_writes_a_page);
#else
LSF_STATIC_ASSERT(LSF_NODES == 2047u && LSF_TREE_PAGES == 74u && LSF_LEAF_PAGES == 36u && LSF_TAG_PAGES == 64u,
                  store_pages);
LSF_STATIC_ASSERT(LSF_RING_OFF == 38912u && LSF_TAG_OFF == 55296u && LSF_STORE_BYTES == 88064u, store_layout);
LSF_STATIC_ASSERT(LSF_NODES_PER_PG *LSF_N + 8u <= LSF_PAGE && LSF_KEPT % LSF_TAGS_PER_PG == 0u, store_pages_fit);
#endif

#ifndef LSF_CM_TOP_TAGS
#define LSF_CM_TOP_TAGS 1
#endif
// The three second computations (the FORS key, the bottom tree, the middle tree at a top leaf's first signature)
// are half of a signature's work. The scheme of lean-sphincs commit 1acb541 (LSF_N = 20) leaves them out: the
// owner's decision of 2026-12-20 (rust/doc/SECURITY.md, 4.5). What they stop is a transient fault that makes a
// one-time key sign a wrong value, used by someone who holds the unlocked device and has fault equipment; such
// a person can already sign anything. The tags, the second counter search, the walk run again and the
// verification before release stay.
#if LSF_N == 20u
#define LSF_CM_DOUBLE_DEFAULT 0
#else
#define LSF_CM_DOUBLE_DEFAULT 1
#endif
#ifndef LSF_CM_DOUBLE_MIDDLE
#define LSF_CM_DOUBLE_MIDDLE LSF_CM_DOUBLE_DEFAULT
#endif
#ifndef LSF_CM_DOUBLE_BOTTOM
#define LSF_CM_DOUBLE_BOTTOM LSF_CM_DOUBLE_DEFAULT
#endif
#ifndef LSF_CM_DOUBLE_FORS
#define LSF_CM_DOUBLE_FORS LSF_CM_DOUBLE_DEFAULT
#endif
#ifndef LSF_CM_COUNTER_RECHECK
#define LSF_CM_COUNTER_RECHECK 1
#endif
#ifndef LSF_CM_WALK_RECHECK    // the randomizer walk run a second time, after approval
#define LSF_CM_WALK_RECHECK 1  // bit 0x20 of LSF_CM_FLAGS
#endif

// The builds of the tests' harnesses (tests/signer/lsf_cli.c natively and under qemu, unit-tests/engine) define
// LSF_TEST_HARNESS=1: they may switch a countermeasure off, lower the lifetime, arm the fault injector, and have
// lsf_dev_reset. Every other build is a device build, and a device build that is not a TEST build
// (LSF_TEST_MODE=1) does not compile unless every countermeasure is in and the lifetime is the scheme's: a build
// that forgets the marker gets the strict check, not the loose one.
#ifndef LSF_TEST_HARNESS
#define LSF_TEST_HARNESS 0
#endif
#if !LSF_TEST_MODE && !LSF_TEST_HARNESS                                                                           \
    && (LSF_CM_TOP_TAGS != 1 || LSF_CM_DOUBLE_MIDDLE != LSF_CM_DOUBLE_DEFAULT                                      \
        || LSF_CM_DOUBLE_BOTTOM != LSF_CM_DOUBLE_DEFAULT || LSF_CM_DOUBLE_FORS != LSF_CM_DOUBLE_DEFAULT            \
        || LSF_CM_COUNTER_RECHECK != 1 || LSF_CM_WALK_RECHECK != 1 || LSF_LIFETIME != (LSF_N == 20u ? 130687u : 287700u) || LSF_FAULT_HOOK)
#error "a production build has its profile's countermeasures (lsf_dev.h), the profile lifetime and no fault injector"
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
//   Points 34 to 37 are faults in the randomizer walk. 34: the base of the first walk is disturbed (the
//   signature made there would be valid, under another randomizer); 35: the first walk's landing is skipped
//   once, so that it lands at the next kept randomizer (again a signature that would verify); 36: the base of
//   the second walk is disturbed; 37: the walk is not run again (R is taken as the base plus the misses, and
//   LSF_CK_WALK stays clear: the release gate must refuse). The walk run again after the approval refuses
//   each. With LSF_CM_WALK_RECHECK=0, 34 and 36 are still refused (R is derived again and the verification
//   is not an option) and 35 is released.
//   Point 38 skips the counter write and its branch: no read-back sets LSF_CK_COUNTED, and the signature is
//   refused, the counter unchanged.
//   Points 39 to 41 clear the approval word inside the last sub-step: after the test at its head (the release
//   gate must refuse, nothing written), after the gate (the test before the tag write at a top leaf's first
//   signature, the one before the counter write otherwise, must refuse before its write), and after the tag
//   write (the test before the counter write must refuse; the tag stays). Points 38 to 41 are refused in
//   every variant: the approval and the counted release are not options.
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
        31,                  // the second counter search of layer 0 (then 32: layer 1, 33: the top layer) is not made
    LSF_FP_WALK = 34,        // the base of the randomizer walk, one bit
    LSF_FP_WALK_MISS = 35,   // the first walk's landing is skipped once: it lands at the next kept randomizer
    LSF_FP_WALK2 = 36,       // the base of the second walk, one bit
    LSF_FP_SKIP_WALK2 = 37,  // the walk is not run again
    LSF_FP_SKIP_COUNT = 38,  // the counter write and its branch are skipped
    LSF_FP_UNAPPROVE_VERIFY = 39,  // the approval word cleared after the test at the head of the verification
    LSF_FP_UNAPPROVE_GATE = 40,    // the approval word cleared after the release gate
    LSF_FP_UNAPPROVE_TAG = 41,     // the approval word cleared after the tag write (before the counter write)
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
#define LSF_ATOM_PRE    (LSF_PERMS_LEAF + LSF_H0)  // largest whole sub-step before approval: a lower-tree leaf, 5 nodes
#define LSF_ATOM_POST   (LSF_PERMS_VERIFY + 36u)  // after approval: verification and commit at a first use, two writes
#define LSF_ATOM_KEYGEN (LSF_PERMS_LEAF + 37u)  // key generation: a leaf, its page's check, the header's, two writes
#define LSF_KG_OVER     (LSF_TAGS_PER_PG + 14u)  // a run of key generation's last unit: a page of tag records, a write
LSF_STATIC_ASSERT(LSF_RUN_OVER == 1u + LSF_A + LSF_PERMS_FORS_KEY,
                  a_run_ends_with_a_leaf_its_10_nodes_and_the_fors_key);
LSF_STATIC_ASSERT(LSF_ATOM_PRE == LSF_PERMS_LEAF + LSF_H0 && LSF_ATOM_PRE == LSF_PERMS_LEAF + LSF_H1,
                  a_lower_tree_leaf_completes_at_most_5_nodes);

// THE SLICE RULE, the same for lsf_dev_sign_step and lsf_dev_keygen_step. A call runs sub-steps (below) and
// counts what they do in `done` (units). A RUN (walk digests, counters, FORS leaves, the nodes, checks and
// records of key generation's tail) is given the limit
//     budget > done ? budget - done : 1          (a saturating subtraction: it cannot wrap)
// and stops at it. A WHOLE sub-step (a one-time key, TOP, VERIFY, a leaf of key generation) is started only as
// the first sub-step of the call, or if done + its size <= budget. The call ends with LSF_MORE as soon as
// done >= budget or the next whole sub-step does not fit. A budget of 0 is taken as 1. Hence one call does at
// most
//     max(budget + LSF_RUN_OVER, LSF_ATOM_PRE)    units before approval,
//     max(budget + LSF_RUN_OVER, LSF_ATOM_POST)   units after approval,
//     max(budget + LSF_KG_OVER,  LSF_ATOM_KEYGEN) units in key generation
// (a call made while the signature is not approved runs none of R_OPEN, TOP and VERIFY).
// No state of a secrets call is derived again when a run resumes: NOTHING COMPUTED, AND NO PERM COUNT,
// DEPENDS ON THE BUDGETS. The stack is scrubbed (LSF_SCRUB_BYTES) at the end of every call.
//
// The sub-steps of a signature, in the order they run (the enumeration LSF_PH_* is not in that order):
//   GRIND            run     the digests of the randomizer walk, 1 perm each; the landing also reads the top
//                            leaf's tag (1). At most LSF_GRIND_UNIT digests in one run. At the landing the
//                            randomizer is wiped: the count of misses, the index and the FORS indices stay.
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
//   (LSF_WAIT here without approval)
//   R_OPEN           run     SK.prf and the base of the randomizer derived again from the seed (2 perms, a
//                            sub-step of their own), then the digests of the walk again, 1 perm each, in runs
//                            as GRIND's; at the landing the comparison with the first walk, and R into the
//                            signature. 2 + w perms for a walk of w digests: 258 expected
//   TOP              whole   the top one-time key, the cached leaf, the path: 551 perms
//   VERIFY           whole   the verification, the tag, the gate, the two writes: 832 or 835 perms and 1 or 2
//                            page writes (taken as LSF_ATOM_POST)
// The order: GRIND, FORS x 16, FORS2 x 16, then for layers 0 and 1 COUNTER, RECHECK, TREE x 32, TREE2 x 32 (the
// middle tree's only at a top leaf's first signature), then for the top layer COUNTER, RECHECK; then, and only
// once the signature is approved, R_OPEN, TOP, VERIFY.
//
// The sub-steps of a key generation (doc/DESIGN.md 8.2), in the order they run. Their progress is in RAM only
// (kg_leaf, kg_sub, kg_item, kg_flags): a power cut, lsf_dev_abort or an error loses the page in progress, or
// the last unit, which is then done again from its start (every sub-step can be repeated).
//   a page, 36 times whole    its 28 leaves, one a sub-step: a one-time key of the top tree, 551 perms, into the
//                             page buffer; the 28th also seals and writes the page and the header "kg_pages + 1
//                             pages done" (7 perms, two page writes: LSF_ATOM_KEYGEN = 588 units)
//   then THE LAST UNIT:
//    1  leaves 1,008 to 1,023                                   whole, each     551
//    2  the 1,023 nodes above the leaves; a page sealed and     run             1 a node, 4 a page; 37 writes
//       written when it is full
//    3  the last page sealed; the surrogates and the root,      whole           4 + 20; 1 write
//       then both again, compared
//    4  the 74 pages read back and checked; a page of leaves    run             4 a page
//       that fails: the header "that page's number of pages
//       done" (3, a write), LSF_ERR_STORE
//    5  has the key signed? the 32 ring slots, then (only if    run             0 on an erased store; at most
//       no record above 0 is found) the 1,024 tag kinds; a                      1,056
//       check only for a record that claims to be this key's.
//       If it has signed and the ring holds no valid record
//       of it: LSF_ERR_STORE, and nothing more is written.
//       If it has not signed: LSF_KG_CLEAR, which 6, 7, 8 ask
//       for (a scan that did not read all its items: FAULT)
//    6  only if it has not signed: the 32 ring pages cleared    run             0; 32 writes
//    7  only then: the counter record of 0 written, read back   whole           2; 1 write
//    8  only then: the 64 pages of empty tag records            run             16 a page; 64 writes
//    9  only then: the 1,024 records read back                  run             1 a record
//   10  the counter read from the ring, where a valid record   whole           3, and 1 for each record of
//       is now certain; the READY header                                        the key in the ring; 1 write
// In all 568,025 perms and 209 page writes on an erased store (the begin 4 and 1; each page 15,435 and 2; the last
// unit 12,361 and 136). The last unit repeated once its counter record of 0 is in the ring (after sub-step 7) costs
// 1 perm more: sub-step 5 then checks that record.
//
// LSF_SLICE: the budget of one step of the app's commands, about 10 s at 5,800/s.
#define LSF_SLICE 60000u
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
    LSF_WAIT = 2,  // lsf_dev_sign_step: all that may run before approval is done, and nothing is approved
    LSF_ERR_NO_KEY = -1,
    LSF_ERR_LIFETIME = -2,  // the counter is at LSF_LIFETIME
    LSF_ERR_STORE = -3,     // a stored page failed its check
    LSF_ERR_FAULT = -4,     // a fault check failed, nothing released
    LSF_ERR_CEILING = -5,
    LSF_ERR_SEQUENCE = -6,
    LSF_ERR_SEED = -7,  // the seed given does not derive the stored P (another key)
};

enum { LSF_KEY_NONE = 0, LSF_KEY_KEYGEN = 1, LSF_KEY_READY = 2 };
enum { LSF_OP_NONE = 0, LSF_OP_KEYGEN = 1, LSF_OP_SIGN = 2, LSF_OP_SIG_READY = 3 };
enum {
    LSF_LOAD_OK = 0,
    LSF_LOAD_MODE = 1,
    LSF_LOAD_TREE = 2,
    LSF_LOAD_RING = 3,         // READY, no valid counter record, no valid tag of the key
    LSF_LOAD_RING_SIGNED = 4,  // READY, no valid counter record, a valid tag: it has signed
};
// The phases of signing; FORS2, TREE2 and RECHECK are the countermeasures' second computations. The first
// nine have a column each in the statistics (LSF_STATS). R_OPEN, the randomizer walk run again after approval,
// has none: its permutations are counted in the walk's column (LSF_PH_GRIND), so the nine columns keep their
// order.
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
    LSF_PH_N,                  // the columns of the statistics
    LSF_PH_R_OPEN = LSF_PH_N,  // after approval: SK.prf and the base again, the walk again, R into the signature
    LSF_PH_END
};
enum { LSF_TAG_OFF_STATE = 0, LSF_TAG_EMPTY = 1, LSF_TAG_VALID = 2 };
// The sub-steps of key generation's last unit (lsf_dev_t.kg_sub; the numbers of doc/DESIGN.md 8.2 less one, so
// that a zeroed state is the unit's start).
enum {
    LSF_KG_LEAVES,     // 1: leaves 1,008 to 1,023
    LSF_KG_NODES,      // 2: the nodes above the leaves
    LSF_KG_SEAL,       // 3: the last page, the surrogates and the root, twice
    LSF_KG_CHECK,      // 4: the 74 pages read back
    LSF_KG_SIGNED,     // 5: has the key signed?
    LSF_KG_RING,       // 6: the ring cleared
    LSF_KG_RECORD0,    // 7: the counter record of 0
    LSF_KG_TAGS,       // 8: the empty tag records
    LSF_KG_TAGS_BACK,  // 9: the tag records read back
    LSF_KG_READY,      // 10: the counter, the READY header
    LSF_KG_N
};
#define LSF_KGF_RECORD 0x1u  // sub-step 5: the ring holds a valid record of the key
#define LSF_KGF_SIGNED 0x2u  // sub-step 5: the key has signed (a record above 0, or a valid tag of it)
// Sub-step 5's decision "the key has not signed: its ring and its tags may be set up anew", in a word of mixed bits
// (lsf_dev_t.kg_check): set only at the end of a scan that read all its items, and asked for at the heads of
// sub-steps 6, 7 and 8, the three that write over a ring or tags.
#define LSF_KG_CLEAR 0xA569C35Au
// The checks a signature must have passed before it is released. They are kept twice, lsf_dev_t.u.s.checks
// and its complement u.s.checks_n, set together by one helper: a test of the bits first requires
// checks ^ checks_n == 0xFFFFFFFF (the bits sit in RAM for the whole review).
#define LSF_CK_FORS       0x01u        // the FORS key computed twice, equal
#define LSF_CK_BOTTOM     0x02u        // the bottom tree built twice, equal
#define LSF_CK_MIDDLE     0x04u        // the middle tree built twice, equal
#define LSF_CK_COUNTER0   0x08u        // the least counter of layer 0 found twice (0x10: layer 1, 0x20: the top layer)
#define LSF_CK_TOP_LEAF   0x40u        // the top one-time key equals the cached leaf
#define LSF_CK_APPROVED   0x80u        // lsf_dev_sign_approve took the user's approval of the message
#define LSF_CK_WALK       0x100u       // the walk run again landed where the first did
#define LSF_CK_COUNTED    0x200u       // the counter record of this signature was read back
#define LSF_APPROVE_TOKEN 0x3CA5C35Au  // what the caller passes to lsf_dev_sign_approve
#define LSF_APPROVED      0x5AC3963Cu  // the approval word the engine keeps: mixed bits, another value
// The countermeasures compiled in, as INFO reports them.
#define LSF_CM_FLAGS                                                                                                  \
    ((LSF_CM_TOP_TAGS ? 0x01u : 0u) | (LSF_CM_DOUBLE_MIDDLE ? 0x02u : 0u) | (LSF_CM_DOUBLE_BOTTOM ? 0x04u : 0u)       \
     | (LSF_CM_DOUBLE_FORS ? 0x08u : 0u) | (LSF_CM_COUNTER_RECHECK ? 0x10u : 0u) | (LSF_CM_WALK_RECHECK ? 0x20u : 0u) \
     | (LSF_FAULT_HOOK ? 0x80u : 0u))

typedef struct {
    // The key: P and the root from the header. key.seed is the seed of the operation in progress (zero outside
    // an operation); key.prf is always zero here (SK.prf lives only in a local copy inside its two derivations).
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
    // The approval word: LSF_APPROVED once lsf_dev_sign_approve has taken the user's approval of u.s.m, from then
    // until the signature is discarded; 0 otherwise.
    uint32_t approved;
    // The complement of `count`, set with it: the counter record of a signature is written only if the two agree
    // (count sits in RAM for the whole session, as the check bits sit there for the whole review).
    uint32_t count_n;
    // Key generation's progress, in RAM only (zero outside a key generation; lsf_dev_abort and every way out of
    // an operation zero it): the leaves done in the page in progress, or in sub-step 1 of the last unit; the
    // sub-step of the last unit (LSF_KG_*); the item of a run (a node, a page, a ring slot or a tag, a record);
    // what sub-step 5 has found (LSF_KGF_*); during sub-step 5 the items it has read, then LSF_KG_CLEAR if the key
    // has not signed.
    uint32_t kg_leaf;
    uint32_t kg_sub;
    uint32_t kg_item;
    uint32_t kg_flags;
    uint32_t kg_check;
    union {
        uint8_t page[LSF_PAGE];  // key generation's page being filled
        struct {
            uint8_t        m[LSF_MSG_BYTES];
            uint8_t        R[LSF_N];  // the randomizer of a walk in progress; zero from its landing on
            uint8_t        msg[LSF_N];
            uint8_t        x[LSF_V];
            uint16_t       leaves[LSF_K];
            uint8_t        roots[LSF_K * LSF_N];   // the 16 FORS roots
            uint8_t        roots2[LSF_K * LSF_N];  // the FORS roots computed again
            uint8_t        x2[LSF_V];              // the digits of the counter search run again
            uint8_t        tag_root[LSF_N];        // the top leaf's tag: what its key signed first
            uint32_t       idx;                    // the index of the digest, 28 bits
            uint32_t       attempts;               // the misses of the walk: it lands at its base + attempts
            uint32_t       attempts2;              // the misses of the walk run again (R_OPEN)
            uint32_t       walk2_on;               // R_OPEN: the base is derived again, the second walk goes on
            uint32_t       phase, c, layer, counter, counter2;
            uint32_t       tag_state, tag_counter;  // the tag as read when the walk ended
            uint32_t       checks;                  // LSF_CK_*
            uint32_t       checks_n;                // their complement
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

// Reads the header (format version 4), checks the 74 subtree pages, reads the counter. Loads P, the root and the
// surrogates; never a secret into RAM. A header slot that holds a header of version 1, 2 or 3 (apps 0.5.0 to
// 0.7.0: it holds a seed and SK.prf) is zeroed, the page whole; such a store has no key. A READY key with no
// valid counter record is no key: the tags are then scanned (only then; at most 1,024 perms) and load_error is
// LSF_LOAD_RING if no tag of the key is valid, LSF_LOAD_RING_SIGNED if one is. An interrupted key generation is
// reported in key_status (LSF_KEY_KEYGEN); nothing resumes by itself. The application reads key_status,
// load_error, count and kg_pages from *d.
void lsf_dev_init(lsf_dev_t *d);

// Zeroes all of *d and scrubs the stack. No flash access. For app exit.
void lsf_dev_wipe(lsf_dev_t *d);

// Ends any operation: zeroes the signature buffer, the operation state (with the carried SHAKE256 state of a
// FORS tree), the approval word, the seed and SK.prf; scrubs the stack; op = LSF_OP_NONE. Keeps what
// lsf_dev_init loaded and what is public: P, the root, the surrogates, key_status, kg_pages, count, load_error.
// Never writes flash. Callable in every state, also when nothing runs. A key generation aborted this way can
// be resumed (its pages are in flash).
void lsf_dev_abort(lsf_dev_t *d);

// LSF_OK if `seed` derives the stored P (1 perm); LSF_ERR_SEED if not; LSF_ERR_NO_KEY if there is no header.
// Keeps nothing of the seed.
int lsf_dev_seed_check(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);

// LSF_SEED_STORED builds: copies the stored seed (key ready or key generation interrupted) and returns true.
// Otherwise false and out zeroed.
bool lsf_dev_stored_seed(const lsf_dev_t *d, uint8_t out[LSF_SEED_BYTES]);

// true and pk = P || root if a key is ready.
bool lsf_dev_public_key(const lsf_dev_t *d, uint8_t pk[LSF_PK_BYTES]);

// ---- key generation ----
// Starts a new key from `seed`: derives P (1 perm), writes a header "key generation, 0 pages" (one flash write:
// the consent must come BEFORE this call), LSF_MORE. The stored key's counter and tags are not touched here;
// the last unit keeps them if they are this key's and show that it has signed.
int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
// Continues an interrupted key generation (key_status == LSF_KEY_KEYGEN), after a restart or after
// lsf_dev_abort: LSF_MORE, or LSF_ERR_SEED if `seed` does not derive the header's P, or LSF_ERR_SEQUENCE. No
// flash write.
int lsf_dev_keygen_resume(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]);
// One slice (the slice rule). LSF_MORE | LSF_OK | < 0. A call with a budget of 16,000 or more that starts at a
// page's first leaf completes that page (15,465 units), and one that starts the last unit ends it (at most
// 15,457 units: the 12,361 perms and 136 writes of 8.2 on an erased store, and up to 1,056 checks of records
// that claim to be the key's): a restart after every such call still makes progress. LSF_ERR_STORE, with
// nothing written after it, if the store shows that the key has signed but holds no valid counter record of it
// (8.2, sub-step 5). On LSF_OK and on an error the seed is wiped from RAM.
int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget);
// 0 to 1000: the units done of the 571,160 of a key generation on an erased store (568,025 perms and 209 writes):
// the begin, the pages done and the leaves of the page in progress, then the last unit's sub-steps, each weighted
// by its units and by its items done. 1000 when the key is ready; 0 when no key generation is in the store.
// Monotonic within one run (an abort loses the page in progress, or the last unit's sub-steps). A function of the
// engine state only; a disturbed progress number gives a value in range, never above 999 before the key is ready.
uint32_t lsf_dev_keygen_progress(const lsf_dev_t *d);

// ---- signing ----
// Refuses without a ready key (LSF_ERR_NO_KEY; LSF_ERR_STORE when load_error is LSF_LOAD_RING or
// LSF_LOAD_RING_SIGNED), at the lifetime (LSF_ERR_LIFETIME), or if `seed` does not derive the stored P
// (LSF_ERR_SEED); a refusal changes nothing of an operation in progress. Otherwise: does what
// lsf_dev_abort does, keeps the seed in RAM for the operation, derives SK.prf and the randomizer base (2 perms
// in all) and wipes SK.prf, LSF_MORE. Nothing is approved. No flash access. The seed and m are read before anything
// is wiped: they may point anywhere, also into *d (the same for lsf_dev_keygen_begin and lsf_dev_keygen_resume).
int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES], const uint8_t m[LSF_MSG_BYTES]);
// One slice (the slice rule), or one of:
//   LSF_WAIT  everything that may run before approval is done and the signature is not approved.
//             Calling again is a no-op (no perm) that returns LSF_WAIT again.
//   LSF_OK    verified, every check passed, approved, tag and counter written and read back:
//             the signature can be read. The seed and the working values are wiped from RAM.
//   < 0       an error: everything of the operation is wiped (as lsf_dev_abort), nothing was
//             released; flash was not written, except when the counter write fails its read-back after a
//             tag was written (the tag stays: it holds a value that passed every check). LSF_ERR_SEQUENCE (no
//             signature in progress as op says) wipes whatever an operation left too, unless it is a released
//             signature that can be read (the same for lsf_dev_keygen_step).
int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget);
// Records the user's approval of m: RAM only, no computation, no flash. LSF_OK if a signature is in
// progress, token == LSF_APPROVE_TOKEN and m equals, byte for byte, the m the begin was given: the
// approval word and LSF_CK_APPROVED are then set. LSF_ERR_SEQUENCE, with nothing changed, if no
// signature is in progress. In every other case (another token, another m) LSF_ERR_FAULT, and the
// operation is wiped as by lsf_dev_abort. Valid at any time between the begin and the end of the
// operation.
int lsf_dev_sign_approve(lsf_dev_t *d, uint32_t token, const uint8_t m[LSF_MSG_BYTES]);
// 0 to 1000, monotonic, 1000 only at LSF_OK (op == LSF_OP_SIG_READY and the signature can be read); a function of
// the engine state only: the walk, the FORS leaves, the counter searches, the leaves of the lower trees, the walk
// run again, TOP and VERIFY, each at its expected cost (a walk of 256 digests, a search of 1,720 counters). A part
// that runs longer than expected holds its value until it ends; a part that is not run (the middle tree's second
// build under a tag) is passed over. 0 when no signature is in progress.
uint32_t lsf_dev_sign_progress(const lsf_dev_t *d);
// The 5,646 bytes if op == LSF_OP_SIG_READY, the approval word is intact, and the check bits, which
// must be consistent with their complement, hold LSF_CK_APPROVED and LSF_CK_COUNTED; else NULL.
const uint8_t *lsf_dev_signature(const lsf_dev_t *d);

// Erases the key, the subtree, the counter and the tags. Compiled only in TEST builds and in the tests' harnesses
// (LSF_TEST_HARNESS).
#if LSF_TEST_MODE || LSF_TEST_HARNESS
void lsf_dev_reset(lsf_dev_t *d);
#endif
