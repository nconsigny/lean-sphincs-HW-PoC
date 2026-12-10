// Native harness of the signer (ledger-app/src/crypto/lsf_dev.c; lean-sphincs commit 898685d, standard profile)
// over a byte-array store. Reads commands from stdin, one per line, and answers one line each:
// THE SEED. The signer is handed the seed with each operation (lsf_dev.h). This harness passes, as the
// application does, the seed the store keeps (lsf_dev_stored_seed) in a build that keeps it, and otherwise the
// harness's own copy ("the host seed"): the seed of the last keygen, kgbegin or seed command.
//   keygen SEED BUDGET RESTART   key generation in steps of BUDGET units; RESTART 1: the device
//                                state is dropped and re-read from the store after every step (a reset), and
//                                the key generation resumed with SEED (lsf_dev_keygen_resume)
//                                -> "pk HEX perms N steps S units U writes W largest L last Z": N, W and U (the
//                                units: a permutation 1, a write LSF_WRITE_COST) with the begin, S the begin and
//                                the steps, L the most units of one step, Z the units of the last step (the
//                                begin is not a step for L and Z)
//   keygenr SEED RSEED MAX       the same with another budget for every step, drawn from 0 .. MAX by a generator
//                                seeded with RSEED; the answer ends with " trace b:u ...", one item a step: its
//                                budget and its units
//   sign M BUDGET RESTART [WHEN] -> "sig HEX perms N steps S phases g f c t top v f2 t2 r units U writes W pre A
//                                post B count C"  or "err CODE". RESTART 1: re-reads the store (lsf_dev_init)
//                                before signing. The signature is approved as the application does it
//                                (lsf_dev_sign_approve with the token and the message of the begin): right
//                                after the begin (WHEN absent or 0), after WHEN steps, or when a step answers
//                                LSF_WAIT (WHEN `wait`, and whenever a step answers it before the approval).
//                                S counts the begin and the steps. U, W, A and B are measured by this harness
//                                around each lsf_dev_sign_step: the units of all steps (a permutation is 1
//                                unit, a write to the store LSF_WRITE_COST) and their writes; the most units
//                                of one step among the steps made before the approval (A), and among those
//                                made after it (B). N is the signer's own total with the begin (the harness's
//                                in a build without LSF_STATS); if the signer's total or the sum of its phases
//                                is not what the harness counted, the answer is "err miscount ..." (keygen
//                                too). "err 0": the last step answered LSF_OK and no signature can be read.
//   signr M SEED MAX [WHEN]      the same with another budget for every step, drawn from 0 .. MAX by a
//                                generator seeded with SEED; the answer ends with " trace b:u:k ...", one item
//                                a step: its budget, its units, and 1 if it was made after the approval
//   sbegin M [SEED]              lsf_dev_sign_begin only, with SEED or the seed as above -> "sbegin R"; M `self`:
//                                the message and the seed of the signature in progress, passed as pointers into
//                                the signer's own state (lsf_dev_sign_begin must copy them before it wipes)
//   sprog                        -> "sprog P down D before B wait W begin G": lsf_dev_sign_progress now (P), and of
//                                the signature measured since its begin (each step's answer read after the step):
//                                D the steps after which it was lower than before, B the largest before LSF_OK
//                                (or none: 0), W its value at the first LSF_WAIT (or 9999), G its value after the begin
//   kgprog                       -> "kgprog P down D before B": lsf_dev_keygen_progress, as sprog, of the key
//                                generation measured since its begin
//   stackpat [HEX ...]           byte strings (at most 64 of at most 64 bytes) to look for in the 16 KB of stack
//                                below this harness's calls of the signer, right after each step (none: no search)
//                                -> "ok"; `stackhits` -> "stackhits H calls C" (H the calls of a step after which
//                                one of them was there, C the calls searched; both set back to 0). `stackplant HEX`
//                                leaves the bytes in a frame of its own, 1 KB below this harness's calls, and
//                                returns: the control of the search
//   signb M BUDGET               the begin, then steps while they answer "more": without an approval they
//                                end with LSF_WAIT (2) -> "signb R steps S perms P writes W largest L" (L: the
//                                most units of one step)
//   approve [TOKEN [M]]          lsf_dev_sign_approve, with the right token and the message of the last
//                                begin unless others are given (TOKEN in C notation) -> "approve R"
//   abort                        lsf_dev_abort -> "ok"
//   wipe                         lsf_dev_wipe -> "ok"
//   sstep BUDGET [COUNT [PHASE]] up to COUNT steps (default 1) of the signature in progress (the signer is called
//                                also when none is: it answers LSF_ERR_SEQUENCE), while they
//                                return "more" and, if PHASE is given, until the signature is in that phase
//                                (LSF_PH_*) -> "sstep R steps S perms P writes W phase PH c C layer L next N
//                                on F approved A checks K ckok Q walk2 X readable S" (S, P, W since the begin;
//                                C the FORS tree; N the next leaf of the tree in progress; F whether a FORS
//                                tree is in progress; A: 1 the approval word is LSF_APPROVED, 0 it is zero, 2
//                                anything else; K the check bits; Q whether they agree with their complement;
//                                X whether the second walk is in progress; S whether lsf_dev_signature gives
//                                the signature)
//   finish BUDGET                steps until the signature in progress ends or waits; answers as `sign`
//                                ("err 2": it waits for the approval)
//   state                        -> "state op O phase PH c C layer L next N on F approved A checks K ckok Q
//                                walk2 X readable S fszero Z wzero W": Z is 1 if every byte of the carried
//                                state of a FORS tree's secrets call is zero, W if every byte of the operation
//                                state but the check bits and their complement is
//   sigbuf                       -> "sigbuf HEX": the signature buffer as it is, also when nothing is released
//   opzero                       -> "opzero Z op O": Z is 1 if the signature buffer, the operation state (the
//                                union, and key generation's progress kg_leaf, kg_sub, kg_item, kg_flags), the
//                                approval word, the seed and SK.prf (key.seed, key.prf) are all zero
//   ramfind HEX                  -> "ramfind F": 1 if these bytes occur anywhere in lsf_dev_t
//   storefind HEX                -> "storefind F": 1 if these bytes occur anywhere in the store
//   seed HEX                     the host seed -> "ok"
//   seedcheck SEED               lsf_dev_seed_check -> "seedcheck R perms P"
//   storedseed                   lsf_dev_stored_seed -> "storedseed B HEX" (B: what it returned)
//   kgresume [SEED]              lsf_dev_keygen_resume with SEED or the seed as above -> "kgresume R"; SEED `self`:
//                                the seed of the operation in progress, as a pointer into the signer's state
//   storesum                     -> "storesum HEX writes W": a 64-bit FNV-1a sum of the store (not the signer's
//                                sponge: that would move the permutation count, the clock this harness reads)
//                                and the calls of lsf_store_write since the start
//   flip NAME [N]                one bit of the signature's working state: `fors` (bit N of the carried
//                                SHAKE256 state of the FORS tree in progress), `left`, `pos` (bit N of that
//                                call's counters), `next`, `height` (bit N of the tree-hash state's),
//                                `approved` (bit N of the approval word), `checks`, `checks_n` (bit N of the
//                                check bits, of their complement), `ckboth` (bit N of both: they still agree),
//                                `count` (bit N of the counter in RAM, not of its complement), `sp` (bit N of
//                                the tree-hash state's stack pointer); of a key generation's progress: `kgleaf`,
//                                `kgsub`, `kgitem`, `kgflags`, `kgcheck`; `op` and `status` (bit N of op, of
//                                key_status)
//   setw NAME VALUE              sets a word of the signature's working state: `counter`, `counter2` (a layer's
//                                counter search and its second run) -> "ok"
//   snap                         keeps a copy of the store; `restore` puts it back (follow it with `init`)
//   build                        -> "build dev BYTES stats S grind G seedstored K mode M san A" (sizeof(lsf_dev_t),
//                                LSF_STATS, LSF_GRIND_UNIT, LSF_SEED_STORED, the header's mode byte: T, D or S;
//                                A 1 in a build with AddressSanitizer)
//   verify PK M SIG              -> "verify 1|0"
//   init                         -> "init status S load L count C op O kg K"
//   poke OFF XOR                 store[OFF] ^= XOR
//   peek OFF LEN                 -> "peek HEX"
//   fill OFF LEN BYTE            store[OFF .. OFF + LEN) = BYTE (an erased or overwritten region)
//   put HEX OFF                  store[OFF ..) = the bytes HEX, at most one page (a store image written
//                                by another build, page by page: tests/signer/oldstore.py)
//   kgbegin SEED                 lsf_dev_keygen_begin only (no step): as if the power was cut right after;
//                                SEED `self`: the seed of the operation in progress, as a pointer into the state
//   kgstep BUDGET [SUB]          one lsf_dev_keygen_step of the key generation in progress (after a kgbegin, or
//                                an init that found one and a kgresume); with SUB, steps until the last unit is
//                                at the start of its sub-step SUB (1 to 10, doc/DESIGN.md 8.2) or a step does
//                                not answer "more" -> "kgstep R perms N steps S units U writes W largest L sub X
//                                item I" (R: 1 more, 0 done, or an error; N, U, W of all the steps; X the sub-step
//                                of the last unit, 1 to 10, then 0 outside it)
//   kgstate                      -> "kgstate op O pages P leaf L sub X item I flags F" (X as kgstep's)
//   kgcut BUDGET N MODE          steps of BUDGET of the key generation in progress, with a power cut at the N-th
//                                write to the store from now: MODE 0 that write is lost, 1 it lands, 2 only its
//                                first half lands (a torn write); every write after it is lost (the power is
//                                off) until the next `init`. The steps go on until one does not answer "more"
//                                (what they do after the cut is lost with RAM: re-read the store with `init`)
//                                -> "kgcut R cut C" (R the last answer, C 1 if the cut happened)
//   reset                        lsf_dev_reset
//   walk M                       the index the randomizer walk lands on for M under the loaded key
//                                -> "walk IDX TOPLEAF MIDDLE BOTTOM"  (MIDDLE: the top leaf and middle leaf, 15 bits)
//   sizes                        -> "sizes STORE TREE_OFF RING_OFF TAG_OFF SIG" (the store's layout, bytes)
//   pubkey                       -> "pk HEX" of the loaded key (lsf_dev_public_key), or "err nokey"
//   fault POINT                  arms the test-only fault injector (lsf_dev.h, LSF_FP_*); a build
//                                without LSF_FAULT_HOOK answers "err nohook"
//   wfault N MODE                a fault of the store, in this harness (any build): the N-th next write to the
//                                store is lost (MODE 0: the bytes stay what they were) or lands with one bit
//                                wrong (MODE 1: bit 0 of its byte 5); N 0 disarms. -> "wfault LEFT", LEFT being
//                                what remained of the fault armed by the command before: the writes still to
//                                come before it (0: that fault happened, or none was armed)
//   cm                           -> "cm TAGS MIDDLE BOTTOM FORS RECHECK WALK" (the countermeasures compiled in)
//   sign ...                     its phases: grind fors counter tree top verify fors2 tree2 recheck (zeros in a
//                                build without LSF_STATS)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "lsf_dev.h"

static uint8_t   store[LSF_STORE_BYTES];
static uint8_t   store_snap[LSF_STORE_BYTES];  // the command snap
static lsf_dev_t G;
static unsigned  wfault_left, wfault_mode;  // the command wfault: writes to go before the fault; 0 lost, 1 a wrong bit
static unsigned  cut_left, cut_mode;        // the command kgcut: writes to go before the power cut; how it lands
static bool      cut_off;                   // the power is off since a cut: writes are lost until the next init
static uint32_t  store_writes;              // calls of lsf_store_write (a lost write is one too)

// The signature in progress, as this harness measures it around the signer's calls.
static struct {
    uint32_t steps;     // the begin and the steps
    uint32_t perms;     // permutations
    uint32_t writes;    // writes to the store
    uint32_t pre;       // the most units of a step made before the approval
    uint32_t post;      // the most units of a step made after it
    uint32_t approved;  // this harness has approved it (lsf_dev_sign_approve answered LSF_OK)
    uint32_t prog;      // lsf_dev_sign_progress after the last step (or the begin)
    uint32_t down;      // the steps after which it was lower than before
    uint32_t before;    // its largest value after a step that did not answer LSF_OK
    uint32_t wait;      // its value at the first LSF_WAIT (9999: none yet)
    uint32_t begin;     // its value after the begin
} ST;

// The command stackpat: what is looked for on the stack right after each step.
#define STACK_WINDOW 16384u
static uint8_t  stack_pat[64][64];
static size_t   stack_pat_len[64];
static unsigned stack_pats;
static uint32_t stack_hits, stack_calls;

// (The two functions below read and write bytes of their own frames that the compiler does not see used.)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#pragma GCC diagnostic ignored "-Wuninitialized"
#pragma GCC diagnostic ignored "-Wunused-but-set-variable"
// Searches the stack below the caller's frame, where the signer's frames were during the call just made, for the
// strings of stackpat. Not inlined: its frame starts where the signer's call started. (Reading bytes that this
// function did not write: what the signer's call left there.)
static __attribute__((noinline)) void stack_search(void) {
    static uint8_t   copy[STACK_WINDOW];
    volatile uint8_t window[STACK_WINDOW];
    bool             hit = false;
    for (size_t i = 0; i < STACK_WINDOW; i++) {
        copy[i] = window[i];
    }
    for (unsigned k = 0; k < stack_pats && !hit; k++) {
        size_t len = stack_pat_len[k];
        for (size_t i = 0; i + len <= STACK_WINDOW && !hit; i++) {
            hit = copy[i] == stack_pat[k][0] && memcmp(copy + i, stack_pat[k], len) == 0;
        }
    }
    stack_calls++;
    stack_hits += hit;
}

// Under AddressSanitizer the frames of a function may be put on a "fake stack" elsewhere (to see a use after
// return): the search, and its control, need the real one.
#if defined(__SANITIZE_ADDRESS__)
#define LSF_CLI_ASAN 1
const char *__asan_default_options(void);
const char *__asan_default_options(void) {
    return "detect_stack_use_after_return=0";
}
#else
#define LSF_CLI_ASAN 0
#endif

// The control of stack_search: the bytes left in a frame of this function's own, 1 KB below the caller's frame.
static __attribute__((noinline)) void stack_plant(const uint8_t *pat, size_t len) {
    volatile uint8_t deep[2048];
    for (size_t i = 0; i < len; i++) {
        deep[1024 + i] = pat[i];
    }
}
#pragma GCC diagnostic pop
static uint8_t M_BEGIN[LSF_MSG_BYTES];  // the message of the last begin: what `approve` approves
static uint8_t HOST_SEED[LSF_SEED_BYTES];  // the seed of the last keygen, kgbegin or seed command

// The seed of an operation, as the application passes it: the stored one in a build that keeps it, else the
// host seed.
static void op_seed(uint8_t out[LSF_SEED_BYTES]) {
    if (!lsf_dev_stored_seed(&G, out)) {
        memcpy(out, HOST_SEED, LSF_SEED_BYTES);
    }
}
#define WHEN_WAIT 0xFFFFFFFFu           // approve when a step answers LSF_WAIT

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
        fprintf(stderr, "store read out of range %u %u\n", off, len);
        abort();
    }
    memcpy(dst, store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
        fprintf(stderr, "store write out of range %u %u\n", off, len);
        abort();
    }
    bool hit = wfault_left != 0 && --wfault_left == 0;
    store_writes++;
    if (cut_off) {
        return;  // after a power cut: nothing is written any more
    }
    if (cut_left != 0 && --cut_left == 0) {
        cut_off = true;  // the power cut: this write is lost, lands, or lands torn (its first half)
        if (cut_mode == 0) {
            return;
        }
        if (cut_mode == 2) {
            len /= 2u;
        }
    }
    if (hit && wfault_mode == 0) {
        return;  // the write is lost
    }
    if (src == NULL) {
        memset(store + off, 0, len);
    } else {
        memcpy(store + off, src, len);
    }
    if (hit && len > 5) {
        store[off + 5] ^= 1u;  // the write lands with one bit wrong
    }
}

static int unhex(const char *s, uint8_t *out, size_t len) {
    if (strlen(s) != 2 * len) {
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

static int sign_begin_measured(const uint8_t m[LSF_MSG_BYTES], const uint8_t *given, bool self) {
    uint8_t seed[LSF_SEED_BYTES];
    int     r;
    if (given != NULL) {
        memcpy(seed, given, LSF_SEED_BYTES);
    } else {
        op_seed(seed);
    }
    // `self`: the message and the seed as pointers into the signer's own state (sbegin self)
    r = self ? lsf_dev_sign_begin(&G, G.key.seed, G.u.s.m) : lsf_dev_sign_begin(&G, seed, m);
    if (r != LSF_MORE) {
        return r;  // refused: an operation in progress is not touched, nor what this harness measures of it
    }
    memset(&ST, 0, sizeof(ST));
    memcpy(M_BEGIN, self ? G.u.s.m : m, LSF_MSG_BYTES);
    ST.steps = 1;
    ST.perms = g_lsf_perms;  // the begin sets the count to 0, then derives the key and the base
    ST.prog = ST.begin = lsf_dev_sign_progress(&G);
    ST.wait = 9999;
    return r;
}

// The approval, as the application gives it. It costs no permutation and no write: both are checked.
static int approve_measured(uint32_t token, const uint8_t m[LSF_MSG_BYTES]) {
    uint32_t p0 = g_lsf_perms, w0 = store_writes;
    int      r = lsf_dev_sign_approve(&G, token, m);
    if (g_lsf_perms != p0 || store_writes != w0) {
        fprintf(stderr, "lsf_dev_sign_approve computed or wrote\n");
        abort();
    }
    if (r == LSF_OK) {
        ST.approved = 1;
    }
    return r;
}

// One step of the signature in progress. `units` and `post`, if not NULL: what the step did, and whether it
// was made after the approval.
static int sign_step_measured(uint32_t budget, uint32_t *units, int *post) {
    uint32_t p0 = g_lsf_perms, w0 = store_writes;
    int      after = ST.approved != 0;
    int      r = lsf_dev_sign_step(&G, budget);
    uint32_t u = (g_lsf_perms - p0) + LSF_WRITE_COST * (store_writes - w0);
    uint32_t prog;
    if (stack_pats != 0) {
        stack_search();
    }
    prog = lsf_dev_sign_progress(&G);
    ST.down += prog < ST.prog;
    ST.prog = prog;
    if (r != LSF_OK) {
        ST.before = prog > ST.before ? prog : ST.before;
    }
    if (r == LSF_WAIT && ST.wait == 9999) {
        ST.wait = prog;
    }
    ST.steps++;
    ST.perms += g_lsf_perms - p0;
    ST.writes += store_writes - w0;
    if (after) {
        ST.post = u > ST.post ? u : ST.post;
    } else {
        ST.pre = u > ST.pre ? u : ST.pre;
    }
    if (units != NULL) {
        *units = u;
    }
    if (post != NULL) {
        *post = after;
    }
    return r;
}

// WHEN of sign and signr: absent or 0, right after the begin; `wait`, when a step answers LSF_WAIT; N, after N
// steps.
static uint32_t parse_when(int given, const char *s) {
    if (!given) {
        return 0;
    }
    return strcmp(s, "wait") == 0 ? WHEN_WAIT : (uint32_t) strtoul(s, NULL, 10);
}

// Before step number `n` of a signature whose last answer was r: approves it if it is time (after `when`
// steps, or because the signer waits). Returns r, or the approval's error.
static int approve_if_due(int r, uint32_t n, uint32_t when) {
    if (ST.approved == 0 && (r == LSF_WAIT || (r == LSF_MORE && n >= when))) {
        int a = approve_measured(LSF_APPROVE_TOKEN, M_BEGIN);
        return a == LSF_OK ? LSF_MORE : a;
    }
    return r;
}

// The answer of sign, signr and finish, without its end of line.
static void print_signed(int r) {
    if (r != LSF_OK || lsf_dev_signature(&G) == NULL) {
        printf("err %d", r);
        return;
    }
#if LSF_STATS
    {
        // The signer's own statistics must be what this harness counted, in total and over the phases.
        uint32_t sum = 0;
        for (int i = 0; i < LSF_PH_N; i++) {
            sum += G.perms_phase[i];
        }
        if (G.perms_total != ST.perms || sum != ST.perms) {
            printf("err miscount %u %u %u", G.perms_total, sum, ST.perms);
            return;
        }
    }
#endif
    printf("sig ");
    hex(lsf_dev_signature(&G), LSF_SIG_BYTES);
#if LSF_STATS
    printf(" perms %u steps %u phases", G.perms_total, ST.steps);
    for (int i = 0; i < LSF_PH_N; i++) {
        printf(" %u", G.perms_phase[i]);
    }
#else
    printf(" perms %u steps %u phases", ST.perms, ST.steps);
    for (int i = 0; i < LSF_PH_N; i++) {
        printf(" 0");
    }
#endif
    printf(" units %u writes %u pre %u post %u count %u", ST.perms + LSF_WRITE_COST * ST.writes, ST.writes, ST.pre,
           ST.post, G.count);
}

// A key generation, as this harness measures it around the signer's calls (the begin and each step).
static struct {
    uint32_t steps;    // the begin and the steps
    uint32_t perms;    // permutations
    uint32_t writes;   // writes to the store
    uint32_t units;    // units (a permutation 1, a write LSF_WRITE_COST)
    uint32_t largest;  // the most units of one step (not the begin)
    uint32_t last;     // the units of the last step
    uint32_t prog;     // lsf_dev_keygen_progress after the last step (or the begin)
    uint32_t down;     // the steps after which it was lower than before
    uint32_t before;   // its largest value after a step that did not answer LSF_OK
} KG;

static int keygen_begin_measured(const uint8_t seed[LSF_SEED_BYTES]) {
    uint32_t w0 = store_writes;
    int      r = lsf_dev_keygen_begin(&G, seed);
    memset(&KG, 0, sizeof(KG));
    KG.prog = KG.before = lsf_dev_keygen_progress(&G);
    KG.steps = 1;
    KG.perms = g_lsf_perms;  // the begin sets the count to 0
    KG.writes = store_writes - w0;
    KG.units = KG.perms + LSF_WRITE_COST * KG.writes;
    return r;
}

static int keygen_step_measured(uint32_t budget, uint32_t *units) {
    uint32_t p0 = g_lsf_perms, w0 = store_writes;
    int      r = lsf_dev_keygen_step(&G, budget);
    uint32_t u = (g_lsf_perms - p0) + LSF_WRITE_COST * (store_writes - w0);
    uint32_t prog;
    if (stack_pats != 0) {
        stack_search();
    }
    prog = lsf_dev_keygen_progress(&G);
    KG.down += prog < KG.prog;
    KG.prog = prog;
    if (r != LSF_OK) {
        KG.before = prog > KG.before ? prog : KG.before;
    }
    KG.steps++;
    KG.perms += g_lsf_perms - p0;
    KG.writes += store_writes - w0;
    KG.units += u;
    KG.largest = u > KG.largest ? u : KG.largest;
    KG.last = u;
    if (units != NULL) {
        *units = u;
    }
    return r;
}

// The sub-step of key generation's last unit as doc/DESIGN.md 8.2 numbers it (1 to 10); 0 before it, or when no key
// generation is in progress.
static unsigned kg_sub_number(void) {
    return G.op == LSF_OP_KEYGEN && G.kg_pages == LSF_LEAF_PAGES ? (unsigned) G.kg_sub + 1u : 0u;
}

// The answer of keygen and keygenr, without its end of line.
static void print_keygen(int r) {
    if (r != LSF_OK) {
        printf("err %d", r);
        return;
    }
#if LSF_STATS
    if (KG.perms != G.perms_total) {  // the signer's total must be what this harness counted
        printf("err miscount %u %u", G.perms_total, KG.perms);
        return;
    }
#endif
    printf("pk ");
    hex(G.key.P, LSF_N);
    hex(G.key.root, LSF_N);
    printf(" perms %u steps %u units %u writes %u largest %u last %u", KG.perms, KG.steps, KG.units, KG.writes, KG.largest,
           KG.last);
}

static void print_state(const char *head, int r) {
    if (head != NULL) {
        printf("%s %d steps %u perms %u writes %u", head, r, ST.steps, ST.perms, ST.writes);
    } else {
        printf("state op %u", G.op);
    }
    printf(" phase %u c %u layer %u next %u on %u", G.u.s.phase, G.u.s.c, G.u.s.layer, G.u.s.th.next, G.u.s.fors_on);
    printf(" approved %d checks %u ckok %d walk2 %u readable %d", G.approved == LSF_APPROVED ? 1 : G.approved == 0 ? 0 : 2,
           G.u.s.checks, (G.u.s.checks ^ G.u.s.checks_n) == 0xFFFFFFFFu, G.u.s.walk2_on, lsf_dev_signature(&G) != NULL);
}

static bool all_zero(const void *p, size_t len) {
    const uint8_t *b = p;
    uint8_t        any = 0;
    for (size_t i = 0; i < len; i++) {
        any |= b[i];
    }
    return any == 0;
}

// True if the working values of a signature are zero: all of the operation state but the check bits and their
// complement.
static bool work_zero(void) {
    static lsf_dev_t t;
    bool             zero;
    memcpy(&t.u, &G.u, sizeof(t.u));
    t.u.s.checks = 0;
    t.u.s.checks_n = 0;
    zero = all_zero(&t.u, sizeof(t.u));
    memset(&t.u, 0, sizeof(t.u));
    return zero;
}

static char line[40000];

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);  // one line per answer, also after `continue`
    keccak_setup();  // the round constants to RAM (device code path); a no-op on the host
    lsf_dev_init(&G);
    while (fgets(line, sizeof(line), stdin)) {
        char     cmd[16], a[16000], b[200], c[12000], e[32];
        unsigned budget = 0, restart = 0;
        int      n = sscanf(line, "%15s %15999s %199s %11999s %31s", cmd, a, b, c, e);
        if (n < 1) {
            continue;
        }
        if (strcmp(cmd, "keygen") == 0) {
            uint8_t seed[32];
            int     r;
            budget = (unsigned) strtoul(b, NULL, 10);
            restart = (unsigned) strtoul(c, NULL, 10);
            if (unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            memcpy(HOST_SEED, seed, LSF_SEED_BYTES);
            r = keygen_begin_measured(seed);
            while (r == LSF_MORE) {
                if (restart) {
#if LSF_STATS
                    uint32_t total = G.perms_total;
                    lsf_dev_init(&G);
                    G.perms_total = total;
#else
                    lsf_dev_init(&G);
#endif
                    r = lsf_dev_keygen_resume(&G, seed);  // its permutation is not the key generation's
                    if (r != LSF_MORE) {
                        break;
                    }
                }
                r = keygen_step_measured(budget, NULL);
            }
            print_keygen(r);
            printf("\n");
            lsf_wipe(seed, sizeof(seed));
        } else if (strcmp(cmd, "keygenr") == 0) {
            // A budget of its own for every step, 0 .. MAX, from a xorshift generator; the steps are kept (budget,
            // units) and printed after the key.
            static uint32_t trace[20000][2];
            uint8_t         seed[32];
            uint32_t        x = (uint32_t) strtoul(b, NULL, 10) | 1u, max = (uint32_t) strtoul(c, NULL, 10), nt = 0;
            int             r;
            if (n != 4 || unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            memcpy(HOST_SEED, seed, LSF_SEED_BYTES);
            r = keygen_begin_measured(seed);
            while (r == LSF_MORE && nt < 20000u) {
                uint32_t u;
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                trace[nt][0] = max == 0xFFFFFFFFu ? x : x % (max + 1u);
                r = keygen_step_measured(trace[nt][0], &u);
                trace[nt][1] = u;
                nt++;
            }
            if (r == LSF_MORE) {
                printf("err trace full\n");
                continue;
            }
            print_keygen(r);
            printf(" trace");
            for (uint32_t i = 0; i < nt; i++) {
                printf(" %u:%u", trace[i][0], trace[i][1]);
            }
            printf("\n");
            lsf_wipe(seed, sizeof(seed));
        } else if (strcmp(cmd, "sign") == 0) {
            uint8_t m[LSF_MSG_BYTES];
            int     r;
            budget = (unsigned) strtoul(b, NULL, 10);
            restart = (unsigned) strtoul(c, NULL, 10);
            if (unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            if (restart) {
                lsf_dev_init(&G);
            }
            uint32_t when = parse_when(n >= 5, e), steps = 0;
            r = sign_begin_measured(m, NULL, false);
            while ((r = approve_if_due(r, steps, when)) == LSF_MORE) {
                r = sign_step_measured(budget, NULL, NULL);
                steps++;
            }
            print_signed(r);
            printf("\n");
        } else if (strcmp(cmd, "signr") == 0) {
            // A budget of its own for every step, 0 .. MAX, from a xorshift generator; the steps are kept
            // (budget, units, kind) and printed after the signature.
            static uint32_t trace[200000][2];
            uint8_t         m[LSF_MSG_BYTES];
            uint32_t        x = (uint32_t) strtoul(b, NULL, 10), max = (uint32_t) strtoul(c, NULL, 10), nt = 0;
            uint32_t        when = parse_when(n >= 5, e);
            int             r;
            if (n < 4 || unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            x = x != 0 ? x : 1u;
            r = sign_begin_measured(m, NULL, false);
            while ((r = approve_if_due(r, nt, when)) == LSF_MORE) {
                uint32_t units = 0;
                int      post = 0;
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                budget = max == 0xFFFFFFFFu ? x : x % (max + 1u);
                r = sign_step_measured(budget, &units, &post);
                if (nt < sizeof(trace) / sizeof(trace[0])) {
                    trace[nt][0] = budget;
                    trace[nt][1] = (units << 1) | (uint32_t) post;
                }
                nt++;
            }
            print_signed(r);
            if (r == LSF_OK && nt == ST.steps - 1u && nt <= sizeof(trace) / sizeof(trace[0])) {
                printf(" trace");
                for (uint32_t i = 0; i < nt; i++) {
                    printf(" %u:%u:%u", trace[i][0], trace[i][1] >> 1, trace[i][1] & 1u);
                }
            }
            printf("\n");
        } else if (strcmp(cmd, "sbegin") == 0) {
            uint8_t m[LSF_MSG_BYTES], seed[LSF_SEED_BYTES];
            bool    self = strcmp(a, "self") == 0;
            if ((!self && unhex(a, m, LSF_MSG_BYTES)) || (n >= 3 && unhex(b, seed, LSF_SEED_BYTES))) {
                printf("err bad message\n");
                continue;
            }
            printf("sbegin %d\n", sign_begin_measured(m, n >= 3 ? seed : NULL, self));
        } else if (strcmp(cmd, "sprog") == 0) {
            printf("sprog %u down %u before %u wait %u begin %u\n", lsf_dev_sign_progress(&G), ST.down, ST.before, ST.wait,
                   ST.begin);
        } else if (strcmp(cmd, "kgprog") == 0) {
            printf("kgprog %u down %u before %u\n", lsf_dev_keygen_progress(&G), KG.down, KG.before);
        } else if (strcmp(cmd, "stackpat") == 0) {
            // The strings are the words after the command (sscanf above keeps at most a few of them: read again).
            const char *q = line + strlen("stackpat");
            stack_pats = 0;
            for (;;) {
                char   w[130];
                int    used = 0;
                size_t len;
                if (sscanf(q, "%129s%n", w, &used) != 1 || stack_pats >= 64u) {
                    break;
                }
                q += used;
                len = strlen(w) / 2;
                if (len == 0 || len > 64 || unhex(w, stack_pat[stack_pats], len)) {
                    break;
                }
                stack_pat_len[stack_pats++] = len;
            }
            stack_hits = stack_calls = 0;
            printf("ok\n");
        } else if (strcmp(cmd, "stackhits") == 0) {
            printf("stackhits %u calls %u\n", stack_hits, stack_calls);
            stack_hits = stack_calls = 0;
        } else if (strcmp(cmd, "stackplant") == 0) {
            uint8_t pat[64];
            size_t  len = strlen(a) / 2;
            if (n < 2 || len == 0 || len > sizeof(pat) || unhex(a, pat, len)) {
                printf("err stackplant\n");
                continue;
            }
            stack_plant(pat, len);
            stack_search();
            printf("ok\n");
        } else if (strcmp(cmd, "signb") == 0) {
            uint8_t m[LSF_MSG_BYTES];
            int     r;
            if (n < 3 || unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            budget = (unsigned) strtoul(b, NULL, 10);
            r = sign_begin_measured(m, NULL, false);
            while (r == LSF_MORE) {
                r = sign_step_measured(budget, NULL, NULL);
            }
            printf("signb %d steps %u perms %u writes %u largest %u\n", r, ST.steps, ST.perms, ST.writes,
                   ST.pre > ST.post ? ST.pre : ST.post);
        } else if (strcmp(cmd, "approve") == 0) {
            uint8_t  m[LSF_MSG_BYTES];
            uint32_t token = n >= 2 ? (uint32_t) strtoul(a, NULL, 0) : LSF_APPROVE_TOKEN;
            memcpy(m, M_BEGIN, LSF_MSG_BYTES);
            if (n >= 3 && unhex(b, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            printf("approve %d\n", approve_measured(token, m));
        } else if (strcmp(cmd, "abort") == 0) {
            uint32_t p0 = g_lsf_perms, w0 = store_writes;
            lsf_dev_abort(&G);
            printf(g_lsf_perms == p0 && store_writes == w0 ? "ok\n" : "err abort computed or wrote\n");
        } else if (strcmp(cmd, "wipe") == 0) {
            uint32_t p0 = g_lsf_perms, w0 = store_writes;
            lsf_dev_wipe(&G);
            printf(g_lsf_perms == p0 && store_writes == w0 ? "ok\n" : "err wipe computed or wrote\n");
        } else if (strcmp(cmd, "sstep") == 0) {
            unsigned long count = n >= 3 ? strtoul(b, NULL, 10) : 1, until = n >= 4 ? strtoul(c, NULL, 10) : LSF_PH_END;
            int           r = LSF_MORE;  // the signer is called even when no signature is in progress: it answers that
            budget = (unsigned) strtoul(a, NULL, 10);
            while (r == LSF_MORE && count-- > 0 && G.u.s.phase != until) {
                r = sign_step_measured(budget, NULL, NULL);
            }
            print_state("sstep", r);
            printf("\n");
        } else if (strcmp(cmd, "finish") == 0) {
            int r = G.op == LSF_OP_SIGN ? LSF_MORE : LSF_ERR_SEQUENCE;
            budget = (unsigned) strtoul(a, NULL, 10);
            while (r == LSF_MORE) {
                r = sign_step_measured(budget, NULL, NULL);
            }
            print_signed(r);
            printf("\n");
        } else if (strcmp(cmd, "state") == 0) {
            print_state(NULL, 0);
            printf(" fszero %d wzero %d\n", all_zero(&G.u.s.fs, sizeof(G.u.s.fs)), work_zero());
        } else if (strcmp(cmd, "sigbuf") == 0) {
            printf("sigbuf ");
            hex(G.sig, LSF_SIG_BYTES);
            printf("\n");
        } else if (strcmp(cmd, "opzero") == 0) {
            printf("opzero %d op %u\n",
                   all_zero(G.sig, sizeof(G.sig)) && all_zero(&G.u, sizeof(G.u)) && all_zero(&G.approved, sizeof(G.approved))
                       && all_zero(G.key.seed, sizeof(G.key.seed)) && all_zero(G.key.prf, sizeof(G.key.prf))
                       && (G.kg_leaf | G.kg_sub | G.kg_item | G.kg_flags) == 0,
                   G.op);
        } else if (strcmp(cmd, "ramfind") == 0) {
            uint8_t        pat[64];
            size_t         len = strlen(a) / 2;
            const uint8_t *ram = (const uint8_t *) &G;
            int            found = 0;
            if (n < 2 || len == 0 || len > sizeof(pat) || unhex(a, pat, len)) {
                printf("err ramfind\n");
                continue;
            }
            for (size_t i = 0; i + len <= sizeof(G) && !found; i++) {
                found = memcmp(ram + i, pat, len) == 0;
            }
            printf("ramfind %d\n", found);
        } else if (strcmp(cmd, "storefind") == 0) {
            uint8_t pat[64];
            size_t  len = strlen(a) / 2;
            int     found = 0;
            if (n < 2 || len == 0 || len > sizeof(pat) || unhex(a, pat, len)) {
                printf("err storefind\n");
                continue;
            }
            for (size_t i = 0; i + len <= sizeof(store) && !found; i++) {
                found = memcmp(store + i, pat, len) == 0;
            }
            printf("storefind %d\n", found);
        } else if (strcmp(cmd, "seed") == 0) {
            if (unhex(a, HOST_SEED, LSF_SEED_BYTES)) {
                printf("err bad seed\n");
                continue;
            }
            printf("ok\n");
        } else if (strcmp(cmd, "seedcheck") == 0) {
            uint8_t  seed[LSF_SEED_BYTES];
            uint32_t p0 = g_lsf_perms, w0 = store_writes;
            int      r;
            if (unhex(a, seed, LSF_SEED_BYTES)) {
                printf("err bad seed\n");
                continue;
            }
            r = lsf_dev_seed_check(&G, seed);
            printf(store_writes == w0 ? "seedcheck %d perms %u\n" : "err seedcheck wrote %d %u\n", r, g_lsf_perms - p0);
        } else if (strcmp(cmd, "storedseed") == 0) {
            uint8_t seed[LSF_SEED_BYTES];
            memset(seed, 0xA5, sizeof(seed));
            bool got = lsf_dev_stored_seed(&G, seed);
            printf("storedseed %d ", got);
            hex(seed, sizeof(seed));
            printf("\n");
        } else if (strcmp(cmd, "kgresume") == 0) {
            uint8_t  seed[LSF_SEED_BYTES];
            uint32_t w0 = store_writes;
            int      r;
            bool     self = n >= 2 && strcmp(a, "self") == 0;
            if (n >= 2 && !self && unhex(a, seed, LSF_SEED_BYTES)) {
                printf("err bad seed\n");
                continue;
            }
            if (n < 2) {
                op_seed(seed);
            }
            r = lsf_dev_keygen_resume(&G, self ? G.key.seed : seed);
            printf(store_writes == w0 ? "kgresume %d\n" : "err kgresume wrote %d\n", r);
        } else if (strcmp(cmd, "storesum") == 0) {
            uint64_t h = 0xCBF29CE484222325ull;
            for (size_t i = 0; i < sizeof(store); i++) {
                h = (h ^ store[i]) * 0x100000001B3ull;
            }
            printf("storesum %08x%08x writes %u\n", (unsigned) (h >> 32), (unsigned) h, store_writes);
        } else if (strcmp(cmd, "flip") == 0) {
            uint32_t bit = n >= 3 ? (uint32_t) strtoul(b, NULL, 10) : 0;
            if (strcmp(a, "fors") == 0) {
                G.u.s.fs.s[(bit / 32u) % 50u] ^= 1u << (bit % 32u);
            } else if (strcmp(a, "left") == 0) {
                G.u.s.fs.left ^= 1u << (bit % 32u);
            } else if (strcmp(a, "pos") == 0) {
                G.u.s.fs.pos ^= 1u << (bit % 32u);
            } else if (strcmp(a, "next") == 0) {
                G.u.s.th.next ^= 1u << (bit % 32u);
            } else if (strcmp(a, "height") == 0) {
                G.u.s.th.height ^= 1u << (bit % 32u);
            } else if (strcmp(a, "approved") == 0) {
                G.approved ^= 1u << (bit % 32u);
            } else if (strcmp(a, "checks") == 0) {
                G.u.s.checks ^= 1u << (bit % 32u);
            } else if (strcmp(a, "checks_n") == 0) {
                G.u.s.checks_n ^= 1u << (bit % 32u);
            } else if (strcmp(a, "ckboth") == 0) {
                G.u.s.checks ^= 1u << (bit % 32u);
                G.u.s.checks_n ^= 1u << (bit % 32u);
            } else if (strcmp(a, "count") == 0) {
                G.count ^= 1u << (bit % 32u);
            } else if (strcmp(a, "sp") == 0) {
                G.u.s.th.sp ^= 1u << (bit % 32u);
            } else if (strcmp(a, "kgleaf") == 0) {
                G.kg_leaf ^= 1u << (bit % 32u);
            } else if (strcmp(a, "kgsub") == 0) {
                G.kg_sub ^= 1u << (bit % 32u);
            } else if (strcmp(a, "kgitem") == 0) {
                G.kg_item ^= 1u << (bit % 32u);
            } else if (strcmp(a, "kgflags") == 0) {
                G.kg_flags ^= 1u << (bit % 32u);
            } else if (strcmp(a, "kgcheck") == 0) {
                G.kg_check ^= 1u << (bit % 32u);
            } else if (strcmp(a, "op") == 0) {
                G.op ^= (uint8_t) (1u << (bit % 8u));
            } else if (strcmp(a, "status") == 0) {
                G.key_status ^= (uint8_t) (1u << (bit % 8u));
            } else {
                printf("err flip\n");
                continue;
            }
            printf("ok\n");
        } else if (strcmp(cmd, "setw") == 0) {
            uint32_t value = n >= 3 ? (uint32_t) strtoul(b, NULL, 0) : 0;
            if (n >= 3 && strcmp(a, "counter") == 0) {
                G.u.s.counter = value;
            } else if (n >= 3 && strcmp(a, "counter2") == 0) {
                G.u.s.counter2 = value;
            } else {
                printf("err setw\n");
                continue;
            }
            printf("ok\n");
        } else if (strcmp(cmd, "snap") == 0) {
            memcpy(store_snap, store, sizeof(store));
            printf("ok\n");
        } else if (strcmp(cmd, "restore") == 0) {
            memcpy(store, store_snap, sizeof(store));
            printf("ok\n");
        } else if (strcmp(cmd, "build") == 0) {
            printf("build dev %u stats %d grind %u seedstored %d mode %c san %d\n", (unsigned) sizeof(lsf_dev_t), LSF_STATS,
                   LSF_GRIND_UNIT, LSF_SEED_STORED, LSF_TEST_MODE ? 'T' : (LSF_SEED_STORED ? 'D' : 'S'), LSF_CLI_ASAN);
        } else if (strcmp(cmd, "verify") == 0) {
            static uint8_t sig[LSF_SIG_BYTES];
            uint8_t        pk[LSF_PK_BYTES], m[LSF_MSG_BYTES];
            if (n != 4 || unhex(a, pk, sizeof(pk)) || unhex(b, m, sizeof(m)) || unhex(c, sig, sizeof(sig))) {
                printf("verify 0\n");
                continue;
            }
            g_lsf_perms = 0;
            int ok = lsf_verify(pk, m, sig);
            printf("verify %d perms %u\n", ok, g_lsf_perms);
        } else if (strcmp(cmd, "init") == 0) {
            cut_off = false;  // the power is back
            lsf_dev_init(&G);
            printf("init status %u load %u count %u op %u kg %u\n", G.key_status, G.load_error, G.count, G.op, G.kg_pages);
        } else if (strcmp(cmd, "poke") == 0) {
            unsigned long off = strtoul(a, NULL, 10), x = strtoul(b, NULL, 10);
            if (off < LSF_STORE_BYTES) {
                store[off] ^= (uint8_t) x;
            }
            printf("ok\n");
        } else if (strcmp(cmd, "peek") == 0) {
            unsigned long off = strtoul(a, NULL, 10), len = strtoul(b, NULL, 10);
            if (off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
                printf("err range\n");
                continue;
            }
            printf("peek ");
            hex(store + off, len);
            printf("\n");
        } else if (strcmp(cmd, "fill") == 0) {
            unsigned long off = strtoul(a, NULL, 10), len = strtoul(b, NULL, 10), v = strtoul(c, NULL, 10);
            if (n != 4 || off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
                printf("err range\n");
                continue;
            }
            memset(store + off, (int) v, len);
            printf("ok\n");
        } else if (strcmp(cmd, "put") == 0) {
            static uint8_t pg[LSF_PAGE];
            size_t         len = strlen(a) / 2;
            unsigned long  off = strtoul(b, NULL, 10);
            if (n != 3 || len == 0 || len > LSF_PAGE || off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off
                || unhex(a, pg, len)) {
                printf("err range\n");
                continue;
            }
            memcpy(store + off, pg, len);
            printf("ok\n");
        } else if (strcmp(cmd, "kgbegin") == 0) {
            uint8_t seed[32];
            bool    self = strcmp(a, "self") == 0;
            if (self) {
                memcpy(seed, G.key.seed, sizeof(seed));  // what the harness keeps as the host seed
            } else if (unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            memcpy(HOST_SEED, seed, LSF_SEED_BYTES);
            printf("kgbegin %d\n", keygen_begin_measured(self ? G.key.seed : seed));
        } else if (strcmp(cmd, "kgstep") == 0) {
            uint32_t until = n >= 3 ? (uint32_t) strtoul(b, NULL, 10) : 0;
            int      r;
            memset(&KG, 0, sizeof(KG));
            do {
                r = keygen_step_measured((uint32_t) strtoul(a, NULL, 10), NULL);
            } while (r == LSF_MORE && until != 0 && kg_sub_number() != until);
            printf("kgstep %d perms %u steps %u units %u writes %u largest %u sub %u item %u\n", r, KG.perms, KG.steps,
                   KG.units, KG.writes, KG.largest, kg_sub_number(), G.kg_item);
        } else if (strcmp(cmd, "kgstate") == 0) {
            printf("kgstate op %u pages %u leaf %u sub %u item %u flags %u\n", G.op, G.kg_pages, G.kg_leaf, kg_sub_number(),
                   G.kg_item, G.kg_flags);
        } else if (strcmp(cmd, "kgcut") == 0) {
            int r;
            cut_left = n >= 3 ? (unsigned) strtoul(b, NULL, 10) : 0;
            cut_mode = n >= 4 ? (unsigned) strtoul(c, NULL, 10) : 0;
            cut_off = false;
            do {
                r = keygen_step_measured((uint32_t) strtoul(a, NULL, 10), NULL);
            } while (r == LSF_MORE);
            printf("kgcut %d cut %d\n", r, cut_off);
            cut_left = 0;
        } else if (strcmp(cmd, "pubkey") == 0) {
            uint8_t pk[LSF_PK_BYTES];
            if (!lsf_dev_public_key(&G, pk)) {
                printf(all_zero(pk, sizeof(pk)) ? "err nokey\n" : "err nokey but pk\n");
                continue;
            }
            printf("pk ");
            hex(pk, sizeof(pk));
            printf("\n");
        } else if (strcmp(cmd, "sizes") == 0) {
            printf("sizes %u %u %u %u %u\n", LSF_STORE_BYTES, LSF_TREE_OFF, LSF_RING_OFF, LSF_TAG_OFF, LSF_SIG_BYTES);
        } else if (strcmp(cmd, "walk") == 0) {
            uint8_t      m[LSF_MSG_BYTES], R[LSF_N], seed[LSF_SEED_BYTES];
            uint16_t     leaves[LSF_K];
            uint32_t     idx = 0;
            lsf_digest_t dg;
            lsf_key_t    k;
            if (unhex(a, m, LSF_MSG_BYTES) || G.key_status != LSF_KEY_READY) {
                printf("err walk\n");
                continue;
            }
            op_seed(seed);
            lsf_keys(&k, seed);  // SK.prf, which the signer does not keep
            if (memcmp(k.P, G.key.P, LSF_N) != 0) {
                printf("err walk seed\n");
                continue;
            }
            lsf_rand_init(&k, m, R);
            lsf_digest_init(&dg, G.key.P, G.key.root, m);
            for (;;) {
                lsf_digest(&dg, R, &idx, leaves);
                if (lsf_index_kept(idx)) {
                    break;
                }
                lsf_rand_next(R);
            }
            printf("walk %u %u %u %u\n", idx, idx >> (LSF_H0 + LSF_H1), idx >> LSF_H0, idx);
        } else if (strcmp(cmd, "fault") == 0) {
#if LSF_FAULT_HOOK
            g_lsf_fault = (uint32_t) strtoul(a, NULL, 10);
            printf("ok\n");
#else
            printf("err nohook\n");
#endif
        } else if (strcmp(cmd, "wfault") == 0) {
            unsigned left = wfault_left;
            wfault_left = (unsigned) strtoul(a, NULL, 10);
            wfault_mode = n >= 3 && strtoul(b, NULL, 10) == 1 ? 1 : 0;
            printf("wfault %u\n", left);
        } else if (strcmp(cmd, "cm") == 0) {
            printf("cm %d %d %d %d %d %d\n", LSF_CM_TOP_TAGS, LSF_CM_DOUBLE_MIDDLE, LSF_CM_DOUBLE_BOTTOM, LSF_CM_DOUBLE_FORS,
                   LSF_CM_COUNTER_RECHECK, LSF_CM_WALK_RECHECK);
        } else if (strcmp(cmd, "reset") == 0) {
            lsf_dev_reset(&G);
            printf("ok\n");
        } else {
            printf("err unknown\n");
        }
        fflush(stdout);
    }
    return 0;
}
