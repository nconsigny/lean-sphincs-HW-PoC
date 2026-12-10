// Native harness of the signer (ledger-app/src/crypto/lsf_dev.c; lean-sphincs commit 898685d, standard profile)
// over a byte-array store. Reads commands from stdin, one per line, and answers one line each:
//   keygen SEED BUDGET RESTART   key generation in steps of BUDGET permutations; RESTART 1: the device
//                                state is dropped and re-read from the store after every step (a reset)
//                                -> "pk HEX perms N steps S"
//   sign M BUDGET RESTART        -> "sig HEX perms N steps S phases g f c t top v f2 t2 r units U writes W pre A
//                                post B count C"  or "err CODE". RESTART 1: re-reads the store (lsf_dev_init)
//                                before signing. S counts the begin and the steps. U, W, A and B are measured
//                                by this harness around each lsf_dev_sign_step: the units of all steps (a
//                                permutation is 1 unit, a write to the store LSF_WRITE_COST) and their writes;
//                                the most units of one step among the steps that ran neither the top one-time
//                                key nor the verification (A), and among the others (B). N is the signer's own
//                                total with the begin (the harness's in a build without LSF_STATS); if the
//                                signer's total or the sum of its phases is not what the harness counted, the
//                                answer is "err miscount ..." (keygen too).
//   signr M SEED MAX             the same with another budget for every step, drawn from 0 .. MAX by a
//                                generator seeded with SEED; the answer ends with " trace b:u:k ...", one item
//                                a step: its budget, its units, and 1 if it ran the top key or the verification
//   sbegin M                     lsf_dev_sign_begin only -> "sbegin R"
//   sstep BUDGET [COUNT [PHASE]] up to COUNT steps (default 1) of the signature in progress, while they
//                                return "more" and, if PHASE is given, until the signature is in that phase
//                                (LSF_PH_*) -> "sstep R steps S perms P writes W phase PH c C layer L next N
//                                on F" (S, P, W since the begin; C the FORS tree; N the next leaf of the tree
//                                in progress; F whether a FORS tree is in progress)
//   finish BUDGET                steps until the signature in progress ends; answers as `sign`
//   state                        -> "state op O phase PH c C layer L next N on F fszero Z": Z is 1 if every
//                                byte of the carried state of a FORS tree's secrets call is zero
//   flip NAME [N]                one bit of the signature's working state: `fors` (bit N of the carried
//                                SHAKE256 state of the FORS tree in progress), `left`, `pos` (bit N of that
//                                call's counters), `next`, `height` (bit N of the tree-hash state's)
//   snap                         keeps a copy of the store; `restore` puts it back (follow it with `init`)
//   build                        -> "build dev BYTES stats S grind G" (sizeof(lsf_dev_t), LSF_STATS, LSF_GRIND_UNIT)
//   verify PK M SIG              -> "verify 1|0"
//   init                         -> "init status S load L count C op O kg K"
//   poke OFF XOR                 store[OFF] ^= XOR
//   peek OFF LEN                 -> "peek HEX"
//   fill OFF LEN BYTE            store[OFF .. OFF + LEN) = BYTE (an erased or overwritten region)
//   put HEX OFF                  store[OFF ..) = the bytes HEX, at most one page (a store image written
//                                by another build, page by page: tests/signer/oldstore.py)
//   kgbegin SEED                 lsf_dev_keygen_begin only (no step): as if the power was cut right after
//   kgstep BUDGET                one lsf_dev_keygen_step of the key generation in progress (after an init
//                                that found one) -> "kgstep R perms N"  (R: 1 more, 0 done, or an error)
//   reset                        lsf_dev_reset
//   walk M                       the index the randomizer walk lands on for M under the loaded key
//                                -> "walk IDX TOPLEAF MIDDLE BOTTOM"  (MIDDLE: the top leaf and middle leaf, 15 bits)
//   sizes                        -> "sizes STORE TREE_OFF RING_OFF TAG_OFF SIG" (the store's layout, bytes)
//   pubkey                       -> "pk HEX" of the loaded key, or "err nokey"
//   fault POINT                  arms the test-only fault injector (lsf_dev.h, LSF_FP_*); a build
//                                without LSF_FAULT_HOOK answers "err nohook"
//   wfault N MODE                a fault of the store, in this harness (any build): the N-th next write to the
//                                store is lost (MODE 0: the bytes stay what they were) or lands with one bit
//                                wrong (MODE 1: bit 0 of its byte 5); N 0 disarms. -> "wfault LEFT", LEFT being
//                                what remained of the fault armed by the command before: the writes still to
//                                come before it (0: that fault happened, or none was armed)
//   cm                           -> "cm TAGS MIDDLE BOTTOM FORS RECHECK" (the countermeasures compiled in)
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
static uint32_t  store_writes;              // calls of lsf_store_write (a lost write is one too)

// The signature in progress, as this harness measures it around the signer's calls.
static struct {
    uint32_t steps;   // the begin and the steps
    uint32_t perms;   // permutations
    uint32_t writes;  // writes to the store
    uint32_t pre;     // the most units of a step that ran neither the top one-time key nor the verification
    uint32_t post;    // the most units of a step that ran one of them
} ST;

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

static int sign_begin_measured(const uint8_t m[LSF_MSG_BYTES]) {
    int r = lsf_dev_sign_begin(&G, m);
    memset(&ST, 0, sizeof(ST));
    ST.steps = 1;
    ST.perms = r == LSF_MORE ? g_lsf_perms : 0;  // the begin sets the count to 0, then makes the randomizer's base
    return r;
}

// One step of the signature in progress. `units` and `post`, if not NULL: what the step did, and whether it
// ran the top one-time key or the verification.
static int sign_step_measured(uint32_t budget, uint32_t *units, int *post) {
    uint32_t p0 = g_lsf_perms, w0 = store_writes;
    uint32_t phase0 = G.op == LSF_OP_SIGN ? G.u.s.phase : (uint32_t) LSF_PH_N;
    int      r = lsf_dev_sign_step(&G, budget);
    uint32_t u = (g_lsf_perms - p0) + LSF_WRITE_COST * (store_writes - w0);
    int      top = r == LSF_OK || phase0 == LSF_PH_TOP || phase0 == LSF_PH_VERIFY;
    top = top || (r == LSF_MORE && G.u.s.phase == LSF_PH_VERIFY);  // the top key ran in this step
    ST.steps++;
    ST.perms += g_lsf_perms - p0;
    ST.writes += store_writes - w0;
    if (top) {
        ST.post = u > ST.post ? u : ST.post;
    } else {
        ST.pre = u > ST.pre ? u : ST.pre;
    }
    if (units != NULL) {
        *units = u;
    }
    if (post != NULL) {
        *post = top;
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

static void print_state(const char *head, int r) {
    if (head != NULL) {
        printf("%s %d steps %u perms %u writes %u", head, r, ST.steps, ST.perms, ST.writes);
    } else {
        printf("state op %u", G.op);
    }
    printf(" phase %u c %u layer %u next %u on %u", G.u.s.phase, G.u.s.c, G.u.s.layer, G.u.s.th.next, G.u.s.fors_on);
}

static char line[40000];

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);  // one line per answer, also after `continue`
    keccak_setup();  // the round constants to RAM (device code path); a no-op on the host
    lsf_dev_init(&G);
    while (fgets(line, sizeof(line), stdin)) {
        char     cmd[16], a[16000], b[200], c[12000];
        unsigned budget = 0, restart = 0;
        int      n = sscanf(line, "%15s %15999s %199s %11999s", cmd, a, b, c);
        if (n < 1) {
            continue;
        }
        if (strcmp(cmd, "keygen") == 0) {
            uint8_t seed[32];
            int     r, steps = 1;
            budget = (unsigned) strtoul(b, NULL, 10);
            restart = (unsigned) strtoul(c, NULL, 10);
            if (unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            uint32_t perms, p0;
            r = lsf_dev_keygen_begin(&G, seed);
            perms = g_lsf_perms;  // the begin sets the count to 0
            while (r == LSF_MORE) {
                if (restart) {
#if LSF_STATS
                    uint32_t total = G.perms_total;
                    lsf_dev_init(&G);
                    G.perms_total = total;
#else
                    lsf_dev_init(&G);
#endif
                }
                p0 = g_lsf_perms;
                r = lsf_dev_keygen_step(&G, budget);
                perms += g_lsf_perms - p0;
                steps++;
            }
            if (r != LSF_OK) {
                printf("err %d\n", r);
                continue;
            }
#if LSF_STATS
            if (perms != G.perms_total) {  // the signer's total must be what this harness counted
                printf("err miscount %u %u\n", G.perms_total, perms);
                continue;
            }
#endif
            printf("pk ");
            hex(G.key.P, LSF_N);
            hex(G.key.root, LSF_N);
            printf(" perms %u steps %d\n", perms, steps);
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
            r = sign_begin_measured(m);
            while (r == LSF_MORE) {
                r = sign_step_measured(budget, NULL, NULL);
            }
            print_signed(r);
            printf("\n");
        } else if (strcmp(cmd, "signr") == 0) {
            // A budget of its own for every step, 0 .. MAX, from a xorshift generator; the steps are kept
            // (budget, units, kind) and printed after the signature.
            static uint32_t trace[200000][2];
            uint8_t         m[LSF_MSG_BYTES];
            uint32_t        x = (uint32_t) strtoul(b, NULL, 10), max = (uint32_t) strtoul(c, NULL, 10), nt = 0;
            int             r;
            if (n != 4 || unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            x = x != 0 ? x : 1u;
            r = sign_begin_measured(m);
            while (r == LSF_MORE) {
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
                    nt++;
                }
            }
            print_signed(r);
            if (r == LSF_OK && nt == ST.steps - 1u) {
                printf(" trace");
                for (uint32_t i = 0; i < nt; i++) {
                    printf(" %u:%u:%u", trace[i][0], trace[i][1] >> 1, trace[i][1] & 1u);
                }
            }
            printf("\n");
        } else if (strcmp(cmd, "sbegin") == 0) {
            uint8_t m[LSF_MSG_BYTES];
            if (unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            printf("sbegin %d\n", sign_begin_measured(m));
        } else if (strcmp(cmd, "sstep") == 0) {
            unsigned long count = n >= 3 ? strtoul(b, NULL, 10) : 1, until = n >= 4 ? strtoul(c, NULL, 10) : LSF_PH_N;
            int           r = G.op == LSF_OP_SIGN ? LSF_MORE : LSF_ERR_SEQUENCE;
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
            const uint8_t *fs = (const uint8_t *) &G.u.s.fs;
            uint8_t        any = 0;
            for (size_t i = 0; i < sizeof(G.u.s.fs); i++) {
                any |= fs[i];
            }
            print_state(NULL, 0);
            printf(" fszero %d\n", any == 0);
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
            } else {
                printf("err flip\n");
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
            printf("build dev %u stats %d grind %u\n", (unsigned) sizeof(lsf_dev_t), LSF_STATS, LSF_GRIND_UNIT);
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
            if (unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            printf("kgbegin %d\n", lsf_dev_keygen_begin(&G, seed));
        } else if (strcmp(cmd, "kgstep") == 0) {
            uint32_t before = g_lsf_perms;
            int      r = lsf_dev_keygen_step(&G, (uint32_t) strtoul(a, NULL, 10));
            printf("kgstep %d perms %u\n", r, g_lsf_perms - before);
        } else if (strcmp(cmd, "pubkey") == 0) {
            if (G.key_status != LSF_KEY_READY) {
                printf("err nokey\n");
                continue;
            }
            printf("pk ");
            hex(G.key.P, LSF_N);
            hex(G.key.root, LSF_N);
            printf("\n");
        } else if (strcmp(cmd, "sizes") == 0) {
            printf("sizes %u %u %u %u %u\n", LSF_STORE_BYTES, LSF_TREE_OFF, LSF_RING_OFF, LSF_TAG_OFF, LSF_SIG_BYTES);
        } else if (strcmp(cmd, "walk") == 0) {
            uint8_t      m[LSF_MSG_BYTES], R[LSF_N];
            uint16_t     leaves[LSF_K];
            uint32_t     idx = 0;
            lsf_digest_t dg;
            if (unhex(a, m, LSF_MSG_BYTES) || G.key_status != LSF_KEY_READY) {
                printf("err walk\n");
                continue;
            }
            lsf_rand_init(&G.key, m, R);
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
            printf("cm %d %d %d %d %d\n", LSF_CM_TOP_TAGS, LSF_CM_DOUBLE_MIDDLE, LSF_CM_DOUBLE_BOTTOM, LSF_CM_DOUBLE_FORS,
                   LSF_CM_COUNTER_RECHECK);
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
