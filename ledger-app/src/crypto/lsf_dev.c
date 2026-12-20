// The hardware-wallet signer of leanSphincs (lean-sphincs commit 898685d, standard users' profile): lsf_dev.h.

#include <string.h>

#include "lsf_dev.h"

#if LSF_FAULT_HOOK
uint32_t g_lsf_fault;
// True once when the injector is armed at this point (then disarmed).
static bool fault_at(uint32_t point) {
    if (g_lsf_fault != point) {
        return false;
    }
    g_lsf_fault = LSF_FP_NONE;
    return true;
}
// Disturbs the squeeze of the next secrets call (lsf.h) if the injector is armed at this point.
static void fault_secrets_at(uint32_t point) {
    if (fault_at(point)) {
        g_lsf_fault_secrets = 1;
    }
}
// Disturbs the absorb of the next secrets call (lsf.h) if the injector is armed at this point.
static void fault_absorb_at(uint32_t point) {
    if (fault_at(point)) {
        g_lsf_fault_absorb = 1;
    }
}
#else
#define fault_at(point)         false
#define fault_secrets_at(point) ((void) 0)
#define fault_absorb_at(point)  ((void) 0)
#endif

// ---- Byte helpers ----

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) v;
    p[1] = (uint8_t) (v >> 8);
    p[2] = (uint8_t) (v >> 16);
    p[3] = (uint8_t) (v >> 24);
}

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

#if LSF_CM_TOP_TAGS
static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) | (uint32_t) p[3];
}
#endif

static bool equal(const uint8_t *a, const uint8_t *b, uint32_t len) {
    uint8_t diff = 0;
    for (uint32_t i = 0; i < len; i++) {
        diff |= (uint8_t) (a[i] ^ b[i]);
    }
    return diff == 0;
}

// ---- The slice rule (lsf_dev.h) ----

// The page writes of the engine: with g_lsf_perms, the clock of a step. Every write to the store goes through
// store_write.
static uint32_t g_lsf_writes;

static void store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    lsf_store_write(off, src, len);
    g_lsf_writes++;
}

// One call of a step function: its budget (at least 1) and the clock when it began.
typedef struct {
    uint32_t budget;
    uint32_t perms;
    uint32_t writes;
} slice_t;

static void slice_begin(slice_t *sl, uint32_t budget) {
    sl->budget = budget != 0 ? budget : 1u;  // a budget of 0 is taken as 1
    sl->perms = g_lsf_perms;
    sl->writes = g_lsf_writes;
}

// What the call has done so far, in units: permutations, and LSF_WRITE_COST for each page write.
static uint32_t slice_done(const slice_t *sl) {
    return (g_lsf_perms - sl->perms) + LSF_WRITE_COST * (g_lsf_writes - sl->writes);
}

// The limit of a run: what is left of the budget, at least 1. A saturating subtraction: a `done` above the
// budget gives 1, never a wrapped value.
static uint32_t slice_limit(uint32_t budget, uint32_t done) {
    return budget > done ? budget - done : 1u;
}

// True if a whole sub-step of `size` units may start: as the first sub-step of the call (nothing is done
// yet), or if done + size <= budget (written so that the sum cannot wrap).
static bool slice_fits(uint32_t budget, uint32_t done, uint32_t size) {
    return done == 0 || (done <= budget && size <= budget - done);
}

// The first 8 bytes of Keccak-256(tag (4) || P (18, or zeros) || index (4) || data).
#define CHECK8_PERMS(len) LSF_HASH_PERMS(4u + LSF_N + 4u + (len))
static void check8(const char tag[4], const uint8_t *P, uint32_t index, const uint8_t *data, uint32_t len,
                   uint8_t out[8]) {
    static const uint8_t zeros[LSF_N] = {0};
    lsf_sponge_t         c;
    uint8_t              ix[4];
    put_be32(ix, index);
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, (const uint8_t *) tag, 4);
    lsf_sponge_absorb(&c, P != NULL ? P : zeros, LSF_N);
    lsf_sponge_absorb(&c, ix, 4);
    lsf_sponge_absorb(&c, data, len);
    lsf_sponge_final(&c, 0x01, out, 8);
}

// ---- The header ----
//   0 magic "LSF1" | 4 version 4 | 5 mode | 6 status | 7 0 | 8 seq | 12 kg_pages | 16 scheme (4) | 20 seed (32)
//   | 52 P (18) | 70 zero (32) | 102 root (18) | 120 surrogates (8 x 18) | 264 check (8) | 272
// Version 4 is this layout, written by this scheme revision: the word at 16 is LSF_SCHEME_ID, the first 32
// bits of the lean-sphincs commit the scheme layer implements (lsf.h), little-endian. The seed field holds the
// seed in the builds that keep it (LSF_SEED_STORED=1) and zeros otherwise; the field at 70, SK.prf until
// version 3, is always zero (SK.prf is derived from the seed when it is needed). Version 1 was app 0.5.0's (top
// height 22: 13 surrogates, 358 bytes), version 2 app 0.6.0's (top height 16: 7 surrogates, 250 bytes; the
// seed at 16), version 3 app 0.7.0's (this layout, with SK.prf at 70; a READY header of version 3 does not
// promise a counter record). hdr_read takes a header of another version, or of another scheme word, for no
// header at all: a store written by 0.5.0 to 0.7.0 has no key here; nothing of it is read as a key, and
// lsf_dev_init zeroes the page of a header of version 1, 2 or 3 whole, because such a header holds a seed in
// clear. A new key generation writes every page of the subtree before it reads it, and sets up the ring and
// the tags unless their checks say that they are this key's and that it has signed (sub-step 5 of the last
// unit: the bytes of an older store are not the key's, but those of a 0.7.0 key are, which has the same
// scheme). (An old header's check would fail too: it is over other bytes.) Version 4 also promises a counter
// record for a READY key: a key generation writes a record of 0 before its READY header.
//
// The version stands for the SCHEME REVISION AND THE PARAMETER SET, not only for this layout: a store is read
// by one of them only. A build of another revision or with any other parameter (a layer's height, k, a, the
// chains, the target sum, n, the message's length, the kept height) must have another HDR_VERSION, even if
// its header has the same layout. With another target sum, for instance, P, the kept subtree and the root of
// a seed are the same, the header would load, and the lower one-time keys would sign the roots they have
// signed with other counters: second codewords. The assertion below stops such a build. (The profile b is
// also hashed into P, lsf.h: the same seed under another b is another key.)
#define HDR_MAGIC   0x3146534Cu  // "LSF1" little-endian
#if defined(LSF_PR90)
// Distinct from both the original v4 and the PR90 proof of concept's v4 flash-seed layout.
// P at 52, zero PRF slot at 72, root at 104, surrogates at 124, checksum at 324.
// Version 6: the smaller store (25 nodes a page, a ring of 8 pages, tag records of 10 bytes; lsf_dev.h). Version 5
// had the same header over 24 nodes a page, a ring of 32 pages and tag records of 34 bytes.
#define HDR_VERSION 6u
#else
#define HDR_VERSION 4u
#endif
#define HDR_SCHEME  16u
#define HDR_SEED    20u
#define HDR_P       (HDR_SEED + LSF_SEED_BYTES)
#define HDR_ZERO    (HDR_P + LSF_N)  // SK.prf until version 3: zero
#define HDR_ROOT    (HDR_ZERO + LSF_PRF_BYTES)
#define HDR_SUR     (HDR_ROOT + LSF_N)
#define HDR_DATA    (HDR_SUR + LSF_SURROGATES * LSF_N)
#define HDR_BYTES   (HDR_DATA + 8u)
#if defined(LSF_PR90)
LSF_STATIC_ASSERT(HDR_P == 52u && HDR_ZERO == 72u && HDR_ROOT == 104u && HDR_SUR == 124u &&
                  HDR_DATA == 324u && HDR_BYTES == 332u && HDR_BYTES <= LSF_PAGE, header_layout);
LSF_STATIC_ASSERT(HDR_VERSION == 6u && LSF_SCHEME_ID == 0x1ACB5413u && LSF_N == 20u &&
                  LSF_HTOP == 20u && LSF_H1 == 5u && LSF_H0 == 5u && LSF_K == 17u &&
                  LSF_A == 10u && LSF_V == 40u && LSF_CHAIN == 16u && LSF_T == 375u &&
                  LSF_KEPT_B == 10u && LSF_MSG_BYTES == 40u && LSF_SEED_BYTES == 32u &&
                  LSF_PRF_BYTES == 32u, header_pr90);
#else
LSF_STATIC_ASSERT(HDR_P == 52u && HDR_ZERO == 70u && HDR_ROOT == 102u && HDR_SUR == 120u && HDR_DATA == 264u
                      && HDR_BYTES == 272u && HDR_BYTES <= LSF_PAGE,
                  header_layout);
LSF_STATIC_ASSERT(HDR_VERSION == 4u && LSF_SCHEME_ID == 0x898685D6u && LSF_N == 18u && LSF_HTOP == 18u && LSF_H1 == 5u
                      && LSF_H0 == 5u && LSF_K == 16u && LSF_A == 10u && LSF_V == 36u && LSF_CHAIN == 16u
                      && LSF_T == 340u && LSF_KEPT_B == 10u && LSF_MSG_BYTES == 36u && LSF_SEED_BYTES == 32u
                      && LSF_PRF_BYTES == 32u,
                  header_version_4_is_this_scheme_revision_and_parameter_set);
#endif
// The header's mode byte: a build loads only headers of its own mode. 'T' a TEST build (host seeds), 'D' a seed
// kept in the store, 'S' a seed that is never stored (recovery-phrase builds).
#if defined(LSF_SLIP10)
#if LSF_SEED_STORED || LSF_TEST_MODE || LSF_FAULT_HOOK
#error "SLIP-10 builds must not accept, store or inject secrets"
#endif
#define MODE_BYTE ((uint8_t) 'R')  // recovery phrase, SLIP-0010, application-specific master key
#else
#define MODE_BYTE ((uint8_t) (LSF_TEST_MODE ? 'T' : (LSF_SEED_STORED ? 'D' : 'S')))
#endif
LSF_STATIC_ASSERT(LSF_TEST_MODE == 0 || LSF_SEED_STORED == 1, a_test_build_keeps_its_host_seed);

// What the store's checks cost, in permutations: a header 3, a page of the subtree 4, a tag record 1, a counter
// record 1. A page of key generation, its 28 one-time keys, the page's check, the header's and the two writes,
// is 15,465 units (lsf_dev.h, lsf_dev_keygen_step).
LSF_STATIC_ASSERT(CHECK8_PERMS(HDR_DATA) == 3u && CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N) == 4u
                      && CHECK8_PERMS(2u * LSF_N + 5u) == 1u && CHECK8_PERMS(8u + LSF_N) == 1u
                      && LSF_NODES_PER_PG * LSF_PERMS_LEAF + CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N)
                                 + CHECK8_PERMS(HDR_DATA) + 2u * LSF_WRITE_COST
                             == (LSF_N == 20u ? 15362u : 15465u),
                  permutations_of_the_store_checks);
// The sizes the slice rule names (lsf_dev.h), from the same counts. The last sub-step of a signature, at a top
// leaf's first use: the verification, the tag read, its write (the record read, built, read back) and the
// counter's (the record built, read back), and the two page writes. A leaf of key generation that ends its
// page: the leaf, the page's check, the header's, two page writes. A page of 16 tag records and its write.
LSF_STATIC_ASSERT(
    LSF_PERMS_VERIFY + 4u * CHECK8_PERMS(2u * LSF_N + 5u) + 2u * CHECK8_PERMS(8u + LSF_N) + 2u * LSF_WRITE_COST
            == LSF_ATOM_POST
        && LSF_PERMS_LEAF + CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N) + CHECK8_PERMS(HDR_DATA) + 2u * LSF_WRITE_COST
               == LSF_ATOM_KEYGEN
        && LSF_TAGS_PER_PG * CHECK8_PERMS(2u * LSF_N + 5u) + LSF_WRITE_COST == LSF_KG_OVER + 1u,
    units_of_the_largest_sub_steps);

static void hdr_write(lsf_dev_t *d) {
    uint8_t h[HDR_BYTES];
    memset(h, 0, sizeof(h));
    put_le32(h, HDR_MAGIC);
    h[4] = HDR_VERSION;
    h[5] = MODE_BYTE;
    h[6] = d->key_status;
    d->seq++;
    put_le32(h + 8, d->seq);
    put_le32(h + 12, d->kg_pages);
    put_le32(h + HDR_SCHEME, LSF_SCHEME_ID);
#if LSF_SEED_STORED
    memcpy(h + HDR_SEED, d->key.seed, LSF_SEED_BYTES);  // (zeros in a build that does not keep it; never SK.prf)
#endif
    memcpy(h + HDR_P, d->key.P, LSF_N);
    memcpy(h + HDR_ROOT, d->key.root, LSF_N);
    memcpy(h + HDR_SUR, d->sur, sizeof(d->sur));
    check8("LSFH", NULL, d->seq, h, HDR_DATA, h + HDR_DATA);
    store_write(LSF_HDR_OFF + (d->seq & 1u) * LSF_PAGE, h, HDR_BYTES);
    lsf_wipe(h, sizeof(h));
}

// 1 if slot i holds a valid header of this build's mode (then *seq), 0 if none, -1 if a valid
// header of the other mode.
static int hdr_read(uint32_t i, uint8_t h[HDR_BYTES], uint32_t *seq) {
    uint8_t ck[8];
    lsf_store_read(LSF_HDR_OFF + i * LSF_PAGE, h, HDR_BYTES);
    if (get_le32(h) != HDR_MAGIC || h[4] != HDR_VERSION || get_le32(h + HDR_SCHEME) != LSF_SCHEME_ID) {
        return 0;
    }
    check8("LSFH", NULL, get_le32(h + 8), h, HDR_DATA, ck);
    if (!equal(ck, h + HDR_DATA, 8) || (h[6] != LSF_KEY_KEYGEN && h[6] != LSF_KEY_READY)
        || get_le32(h + 12) > LSF_LEAF_PAGES || (get_le32(h + 8) & 1u) != i) {
        return 0;
    }
    if (h[5] != MODE_BYTE) {
        return -1;
    }
    *seq = get_le32(h + 8);
    return 1;
}

// True if sequence number a is newer than b: a - b, modulo 2^32, is in 1 .. 2^31 - 1.
static bool seq_newer(uint32_t a, uint32_t b) {
    uint32_t diff = a - b;
    return diff != 0 && diff < 0x80000000u;
}

#ifndef LSF_SLIP10
// True if h is a header of an older app (format version 1, 2 or 3: it holds a seed, and from version 2 on
// SK.prf, in clear), whatever its check and its mode.
static bool hdr_old(const uint8_t h[HDR_BYTES]) {
    return get_le32(h) == HDR_MAGIC && h[4] >= 1u && h[4] < HDR_VERSION;
}

#endif

// ---- The subtree ----

static uint32_t node_index(uint32_t level, uint32_t j) {
    return (2u * LSF_KEPT - (2u * LSF_KEPT >> level)) + j;  // levels one after the other, leaves first
}

static uint32_t page_off(uint32_t p) {
    return LSF_TREE_OFF + p * LSF_PAGE;
}

static void page_seal_write(lsf_dev_t *d, uint32_t p) {
    check8("LSFT", d->key.P, p, d->u.page, LSF_NODES_PER_PG * LSF_N, d->u.page + LSF_NODES_PER_PG * LSF_N);
    store_write(page_off(p), d->u.page, LSF_NODES_PER_PG * LSF_N + 8u);
}

static bool page_ok(const lsf_dev_t *d, uint32_t p) {
    uint8_t buf[LSF_NODES_PER_PG * LSF_N + 8u];
    uint8_t ck[8];
    lsf_store_read(page_off(p), buf, sizeof(buf));
    check8("LSFT", d->key.P, p, buf, LSF_NODES_PER_PG * LSF_N, ck);
    return equal(ck, buf + LSF_NODES_PER_PG * LSF_N, 8);
}

// Node g of the kept subtree (0 .. 2,046); a g out of range reads node 0's page, never outside the store.
static void read_node(uint32_t g, uint8_t out[LSF_N]) {
    if (g >= LSF_NODES) {
        g = 0;
    }
    lsf_store_read(page_off(g / LSF_NODES_PER_PG) + (g % LSF_NODES_PER_PG) * LSF_N, out, LSF_N);
}

// ---- The counter ring: magic "LSFC" | count (4) | root (18) | check (8) ----
#define RING_MAGIC 0x4346534Cu
#define RING_BYTES (16u + LSF_N)

// What a ring slot holds: RING_EMPTY (the page as key generation left it, the word "LSFE" and zeros: no record
// was written there since), RING_VALID (a record of this key; then *count) or RING_BAD (anything else: a damaged
// or torn record, an erased or zeroed page, a record of another key).
#define RING_EMPTY_MAGIC 0x4546534Cu
#define RING_EMPTY       0
#define RING_VALID       1
#define RING_BAD         2

static int ring_slot(const lsf_dev_t *d, uint32_t slot, uint32_t *count) {
    uint8_t r[RING_BYTES], ck[8], any = 0;
    lsf_store_read(LSF_RING_OFF + slot * LSF_PAGE, r, RING_BYTES);
    for (uint32_t i = 4; i < RING_BYTES; i++) {
        any |= r[i];
    }
    if (get_le32(r) == RING_EMPTY_MAGIC) {
        return any == 0 ? RING_EMPTY : RING_BAD;
    }
#ifndef LSF_SLIP10
    // A store written by app 0.7.0 or 0.8.0 (the C app's builds only: a recovery-phrase build loads no such store)
    // has zeros where this app writes an empty slot.
    if (any == 0 && get_le32(r) == 0) {
        return RING_EMPTY;
    }
#endif
    if (get_le32(r) != RING_MAGIC || !equal(r + 8, d->key.root, LSF_N)) {
        return RING_BAD;
    }
    check8("LSFC", d->key.P, slot, r, 8u + LSF_N, ck);
    if (!equal(ck, r + 8u + LSF_N, 8)) {
        return RING_BAD;
    }
    *count = get_le32(r + 4);
    if ((*count % LSF_RING_SLOTS) != slot) {
        return RING_BAD;
    }
    // A record of this key above the lifetime (this build writes none; a build with a higher limit and this
    // format version would have): the key is at its lifetime. Taken for no record, it would let the counter
    // fall back to an older record, or to zero.
    if (*count > LSF_LIFETIME) {
        *count = LSF_LIFETIME;
    }
    return RING_VALID;
}

static bool ring_read(const lsf_dev_t *d, uint32_t slot, uint32_t *count) {
    return ring_slot(d, slot, count) == RING_VALID;
}

// The counter. False if the ring holds no valid record of the key (a READY key always has one: its key generation
// wrote a record of 0); *count is then 0. A record that claims to be the key's costs its check (1 permutation).
//
// The counter never falls back to an older record. Record c lives in slot c mod 32, so under the newest valid
// record `best` the ring is known whole: the slot of best + k (k = 1 .. 31) holds record best + k - 32, or, where
// that is negative, the empty page key generation left. A slot right after `best` that holds anything else may
// be a record newer than `best` that was torn or damaged, and its signature may have been released: each such
// slot in a row counts as one signature. So the counter is never below the signatures released while one record
// of the key is left, and it is above them by at most one for each damaged slot: a write that was cut, whose
// signature was never released, costs one count of the lifetime, and so does damage to the slot after the newest
// record. A slot that stays damaged is counted again each time the ring comes round to it (1 in 32). What this
// cannot see: a page put back whole as it was 32 signatures earlier.
static bool ring_count(const lsf_dev_t *d, uint32_t *count) {
    uint32_t c[LSF_RING_SLOTS];
    uint8_t  st[LSF_RING_SLOTS];
    uint32_t best = 0, lost = 0;
    bool     found = false;
    for (uint32_t s = 0; s < LSF_RING_SLOTS; s++) {
        c[s] = 0;
        st[s] = (uint8_t) ring_slot(d, s, &c[s]);
        if (st[s] == RING_VALID) {
            found = true;
            if (c[s] > best) {
                best = c[s];
            }
        }
    }
    *count = 0;
    if (!found) {
        return false;
    }
    for (uint32_t k = 1; k < LSF_RING_SLOTS; k++) {
        uint32_t s = (best + k) % LSF_RING_SLOTS;
        bool     as_left = best + k >= LSF_RING_SLOTS ? (st[s] == RING_VALID && c[s] == best + k - LSF_RING_SLOTS)
                                                      : (st[s] == RING_EMPTY);
        if (as_left) {
            break;
        }
        lost = k;
    }
    best += lost;
    *count = best > LSF_LIFETIME ? LSF_LIFETIME : best;
    return true;
}

// Builds the record `count` and writes it to its slot. Nothing is read back here.
static void ring_put(const lsf_dev_t *d, uint32_t count) {
    uint8_t  r[RING_BYTES];
    uint32_t slot = count % LSF_RING_SLOTS;
    put_le32(r, RING_MAGIC);
    put_le32(r + 4, count);
    memcpy(r + 8, d->key.root, LSF_N);
    check8("LSFC", d->key.P, slot, r, 8u + LSF_N, r + 8u + LSF_N);
    store_write(LSF_RING_OFF + slot * LSF_PAGE, r, RING_BYTES);
}

#if LSF_TEST_MODE || LSF_TEST_HARNESS
// The ring's pages whole, not only their records: where an older app's store had other things (the tags of
// app 0.6.0 were at these offsets), nothing of it stays. (lsf_dev_reset only.)
static void ring_clear(void) {
    for (uint32_t s = 0; s < LSF_RING_SLOTS; s++) {
        store_write(LSF_RING_OFF + s * LSF_PAGE, NULL, LSF_PAGE);
    }
}
#endif

// ---- The top-layer tags: one 32-byte record per kept top leaf ----
//   0 middle root (18) | 18 counter (4, big-endian) | 22 check (8) | 30 kind | 31 zero
// (the compact record of the smaller store, LSF_TAG_COMPACT: 0 check (8) | 8 kind | 9 zero; see tag_build)
// kind 0xE5: empty, written when the key is made (root and counter zero); kind 0x7A: what the leaf's
// key signed at its first signature. The check covers kind, root, counter, the leaf and the key
// (P, root). Anything else, zeros (an erased page) included, is a damaged record.
#define TAG_KIND_EMPTY 0xE5u
#define TAG_KIND_TAG   0x7Au

#if LSF_TEST_MODE || LSF_TEST_HARNESS
static void tag_clear(void) {  // (lsf_dev_reset only)
    for (uint32_t p = 0; p < LSF_TAG_PAGES; p++) {
        store_write(LSF_TAG_OFF + p * LSF_PAGE, NULL, LSF_PAGE);
    }
}
#endif

#if LSF_CM_TOP_TAGS
static void tag_check(const lsf_dev_t *d, uint32_t leaf, uint8_t kind, const uint8_t root[LSF_N], uint32_t counter,
                      uint8_t out[8]) {
    uint8_t b[2u * LSF_N + 5u];
    b[0] = kind;
    memcpy(b + 1u, root, LSF_N);
    put_be32(b + 1u + LSF_N, counter);
    memcpy(b + 5u + LSF_N, d->key.root, LSF_N);
    check8("LSFG", d->key.P, leaf, b, sizeof(b), out);
}

static uint32_t tag_off(uint32_t leaf) {
    return LSF_TAG_OFF + (leaf / LSF_TAGS_PER_PG) * LSF_PAGE + (leaf % LSF_TAGS_PER_PG) * LSF_TAG_SLOT;
}

static void tag_build(const lsf_dev_t *d, uint32_t leaf, uint8_t kind, const uint8_t root[LSF_N], uint32_t counter,
                      uint8_t s[LSF_TAG_SLOT]) {
#if LSF_TAG_COMPACT
    // The compact record: 0 check (8) | 8 kind | 9 zero. The check covers the root and the counter, which the
    // record itself no longer holds: a tag is compared with what a signature's top key is about to sign.
    tag_check(d, leaf, kind, root, counter, s);
#else
    memcpy(s, root, LSF_N);
    put_be32(s + LSF_N, counter);
    tag_check(d, leaf, kind, root, counter, s + LSF_N + 4u);
#endif
    s[LSF_TAG_SLOT - 2u] = kind;
    s[LSF_TAG_SLOT - 1u] = 0;
}

#if LSF_TAG_COMPACT
// What the record of `leaf` is, read without knowing what its key signed: LSF_TAG_EMPTY (an empty record, its check
// verified), LSF_TAG_VALID (its kind says "tag": what it is a tag of is compared by tag_match), or LSF_ERR_STORE (a
// damaged record). 1 permutation for an empty record.
static int tag_peek(const lsf_dev_t *d, uint32_t leaf) {
    static const uint8_t zeros[LSF_N] = {0};
    uint8_t              s[LSF_TAG_SLOT], ck[8];
    if (leaf >= LSF_KEPT) {
        return LSF_ERR_STORE;
    }
    lsf_store_read(tag_off(leaf), s, LSF_TAG_SLOT);
    if (s[LSF_TAG_SLOT - 1u] != 0) {
        return LSF_ERR_STORE;
    }
    if (s[LSF_TAG_SLOT - 2u] == TAG_KIND_TAG) {
        return LSF_TAG_VALID;
    }
    if (s[LSF_TAG_SLOT - 2u] != TAG_KIND_EMPTY) {
        return LSF_ERR_STORE;
    }
    tag_check(d, leaf, TAG_KIND_EMPTY, zeros, 0, ck);
    return equal(ck, s, 8) ? LSF_TAG_EMPTY : LSF_ERR_STORE;
}

// The record of `leaf` against what its key is about to sign: LSF_TAG_EMPTY (the leaf has not signed),
// LSF_TAG_VALID (it is the tag of exactly this root and counter), LSF_ERR_FAULT (a tag of something else, or a
// damaged tag: the two cannot be told apart, and both refuse), LSF_ERR_STORE (a damaged record). 1 permutation.
static int tag_match(const lsf_dev_t *d, uint32_t leaf, const uint8_t root[LSF_N], uint32_t counter) {
    uint8_t s[LSF_TAG_SLOT], ck[8];
    int     ts = tag_peek(d, leaf);
    if (ts != LSF_TAG_VALID) {
        return ts;
    }
    lsf_store_read(tag_off(leaf), s, LSF_TAG_SLOT);
    tag_check(d, leaf, TAG_KIND_TAG, root, counter, ck);
    return equal(ck, s, 8) ? LSF_TAG_VALID : LSF_ERR_FAULT;
}
#else
// LSF_TAG_EMPTY, LSF_TAG_VALID (then root and *counter), or LSF_ERR_STORE (a damaged record).
static int tag_read(const lsf_dev_t *d, uint32_t leaf, uint8_t root[LSF_N], uint32_t *counter) {
    uint8_t  s[LSF_TAG_SLOT], ck[8];
    uint8_t  any = 0;
    uint32_t c;
    if (leaf >= LSF_KEPT) {
        return LSF_ERR_STORE;
    }
    lsf_store_read(tag_off(leaf), s, LSF_TAG_SLOT);
    if ((s[LSF_TAG_SLOT - 2u] != TAG_KIND_EMPTY && s[LSF_TAG_SLOT - 2u] != TAG_KIND_TAG) || s[LSF_TAG_SLOT - 1u] != 0) {
        return LSF_ERR_STORE;
    }
    c = get_be32(s + LSF_N);
    tag_check(d, leaf, s[LSF_TAG_SLOT - 2u], s, c, ck);
    if (!equal(ck, s + LSF_N + 4u, 8)) {
        return LSF_ERR_STORE;
    }
    if (s[LSF_TAG_SLOT - 2u] == TAG_KIND_EMPTY) {
        for (uint32_t i = 0; i < LSF_N + 4u; i++) {
            any |= s[i];
        }
        return any == 0 ? LSF_TAG_EMPTY : LSF_ERR_STORE;
    }
    memcpy(root, s, LSF_N);
    *counter = c;
    return LSF_TAG_VALID;
}

// The same two readings over the full record: what the record is, and the record against a root and a counter
// (LSF_ERR_FAULT for a valid tag of something else, LSF_ERR_STORE for a damaged record).
static int tag_peek(const lsf_dev_t *d, uint32_t leaf) {
    uint8_t  root[LSF_N];
    uint32_t counter = 0;
    return tag_read(d, leaf, root, &counter);
}

static int tag_match(const lsf_dev_t *d, uint32_t leaf, const uint8_t root[LSF_N], uint32_t counter) {
    uint8_t  r[LSF_N];
    uint32_t c = 0;
    int      ts = tag_read(d, leaf, r, &c);
    if (ts != LSF_TAG_VALID) {
        return ts;
    }
    return equal(r, root, LSF_N) && c == counter ? LSF_TAG_VALID : LSF_ERR_FAULT;
}
#endif

// Writes the tag of a leaf whose record is empty, and reads it back. A record that is not empty is
// never written: a tag is not overwritten.
static bool tag_write(const lsf_dev_t *d, uint32_t leaf, const uint8_t root[LSF_N], uint32_t counter) {
    uint8_t s[LSF_TAG_SLOT];
    if (tag_peek(d, leaf) != LSF_TAG_EMPTY) {
        return false;
    }
    tag_build(d, leaf, TAG_KIND_TAG, root, counter, s);
    store_write(tag_off(leaf), s, LSF_TAG_SLOT);
    return tag_match(d, leaf, root, counter) == LSF_TAG_VALID;
}

// Page p of the tag records: its 16 records written empty for this key (its root is known). Uses the
// key-generation page buffer. 16 permutations and a write.
static void tag_page_put(lsf_dev_t *d, uint32_t p) {
    static const uint8_t zeros[LSF_N] = {0};
    memset(d->u.page, 0, LSF_PAGE);
    for (uint32_t i = 0; i < LSF_TAGS_PER_PG && p * LSF_TAGS_PER_PG + i < LSF_KEPT; i++) {
        tag_build(d, p * LSF_TAGS_PER_PG + i, TAG_KIND_EMPTY, zeros, 0, d->u.page + i * LSF_TAG_SLOT);
    }
    store_write(LSF_TAG_OFF + p * LSF_PAGE, d->u.page, LSF_PAGE);
}
#endif

// True if top leaf `leaf`'s record is a valid tag of the key in d (its P and its root): the key has signed under
// that leaf. The check is computed only for a record whose kind says "tag" (1 permutation); the records of
// another key, an erased store and a store of another app give false. Always false without the tags.
static bool tag_signed(const lsf_dev_t *d, uint32_t leaf) {
#if LSF_CM_TOP_TAGS
    uint8_t kind = 0;
    if (leaf >= LSF_KEPT) {
        return false;
    }
    lsf_store_read(tag_off(leaf) + LSF_TAG_SLOT - 2u, &kind, 1);
    // (A compact record's check cannot be verified without what was signed: its kind and its zero byte decide. A
    // record damaged into this shape says "has signed", which only ever refuses.)
    return kind == TAG_KIND_TAG && tag_peek(d, leaf) == LSF_TAG_VALID;
#else
    (void) d;
    (void) leaf;
    return false;
#endif
}

// ---- Init and reset ----

// The counter of released signatures, in RAM in two encodings: the value and its complement.
static void count_set(lsf_dev_t *d, uint32_t count) {
    d->count = count;
    d->count_n = ~count;
}

static void forget(lsf_dev_t *d) {
    uint8_t ls = d->load_error;
    lsf_wipe(d, sizeof(*d));
    d->load_error = ls;
}

#ifdef LSF_SLIP10
// True if the store holds only zeros from `from` to `to` (page-aligned offsets).
static bool store_blank(uint32_t from, uint32_t to) {
    uint8_t b[64], any = 0;
    for (uint32_t off = from; off < to; off += sizeof(b)) {
        lsf_store_read(off, b, sizeof(b));
        for (size_t j = 0; j < sizeof(b); j++) any |= b[j];
    }
    return any == 0;
}
#endif

void lsf_dev_init(lsf_dev_t *d) {
    uint8_t  h[2][HDR_BYTES];
    uint32_t seq[2] = {0, 0};
    int      ok[2];
    int      pick;
    lsf_wipe(d, sizeof(*d));
    ok[0] = hdr_read(0, h[0], &seq[0]);
    ok[1] = hdr_read(1, h[1], &seq[1]);
#ifdef LSF_SLIP10
    // Do not erase a foreign store or offer to replace a damaged key. One intact header slot can still recover.
    // Without one, the store is a store without a key only if its ring and its tags were never written (all
    // zeros): a clean installation, or a first header write cut by a power loss at the very start of the first
    // key generation. Anything else there may be the counter of a key whose headers were lost (zeroed, erased or
    // damaged): a key generation over it could clear that counter, so it is refused.
    if (ok[0] != 1 && ok[1] != 1 && !store_blank(LSF_RING_OFF, LSF_STORE_BYTES)) {
        ok[0] = -1;
    }
#else
    // A header of an older app is never a key here, and it holds a seed in clear: its page is zeroed whole.
    for (uint32_t i = 0; i < 2u; i++) {
        if (ok[i] != 1 && hdr_old(h[i])) {
            store_write(LSF_HDR_OFF + i * LSF_PAGE, NULL, LSF_PAGE);
        }
    }
#endif
    if (ok[0] != 1 && ok[1] != 1) {
        d->load_error = (ok[0] == -1 || ok[1] == -1) ? LSF_LOAD_MODE : LSF_LOAD_OK;
        lsf_wipe(h, sizeof(h));
        lsf_stack_scrub();
        return;
    }
    // The newer of two valid headers: their sequence numbers compared modulo 2^32 (the number wraps; the two slots
    // hold numbers one apart).
    pick = (ok[0] == 1 && (ok[1] != 1 || seq_newer(seq[0], seq[1]))) ? 0 : 1;
    d->seq = seq[pick];
    d->key_status = h[pick][6];
    d->kg_pages = get_le32(h[pick] + 12);
    // P, the root and the surrogates: public. No secret is loaded into the idle engine.
    memcpy(d->key.P, h[pick] + HDR_P, LSF_N);
    memcpy(d->key.root, h[pick] + HDR_ROOT, LSF_N);
    memcpy(d->sur, h[pick] + HDR_SUR, sizeof(d->sur));
    lsf_wipe(h, sizeof(h));
    if (d->key_status == LSF_KEY_KEYGEN) {
        // Resumed at page kg_pages by lsf_dev_keygen_resume, with the seed: nothing resumes by itself.
        lsf_stack_scrub();
        return;
    }
    for (uint32_t p = 0; p < LSF_TREE_PAGES; p++) {
        if (!page_ok(d, p)) {
            d->load_error = LSF_LOAD_TREE;
            d->key_status = LSF_KEY_NONE;
            lsf_stack_scrub();
            return;
        }
    }
    {
        // A READY header promises a counter record (its key generation wrote a record of 0). Without one the key
        // is no key: whether it has signed is then looked up in its tags (only here; at most 1,024 permutations).
        // A key that has signed, and whose count is lost, is refused for good; one that has not can be made again.
        // P and the root stay loaded: the seed can still be compared (lsf_dev_seed_check).
        uint32_t count = 0;
        if (!ring_count(d, &count)) {
            bool has_signed = false;
            for (uint32_t leaf = 0; leaf < LSF_KEPT && !has_signed; leaf++) {
                has_signed = tag_signed(d, leaf);
            }
            d->load_error = has_signed ? LSF_LOAD_RING_SIGNED : LSF_LOAD_RING;
            d->key_status = LSF_KEY_NONE;
            lsf_stack_scrub();
            return;
        }
        count_set(d, count);
    }
    lsf_stack_scrub();
}

#if LSF_TEST_MODE || LSF_TEST_HARNESS
void lsf_dev_reset(lsf_dev_t *d) {
    // The two header pages whole: a header of another format version (app 0.5.0's was 358 bytes) is
    // erased to its last byte too.
    store_write(LSF_HDR_OFF, NULL, LSF_PAGE);
    store_write(LSF_HDR_OFF + LSF_PAGE, NULL, LSF_PAGE);
    for (uint32_t p = 0; p < LSF_TREE_PAGES; p++) {
        store_write(page_off(p), NULL, LSF_PAGE);
    }
    ring_clear();
    tag_clear();
    lsf_wipe(d, sizeof(*d));
}
#endif

void lsf_dev_wipe(lsf_dev_t *d) {
    lsf_wipe(d, sizeof(*d));
    lsf_stack_scrub();
}

// Ends any operation, in RAM only: the signature buffer, the operation state (the union: a signature's working
// values with the carried SHAKE256 state of a FORS tree and the check bits, or key generation's page), the
// approval word, the seed and SK.prf are zeroed. Every way out of an operation goes through here: an error, a
// refused approval, lsf_dev_abort, a new begin, the end of a key generation.
static void op_wipe(lsf_dev_t *d) {
    lsf_wipe(d->sig, sizeof(d->sig));
    lsf_wipe(&d->u, sizeof(d->u));
    d->approved = 0;
    lsf_wipe(d->key.seed, sizeof(d->key.seed));
    lsf_wipe(d->key.prf, sizeof(d->key.prf));
    d->kg_leaf = 0;
    d->kg_sub = 0;
    d->kg_item = 0;
    d->kg_flags = 0;
    d->kg_check = 0;
    d->op = LSF_OP_NONE;
}

void lsf_dev_abort(lsf_dev_t *d) {
    op_wipe(d);
    lsf_stack_scrub();
}

// True if lsf_dev_init found a header of this build (its P is loaded): a key, ready or being made, or one refused
// for its subtree or for its counter (doc/DESIGN.md 8.4: the seed of such a key can still be compared).
static bool has_header(const lsf_dev_t *d) {
    return d->key_status == LSF_KEY_READY || d->key_status == LSF_KEY_KEYGEN || d->load_error == LSF_LOAD_TREE
           || d->load_error == LSF_LOAD_RING || d->load_error == LSF_LOAD_RING_SIGNED;
}

// True if `seed` derives the key's P (1 permutation). Nothing of the seed is kept but in the caller's own copy.
static bool seed_derives_p(const lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    lsf_key_t k;
    bool      same;
    lsf_keys(&k, seed);
    same = equal(k.P, d->key.P, LSF_N);
    lsf_wipe(&k, sizeof(k));
    return same;
}

int lsf_dev_seed_check(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    int r = !has_header(d) ? LSF_ERR_NO_KEY : seed_derives_p(d, seed) ? LSF_OK : LSF_ERR_SEED;
    lsf_stack_scrub();
    return r;
}

bool lsf_dev_stored_seed(const lsf_dev_t *d, uint8_t out[LSF_SEED_BYTES]) {
    bool ok = false;
#if LSF_SEED_STORED
    if (d->key_status == LSF_KEY_READY || d->key_status == LSF_KEY_KEYGEN) {
        // The header lsf_dev_init took (its slot is the parity of its sequence number), read and checked again:
        // the same sequence number and the same P.
        uint8_t  h[HDR_BYTES];
        uint32_t seq = 0;
        if (hdr_read(d->seq & 1u, h, &seq) == 1 && seq == d->seq && equal(h + HDR_P, d->key.P, LSF_N)) {
            memcpy(out, h + HDR_SEED, LSF_SEED_BYTES);
            ok = true;
        }
        lsf_wipe(h, sizeof(h));
    }
#else
    (void) d;
#endif
    if (!ok) {
        lsf_wipe(out, LSF_SEED_BYTES);
    }
    lsf_stack_scrub();
    return ok;
}

bool lsf_dev_public_key(const lsf_dev_t *d, uint8_t pk[LSF_PK_BYTES]) {
    if (d->key_status != LSF_KEY_READY) {
        lsf_wipe(pk, LSF_PK_BYTES);
        return false;
    }
    memcpy(pk, d->key.P, LSF_N);
    memcpy(pk + LSF_N, d->key.root, LSF_N);
    return true;
}

// ---- Key generation ----

int lsf_dev_keygen_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    uint32_t  seq = d->seq;
    lsf_key_t k;
#ifdef LSF_SLIP10
    // A recovery-phrase build never replaces a key, and never begins over a store it did not load as empty (a
    // damaged key, a counter without its headers): the last unit could clear the counter of the key that was there.
    if (d->key_status != LSF_KEY_NONE || d->load_error != LSF_LOAD_OK) {
        return LSF_ERR_STORE;
    }
#endif
    // P (and SK.prf, which key generation does not use: wiped with the local key): one SHAKE256 call over the
    // tag, the profile b and the seed, made before anything of *d is wiped (the seed may point into *d). The seed
    // stays for the operation.
    g_lsf_perms = 0;
    lsf_keys(&k, seed);
    forget(d);
    d->seq = seq;
    d->load_error = LSF_LOAD_OK;
    memcpy(d->key.seed, k.seed, LSF_SEED_BYTES);
    memcpy(d->key.P, k.P, LSF_N);
    lsf_wipe(&k, sizeof(k));
    // The counter ring and the tags are not touched here: they belong to the stored key until the
    // new one's headers have replaced its header in both slots. They are cleared and written anew
    // in the last unit of key generation, before any header says READY for the new key, unless they
    // are already the new key's (it is the stored key, made again).
    d->key_status = LSF_KEY_KEYGEN;
    d->kg_pages = 0;
    hdr_write(d);
    d->op = LSF_OP_KEYGEN;
#if LSF_STATS
    d->perms_total = g_lsf_perms;
#endif
    lsf_stack_scrub();
    return LSF_MORE;
}

int lsf_dev_keygen_resume(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES]) {
    int r;
    if (d->key_status != LSF_KEY_KEYGEN || d->op != LSF_OP_NONE || d->kg_pages > LSF_LEAF_PAGES) {
        return LSF_ERR_SEQUENCE;
    }
    if (!seed_derives_p(d, seed)) {
        r = LSF_ERR_SEED;
    } else {
        uint8_t s[LSF_SEED_BYTES];  // a copy made before the wipe: the seed may point into *d
        memcpy(s, seed, LSF_SEED_BYTES);
        op_wipe(d);
        memcpy(d->key.seed, s, LSF_SEED_BYTES);
        lsf_wipe(s, sizeof(s));
        d->op = LSF_OP_KEYGEN;  // the next unit: page kg_pages, or the last unit
        r = LSF_MORE;
    }
    lsf_stack_scrub();
    return r;
}

static int keygen_step(lsf_dev_t *d, uint32_t budget);

int lsf_dev_keygen_step(lsf_dev_t *d, uint32_t budget) {
    int r = keygen_step(d, budget);
    if (r != LSF_MORE && (r != LSF_ERR_SEQUENCE || lsf_dev_signature(d) == NULL)) {
        // LSF_OK or an error: the seed and the page buffer are wiped. LSF_ERR_SEQUENCE too (no key generation in
        // progress as op and key_status say: whatever an operation left is wiped), but a released signature.
        op_wipe(d);
    }
    lsf_stack_scrub();
    return r;
}

// What the slice rule takes for the size of the whole sub-step that comes next, in units (0: a run). A leaf of a
// page is 551 permutations, the page's last leaf with the page's check, the header's and the two writes 588
// (LSF_ATOM_KEYGEN); the whole sub-steps of the last unit are smaller.
#define KG_SEAL_UNITS \
    (CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N) + 2u * (LSF_PERMS_SURROGATES + LSF_SURROGATES) + LSF_WRITE_COST)
#define KG_RECORD0_UNITS (2u * CHECK8_PERMS(8u + LSF_N) + LSF_WRITE_COST)
#define KG_READY_UNITS   (LSF_RING_SLOTS * CHECK8_PERMS(8u + LSF_N) + CHECK8_PERMS(HDR_DATA) + LSF_WRITE_COST)
// The items of sub-step 5: the 32 ring slots, then the 1,024 tag records (none without the tags).
#define KG_SCAN_END (LSF_RING_SLOTS + (LSF_CM_TOP_TAGS ? LSF_KEPT : 0u))
LSF_STATIC_ASSERT(KG_SEAL_UNITS == (LSF_N == 20u ? 43u : 39u) && KG_RECORD0_UNITS == 17u && KG_READY_UNITS == LSF_RING_SLOTS + 18u
                      && KG_READY_UNITS < LSF_ATOM_KEYGEN && LSF_PERMS_LEAF < LSF_ATOM_KEYGEN,
                  whole_sub_steps_of_the_last_unit);
// The largest item of a run of the last unit, in units, is one more than LSF_KG_OVER: a page of tag records and its
// write (LSF_KG_OVER's own assertion). The others: a node and the page it closes (1 + 4 + a write), a ring page
// cleared (a write), a page checked (4), a slot or a record (1).
LSF_STATIC_ASSERT(1u + CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N) + LSF_WRITE_COST <= LSF_KG_OVER + 1u
                      && LSF_KEPT - LSF_LEAF_PAGES * LSF_NODES_PER_PG == LSF_KEPT % LSF_NODES_PER_PG
                      && LSF_KEPT % LSF_NODES_PER_PG == (LSF_NODES_PER_PG == 25u ? 24u : 16u),
                  items_of_the_runs_of_key_generation);

static uint32_t kg_whole_size(const lsf_dev_t *d) {
    if (d->kg_pages < LSF_LEAF_PAGES) {
        return d->kg_leaf + 1u == LSF_NODES_PER_PG ? LSF_ATOM_KEYGEN : LSF_PERMS_LEAF;
    }
    switch (d->kg_sub) {
        case LSF_KG_LEAVES:
            return LSF_PERMS_LEAF;
        case LSF_KG_SEAL:
            return KG_SEAL_UNITS;
        case LSF_KG_RECORD0:
            return KG_RECORD0_UNITS;
        case LSF_KG_READY:
            return KG_READY_UNITS;
        default:
            return 0;
    }
}

// What has been done since the clock read (perms, writes), in units.
static uint32_t units_since(uint32_t perms, uint32_t writes) {
    return (g_lsf_perms - perms) + LSF_WRITE_COST * (g_lsf_writes - writes);
}

// One sub-step of key generation (lsf_dev.h, doc/DESIGN.md 8.2): a run, which stops at `limit` units (at least 1),
// or a whole sub-step. LSF_MORE, LSF_OK (the key is ready) or an error. Its progress (kg_pages in the header and in
// RAM; kg_leaf, kg_sub, kg_item, kg_flags in RAM only) is tested at its head: a disturbed number is refused before
// it can address anything outside its range.
static int keygen_substep(lsf_dev_t *d, uint32_t limit) {
    uint32_t p0 = g_lsf_perms, w0 = g_lsf_writes;
    if (d->kg_pages < LSF_LEAF_PAGES) {
        // A leaf of page kg_pages: a one-time key of the top tree (551 permutations) into the page buffer. The
        // page's 28th also seals and writes the page, then the header "kg_pages + 1 pages done": a power cut
        // loses the page in progress, and the key generation resumes at its first leaf.
        uint32_t p = d->kg_pages, s = d->kg_leaf;
        if (s >= LSF_NODES_PER_PG) {
            return LSF_ERR_FAULT;
        }
        lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, p * LSF_NODES_PER_PG + s, NULL, NULL, d->u.page + s * LSF_N);
        d->kg_leaf = s + 1u;
        if (d->kg_leaf == LSF_NODES_PER_PG) {
            page_seal_write(d, p);
            d->kg_pages = p + 1u;
            d->kg_leaf = 0;
            hdr_write(d);
        }
        return LSF_MORE;
    }
    // THE LAST UNIT. Nothing of it is in the header (it says "36 pages done" until the READY header): a power cut
    // or an abort repeats it from sub-step 1, and every sub-step can be repeated.
    switch (d->kg_sub) {
        case LSF_KG_LEAVES: {
            // 1. Leaves 1,008 .. 1,023, one a sub-step, into the first 16 slots of page 36.
            uint32_t s = d->kg_leaf;
            if (s >= LSF_KEPT - LSF_LEAF_PAGES * LSF_NODES_PER_PG) {
                return LSF_ERR_FAULT;
            }
            if (s == 0) {
                memset(d->u.page, 0, sizeof(d->u.page));
            }
            lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, LSF_LEAF_PAGES * LSF_NODES_PER_PG + s, NULL, NULL,
                          d->u.page + s * LSF_N);
            d->kg_leaf = s + 1u;
            if (d->kg_leaf == LSF_KEPT - LSF_LEAF_PAGES * LSF_NODES_PER_PG) {
                d->kg_leaf = 0;
                d->kg_item = LSF_KEPT;  // the first node above the leaves
                d->kg_sub = LSF_KG_NODES;
            }
            return LSF_MORE;
        }
        case LSF_KG_NODES: {
            // 2. A run of the nodes above the leaves, g = kg_item .. 2,046, level by level (1 permutation each). The
            // page they fill is in the page buffer, the pages before it in the store; a node that starts a page first
            // seals and writes the page before it.
            lsf_tpl_t t;
            lsf_tpl_init(&t, d->key.P, LSF_LAYERS - 1u, 0, LSF_AT_TREE, 0);  // the node template, at no permutation
            do {
                uint32_t g = d->kg_item, level = 1, j;
                uint8_t  lr[2 * LSF_N];
                if (g < LSF_KEPT || g >= LSF_NODES) {
                    return LSF_ERR_FAULT;
                }
                if (g % LSF_NODES_PER_PG == 0) {
                    page_seal_write(d, g / LSF_NODES_PER_PG - 1u);
                    memset(d->u.page, 0, sizeof(d->u.page));
                }
                while (g >= node_index(level + 1u, 0)) {
                    level++;
                }
                j = g - node_index(level, 0);
                for (uint32_t side = 0; side < 2; side++) {
                    uint32_t cg = node_index(level - 1u, 2u * j + side);
                    if (cg / LSF_NODES_PER_PG == g / LSF_NODES_PER_PG) {
                        memcpy(lr + side * LSF_N, d->u.page + (cg % LSF_NODES_PER_PG) * LSF_N, LSF_N);
                    } else {
                        read_node(cg, lr + side * LSF_N);
                    }
                }
                // Th(P, ADRS(2, 0, TREE, 0, level, j), left || right)
                lsf_th2(&t, level, j, lr, d->u.page + (g % LSF_NODES_PER_PG) * LSF_N);
                d->kg_item = g + 1u;
            } while (d->kg_item < LSF_NODES && units_since(p0, w0) < limit);
            if (d->kg_item == LSF_NODES) {
                d->kg_item = 0;
                d->kg_sub = LSF_KG_SEAL;
            }
            return LSF_MORE;
        }
        case LSF_KG_SEAL: {
            // 3. The last page sealed and written; the 8 surrogates (one SHAKE256 call) and the 8 nodes above the kept
            // subtree, which starts at leaf 0 and so is the left child at every level: the root of the key. A second
            // time, from a second call and from the kept root as the store holds it: nothing recomputes a surrogate
            // later (a signature copies them), so a fault here would give, unseen, another public key than the
            // seed's. 24 permutations and a write.
            uint8_t kept_root[LSF_N], root2[LSF_N];
            uint8_t sur2[LSF_SURROGATES * LSF_N];
            memcpy(kept_root, d->u.page + ((LSF_NODES - 1u) % LSF_NODES_PER_PG) * LSF_N, LSF_N);
            page_seal_write(d, LSF_TREE_PAGES - 1u);
            fault_secrets_at(LSF_FP_KG_SURROGATES);
            lsf_surrogates(&d->key, d->sur);
            lsf_top_root(d->key.P, kept_root, d->sur, d->key.root);
            read_node(LSF_NODES - 1u, kept_root);
            fault_secrets_at(LSF_FP_KG_SURROGATES2);
            lsf_surrogates(&d->key, sur2);
            lsf_top_root(d->key.P, kept_root, sur2, root2);
            if (!equal(sur2, d->sur, sizeof(sur2)) || !equal(root2, d->key.root, LSF_N)) {
                return LSF_ERR_FAULT;  // the header still says "36 pages done": a restart repeats this unit
            }
            d->kg_sub = LSF_KG_CHECK;
            return LSF_MORE;
        }
        case LSF_KG_CHECK:
            // 4. A run of the 74 pages of the kept subtree, each read back and checked (4 permutations). A page of
            // the last unit (36 to 73) that fails is written again when the unit is repeated; a page of leaves (0 to
            // 35) is not, so the header is put back to that page (KEYGEN, "p pages done"; 3 permutations and a
            // write): resumed, the key generation computes it, and the pages after it, again.
            do {
                uint32_t pg = d->kg_item;
                if (pg >= LSF_TREE_PAGES) {
                    return LSF_ERR_FAULT;
                }
                if (!page_ok(d, pg)) {
                    if (pg < LSF_LEAF_PAGES) {
                        d->kg_pages = pg;
                        lsf_wipe(d->key.root, LSF_N);  // as in the headers of the pages: no root, no surrogates yet
                        lsf_wipe(d->sur, sizeof(d->sur));
                        hdr_write(d);
                    }
                    return LSF_ERR_STORE;
                }
                d->kg_item = pg + 1u;
            } while (d->kg_item < LSF_TREE_PAGES && units_since(p0, w0) < limit);
            if (d->kg_item == LSF_TREE_PAGES) {
                d->kg_item = 0;
                d->kg_flags = 0;
                d->kg_check = 0;
                d->kg_sub = LSF_KG_SIGNED;
            }
            return LSF_MORE;
        case LSF_KG_SIGNED:
            // 5. Has this key (its P and its root) signed, as far as the store shows? A run of the 32 ring slots: a
            // valid record of it, and one above 0. Then, only if no record above 0 was found, the 1,024 tag records,
            // until one is a valid tag of it. A check is computed only for a record that claims to be the key's: an
            // erased store costs nothing here, at most 1,056 permutations otherwise. A released signature writes
            // the tag of its top leaf and then the counter, so a key that has signed shows it unless all of them
            // are damaged; the records of another key, an erased store and a store of another app are not its.
            do {
                uint32_t i = d->kg_item, c = 0;
                if (i >= KG_SCAN_END) {
                    return LSF_ERR_FAULT;
                }
                if (i < LSF_RING_SLOTS) {
                    if (ring_read(d, i, &c)) {
                        d->kg_flags |= LSF_KGF_RECORD | (c != 0 ? LSF_KGF_SIGNED : 0u);
                    }
                } else if (tag_signed(d, i - LSF_RING_SLOTS)) {
                    d->kg_flags |= LSF_KGF_SIGNED;
                }
                d->kg_check++;  // the items read
                d->kg_item = i + 1u;
                if ((d->kg_flags & LSF_KGF_SIGNED) != 0 && d->kg_item >= LSF_RING_SLOTS) {
                    d->kg_item = KG_SCAN_END;  // the ring is read whole; the tags only until one shows it
                }
            } while (d->kg_item < KG_SCAN_END && units_since(p0, w0) < limit);
            if (d->kg_item == KG_SCAN_END) {
                if ((d->kg_flags & LSF_KGF_SIGNED) != 0 && (d->kg_flags & LSF_KGF_RECORD) == 0) {
                    // The key has signed and the ring holds no valid record of it: its count is lost, and making it
                    // again cannot give it one (doc/DESIGN.md 8.2). Refused before any ring, tag or READY write.
                    return LSF_ERR_STORE;
                }
                // A key that has signed keeps its counter and its tags: clearing them would put the counter of the
                // SAME key back to zero and make each of its top leaves "new" again. This is so when the unit runs
                // for a key whose READY header was lost (the other slot holds the header before it, "36 pages
                // done", and lsf_dev_init falls back to it), or for a key made again from its seed. A ring and tags
                // half cleared or half written by an earlier run of this unit are not a key that has signed (no
                // signature can have been released before a READY header, and a record of 0 is not "has
                // signed"): they are cleared and written again.
                // The decision "it has not signed", which lets sub-steps 6 to 8 write over the ring and the tags, is
                // a word of mixed bits made from the count of items read: LSF_KG_CLEAR only if the scan read all of
                // them (a disturbed item or sub-step number that skipped a part of it leaves another word, refused
                // at the head of each of those sub-steps).
                if ((d->kg_flags & LSF_KGF_SIGNED) == 0) {
                    d->kg_check ^= KG_SCAN_END ^ LSF_KG_CLEAR;
                }
                d->kg_item = 0;
                d->kg_sub = (d->kg_flags & LSF_KGF_SIGNED) != 0 ? LSF_KG_READY : LSF_KG_RING;
            }
            return LSF_MORE;
        case LSF_KG_RING:
            // 6. Only for a key that has not signed: a run of the 32 ring pages, each written whole as an empty slot
            // (the word "LSFE" and zeros; a write, no permutation): where an older app's store had other things
            // (the tags of app 0.6.0 were at these offsets), nothing of it stays, and a slot that later holds
            // neither this nor a record of the key is known to be damaged (ring_count).
            if (d->kg_check != LSF_KG_CLEAR) {
                return LSF_ERR_FAULT;  // not sub-step 5's decision: the key may have signed
            }
            do {
                if (d->kg_item >= LSF_RING_SLOTS) {
                    return LSF_ERR_FAULT;
                }
                memset(d->u.page, 0, LSF_PAGE);
                put_le32(d->u.page, RING_EMPTY_MAGIC);
                store_write(LSF_RING_OFF + d->kg_item * LSF_PAGE, d->u.page, LSF_PAGE);
                d->kg_item++;
            } while (d->kg_item < LSF_RING_SLOTS && units_since(p0, w0) < limit);
            if (d->kg_item == LSF_RING_SLOTS) {
                d->kg_item = 0;
                d->kg_sub = LSF_KG_RECORD0;
            }
            return LSF_MORE;
        case LSF_KG_RECORD0: {
            // 7. Only then: the counter record of 0, written and read back (2 permutations and a write). A READY key
            // then always has a counter record, so a key whose ring is lost is told from a key that has not signed.
            uint32_t back = 1;
            if (d->kg_check != LSF_KG_CLEAR) {
                return LSF_ERR_FAULT;  // as in sub-step 6
            }
            ring_put(d, 0);
            if (!ring_read(d, 0, &back) || back != 0) {
                return LSF_ERR_STORE;
            }
            d->kg_sub = LSF_KG_TAGS;
            return LSF_MORE;
        }
        case LSF_KG_TAGS:
            // 8. Only then: a run of the 64 pages of tag records, each written with its 16 records empty for this key
            // (16 permutations and a write); without the tags, each page cleared.
            if (d->kg_check != LSF_KG_CLEAR) {
                return LSF_ERR_FAULT;  // as in sub-step 6
            }
            do {
                if (d->kg_item >= LSF_TAG_PAGES) {
                    return LSF_ERR_FAULT;
                }
#if LSF_CM_TOP_TAGS
                tag_page_put(d, d->kg_item);
#else
                store_write(LSF_TAG_OFF + d->kg_item * LSF_PAGE, NULL, LSF_PAGE);
#endif
                d->kg_item++;
            } while (d->kg_item < LSF_TAG_PAGES && units_since(p0, w0) < limit);
            if (d->kg_item == LSF_TAG_PAGES) {
                d->kg_item = 0;
                d->kg_sub = LSF_CM_TOP_TAGS ? LSF_KG_TAGS_BACK : LSF_KG_READY;
            }
            return LSF_MORE;
#if LSF_CM_TOP_TAGS
        case LSF_KG_TAGS_BACK:
            // 9. Only then: a run of the 1,024 records read back, each empty (1 permutation).
            do {
                if (d->kg_item >= LSF_KEPT) {
                    return LSF_ERR_FAULT;
                }
                if (tag_peek(d, d->kg_item) != LSF_TAG_EMPTY) {
                    return LSF_ERR_STORE;
                }
                d->kg_item++;
            } while (d->kg_item < LSF_KEPT && units_since(p0, w0) < limit);
            if (d->kg_item == LSF_KEPT) {
                d->kg_item = 0;
                d->kg_sub = LSF_KG_READY;
            }
            return LSF_MORE;
#endif
        case LSF_KG_READY: {
            // 10. The counter, from the ring, where a valid record is now certain (1 permutation for each record of
            // the key); then the READY header (3 permutations and a write). The ring is read first, so that no READY
            // header is written for a key without a counter record.
            uint32_t count = 0;
            if (!ring_count(d, &count)) {
                return LSF_ERR_STORE;
            }
            d->key_status = LSF_KEY_READY;
            hdr_write(d);
            count_set(d, count);
            return LSF_OK;
        }
        default:
            return LSF_ERR_FAULT;
    }
}

// One slice of key generation: sub-steps by the slice rule (lsf_dev.h), as sign_step.
static int keygen_step(lsf_dev_t *d, uint32_t budget) {
    slice_t sl;
    int     r;
    if (d->op != LSF_OP_KEYGEN || d->key_status != LSF_KEY_KEYGEN || d->kg_pages > LSF_LEAF_PAGES) {
        return LSF_ERR_SEQUENCE;
    }
    slice_begin(&sl, budget);
    for (;;) {
        uint32_t done = slice_done(&sl);
        uint32_t size = kg_whole_size(d);
        bool     fits = size == 0 || slice_fits(sl.budget, done, size);
        uint32_t at[5] = {d->kg_pages, d->kg_leaf, d->kg_sub, d->kg_item, d->kg_flags};
        // The call ends as soon as the budget is reached, or the next whole sub-step does not fit.
        if (done >= sl.budget || !fits) {
            r = LSF_MORE;
            break;
        }
        r = keygen_substep(d, slice_limit(sl.budget, done));
        if (r == LSF_MORE && slice_done(&sl) == done && at[0] == d->kg_pages && at[1] == d->kg_leaf
            && at[2] == d->kg_sub && at[3] == d->kg_item && at[4] == d->kg_flags) {
            // A sub-step that answers "more" having done nothing and moved nothing would make this loop, and the
            // steps, run for ever (a disturbed state).
            r = LSF_ERR_FAULT;
        }
        if (r != LSF_MORE) {
            break;
        }
    }
#if LSF_STATS
    d->perms_total += g_lsf_perms - sl.perms;
#endif
    return r;
}

// ---- Progress (lsf_dev.h): what the application shows; nothing decides on it ----

static uint32_t min_u32(uint32_t a, uint32_t b) {
    return a < b ? a : b;
}

// The units of a key generation on an erased store: the begin (P, the header, a write), a page (lsf_dev.h), and the
// sub-steps of the last unit, 1 to 10 (doc/DESIGN.md 8.2): 16 leaves; 1,023 nodes and 37 pages sealed and written;
// the last page, the surrogates and the root twice; 74 pages checked; the scan (0 on an erased store); 32 ring pages;
// the record of 0; 64 tag pages; 1,024 records; the READY header with the record of 0.
#define KP_BEGIN (1u + CHECK8_PERMS(HDR_DATA) + LSF_WRITE_COST)
#define KP_PAGE  (LSF_N == 20u ? 15362u : 15465u)
#define KP_NODES            \
    ((LSF_NODES - LSF_KEPT) \
     + (LSF_TREE_PAGES - LSF_LEAF_PAGES - 1u) * (CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N) + LSF_WRITE_COST))
static const uint32_t KP_SUB[LSF_KG_N] = {
    (LSF_KEPT - LSF_LEAF_PAGES * LSF_NODES_PER_PG) * LSF_PERMS_LEAF,
    KP_NODES,
    KG_SEAL_UNITS,
    LSF_TREE_PAGES *CHECK8_PERMS(LSF_NODES_PER_PG *LSF_N),
    0,
    LSF_RING_SLOTS *LSF_WRITE_COST,
    KG_RECORD0_UNITS,
    LSF_TAG_PAGES *(LSF_TAGS_PER_PG *CHECK8_PERMS(2u * LSF_N + 5u) + LSF_WRITE_COST),
    LSF_KEPT *CHECK8_PERMS(2u * LSF_N + 5u),
    CHECK8_PERMS(8u + LSF_N) + CHECK8_PERMS(HDR_DATA) + LSF_WRITE_COST,
};
#if defined(LSF_PR90)
#define KP_TOTAL 633903u  // 631,593 permutations and 154 writes (rust/tests/cost.c)
#else
#define KP_TOTAL 571160u  // 568,025 permutations and 209 writes
LSF_STATIC_ASSERT(KP_BEGIN == 19u && KP_NODES == 1726u && KP_BEGIN + LSF_LEAF_PAGES * KP_PAGE + 14401u == KP_TOTAL
                      && KP_TOTAL == 568025u + 209u * LSF_WRITE_COST,
                  progress_of_key_generation);
#endif

uint32_t lsf_dev_keygen_progress(const lsf_dev_t *d) {
    uint32_t done, pages;
    if (d->key_status == LSF_KEY_READY) {
        return 1000;
    }
    if (d->key_status != LSF_KEY_KEYGEN) {
        return 0;
    }
    pages = min_u32(d->kg_pages, LSF_LEAF_PAGES);
    done = KP_BEGIN + pages * KP_PAGE;
    if (d->op == LSF_OP_KEYGEN && pages < LSF_LEAF_PAGES) {
        done += min_u32(d->kg_leaf, LSF_NODES_PER_PG - 1u) * LSF_PERMS_LEAF;
    } else if (d->op == LSF_OP_KEYGEN) {
        // The last unit: the sub-steps before this one whole, and the items of this one done.
        uint32_t sub = min_u32(d->kg_sub, LSF_KG_N - 1u), item = d->kg_item;
        for (uint32_t i = 0; i < sub; i++) {
            done += KP_SUB[i];
        }
        switch (sub) {
            case LSF_KG_LEAVES:
                done += min_u32(d->kg_leaf, LSF_KEPT - LSF_LEAF_PAGES * LSF_NODES_PER_PG) * LSF_PERMS_LEAF;
                break;
            case LSF_KG_NODES:
                done += (min_u32(item < LSF_KEPT ? LSF_KEPT : item, LSF_NODES) - LSF_KEPT) * KP_NODES
                        / (LSF_NODES - LSF_KEPT);
                break;
            case LSF_KG_CHECK:
                done += min_u32(item, LSF_TREE_PAGES) * CHECK8_PERMS(LSF_NODES_PER_PG * LSF_N);
                break;
            case LSF_KG_RING:
                done += min_u32(item, LSF_RING_SLOTS) * LSF_WRITE_COST;
                break;
            case LSF_KG_TAGS:
                done += min_u32(item, LSF_TAG_PAGES) * (KP_SUB[LSF_KG_TAGS] / LSF_TAG_PAGES);
                break;
            case LSF_KG_TAGS_BACK:
                done += min_u32(item, LSF_KEPT) * CHECK8_PERMS(2u * LSF_N + 5u);
                break;
            default:
                break;
        }
    }
    return min_u32(done * 1000u / KP_TOTAL, 999u);
}

// ---- Signing ----

static const uint32_t HEIGHTS[LSF_LAYERS] = {LSF_H0, LSF_H1, LSF_HTOP};
static const uint32_t LAYER_OFF[LSF_LAYERS] = {LSF_OFF_LAYER0, LSF_OFF_LAYER1, LSF_OFF_LAYER2};

static int sign_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES], const uint8_t m[LSF_MSG_BYTES]) {
    lsf_key_t k;
    uint8_t   mm[LSF_MSG_BYTES];  // the message, copied before the wipe: it may point into *d (the seed is in k)
    if (d->load_error == LSF_LOAD_RING || d->load_error == LSF_LOAD_RING_SIGNED) {
        return LSF_ERR_STORE;  // a READY key without a counter record (lsf_dev_init)
    }
    if (d->key_status != LSF_KEY_READY || d->op == LSF_OP_KEYGEN) {
        return LSF_ERR_NO_KEY;
    }
    if (d->count >= LSF_LIFETIME) {
        return LSF_ERR_LIFETIME;
    }
    g_lsf_perms = 0;
    // P and SK.prf from the seed (1 permutation): a seed that does not derive the stored P is another key's,
    // refused before anything of the operation in progress changes.
    lsf_keys(&k, seed);
    if (!equal(k.P, d->key.P, LSF_N)) {
        lsf_wipe(&k, sizeof(k));
        return LSF_ERR_SEED;
    }
    memcpy(mm, m, LSF_MSG_BYTES);
    op_wipe(d);
    memcpy(d->key.seed, k.seed, LSF_SEED_BYTES);  // the seed, for the operation
    memcpy(d->u.s.m, mm, LSF_MSG_BYTES);
    d->u.s.checks_n = 0xFFFFFFFFu;  // no check has passed: the complement of no bit
    // R0, the base of the randomizer: the walk tries R0, R0 + 1, R0 + 2, ... (big-endian, modulo 2^144). SK.prf
    // is wiped with the local key: it is derived again in R_OPEN.
    lsf_rand_init(&k, mm, d->u.s.R);
    lsf_wipe(&k, sizeof(k));
    lsf_wipe(mm, sizeof(mm));
    d->u.s.phase = LSF_PH_GRIND;
    d->op = LSF_OP_SIGN;
#if LSF_STATS
    memset(d->perms_phase, 0, sizeof(d->perms_phase));
    d->perms_phase[LSF_PH_GRIND] = g_lsf_perms;
    d->perms_total = g_lsf_perms;
#endif
    return LSF_MORE;
}

int lsf_dev_sign_begin(lsf_dev_t *d, const uint8_t seed[LSF_SEED_BYTES], const uint8_t m[LSF_MSG_BYTES]) {
    int r = sign_begin(d, seed, m);
    lsf_stack_scrub();
    return r;
}

// The FORS tree in progress, tree d->u.s.c under the bottom leaf of the index, in runs of leaves. Its 1,024
// leaf secrets are read one after the other from ONE SHAKE256 call, which the tree's first run makes (so a
// second computation derives them again from the seed, and no state is ever copied from one tree or one
// computation to another). First computation (to_sig): the opening (the secret, then 10 siblings) into the
// signature. Second: nothing is kept but the root. 2,183 permutations a tree.
//   start   (no tree in progress) the tree's own secrets call (1 permutation) and the tree-hash state;
//   run     leaves from the next one on, until `limit` permutations are done in this run or the tree is
//           complete: a leaf is its secret, its hash and the nodes it completes;
//   end     (the 1,024th leaf) the root into root_out; the state of the secrets call is wiped.
// Between two runs the tree-hash state (d->u.s.th) and the state of the secrets call (d->u.s.fs, SECRET) stay
// in *d: a run never derives them again, so the permutations of a tree do not depend on how it is cut.
// Returns 1 when the tree is complete, 0 when it is not, LSF_ERR_FAULT if the carried state is not that of a
// tree in progress (the caller refuses the signature, which wipes it).
static int fors_run(lsf_dev_t *d, bool to_sig, uint8_t root_out[LSF_N], uint32_t limit) {
    lsf_tpl_t t;
    uint8_t   secret[LSF_N], leaf[LSF_N];
    uint32_t  tree, keypair, given;
    uint32_t  c = d->u.s.c, start = g_lsf_perms;
    uint32_t  s;
    uint8_t  *open;
    bool      ok = true;
    if (c >= LSF_K) {
        return LSF_ERR_FAULT;
    }
    s = d->u.s.leaves[c];
    open = to_sig ? d->sig + LSF_OFF_FORS + c * LSF_FORS_TREE_BYTES : NULL;
    lsf_position(d->u.s.idx, 0, &tree, &keypair);
    if (d->u.s.fors_on == 0) {
        if (c == 0) {
            fault_absorb_at(to_sig ? LSF_FP_FORS_ABSORB : LSF_FP_FORS_ABSORB2);
        }
        lsf_fors_secrets(&d->u.s.fs, &d->key, tree, keypair, c);
        lsf_treehash_init(&d->u.s.th, LSF_A, s, c);
        if (c == 0) {
            fault_secrets_at(to_sig ? LSF_FP_FORS_SECRETS : LSF_FP_FORS_SECRETS2);
        }
        d->u.s.fors_on = 1;
    }
    // The carried state must be that of this tree at its next leaf: the tree-hash state a FORS tree's, this
    // tree's (its number, its opened leaf), not complete, and the secrets call at the secret of that leaf (what
    // is left, and where in its block of output it stands). It costs nothing, and a disturbed state never
    // reads a wrong secret into a tree.
    given = d->u.s.th.next * LSF_N;
    if (d->u.s.th.height != LSF_A || d->u.s.th.next >= (1u << LSF_A) || d->u.s.th.base != c || d->u.s.th.target != s
        || d->u.s.fs.left != ((1u << LSF_A) - d->u.s.th.next) * LSF_N
        || d->u.s.fs.pos != (given == 0 ? 0u : (given - 1u) % LSF_RATE + 1u)) {
        return LSF_ERR_FAULT;
    }
    lsf_tpl_init(&t, d->key.P, 0, tree, LSF_AT_FORS_TREE, keypair);  // the node template, at no permutation
    do {
        uint32_t j = d->u.s.th.next;
        ok = lsf_secrets_next(&d->u.s.fs, secret) && ok;
        if (open != NULL && j == s) {
            memcpy(open, secret, LSF_N);
        }
        lsf_th1(&t, 0, (c << LSF_A) + j, secret, leaf);
        if (c == 0 && j == (s ^ 1u) && fault_at(to_sig ? LSF_FP_FORS_KEY : LSF_FP_FORS_KEY2)) {
            leaf[0] ^= 1u;
        }
        lsf_treehash_push(&d->u.s.th, &t, leaf, open != NULL ? open + LSF_N : NULL);
    } while (ok && d->u.s.th.next < (1u << LSF_A) && g_lsf_perms - start < limit);
    lsf_wipe(secret, sizeof(secret));
    lsf_wipe(leaf, sizeof(leaf));
    if (!ok) {
        return LSF_ERR_FAULT;  // a secret was missing (cannot happen after the test above)
    }
    if (d->u.s.th.next < (1u << LSF_A)) {
        return 0;
    }
    memcpy(root_out, d->u.s.th.node[0], LSF_N);
    lsf_secrets_wipe(&d->u.s.fs);  // lsf_secrets_next has wiped it with the last secret; again
    d->u.s.fors_on = 0;
    return 1;
}

// After the least counter of the current layer is found (and found again): the counter into the
// signature, then this layer's tree, or, for the top layer, what waits for the approval.
static void counter_done(lsf_dev_t *d, uint32_t leaf) {
    put_be32(d->sig + LAYER_OFF[d->u.s.layer], d->u.s.counter);
    if (d->u.s.layer < LSF_LAYERS - 1u) {
        lsf_treehash_init(&d->u.s.th, HEIGHTS[d->u.s.layer], leaf, 0);
        d->u.s.phase = LSF_PH_TREE;
    } else {
        d->u.s.phase = LSF_PH_R_OPEN;  // all that may run before approval is done
    }
}

static void layer_done(lsf_dev_t *d) {
    d->u.s.layer++;
    d->u.s.counter = 0;
    d->u.s.phase = LSF_PH_COUNTER;
}

// An error ends the signature: its buffer and all of its working state are wiped, the carried state of a
// FORS tree's secrets call with them (it is inside the union), and the approval word.
static void fail(lsf_dev_t *d) {
    op_wipe(d);
}

// ---- The check bits, in two encodings (lsf_dev.h) ----

// Sets check bits: in `checks`, and cleared in the complement `checks_n`.
static void checks_set(lsf_dev_t *d, uint32_t bits) {
    d->u.s.checks |= bits;
    d->u.s.checks_n &= ~bits;
}

// True if the two encodings agree and every bit of `need` is set.
static bool checks_have(const lsf_dev_t *d, uint32_t need) {
    return (d->u.s.checks ^ d->u.s.checks_n) == 0xFFFFFFFFu && (d->u.s.checks & need) == need;
}

// The checks of what is computed before approval; the middle tree's is asked for where it applies.
#define CHECKS_PRE                                                                         \
    ((LSF_CM_DOUBLE_FORS ? LSF_CK_FORS : 0u) | (LSF_CM_DOUBLE_BOTTOM ? LSF_CK_BOTTOM : 0u) \
     | (LSF_CM_COUNTER_RECHECK ? LSF_CK_COUNTER0 * 7u : 0u))
// The checks a signature must have passed at the release gate: those, the cached leaf, the walk run again
// and the approval.
#define CHECKS_ALWAYS (CHECKS_PRE | LSF_CK_TOP_LEAF | (LSF_CM_WALK_RECHECK ? LSF_CK_WALK : 0u) | LSF_CK_APPROVED)
#define CHECK_MIDDLE  (LSF_CM_DOUBLE_MIDDLE ? LSF_CK_MIDDLE : 0u)

// The counter record of a signature, written and read back. The read-back that agrees sets LSF_CK_COUNTED,
// here, in the function that compares it: a release without this write does not have the bit.
static bool ring_write(lsf_dev_t *d, uint32_t count) {
    uint32_t back = 0;
    ring_put(d, count);
    if (!ring_read(d, count % LSF_RING_SLOTS, &back) || back != count) {
        return false;
    }
    checks_set(d, LSF_CK_COUNTED);
    return true;
}

// R_OPEN's end: the randomizer enters the signature, and its working copy is wiped.
static void r_open_end(lsf_dev_t *d) {
    memcpy(d->sig, d->u.s.R, LSF_N);
    lsf_wipe(d->u.s.R, LSF_N);
    d->u.s.walk2_on = 0;
    d->u.s.phase = LSF_PH_TOP;
}

// The counters of one run of a layer's search, whatever its limit.
#define COUNTER_RUN 4096u

// What the slice rule takes for the size of the sub-step of a phase, in units: 0 for a run (it is given a
// limit: the walk, FORS leaves, counters, R_OPEN), the largest of its kind for a whole sub-step (lsf_dev.h).
static uint32_t sign_whole_size(uint32_t phase) {
    switch (phase) {
        case LSF_PH_TREE:
        case LSF_PH_TREE2:
            return LSF_ATOM_PRE;
        case LSF_PH_TOP:
            return LSF_PERMS_LEAF;
        case LSF_PH_VERIFY:
            return LSF_ATOM_POST;
        default:
            return 0;
    }
}

// One sub-step of signing (lsf_dev.h): a run, which stops at `limit` permutations (at least 1), or a whole
// sub-step. Returns LSF_MORE, LSF_WAIT (the next sub-step needs the approval, and it is not there), LSF_OK (the
// signature is ready) or an error. The bounds at the head of each phase cannot fail in a correct run: they keep
// a disturbed state from walking out of the buffers.
static int sign_substep(lsf_dev_t *d, uint32_t limit) {
    uint32_t tree, leaf;
    switch (d->u.s.phase) {
        case LSF_PH_GRIND: {
            lsf_digest_t dg;
            uint32_t     run = limit < LSF_GRIND_UNIT ? limit : LSF_GRIND_UNIT;
            if (fault_at(LSF_FP_WALK)) {
                d->u.s.R[0] ^= 1u;  // test only: the walk goes on from another randomizer
            }
            // The digest's context is built again at every run, at no permutation; R and the count of misses
            // are the walk's state.
            lsf_digest_init(&dg, d->key.P, d->key.root, d->u.s.m);
            // A run of digests (one permutation each): at most `limit`, and at most LSF_GRIND_UNIT (4,096).
            for (uint32_t n = 0; n < run; n++) {
                lsf_digest(&dg, d->u.s.R, &d->u.s.idx, d->u.s.leaves);
                // (test only, LSF_FP_WALK_MISS: the landing is taken for a miss once)
                if (lsf_index_kept(d->u.s.idx) && !fault_at(LSF_FP_WALK_MISS)) {
                    // The landing. The randomizer is held back: it does not go into the signature, and it is
                    // wiped here. The count of misses, the index and the FORS indices stay; R_OPEN walks to
                    // it again after the approval.
                    lsf_wipe(d->u.s.R, LSF_N);
                    d->u.s.phase = LSF_PH_FORS;
                    d->u.s.c = 0;
#if LSF_CM_TOP_TAGS
                    {
                        // What this top leaf's key signed first, if it has signed: read before any work.
                        int ts;
                        lsf_position(d->u.s.idx, LSF_LAYERS - 1u, &tree, &leaf);
#if LSF_TAG_COMPACT
                        ts = tag_peek(d, leaf);
#else
                        ts = tag_read(d, leaf, d->u.s.tag_root, &d->u.s.tag_counter);
#endif
                        if (ts < 0) {
                            return LSF_ERR_STORE;  // a damaged record: this leaf does not sign (fail closed)
                        }
                        d->u.s.tag_state = (uint32_t) ts;
                    }
#endif
                    return LSF_MORE;
                }
                lsf_rand_next(d->u.s.R);
                if (++d->u.s.attempts >= LSF_MAX_GRIND) {
                    return LSF_ERR_CEILING;
                }
            }
            return LSF_MORE;
        }
        case LSF_PH_FORS: {
            // A run of leaves of the current FORS tree.
            int done;
            if (d->u.s.c >= LSF_K) {
                return LSF_ERR_FAULT;
            }
            done = fors_run(d, true, d->u.s.roots + d->u.s.c * LSF_N, limit);
            if (done < 0) {
                return LSF_ERR_FAULT;
            }
            if (done == 1 && ++d->u.s.c == LSF_K) {
                lsf_position(d->u.s.idx, 0, &tree, &leaf);
                lsf_fors_key(d->key.P, tree, leaf, d->u.s.roots, d->u.s.msg);
                d->u.s.layer = 0;
                d->u.s.counter = 0;
                d->u.s.c = 0;
                d->u.s.phase = LSF_CM_DOUBLE_FORS ? LSF_PH_FORS2 : LSF_PH_COUNTER;
                if (fault_at(LSF_FP_SKIP_FORS2)) {
                    d->u.s.phase = LSF_PH_COUNTER;  // test only: the second computation is not made
                }
            }
            return LSF_MORE;
        }
        case LSF_PH_FORS2: {
            // The FORS key again, from 16 trees built again from secrets derived again (each tree makes its
            // own secrets call, as in the first computation): the bottom key signs it only if both agree.
            uint8_t again[LSF_N];
            int     done;
            if (d->u.s.c >= LSF_K || d->u.s.layer != 0) {
                return LSF_ERR_FAULT;
            }
            done = fors_run(d, false, d->u.s.roots2 + d->u.s.c * LSF_N, limit);
            if (done < 0) {
                return LSF_ERR_FAULT;
            }
            if (done == 0 || ++d->u.s.c < LSF_K) {
                return LSF_MORE;
            }
            lsf_position(d->u.s.idx, 0, &tree, &leaf);
            lsf_fors_key(d->key.P, tree, leaf, d->u.s.roots2, again);
            if (!equal(again, d->u.s.msg, LSF_N)) {
                return LSF_ERR_FAULT;
            }
            checks_set(d, LSF_CK_FORS);
            d->u.s.phase = LSF_PH_COUNTER;
            return LSF_MORE;
        }
        case LSF_PH_COUNTER:
            if (d->u.s.layer >= LSF_LAYERS) {
                return LSF_ERR_FAULT;
            }
            lsf_position(d->u.s.idx, d->u.s.layer, &tree, &leaf);
            // A run of counters (one permutation each): at most `limit`, and at most COUNTER_RUN.
            if (!lsf_wots_counter(d->key.P, d->u.s.layer, tree, leaf, d->u.s.msg, &d->u.s.counter,
                                  limit < COUNTER_RUN ? limit : COUNTER_RUN, d->u.s.x)) {
                if (d->u.s.counter >= LSF_MAX_GRIND) {
                    return LSF_ERR_CEILING;
                }
                return LSF_MORE;
            }
            if (fault_at(LSF_FP_COUNTER0 + d->u.s.layer)) {
                d->u.s.counter++;  // the least counter skipped: the search goes on to the next one
                return LSF_MORE;
            }
#if LSF_CM_COUNTER_RECHECK
            if (fault_at(LSF_FP_SKIP_RECHECK0 + d->u.s.layer)) {
                counter_done(d, leaf);  // test only: the second search is not made
                return LSF_MORE;
            }
            d->u.s.counter2 = 0;
            d->u.s.phase = LSF_PH_RECHECK;
#else
            counter_done(d, leaf);
#endif
            return LSF_MORE;
        case LSF_PH_RECHECK: {
            // The search again from 0: it must first succeed at the same counter, with the same digits.
            uint32_t left, run = limit < COUNTER_RUN ? limit : COUNTER_RUN;
            if (d->u.s.layer >= LSF_LAYERS || d->u.s.counter2 > d->u.s.counter) {
                return LSF_ERR_FAULT;
            }
            lsf_position(d->u.s.idx, d->u.s.layer, &tree, &leaf);
            left = d->u.s.counter - d->u.s.counter2 + 1u;
            if (!lsf_wots_counter(d->key.P, d->u.s.layer, tree, leaf, d->u.s.msg, &d->u.s.counter2,
                                  left < run ? left : run, d->u.s.x2)) {
                return d->u.s.counter2 > d->u.s.counter ? LSF_ERR_FAULT : LSF_MORE;
            }
            if (d->u.s.counter2 != d->u.s.counter || !equal(d->u.s.x2, d->u.s.x, LSF_V)) {
                return LSF_ERR_FAULT;
            }
            checks_set(d, LSF_CK_COUNTER0 << d->u.s.layer);
            counter_done(d, leaf);
            return LSF_MORE;
        }
        case LSF_PH_TREE: {
            // A whole sub-step: one leaf of this layer's tree (a one-time key, 551 permutations; the leaf of the
            // index signs on the way) and the nodes it completes. The tree's path goes into the signature: the
            // tree-hash state must be this layer's, or the path would be written past the layer's bytes.
            lsf_tpl_t t;
            uint8_t   lv[LSF_N];
            uint8_t  *base;
            uint32_t  j = d->u.s.th.next;
            if (d->u.s.layer >= LSF_LAYERS - 1u || j >= (1u << HEIGHTS[d->u.s.layer])
                || d->u.s.th.height != HEIGHTS[d->u.s.layer]) {
                return LSF_ERR_FAULT;
            }
            base = d->sig + LAYER_OFF[d->u.s.layer] + 4u;
            lsf_position(d->u.s.idx, d->u.s.layer, &tree, &leaf);
#if LSF_FAULT_HOOK
            if (j == leaf) {
                fault_secrets_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_SECRETS : LSF_FP_MIDDLE_SECRETS);
                fault_absorb_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ABSORB : LSF_FP_MIDDLE_ABSORB);
            }
#endif
            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, j == leaf ? d->u.s.x : NULL, base, lv);
            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT : LSF_FP_MIDDLE_ROOT)) {
                lv[0] ^= 1u;
            }
            lsf_tpl_init(&t, d->key.P, d->u.s.layer, tree, LSF_AT_TREE, 0);
            lsf_treehash_push(&d->u.s.th, &t, lv, base + LSF_V * LSF_N);
            if (d->u.s.th.next != j + 1u) {
                return LSF_ERR_FAULT;  // the leaf was not taken (a disturbed tree-hash state): no progress for ever
            }
            if (d->u.s.th.next == (1u << HEIGHTS[d->u.s.layer])) {
                bool again;
                memcpy(d->u.s.msg, d->u.s.th.node[0], LSF_N);
                if (d->u.s.layer == 0) {
                    again = LSF_CM_DOUBLE_BOTTOM;
                } else {
                    // The middle tree: twice where no tag will catch it (the first use of its top
                    // leaf, which the tag then records; every time if there are no tags).
                    again = LSF_CM_DOUBLE_MIDDLE && (!LSF_CM_TOP_TAGS || d->u.s.tag_state != LSF_TAG_VALID);
                }
                if (again && fault_at(d->u.s.layer == 0 ? LSF_FP_SKIP_BOTTOM2 : LSF_FP_SKIP_MIDDLE2)) {
                    again = false;  // test only: the second build is not made
                }
                if (again) {
                    lsf_treehash_init(&d->u.s.th, HEIGHTS[d->u.s.layer], 0, 0);
                    d->u.s.phase = LSF_PH_TREE2;
                } else {
                    layer_done(d);
                }
            }
            return LSF_MORE;
        }
        case LSF_PH_TREE2: {
            // This layer's tree built again, leaf by leaf, every one-time key from its secrets derived
            // again (nothing of the first build is read, no path is collected); its root must equal the one
            // about to be signed.
            lsf_tpl_t t;
            uint8_t   lv[LSF_N];
            uint32_t  j = d->u.s.th.next;
            if (d->u.s.layer >= LSF_LAYERS - 1u || j >= (1u << HEIGHTS[d->u.s.layer])
                || d->u.s.th.height != HEIGHTS[d->u.s.layer]) {
                return LSF_ERR_FAULT;
            }
            lsf_position(d->u.s.idx, d->u.s.layer, &tree, &leaf);
#if LSF_FAULT_HOOK
            if (j == leaf) {
                fault_secrets_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_SECRETS2 : LSF_FP_MIDDLE_SECRETS2);
                fault_absorb_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ABSORB2 : LSF_FP_MIDDLE_ABSORB2);
            }
#endif
            lsf_wots_leaf(&d->key, d->u.s.layer, tree, j, NULL, NULL, lv);
            if (j == (leaf ^ 1u) && fault_at(d->u.s.layer == 0 ? LSF_FP_BOTTOM_ROOT2 : LSF_FP_MIDDLE_ROOT2)) {
                lv[0] ^= 1u;
            }
            lsf_tpl_init(&t, d->key.P, d->u.s.layer, tree, LSF_AT_TREE, 0);
            lsf_treehash_push(&d->u.s.th, &t, lv, NULL);
            if (d->u.s.th.next != j + 1u) {
                return LSF_ERR_FAULT;  // as in LSF_PH_TREE
            }
            if (d->u.s.th.next == (1u << HEIGHTS[d->u.s.layer])) {
                if (!equal(d->u.s.th.node[0], d->u.s.msg, LSF_N)) {
                    return LSF_ERR_FAULT;
                }
                checks_set(d, d->u.s.layer == 0 ? LSF_CK_BOTTOM : LSF_CK_MIDDLE);
                layer_done(d);
            }
            return LSF_MORE;
        }
        case LSF_PH_R_OPEN: {
            // The first sub-step that needs the approval. Without it nothing here runs: LSF_WAIT, at no
            // permutation, as often as it is asked. A word that is not intact while the approval bit says that
            // the approval was given (in either encoding), or once the second walk is begun, is a disturbed one.
            if (d->approved != LSF_APPROVED) {
                bool given = (d->u.s.checks & LSF_CK_APPROVED) != 0 || (d->u.s.checks_n & LSF_CK_APPROVED) == 0;
                return d->u.s.walk2_on == 0 && !given ? LSF_WAIT : LSF_ERR_FAULT;
            }
            // Every check of what was computed before approval has passed, in check bits that agree with their
            // complement: they have been in RAM for the whole review. The middle tree's where it was built
            // twice (its top leaf's tag, read when the walk ended, was not there).
            uint32_t pre = CHECKS_PRE;
            if (!LSF_CM_TOP_TAGS || d->u.s.tag_state != LSF_TAG_VALID) {
                pre |= CHECK_MIDDLE;
            }
            if (d->u.s.layer != LSF_LAYERS - 1u || !checks_have(d, pre)) {
                return LSF_ERR_FAULT;
            }
            if (d->u.s.walk2_on == 0) {
                // A sub-step of its own, 2 permutations: SK.prf again from the seed of the operation (the P of
                // that derivation must be the key's), and with it the base of the randomizer again, in a local
                // key that is wiped at once: SK.prf is never in lsf_dev_t. (A P that differs here is a fault: the
                // begin compared it.)
                lsf_key_t k;
                bool      same;
                lsf_keys(&k, d->key.seed);
                same = equal(k.P, d->key.P, LSF_N);
                lsf_rand_init(&k, d->u.s.m, d->u.s.R);
                lsf_wipe(&k, sizeof(k));
                if (!same) {
                    return LSF_ERR_FAULT;
                }
                if (fault_at(LSF_FP_WALK2)) {
                    d->u.s.R[0] ^= 1u;  // test only: the second walk goes on from another randomizer
                }
#if LSF_CM_WALK_RECHECK
                if (!fault_at(LSF_FP_SKIP_WALK2)) {
                    d->u.s.attempts2 = 0;
                    d->u.s.walk2_on = 1;
                    return LSF_MORE;
                }
#endif
#if !LSF_CM_WALK_RECHECK || LSF_FAULT_HOOK
                // Without the countermeasure (tests only; and test only, LSF_FP_SKIP_WALK2): the walk is not
                // run again. The randomizer is the base and the misses the first walk counted; no check bit.
                lsf_rand_add(d->u.s.R, d->u.s.attempts);
                r_open_end(d);
                return LSF_MORE;
#endif
            }
#if LSF_CM_WALK_RECHECK
            {
                // The walk again: a run of digests (one permutation each), at most `limit` and at most
                // LSF_GRIND_UNIT. It must land exactly where the first walk did: after the same number of
                // misses, on the same index and the same 16 FORS indices. Only then does R enter the signature.
                lsf_digest_t dg;
                uint32_t     run = limit < LSF_GRIND_UNIT ? limit : LSF_GRIND_UNIT;
                lsf_digest_init(&dg, d->key.P, d->key.root, d->u.s.m);
                for (uint32_t n = 0; n < run; n++) {
                    uint16_t leaves[LSF_K];
                    uint32_t idx = 0;
                    lsf_digest(&dg, d->u.s.R, &idx, leaves);
                    if (lsf_index_kept(idx)) {
                        uint32_t diff = (d->u.s.attempts2 ^ d->u.s.attempts) | (idx ^ d->u.s.idx);
                        for (uint32_t c = 0; c < LSF_K; c++) {
                            diff |= (uint32_t) (leaves[c] ^ d->u.s.leaves[c]);
                        }
                        if (diff != 0) {
                            return LSF_ERR_FAULT;  // the two walks land differently
                        }
                        checks_set(d, LSF_CK_WALK);
                        r_open_end(d);
                        return LSF_MORE;
                    }
                    if (d->u.s.attempts2 >= d->u.s.attempts) {
                        return LSF_ERR_FAULT;  // no landing where the first walk landed: at most attempts + 1 digests
                    }
                    lsf_rand_next(d->u.s.R);
                    d->u.s.attempts2++;
                }
                return LSF_MORE;
            }
#else
            return LSF_ERR_FAULT;  // this build has no second walk: nothing sets its flag
#endif
        }
        case LSF_PH_TOP: {
            uint8_t  lv[LSF_N], cached[LSF_N];
            uint8_t *base = d->sig + LSF_OFF_LAYER2 + 4u;
            if (d->approved != LSF_APPROVED) {
                return LSF_ERR_FAULT;  // the top layer is held back until the approval
            }
            lsf_position(d->u.s.idx, LSF_LAYERS - 1u, &tree, &leaf);
            if (tree != 0 || leaf >= LSF_KEPT || d->u.s.layer != LSF_LAYERS - 1u) {
                return LSF_ERR_FAULT;
            }
            // An early stop: a top key that has signed does not even compute a signature of anything
            // else. (What decides is the comparison of the finished signature with the record in
            // flash, in LSF_PH_VERIFY.)
#if LSF_TAG_COMPACT && LSF_CM_TOP_TAGS
            if (d->u.s.tag_state == LSF_TAG_VALID && tag_match(d, leaf, d->u.s.msg, d->u.s.counter) != LSF_TAG_VALID) {
                return LSF_ERR_FAULT;
            }
#else
            if (d->u.s.tag_state == LSF_TAG_VALID
                && (!equal(d->u.s.msg, d->u.s.tag_root, LSF_N) || d->u.s.counter != d->u.s.tag_counter)) {
                return LSF_ERR_FAULT;
            }
#endif
            fault_secrets_at(LSF_FP_TOP_SECRETS);
            lsf_wots_leaf(&d->key, LSF_LAYERS - 1u, 0, leaf, d->u.s.x, base, lv);
            read_node(node_index(0, leaf), cached);
            if (!equal(lv, cached, LSF_N)) {
                return LSF_ERR_FAULT;  // the one-time key differs from the cached leaf
            }
            checks_set(d, LSF_CK_TOP_LEAF);
            // The top path: the 10 siblings inside the kept subtree, from the leaf up, then the 8 surrogates.
            for (uint32_t z = 0; z < LSF_KEPT_B; z++) {
                read_node(node_index(z, (leaf >> z) ^ 1u), d->sig + LSF_OFF_TOP_PATH + z * LSF_N);
            }
            memcpy(d->sig + LSF_OFF_SURROGATES, d->sur, sizeof(d->sur));
            if (fault_at(LSF_FP_TOP_SIBLING)) {
                d->sig[LSF_OFF_TOP_PATH] ^= 1u;  // test only: the height-0 node of the path, in the signature
            }
            if (fault_at(LSF_FP_SURROGATE)) {
                d->sig[LSF_SIG_BYTES - 1u] ^= 1u;  // test only: the last surrogate (the signature's last byte)
            }
            d->u.s.phase = LSF_PH_VERIFY;
            return LSF_MORE;
        }
        case LSF_PH_VERIFY: {
            uint8_t  pk[LSF_PK_BYTES], top_msg[LSF_N];
            uint32_t idx = 0;
            uint32_t need = CHECKS_ALWAYS;
            if (d->approved != LSF_APPROVED) {
                return LSF_ERR_FAULT;  // nothing is verified, and nothing written, without the approval
            }
            if (fault_at(LSF_FP_UNAPPROVE_VERIFY)) {
                d->approved = 0;  // test only: the approval word is lost after its test here
            }
            memcpy(pk, d->key.P, LSF_N);
            memcpy(pk + LSF_N, d->key.root, LSF_N);
            // The verifier's own reading of the signature: its index and what its top key signs. (A randomizer
            // that is not the one the signature was built for fails here too: its digest gives other indices.)
            if (!lsf_verify_top(pk, d->u.s.m, d->sig, &idx, top_msg)) {
                return LSF_ERR_FAULT;
            }
            // The counter in RAM, from which this signature's counter record is made, agrees with its complement:
            // tested here, before anything is written, and again right before the counter write.
            if ((d->count ^ d->count_n) != 0xFFFFFFFFu) {
                return LSF_ERR_FAULT;
            }
            if (d->count >= LSF_LIFETIME) {
                return LSF_ERR_LIFETIME;
            }
#if LSF_CM_TOP_TAGS
            {
                // The top leaf's record, read from flash now. A tag: this signature's top key must
                // sign exactly what the tag says. Empty: this is the leaf's first signature.
                uint32_t top_counter = get_be32(d->sig + LSF_OFF_LAYER2);
                uint32_t top_leaf = idx >> (LSF_H0 + LSF_H1);
                // (A leaf that is not kept has no record. A damaged record: LSF_ERR_STORE; a tag of anything
                // else than this root and this counter: LSF_ERR_FAULT.)
                int ts = tag_match(d, top_leaf, top_msg, top_counter);
                if (ts < 0) {
                    return ts;
                }
                if (ts != LSF_TAG_VALID) {
                    need |= CHECK_MIDDLE;
                }
                // THE RELEASE GATE: every check passed, in check bits that agree with their complement, the
                // walk run again and the approval among them, and the approval word. Nothing is written
                // before it.
                if (!checks_have(d, need) || d->approved != LSF_APPROVED) {
                    return LSF_ERR_FAULT;
                }
                if (fault_at(LSF_FP_UNAPPROVE_GATE)) {
                    d->approved = 0;  // test only: the approval word is lost after the gate
                }
                // The first signature under a top leaf records what its key signed, written and read
                // back before the signature can be read. The first write to the store: the approval again.
                if (ts == LSF_TAG_EMPTY) {
                    if (d->approved != LSF_APPROVED) {
                        return LSF_ERR_FAULT;
                    }
                    if (!tag_write(d, top_leaf, top_msg, top_counter)) {
                        return LSF_ERR_STORE;
                    }
                }
                if (fault_at(LSF_FP_CUT_AFTER_TAG)) {
                    return LSF_ERR_SEQUENCE;  // test only: as if the power was cut here
                }
            }
#else
            need |= CHECK_MIDDLE;
            // THE RELEASE GATE (as above).
            if (!checks_have(d, need) || d->approved != LSF_APPROVED) {
                return LSF_ERR_FAULT;
            }
            if (fault_at(LSF_FP_UNAPPROVE_GATE)) {
                d->approved = 0;  // test only: the approval word is lost after the gate
            }
#endif
            if (fault_at(LSF_FP_UNAPPROVE_TAG)) {
                d->approved = 0;  // test only: the approval word is lost after the tag write
            }
            // The counter is written, and read back, before the signature can be read: the approval again,
            // then the write. The read-back that agrees sets LSF_CK_COUNTED. The record written is the counter
            // in RAM plus one, so that counter must agree with its complement.
            if (d->approved != LSF_APPROVED) {
                return LSF_ERR_FAULT;
            }
            if ((d->count ^ d->count_n) != 0xFFFFFFFFu) {
                return LSF_ERR_FAULT;
            }
            if (!fault_at(LSF_FP_SKIP_COUNT)) {  // (test only: the write and its branch are skipped)
                if (!ring_write(d, d->count + 1u)) {
                    return LSF_ERR_STORE;
                }
                count_set(d, d->count + 1u);
            }
            // Every release is counted: without the bit of the counter's read-back, no signature.
            if (!checks_have(d, LSF_CK_COUNTED)) {
                return LSF_ERR_FAULT;
            }
            return LSF_OK;
        }
        default:
            return LSF_ERR_SEQUENCE;
    }
}

static int sign_step(lsf_dev_t *d, uint32_t budget);

int lsf_dev_sign_step(lsf_dev_t *d, uint32_t budget) {
    int r = sign_step(d, budget);
    if (r == LSF_ERR_SEQUENCE && lsf_dev_signature(d) == NULL) {
        // No signature in progress as op says (a step of the wrong kind, or op disturbed): whatever an operation
        // left in RAM, its seed among it, is wiped. A released signature that can be read stays.
        op_wipe(d);
    }
    lsf_stack_scrub();
    return r;
}

// One slice: sub-steps by the slice rule (lsf_dev.h).
static int sign_step(lsf_dev_t *d, uint32_t budget) {
    slice_t sl;
    int     r;
    if (d->op != LSF_OP_SIGN) {
        return LSF_ERR_SEQUENCE;
    }
    slice_begin(&sl, budget);
    for (;;) {
        uint32_t done = slice_done(&sl);
        uint32_t size = sign_whole_size(d->u.s.phase);
#if LSF_STATS
        uint32_t before = g_lsf_perms, phase = d->u.s.phase;
#endif
        // The call ends as soon as the budget is reached, or the next whole sub-step does not fit.
        if (done >= sl.budget || (size != 0 && !slice_fits(sl.budget, done, size))) {
            r = LSF_MORE;
            break;
        }
        r = sign_substep(d, slice_limit(sl.budget, done));
        if (r == LSF_MORE && slice_done(&sl) == done) {
            // Every sub-step of a signature costs at least one permutation: one that answers "more" having done
            // nothing would make this loop, and the steps, run for ever (a disturbed state).
            r = LSF_ERR_FAULT;
        }
#if LSF_STATS
        // R_OPEN (and a phase that is none) is counted in the walk's column: the nine columns keep their order.
        d->perms_phase[phase < LSF_PH_N ? phase : LSF_PH_GRIND] += g_lsf_perms - before;
#endif
        if (r != LSF_MORE) {
            break;
        }
    }
#if LSF_STATS
    d->perms_total += g_lsf_perms - sl.perms;
#endif
    if (r == LSF_OK) {
        // The seed and the working values of the operation are wiped at once (the carried state of a FORS tree
        // is long gone: its tree ended). The signature, the approval word and the check bits stay until the
        // signature is discarded: lsf_dev_signature asks for them.
        uint32_t checks = d->u.s.checks, checks_n = d->u.s.checks_n;
        lsf_wipe(&d->u, sizeof(d->u));
        d->u.s.checks = checks;
        d->u.s.checks_n = checks_n;
        lsf_wipe(d->key.seed, sizeof(d->key.seed));  // the seed of the operation
        d->op = LSF_OP_SIG_READY;
    } else if (r < 0) {
        fail(d);
    }
    return r;  // LSF_MORE and LSF_WAIT: the operation stays as it is
}

int lsf_dev_sign_approve(lsf_dev_t *d, uint32_t token, const uint8_t m[LSF_MSG_BYTES]) {
    if (d->op != LSF_OP_SIGN) {
        return LSF_ERR_SEQUENCE;  // nothing changed
    }
    if (token != LSF_APPROVE_TOKEN || !equal(m, d->u.s.m, LSF_MSG_BYTES)) {
        lsf_dev_abort(d);
        return LSF_ERR_FAULT;
    }
    // The approval word is made from the token (a word that passed the test above gives LSF_APPROVED), not
    // loaded as a constant: were the test skipped, another token would leave another word.
    d->approved = token ^ (LSF_APPROVE_TOKEN ^ LSF_APPROVED);
    checks_set(d, LSF_CK_APPROVED);
    return LSF_OK;
}

// The expected permutations of the parts of a signature, in the order they run (lsf_dev_sign_progress): the begin;
// the walk (2^(18 - 10) digests); a FORS tree; a counter search (1 / p = 1,719.2 counters, and the one found); a
// lower tree; the walk run again with its derivation; TOP; VERIFY.
#define SP_BEGIN   2u
#define SP_WALK    (1u << (LSF_HTOP - LSF_KEPT_B))
#define SP_COUNTER 1720u
#define SP_TWICE   (LSF_CM_DOUBLE_DEFAULT ? 2u : 1u)                // a profile computes the FORS key and a tree twice, or once
#define SP_LAYER   (2u * SP_COUNTER + SP_TWICE * LSF_PERMS_TREE(LSF_H0))  // a lower layer: two searches, its builds
#define SP_ROPEN   (2u + SP_WALK)
#define SP_FORS    (LSF_K * LSF_PERMS_FORS_TREE)
#define SP_TOTAL                                                                                                    \
    (SP_BEGIN + SP_WALK + SP_TWICE * SP_FORS + (LSF_LAYERS - 1u) * SP_LAYER + 2u * SP_COUNTER + SP_ROPEN + LSF_PERMS_LEAF \
     + LSF_PERMS_VERIFY)
LSF_STATIC_ASSERT(LSF_H0 == LSF_H1 && (SP_TOTAL == (LSF_N == 20u ? 90565u : 152724u)) && SP_TOTAL < 0xFFFFFFFFu / 1000u, progress_of_a_signature);

uint32_t lsf_dev_sign_progress(const lsf_dev_t *d) {
    uint32_t done = SP_BEGIN, phase = d->u.s.phase, layer = min_u32(d->u.s.layer, LSF_LAYERS - 1u);
    uint32_t leaves = min_u32(
        min_u32(d->u.s.c, LSF_K) * (1u << LSF_A) + (d->u.s.fors_on != 0 ? min_u32(d->u.s.th.next, 1u << LSF_A) : 0u),
        LSF_K << LSF_A);
    uint32_t tree = min_u32(d->u.s.th.next, 1u << LSF_H0) * LSF_PERMS_TREE(LSF_H0) >> LSF_H0;
    if (d->op == LSF_OP_SIG_READY && lsf_dev_signature(d) != NULL) {
        return 1000;
    }
    if (d->op != LSF_OP_SIGN) {
        return 0;
    }
    switch (phase) {
        case LSF_PH_GRIND:
            done += min_u32(d->u.s.attempts, SP_WALK);
            break;
        case LSF_PH_FORS:
            done += SP_WALK + leaves * LSF_PERMS_FORS_TREE / (1u << LSF_A);
            break;
        case LSF_PH_FORS2:
            done += SP_WALK + SP_FORS + leaves * LSF_PERMS_FORS_TREE / (1u << LSF_A);
            break;
        case LSF_PH_COUNTER:
        case LSF_PH_RECHECK:
        case LSF_PH_TREE:
        case LSF_PH_TREE2:
            done += SP_WALK + SP_TWICE * SP_FORS + layer * SP_LAYER;
            if (phase == LSF_PH_COUNTER) {
                done += min_u32(d->u.s.counter, SP_COUNTER);
            } else if (phase == LSF_PH_RECHECK) {
                done += SP_COUNTER + min_u32(d->u.s.counter2, SP_COUNTER);
            } else {
                done += 2u * SP_COUNTER + (phase == LSF_PH_TREE2 ? LSF_PERMS_TREE(LSF_H0) : 0u) + tree;
            }
            break;
        case LSF_PH_R_OPEN:
            done += SP_WALK + SP_TWICE * SP_FORS + (LSF_LAYERS - 1u) * SP_LAYER + 2u * SP_COUNTER
                    + (d->u.s.walk2_on != 0 ? min_u32(2u + d->u.s.attempts2, SP_ROPEN) : 0u);
            break;
        case LSF_PH_TOP:
        case LSF_PH_VERIFY:
            done += SP_WALK + SP_TWICE * SP_FORS + (LSF_LAYERS - 1u) * SP_LAYER + 2u * SP_COUNTER + SP_ROPEN
                    + (phase == LSF_PH_VERIFY ? LSF_PERMS_LEAF : 0u);
            break;
        default:
            done = 0;
            break;
    }
    return min_u32(done * 1000u / SP_TOTAL, 999u);
}

const uint8_t *lsf_dev_signature(const lsf_dev_t *d) {
    if (d->op != LSF_OP_SIG_READY || d->approved != LSF_APPROVED || !checks_have(d, LSF_CK_APPROVED | LSF_CK_COUNTED)) {
        return NULL;
    }
    return d->sig;
}
