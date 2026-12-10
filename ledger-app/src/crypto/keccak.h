#pragma once

// Keccak-f[1600] and the Keccak-256 sponge: rate 136 bytes, padding 0x01 ... 0x80 (the
// original Keccak, as Ethereum uses it; not SHA3-256). A state is 50 words in this
// platform's representation: on the device bit-interleaved (each 64-bit lane as a word of
// its even bits, then a word of its odd bits), elsewhere the plain little-endian lanes.

#include <stdint.h>

#define KECCAK_RATE_WORDS 34

// XORs n_words (<= 34) input words (the input's bytes) into the start of the rate.
// s is the state (50 words), or only its first n_words (rounded up to even).
void keccak_absorb(uint32_t *s, const uint32_t *in, uint32_t n_words);

// XORs the padding of a final block holding n_bytes (< 136) of input.
void keccak_pad(uint32_t s[50], uint32_t n_bytes);

void keccak_permute(uint32_t s[50]);

// The first n_words (even) words of output, from s: the state or its first n_words.
void keccak_squeeze(uint32_t *out, const uint32_t *s, uint32_t n_words);

// Copies the assembly's round constants to RAM (loads from flash are slower). Device only; a no-op elsewhere.
void keccak_setup(void);

// The device's Keccak-f is keccak_v2_thumb2.S, with the round constants of keccak_rc.S; host builds have the
// portable C only. KECCAK_PERM names it: 2 is the only value. The first version of the permutation (1,
// keccak_thumb2.S) is no longer among the device's sources (doc/DESIGN.md 3.2).
#ifndef KECCAK_PERM
#define KECCAK_PERM 2
#endif
#if KECCAK_PERM != 2
#error "KECCAK_PERM: 2 is the only Keccak-f of the device (keccak_v2_thumb2.S)"
#endif

// out = Keccak-f(in). in is only read (out may be in).
void keccak_permute_from(uint32_t out[50], const uint32_t in[50]);

// Zeroes `words` words at p, in a way the compiler cannot drop. On the device the routine stores
// three words at a time and stops when it lands exactly on the end: a count that is 0 or not a
// multiple of 3 would run on through memory. So `words` must be a compile-time constant that is
// a non-zero multiple of 3, and EVERY call is checked by the compiler: keccak_wipe is a macro, the
// function behind it must not be called directly (safety review 2026-11-11, finding F6).
void keccak_wipe_words(uint32_t *p, uint32_t words);
#define KECCAK_WIPE_WORDS_OK(words) ((words) > 0 && (words) % 3 == 0)
#define keccak_wipe(p, words)                                                                                      \
    ((void) sizeof(struct { int words_ok : (KECCAK_WIPE_WORDS_OK(words) ? 1 : -1); }), /* constant, or no build */ \
     keccak_wipe_words((p), (words)))

// Zeroes the stack that the permutation called just before, from the same function, left
// below the caller's frame (its second state and theta table: they determine the input).
// Device only (the assembly's frame is known: 288 bytes; 384 are cleared); a no-op elsewhere.
void keccak_stack_wipe(void);

// A lane (8 input or output bytes) as its two little-endian words, in and out of a state in
// this platform's representation. s may be a state or any array of whole lanes.
#if defined(__thumb2__)
#define KECCAK_INTERLEAVED 1

// Even bits of x to the low half, odd bits to the high half.
static inline uint32_t keccak_unzip32(uint32_t x) {
    uint32_t t;
    t = (x ^ (x >> 1)) & 0x22222222u, x ^= t ^ (t << 1);
    t = (x ^ (x >> 2)) & 0x0C0C0C0Cu, x ^= t ^ (t << 2);
    t = (x ^ (x >> 4)) & 0x00F000F0u, x ^= t ^ (t << 4);
    t = (x ^ (x >> 8)) & 0x0000FF00u, x ^= t ^ (t << 8);
    return x;
}

static inline uint32_t keccak_zip32(uint32_t x) {
    uint32_t t;
    t = (x ^ (x >> 8)) & 0x0000FF00u, x ^= t ^ (t << 8);
    t = (x ^ (x >> 4)) & 0x00F000F0u, x ^= t ^ (t << 4);
    t = (x ^ (x >> 2)) & 0x0C0C0C0Cu, x ^= t ^ (t << 2);
    t = (x ^ (x >> 1)) & 0x22222222u, x ^= t ^ (t << 1);
    return x;
}

// The low word of a lane (its bytes 0..3), the high word untouched.
static inline void keccak_lane_set_lo(uint32_t *s, uint32_t lane, uint32_t lo) {
    uint32_t u = keccak_unzip32(lo);
    s[2 * lane] = (s[2 * lane] & 0xFFFF0000u) | (u & 0xFFFFu);
    s[2 * lane + 1] = (s[2 * lane + 1] & 0xFFFF0000u) | (u >> 16);
}

static inline void keccak_lane_set_hi(uint32_t *s, uint32_t lane, uint32_t hi) {
    uint32_t u = keccak_unzip32(hi);
    s[2 * lane] = (s[2 * lane] & 0xFFFFu) | (u << 16);
    s[2 * lane + 1] = (s[2 * lane + 1] & 0xFFFFu) | (u & 0xFFFF0000u);
}

static inline void keccak_lane_set(uint32_t *s, uint32_t lane, uint32_t lo, uint32_t hi) {
    uint32_t a = keccak_unzip32(lo), b = keccak_unzip32(hi);
    s[2 * lane] = (a & 0xFFFFu) | (b << 16);
    s[2 * lane + 1] = (a >> 16) | (b & 0xFFFF0000u);
}

static inline uint32_t keccak_lane_get_lo(const uint32_t *s, uint32_t lane) {
    return keccak_zip32((s[2 * lane] & 0xFFFFu) | (s[2 * lane + 1] << 16));
}

static inline uint32_t keccak_lane_get_hi(const uint32_t *s, uint32_t lane) {
    return keccak_zip32((s[2 * lane] >> 16) | (s[2 * lane + 1] & 0xFFFF0000u));
}

// Byte i of the lanes at s, without converting its neighbours.
static inline uint32_t keccak_get_byte(const uint32_t *s, uint32_t i) {
    uint32_t e = (s[2 * (i / 8)] >> (4 * (i % 8))) & 15u;
    uint32_t o = (s[2 * (i / 8) + 1] >> (4 * (i % 8))) & 15u;
    uint32_t x = e | (o << 8);  // each nibble's bits spread to every other bit
    x = (x | (x << 2)) & 0x3333u;
    x = (x | (x << 1)) & 0x5555u;
    return (x & 0xFFu) | (x >> 7);
}

// The words holding a lane's even bits and its odd bits (in a word's own bit order, not the lane's).
#define KECCAK_LANE_EVEN(s, lane) ((s)[2 * (lane)])
#define KECCAK_LANE_ODD(s, lane)  ((s)[2 * (lane) + 1])

#else
#define KECCAK_INTERLEAVED 0

static inline void keccak_lane_set_lo(uint32_t *s, uint32_t lane, uint32_t lo) {
    s[2 * lane] = lo;
}

static inline void keccak_lane_set_hi(uint32_t *s, uint32_t lane, uint32_t hi) {
    s[2 * lane + 1] = hi;
}

static inline void keccak_lane_set(uint32_t *s, uint32_t lane, uint32_t lo, uint32_t hi) {
    s[2 * lane] = lo;
    s[2 * lane + 1] = hi;
}

static inline uint32_t keccak_lane_get_lo(const uint32_t *s, uint32_t lane) {
    return s[2 * lane];
}

static inline uint32_t keccak_lane_get_hi(const uint32_t *s, uint32_t lane) {
    return s[2 * lane + 1];
}

static inline uint32_t keccak_get_byte(const uint32_t *s, uint32_t i) {
    return (s[i / 4] >> (8 * (i % 4))) & 0xFFu;
}

#endif
