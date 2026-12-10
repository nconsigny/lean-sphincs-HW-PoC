#pragma once

// Fakes of the OS calls the app's platform code makes (doc/DESIGN.md 12.2, unit-tests/app/fakes/): the SLIP-21
// derivation, the OS's Keccak-256, the random generator; and explicit_bzero, which records what is wiped. Each
// fake records its arguments and does what the test asks for.

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "cx_fake.h"

// The SLIP-21 derivation (os_derive_bip32_with_seed_no_throw).
#define FAKE_PATH_WORDS 32u
typedef struct {
    // set by the test
    cx_err_t result;     // what the call returns
    uint8_t  out64[64];  // what it writes into its output buffer (also when it fails: a fake that misbehaves)
    bool     write_on_error;
    bool     write_nothing;  // the call returns its result and leaves the buffer as the caller gave it
    // recorded by the fake
    uint32_t       calls;
    unsigned int   mode;
    cx_curve_t     curve;
    unsigned int   path_words[FAKE_PATH_WORDS];  // the words the OS reads: max(16, path_len), as at the call
    unsigned int   path_len;
    uintptr_t      path_align;  // the path's address modulo 4
    const uint8_t *out_ptr;     // the output buffer
    const void    *chain_code;
    const void    *seed;
    unsigned int   seed_len;
} fake_derive_t;
extern fake_derive_t g_fake_derive;

// The OS's Keccak-256 (cx_keccak_256_hash): the engine's sponge, Keccak padding 0x01.
typedef struct {
    cx_err_t       result;  // CX_OK: the digest; otherwise this is returned after 0xEE bytes are written
    uint32_t       calls;
    uint8_t        in[256];  // the last input (up to 256 bytes)
    size_t         in_len;
    const uint8_t *in_ptr;
} fake_keccak_t;
extern fake_keccak_t g_fake_keccak;

// The random generator (cx_rng_no_throw): writes `fill` (a repeating byte pattern of fill_len bytes, or zeros).
typedef struct {
    uint8_t  fill[32];
    uint32_t calls;
    size_t   len;
} fake_rng_t;
extern fake_rng_t g_fake_rng;

// explicit_bzero: the wipes made since fake_reset(), in order.
#define FAKE_WIPES_MAX 64u
typedef struct {
    const void *ptr;
    size_t      len;
    uint32_t    after_derive;  // g_fake_derive.calls at the time of the wipe
} fake_wipe_t;
extern fake_wipe_t g_fake_wipes[FAKE_WIPES_MAX];
extern uint32_t    g_fake_wipe_n;

/** Clears every record and sets every fake to succeed (derivation: out64 = 0x00..0x3F; rng: 0x01..0x20). */
void fake_reset(void);

/** true if a wipe of exactly [ptr, ptr + len) was made after the derivation call number `after_call`. */
bool fake_wiped(const void *ptr, size_t len, uint32_t after_call);
