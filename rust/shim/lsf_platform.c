// Platform support for the Rust signer. No APDU interface.
//   G_dev            the engine's state, a C global (the engine's own type and size)
//   lsf_guard_seed   fills the stack protector's guard word from the OS's generator: the Rust SDK's start code
//                    never runs the C SDK's own initialiser, so the word would stay 0
//   lsf_os_slip10    the OS's SLIP-10 "ed25519 mode" derivation through the SDK's no-throw wrapper; the path and
//                    the master key string are copied to RAM first
//   lsf_wipe_all     the engine's RAM, then every byte of the stack below the caller
//   lsf_guard_run    runs the Rust loop inside a try context of ours: an OS exception thrown anywhere below it
//                    lands here, everything is wiped, then the app exits
#include <stdint.h>
#include <string.h>

#include "exceptions.h"
#include "os_seed.h"
#include "os_task.h"
#include "lcx_rng.h"

#include "ffi.h"

#define LSF_PATH_MAX 5u
#define LSF_KEY_MAX  32u

lsf_dev_t G_dev;

extern uint32_t __stack_chk_guard;
extern uint8_t  _stack;  // the lowest byte of the stack (the link script's symbol)

// No canary of its own: it changes the word every other frame is checked against.
__attribute__((no_stack_protector)) void lsf_guard_seed(void)
{
    uint32_t w = 0;
    cx_rng_no_throw((uint8_t *) &w, sizeof(w));  // returns nothing at API level 26
    __stack_chk_guard = w;
}

uint32_t lsf_os_slip10(const uint32_t *path, uint32_t n, const uint8_t *key, uint32_t key_len, uint8_t out[32])
{
    uint8_t      raw[64];
    unsigned int p[LSF_PATH_MAX];
    uint8_t      k[LSF_KEY_MAX];
    cx_err_t     e;

    explicit_bzero(out, 32);
    if (n > LSF_PATH_MAX || key_len > LSF_KEY_MAX) {
        return 0xFFFFFFFDu;
    }
    explicit_bzero(raw, sizeof(raw));
    explicit_bzero(p, sizeof(p));
    explicit_bzero(k, sizeof(k));
    for (uint32_t i = 0; i < n; i++) {
        p[i] = path[i];
    }
    if (key != NULL) {
        memcpy(k, key, key_len);
    }
    e = os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, CX_CURVE_Ed25519, p, n, raw, NULL,
                                           key != NULL ? k : NULL, key != NULL ? key_len : 0);
    if (e == CX_OK) {
        memcpy(out, raw, 32);
    }
    explicit_bzero(raw, sizeof(raw));
    explicit_bzero(k, sizeof(k));
    explicit_bzero(p, sizeof(p));
    return (uint32_t) e;
}

// The engine's RAM, then the stack from its lowest byte up to this function's own frame. No canary: its frame is
// the boundary of what it zeroes.
__attribute__((noinline, no_stack_protector)) void lsf_wipe_all(void)
{
    volatile uint8_t *p   = (volatile uint8_t *) &_stack;
    volatile uint8_t *end = (volatile uint8_t *) __builtin_frame_address(0) - 64;

    lsf_dev_wipe(&G_dev);
    while (p < end) {
        *p++ = 0;
    }
}

void lsf_guard_run(void (*body)(void))
{
    BEGIN_TRY
    {
        TRY
        {
            body();
        }
        CATCH_ALL
        {
        }
        FINALLY {}
    }
    END_TRY;
    lsf_wipe_all();
    os_sched_exit(0x51);
}

// A firmware that ignores the app-specific master string would derive a different wallet.
// Reject it before any key operation. Keep both results local and compare every byte.
uint32_t lsf_os_distinct(const uint32_t path[LSF_PATH_WORDS], const uint8_t key[16]) {
    uint8_t a[32] = {0}, b[32] = {0};
    uint32_t rc = lsf_os_slip10(path, LSF_PATH_WORDS, key, 16, a);
    if (rc == 0) rc = lsf_os_slip10(path, LSF_PATH_WORDS, NULL, 0, b);
    volatile uint32_t different = 0, any_a = 0, any_b = 0;
    for (unsigned i = 0; i < sizeof(a); ++i) {
        different |= a[i] ^ b[i];
        any_a |= a[i];
        any_b |= b[i];
    }
    explicit_bzero(a, sizeof(a));
    explicit_bzero(b, sizeof(b));
    return (different && any_a && any_b) ? rc : UINT32_MAX;
}
