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

// ---- The ECDSA secp256k1 key of a hybrid account (doc/HYBRID.md) ----
//
// The same hardened derivation as the leanSPHINCS seed, at the same path, under a master key string of its own:
// the 32 bytes are the private scalar d. No node of the leanSPHINCS tree gets a public key. The three
// derivations (this string, the leanSPHINCS string, the OS's default) must differ pairwise: a firmware that
// ignores the string is refused. d must be in 1 .. n - 1 (no retry).
#include "cx.h"

// (Arrays of the strings' bytes, without a terminator.)
static const uint8_t K1_STRING[19] = {'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S', ' ', 'k', '1', ' ', 's', 'e', 'e', 'd'};
static const uint8_t PQ_STRING[16] = {'l', 'e', 'a', 'n', 'S', 'P', 'H', 'I', 'N', 'C', 'S', ' ', 's', 'e', 'e', 'd'};
static const uint8_t K1_ORDER[32]  = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                      0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
                                      0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
static const uint8_t K1_HALF[32]   = {0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4,
                                      0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0};

// 1 if a > b, as 32-byte big-endian numbers, in time that does not depend on the values.
static uint32_t gt_be(const uint8_t a[32], const uint8_t b[32])
{
    uint32_t gt = 0, eq = 1;
    for (unsigned i = 0; i < 32; i++) {
        uint32_t x = a[i], y = b[i];
        gt |= eq & ((y - x) >> 31);
        eq &= ((x ^ y) - 1u) >> 31;
    }
    return gt;
}

static uint32_t differ(const uint8_t a[32], const uint8_t b[32])
{
    uint32_t d = 0;
    for (unsigned i = 0; i < 32; i++) {
        d |= (uint32_t) (a[i] ^ b[i]);
    }
    return d != 0;
}

// The private key at `path`, or an error. Every intermediate value is wiped.
static uint32_t k1_key(const uint32_t path[LSF_PATH_WORDS], cx_ecfp_private_key_t *priv)
{
    uint8_t  d[32] = {0}, pq[32] = {0}, os[32] = {0}, zero[32] = {0};
    uint32_t rc = lsf_os_slip10(path, LSF_PATH_WORDS, K1_STRING, sizeof(K1_STRING), d);
    if (rc == 0) {
        rc = lsf_os_slip10(path, LSF_PATH_WORDS, PQ_STRING, sizeof(PQ_STRING), pq);
    }
    if (rc == 0) {
        rc = lsf_os_slip10(path, LSF_PATH_WORDS, NULL, 0, os);
    }
    if (rc == 0
        && !(differ(d, pq) && differ(d, os) && differ(pq, os) && differ(d, zero) && gt_be(K1_ORDER, d))) {
        rc = 0xFFFFFFFEu;
    }
    if (rc == 0) {
        rc = (uint32_t) cx_ecfp_init_private_key_no_throw(CX_CURVE_SECP256K1, d, 32, priv);
    }
    explicit_bzero(d, sizeof(d));
    explicit_bzero(pq, sizeof(pq));
    explicit_bzero(os, sizeof(os));
    return rc;
}

// The owner address of the key: the last 20 bytes of Keccak-256(X || Y).
uint32_t lsf_k1_address(const uint32_t path[LSF_PATH_WORDS], uint8_t out[20])
{
    cx_ecfp_private_key_t priv;
    cx_ecfp_public_key_t  pub;
    cx_sha3_t             h;
    uint8_t               digest[32];
    uint32_t              rc;

    explicit_bzero(out, 20);
    rc = k1_key(path, &priv);
    if (rc == 0) {
        rc = (uint32_t) cx_ecfp_generate_pair_no_throw(CX_CURVE_SECP256K1, &pub, &priv, 1);
    }
    explicit_bzero(&priv, sizeof(priv));
    if (rc == 0 && (pub.W_len != 65 || pub.W[0] != 0x04)) {
        rc = 0xFFFFFFFCu;
    }
    if (rc == 0) {
        rc = (uint32_t) cx_keccak_init_no_throw(&h, 256);
    }
    if (rc == 0) {
        rc = (uint32_t) cx_hash_no_throw((cx_hash_t *) &h, CX_LAST, pub.W + 1, 64, digest, sizeof(digest));
    }
    if (rc == 0) {
        memcpy(out, digest + 12, 20);
    }
    return rc;
}

// The signature of the 32-byte `hash`: r || s || v, with s in the lower half and v 27 or 28. Deterministic
// (RFC 6979). Nothing is written to `out` on an error.
uint32_t lsf_k1_sign(const uint32_t path[LSF_PATH_WORDS], const uint8_t hash[32], uint8_t out[65])
{
    cx_ecfp_private_key_t priv;
    uint8_t               der[80], rs[64] = {0};
    size_t                der_len = sizeof(der);
    uint32_t              info = 0, rc, parity;

    explicit_bzero(out, 65);
    rc = k1_key(path, &priv);
    if (rc == 0) {
        rc = (uint32_t) cx_ecdsa_sign_no_throw(&priv, CX_RND_RFC6979 | CX_LAST, CX_SHA256, hash, 32, der, &der_len, &info);
    }
    explicit_bzero(&priv, sizeof(priv));
    if (rc != 0) {
        return rc;
    }
    // DER: 30 len 02 len r 02 len s, each integer of 1 to 33 bytes (a leading zero when its top bit is set).
    {
        size_t at = 2;
        if (der_len < 8 || der[0] != 0x30 || (size_t) der[1] + 2u != der_len) {
            return 0xFFFFFFFBu;
        }
        for (unsigned k = 0; k < 2; k++) {
            size_t n;
            if (at + 2 > der_len || der[at] != 0x02) {
                return 0xFFFFFFFBu;
            }
            n = der[at + 1];
            at += 2;
            if (n == 0 || n > 33 || at + n > der_len || (n == 33 && der[at] != 0)) {
                return 0xFFFFFFFBu;
            }
            if (n == 33) {
                at++;
                n--;
            }
            memcpy(rs + 32u * k + (32u - n), der + at, n);
            at += n;
        }
        if (at != der_len) {
            return 0xFFFFFFFBu;
        }
    }
    // An x-coordinate above the order would need v 29 or 30: refused (about 2^-128).
    if ((info & CX_ECCINFO_xGTn) != 0) {
        return 0xFFFFFFFAu;
    }
    parity = (info & CX_ECCINFO_PARITY_ODD) != 0 ? 1u : 0u;
    // s in the lower half: n - s is the same signature with the other parity.
    if (gt_be(rs + 32, K1_HALF)) {
        uint32_t borrow = 0;
        for (int i = 31; i >= 0; i--) {
            uint32_t v = (uint32_t) K1_ORDER[i] - (uint32_t) rs[32 + i] - borrow;
            rs[32 + i] = (uint8_t) v;
            borrow = (v >> 8) & 1u;
        }
        parity ^= 1u;
    }
    memcpy(out, rs, 64);
    out[64] = (uint8_t) (27u + parity);
    return 0;
}

// ---- The progress bar of a review (src/platform.rs, progress_bar) ----
// The two bottom rows of a 128 x 64 screen: `lit` pixels lit from the left, the rest dark. Drawn straight to the
// screen, outside the pages NBGL draws. Called on the devices with that screen only.
// The two screen calls and their area, declared here as lib_nbgl/include/nbgl_types.h and nbgl_front.h of the
// pinned SDK define them (a packed area; enumerations of one byte under -fshort-enums; BLACK 0, WHITE 3, one bit
// a pixel 0; FULL_COLOR_PARTIAL_REFRESH 1, POST_REFRESH_FORCE_POWER_ON 1): those headers need the SDK's
// application configuration, which the shim is not built with.
typedef struct __attribute__((packed)) {
    int16_t  x0, y0;
    uint16_t width, height;
    uint8_t  backgroundColor;
    uint8_t  bpp;
} lsf_area_t;
_Static_assert(sizeof(lsf_area_t) == 10, "nbgl_area_t");
void nbgl_frontDrawRect(const lsf_area_t *area);
void nbgl_frontRefreshArea(const lsf_area_t *area, uint8_t mode, uint8_t post_refresh);

void lsf_bar(uint32_t lit)
{
    lsf_area_t area = {.x0 = 0, .y0 = 62, .width = 128, .height = 2, .backgroundColor = 0, .bpp = 0};
    if (lit > 128u) {
        lit = 128u;
    }
    nbgl_frontDrawRect(&area);
    if (lit != 0) {
        area.width           = (uint16_t) lit;
        area.backgroundColor = 3;
        nbgl_frontDrawRect(&area);
    }
    area.width = 128;
    nbgl_frontRefreshArea(&area, 1, 1);
}
