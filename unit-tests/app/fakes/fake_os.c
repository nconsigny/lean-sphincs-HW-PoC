// Fakes of the OS calls of the app's platform code (fake_os.h). The Keccak-256 is the engine's sponge
// (ledger-app/src/crypto/lsf.c: lsf_sponge_init, lsf_sponge_absorb, lsf_sponge_final with the Keccak padding byte
// 0x01), as doc/DESIGN.md 12.2 says; the fakes are checked by the known answers themselves, which the host computes
// with ref.py (unit-tests/app/seed_kat.py), not with the engine.

#include <string.h>  // memcpy, memset

#include "fake_os.h"
#include "lcx_rng.h"
#include "lcx_sha3.h"
#include "os_seed.h"

#include "lsf.h"

fake_derive_t g_fake_derive;
fake_keccak_t g_fake_keccak;
fake_rng_t    g_fake_rng;
fake_wipe_t   g_fake_wipes[FAKE_WIPES_MAX];
uint32_t      g_fake_wipe_n;

void fake_reset(void) {
    memset(&g_fake_derive, 0, sizeof(g_fake_derive));
    memset(&g_fake_keccak, 0, sizeof(g_fake_keccak));
    memset(&g_fake_rng, 0, sizeof(g_fake_rng));
    memset(g_fake_wipes, 0, sizeof(g_fake_wipes));
    g_fake_wipe_n = 0;
    for (uint32_t i = 0; i < 64u; i++) {
        g_fake_derive.out64[i] = (uint8_t) i;
    }
    for (uint32_t i = 0; i < 32u; i++) {
        g_fake_rng.fill[i] = (uint8_t) (i + 1u);
    }
}

bool fake_wiped(const void *ptr, size_t len, uint32_t after_call) {
    for (uint32_t i = 0; i < g_fake_wipe_n; i++) {
        if (g_fake_wipes[i].ptr == ptr && g_fake_wipes[i].len == len && g_fake_wipes[i].after_derive >= after_call) {
            return true;
        }
    }
    return false;
}

// Replaces the C library's: the executable's definition is the one the app code links to.
void explicit_bzero(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    if (g_fake_wipe_n < FAKE_WIPES_MAX) {
        g_fake_wipes[g_fake_wipe_n].ptr = ptr;
        g_fake_wipes[g_fake_wipe_n].len = len;
        g_fake_wipes[g_fake_wipe_n].after_derive = g_fake_derive.calls;
        g_fake_wipe_n++;
    }
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

cx_err_t os_derive_bip32_with_seed_no_throw(unsigned int derivation_mode, cx_curve_t curve, const unsigned int *path,
                                            unsigned int path_len, unsigned char raw_privkey[static 64],
                                            unsigned char *chain_code, unsigned char *seed, unsigned int seed_len) {
    g_fake_derive.calls++;
    g_fake_derive.mode = derivation_mode;
    g_fake_derive.curve = curve;
    // The OS's firewall checks the path as path_len words, 4 x path_len bytes (SDK include/os_seed.h:29-36, the
    // syscall's PLENGTH): the fake reads exactly that much, so that ASan reports a buffer that is shorter, and at
    // least the 16 words of the design's buffer.
    memset(g_fake_derive.path_words, 0, sizeof(g_fake_derive.path_words));
    if (path_len <= FAKE_PATH_WORDS) {
        memcpy(g_fake_derive.path_words, path, 4u * (path_len > 16u ? path_len : 16u));
    }
    g_fake_derive.path_len = path_len;
    g_fake_derive.path_align = (uintptr_t) path % 4u;
    g_fake_derive.out_ptr = raw_privkey;
    g_fake_derive.chain_code = chain_code;
    g_fake_derive.seed = seed;
    g_fake_derive.seed_len = seed_len;
    if ((g_fake_derive.result == CX_OK || g_fake_derive.write_on_error) && !g_fake_derive.write_nothing) {
        memcpy(raw_privkey, g_fake_derive.out64, 64);
    }
    return g_fake_derive.result;
}

cx_err_t cx_keccak_256_hash(const uint8_t *in, size_t in_len, uint8_t digest[static CX_KECCAK_256_SIZE]) {
    lsf_sponge_t c;
    g_fake_keccak.calls++;
    g_fake_keccak.in_ptr = in;
    g_fake_keccak.in_len = in_len;
    memcpy(g_fake_keccak.in, in, in_len < sizeof(g_fake_keccak.in) ? in_len : sizeof(g_fake_keccak.in));
    if (g_fake_keccak.result != CX_OK) {
        memset(digest, 0xEE, CX_KECCAK_256_SIZE);
        return g_fake_keccak.result;
    }
    lsf_sponge_init(&c);
    lsf_sponge_absorb(&c, in, (uint32_t) in_len);
    lsf_sponge_final(&c, 0x01, digest, CX_KECCAK_256_SIZE);
    return CX_OK;
}

void cx_rng_no_throw(uint8_t *buffer, size_t len) {
    g_fake_rng.calls++;
    g_fake_rng.len = len;
    for (size_t i = 0; i < len; i++) {
        buffer[i] = g_fake_rng.fill[i % sizeof(g_fake_rng.fill)];
    }
}
