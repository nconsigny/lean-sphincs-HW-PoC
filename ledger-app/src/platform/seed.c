// The seed (doc/DESIGN.md 8.3): stage 1, from the device's recovery phrase to the scheme's 32-byte SK.seed, and the
// stored seed of the TEST and flash-seed builds. See seed.h. Also the key state of 8.4 (key_state_refresh, globals.h),
// which needs the seed.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <string.h>   // memcpy, explicit_bzero

#include "os_seed.h"   // os_derive_bip32_with_seed_no_throw, HDW_SLIP21
#include "lcx_sha3.h"  // cx_keccak_256_hash
#include "lcx_rng.h"   // cx_rng_no_throw

#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"

#include "globals.h"  // G_dev, G_key_state, key_state_refresh
#include "seed.h"

// The layout of seed_kdf's input is fixed (8.3), and so are the values of the parameter set it binds: those of the
// assertion of the header's version in lsf_dev.c. A build with other parameters stops here until its author has
// looked at this derivation; the parameter bytes themselves are taken from the macros below, so that a changed
// parameter changes the seed (and the key) without anyone remembering to.
LSF_STATIC_ASSERT(sizeof(SEED_KDF_TAG) - 1u == 16u && LSF_FRAME_BYTES == 42u
                      && SEED_KDF_PREFIX == 16u + 4u + LSF_FRAME_BYTES + 16u + 4u
                      && SEED_KDF_BYTES == SEED_KDF_PREFIX + SEED_SLIP21_KEY && SEED_KDF_BYTES == 114u
                      && SEED_KDF_BYTES < LSF_RATE && LSF_SEED_BYTES == 32u,
                  seed_kdf_input_is_114_bytes_one_block);
LSF_STATIC_ASSERT(LSF_SCHEME_ID == 0x898685D6u && LSF_N == 18u && LSF_HTOP == 18u && LSF_H1 == 5u && LSF_H0 == 5u
                      && LSF_K == 16u && LSF_A == 10u && LSF_V == 36u && LSF_CHAIN == 16u && LSF_T == 340u
                      && LSF_KEPT_B == 10u && LSF_MSG_BYTES == 36u && LSF_SEED_BYTES == 32u && LSF_PRF_BYTES == 32u,
                  seed_kdf_is_this_scheme_revision_and_parameter_set);
LSF_STATIC_ASSERT(SEED_PATH_LEN == sizeof(SEED_LABEL) && SEED_PATH_LEN <= SEED_PATH_WORDS && SEED_PATH_WORDS >= 16u
                      && (SEED_PATH_LEN == 12u || SEED_PATH_LEN == 17u),
                  the_slip21_path_and_the_words_the_os_reads_fit_the_buffer);

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

bool seed_kdf(const uint8_t k[SEED_SLIP21_KEY], uint32_t index, uint8_t out[LSF_SEED_BYTES]) {
    // The 16 parameter bytes, from the build's macros (lsf.h): the first 11 are those INFO reports.
    static const uint8_t params[16] = {
        LSF_N,      LSF_HTOP,     LSF_H1,     LSF_H0,        LSF_K,          LSF_A,         LSF_V, LSF_CHAIN,
        LSF_T >> 8, LSF_T & 0xFF, LSF_KEPT_B, LSF_MSG_BYTES, LSF_SEED_BYTES, LSF_PRF_BYTES, 0,     0};
    uint8_t  in[SEED_KDF_BYTES];
    uint8_t *p = in;
    cx_err_t err;

    memcpy(p, SEED_KDF_TAG, 16);
    p += 16;
    put_be32(p, LSF_SCHEME_ID);
    p += 4;
    memcpy(p, lsf_frame(), LSF_FRAME_BYTES);
    p += LSF_FRAME_BYTES;
    memcpy(p, params, sizeof(params));
    p += sizeof(params);
    put_be32(p, index);
    p += 4;
    memcpy(p, k, SEED_SLIP21_KEY);
    err = cx_keccak_256_hash(in, sizeof(in), out);
    explicit_bzero(in, sizeof(in));
    if (err != CX_OK) {
        explicit_bzero(out, LSF_SEED_BYTES);
        return false;
    }
    return true;
}

#if !LSF_SEED_STORED || LSF_TEST_MODE
// Mechanism A of 8.3: the SLIP-21 node of the build's label. The path is 0x00 || label in a zeroed, word-aligned
// unsigned int path[SEED_PATH_WORDS] (16 words, 17 for the TEST label: the OS reads it as path_len words),
// path_len = 1 + strlen(label) bytes. On success out64[0..32) is
// the SLIP-21 key k = node[32..64). out64 is the caller's to wipe (the wrapper zeroes it on a failure).
static cx_err_t slip21_derive(uint8_t out64[SEED_SLIP21_NODE]) {
    unsigned int path[SEED_PATH_WORDS];
    cx_err_t     err;
    explicit_bzero(path, sizeof(path));
    memcpy((uint8_t *) path + 1, SEED_LABEL, sizeof(SEED_LABEL) - 1u);
    err = os_derive_bip32_with_seed_no_throw(HDW_SLIP21, CX_CURVE_SECP256K1, path, SEED_PATH_LEN, out64, NULL, NULL, 0);
    explicit_bzero(path, sizeof(path));
    return err;
}
#endif

bool seed_get(uint8_t out[LSF_SEED_BYTES]) {
#if LSF_SEED_STORED
    // TEST and flash-seed builds: the seed kept in the header (lsf_dev_stored_seed zeroes out when it has none).
    return lsf_dev_stored_seed(&G_dev, out);
#else
    uint8_t out64[SEED_SLIP21_NODE];
    uint8_t any = 0;
    bool    ok;
    explicit_bzero(out64, sizeof(out64));
    ok = slip21_derive(out64) == CX_OK;
    // A key k of 32 zero bytes is refused: it is what the buffer holds when the call returned success without
    // writing it (a call that was skipped, an OS that answers so), and the seed made of it would be the hash of
    // 114 bytes that anyone knows.
    for (uint32_t i = 0; i < SEED_SLIP21_KEY; i++) {
        any |= out64[i];
    }
    ok = ok && any != 0 && seed_kdf(out64, 0, out);
    explicit_bzero(out64, sizeof(out64));
    if (!ok) {
        explicit_bzero(out, LSF_SEED_BYTES);
    }
    return ok;
#endif
}

bool seed_new(uint8_t out[LSF_SEED_BYTES]) {
#if LSF_TEST_MODE
    // A TEST build never makes a key from a device secret: the host gives the seed (4.5).
    explicit_bzero(out, LSF_SEED_BYTES);
    return false;
#elif LSF_SEED_STORED
    // The flash-seed build: the device's generator. cx_rng_no_throw returns nothing (SDK lib_cxng/include/lcx_rng.h):
    // 32 zero bytes are taken for a generator that did not run.
    uint8_t any = 0;
    cx_rng_no_throw(out, LSF_SEED_BYTES);
    for (uint32_t i = 0; i < LSF_SEED_BYTES; i++) {
        any |= out[i];
    }
    if (any == 0) {
        explicit_bzero(out, LSF_SEED_BYTES);
        return false;
    }
    return true;
#else
    // The SLIP-21 build: a new key is the key of the recovery phrase.
    return seed_get(out);
#endif
}

#if LSF_TEST_MODE
uint32_t seed_probe(void) {
    uint8_t  out64[SEED_SLIP21_NODE];
    cx_err_t err;
    explicit_bzero(out64, sizeof(out64));
    err = slip21_derive(out64);
    explicit_bzero(out64, sizeof(out64));
    return (uint32_t) err;
}
#endif

// The key state of 8.4 (at start, and after anything that changes the key): first what lsf_dev_init loaded; then,
// if the store holds a header, whether this seed derives its P: seed_get() and lsf_dev_seed_check(), the seed wiped
// at once. A stored key of another seed is state 3 whatever the condition of its counter (lsf_dev_init keeps P also
// for a key it refuses for its counter or its subtree). The TEST and flash-seed builds take the seed kept in the
// header, which the engine gives only for a key that is ready or being made: for a damaged key or one without a
// counter record the state from the store stands (their seed cannot be another).
void key_state_refresh(void) {
    key_state_e s;
    bool        has_header = true;
    uint8_t     seed[LSF_SEED_BYTES];

    if (G_dev.load_error == LSF_LOAD_RING) {
        s = KEY_NO_COUNTER;
    } else if (G_dev.load_error == LSF_LOAD_RING_SIGNED) {
        s = KEY_COUNTER_LOST;
    } else if (G_dev.load_error == LSF_LOAD_TREE) {
        s = KEY_DAMAGED;
    } else if (G_dev.load_error == LSF_LOAD_MODE) {
        // A header of another build mode (4.1): no P of this build to compare.
        s = KEY_DAMAGED;
        has_header = false;
    } else if (G_dev.key_status == LSF_KEY_READY) {
        s = KEY_READY;
    } else if (G_dev.key_status == LSF_KEY_KEYGEN) {
        s = KEY_INTERRUPTED;
    } else {
        s = KEY_NONE;
        has_header = false;
    }
#if LSF_SEED_STORED
    if (s != KEY_READY && s != KEY_INTERRUPTED) {
        has_header = false;
    }
#endif
    if (has_header) {
        if (!seed_get(seed)) {
            s = KEY_NO_SEED;
        } else {
            // The state from the store stands only when the check says that this seed derives the stored P. Its
            // one other answer for a stored key is "another seed". Anything else (an answer it cannot give here,
            // a disturbed one) establishes nothing about whose key this is: the state is "the seed cannot be
            // obtained", which shows no key, signs nothing, and is looked at again at the next command.
            int r = lsf_dev_seed_check(&G_dev, seed);
            if (r == LSF_ERR_SEED) {
                s = KEY_OTHER_SEED;
            } else if (r != LSF_OK) {
                s = KEY_NO_SEED;
            }
        }
        explicit_bzero(seed, sizeof(seed));
    }
    G_key_state = s;
}

// The key state for a command. "The seed cannot be obtained" is looked at again first: a command reaches the app only
// while the device is unlocked, and a derivation that was refused (the device locked at that moment, an error of the
// OS) may succeed now. The build that derives its seed from the recovery phrase looks again at every command: the
// seed the OS derives from can change while the app runs (a passphrase attached to a PIN, entered at an unlock), and
// the stored key must not be shown, counted or offered as this seed's on the word of a comparison made before. The
// builds that keep the seed in the header have nothing that can change under them.
key_state_e key_state_get(void) {
#if LSF_SEED_STORED
    if (G_key_state == KEY_NO_SEED) {
        key_state_refresh();
    }
#else
    key_state_refresh();
#endif
    return G_key_state;
}
