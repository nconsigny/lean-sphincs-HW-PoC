#pragma once

// The seed (doc/DESIGN.md 8.3): the scheme's 32-byte SK.seed, behind one function. Two stages:
//
//   1. this app's: the recovery phrase to SK.seed. The OS derives the SLIP-21 node of the build's label from the
//      device's BIP39 seed (mechanism A of 8.3); its key k = node[32..64) is the first 32 bytes of the call's
//      64-byte output buffer out64; SK.seed = seed_kdf(k, key index 0), one Keccak-256 that binds the scheme
//      revision and the parameter set.
//   2. lean-sphincs commit 898685d's, unchanged: SK.seed to P, SK.prf, every secret, the key and the signatures
//      (src/crypto).
//
// The builds: LSF_SEED_SOURCE=slip21 (the default build, LSF_SEED_STORED=0, label "LEANSPHINCS") derives SK.seed at
// every operation and never stores it; LSF_SEED_SOURCE=flash (LSF_SEED_STORED=1) draws a new key's seed from the
// device's generator and keeps it in the header, as app 0.7.0 did; the TEST builds take the host's seed (CLA 0xE1)
// and keep it in the header. The TEST, FAULT and flash-seed builds declare the label "LEANSPHINCS-TEST" (3.4): the
// TEST builds use it only for the probe of 4.5 (seed_probe), the flash-seed build not at all.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "crypto/lsf.h"  // LSF_SEED_BYTES

#ifndef LSF_SEED_STORED
#error "LSF_SEED_STORED is set by the Makefile (0: the SLIP-21 build, 1: TEST and flash-seed builds)"
#endif

// The SLIP-21 label of this build. It must equal PATH_SLIP21_APP_LOAD_PARAMS of the Makefile, which follows the same
// rule: the OS refuses a label that is not in the load parameters.
#if LSF_SEED_STORED
#define SEED_LABEL "LEANSPHINCS-TEST"
#else
#define SEED_LABEL "LEANSPHINCS"
#endif
// The path_len of the SLIP-21 call: the label and the zero byte before it, in bytes (SDK include/os_seed.h:29-36):
// 12 for "LEANSPHINCS", 17 for "LEANSPHINCS-TEST".
#define SEED_PATH_LEN (1u + sizeof(SEED_LABEL) - 1u)
// The path buffer, zeroed and word-aligned: unsigned int path[16] (8.3), and at least path_len words. The OS's
// firewall checks 4 x path_len bytes of it (SDK include/os_seed.h:29-36, the PLENGTH of the syscall): 48 for the
// default build's label, inside the 64 bytes of path[16]; 68 for "LEANSPHINCS-TEST", hence 17 words there.
#define SEED_PATH_WORDS  (SEED_PATH_LEN > 16u ? SEED_PATH_LEN : 16u)
#define SEED_KDF_TAG     "LSF-SEED-KDF-001"
#define SEED_KDF_BYTES   114u  // tag 16, scheme word 4, frame 42, parameters 16, key index 4, k 32
#define SEED_KDF_PREFIX  82u   // the part fixed in this round (key index 0), before k
#define SEED_SLIP21_KEY  32u   // k
#define SEED_SLIP21_NODE 64u   // out64

/**
 * The 32-byte SK.seed for an operation on the stored key (8.3).
 *   slip21: os_derive_bip32_with_seed_no_throw(HDW_SLIP21, CX_CURVE_SECP256K1, path, 1 + strlen(label), out64,
 *           NULL, NULL, 0), result checked; path = unsigned int path[16], zeroed, holding 0x00 || label;
 *           out64[0..32) = the SLIP-21 key k = node[32..64), refused if its 32 bytes are all zero (a call that
 *           returned success without writing); out = seed_kdf(k, index 0); out64 wiped.
 *   flash, TEST builds: lsf_dev_stored_seed(&G_dev, out).
 *
 * @param[out] out  SK.seed; zeroed when false is returned.
 *
 * @return true if the seed was obtained.
 */
bool seed_get(uint8_t out[LSF_SEED_BYTES]);

/**
 * The seed of a NEW key. slip21: as seed_get. flash: cx_rng_no_throw(out, 32); false if the 32 bytes are all zero
 * (a generator that did not run). TEST builds: false (the host gives the seed through CLA 0xE1).
 *
 * @param[out] out  the seed; zeroed when false is returned.
 */
bool seed_new(uint8_t out[LSF_SEED_BYTES]);

/**
 * Stage 1's last step (8.3): SK.seed = Keccak-256("LSF-SEED-KDF-001" || LSF_SCHEME_ID (4, big-endian) ||
 * lsf_frame() (42) || the 16 parameter bytes || index (4, big-endian) || k (32)), 114 bytes, one block; computed
 * with the OS's cx_keccak_256_hash, its result checked; the input is wiped afterwards.
 *
 * @param[in]  k      the SLIP-21 key, node[32..64) = out64[0..32)
 * @param[in]  index  the key index: 0 in this round
 * @param[out] out    SK.seed; zeroed when false is returned.
 *
 * @return true if the hash call succeeded.
 */
bool seed_kdf(const uint8_t k[SEED_SLIP21_KEY], uint32_t index, uint8_t out[LSF_SEED_BYTES]);

#if LSF_TEST_MODE
/**
 * TEST builds only (4.5, DERIVE_PROBE): one SLIP-21 derivation for the build's own label, as seed_get makes it;
 * out64 is wiped at once and nothing is kept.
 *
 * @return the call's result code (0 = CX_OK).
 */
uint32_t seed_probe(void);
#endif
