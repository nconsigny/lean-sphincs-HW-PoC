// What the Rust shell binds (bindgen, build.rs): the engine's interface, unchanged, and keccak_setup.
#include "keccak.h"
#include "lsf_dev.h"
enum { LSF_STORAGE = LSF_STORE_BYTES, LSF_SIGNATURE_LENGTH = LSF_SIG_BYTES, LSF_FLAGS = LSF_CM_FLAGS };

// Shared by the master-string probe and the Rust path array through bindgen.
#if LSF_N == 20u
#define LSF_PATH_WORDS 5u
#else
#define LSF_PATH_WORDS 4u
#endif

// The ECDSA secp256k1 key of a hybrid account (shim/lsf_platform.c, doc/HYBRID.md).
uint32_t lsf_k1_address(const uint32_t path[LSF_PATH_WORDS], uint8_t out[20]);
uint32_t lsf_k1_sign(const uint32_t path[LSF_PATH_WORDS], const uint8_t hash[32], uint8_t out[65]);
