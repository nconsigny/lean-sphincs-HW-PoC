// What the Rust shell binds (bindgen, build.rs): the engine's interface, unchanged, and keccak_setup.
#include "keccak.h"
#include "lsf_dev.h"
enum { LSF_STORAGE = LSF_STORE_BYTES, LSF_SIGNATURE_LENGTH = LSF_SIG_BYTES, LSF_FLAGS = LSF_CM_FLAGS };

// Shared by the master-string probe and the Rust path array through bindgen.
#ifdef LSF_PR90
#define LSF_PATH_WORDS 5u
#else
#define LSF_PATH_WORDS 4u
#endif
