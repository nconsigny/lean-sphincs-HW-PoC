#pragma once

#include <stdint.h>  // uint*_t

// The INS of the commands of every build, CLA 0xE0 (doc/DESIGN.md 4.1).
typedef enum {
    INS_GET_VERSION = 0x03,
    INS_GET_APP_NAME = 0x04,
    INS_GET_PUBLIC_KEY = 0x05,
    INS_SIGN_TX = 0x06,
    INS_SIGN_HASH = 0x07,
    INS_GET_SIGNATURE = 0x08,
    INS_GENERATE_KEY = 0x09,
    INS_GET_KEY_INFO = 0x0A,
} command_e;

// The key state as the app names it (8.4). GET_KEY_INFO sends KEY_OTHER_SEED as KEY_NONE (4.1).
typedef enum {
    KEY_NONE = 0,          // no key for the current seed
    KEY_INTERRUPTED = 1,   // key generation interrupted
    KEY_READY = 2,         // ready
    KEY_OTHER_SEED = 3,    // a stored key that belongs to another seed (never sent to the host)
    KEY_DAMAGED = 4,       // a subtree page failed its check, or a header of another build mode
    KEY_NO_SEED = 5,       // the seed cannot be obtained
    KEY_NO_COUNTER = 6,    // no valid counter record and no tag of the key (a key generation repairs it)
    KEY_COUNTER_LOST = 7,  // the counter is lost and the key has signed: it cannot sign again
} key_state_e;

// What was received, by its packet type (7.5): an event, an APDU of a type this build can receive, anything else.
typedef enum { RX_EVENT = 0, RX_APDU, RX_OTHER } rx_kind_e;
