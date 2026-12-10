#pragma once

// Status words (doc/DESIGN.md 4.2). The ISO words are the SDK's (status_words.h: SWO_SUCCESS 0x9000,
// SWO_CONDITIONS_NOT_SATISFIED 0x6985, SWO_INCORRECT_P1_P2 0x6A86, SWO_WRONG_DATA_LENGTH 0x6A87,
// SWO_INCORRECT_DATA 0x6A80, SWO_INVALID_INS 0x6D00, SWO_INVALID_CLA 0x6E00, SWO_COMMAND_NOT_ACCEPTED 0x6901,
// SWO_SEC_PIN_15 0x5515; and SWO_WRONG_LENGTH 0x6700, which only the test commands of 4.5 use, as 0.7.0 did).
// The app's own words are in 0xB000 (SDK include/errors.h).

#include "status_words.h"

#define SW_LIFETIME        0xB001  // the key has made its LSF_LIFETIME signatures
#define SW_STORE           0xB002  // a stored record failed its check, or the key has no valid counter record
#define SW_FAULT           0xB003  // a fault check failed; nothing released, nothing written
#define SW_CEILING         0xB004  // 2^24 attempts without success
#define SW_SEQUENCE        0xB005  // nothing to read, no such operation, or a packet while an answer was owed
#define SW_NOT_AVAILABLE   0xB006  // a command that this build does not have
#define SW_NO_KEY          0xB007  // no usable key for the current seed
#define SW_OVER_CAP        0xB008  // TEST builds: a step budget over the cap
#define SW_KEY_EXISTS      0xB009  // GENERATE_KEY while a usable key exists and replacement is not allowed
#define SW_BLIND_DISABLED  0xB00A  // SIGN_HASH while the blind-signing setting is off
#define SW_RESERVED_DOMAIN 0xB00B  // SIGN_HASH with an m of the device-derived class
#define SW_SEED            0xB00C  // the seed cannot be obtained
