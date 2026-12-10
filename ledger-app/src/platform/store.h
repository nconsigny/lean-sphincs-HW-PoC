#pragma once

// The app's NVM: ONE object (doc/DESIGN.md 10.1), so that the engine's store stays at offset 0 of the NVM image
// (tests/emu rely on it):
//
//   offset 0        the engine's store, LSF_STORE_BYTES = 88,064 bytes, 172 pages (lsf_dev.h)
//   offset 88,064   the settings record, one page (10.2)
//   offset 88,576   a guard page, never written: Speculos refuses a write that ends at the end of the NVM data
//   89,088 bytes, 174 pages of 512
//
// Every read and write goes through one bounds check against this object (store.c): a request outside its region
// does nothing (a read gives zeros), so that an offset bug never becomes an access to another flash address.

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t

#include "crypto/lsf_dev.h"  // LSF_STORE_BYTES, LSF_PAGE, lsf_store_read, lsf_store_write

typedef struct {
    uint8_t store[LSF_STORE_BYTES]; /* 88,064 bytes, 172 pages: 0, 512 the two header slots; 1,024 the kept */
                                    /* subtree, 74 pages; 38,912 the counter ring; 55,296 the tags          */
    uint8_t settings[LSF_PAGE];     /* offset 88,064: the settings record                                     */
    uint8_t guard[LSF_PAGE];        /* never written: Speculos refuses a write that ends at the end of NVM    */
} app_nvm_t;                        /* 89,088 bytes, 174 pages of 512                                         */

#define APP_NVM_SETTINGS_OFF LSF_STORE_BYTES
#define APP_NVM_GUARD_OFF    (LSF_STORE_BYTES + LSF_PAGE)
#define APP_NVM_BYTES        (LSF_STORE_BYTES + 2u * LSF_PAGE)

// The settings record (10.2): "LSFP", version 1, blind signing (SETTINGS_BLIND_ON = enabled, anything else =
// disabled), 2 zero bytes. Any other content (another magic or version, an erased page, a torn write) reads as
// "disabled": fail closed.
#define SETTINGS_RECORD_BYTES 8u
#define SETTINGS_VERSION      1u
#define SETTINGS_BLIND_ON     0xB5u

/** true if the settings record says that blind signing is enabled. */
bool settings_blind_signing(void);

/** Writes the settings record with blind signing enabled or disabled (one write of SETTINGS_RECORD_BYTES). */
void settings_set_blind_signing(bool enabled);
