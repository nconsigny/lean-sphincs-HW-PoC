#pragma once

// The harness of the tests of the application shell (doc/DESIGN.md 12.2): the app's own sources (app_main.c, the
// dispatcher, the handlers, op.c, the screens, seed.c, store.c, the transaction library) run on the host over the
// fakes of unit-tests/app/fakes/: the SDK (fake_sdk.c: answers, a script of events and packets, NVM, lock, exit,
// NBGL), the OS calls of the seed (fake_os.c) and the signing engine (fake_engine.c).
//
// Built four times (CMakeLists.txt), as the builds have it:
//   test_app_slip21         LSF_TEST_MODE=0 LSF_SEED_STORED=0 LSF_PRECOMPUTE=1   the default build
//   test_app_noprecompute   LSF_TEST_MODE=0 LSF_SEED_STORED=0 LSF_PRECOMPUTE=0   no slice before approval (7.7)
//   test_app_flash          LSF_TEST_MODE=0 LSF_SEED_STORED=1 LSF_PRECOMPUTE=1   the flash-seed build
//   test_app_test           LSF_TEST_MODE=1 LSF_SEED_STORED=1 LSF_PRECOMPUTE=1   the TEST build (CLA 0xE1)

#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>

#include "fake_engine.h"
#include "fake_os.h"
#include "fake_sdk.h"
#include "glyphs.h"
#include "io.h"
#include "os.h"
#include "parser.h"

#include "apdu/dispatcher.h"
#include "apdu/reassembly.h"
#include "constants.h"
#include "crypto/lsf.h"
#include "crypto/lsf_dev.h"
#include "globals.h"
#include "helper/send_response.h"
#include "op/op.h"
#include "platform/seed.h"
#include "platform/store.h"
#include "sw.h"
#include "transaction/tx_types.h"
#include "ui/action/validate.h"
#include "ui/display.h"
#include "ui/menu.h"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

// The state of a signature's review when it starts: computing, or (no precomputation, 7.7) deferred.
#define H_REVIEW_STATE (LSF_PRECOMPUTE ? OP_COMPUTING : OP_DEFERRED)

// The app's NVM object (platform/store.c) and its entry (app_main.c).
extern const app_nvm_t N_nvm_real;
void                   app_main(void);

// The seed of the current "recovery phrase": what seed_get() gives. In the build that derives it, the seed_kdf of
// the fake derivation's key; in the builds that keep it, the seed of the stored key.
extern uint8_t H_SEED[LSF_SEED_BYTES];
// Another seed (another recovery phrase's key in the store).
extern const uint8_t H_OTHER_SEED[LSF_SEED_BYTES];

/** Every fake reset, the device unlocked, no key in the store, op_init(). cmocka setup. */
int h_setup(void **state);

/** The store as lsf_dev_init would load it for this key state, then key_state_refresh(); asserts the state. */
void h_key_state(key_state_e want);
/** A ready key of the current seed with `count` signatures made. */
void h_ready_key(uint32_t count);

/** One command through apdu_parser and apdu_dispatcher, as app_main's idle branch does it; the bytes are put in
    G_io_apdu_buffer first. Returns what the dispatcher returned. */
int h_apdu(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc);
/** The status word of the last answer; 0 if none was sent. */
uint16_t h_sw(void);
/** The number of answers sent. */
uint32_t h_answers(void);
/** Sends a payload as SIGN_TX in chunks of `chunk` bytes; returns after the last chunk. */
void h_sign_tx(const uint8_t *T, size_t len, size_t chunk);
/** n calls of the pump, as n ticks. */
void h_pump(uint32_t n);
/** Runs app_main() on the script; returns FAKE_JMP_EXIT (the app exited) or FAKE_JMP_SCRIPT_END. */
int h_run_app(void);
/** Runs fn() and returns FAKE_JMP_EXIT if it exited through os_sched_exit, 0 if it returned. */
int h_run(void (*fn)(void));
/** true if all len bytes are zero. */
bool h_zero(const void *p, size_t len);
/** The bytes of a raw APDU in a static buffer (for a script step): returns its length through *len. */
const uint8_t *h_raw(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc, size_t *len);
