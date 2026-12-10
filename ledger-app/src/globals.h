#pragma once

#include <stdint.h>  // uint*_t

#include "macros.h"        // NORETURN
#include "main_std_app.h"  // app_exit

#include "crypto/lsf_dev.h"
#include "types.h"

/** The engine (doc/DESIGN.md 6): the key loaded from the store, the operation in progress. */
extern lsf_dev_t G_dev;

/** The key state of 8.4, as the app names it: the home text, GET_KEY_INFO and the refusals follow it. */
extern key_state_e G_key_state;

/** Sets G_key_state (8.4): what lsf_dev_init loaded, and whether this seed derives the stored P (seed_get). */
void key_state_refresh(void);

/** G_key_state for a command. The build that derives its seed refreshes it first, every time (the seed can change
    at an unlock); the builds that keep the seed refresh only state 5 (the seed cannot be obtained). */
key_state_e key_state_get(void);

/** The app's exit (6.7 row 12): wipes the engine and the application context, then os_sched_exit(-1). */
NORETURN void app_exit(void);
