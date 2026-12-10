#pragma once

// Constants of the application shell (doc/DESIGN.md 3, 4, 7.3, 9.2).

#include "crypto/lsf.h"  // LSF_SIG_BYTES

// The class of the commands of every build (4.1), and of the TEST builds' command set (4.5).
#define CLA      0xE0
#define CLA_TEST 0xE1

// Length of APPNAME (Makefile), and of MAJOR || MINOR || PATCH.
#define APPNAME_LEN     (sizeof(APPNAME) - 1)
#define APPVERSION_LEN  3
#define MAX_APPNAME_LEN 64

// The developer on the Info page (9.2): a C string, not a make variable (a string with a space cannot go
// through DEFINES). Until the user answers U10.
#define APP_DEVELOPER "leanSPHINCS PoC"

// A signature is read in chunks of 240 bytes: 24 chunks, the last of 126 (GET_SIGNATURE, and GET_SIG of 4.5).
#define SIG_CHUNK  240u
#define SIG_CHUNKS ((LSF_SIG_BYTES + SIG_CHUNK - 1u) / SIG_CHUNK)
LSF_STATIC_ASSERT(SIG_CHUNKS == 24u && LSF_SIG_BYTES - (SIG_CHUNKS - 1u) * SIG_CHUNK == 126u,
                  a_signature_is_read_in_24_chunks);

// The slices of the scheduler, in perms (7.3; tunable; a TEST build can change the first two at run time).
#define SCHED_SLICE_REVIEW 500u
#define SCHED_SLICE_FINISH 1700u
#define SCHED_SLICE_KEYGEN 1150u
