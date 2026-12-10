#pragma once

// Stand-in for the SDK's include/os.h in the unit tests (doc/DESIGN.md 12.2): what the application shell uses of
// the OS, implemented by fake_sdk.c. The values are the SDK's (include/os_types.h).

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t
#include <string.h>   // explicit_bzero

#include "macros.h"

typedef unsigned int bolos_bool_t;
#define BOLOS_TRUE  0xaa
#define BOLOS_FALSE 0x55

#define UNUSED(x) (void) (x)

// Position independence: on the device PIC() turns a link-time address into the run-time one. Here it turns the
// address of the app's NVM object, which is const, into a writable copy of the same size (fake_sdk.c); every other
// address is returned as it is.
void *fake_pic(const void *link_address);
#define PIC(x) fake_pic((const void *) (x))

/** Writes the NVM copy; src == NULL writes zeros. Anything outside the copy is counted as a fault of the app. */
void nvm_write(void *dst_adr, void *src_adr, unsigned int src_len);

/** The fake exit: records its argument and jumps back to the test (fake_sdk.h). */
void os_sched_exit(int exit_code) NORETURN;

bolos_bool_t os_perso_is_pin_set(void);
bolos_bool_t os_global_pin_is_validated(void);
