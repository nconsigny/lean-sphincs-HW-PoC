#pragma once

// Stand-in for the SDK's lib_standard_app/io.h and io_legacy/include/os_io_legacy.h in the unit tests: the answers
// (recorded) and the two receive calls (scripted), implemented by fake_sdk.c.

#include <stddef.h>  // size_t
#include <stdint.h>  // uint*_t

#include "buffer.h"
#include "os_io.h"

void io_init(void);

/** As the SDK's: blocks until an APDU (or another packet for the app) is in G_io_apdu_buffer; events are handled
    inside. Returns its length, or a negative value on an I/O error. */
int io_recv_command(void);

/** As the SDK's: takes exactly one packet; an event goes to its handler and 0 is returned. */
int io_legacy_apdu_rx(uint8_t handle_ux_events);

int io_send_response_pointer(const uint8_t *ptr, size_t size, uint16_t sw);
int io_send_sw(uint16_t sw);

/** The SDK's ticker hook, which the app defines (app_main.c). */
void app_ticker_event_callback(void);
