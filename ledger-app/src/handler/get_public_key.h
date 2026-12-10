#pragma once

#include <stdbool.h>  // bool

/**
 * GET_PUBLIC_KEY (doc/DESIGN.md 4.1, 5.4). Without a usable key for the current seed: 0xB007 (also when the stored
 * key belongs to another seed), 0xB00C when the seed cannot be obtained.
 *
 * @param[in] display  false: answers P || root at once, no screen. true: starts an operation, shows the key
 *                     (ui_public_key_review) and returns without answering; the key is sent after Confirm.
 *
 * @return what the io_send_* of its answer returned; 0 when the answer is deferred.
 */
int handler_get_public_key(bool display);
