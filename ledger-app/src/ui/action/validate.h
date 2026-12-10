#pragma once

#include <stdbool.h>  // bool

/**
 * The user's choice, from an NBGL callback (doc/DESIGN.md 6.6, 7.2, 9.6). The SDK hands it over as a bool; here it is
 * tested twice and recorded as one of two constant words whose every bit differs: op_user_choice(OP_CHOICE_APPROVE)
 * or op_user_choice(OP_CHOICE_REJECT). Nothing else happens here: no signing work, no flash write, no answer, no
 * change of state.
 *
 * @return true if the approval was recorded.
 */
bool validate_choice(bool confirm);
