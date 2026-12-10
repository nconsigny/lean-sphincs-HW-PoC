// The user's choice, recorded (doc/DESIGN.md 6.6 "Where that guarantee starts", 7.2).

#include <stdbool.h>  // bool

#include "op/op.h"
#include "validate.h"

bool validate_choice(bool confirm) {
    // Read twice, through a volatile copy so that the second test is not folded into the first: one skipped
    // branch does not turn a rejection into an approval.
    volatile bool c = confirm;
    if (c == true) {
        if (c == true) {
            op_user_choice(OP_CHOICE_APPROVE);
            return true;
        }
    }
    op_user_choice(OP_CHOICE_REJECT);
    return false;
}
