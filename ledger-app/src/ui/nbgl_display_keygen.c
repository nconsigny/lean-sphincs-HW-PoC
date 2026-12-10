// The consent of a key generation (doc/DESIGN.md 8.2, 9.4). It comes before anything is written: the engine's
// begin writes a header at once. What a user must know before the first key is on this screen: the key comes back
// from the recovery phrase, its signature count does not (8.5).
//
// The wording is the design's; the line breaks are set for the Nano S Plus, where a page of the choice holds the
// message as its title and three lines of about 21 characters. The four lines of "new" do not fit a page, so the
// sentence on recovery stays and "Takes about 2 minutes." goes (9.4), and the empty line puts what comes back and
// what does not on a page each.

#include <stdbool.h>  // bool

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"

#include "action/validate.h"
#include "display.h"

// The user's choice: recorded, nothing else (7.1). The pump shows the spinner and runs the key generation.
static void keygen_choice(bool confirm) {
    (void) validate_choice(confirm);
}

void ui_keygen_consent(keygen_kind_e kind) {
    const char *message;
    const char *sub_message;
    const char *confirm_text;

    switch (kind) {
        case KG_RESUME:
            message = "Finish key creation";
            sub_message = "Continues where it\nstopped.";
            confirm_text = "Continue";
            break;
        case KG_REPLACE_STORED:
            message = "Replace stored key";
            sub_message = "The stored key is for\nanother recovery\nphrase.\nIts signature count\nwill be erased.";
            confirm_text = "Replace key";
            break;
        case KG_DESTROY:
            message = "Destroy current key";
            sub_message = "A new key replaces it.\nThe current key\ncannot be recovered.";
            confirm_text = "Destroy and replace";
            break;
        default:  // KG_NEW
            message = "Create signing key";
#if LSF_SEED_STORED
            // The flash-seed build: the seed is the device generator's.
            sub_message = "Not restorable from\nyour recovery phrase.";
#else
            sub_message = "Restorable from your\nrecovery phrase.\n\nIts signature count\nis not.";
#endif
            confirm_text = "Create key";
            break;
    }
    nbgl_useCaseChoice(&ICON_APP, message, sub_message, confirm_text, "Cancel", keygen_choice);
}
