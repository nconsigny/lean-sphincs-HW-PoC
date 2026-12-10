// The home screen, its settings and its info (doc/DESIGN.md 9.1, 9.2).

#include <stdbool.h>  // bool
#include <stdint.h>   // uint*_t
#include <stdio.h>    // snprintf

#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"

#include "constants.h"
#include "globals.h"
#include "display.h"
#include "menu.h"
#include "platform/store.h"

void app_quit(void) {
    app_exit();
}

// The tagline of the home screen by key state (9.1). NULL: the SDK's default text.
static const char *home_tagline(void) {
#if LSF_FAULT_HOOK
    return "FAULT INJECTION\nemulator only";
#elif LSF_TEST_MODE
    return "TEST BUILD\nnot for real keys";
#else
    switch (G_key_state) {
        case KEY_READY:
            return G_dev.count >= LSF_LIFETIME ? "Key used up:\nno signature left." : NULL;
        case KEY_INTERRUPTED:
            return "Key generation\nnot finished.";
        case KEY_OTHER_SEED:
            return "Stored key is for\nanother recovery\nphrase.";
        case KEY_NO_SEED:
            return "Key unavailable:\nno access to the\nrecovery phrase.";
        case KEY_COUNTER_LOST:
            return "Key cannot sign:\nits counter is lost.";
        default:  // KEY_NONE, KEY_DAMAGED, KEY_NO_COUNTER
            return "No key yet.\nCreate it from\nyour wallet.";
    }
#endif
}

// ---- Settings: one switch (9.2) ----

enum { BLIND_SIGNING_TOKEN = FIRST_USER_TOKEN };
enum { BLIND_SIGNING_ID = 0, SETTINGS_SWITCHES_NB };

static nbgl_contentSwitch_t   switches[SETTINGS_SWITCHES_NB];
static nbgl_content_t         contents[1];
static nbgl_genericContents_t settingContents;

// Toggled directly here, as the boilerplate's first switch: the only flash write in a callback, which cannot be
// reached while an operation is pending (7.1).
static void controls_callback(int token, uint8_t index, int page) {
    UNUSED(index);
    UNUSED(page);
    if (token == BLIND_SIGNING_TOKEN) {
        bool enabled = !settings_blind_signing();
        settings_set_blind_signing(enabled);
        switches[BLIND_SIGNING_ID].initState = settings_blind_signing() ? ON_STATE : OFF_STATE;
    }
}

// ---- Info (9.2): filled in RAM at run time, no pointer kept in const data ----

#define INFO_NB 3
static const char            *infoTypes[INFO_NB];
static const char            *infoContents[INFO_NB];
static nbgl_contentInfoList_t infoList;
static char                   signedHere[32];  // "4294967295 of 4294967295" and its NUL

// The home screen, or its settings page when init_page is not INIT_HOME_PAGE.
static void ui_menu(uint8_t init_page) {
    switches[BLIND_SIGNING_ID].text = "Blind signing";
    switches[BLIND_SIGNING_ID].subText = "Enable blind signing\nof raw messages";
    switches[BLIND_SIGNING_ID].initState = settings_blind_signing() ? ON_STATE : OFF_STATE;
    switches[BLIND_SIGNING_ID].token = BLIND_SIGNING_TOKEN;
#ifdef HAVE_PIEZO_SOUND
    switches[BLIND_SIGNING_ID].tuneId = TUNE_TAP_CASUAL;
#endif
    contents[0].type = SWITCHES_LIST;
    contents[0].content.switchesList.nbSwitches = SETTINGS_SWITCHES_NB;
    contents[0].content.switchesList.switches = switches;
    contents[0].contentActionCallback = controls_callback;
    settingContents.callbackCallNeeded = false;
    settingContents.contentsList = contents;
    settingContents.nbContents = 1;

    if (G_key_state == KEY_READY) {
        snprintf(signedHere, sizeof(signedHere), "%u of %u", (unsigned) G_dev.count, (unsigned) LSF_LIFETIME);
    } else {
        snprintf(signedHere, sizeof(signedHere), "no key");
    }
    infoTypes[0] = "Version";
    infoContents[0] = APPVERSION;
    infoTypes[1] = "Developer";
    infoContents[1] = APP_DEVELOPER;
    infoTypes[2] = "Signed here";
    infoContents[2] = signedHere;
    infoList.infoTypes = infoTypes;
    infoList.infoContents = infoContents;
    infoList.nbInfos = INFO_NB;

    nbgl_useCaseHomeAndSettings(APPNAME, &ICON_APP_HOME, home_tagline(), init_page, &settingContents, &infoList, NULL,
                                app_quit);
}

void ui_menu_main(void) {
    ui_menu(INIT_HOME_PAGE);
}

void ui_menu_settings(void) {
    ui_menu(0);
}
