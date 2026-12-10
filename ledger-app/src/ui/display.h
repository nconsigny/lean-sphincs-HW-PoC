#pragma once

// The icons of the screens (doc/DESIGN.md 9). Nano S Plus only in this round; the other families need their own.

#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_APP         C_leansphincs_14px
#define ICON_APP_HOME    C_home_leansphincs_14px
#define ICON_APP_WARNING C_icon_warning
#else
#error "only the Nano S Plus (and the Nano X) have the app's icons"
#endif
