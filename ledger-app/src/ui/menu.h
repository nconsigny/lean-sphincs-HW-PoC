#pragma once

/**
 * The home screen with its settings and info pages (doc/DESIGN.md 9.1, 9.2). The tagline follows the key state
 * (G_key_state); the info page shows the count of this installation.
 */
void ui_menu_main(void);

/** Quit from the home screen: app_exit() (wipe, then os_sched_exit). */
void app_quit(void);
