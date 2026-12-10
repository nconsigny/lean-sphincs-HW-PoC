#pragma once

/**
 * The home screen with its settings and info pages (doc/DESIGN.md 9.1, 9.2). The tagline follows the key state
 * (G_key_state); the info page shows the count of this installation.
 */
void ui_menu_main(void);

/** The same, opened at the settings page (9.5: "Go to settings" after a blind-signing request was refused). */
void ui_menu_settings(void);

/** Quit from the home screen: app_exit() (wipe, then os_sched_exit). */
void app_quit(void);
