#pragma once

/**
 * GET_KEY_INFO (doc/DESIGN.md 4.1): key state (1) || signatures made (4) || lifetime (4) || flags (1) ||
 * countermeasures (1) || key generation per mille (2), 13 bytes.
 *
 * @return what the io_send_* of its answer returned.
 */
int handler_get_key_info(void);
