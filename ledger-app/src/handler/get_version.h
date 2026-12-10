#pragma once

/**
 * GET_VERSION (doc/DESIGN.md 4.1): the answer is MAJOR, MINOR, PATCH (3 bytes), 00 08 00.
 *
 * @return what io_send_response_pointer returned.
 */
int handler_get_version(void);
