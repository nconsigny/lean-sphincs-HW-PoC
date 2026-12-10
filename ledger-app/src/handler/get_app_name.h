#pragma once

/**
 * GET_APP_NAME (doc/DESIGN.md 4.1): the answer is the name, ASCII, without a NUL.
 *
 * @return what io_send_response_pointer returned.
 */
int handler_get_app_name(void);
