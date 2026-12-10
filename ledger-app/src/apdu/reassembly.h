#pragma once

// The split reception of a payload sent in several APDUs (doc/DESIGN.md 4.4 rule 1): SIGN_TX's chunks.
// One reception at a time, into one static buffer of MAX_TX_LEN bytes. Portable: no SDK header.
//
//   P2      RX_P2_MORE (0x80): more chunks follow; RX_P2_LAST (0x00): the last chunk. Any other: RX_ERR_P1P2.
//   P1      0 starts a new reception (the buffer is wiped first, whatever was in progress); k > 0 is accepted
//           only when a reception of the same INS is in progress and k is its next index, else RX_ERR_P1P2.
//           At most RX_MAX_CHUNKS chunks: the indices 0 to 254.
//   Lc      0 with P2 = more: RX_ERR_LENGTH. The running total must stay at or under MAX_TX_LEN, else
//           RX_ERR_LENGTH.
//
// Every error wipes the reception before it returns. After the last chunk the reception is closed (no further
// chunk of it is accepted) and the payload stays in the buffer until rx_reset() or the next rx_push().
// Rule 2 of 4.4 (another command during a reception wipes it) is the dispatcher's: it calls rx_reset().

#include <stdbool.h>  // bool
#include <stddef.h>   // size_t
#include <stdint.h>   // uint*_t

#include "../transaction/tx_types.h"  // MAX_TX_LEN

#define RX_P2_LAST    0x00u
#define RX_P2_MORE    0x80u
#define RX_MAX_CHUNKS 255u

typedef enum { RX_MORE = 0, RX_COMPLETE, RX_ERR_P1P2, RX_ERR_LENGTH } rx_status_e;

void rx_reset(void);         /* wipes the buffer */
bool rx_active(uint8_t ins); /* a reception of this INS is in progress */
/* One chunk. RX_COMPLETE: *out and *out_len give the whole payload (valid until rx_reset) and the
   reception is closed. Any error has already wiped the reception. */
rx_status_e rx_push(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, uint8_t lc, const uint8_t **out,
                    size_t *out_len);
