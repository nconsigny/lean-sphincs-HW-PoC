#include <stdint.h>  // uint*_t

#include "crypto/lsf_dev.h"

#include "send_response.h"
#include "sw.h"

uint16_t sw_of(int r, op_req_e req) {
    // The test commands (CLA 0xE1) keep 0.7.0's words; "no key" stays 0x6985 there (4.5).
    if (req == REQ_NONE) {
        switch (r) {
            case LSF_ERR_NO_KEY:
                return SWO_CONDITIONS_NOT_SATISFIED;
            case LSF_ERR_LIFETIME:
                return SW_LIFETIME;
            case LSF_ERR_STORE:
                return SW_STORE;
            case LSF_ERR_CEILING:
                return SW_CEILING;
            case LSF_ERR_SEQUENCE:
                return SW_SEQUENCE;
            default:  // LSF_ERR_FAULT; LSF_ERR_SEED (the stored seed is used: not expected); anything else
                return SW_FAULT;
        }
    }
    if (req == REQ_KEYGEN) {
        switch (r) {
            case LSF_ERR_NO_KEY:  // the table of 8.2 has decided before: not expected
            case LSF_ERR_SEQUENCE:
                return SW_SEQUENCE;
            case LSF_ERR_STORE:
                return SW_STORE;
            default:  // LSF_ERR_FAULT; LIFETIME, CEILING and SEED are not expected (a mismatch here is a fault)
                return SW_FAULT;
        }
    }
    // REQ_SIGN_TX, REQ_SIGN_HASH, REQ_PUBKEY
    switch (r) {
        case LSF_ERR_NO_KEY:
        case LSF_ERR_SEED:  // the stored key is not this seed's
            return SW_NO_KEY;
        case LSF_ERR_LIFETIME:
            return SW_LIFETIME;
        case LSF_ERR_STORE:
            return SW_STORE;
        case LSF_ERR_CEILING:
            return SW_CEILING;
        case LSF_ERR_SEQUENCE:
            return SW_SEQUENCE;
        default:  // LSF_ERR_FAULT; LSF_WAIT after approval; any other value
            return SW_FAULT;
    }
}
