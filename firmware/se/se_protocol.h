#ifndef SIGNER_SE_PROTOCOL_H
#define SIGNER_SE_PROTOCOL_H

#include <stdint.h>

#include "keystore.h"

/*
 * Secure element command set (one text line each way, see
 * docs/secure-element.md). The signer MCU is the only client.
 *
 *   INFO
 *     -> SE <GENERATED|LOADED|CORRUPT|FAILED> <counter> <public key hex | ->
 *   SIGN <request_id> <digest> <target> <expires_at>
 *     -> SIG <counter> <signature hex>
 *        The counter is stored before the signature is made; the message
 *        is "SIGNER-LAB-V3 <fields> <counter>".
 *   anything else, or a failure
 *     -> ERR <INVALID_REQUEST|NO_KEY|COUNTER_FAILURE|SIGNING_FAILED|
 *             UNKNOWN_COMMAND|TOO_LONG>
 *
 * The key seed never leaves the secure element.
 */

#define SE_LINE_MAX  200u   /* request line, without the line break */
#define SE_REPLY_MAX 220u   /* reply line, without the line break */

/* Records the key store state found at start (for INFO). */
void se_protocol_init(enum keystore_state state, int generated);

/* Handles one request line and writes the reply (without CRLF). */
void se_handle(const char *line, char *reply, uint32_t reply_size);

#endif
