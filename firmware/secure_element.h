#ifndef SIGNER_SECURE_ELEMENT_H
#define SIGNER_SECURE_ELEMENT_H

#include <stdint.h>

/*
 * The signer MCU's view of the secure element (firmware/se/): the device
 * key and the approval counter live there, and only there.
 *
 * se_init() asks the secure element for its state at start and reports
 * it with the same lines as before (INFO KEY_GENERATED / INFO KEY_LOADED /
 * WARN KEY_CORRUPT / WARN KEY_GENERATION_FAILED, INFO COUNTER <n>), plus
 * INFO SECURE_ELEMENT or WARN NO_SECURE_ELEMENT.
 */

void se_init(void);

/* A usable key is available. */
int se_ready(void);

/* Valid only when se_ready(). */
const uint8_t *se_public_key(void);

/* Last counter value the secure element reported. */
uint32_t se_counter(void);

/* Asks the secure element to sign the (validated) request. On success
 * returns 0 and stores the counter and the signature, after checking the
 * signature against the secure element's public key. Otherwise returns
 * the error code for "ERR <code>": NO_KEY, COUNTER_FAILURE,
 * SIGNING_FAILED or SECURE_ELEMENT_FAILURE. */
const char *se_sign(const char *request_id, const char *digest, const char *target,
                    const char *expires_at, uint32_t *counter, uint8_t signature[64]);

#endif
