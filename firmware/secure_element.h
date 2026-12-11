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

/* Asks the secure element to show the (validated) request for approval
 * on its own display. Returns 0 if it is now pending there; otherwise the
 * error code for "ERR <code>": NO_KEY, LOCKED (the PIN has not been
 * entered), BUSY, DISPLAY_FAILURE (it cannot show the request) or
 * SECURE_ELEMENT_FAILURE. */
const char *se_request(const char *request_id, const char *digest, const char *target,
                       const char *expires_at);

/* Forwards "ATTEST <nonce>" (32 lowercase hex, checked by the caller) and
 * copies the secure element's well-formed "ATTESTED ..." line to `out`
 * (at least 220 bytes). The host verifies it with the enrolled key: this
 * MCU is not trusted to. Returns 0 (and an error name in `out`) otherwise. */
int se_attest(const char *nonce, char *out, uint32_t out_size);

enum se_outcome {
    SE_WAITING = 0,     /* nothing yet */
    SE_APPROVED,        /* *counter and signature are set and checked */
    SE_REJECTED,        /* the person chose another code */
    SE_TIMED_OUT,       /* the person chose nothing in time */
    SE_CANCELLED,       /* se_cancel() only */
    SE_FAILED           /* *error is COUNTER_FAILURE, SIGNING_FAILED or
                         * SECURE_ELEMENT_FAILURE */
};

/* Non-blocking: SE_WAITING until the secure element sends the outcome of
 * the pending request. An approval counts only with a counter larger than
 * any before and a signature that verifies under the secure element's
 * public key over exactly the requested fields. */
enum se_outcome se_poll(uint32_t *counter, uint8_t signature[64], const char **error);

/* Cancels the pending request: SE_CANCELLED, or the outcome the secure
 * element had already sent (as se_poll()). */
enum se_outcome se_cancel(uint32_t *counter, uint8_t signature[64], const char **error);

#endif
