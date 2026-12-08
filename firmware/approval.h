#ifndef SIGNER_APPROVAL_H
#define SIGNER_APPROVAL_H

#include <stdint.h>

/*
 * Approval state machine (the decision is the secure element's, see
 * firmware/se/ui.h):
 *
 *   READY --REQUEST3--> PENDING --host's code chosen on the SE--> APPROVED3
 *                          |----another code chosen-------------> REJECTED3
 *                          |----CANCEL---------------------------> CANCELLED3
 *                          |----nothing chosen in time-----------> TIMEOUT3
 *
 * The secure element times out after UI_APPROVAL_TIMEOUT_MS (30 s);
 * APPROVAL_TIMEOUT_MS covers a secure element that stops answering.
 */

#define APPROVAL_TIMEOUT_MS 35000u

int approval_is_pending(void);

/* fields: "<request_id> <digest> <target> <expires_at>".
 * Returns 0 (and changes nothing) if the fields are not canonical.
 * The request is shown on the display (display.h) and sent to the secure
 * element. If a display is fitted but cannot show it, or the secure
 * element refuses (ERR LOCKED, BUSY, NO_KEY, SECURE_ELEMENT_FAILURE),
 * the device answers ERR <code>, nothing becomes pending, and 1 is
 * returned. */
int approval_start(const char *fields, uint32_t now);

/* Returns 0 if nothing is pending. Emits CANCELLED3, or the outcome the
 * secure element had already sent. */
int approval_cancel(void);

/* Call from the main loop. Emits the outcome when the secure element
 * sends it. */
void approval_poll(uint32_t now);

#endif
