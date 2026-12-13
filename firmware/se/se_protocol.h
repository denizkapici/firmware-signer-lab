#ifndef SIGNER_SE_PROTOCOL_H
#define SIGNER_SE_PROTOCOL_H

#include <stdint.h>

#include "keystore.h"
#include "ui.h"

/*
 * Secure element command set (one text line each way, see
 * docs/secure-element.md). The signer MCU is the only client.
 *
 *   INFO
 *     -> SE <GENERATED|LOADED|CORRUPT|FAILED> <counter> <public key hex | ->
 *   REQUEST <request_id> <digest> <target> <expires_at>
 *     -> PENDING: the request and four codes are on the secure element's
 *        display (ui.h); later, on its own, one of
 *          SIG <counter> <signature hex>   the host's code was chosen; the
 *                                          counter is stored before the
 *                                          signature is made, the message
 *                                          is "SIGNER-LAB-V3 <fields>
 *                                          <counter>"
 *          REJECTED                        another code was chosen
 *          TIMEOUT                         nothing chosen in time
 *          ERR <COUNTER_FAILURE|SIGNING_FAILED>
 *   CANCEL
 *     -> CANCELLED, or ERR NOT_PENDING (also when the outcome was already
 *        sent: the signer MCU takes that one)
 *   ATTEST <nonce: 32 lowercase hex>
 *     -> ATTESTED <measurement hex> <counter> <signature hex>: the device
 *        key signs "SIGNER-LAB-ATTEST-V1 <nonce> <measurement> <counter>",
 *        the measurement being the BLAKE2b-256 of this firmware as it is
 *        in flash (see se_firmware_measurement); also while locked
 *   anything else, or a failure
 *     -> ERR <INVALID_REQUEST|NO_KEY|LOCKED|BUSY|UI_FAILURE|NOT_PENDING|
 *             UNKNOWN_COMMAND|TOO_LONG>
 *        UI_FAILURE: the display cannot show the request (or there is
 *        none), so it is not offered for approval.
 *
 * There is no command to sign: only the person, on the secure element's
 * own display and encoder, can approve (threat T6). LOCKED: the PIN has
 * not been entered since the secure element started (or after a restored
 * key, until the restart). BUSY: an approval is pending, or the person
 * is in the menu, a backup or a restore.
 * The key seed never leaves the secure element over the link. A backup
 * (v0.16) shows it, split into shares, on the secure element's display
 * only; a restore reads shares from its encoder only.
 */

/* A restored key continues counting from here (unless the counter is
 * already higher): above anything the old device is likely to have
 * signed, so the host and the deployment gate accept its approvals. */
#define SE_RESTORE_COUNTER_FLOOR 0x01000000u

#define SE_LINE_MAX  200u   /* request line, without the line break */
#define SE_REPLY_MAX 220u   /* reply line, without the line break */

/* BLAKE2b-256 of the secure element's firmware image in flash
 * (firmware/se/measure.c). */
void se_firmware_measurement(uint8_t measurement[32]);

/* Records the key store state found at start (for INFO). */
void se_protocol_init(enum keystore_state state, int generated);

/* Handles one request line and writes the reply (without CRLF). */
void se_handle(const char *line, char *reply, uint32_t reply_size, uint32_t now);

/* After ui_event() or ui_poll() returned UI_APPROVED, UI_REJECTED or
 * UI_TIMED_OUT: signs if approved, and writes the line to send (without
 * CRLF), or an empty line if no request was pending. After UI_RESTORED:
 * raises the counter to SE_RESTORE_COUNTER_FLOOR, stores the restored
 * key and calls ui_restore_finish(); nothing is sent. */
void se_finish(enum ui_action action, char *reply, uint32_t reply_size);

#endif
