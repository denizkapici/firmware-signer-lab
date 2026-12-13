#ifndef SIGNER_SE_UI_H
#define SIGNER_SE_UI_H

#include "encoder.h"

/*
 * The secure element's own user interface (trusted path): its display
 * and its rotary encoder. Nothing the person enters here passes through
 * the signer MCU or the host.
 *
 *   no PIN yet:  SET A PIN -> REPEAT THE PIN -> unlocked
 *   PIN set:     ENTER PIN -> unlocked (or WRONG PIN, or wiped after
 *                PIN_MAX_FAILURES)
 *   unlocked:    nothing for UI_IDLE_LOCK_MS (no turn, no press, no
 *                approval) -> ENTER PIN again
 *   unlocked:    a request to approve (ui_approval_start) shows the
 *                request and four codes; the person chooses the one the
 *                host printed -> UI_APPROVED, any other -> UI_REJECTED,
 *                nothing for UI_APPROVAL_TIMEOUT_MS -> UI_TIMED_OUT.
 *                If the display fails while the marker moves, the
 *                approval ends as UI_REJECTED: nothing is chosen that
 *                the screen does not show.
 *
 *   unlocked:    a press opens the menu (v0.16): BACK, BACKUP 2 OF 3,
 *                BACKUP 3 OF 5, RESTORE KEY (docs/key-backup.md).
 *                BACKUP shows the shares of the device seed one after the
 *                other (a press for the next one). RESTORE KEY reads
 *                shares typed in digit by digit, shows the start of the
 *                public key they give, and on SAVE ends with UI_RESTORED;
 *                after ui_restore_finish() the device waits for a restart.
 *                The idle lock also ends the menu, a backup and a
 *                restore, and forgets what they held.
 *
 * A PIN is entered one digit at a time: turning changes the current
 * digit, pressing accepts it. Accepted digits show as '*'. A code is
 * chosen the same way: turning moves the '>' marker, pressing chooses.
 * A share is typed like a PIN, with hex digits 0-F, and stays visible.
 */

#define UI_APPROVAL_TIMEOUT_MS 30000u
#define UI_IDLE_LOCK_MS        300000u   /* 5 minutes */
#define UI_CHOICES 4u

enum ui_action {
    UI_NONE = 0,
    UI_RESTART,     /* the device was wiped: restart it */
    UI_APPROVED,    /* the code the host printed was chosen */
    UI_REJECTED,    /* another code was chosen, or the display failed */
    UI_TIMED_OUT,   /* no choice in time */
    UI_RESTORED     /* SAVE chosen for a restored key: see ui_restored_seed() */
};

/* The device key's seed, for a backup. Implemented outside the user
 * interface (se_protocol.c; the harness in fuzz_ui). Returns 0 if there
 * is no usable key. */
int se_key_seed(uint8_t seed[32]);

/* After pin_store_init() and display_init(). `now`: milliseconds, as
 * for ui_poll(). */
void ui_init(uint32_t now);

enum ui_action ui_event(enum encoder_event event, uint32_t now);

/* The PIN was entered and the device has not locked since (also in the
 * menu, a backup or a restore). */
int ui_unlocked(void);

/* Unlocked and on the READY screen: a request can be shown. */
int ui_idle(void);

/* After UI_RESTORED: the restored seed, until ui_restore_finish(). */
const uint8_t *ui_restored_seed(void);

/* The caller stored the restored key (saved = 1) or could not. Forgets
 * the seed; shows the result. After a save the device must restart: the
 * signer MCU still knows the old public key. */
void ui_restore_finish(int saved);

/* Shows a request to approve, with `code` (0..9999) among three random
 * codes at a random place. The strings must stay valid until the
 * approval ends. Returns 0 unless unlocked and idle, if the random
 * generator fails, or if the display cannot show the request. */
int ui_approval_start(const char *request_id, const char *digest, const char *target,
                      uint32_t code, uint32_t now);

/* Ends a pending approval (the host cancelled). Returns 0 if none. */
int ui_approval_cancel(uint32_t now);

/* Call from the main loop: UI_TIMED_OUT once when an approval expires.
 * Also locks the device after UI_IDLE_LOCK_MS without activity. */
enum ui_action ui_poll(uint32_t now);

/* Shows the outcome of an approval until the next one. */
void ui_show_result(const char *title, const char *detail);

#endif
