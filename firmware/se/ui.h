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
 *
 * A PIN is entered one digit at a time: turning changes the current
 * digit, pressing accepts it. Accepted digits show as '*'.
 */

enum ui_action {
    UI_NONE = 0,
    UI_RESTART      /* the device was wiped: restart it */
};

/* After pin_store_init() and display_init(). */
void ui_init(void);

enum ui_action ui_event(enum encoder_event event);

int ui_unlocked(void);

#endif
