#ifndef SIGNER_SE_ENCODER_H
#define SIGNER_SE_ENCODER_H

#include <stdint.h>

/*
 * Rotary encoder with push switch (EC11 type) on the secure element:
 *   PB12 = A, PB13 = B, PB14 = switch, all to ground with pull-ups.
 *
 * Rotation is decoded with a transition table: contact bounce adds and
 * removes quarter steps that cancel out, so it needs no debounce. A
 * detent is reported only when a full cycle of four quarter steps ends
 * in the rest position (A and B both high). The switch is debounced
 * (20 ms); a switch already held at start must be released first.
 */

#define ENCODER_DEBOUNCE_MS 20u

enum encoder_event {
    ENCODER_NONE = 0,
    ENCODER_CLOCKWISE,
    ENCODER_COUNTERCLOCKWISE,
    ENCODER_PRESS
};

void encoder_init(uint32_t now);

/* Call from the main loop at least every millisecond. Returns at most
 * one event per call. */
enum encoder_event encoder_poll(uint32_t now);

#endif
