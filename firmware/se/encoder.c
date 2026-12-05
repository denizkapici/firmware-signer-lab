#include "encoder.h"

#include "board.h"

#define PIN_A      12u
#define PIN_B      13u
#define PIN_SWITCH 14u
#define REST       3u   /* A and B both high */

/* Index: previous (A,B) * 4 + current (A,B). Clockwise is
 * 11 -> 01 -> 00 -> 10 -> 11; impossible jumps (both pins changed) count 0. */
static const int8_t transitions[16] = {
     0, -1,  1,  0,
     1,  0,  0, -1,
    -1,  0,  0,  1,
     0,  1, -1,  0
};

static uint32_t position;      /* last (A,B) as a 2-bit number */
static int32_t quarter_steps;  /* since the last rest position */
static int switch_raw;
static int switch_stable;
static int switch_armed;
static uint32_t switch_since;

static uint32_t ab(uint32_t pins)
{
    return (((pins >> PIN_A) & 1u) << 1) | ((pins >> PIN_B) & 1u);
}

static int switch_down(uint32_t pins)
{
    return ((pins >> PIN_SWITCH) & 1u) == 0u;
}

void encoder_init(uint32_t now)
{
    const uint32_t mask = (3u << (2u * PIN_A)) | (3u << (2u * PIN_B)) |
                          (3u << (2u * PIN_SWITCH));
    const uint32_t pull_up = (1u << (2u * PIN_A)) | (1u << (2u * PIN_B)) |
                             (1u << (2u * PIN_SWITCH));
    uint32_t pins;

    RCC_AHB1ENR |= RCC_AHB1ENR_GPIOBEN;
    GPIOB_MODER &= ~mask;                          /* inputs */
    GPIOB_PUPDR = (GPIOB_PUPDR & ~mask) | pull_up;

    pins = GPIOB_IDR;
    position = ab(pins);
    quarter_steps = 0;
    switch_raw = switch_down(pins);
    switch_stable = switch_raw;
    switch_armed = !switch_raw;
    switch_since = now;
}

enum encoder_event encoder_poll(uint32_t now)
{
    uint32_t pins = GPIOB_IDR;
    uint32_t next = ab(pins);
    int down = switch_down(pins);

    if (next != position) {
        quarter_steps += transitions[(position << 2) | next];
        position = next;
        if (next == REST) {
            int32_t steps = quarter_steps;

            quarter_steps = 0;
            if (steps >= 4) {
                return ENCODER_CLOCKWISE;
            }
            if (steps <= -4) {
                return ENCODER_COUNTERCLOCKWISE;
            }
        }
    }

    if (down != switch_raw) {
        switch_raw = down;
        switch_since = now;
    } else if (down != switch_stable &&
               (uint32_t)(now - switch_since) >= ENCODER_DEBOUNCE_MS) {
        switch_stable = down;
        if (!down) {
            switch_armed = 1;
        } else if (switch_armed) {
            switch_armed = 0;
            return ENCODER_PRESS;
        }
    }
    return ENCODER_NONE;
}
