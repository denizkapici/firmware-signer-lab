#include "ui.h"

#include "display.h"
#include "pin_store.h"

enum ui_state {
    UI_SET_PIN,
    UI_REPEAT_PIN,
    UI_ENTER_PIN,
    UI_UNLOCKED
};

static enum ui_state state;
static uint8_t digits[PIN_DIGITS];
static uint8_t first[PIN_DIGITS];   /* the PIN entered in UI_SET_PIN */
static uint32_t position;           /* digit being entered */
static const char *notice;          /* one line about the last attempt */

static void wipe(uint8_t *data, uint32_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0u) {
        *bytes++ = 0u;
    }
}

static void start_entry(enum ui_state next)
{
    state = next;
    position = 0u;
    wipe(digits, sizeof(digits));
}

/* "PIN: * * 7 _ _ _": accepted digits hidden, the current one shown. */
static void format_entry(char line[DISPLAY_COLUMNS + 1u])
{
    static const char prefix[] = "PIN:";
    uint32_t out = 0u;

    for (uint32_t i = 0u; prefix[i] != '\0'; ++i) {
        line[out++] = prefix[i];
    }
    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        line[out++] = ' ';
        if (i < position) {
            line[out++] = '*';
        } else if (i == position) {
            line[out++] = (char)('0' + digits[i]);
        } else {
            line[out++] = '_';
        }
    }
    line[out] = '\0';
}

/* "9 TRIES LEFT", "1 TRY LEFT". */
static void format_tries(char line[DISPLAY_COLUMNS + 1u])
{
    static const char plural[] = " TRIES LEFT";
    static const char single[] = " TRY LEFT";
    uint32_t failures = pin_store_failures();
    uint32_t left = failures < PIN_MAX_FAILURES ? PIN_MAX_FAILURES - failures : 0u;
    const char *suffix = left == 1u ? single : plural;
    uint32_t out = 0u;

    if (left >= 10u) {
        line[out++] = (char)('0' + left / 10u);
    }
    line[out++] = (char)('0' + left % 10u);
    for (uint32_t i = 0u; suffix[i] != '\0'; ++i) {
        line[out++] = suffix[i];
    }
    line[out] = '\0';
}

static void show(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    char entry[DISPLAY_COLUMNS + 1u];
    char tries[DISPLAY_COLUMNS + 1u];

    if (state == UI_UNLOCKED) {
        lines[0] = "SIGNER LAB";
        lines[2] = "READY";
        lines[4] = "UNLOCKED";
        (void)display_lines(lines);
        return;
    }

    lines[0] = state == UI_SET_PIN    ? "SET A PIN"
             : state == UI_REPEAT_PIN ? "REPEAT THE PIN"
                                      : "ENTER PIN";
    format_entry(entry);
    lines[2] = entry;
    lines[4] = notice;
    if (state == UI_ENTER_PIN) {
        format_tries(tries);
        lines[5] = tries;
    }
    lines[6] = "TURN: CHANGE DIGIT";
    lines[7] = "PRESS: NEXT DIGIT";
    (void)display_lines(lines);
}

static void show_message(const char *title, const char *detail)
{
    const char *lines[DISPLAY_LINES] = { 0 };

    lines[0] = title;
    lines[2] = detail;
    (void)display_lines(lines);
}

static int same_pin(const uint8_t a[PIN_DIGITS], const uint8_t b[PIN_DIGITS])
{
    uint8_t difference = 0u;
    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        difference |= (uint8_t)(a[i] ^ b[i]);
    }
    return difference == 0u;
}

/* All six digits entered. */
static enum ui_action complete(void)
{
    enum ui_action action = UI_NONE;

    switch (state) {
    case UI_SET_PIN:
        for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
            first[i] = digits[i];
        }
        notice = 0;
        start_entry(UI_REPEAT_PIN);
        break;

    case UI_REPEAT_PIN:
        if (!same_pin(first, digits)) {
            notice = "PINS DIFFER";
            start_entry(UI_SET_PIN);
        } else {
            show_message("SAVING PIN", "PLEASE WAIT");
            if (pin_store_set(digits) == PIN_OK) {
                notice = 0;
                state = UI_UNLOCKED;
            } else {
                notice = "ERROR, TRY AGAIN";
                start_entry(UI_SET_PIN);
            }
        }
        wipe(first, sizeof(first));
        break;

    case UI_ENTER_PIN:
        show_message("CHECKING PIN", "PLEASE WAIT");
        switch (pin_store_check(digits)) {
        case PIN_OK:
            notice = 0;
            state = UI_UNLOCKED;
            break;
        case PIN_WRONG:
            notice = "WRONG PIN";
            start_entry(UI_ENTER_PIN);
            break;
        case PIN_WIPED:
            show_message("DEVICE WIPED", "KEY AND PIN ERASED");
            action = UI_RESTART;
            break;
        case PIN_FAILURE:
        default:
            notice = "ERROR, TRY AGAIN";
            start_entry(UI_ENTER_PIN);
            break;
        }
        break;

    case UI_UNLOCKED:
    default:
        break;
    }

    wipe(digits, sizeof(digits));
    return action;
}

void ui_init(void)
{
    notice = 0;
    wipe(first, sizeof(first));
    start_entry(pin_store_is_set() ? UI_ENTER_PIN : UI_SET_PIN);
    show();
}

enum ui_action ui_event(enum encoder_event event)
{
    enum ui_action action = UI_NONE;

    if (event == ENCODER_NONE || state == UI_UNLOCKED) {
        return UI_NONE;
    }
    switch (event) {
    case ENCODER_CLOCKWISE:
        digits[position] = (uint8_t)((digits[position] + 1u) % 10u);
        break;
    case ENCODER_COUNTERCLOCKWISE:
        digits[position] = (uint8_t)((digits[position] + 9u) % 10u);
        break;
    case ENCODER_PRESS:
        if (position + 1u < PIN_DIGITS) {
            ++position;
        } else {
            action = complete();
        }
        break;
    case ENCODER_NONE:
    default:
        break;
    }
    if (action == UI_NONE) {
        show();
    }
    return action;
}

int ui_unlocked(void)
{
    return state == UI_UNLOCKED;
}
