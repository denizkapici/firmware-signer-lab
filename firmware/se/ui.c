#include "ui.h"

#include "display.h"
#include "pin_store.h"
#include "rng.h"

enum ui_state {
    UI_SET_PIN,
    UI_REPEAT_PIN,
    UI_ENTER_PIN,
    UI_UNLOCKED,
    UI_APPROVE
};

static enum ui_state state;
static uint8_t digits[PIN_DIGITS];
static uint8_t first[PIN_DIGITS];   /* the PIN entered in UI_SET_PIN */
static uint32_t position;           /* digit being entered */
static const char *notice;          /* one line about the last attempt */

/* UI_APPROVE: the request (owned by the caller) and the codes. */
static const char *approval_id;
static const char *approval_digest;
static const char *approval_target;
static uint16_t codes[UI_CHOICES];
static uint32_t correct;            /* index of the code the host printed */
static uint32_t selected;
static uint32_t approval_started;

/* Idle lock: when someone last did something (a turn, a press, the
 * start or end of an approval). */
static uint32_t last_active;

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
    case UI_APPROVE:
    default:
        break;
    }

    wipe(digits, sizeof(digits));
    return action;
}

static enum ui_action choose(void)
{
    state = UI_UNLOCKED;
    if (selected != correct) {
        show_message("REJECTED", "WRONG CODE");
        return UI_REJECTED;
    }
    /* The caller signs, then shows the outcome (ui_show_result). */
    return UI_APPROVED;
}

void ui_init(uint32_t now)
{
    last_active = now;
    notice = 0;
    wipe(first, sizeof(first));
    start_entry(pin_store_is_set() ? UI_ENTER_PIN : UI_SET_PIN);
    show();
}

enum ui_action ui_event(enum encoder_event event, uint32_t now)
{
    enum ui_action action = UI_NONE;

    if (event != ENCODER_NONE) {
        last_active = now;    /* someone is at the device */
    }
    if (event == ENCODER_NONE || state == UI_UNLOCKED) {
        return UI_NONE;
    }
    if (state == UI_APPROVE) {
        if (event == ENCODER_PRESS) {
            return choose();
        }
        selected = (selected + (event == ENCODER_CLOCKWISE ? 1u : UI_CHOICES - 1u)) %
                   UI_CHOICES;
        /* The person chooses by what the screen shows. If the marker
         * cannot be moved on the screen, the screen no longer tells the
         * truth: end the approval instead of letting a press choose a
         * code the person cannot see (found by fuzz_ui). */
        if (!display_approval(approval_id, approval_digest, approval_target,
                              codes, selected)) {
            state = UI_UNLOCKED;
            return UI_REJECTED;
        }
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

static int code_taken(uint32_t value, uint32_t filled)
{
    for (uint32_t i = 0u; i < UI_CHOICES; ++i) {
        if (((filled >> i) & 1u) != 0u && codes[i] == value) {
            return 1;
        }
    }
    return 0;
}

int ui_approval_start(const char *request_id, const char *digest, const char *target,
                      uint32_t code, uint32_t now)
{
    uint8_t random[2];
    uint32_t filled;

    if (state != UI_UNLOCKED || code > 9999u || !rng_init() ||
        !rng_fill(random, 1u)) {
        return 0;
    }
    /* The host's code at a random place, three other random codes. */
    correct = random[0] % UI_CHOICES;
    codes[correct] = (uint16_t)code;
    filled = 1u << correct;
    for (uint32_t i = 0u; i < UI_CHOICES; ++i) {
        uint32_t value;

        if (i == correct) {
            continue;
        }
        do {
            if (!rng_fill(random, sizeof(random))) {
                return 0;
            }
            value = (((uint32_t)random[0] << 8) | random[1]) % 10000u;
        } while (code_taken(value, filled));
        codes[i] = (uint16_t)value;
        filled |= 1u << i;
    }

    /* Nothing can be approved that the display does not show. */
    selected = 0u;
    if (!display_approval(request_id, digest, target, codes, selected)) {
        return 0;
    }
    approval_id = request_id;
    approval_digest = digest;
    approval_target = target;
    approval_started = now;
    last_active = now;
    state = UI_APPROVE;
    return 1;
}

int ui_approval_cancel(uint32_t now)
{
    if (state != UI_APPROVE) {
        return 0;
    }
    state = UI_UNLOCKED;
    last_active = now;
    show_message("CANCELLED", 0);
    return 1;
}

enum ui_action ui_poll(uint32_t now)
{
    if (state == UI_APPROVE &&
        (uint32_t)(now - approval_started) >= UI_APPROVAL_TIMEOUT_MS) {
        state = UI_UNLOCKED;
        last_active = now;
        show_message("TIMED OUT", 0);
        return UI_TIMED_OUT;
    }
    /* Nobody at the device for a while: ask for the PIN again, so a device
     * left unlocked cannot be used by someone else (threat T6a). */
    if (state == UI_UNLOCKED && (uint32_t)(now - last_active) >= UI_IDLE_LOCK_MS) {
        notice = "LOCKED AFTER 5 MIN";
        start_entry(UI_ENTER_PIN);
        show();
    }
    return UI_NONE;
}

void ui_show_result(const char *title, const char *detail)
{
    show_message(title, detail);
}
