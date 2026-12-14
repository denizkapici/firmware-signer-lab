#include "ui.h"

#include "display.h"
#include "monocypher-ed25519.h"
#include "pin_store.h"
#include "rng.h"
#include "shamir.h"

enum ui_state {
    UI_SET_PIN,
    UI_REPEAT_PIN,
    UI_ENTER_PIN,
    UI_UNLOCKED,
    UI_APPROVE,
    UI_MENU,
    UI_BACKUP,
    UI_RESTORE,
    UI_RESTORE_CONFIRM,
    UI_RESTORE_SAVING,
    UI_RESTART_NEEDED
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

/* UI_MENU and UI_RESTORE_CONFIRM: the marked line. */
#define MENU_ITEMS 4u
#define MENU_BACK 0u
#define MENU_RESTORE 3u
static const char *const menu_items[MENU_ITEMS] = {
    "BACK", "BACKUP 2 OF 3", "BACKUP 3 OF 5", "RESTORE KEY"
};
static const uint8_t menu_threshold[MENU_ITEMS] = { 0u, 2u, 3u, 0u };
static const uint8_t menu_count[MENU_ITEMS] = { 0u, 3u, 5u, 0u };
static uint32_t marked;
#define CONFIRM_SAVE 0u
#define CONFIRM_CANCEL 1u

/* UI_BACKUP: the seed, the random rows of the polynomial and the share
 * shown (x). Wiped when the backup ends or the device locks. */
static uint8_t backup_seed[SHAMIR_SECRET_BYTES];
static uint8_t backup_rows[(SHAMIR_MAX_SHARES - 1u) * SHAMIR_SECRET_BYTES];
static uint8_t backup_tag[2];
static uint32_t backup_threshold;
static uint32_t backup_count;
static uint32_t backup_x;

/* UI_RESTORE: the share being typed (one hex digit per byte), the shares
 * read so far, and the result. */
static uint8_t typed[SHARE_DIGITS];
static uint32_t typed_position;
static struct share collected[SHAMIR_MAX_SHARES];
static uint32_t collected_count;
static uint8_t restored_seed[SHAMIR_SECRET_BYTES];
static uint8_t restored_public[32];

static void wipe(uint8_t *data, uint32_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0u) {
        *bytes++ = 0u;
    }
}

/* Everything a backup or a restore held. */
static void forget(void)
{
    wipe(backup_seed, sizeof(backup_seed));
    wipe(backup_rows, sizeof(backup_rows));
    wipe(typed, sizeof(typed));
    wipe((uint8_t *)collected, sizeof(collected));
    wipe(restored_seed, sizeof(restored_seed));
    wipe(restored_public, sizeof(restored_public));
    typed_position = 0u;
    collected_count = 0u;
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

static char hex_digit(uint32_t value)
{
    return "0123456789ABCDEF"[value & 15u];
}

/* A share as 5 lines of up to four groups of 4 digits. Digits from
 * `known` on show as '_'. */
static void share_lines(char text[5][DISPLAY_COLUMNS + 1u], const uint8_t values[SHARE_DIGITS],
                        uint32_t known)
{
    for (uint32_t line = 0u; line < 5u; ++line) {
        uint32_t out = 0u;

        for (uint32_t i = 16u * line; i < 16u * (line + 1u) && i < SHARE_DIGITS; ++i) {
            if (i != 16u * line && i % 4u == 0u) {
                text[line][out++] = ' ';
            }
            text[line][out++] = i < known ? hex_digit(values[i]) : '_';
        }
        text[line][out] = '\0';
    }
}

/* "SHARE 2 OF 3, NEED 2". */
static void share_title(char line[DISPLAY_COLUMNS + 1u])
{
    static const char text[] = "SHARE x OF y, NEED z";

    for (uint32_t i = 0u; i < sizeof(text); ++i) {
        line[i] = text[i];
    }
    line[6] = (char)('0' + backup_x);
    line[11] = (char)('0' + backup_count);
    line[19] = (char)('0' + backup_threshold);
}

static int show_menu(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    char items[MENU_ITEMS][DISPLAY_COLUMNS + 1u];

    for (uint32_t i = 0u; i < MENU_ITEMS; ++i) {
        uint32_t out = 0u;

        items[i][out++] = i == marked ? '>' : ' ';
        for (const char *c = menu_items[i]; *c != '\0'; ++c) {
            items[i][out++] = *c;
        }
        items[i][out] = '\0';
        lines[2u + i] = items[i];
    }
    lines[0] = "MENU";
    lines[7] = "PRESS: CHOOSE";
    return display_lines(lines);
}

static int show_backup(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    char title[DISPLAY_COLUMNS + 1u];
    char text[5][DISPLAY_COLUMNS + 1u];
    struct share share;
    uint8_t bytes[SHARE_BYTES];
    uint8_t values[SHARE_DIGITS];
    int ok;

    share.x = (uint8_t)backup_x;
    share.threshold = (uint8_t)backup_threshold;
    share.tag[0] = backup_tag[0];
    share.tag[1] = backup_tag[1];
    shamir_share(share.y, backup_seed, backup_rows, backup_threshold, share.x);
    share_encode(bytes, &share);
    for (uint32_t i = 0u; i < SHARE_BYTES; ++i) {
        values[2u * i] = (uint8_t)(bytes[i] >> 4);
        values[2u * i + 1u] = (uint8_t)(bytes[i] & 15u);
    }
    share_title(title);
    share_lines(text, values, SHARE_DIGITS);
    lines[0] = title;
    for (uint32_t i = 0u; i < 5u; ++i) {
        lines[1u + i] = text[i];
    }
    lines[7] = backup_x < backup_count ? "PRESS: NEXT SHARE" : "PRESS: DONE";
    ok = display_lines(lines);
    wipe((uint8_t *)&share, sizeof(share));
    wipe(bytes, sizeof(bytes));
    wipe(values, sizeof(values));
    return ok;
}

static int show_restore(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    static const char title_text[] = "RESTORE: SHARE x OF y";
    char title[sizeof(title_text)];
    char text[5][DISPLAY_COLUMNS + 1u];

    for (uint32_t i = 0u; i < sizeof(title_text); ++i) {
        title[i] = title_text[i];
    }
    title[15] = (char)('1' + collected_count);
    if (collected_count == 0u) {
        title[16] = '\0';      /* the threshold is in the first share */
    } else {
        title[20] = (char)('0' + collected[0].threshold);
    }
    share_lines(text, typed, typed_position + 1u);
    lines[0] = title;
    for (uint32_t i = 0u; i < 5u; ++i) {
        lines[1u + i] = text[i];
    }
    lines[6] = notice;
    lines[7] = "PRESS: NEXT DIGIT";
    return display_lines(lines);
}

/* The start of the restored public key, and SAVE / CANCEL. */
static int show_confirm(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    char key[DISPLAY_COLUMNS + 1u];
    uint32_t out = 0u;

    for (uint32_t i = 0u; i < 16u; ++i) {
        if (i != 0u && i % 4u == 0u) {
            key[out++] = ' ';
        }
        key[out++] = hex_digit(restored_public[i / 2u] >> (i % 2u == 0u ? 4u : 0u));
    }
    key[out] = '\0';
    lines[0] = "RESTORED KEY";
    lines[1] = "PUBLIC KEY STARTS:";
    lines[2] = key;
    lines[4] = marked == CONFIRM_SAVE ? ">SAVE" : " SAVE";
    lines[5] = marked == CONFIRM_CANCEL ? ">CANCEL" : " CANCEL";
    lines[7] = "PRESS: CHOOSE";
    return display_lines(lines);
}

static void show(void)
{
    const char *lines[DISPLAY_LINES] = { 0 };
    char entry[DISPLAY_COLUMNS + 1u];
    char tries[DISPLAY_COLUMNS + 1u];

    switch (state) {
    case UI_MENU:
        (void)show_menu();
        return;
    case UI_BACKUP:
        (void)show_backup();
        return;
    case UI_RESTORE:
        (void)show_restore();
        return;
    case UI_RESTORE_CONFIRM:
        (void)show_confirm();
        return;
    case UI_RESTORE_SAVING:
        lines[0] = "SAVING KEY";
        lines[2] = "PLEASE WAIT";
        (void)display_lines(lines);
        return;
    case UI_RESTART_NEEDED:
        lines[0] = "KEY RESTORED";
        lines[2] = "RESTART THE DEVICE";
        (void)display_lines(lines);
        return;
    case UI_SET_PIN:
    case UI_REPEAT_PIN:
    case UI_ENTER_PIN:
    case UI_UNLOCKED:
    case UI_APPROVE:
    default:
        break;
    }

    if (state == UI_UNLOCKED) {
        lines[0] = "SIGNER LAB";
        lines[2] = "READY";
        lines[4] = "UNLOCKED";
        lines[7] = "PRESS: MENU";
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

/* --- key backup (v0.16) ------------------------------------------------ */

/* The public key of `seed` (crypto_ed25519_key_pair wipes the seed it
 * gets: it gets a copy). */
static void public_key_of(uint8_t public_key[32], const uint8_t seed[SHAMIR_SECRET_BYTES])
{
    uint8_t secret[64];
    uint8_t copy[SHAMIR_SECRET_BYTES];

    for (uint32_t i = 0u; i < SHAMIR_SECRET_BYTES; ++i) {
        copy[i] = seed[i];
    }
    crypto_ed25519_key_pair(secret, public_key, copy);
    wipe(secret, sizeof(secret));
}

/* A share the display cannot show ends the backup: otherwise presses on
 * a screen that stopped updating would move on unseen, and the next share
 * shown could belong to another backup (new random rows). */
static void show_share(void)
{
    if (!show_backup()) {
        forget();
        state = UI_UNLOCKED;
        show_message("BACKUP FAILED", 0);
    }
}

static void start_backup(uint32_t threshold, uint32_t count)
{
    uint8_t public_key[32];

    if (!se_key_seed(backup_seed)) {
        state = UI_UNLOCKED;
        show_message("NO KEY", "NOTHING TO BACK UP");
        return;
    }
    if (!rng_init() || !rng_fill(backup_rows, (threshold - 1u) * SHAMIR_SECRET_BYTES)) {
        forget();
        state = UI_UNLOCKED;
        show_message("BACKUP FAILED", "RANDOM GENERATOR");
        return;
    }
    public_key_of(public_key, backup_seed);
    backup_tag[0] = public_key[0];
    backup_tag[1] = public_key[1];
    backup_threshold = threshold;
    backup_count = count;
    backup_x = 1u;
    state = UI_BACKUP;
    show_share();
}

static void next_share(void)
{
    if (backup_x < backup_count) {
        ++backup_x;
        show_share();
        return;
    }
    forget();
    state = UI_UNLOCKED;
    show_message("BACKUP DONE", "KEEP SHARES APART");
}

static void start_restore(void)
{
    forget();
    notice = 0;
    state = UI_RESTORE;
    show();
}

/* All 74 digits of a share typed. */
static void share_typed(void)
{
    uint8_t bytes[SHARE_BYTES];
    struct share share;
    int ok;

    for (uint32_t i = 0u; i < SHARE_BYTES; ++i) {
        bytes[i] = (uint8_t)((typed[2u * i] << 4) | typed[2u * i + 1u]);
    }
    ok = share_decode(&share, bytes);
    wipe(bytes, sizeof(bytes));
    wipe(typed, sizeof(typed));
    typed_position = 0u;
    notice = 0;
    if (!ok) {
        notice = "BAD SHARE, AGAIN";
    } else if (collected_count != 0u &&
               (share.threshold != collected[0].threshold ||
                share.tag[0] != collected[0].tag[0] || share.tag[1] != collected[0].tag[1])) {
        notice = "OTHER BACKUP, AGAIN";
    } else {
        for (uint32_t i = 0u; i < collected_count; ++i) {
            if (collected[i].x == share.x) {
                notice = "SAME SHARE, AGAIN";
            }
        }
    }
    if (notice == 0) {
        collected[collected_count++] = share;
    }
    wipe((uint8_t *)&share, sizeof(share));
    if (collected_count == 0u || collected_count < collected[0].threshold) {
        show();
        return;
    }

    /* Enough shares: the seed, and the public key it gives. */
    ok = shamir_combine(restored_seed, collected, collected_count);
    public_key_of(restored_public, restored_seed);
    if (!ok || restored_public[0] != collected[0].tag[0] ||
        restored_public[1] != collected[0].tag[1]) {
        forget();
        notice = "WRONG SHARES, AGAIN";
        show();
        return;
    }
    marked = CONFIRM_CANCEL;
    state = UI_RESTORE_CONFIRM;
    show();
}

static enum ui_action restore_event(enum encoder_event event)
{
    switch (event) {
    case ENCODER_CLOCKWISE:
        typed[typed_position] = (uint8_t)((typed[typed_position] + 1u) & 15u);
        break;
    case ENCODER_COUNTERCLOCKWISE:
        typed[typed_position] = (uint8_t)((typed[typed_position] + 15u) & 15u);
        break;
    case ENCODER_PRESS:
        if (typed_position + 1u < SHARE_DIGITS) {
            ++typed_position;
        } else {
            share_typed();
            return UI_NONE;
        }
        break;
    case ENCODER_NONE:
    default:
        break;
    }
    show();
    return UI_NONE;
}

static enum ui_action confirm_event(enum encoder_event event)
{
    if (event != ENCODER_PRESS) {
        marked ^= 1u;
        /* As for an approval: SAVE is chosen only on a screen that shows
         * the marker on it. */
        if (!show_confirm()) {
            forget();
            state = UI_UNLOCKED;
            return UI_NONE;
        }
        return UI_NONE;
    }
    if (marked != CONFIRM_SAVE) {
        forget();
        state = UI_UNLOCKED;
        show_message("NOT RESTORED", "THE KEY IS UNCHANGED");
        return UI_NONE;
    }
    state = UI_RESTORE_SAVING;
    show();
    return UI_RESTORED;
}

static enum ui_action menu_event(enum encoder_event event)
{
    if (event == ENCODER_CLOCKWISE) {
        marked = (marked + 1u) % MENU_ITEMS;
    } else if (event == ENCODER_COUNTERCLOCKWISE) {
        marked = (marked + MENU_ITEMS - 1u) % MENU_ITEMS;
    } else if (marked == MENU_BACK) {
        state = UI_UNLOCKED;
    } else if (marked == MENU_RESTORE) {
        start_restore();
        return UI_NONE;
    } else {
        start_backup(menu_threshold[marked], menu_count[marked]);
        return UI_NONE;
    }
    show();
    return UI_NONE;
}

void ui_init(uint32_t now)
{
    last_active = now;
    notice = 0;
    forget();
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
    if (event == ENCODER_NONE) {
        return UI_NONE;
    }
    switch (state) {
    case UI_UNLOCKED:
        /* Without a display there is nothing to choose from: no menu. */
        if (event == ENCODER_PRESS && display_present()) {
            marked = MENU_BACK;
            state = UI_MENU;
            show();
        }
        return UI_NONE;
    case UI_MENU:
        return menu_event(event);
    case UI_BACKUP:
        if (event == ENCODER_PRESS) {
            next_share();
        }
        return UI_NONE;
    case UI_RESTORE:
        return restore_event(event);
    case UI_RESTORE_CONFIRM:
        return confirm_event(event);
    case UI_RESTORE_SAVING:
    case UI_RESTART_NEEDED:
        return UI_NONE;
    case UI_SET_PIN:
    case UI_REPEAT_PIN:
    case UI_ENTER_PIN:
    case UI_APPROVE:
    default:
        break;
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
    return state == UI_UNLOCKED || state == UI_MENU || state == UI_BACKUP ||
           state == UI_RESTORE || state == UI_RESTORE_CONFIRM ||
           state == UI_RESTORE_SAVING;
}

int ui_idle(void)
{
    return state == UI_UNLOCKED;
}

const uint8_t *ui_restored_seed(void)
{
    return restored_seed;
}

void ui_restore_finish(int saved)
{
    if (state != UI_RESTORE_SAVING) {
        return;
    }
    forget();
    if (saved) {
        state = UI_RESTART_NEEDED;
        show();
    } else {
        state = UI_UNLOCKED;
        show_message("RESTORE FAILED", "THE KEY MAY BE GONE");
    }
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
     * left unlocked cannot be used by someone else (threat T6a). This also
     * ends the menu, a backup or a restore, and forgets their secrets. */
    if (ui_unlocked() && state != UI_RESTORE_SAVING &&
        (uint32_t)(now - last_active) >= UI_IDLE_LOCK_MS) {
        forget();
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
