/*
 * Fuzz target: the secure element's user interface, as the person uses
 * it. Runs the real se/ui.c, se/encoder.c, se/pin_store.c (Argon2 at a
 * lower cost than on the device) and display.c; the encoder's pins and
 * the clock come from the fuzz input, the display is fuzz/display_stub.c.
 *
 * Input layout:
 *   1. Start: one byte
 *        % 3:  0  blank device (SET A PIN)
 *              1  PIN 123456 set
 *              2  PIN 123456 set and <next byte> % 10 wrong PINs stored
 *        / 3 % 2:  1  no display answers at start
 *   2. Then one byte at a time:
 *        0x00-0xEF  set the encoder pins to bits 0 (A), 1 (B), 2 (switch)
 *                   (1 = open, 0 = closed), then run bits 3-7 ms
 *        0xF0 / 0xF1  one clean detent clockwise / counterclockwise
 *        0xF2  one clean press (30 ms down, 30 ms up)
 *        0xF3  the signer MCU asks for an approval, code <2 bytes> % 10050
 *        0xF4  the signer MCU cancels the approval
 *        0xF5  31 s pass (longer than the approval timeout)
 *        0xF6  the device restarts (power cycle)
 *        0xF7  the display starts or stops failing
 *        0xF8  the random generator starts or stops failing
 *        0xF9  <1 byte> % 5:
 *                0  the secure element shows an outcome (ui_show_result)
 *                1  the person types share (<byte> / 5) % 3 + 1 of a 2-of-3
 *                   backup of the device key (v0.16)
 *                2  the same, with one digit wrong
 *                3  the same, of a backup of another key
 *                4  the person opens the menu and chooses RESTORE KEY
 *        0xFA  the person enters the PIN (123456 until another one is set)
 *        0xFB  the person enters a wrong PIN (<1 byte> picks the digit)
 *        0xFC  the person chooses the code the host printed, as shown
 *        0xFD  the person chooses another code, as shown
 *        0xFE  1 s passes
 *        0xFF  25 ms pass
 *   The pins and the clock run as on the device: every millisecond the
 *   main loop calls encoder_poll(), ui_event() and ui_poll().
 *
 * The harness follows the encoder events and keeps its own model of what
 * the person entered. Besides crashes and sanitizer reports it checks:
 *   - the device unlocks only after the PIN in flash was entered (or,
 *     on a blank device, the same new PIN twice), and then accepts it;
 *   - the 10th wrong PIN in a row (counting stored ones) wipes the key
 *     store and the PIN, never earlier;
 *   - a PIN line on the screen shows at most one digit: accepted digits
 *     are hidden;
 *   - an approval starts only when the device is unlocked and idle, the
 *     code is valid, the display works and the random generator works;
 *     then the screen shows exactly the request, four different codes
 *     with the host's code among them, and the marker on the first one;
 *   - the outcome of a press is what the screen showed: UI_APPROVED only
 *     if the marker was on the host's code on the screen the person saw,
 *     UI_REJECTED only if it was on another code; a turn that the
 *     display cannot show ends the approval as UI_REJECTED;
 *   - an approval ends exactly UI_APPROVAL_TIMEOUT_MS after it started if
 *     nobody chose, and every ended approval leaves the device unlocked;
 *   - an unlocked device locks again (asks for the PIN) once nothing has
 *     happened for UI_IDLE_LOCK_MS, and never earlier (also from the
 *     menu, a backup or a restore);
 *   - an approval starts only on the READY screen, not in the menu;
 *   - every share on the screen (SHARE x OF y, NEED z) passes its check,
 *     carries the device key's tag, and any z shares of one backup give
 *     back the device seed (key backup, v0.16);
 *   - UI_RESTORED comes only from a press on a screen that showed
 *     RESTORED KEY with the marker on SAVE, and the seed it hands over is
 *     the one whose shares were typed, with the public key the screen
 *     showed.
 *
 * FUZZ_VERBOSE=1 prints the events and the screens.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "display.h"
#include "encoder.h"
#include "monocypher-ed25519.h"
#include "pin_store.h"
#include "platform.h"
#include "shamir.h"
#include "ui.h"

#define WRITABLE ((1u << KEYSTORE_SECTOR) | (1u << PIN_A_SECTOR) | (1u << PIN_B_SECTOR))

#define PIN_A_BIT  (1u << 12)
#define PIN_B_BIT  (1u << 13)
#define SWITCH_BIT (1u << 14)

#define TRACE(...) do { if (getenv("FUZZ_VERBOSE") != NULL) { fprintf(stderr, __VA_ARGS__); } } while (0)

static const char REQUEST_ID[] = "0123456789abcdef0123456789abcdef";
static const char DIGEST[] =
    "abcdef0123456789000000000000000000000000000000009876543210fedcba";
static const char TARGET[] = "production";
static const uint8_t DEFAULT_PIN[PIN_DIGITS] = { 1, 2, 3, 4, 5, 6 };

struct reader {
    const uint8_t *data;
    size_t size;
};

static uint8_t take(struct reader *reader)
{
    if (reader->size == 0u) {
        return 0u;
    }
    --reader->size;
    return *reader->data++;
}

/* --- the device -------------------------------------------------------- */

static uint32_t now;

/* --- the model --------------------------------------------------------- */

static uint8_t model_pin[PIN_DIGITS];   /* the PIN in flash */
static int model_set;
static uint32_t wrong_in_a_row;        /* failures the store must count */

static uint8_t entry[PIN_DIGITS];      /* what the person is entering */
static uint32_t entry_position;
static uint8_t first_entry[PIN_DIGITS];
static int have_first;                 /* SET A PIN done, REPEAT next */

static int approving;
static int restart_needed;            /* a restored key was saved */
static uint32_t last_activity;        /* a turn, a press or an approval */
static uint32_t host_code;
static uint32_t approval_started;
static int unlocked_before;

/* --- the key (v0.16) --------------------------------------------------- */

static const uint8_t DEVICE_SEED[SHAMIR_SECRET_BYTES] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};
static const uint8_t OTHER_SEED[SHAMIR_SECRET_BYTES] = {
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
};
static uint8_t device_public[32];

/* The secure element's key, as se_protocol.c gives it to the backup. */
int se_key_seed(uint8_t seed[32])
{
    memcpy(seed, DEVICE_SEED, SHAMIR_SECRET_BYTES);
    return 1;
}

static void public_of(uint8_t public_key[32], const uint8_t seed[32])
{
    uint8_t secret[64];
    uint8_t copy[32];

    memcpy(copy, seed, sizeof(copy));
    crypto_ed25519_key_pair(secret, public_key, copy);
}

/* A share's 74 digits (values 0-15) of a 2-of-3 backup of `seed`. */
static void reference_share(uint8_t digits[SHARE_DIGITS], const uint8_t seed[32], uint8_t x)
{
    uint8_t row[SHAMIR_SECRET_BYTES];
    uint8_t public_key[32];
    uint8_t bytes[SHARE_BYTES];
    struct share share;

    for (uint32_t i = 0u; i < sizeof(row); ++i) {
        row[i] = (uint8_t)(0x30u + 7u * i);
    }
    public_of(public_key, seed);
    share.x = x;
    share.threshold = 2u;
    share.tag[0] = public_key[0];
    share.tag[1] = public_key[1];
    shamir_share(share.y, seed, row, 2u, x);
    share_encode(bytes, &share);
    for (uint32_t i = 0u; i < SHARE_BYTES; ++i) {
        digits[2u * i] = (uint8_t)(bytes[i] >> 4);
        digits[2u * i + 1u] = (uint8_t)(bytes[i] & 15u);
    }
}

/* --- the screen -------------------------------------------------------- */

static void trace_screen(void)
{
    if (getenv("FUZZ_VERBOSE") == NULL) {
        return;
    }
    for (uint32_t line = 0u; line < DISPLAY_LINES; ++line) {
        fprintf(stderr, "  | %s\n", fuzz_display_shown[line]);
    }
}

static int same_text(const char *shown, const char *expected)
{
    char upper[DISPLAY_COLUMNS + 1u];
    uint32_t i = 0u;

    for (; expected[i] != '\0' && i < DISPLAY_COLUMNS; ++i) {
        char c = expected[i];
        upper[i] = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : c;
    }
    upper[i] = '\0';
    return strcmp(shown, upper) == 0;
}

/* "ABCD EF01 2345 6789" for 16 hex digits. */
static int shows_groups(const char *shown, const char *digits)
{
    char grouped[20];
    uint32_t out = 0u;

    for (uint32_t i = 0u; i < 16u; ++i) {
        if (i != 0u && i % 4u == 0u) {
            grouped[out++] = ' ';
        }
        grouped[out++] = digits[i];
    }
    grouped[out] = '\0';
    return same_text(shown, grouped);
}

/* The approval screen for our request is on the display. */
static int shows_request(void)
{
    char title[32];

    snprintf(title, sizeof(title), "APPROVE ID %.8s", REQUEST_ID);
    return same_text(fuzz_display_shown[0], title) &&
           same_text(fuzz_display_shown[1], "TARGET:") &&
           same_text(fuzz_display_shown[2], TARGET) &&
           fuzz_display_shown[3][0] == '\0' &&
           same_text(fuzz_display_shown[4], "DIGEST FIRST/LAST:") &&
           shows_groups(fuzz_display_shown[5], DIGEST) &&
           shows_groups(fuzz_display_shown[6], DIGEST + 48);
}

/* Reads the codes line " 4821>1937 0254 7710". Returns the number of
 * '>' markers (1 on a good screen); `marked` is the marked index. */
static int read_codes(uint32_t codes[UI_CHOICES], uint32_t *marked)
{
    const char *line = fuzz_display_shown[7];
    int markers = 0;

    if (strlen(line) != 5u * UI_CHOICES) {
        return 0;
    }
    for (uint32_t i = 0u; i < UI_CHOICES; ++i) {
        char marker = line[5u * i];
        uint32_t value = 0u;

        if (marker == '>') {
            ++markers;
            *marked = i;
        } else if (marker != ' ') {
            return 0;
        }
        for (uint32_t digit = 1u; digit <= 4u; ++digit) {
            char c = line[5u * i + digit];
            if (c < '0' || c > '9') {
                return 0;
            }
            value = value * 10u + (uint32_t)(c - '0');
        }
        codes[i] = value;
    }
    return markers;
}

/* What a press means to the person looking at the screen: 1 = approve
 * (the marker is on the host's code), 0 = reject, -1 = not a choice. */
static int screen_choice(void)
{
    uint32_t codes[UI_CHOICES];
    uint32_t marked = 0u;

    if (!shows_request() || read_codes(codes, &marked) != 1) {
        return -1;
    }
    return codes[marked] == host_code;
}

static void check_pin_hidden(void)
{
    const char *line = fuzz_display_shown[2];
    int shown_digits = 0;

    if (strncmp(line, "PIN:", 4u) != 0) {
        return;
    }
    for (const char *c = line; *c != '\0'; ++c) {
        shown_digits += *c >= '0' && *c <= '9';
    }
    FUZZ_CHECK(shown_digits <= 1, "the PIN line shows %d digits: %s", shown_digits, line);
}

/* Shares shown so far in this backup (by x), and the backup's size. */
static struct share shown_shares[SHAMIR_MAX_SHARES + 1u];
static uint32_t shown_mask;
static uint32_t shown_threshold;
static uint32_t shown_count;
static uint32_t checked_frames;     /* frames already looked at */

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/* A backup screen: its share must be good, and with enough of them the
 * seed must come back. */
static void check_share_screen(void)
{
    unsigned x, count, threshold;
    char tail;
    uint8_t digits[SHARE_DIGITS];
    uint8_t bytes[SHARE_BYTES];
    uint32_t n = 0u;
    struct share share;

    if (fuzz_display_frames == checked_frames) {
        return;     /* nothing new on the screen */
    }
    if (fuzz_display_frames != checked_frames + 1u) {
        shown_mask = 0u;    /* a frame went by unseen: start over */
    }
    checked_frames = fuzz_display_frames;
    if (sscanf(fuzz_display_shown[0], "SHARE %u OF %u, NEED %u%c", &x, &count, &threshold,
               &tail) != 3) {
        /* Any other screen ends the backup: the next one has new random
         * rows. Shares are compared frame by frame, not by title: a new
         * backup's share 1 has the same title as the last one's. */
        shown_mask = 0u;
        return;
    }
    for (uint32_t line = 1u; line <= 5u; ++line) {
        for (const char *c = fuzz_display_shown[line]; *c != '\0'; ++c) {
            if (*c == ' ') {
                continue;
            }
            FUZZ_CHECK(n < SHARE_DIGITS && hex_value(*c) >= 0, "bad share digit '%c'", *c);
            digits[n++] = (uint8_t)hex_value(*c);
        }
    }
    FUZZ_CHECK(n == SHARE_DIGITS, "a share of %u digits", n);
    for (uint32_t i = 0u; i < SHARE_BYTES; ++i) {
        bytes[i] = (uint8_t)((digits[2u * i] << 4) | digits[2u * i + 1u]);
    }
    FUZZ_CHECK(share_decode(&share, bytes), "the share on the screen fails its check");
    FUZZ_CHECK(share.x == x && share.threshold == threshold && x <= count &&
               ((threshold == 2u && count == 3u) || (threshold == 3u && count == 5u)),
               "share %u of %u, need %u: inconsistent", x, count, threshold);
    FUZZ_CHECK(share.tag[0] == device_public[0] && share.tag[1] == device_public[1],
               "the share's tag is not the device key's");
    if (x == 1u || threshold != shown_threshold || count != shown_count) {
        shown_mask = 0u;         /* a new backup */
        shown_threshold = threshold;
        shown_count = count;
    }
    shown_shares[x] = share;
    shown_mask |= 1u << x;
    TRACE("t=%u share %u of %u (need %u) checked\n", now, x, count, threshold);
    if (__builtin_popcount(shown_mask) >= (int)threshold) {
        struct share chosen[SHAMIR_MAX_SHARES];
        uint8_t seed[SHAMIR_SECRET_BYTES];
        uint32_t taken = 0u;

        /* The last `threshold` shares shown. */
        for (uint32_t i = SHAMIR_MAX_SHARES; i >= 1u && taken < threshold; --i) {
            if ((shown_mask >> i) & 1u) {
                chosen[taken++] = shown_shares[i];
            }
        }
        FUZZ_CHECK(shamir_combine(seed, chosen, threshold) &&
                   memcmp(seed, DEVICE_SEED, sizeof(seed)) == 0,
                   "%u shares do not give the device seed back", threshold);
        TRACE("t=%u %u shares give the device seed\n", now, threshold);
    }
}

/* --- the person's entry, followed from the encoder events --------------- */

static void entry_reset(void)
{
    memset(entry, 0, sizeof(entry));
    entry_position = 0u;
}

/* An event reached ui_event() while a PIN was being entered. Returns 1
 * when it completed an entry that must unlock the device, 0 when it
 * must not, -1 when it may (a new PIN while the random generator fails). */
static int follow_entry(enum encoder_event event, int *completed, int *wiping)
{
    int expect = 0;

    *completed = 0;
    *wiping = 0;
    if (event == ENCODER_CLOCKWISE) {
        entry[entry_position] = (uint8_t)((entry[entry_position] + 1u) % 10u);
    } else if (event == ENCODER_COUNTERCLOCKWISE) {
        entry[entry_position] = (uint8_t)((entry[entry_position] + 9u) % 10u);
    } else if (event == ENCODER_PRESS) {
        if (entry_position + 1u < PIN_DIGITS) {
            ++entry_position;
            return 0;
        }
        *completed = 1;
        if (model_set) {
            if (memcmp(entry, model_pin, PIN_DIGITS) == 0) {
                expect = 1;
            } else {
                ++wrong_in_a_row;
                *wiping = wrong_in_a_row >= PIN_MAX_FAILURES;
            }
        } else if (!have_first) {
            memcpy(first_entry, entry, PIN_DIGITS);
            have_first = 1;
        } else {
            have_first = 0;
            if (memcmp(entry, first_entry, PIN_DIGITS) == 0) {
                expect = fuzz_rng_fail ? -1 : 1;
            }
        }
        TRACE("PIN entry %u%u%u%u%u%u complete, expect %d\n", entry[0], entry[1],
              entry[2], entry[3], entry[4], entry[5], expect);
    }
    return expect;
}

/* --- one millisecond of the main loop ----------------------------------- */

static void restart(void);

static void tick(void)
{
    enum encoder_event event;
    enum ui_action action;
    int in_entry = !unlocked_before && !approving && !restart_needed;
    int expect = 0;
    int completed = 0;
    int wiping = 0;
    int choice = -1;
    int confirm_save = 0;
    char confirm_key[DISPLAY_COLUMNS + 1u] = "";

    ++now;
    event = encoder_poll(now);
    if (event != ENCODER_NONE) {
        TRACE("t=%u event %d\n", now, (int)event);
        last_activity = now;
    }
    if (in_entry && event != ENCODER_NONE) {
        expect = follow_entry(event, &completed, &wiping);
    }
    if (approving && event == ENCODER_PRESS) {
        choice = screen_choice();   /* what the person saw when pressing */
    }
    if (event == ENCODER_PRESS && strcmp(fuzz_display_shown[0], "RESTORED KEY") == 0 &&
        strcmp(fuzz_display_shown[4], ">SAVE") == 0 &&
        strcmp(fuzz_display_shown[5], " CANCEL") == 0) {
        confirm_save = 1;
        snprintf(confirm_key, sizeof(confirm_key), "%s", fuzz_display_shown[2]);
    }

    action = ui_event(event, now);
    if (action == UI_NONE) {
        action = ui_poll(now);
    }
    check_pin_hidden();
    check_share_screen();

    /* PIN entry. */
    if (completed) {
        if (wiping) {
            FUZZ_CHECK(action == UI_RESTART, "wrong PIN number %u did not wipe (%d)",
                       wrong_in_a_row, (int)action);
        } else {
            FUZZ_CHECK(action != UI_RESTART, "wiped after %u wrong PINs", wrong_in_a_row);
        }
        if (expect == 1) {
            FUZZ_CHECK(ui_unlocked(), "the right PIN did not unlock");
        } else if (expect == 0) {
            FUZZ_CHECK(!ui_unlocked(), "a wrong PIN unlocked");
        }
        if (ui_unlocked()) {
            if (!model_set) {
                memcpy(model_pin, entry, PIN_DIGITS);
                model_set = 1;
            }
            wrong_in_a_row = 0u;
            FUZZ_CHECK(pin_store_failures() == 0u, "failures left after the right PIN");
        } else if (model_set && action != UI_RESTART) {
            FUZZ_CHECK(pin_store_failures() == wrong_in_a_row,
                       "%u failures stored, %u wrong PINs", pin_store_failures(),
                       wrong_in_a_row);
        }
        entry_reset();
    } else if (in_entry) {
        FUZZ_CHECK(!ui_unlocked(), "unlocked without a complete PIN");
    }

    /* Approval. */
    switch (action) {
    case UI_REJECTED:
        if (approving && event != ENCODER_PRESS && event != ENCODER_NONE) {
            FUZZ_CHECK(fuzz_display_fail, "rejected by a turn, but the display works");
            approving = 0;
            break;
        }
        /* fall through */
    case UI_APPROVED:
        FUZZ_CHECK(approving && event == ENCODER_PRESS, "outcome %d without a choice",
                   (int)action);
        FUZZ_CHECK(choice != -1, "outcome %d but the screen showed no choice", (int)action);
        FUZZ_CHECK(choice == (action == UI_APPROVED),
                   "%s although the screen showed the marker on %s code",
                   action == UI_APPROVED ? "APPROVED" : "REJECTED",
                   choice ? "the host's" : "another");
        approving = 0;
        last_activity = now;
        break;
    case UI_TIMED_OUT:
        FUZZ_CHECK(approving && now - approval_started >= UI_APPROVAL_TIMEOUT_MS,
                   "timed out after %u ms", now - approval_started);
        approving = 0;
        last_activity = now;
        break;
    case UI_RESTART:
        FUZZ_CHECK(completed && wiping, "restart without the last wrong PIN");
        restart();
        return;
    case UI_RESTORED: {
        const uint8_t *seed = ui_restored_seed();
        uint8_t public_key[32];
        char shown[DISPLAY_COLUMNS + 1u];

        FUZZ_CHECK(confirm_save, "UI_RESTORED without SAVE chosen on the screen");
        FUZZ_CHECK(memcmp(seed, DEVICE_SEED, 32u) == 0 || memcmp(seed, OTHER_SEED, 32u) == 0,
                   "restored a seed whose shares were not typed");
        public_of(public_key, seed);
        snprintf(shown, sizeof(shown), "%02X%02X %02X%02X %02X%02X %02X%02X", public_key[0],
                 public_key[1], public_key[2], public_key[3], public_key[4], public_key[5],
                 public_key[6], public_key[7]);
        FUZZ_CHECK(strcmp(shown, confirm_key) == 0, "saved %s, the screen showed %s", shown,
                   confirm_key);
        ui_restore_finish(1);
        FUZZ_CHECK(!ui_unlocked() && !ui_idle(), "usable before the restart");
        restart_needed = 1;
        approving = 0;
        unlocked_before = 0;
        return;
    }
    case UI_NONE:
    default:
        break;
    }
    if (restart_needed) {
        FUZZ_CHECK(!ui_unlocked(), "unlocked while waiting for the restart");
    } else if (approving) {
        FUZZ_CHECK(now - approval_started < UI_APPROVAL_TIMEOUT_MS,
                   "approval still open after %u ms", now - approval_started);
        FUZZ_CHECK(!ui_unlocked(), "approving and idle at the same time");
    } else if (unlocked_before && !ui_unlocked()) {
        /* Idle lock: never before UI_IDLE_LOCK_MS without activity. */
        FUZZ_CHECK(now - last_activity >= UI_IDLE_LOCK_MS,
                   "locked after %u ms without activity", now - last_activity);
        TRACE("t=%u idle lock\n", now);
        entry_reset();
    } else if (ui_unlocked()) {
        FUZZ_CHECK(now - last_activity < UI_IDLE_LOCK_MS,
                   "still unlocked after %u ms without activity", now - last_activity);
    }
    unlocked_before = ui_unlocked() || approving;
}

static void run(uint32_t milliseconds)
{
    for (uint32_t i = 0u; i < milliseconds; ++i) {
        tick();
    }
}

static void set_pins(int a, int b, int open_switch)
{
    uint32_t pins = fuzz_gpiob_idr & ~(PIN_A_BIT | PIN_B_BIT | SWITCH_BIT);

    pins |= a ? PIN_A_BIT : 0u;
    pins |= b ? PIN_B_BIT : 0u;
    pins |= open_switch ? SWITCH_BIT : 0u;
    fuzz_gpiob_idr = pins;
}

static int switch_open(void)
{
    return (fuzz_gpiob_idr & SWITCH_BIT) != 0u;
}

/* One detent from rest: clockwise is A,B = 11 -> 01 -> 00 -> 10 -> 11. */
static void turn(int clockwise)
{
    static const uint8_t cw[4][2] = { { 0, 1 }, { 0, 0 }, { 1, 0 }, { 1, 1 } };
    static const uint8_t ccw[4][2] = { { 1, 0 }, { 0, 0 }, { 0, 1 }, { 1, 1 } };
    const uint8_t (*steps)[2] = clockwise ? cw : ccw;
    int open = switch_open();

    set_pins(1, 1, open);
    run(2u);
    for (uint32_t i = 0u; i < 4u; ++i) {
        set_pins(steps[i][0], steps[i][1], open);
        run(2u);
    }
}

static void press(void)
{
    set_pins(1, 1, 1);
    run(30u);
    set_pins(1, 1, 0);
    run(30u);
    set_pins(1, 1, 1);
    run(30u);
}

/* The person turns each digit from where the device has it to `pin`. */
static void enter_pin(const uint8_t pin[PIN_DIGITS])
{
    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        uint32_t position = entry_position;
        if (position >= PIN_DIGITS || unlocked_before || approving) {
            return;
        }
        for (uint32_t turns = 0u; turns < 10u && entry[position] != pin[position] &&
                                  entry_position == position && !unlocked_before; ++turns) {
            turn(1);
        }
        press();
    }
}

/* The person reads the codes on the screen and moves the marker to the
 * host's code (or to the next one). */
static void choose(int host)
{
    uint32_t codes[UI_CHOICES];
    uint32_t marked = 0u;
    uint32_t target = UI_CHOICES;

    if (!approving || !shows_request() || read_codes(codes, &marked) != 1) {
        return;
    }
    for (uint32_t i = 0u; i < UI_CHOICES; ++i) {
        if (codes[i] == host_code) {
            target = i;
        }
    }
    if (target == UI_CHOICES) {
        return;
    }
    if (!host) {
        target = (target + 1u) % UI_CHOICES;
    }
    for (uint32_t i = 0u; i < (target + UI_CHOICES - marked) % UI_CHOICES; ++i) {
        turn(1);
    }
    press();
}

/* The person types a share on the restore screen, each digit from 0 by
 * the shorter way round. */
static void type_share(const uint8_t digits[SHARE_DIGITS])
{
    if (strncmp(fuzz_display_shown[0], "RESTORE: SHARE", 14u) != 0) {
        return;
    }
    for (uint32_t i = 0u; i < SHARE_DIGITS; ++i) {
        uint32_t value = digits[i];

        for (uint32_t turns = 0u; turns < (value <= 8u ? value : 16u - value); ++turns) {
            turn(value <= 8u);
        }
        press();
    }
}

static void open_restore(void)
{
    if (!ui_idle()) {
        return;
    }
    press();
    for (uint32_t i = 0u; i < 3u; ++i) {
        turn(1);
    }
    press();
}

static void start_approval(uint32_t code)
{
    int could = unlocked_before && !approving && !restart_needed && ui_idle() &&
                code <= 9999u && !fuzz_rng_fail && fuzz_display_present && !fuzz_display_fail;
    int started = ui_approval_start(REQUEST_ID, DIGEST, TARGET, code, now);
    uint32_t codes[UI_CHOICES];
    uint32_t marked = UI_CHOICES;
    int found = 0;

    TRACE("approval start code %u -> %d\n", code, started);
    if (!could) {
        FUZZ_CHECK(!started, "approval started although it could not be shown");
        return;
    }
    FUZZ_CHECK(started, "approval refused although everything works");
    FUZZ_CHECK(shows_request(), "the screen does not show the request");
    FUZZ_CHECK(read_codes(codes, &marked) == 1 && marked == 0u,
               "bad codes line: %s", fuzz_display_shown[7]);
    for (uint32_t i = 0u; i < UI_CHOICES; ++i) {
        found += codes[i] == code;
        for (uint32_t j = 0u; j < i; ++j) {
            FUZZ_CHECK(codes[i] != codes[j], "code shown twice: %s", fuzz_display_shown[7]);
        }
    }
    FUZZ_CHECK(found == 1, "the host's code %04u is not shown once", code);
    approving = 1;
    host_code = code;
    approval_started = now;
    last_activity = now;
    unlocked_before = 1;
}

/* --- start and restart ------------------------------------------------- */

static int key_store_erased(void)
{
    const uint8_t *start = fuzz_flash(KEYSTORE_ADDRESS);
    for (uint32_t i = 0u; i < fuzz_sector_size(KEYSTORE_SECTOR); ++i) {
        if (start[i] != 0xFFu) {
            return 0;
        }
    }
    return 1;
}

static void boot(void)
{
    fuzz_reset_pin_store();
    fuzz_reset_ui_module();
    fuzz_reset_encoder();
    pin_store_init();
    (void)display_init();
    ui_init(now);
    encoder_init(now);
    entry_reset();
    have_first = 0;
    approving = 0;
    restart_needed = 0;
    unlocked_before = 0;
    last_activity = now;
    checked_frames = fuzz_display_frames;
    shown_mask = 0u;
    FUZZ_CHECK(!ui_unlocked(), "unlocked at start");
    FUZZ_CHECK(pin_store_is_set() == model_set, "PIN set %d, expected %d",
               pin_store_is_set(), model_set);
    trace_screen();
}

static void restart(void)
{
    TRACE("restart\n");
    if (wrong_in_a_row >= PIN_MAX_FAILURES) {
        FUZZ_CHECK(key_store_erased(), "wiped, but the key store is not erased");
        FUZZ_CHECK(!pin_store_is_set(), "wiped, but the PIN is still set");
        model_set = 0;
        wrong_in_a_row = 0u;
    }
    boot();
}

static void prepare(struct reader *reader)
{
    uint8_t start = take(reader);
    uint8_t mode = start % 3u;

    now = 1000u;
    fuzz_flash_writable = WRITABLE;
    fuzz_flash_arm_fault(FUZZ_FAULT_NONE, 0u, 0u);
    fuzz_rng_fail = 0;
    fuzz_rng_state = 1u;
    fuzz_reset_display();
    fuzz_display_present = (start / 3u) % 2u == 0u;
    fuzz_gpiob_idr = 0xFFFFFFFFu;

    memset(fuzz_flash(fuzz_sector_address(PIN_A_SECTOR)), 0xFF, PIN_SECTOR_SIZE);
    memset(fuzz_flash(fuzz_sector_address(PIN_B_SECTOR)), 0xFF, PIN_SECTOR_SIZE);
    /* A key store with data in it, to see whether a wipe erases it. */
    memset(fuzz_flash(KEYSTORE_ADDRESS), 0x11, fuzz_sector_size(KEYSTORE_SECTOR));

    model_set = 0;
    wrong_in_a_row = 0u;
    memcpy(model_pin, DEFAULT_PIN, PIN_DIGITS);
    fuzz_reset_pin_store();
    pin_store_init();
    if (mode != 0u) {
        uint8_t wrong[PIN_DIGITS] = { 0, 0, 0, 0, 0, 0 };
        uint32_t stored = mode == 2u ? take(reader) % PIN_MAX_FAILURES : 0u;

        FUZZ_CHECK(pin_store_set(DEFAULT_PIN) == PIN_OK, "first PIN not set");
        model_set = 1;
        for (uint32_t i = 0u; i < stored; ++i) {
            FUZZ_CHECK(pin_store_check(wrong) == PIN_WRONG, "wrong PIN %u not stored", i);
        }
        wrong_in_a_row = stored;
    }
    boot();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_flash_map();
    public_of(device_public, DEVICE_SEED);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct reader reader = { data, size };

    prepare(&reader);
    while (reader.size != 0u) {
        uint8_t byte = take(&reader);

        if (byte < 0xF0u) {
            set_pins(byte & 1u, (byte >> 1) & 1u, (byte >> 2) & 1u);
            run(byte >> 3);
            continue;
        }
        switch (byte) {
        case 0xF0: turn(1); break;
        case 0xF1: turn(0); break;
        case 0xF2: press(); break;
        case 0xF3: {
            uint32_t code = (uint32_t)take(&reader) << 8;
            code |= take(&reader);
            start_approval(code % 10050u);
            break;
        }
        case 0xF4: {
            int was = approving;
            int cancelled = ui_approval_cancel(now);
            FUZZ_CHECK(cancelled == was, "cancel returned %d, approving %d", cancelled, was);
            approving = 0;
            if (was) {
                FUZZ_CHECK(ui_unlocked(), "a cancelled approval left the device locked");
                last_activity = now;
            }
            break;
        }
        case 0xF5:
            now += 31000u;
            run(1u);
            break;
        case 0xF6:
            restart();
            break;
        case 0xF7:
            fuzz_display_fail = !fuzz_display_fail;
            break;
        case 0xF8:
            fuzz_rng_fail = !fuzz_rng_fail;
            break;
        case 0xF9: {
            uint8_t what = take(&reader);
            uint8_t digits[SHARE_DIGITS];
            uint8_t x = (uint8_t)((what / 5u) % 3u + 1u);

            switch (what % 5u) {
            case 0u:
                if (ui_idle()) {
                    ui_show_result("APPROVED", "COUNTER 1");
                }
                break;
            case 1u:
            case 2u:
                reference_share(digits, DEVICE_SEED, x);
                if (what % 5u == 2u) {
                    digits[(what / 15u) % SHARE_DIGITS] ^= 1u;
                }
                type_share(digits);
                break;
            case 3u:
                reference_share(digits, OTHER_SEED, x);
                type_share(digits);
                break;
            default:
                open_restore();
                break;
            }
            break;
        }
        case 0xFA:
            enter_pin(model_set ? model_pin : (have_first ? first_entry : DEFAULT_PIN));
            break;
        case 0xFB: {
            uint8_t wrong[PIN_DIGITS];
            uint32_t digit = take(&reader) % PIN_DIGITS;
            memcpy(wrong, model_set ? model_pin : DEFAULT_PIN, PIN_DIGITS);
            wrong[digit] = (uint8_t)((wrong[digit] + 1u) % 10u);
            enter_pin(wrong);
            break;
        }
        case 0xFC: choose(1); break;
        case 0xFD: choose(0); break;
        case 0xFE: run(1000u); break;
        default:   run(25u); break;
        }
    }
    trace_screen();
    return 0;
}
