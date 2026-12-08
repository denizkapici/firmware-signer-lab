/*
 * Fuzz target: the application's UART command handling, end to end.
 *
 * Runs the real protocol.c, approval.c, update.c, display.c,
 * secure_element.c, bootstate.c and image.c of the signer MCU, and the
 * real secure element (se_protocol.c, keystore.c, counter.c,
 * signer_crypto.c) behind its link, on simulated flash (the secure
 * element's key and counter sectors are distinct from the signer MCU's
 * sectors, as on the board). The person at the secure element's display
 * and encoder is the harness (fuzz/ui_stub.c). Every input starts from
 * the same freshly booted device, with the secure element unlocked.
 *
 * Input bytes are fed to protocol_feed() one by one, except:
 *   0xF8  the secure element locks (PIN not entered) or unlocks
 *   0xF9  the person chooses another code than the one shown
 *   0xFA  the secure element link goes down or comes back
 *   0xFB  the display starts or stops failing
 *   0xFC  the UART reports lost bytes (protocol_mark_overflow)
 *   0xFD  25 ms pass
 *   0xFE  the person chooses the code shown with the request
 *   0xFF  31 s pass (longer than the secure element's approval timeout)
 * Every byte also advances time by 1 ms, runs the secure element's main
 * loop (its timeout, the person's choice) and approval_poll().
 *
 * Besides crashes and sanitizer reports, the harness checks:
 *   - every answer is a complete line of printable ASCII with a known
 *     first word;
 *   - APPROVED3 only after the person chose the code shown for exactly
 *     that request; it carries a valid Ed25519 signature by the device
 *     key over exactly the fields that were PENDING3, and a counter that
 *     is larger than any before and already stored in flash;
 *   - when PENDING3 is sent, the secure element is unlocked and shows
 *     the same request with its confirmation code (signer_crypto.h);
 *   - an approval and an image transfer are never open at the same time,
 *     and the LED is on while an approval is pending;
 *   - when PENDING3 is sent, the display shows exactly that request
 *     (threat T5); if the display fails, nothing becomes pending;
 *   - no APPROVED3 while the secure element link is down, and the
 *     signer MCU reports the secure element's public key;
 *   - FWSTAGED really records the new slot as pending in the boot state;
 *   - flash is only erased or written where the firmware may write
 *     (counter logs, the inactive slot, the boot state log), and no word
 *     is programmed twice without an erase.
 *
 * FUZZ_VERBOSE=1 prints the device's answers (useful with 'reproduce').
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "approval.h"
#include "board.h"
#include "bootstate.h"
#include "counter.h"
#include "display.h"
#include "image.h"
#include "keystore.h"
#include "monocypher-ed25519.h"
#include "platform.h"
#include "protocol.h"
#include "se_protocol.h"
#include "secure_element.h"
#include "signer_crypto.h"
#include "ui.h"
#include "update.h"

#define WRITABLE_AFTER_BOOT ((1u << COUNTER_A_SECTOR) | (1u << COUNTER_B_SECTOR) | \
                             (1u << SLOT_B_SECTOR) | (1u << BOOTSTATE_A_SECTOR) | \
                             (1u << BOOTSTATE_B_SECTOR))

static uint8_t snapshot[FUZZ_FLASH_SIZE];
static int link_down;
static volatile uint32_t now;
static int person_approved;     /* the code shown was chosen for the pending request */

/* The secure element, in process: one line in, its reply queued. */
static void secure_element(const char *line)
{
    char reply[SE_REPLY_MAX + 1u];

    if (link_down) {
        return;
    }
    se_handle(line, reply, sizeof(reply), now);
    fuzz_se_link_push(reply);
}

/* One turn of the secure element's main loop. */
static void secure_element_loop(int action)
{
    char reply[SE_REPLY_MAX + 1u];

    if (action == UI_NONE) {
        action = ui_poll(now);
    }
    if (action == UI_NONE) {
        return;
    }
    se_finish((enum ui_action)action, reply, sizeof(reply));
    if (reply[0] != '\0' && !link_down) {
        fuzz_se_link_push(reply);
    }
}
static uint32_t last_counter;
static char pending_fields[256];
static int have_pending_fields;

static void boot(void)
{
    fuzz_reset_protocol();
    fuzz_reset_approval();
    fuzz_reset_update(SLOT_A_ADDRESS);
    fuzz_reset_bootstate();
    fuzz_reset_counter();
    fuzz_reset_keystore();
    fuzz_led = 0;
    fuzz_button = 0;

    fuzz_display_fail = 0;
    link_down = 0;
    fuzz_reset_ui();
    fuzz_se_link_clear();
    fuzz_se_link = secure_element;

    /* Secure element start. */
    {
        int generated = *fuzz_flash(KEYSTORE_ADDRESS) == 0xFFu;
        enum keystore_state state = keystore_init();
        (void)counter_init();
        se_protocol_init(state, generated);
    }
    /* Signer MCU start. */
    se_init();
    (void)display_init();
    update_init();
}

/* A small valid application image in slot A, version 1. */
static void install_slot_a(void)
{
    uint8_t *slot = fuzz_flash(SLOT_A_ADDRESS);
    const uint32_t header[4] = { IMAGE_MAGIC, IMAGE_HEADER_VERSION, 16u, 1u };
    const uint32_t vectors[4] = {
        IMAGE_RAM_END, SLOT_A_ADDRESS + IMAGE_HEADER_SIZE + 9u, 0u, 0u
    };

    memset(slot, 0xFF, IMAGE_HEADER_SIZE + 16u);
    memcpy(slot, header, sizeof(header));
    memset(slot + 16u, 0, IMAGE_SIGNED_HEADER - 16u);
    memcpy(slot + IMAGE_HEADER_SIZE, vectors, sizeof(vectors));
    if (!fuzz_sign_image(slot, SLOT_SIZE)) {
        abort();
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_flash_map();
    install_slot_a();

    /* First boot: the device generates its key and records min_version. */
    fuzz_flash_writable = ~0u & ~3u;
    boot();
    if (!keystore_ready() || !se_ready() || counter_value() != 0u ||
        memcmp(se_public_key(), keystore_public_key(), 32u) != 0) {
        fprintf(stderr, "fuzz_protocol: initial boot failed\n");
        abort();
    }
    memcpy(snapshot, fuzz_flash(FUZZ_FLASH_BASE), FUZZ_FLASH_SIZE);
    (void)fuzz_flash_take_dirty();
    return 0;
}

static void restore_flash(void)
{
    uint32_t dirty = fuzz_flash_take_dirty();
    for (uint32_t sector = 0u; sector < FUZZ_SECTORS; ++sector) {
        if ((dirty & (1u << sector)) != 0u) {
            uint32_t offset = fuzz_sector_address(sector) - FUZZ_FLASH_BASE;
            memcpy(fuzz_flash(fuzz_sector_address(sector)), snapshot + offset,
                   fuzz_sector_size(sector));
        }
    }
}

static int is_hex(const char *text, size_t length)
{
    for (size_t i = 0u; i < length; ++i) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

static uint8_t hex_byte(const char *text)
{
    unsigned value;
    char pair[3] = { text[0], text[1], '\0' };
    sscanf(pair, "%2x", &value);
    return (uint8_t)value;
}

static int starts_with(const char *line, const char *word)
{
    size_t length = strlen(word);
    return strncmp(line, word, length) == 0 &&
           (line[length] == ' ' || line[length] == '\0');
}

static void check_approved(const char *line)
{
    /* APPROVED3 <id> <digest> <target> <expires> <counter> <signature> */
    const char *fields = line + strlen("APPROVED3 ");
    const char *signature = strrchr(line, ' ');
    FUZZ_CHECK(signature != NULL && strlen(signature + 1) == 128u &&
               is_hex(signature + 1, 128u), "malformed signature: %s", line);

    const char *counter_text = signature - 1;
    while (counter_text > fields && counter_text[-1] != ' ') {
        --counter_text;
    }
    unsigned long counter = strtoul(counter_text, NULL, 10);

    FUZZ_CHECK(have_pending_fields, "APPROVED3 without PENDING3: %s", line);
    FUZZ_CHECK(person_approved, "APPROVED3 without the person choosing the code: %s", line);
    FUZZ_CHECK(!link_down, "APPROVED3 although the secure element is unreachable");
    size_t pending_length = strlen(pending_fields);
    FUZZ_CHECK(strncmp(fields, pending_fields, pending_length) == 0 &&
               fields[pending_length] == ' ' &&
               fields + pending_length + 1 == counter_text,
               "approved fields differ from the pending request:\n  %s\n  PENDING3 %s",
               line, pending_fields);
    FUZZ_CHECK(counter > last_counter && counter <= 0xFFFFFFFEul,
               "counter %lu not above the previous %u", counter, last_counter);
    FUZZ_CHECK(counter == counter_value(),
               "signed counter %lu but device counter is %u", counter, counter_value());

    /* The counter must already be in flash: a reset now must not let the
     * device use it again. */
    fuzz_reset_counter();
    counter_init();
    FUZZ_CHECK(counter_value() == counter, "counter %lu was not stored (flash has %u)",
               counter, counter_value());

    char message[256];
    int length = snprintf(message, sizeof(message), "SIGNER-LAB-V3 %.*s",
                          (int)(signature - fields), fields);
    uint8_t raw[64];
    for (int i = 0; i < 64; ++i) {
        raw[i] = hex_byte(signature + 1 + 2 * i);
    }
    FUZZ_CHECK(length > 0 && crypto_ed25519_check(raw, keystore_public_key(),
                                                  (const uint8_t *)message,
                                                  (size_t)length) == 0,
               "APPROVED3 signature does not verify: %s", line);

    last_counter = (uint32_t)counter;
    have_pending_fields = 0;
}

/* The display must show the request in `fields` ("<id> <digest> <target>
 * <expires>") exactly as display.h describes. */
static void check_display_shows(const char *fields)
{
    char id[33], digest[65], target[33], expires[17];
    char expected[8][22];

    FUZZ_CHECK(sscanf(fields, "%32s %64s %32s %16s", id, digest, target, expires) == 4,
               "cannot parse request fields: %s", fields);
    memset(expected, 0, sizeof(expected));
    for (char *c = target; *c != '\0'; ++c) {
        if (*c >= 'a' && *c <= 'z') {
            *c = (char)(*c - 'a' + 'A');
        }
    }
    for (char *c = id; *c != '\0'; ++c) {
        if (*c >= 'a' && *c <= 'z') {
            *c = (char)(*c - 'a' + 'A');
        }
    }
    for (char *c = digest; *c != '\0'; ++c) {
        if (*c >= 'a' && *c <= 'z') {
            *c = (char)(*c - 'a' + 'A');
        }
    }
    snprintf(expected[0], 22, "APPROVE?");
    snprintf(expected[1], 22, "TARGET:");
    snprintf(expected[2], 22, "%.21s", target);
    snprintf(expected[3], 22, "%s", strlen(target) > 21 ? target + 21 : "");
    snprintf(expected[4], 22, "DIGEST FIRST/LAST:");
    snprintf(expected[5], 22, "%.4s %.4s %.4s %.4s", digest, digest + 4, digest + 8, digest + 12);
    snprintf(expected[6], 22, "%.4s %.4s %.4s %.4s", digest + 48, digest + 52, digest + 56, digest + 60);
    snprintf(expected[7], 22, "ID %.8s", id);
    for (int line = 0; line < 8; ++line) {
        FUZZ_CHECK(strcmp(fuzz_display_shown[line], expected[line]) == 0,
                   "display line %d shows '%s', expected '%s' for %s",
                   line, fuzz_display_shown[line], expected[line], fields);
    }
}

/* The secure element shows the request in `fields`, unlocked, with the
 * code the host prints for it. */
static void check_secure_element_shows(const char *fields)
{
    char id[33], digest[65], target[33], expires[17];

    FUZZ_CHECK(sscanf(fields, "%32s %64s %32s %16s", id, digest, target, expires) == 4,
               "cannot parse request fields: %s", fields);
    FUZZ_CHECK(fuzz_ui_approving() && !fuzz_ui_locked,
               "PENDING3 but the secure element is not asking the person");
    FUZZ_CHECK(strcmp(fuzz_ui_shown[0], id) == 0 && strcmp(fuzz_ui_shown[1], digest) == 0 &&
               strcmp(fuzz_ui_shown[2], target) == 0,
               "the secure element shows another request than %s", fields);
    FUZZ_CHECK((int32_t)fuzz_ui_code == signer_confirmation_code(id, digest, target, expires),
               "the secure element shows code %u for %s", fuzz_ui_code, fields);
}

static void check_line(const char *line)
{
    static const char *const known[] = {
        "PONG", "READY", "WAITING_APPROVAL", "OK", "BUTTON", "PUBKEY",
        "COUNTER", "PENDING3", "APPROVED3", "REJECTED3", "CANCELLED3", "TIMEOUT3", "ERR",
        "FWINFO", "FWREADY", "FWOK", "FWSTAGED", "FWABORTED", "REBOOTING",
        "INFO", "WARN",
    };
    int found = 0;

    if (getenv("FUZZ_VERBOSE") != NULL) {
        fprintf(stderr, "  device: %s\n", line);
    }
    for (const char *c = line; *c != '\0'; ++c) {
        FUZZ_CHECK(*c >= 32 && *c <= 126, "non-printable byte in answer: %s", line);
    }
    for (size_t i = 0u; i < sizeof(known) / sizeof(known[0]); ++i) {
        found |= starts_with(line, known[i]);
    }
    FUZZ_CHECK(found, "unknown answer: %s", line);

    if (starts_with(line, "PENDING3")) {
        FUZZ_CHECK(approval_is_pending(), "PENDING3 but nothing pending");
        FUZZ_CHECK(!fuzz_display_fail, "PENDING3 although the display failed");
        check_display_shows(line + 9);
        FUZZ_CHECK(strlen(line) - 9u < sizeof(pending_fields), "long PENDING3");
        strcpy(pending_fields, line + 9);
        have_pending_fields = 1;
        person_approved = 0;
        check_secure_element_shows(pending_fields);
    } else if (starts_with(line, "APPROVED3")) {
        check_approved(line);
    } else if (starts_with(line, "CANCELLED3") || starts_with(line, "TIMEOUT3") ||
               starts_with(line, "REJECTED3")) {
        const char *fields = strchr(line, ' ');
        FUZZ_CHECK(have_pending_fields && fields != NULL &&
                   strcmp(fields + 1, pending_fields) == 0,
                   "%s does not match the pending request %s", line, pending_fields);
        have_pending_fields = 0;
    } else if (starts_with(line, "FWSTAGED")) {
        struct boot_state state;
        fuzz_reset_bootstate();
        bootstate_load(&state);
        FUZZ_CHECK(state.pending == SLOT_B && state.tried == 0u,
                   "FWSTAGED but boot state has pending=%u tried=%u",
                   state.pending, state.tried);
    }
}

static void check_output(void)
{
    size_t length;
    const char *output = fuzz_output(&length);
    char copy[1u << 16];

    if (length == 0u) {
        return;
    }
    FUZZ_CHECK(length >= 2u && output[length - 2] == '\r' && output[length - 1] == '\n',
               "answer is not a complete line: %.*s", (int)length, output);
    memcpy(copy, output, length + 1u);
    fuzz_output_clear();

    char *cursor = copy;
    while (*cursor != '\0') {
        char *end = strstr(cursor, "\r\n");
        FUZZ_CHECK(end != NULL, "line without CRLF");
        *end = '\0';
        FUZZ_CHECK(strchr(cursor, '\r') == NULL && strchr(cursor, '\n') == NULL,
                   "stray line break in answer");
        check_line(cursor);
        cursor = end + 2;
    }
}

static void check_state(void)
{
    FUZZ_CHECK(!(approval_is_pending() && update_in_progress()),
               "approval pending while an image transfer is open");
    FUZZ_CHECK(!approval_is_pending() || fuzz_led,
               "approval pending but the LED is off");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static volatile size_t position;

    restore_flash();
    fuzz_flash_writable = ~0u;      /* boot as after the initial one */
    fuzz_output_clear();
    boot();
    fuzz_output_clear();
    fuzz_flash_writable = WRITABLE_AFTER_BOOT;

    last_counter = counter_value();
    have_pending_fields = 0;
    person_approved = 0;
    now = 1000u;
    position = 0u;

    fuzz_reset_armed = 1;
    if (setjmp(fuzz_reset_point) != 0) {
        /* REBOOT: the device resets. Check what it said before. */
        fuzz_reset_armed = 0;
        check_output();
        return 0;
    }

    for (; position < size; ++position) {
        uint8_t byte = data[position];
        int action = UI_NONE;
        switch (byte) {
        case 0xF8: fuzz_ui_locked = !fuzz_ui_locked; break;
        case 0xF9: action = fuzz_ui_choose(0); break;
        case 0xFA: link_down = !link_down; break;
        case 0xFB: fuzz_display_fail = !fuzz_display_fail; break;
        case 0xFC: protocol_mark_overflow(); break;
        case 0xFD: now += 25u; break;
        case 0xFE:
            action = fuzz_ui_choose(1);
            person_approved |= action == UI_APPROVED;
            break;
        case 0xFF: now += 31000u; break;
        default:   protocol_feed(byte, now); break;
        }
        now += 1u;
        secure_element_loop(action);
        approval_poll(now);
        check_output();
        check_state();
    }

    fuzz_reset_armed = 0;
    return 0;
}
