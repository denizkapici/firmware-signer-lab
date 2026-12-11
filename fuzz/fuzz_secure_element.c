/*
 * Fuzz target: the secure element and the signer MCU's client for it.
 *
 * Byte 0 selects the side under test; the rest is a list of lines
 * separated by '\n'.
 *
 *   even  the secure element (se_protocol.c with keystore.c, counter.c,
 *         signer_crypto.c on simulated flash) handles each line as a
 *         request from the signer MCU, except lines that the person at its
 *         display and encoder (fuzz/ui_stub.c) acts on:
 *           !OK      chooses the code shown       !WRONG  chooses another
 *           !WAIT    lets the approval time out   !LOCK   locks or unlocks
 *           !BUSY    opens or closes the menu
 *           !RESTORE <64 hex>  saves a restored key with this seed (v0.16)
 *         Checks: every line is printable and starts with "SE ",
 *         "PENDING", "CANCELLED", "SIG ", "REJECTED", "TIMEOUT" or "ERR ";
 *         PENDING only when unlocked, with the request and its confirmation
 *         code shown; a SIG only after !OK for a pending request, with a
 *         valid signature by the stored key over exactly the requested
 *         fields and a counter larger than any before, already in flash (a
 *         reset now must not let it be used again). There is no command
 *         that signs. No PENDING while the menu is open. A saved restore
 *         leaves exactly that seed in the key store (also after a reset)
 *         and the counter at SE_RESTORE_COUNTER_FLOOR or above, and sends
 *         nothing.
 *
 *   odd   the signer MCU's client (secure_element.c) talks to a hostile
 *         secure element whose lines are the input lines, in order: the
 *         INFO reply, then for each request one reply, then lines while
 *         it waits for the outcome (and one reply to CANCEL). Checks: an
 *         approval counts only with a signature that verifies under the
 *         public key the client reported over exactly the requested
 *         fields, and with a counter larger than the last one; nothing is
 *         read past its buffers.
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "counter.h"
#include "keystore.h"
#include "monocypher-ed25519.h"
#include "platform.h"
#include "se_protocol.h"
#include "secure_element.h"
#include "signer_crypto.h"
#include "uart.h"
#include "ui.h"

#define MAX_LINE 300u

static uint8_t snapshot[FUZZ_FLASH_SIZE];

static const char ID[] = "0123456789abcdef0123456789abcdef";
static const char DIGEST[] =
    "abababababababababababababababababababababababababababababababab";
static const char TARGET[] = "production";
static const char EXPIRES[] = "1999999999";

struct lines {
    const uint8_t *data;
    size_t size;
};

/* Next line (without '\n'), at most MAX_LINE bytes. Returns 0 at the end. */
static int next_line(struct lines *input, char *line)
{
    size_t length = 0u;

    if (input->size == 0u) {
        return 0;
    }
    while (input->size != 0u) {
        uint8_t byte = *input->data++;
        --input->size;
        if (byte == '\n') {
            break;
        }
        if (length < MAX_LINE) {
            line[length++] = (char)byte;
        }
    }
    line[length] = '\0';
    return 1;
}

static void restore(void)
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

static void boot_secure_element(void)
{
    int generated = *fuzz_flash(KEYSTORE_ADDRESS) == 0xFFu;
    fuzz_reset_keystore();
    fuzz_reset_counter();
    enum keystore_state state = keystore_init();
    (void)counter_init();
    se_protocol_init(state, generated);
    fuzz_reset_ui();
    fuzz_output_clear();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_flash_map();
    fuzz_flash_writable = ~0u;
    boot_secure_element();          /* generates the key */
    if (!keystore_ready()) {
        abort();
    }
    memcpy(snapshot, fuzz_flash(FUZZ_FLASH_BASE), FUZZ_FLASH_SIZE);
    (void)fuzz_flash_take_dirty();
    return 0;
}

static int hex_byte(const char *text, uint8_t *out)
{
    unsigned value;
    char pair[3] = { text[0], text[1], '\0' };
    if (sscanf(pair, "%2x", &value) != 1) {
        return 0;
    }
    *out = (uint8_t)value;
    return 1;
}

/* --- the secure element ---------------------------------------------- */

static void check_sig(const char *fields, const char *reply, uint32_t *highest)
{
    char message[MAX_LINE + 40u];
    uint8_t signature[64];
    unsigned long counter;
    char *end;
    const char *hex;

    counter = strtoul(reply + 4, &end, 10);
    FUZZ_CHECK(*end == ' ' && counter > *highest && counter <= COUNTER_MAX,
               "counter %lu after %u", counter, *highest);
    hex = end + 1;
    FUZZ_CHECK(strlen(hex) == 128u, "signature length %zu", strlen(hex));
    for (int i = 0; i < 64; ++i) {
        FUZZ_CHECK(hex_byte(hex + 2 * i, &signature[i]), "bad hex in %s", reply);
    }

    int length = snprintf(message, sizeof(message), "SIGNER-LAB-V3 %s %lu", fields, counter);
    FUZZ_CHECK(crypto_ed25519_check(signature, keystore_public_key(),
                                    (const uint8_t *)message, (size_t)length) == 0,
               "signature does not verify for: %s", fields);

    /* The value is in flash before the signature leaves the chip. */
    fuzz_reset_counter();
    (void)counter_init();
    FUZZ_CHECK(counter_value() == counter, "counter %lu not stored", counter);
    *highest = (uint32_t)counter;
}

static void check_reply(const char *reply, size_t size)
{
    static const char *const known[] = {
        "SE ", "PENDING", "CANCELLED", "SIG ", "REJECTED", "TIMEOUT", "ERR ", "ATTESTED ",
    };
    size_t length = strnlen(reply, size);
    int found = 0;

    FUZZ_CHECK(length < size, "reply not terminated");
    for (size_t i = 0u; i < length; ++i) {
        FUZZ_CHECK(reply[i] >= 32 && reply[i] <= 126, "non-printable reply byte");
    }
    for (size_t i = 0u; i < sizeof(known) / sizeof(known[0]); ++i) {
        found |= strncmp(reply, known[i], strlen(known[i])) == 0;
    }
    FUZZ_CHECK(found, "unexpected reply: %s", reply);
}

static void run_secure_element(struct lines *input)
{
    char line[MAX_LINE + 1u];
    char reply[SE_REPLY_MAX + 1u];
    char pending[MAX_LINE + 1u] = "";   /* fields of the PENDING request */
    uint32_t highest = counter_value();
    uint32_t now = 1000u;

    while (next_line(input, line)) {
        int action = UI_NONE;
        int chose_shown = 0;

        memset(reply, 0x55, sizeof(reply));
        now += 1u;
        if (strcmp(line, "!OK") == 0) {
            action = fuzz_ui_choose(1);
            chose_shown = action == UI_APPROVED;
        } else if (strcmp(line, "!WRONG") == 0) {
            action = fuzz_ui_choose(0);
        } else if (strcmp(line, "!WAIT") == 0) {
            now += UI_APPROVAL_TIMEOUT_MS;
            action = ui_poll(now);
        } else if (strcmp(line, "!LOCK") == 0) {
            fuzz_ui_locked = !fuzz_ui_locked;
            continue;
        } else if (strcmp(line, "!BUSY") == 0) {
            fuzz_ui_busy = !fuzz_ui_busy;
            continue;
        } else if (strncmp(line, "!RESTORE ", 9) == 0) {
            int valid = strlen(line) == 9u + 64u;
            for (int i = 0; valid && i < 32; ++i) {
                valid = hex_byte(line + 9 + 2 * i, &fuzz_ui_restored[i]);
            }
            if (!valid) {
                continue;
            }
            fuzz_ui_restore_result = -1;
            /* Only a restore may write the key store. */
            fuzz_flash_writable |= 1u << KEYSTORE_SECTOR;
            se_finish(UI_RESTORED, reply, sizeof(reply));
            fuzz_flash_writable &= ~(1u << KEYSTORE_SECTOR);
            FUZZ_CHECK(reply[0] == '\0', "a restore sent: %s", reply);
            FUZZ_CHECK(fuzz_ui_restore_result != -1, "restore not finished");
            if (fuzz_ui_restore_result == 1) {
                fuzz_reset_keystore();
                fuzz_reset_counter();
                FUZZ_CHECK(keystore_init() == KEYSTORE_READY &&
                           memcmp(keystore_seed(), fuzz_ui_restored, 32u) == 0,
                           "restored seed not stored");
                (void)counter_init();
                FUZZ_CHECK(counter_value() >= SE_RESTORE_COUNTER_FLOOR &&
                           counter_value() >= highest,
                           "counter %u after a restore (before: %u)", counter_value(),
                           highest);
                highest = counter_value();
            }
            fuzz_output_clear();
            continue;
        } else {
            se_handle(line, reply, sizeof(reply), now);
            check_reply(reply, sizeof(reply));
            FUZZ_CHECK(strncmp(reply, "SIG ", 4) != 0, "signed on request: %s", line);
            if (strcmp(reply, "PENDING") == 0) {
                char id[33], digest[65], target[33], expires[17];
                FUZZ_CHECK(strncmp(line, "REQUEST ", 8) == 0 &&
                           sscanf(line + 8, "%32s %64s %32s %16s", id, digest, target,
                                  expires) == 4,
                           "PENDING for: %s", line);
                FUZZ_CHECK(fuzz_ui_approving() && !fuzz_ui_locked && !fuzz_ui_busy &&
                           strcmp(fuzz_ui_shown[0], id) == 0 &&
                           strcmp(fuzz_ui_shown[1], digest) == 0 &&
                           strcmp(fuzz_ui_shown[2], target) == 0 &&
                           (int32_t)fuzz_ui_code ==
                               signer_confirmation_code(id, digest, target, expires),
                           "PENDING but not shown with its code: %s", line);
                snprintf(pending, sizeof(pending), "%s", line + 8);
            } else if (strcmp(reply, "CANCELLED") == 0) {
                pending[0] = '\0';
            }
            goto written;
        }

        /* The outcome, sent on its own. */
        if (action == UI_NONE) {
            continue;
        }
        se_finish((enum ui_action)action, reply, sizeof(reply));
        if (reply[0] == '\0') {
            continue;
        }
        check_reply(reply, sizeof(reply));
        if (strncmp(reply, "SIG ", 4) == 0) {
            FUZZ_CHECK(chose_shown && pending[0] != '\0',
                       "SIG without the person choosing the code shown");
            check_sig(pending, reply, &highest);
        }
        pending[0] = '\0';

    written:;
        size_t out;
        (void)fuzz_output(&out);
        FUZZ_CHECK(out == 0u, "secure element wrote outside its replies");
    }
}

/* --- the client with a hostile secure element ------------------------- */

static struct lines *hostile;

/* Every line the client sends is answered with the next input line. */
static void hostile_link(const char *line)
{
    char reply[MAX_LINE + 1u];

    (void)line;
    if (next_line(hostile, reply)) {
        fuzz_se_link_push(reply);
    }
}

static void check_approval(uint32_t counter, const uint8_t signature[64], uint32_t last)
{
    char message[200];
    int length = snprintf(message, sizeof(message), "SIGNER-LAB-V3 %s %s %s %s %u",
                          ID, DIGEST, TARGET, EXPIRES, counter);
    FUZZ_CHECK(se_ready(), "approved without a key");
    FUZZ_CHECK(counter > last, "counter %u not above %u", counter, last);
    FUZZ_CHECK(crypto_ed25519_check(signature, se_public_key(),
                                    (const uint8_t *)message, (size_t)length) == 0,
               "accepted a signature that does not verify");
}

static void run_client(struct lines *input)
{
    uint8_t signature[64];
    uint32_t last;

    hostile = input;
    fuzz_se_link = hostile_link;
    se_init();
    fuzz_output_clear();
    last = se_counter();

    for (int i = 0; i < 64 && input->size != 0u; ++i) {
        uint32_t counter = 0u;
        const char *error = 0;
        enum se_outcome outcome = SE_WAITING;

        fuzz_se_link_clear();
        if (se_request(ID, DIGEST, TARGET, EXPIRES) != 0) {
            FUZZ_CHECK(se_counter() == last, "failed request changed the counter");
            continue;
        }
        /* Lines while waiting: one per poll, at most 8, then cancel. */
        for (int poll = 0; poll < 8 && outcome == SE_WAITING; ++poll) {
            char line[MAX_LINE + 1u];
            if (!next_line(input, line)) {
                break;
            }
            fuzz_se_link_push(line);
            outcome = se_poll(&counter, signature, &error);
        }
        if (outcome == SE_WAITING) {
            outcome = se_cancel(&counter, signature, &error);
        }
        if (outcome == SE_APPROVED) {
            check_approval(counter, signature, last);
            last = counter;
        } else {
            FUZZ_CHECK(se_counter() == last, "outcome %d changed the counter", (int)outcome);
            FUZZ_CHECK(outcome != SE_FAILED || error != 0, "failure without a code");
        }
    }
    fuzz_se_link = NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct lines input;

    if (size == 0u) {
        return 0;
    }
    restore();
    fuzz_flash_writable = (1u << COUNTER_A_SECTOR) | (1u << COUNTER_B_SECTOR);
    boot_secure_element();

    input.data = data + 1;
    input.size = size - 1u;
    if ((data[0] & 1u) == 0u) {
        run_secure_element(&input);
    } else {
        run_client(&input);
    }
    return 0;
}
