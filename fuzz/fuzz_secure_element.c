/*
 * Fuzz target: the secure element and the signer MCU's client for it.
 *
 * Byte 0 selects the side under test; the rest is a list of lines
 * separated by '\n'.
 *
 *   even  the secure element (se_protocol.c with keystore.c, counter.c,
 *         signer_crypto.c on simulated flash) handles each line as a
 *         request from the signer MCU. Checks: every reply is one printable
 *         line starting with "SE ", "SIG " or "ERR "; every SIG carries a
 *         valid signature by the stored key over exactly the requested
 *         fields and a counter larger than any before, already in flash
 *         (a reset now must not let it be used again).
 *
 *   odd   the signer MCU's client (secure_element.c) talks to a hostile
 *         secure element whose replies are the input lines, in order:
 *         first the INFO reply, then one reply per SIGN request. Checks:
 *         se_sign() succeeds only with a signature that verifies under the
 *         public key the client reported, and with a counter larger than
 *         the last one; nothing is read past its buffers.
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
#include "uart.h"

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

static void check_sig(const char *request, const char *reply, uint32_t *highest)
{
    char fields[MAX_LINE + 1u];
    char message[MAX_LINE + 40u];
    uint8_t signature[64];
    unsigned long counter;
    char *end;
    const char *hex;

    /* Only a well-formed SIGN request can be signed. */
    FUZZ_CHECK(strncmp(request, "SIGN ", 5) == 0, "signed a non-SIGN request: %s", request);
    snprintf(fields, sizeof(fields), "%s", request + 5);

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
               "signature does not verify for: %s", request);

    /* The value is in flash before the signature leaves the chip. */
    fuzz_reset_counter();
    (void)counter_init();
    FUZZ_CHECK(counter_value() == counter, "counter %lu not stored", counter);
    *highest = (uint32_t)counter;
}

static void run_secure_element(struct lines *input)
{
    char line[MAX_LINE + 1u];
    char reply[SE_REPLY_MAX + 1u];
    uint32_t highest = counter_value();

    while (next_line(input, line)) {
        memset(reply, 0x55, sizeof(reply));
        se_handle(line, reply, sizeof(reply));
        size_t length = strnlen(reply, sizeof(reply));
        FUZZ_CHECK(length < sizeof(reply), "reply not terminated");
        for (size_t i = 0u; i < length; ++i) {
            FUZZ_CHECK(reply[i] >= 32 && reply[i] <= 126, "non-printable reply byte");
        }
        FUZZ_CHECK(strncmp(reply, "SE ", 3) == 0 || strncmp(reply, "SIG ", 4) == 0 ||
                   strncmp(reply, "ERR ", 4) == 0, "unexpected reply: %s", reply);
        if (strncmp(reply, "SIG ", 4) == 0) {
            check_sig(line, reply, &highest);
        }
        size_t out;
        (void)fuzz_output(&out);
        FUZZ_CHECK(out == 0u, "secure element wrote outside its replies");
    }
}

/* --- the client with a hostile secure element ------------------------- */

static struct lines *hostile;

static int hostile_link(const char *request, char *reply, uint32_t reply_size)
{
    char line[MAX_LINE + 1u];

    (void)request;
    if (!next_line(hostile, line)) {
        return 0;
    }
    /* se_link_exchange() never returns a line longer than its buffer. */
    snprintf(reply, reply_size, "%s", line);
    return 1;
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
        const char *error = se_sign(ID, DIGEST, TARGET, EXPIRES, &counter, signature);
        if (error != 0) {
            FUZZ_CHECK(se_counter() == last, "failed signing changed the counter");
            continue;
        }
        char message[200];
        int length = snprintf(message, sizeof(message), "SIGNER-LAB-V3 %s %s %s %s %u",
                              ID, DIGEST, TARGET, EXPIRES, counter);
        FUZZ_CHECK(se_ready(), "signed without a key");
        FUZZ_CHECK(counter > last, "counter %u not above %u", counter, last);
        FUZZ_CHECK(crypto_ed25519_check(signature, se_public_key(),
                                        (const uint8_t *)message, (size_t)length) == 0,
                   "accepted a signature that does not verify");
        last = counter;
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
