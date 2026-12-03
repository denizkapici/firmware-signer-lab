#include "secure_element.h"

#include "monocypher-ed25519.h"
#include "se_link.h"
#include "uart.h"

#define INFO_TIMEOUT_MS 300u
#define INFO_ATTEMPTS   5u
/* Generous: an Ed25519 signature and a flash write on the secure element. */
#define SIGN_TIMEOUT_MS 2000u
#define COUNTER_LIMIT   0xFFFFFFFEu

static int present;
static int key_ready;
static uint8_t public_key[32];
static uint32_t counter;

static int starts_with(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (*text++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/* Exactly 2 * length lowercase hex digits, then a space or the end. */
static const char *parse_hex(const char *text, uint8_t *out, uint32_t length)
{
    for (uint32_t i = 0u; i < length; ++i) {
        int high = hex_value(text[2u * i]);
        int low = high < 0 ? -1 : hex_value(text[2u * i + 1u]);
        if (low < 0) {
            return 0;
        }
        out[i] = (uint8_t)((high << 4) | low);
    }
    text += 2u * length;
    return (*text == ' ' || *text == '\0') ? text : 0;
}

/* Canonical decimal 0..0xFFFFFFFE, then a space or the end. */
static const char *parse_counter(const char *text, uint32_t *value)
{
    uint32_t result = 0u;
    uint32_t digits = 0u;

    if (text[0] == '0' && text[1] >= '0' && text[1] <= '9') {
        return 0;
    }
    while (*text >= '0' && *text <= '9') {
        uint32_t digit = (uint32_t)(*text - '0');
        if (++digits > 10u || result > (COUNTER_LIMIT - digit) / 10u) {
            return 0;
        }
        result = result * 10u + digit;
        ++text;
    }
    if (digits == 0u || (*text != ' ' && *text != '\0')) {
        return 0;
    }
    *value = result;
    return text;
}

void se_init(void)
{
    char reply[160];
    const char *cursor = 0;
    uint32_t value = 0u;

    se_link_init();
    present = 0;
    key_ready = 0;
    counter = 0u;

    /* The secure element may still be starting (generating its key). */
    for (uint32_t attempt = 0u; attempt < INFO_ATTEMPTS && !present; ++attempt) {
        if (se_link_exchange("INFO", reply, sizeof(reply), INFO_TIMEOUT_MS) &&
            starts_with(reply, "SE ")) {
            present = 1;
        }
    }
    if (!present) {
        uart_write("WARN NO_SECURE_ELEMENT\r\n");
        return;
    }
    uart_write("INFO SECURE_ELEMENT\r\n");

    if (starts_with(reply, "SE GENERATED ")) {
        uart_write("INFO KEY_GENERATED\r\n");
        cursor = reply + 13;
        key_ready = 1;
    } else if (starts_with(reply, "SE LOADED ")) {
        uart_write("INFO KEY_LOADED\r\n");
        cursor = reply + 10;
        key_ready = 1;
    } else if (starts_with(reply, "SE CORRUPT ")) {
        uart_write("WARN KEY_CORRUPT\r\n");
        cursor = reply + 11;
    } else if (starts_with(reply, "SE FAILED ")) {
        uart_write("WARN KEY_GENERATION_FAILED\r\n");
        cursor = reply + 10;
    } else {
        uart_write("WARN SECURE_ELEMENT_FAILURE\r\n");
        return;
    }

    cursor = parse_counter(cursor, &value);
    if (cursor == 0 || *cursor != ' ') {
        key_ready = 0;
        uart_write("WARN SECURE_ELEMENT_FAILURE\r\n");
        return;
    }
    counter = value;
    ++cursor;
    if (key_ready && parse_hex(cursor, public_key, 32u) == 0) {
        key_ready = 0;
        uart_write("WARN SECURE_ELEMENT_FAILURE\r\n");
    }

    uart_write("INFO COUNTER ");
    uart_write_u32(counter);
    uart_write("\r\n");
}

int se_ready(void)
{
    return present && key_ready;
}

const uint8_t *se_public_key(void)
{
    return public_key;
}

uint32_t se_counter(void)
{
    return counter;
}

static uint32_t append(char *out, uint32_t length, const char *text)
{
    while (*text != '\0') {
        out[length++] = *text++;
    }
    return length;
}

const char *se_sign(const char *request_id, const char *digest, const char *target,
                    const char *expires_at, uint32_t *signed_counter, uint8_t signature[64])
{
    /* "SIGN " + 32 + 1 + 64 + 1 + 32 + 1 + 16 = 152 at most (fields are
     * validated by the caller). */
    char request[160];
    char reply[160];
    char message[200];
    uint32_t length = 0u;
    uint32_t value = 0u;
    const char *cursor;

    if (!se_ready()) {
        return "NO_KEY";
    }

    length = append(request, length, "SIGN ");
    length = append(request, length, request_id);
    request[length++] = ' ';
    length = append(request, length, digest);
    request[length++] = ' ';
    length = append(request, length, target);
    request[length++] = ' ';
    length = append(request, length, expires_at);
    request[length] = '\0';

    if (!se_link_exchange(request, reply, sizeof(reply), SIGN_TIMEOUT_MS)) {
        return "SECURE_ELEMENT_FAILURE";
    }
    if (starts_with(reply, "ERR NO_KEY")) {
        return "NO_KEY";
    }
    if (starts_with(reply, "ERR COUNTER_FAILURE")) {
        return "COUNTER_FAILURE";
    }
    if (starts_with(reply, "ERR SIGNING_FAILED")) {
        return "SIGNING_FAILED";
    }
    if (!starts_with(reply, "SIG ")) {
        return "SECURE_ELEMENT_FAILURE";
    }

    cursor = parse_counter(reply + 4, &value);
    if (cursor == 0 || *cursor != ' ' || value <= counter || value == 0u) {
        return "SECURE_ELEMENT_FAILURE";
    }
    cursor = parse_hex(cursor + 1, signature, 64u);
    if (cursor == 0 || *cursor != '\0') {
        return "SECURE_ELEMENT_FAILURE";
    }

    /* Check the signature before it leaves the device: a damaged link or
     * a misbehaving secure element must not produce a bad approval. */
    length = 0u;
    length = append(message, length, "SIGNER-LAB-V3 ");
    length = append(message, length, request + 5);
    message[length++] = ' ';
    {
        char digits[11];
        uint32_t count = 0u;
        uint32_t rest = value;
        do {
            digits[count++] = (char)('0' + rest % 10u);
            rest /= 10u;
        } while (rest != 0u);
        while (count != 0u) {
            message[length++] = digits[--count];
        }
    }
    if (crypto_ed25519_check(signature, public_key, (const uint8_t *)message, length) != 0) {
        return "SECURE_ELEMENT_FAILURE";
    }

    counter = value;
    *signed_counter = value;
    return 0;
}
