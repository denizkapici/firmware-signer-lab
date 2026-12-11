#include "secure_element.h"

#include "monocypher-ed25519.h"
#include "se_link.h"
#include "uart.h"

#define INFO_TIMEOUT_MS 300u
#define INFO_ATTEMPTS   5u
/* REQUEST and CANCEL are answered at once (the outcome comes later). */
#define REPLY_TIMEOUT_MS 1000u
/* Hashing its firmware and signing take the secure element longer. */
#define ATTEST_TIMEOUT_MS 3000u
#define COUNTER_LIMIT   0xFFFFFFFEu

static int present;
static int key_ready;
static uint8_t public_key[32];
static uint32_t counter;

/* The pending request, "<request_id> <digest> <target> <expires_at>",
 * to check the signature in the outcome against. */
static char fields[152];
static int waiting;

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
    waiting = 0;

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

static int lower_hex_text(const char *text, uint32_t length)
{
    for (uint32_t i = 0u; i < length; ++i) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return 1;
}

int se_attest(const char *nonce, char *out, uint32_t out_size)
{
    char request[48];
    char reply[SE_LINK_LINE_MAX + 1u];
    uint32_t length;

    if (out_size < 220u) {
        return 0;
    }
    if (!se_ready()) {
        (void)append(out, 0u, "NO_KEY");
        out[6] = '\0';
        return 0;
    }
    length = append(request, 0u, "ATTEST ");
    length = append(request, length, nonce);
    request[length] = '\0';
    if (!se_link_exchange(request, reply, sizeof(reply), ATTEST_TIMEOUT_MS)) {
        length = append(out, 0u, "SECURE_ELEMENT_FAILURE");
        out[length] = '\0';
        return 0;
    }
    /* "ATTESTED " 64 hex " " counter " " 128 hex */
    if (starts_with(reply, "ATTESTED ") && lower_hex_text(reply + 9, 64u) &&
        reply[73] == ' ') {
        uint32_t digits = 0u;

        while (reply[74u + digits] >= '0' && reply[74u + digits] <= '9' && digits < 10u) {
            ++digits;
        }
        if (digits != 0u && reply[74u + digits] == ' ' &&
            lower_hex_text(reply + 75u + digits, 128u) && reply[203u + digits] == '\0') {
            length = append(out, 0u, reply);
            out[length] = '\0';
            return 1;
        }
    }
    length = append(out, 0u, "SECURE_ELEMENT_FAILURE");
    out[length] = '\0';
    return 0;
}

const char *se_request(const char *request_id, const char *digest, const char *target,
                       const char *expires_at)
{
    /* "REQUEST " + 32 + 1 + 64 + 1 + 32 + 1 + 16 = 155 at most (fields are
     * validated by the caller). */
    char request[160];
    char reply[160];
    uint32_t length = 0u;

    if (!se_ready()) {
        return "NO_KEY";
    }
    waiting = 0;
    length = append(fields, length, request_id);
    fields[length++] = ' ';
    length = append(fields, length, digest);
    fields[length++] = ' ';
    length = append(fields, length, target);
    fields[length++] = ' ';
    length = append(fields, length, expires_at);
    fields[length] = '\0';

    length = append(request, 0u, "REQUEST ");
    length = append(request, length, fields);
    request[length] = '\0';

    if (!se_link_exchange(request, reply, sizeof(reply), REPLY_TIMEOUT_MS)) {
        return "SECURE_ELEMENT_FAILURE";
    }
    if (starts_with(reply, "PENDING") && reply[7] == '\0') {
        waiting = 1;
        return 0;
    }
    if (starts_with(reply, "ERR LOCKED")) {
        return "LOCKED";
    }
    if (starts_with(reply, "ERR BUSY")) {
        return "BUSY";
    }
    if (starts_with(reply, "ERR NO_KEY")) {
        return "NO_KEY";
    }
    if (starts_with(reply, "ERR UI_FAILURE")) {
        return "DISPLAY_FAILURE";
    }
    return "SECURE_ELEMENT_FAILURE";
}

static int text_equal(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

/* "SIG <counter> <signature>": checked before it leaves the device, so a
 * damaged link or a misbehaving secure element cannot produce a bad
 * approval. */
static enum se_outcome approved(const char *line, uint32_t *signed_counter,
                                uint8_t signature[64], const char **error)
{
    char message[200];
    uint32_t length;
    uint32_t value = 0u;
    const char *cursor = parse_counter(line + 4, &value);

    *error = "SECURE_ELEMENT_FAILURE";
    if (cursor == 0 || *cursor != ' ' || value <= counter || value == 0u) {
        return SE_FAILED;
    }
    cursor = parse_hex(cursor + 1, signature, 64u);
    if (cursor == 0 || *cursor != '\0') {
        return SE_FAILED;
    }

    length = append(message, 0u, "SIGNER-LAB-V3 ");
    length = append(message, length, fields);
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
        return SE_FAILED;
    }

    counter = value;
    *signed_counter = value;
    *error = 0;
    return SE_APPROVED;
}

/* The outcome a line reports, or SE_WAITING for any other line. */
static enum se_outcome outcome(const char *line, uint32_t *signed_counter,
                               uint8_t signature[64], const char **error)
{
    if (starts_with(line, "SIG ")) {
        return approved(line, signed_counter, signature, error);
    }
    if (text_equal(line, "REJECTED")) {
        return SE_REJECTED;
    }
    if (text_equal(line, "TIMEOUT")) {
        return SE_TIMED_OUT;
    }
    if (text_equal(line, "ERR COUNTER_FAILURE")) {
        *error = "COUNTER_FAILURE";
        return SE_FAILED;
    }
    if (text_equal(line, "ERR SIGNING_FAILED")) {
        *error = "SIGNING_FAILED";
        return SE_FAILED;
    }
    return SE_WAITING;
}

enum se_outcome se_poll(uint32_t *signed_counter, uint8_t signature[64], const char **error)
{
    char line[SE_LINK_LINE_MAX + 1u];

    while (waiting && se_link_receive(line, sizeof(line))) {
        enum se_outcome result = outcome(line, signed_counter, signature, error);
        if (result != SE_WAITING) {
            waiting = 0;
            return result;
        }
    }
    return SE_WAITING;
}

enum se_outcome se_cancel(uint32_t *signed_counter, uint8_t signature[64], const char **error)
{
    char line[SE_LINK_LINE_MAX + 1u];

    if (!waiting) {
        return SE_CANCELLED;
    }
    /* No flush here: the outcome may already be on its way. */
    se_link_send("CANCEL");
    while (se_link_wait(line, sizeof(line), REPLY_TIMEOUT_MS)) {
        enum se_outcome result = outcome(line, signed_counter, signature, error);
        if (result != SE_WAITING) {
            /* It came first: CANCEL gets "ERR NOT_PENDING", dropped later. */
            waiting = 0;
            return result;
        }
        if (text_equal(line, "CANCELLED") || text_equal(line, "ERR NOT_PENDING")) {
            break;
        }
    }
    /* Cancelled, or the secure element no longer knows the request (it
     * restarted) or does not answer: nothing will be signed. */
    waiting = 0;
    return SE_CANCELLED;
}
