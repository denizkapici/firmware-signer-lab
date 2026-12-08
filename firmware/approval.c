#include "approval.h"

#include "display.h"
#include "gpio.h"
#include "secure_element.h"
#include "signer_crypto.h"
#include "system.h"
#include "uart.h"

struct pending_request {
    char request_id[SIGNER_REQUEST_ID_LENGTH + 1u];
    char digest[SIGNER_DIGEST_LENGTH + 1u];
    char target[SIGNER_TARGET_MAX_LENGTH + 1u];
    char expires_at[SIGNER_EXPIRY_MAX_LENGTH + 1u];
};

static struct pending_request request;
static int pending;
static uint32_t started_at;

static void wipe(void *data, uint32_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0u) {
        *bytes++ = 0u;
    }
}

/* Copies one space-separated field. Returns 0 if it is empty or longer
 * than capacity - 1 characters. */
static int read_field(const char **cursor, char *output, uint32_t capacity,
                      int last)
{
    uint32_t length = 0u;

    while (**cursor != '\0' && **cursor != ' ') {
        if (length >= capacity - 1u) {
            return 0;
        }
        output[length++] = *(*cursor)++;
    }
    output[length] = '\0';

    if (length == 0u) {
        return 0;
    }
    if (last) {
        return **cursor == '\0';
    }
    if (**cursor != ' ') {
        return 0;
    }
    ++(*cursor);
    return 1;
}

static void write_fields(void)
{
    uart_write(request.request_id);
    uart_write(" ");
    uart_write(request.digest);
    uart_write(" ");
    uart_write(request.target);
    uart_write(" ");
    uart_write(request.expires_at);
}

static void finish(const char *status, const char *shown)
{
    pending = 0;
    led_set(0);
    display_result(shown, 0);

    uart_write(status);
    uart_write(" ");
    write_fields();
    uart_write("\r\n");

    wipe(&request, sizeof(request));
}

/* error: the code after "ERR ", e.g. "NO_KEY". */
static void abandon(const char *error)
{
    uart_write("ERR ");
    uart_write(error);
    uart_write("\r\n");
    pending = 0;
    led_set(0);
    display_result("NOT SIGNED", error);
    wipe(&request, sizeof(request));
}

static void show_approved(uint32_t counter)
{
    char detail[20] = "COUNTER ";
    char digits[10];
    uint32_t length = 8u;
    uint32_t count = 0u;

    do {
        digits[count++] = (char)('0' + counter % 10u);
        counter /= 10u;
    } while (counter != 0u);
    while (count != 0u) {
        detail[length++] = digits[--count];
    }
    detail[length] = '\0';
    display_result("APPROVED", detail);
}

/* The person chose the host's code on the secure element, which signed;
 * the signature was checked (secure_element.h). */
static void approved(uint32_t counter, uint8_t signature[SIGNER_SIGNATURE_LENGTH])
{
    static const char hex[] = "0123456789abcdef";
    char encoded[2u * SIGNER_SIGNATURE_LENGTH + 1u];

    for (uint32_t i = 0u; i < SIGNER_SIGNATURE_LENGTH; ++i) {
        encoded[2u * i] = hex[signature[i] >> 4];
        encoded[2u * i + 1u] = hex[signature[i] & 15u];
    }
    encoded[2u * SIGNER_SIGNATURE_LENGTH] = '\0';

    pending = 0;
    led_set(0);
    show_approved(counter);

    uart_write("APPROVED3 ");
    write_fields();
    uart_write(" ");
    uart_write_u32(counter);
    uart_write(" ");
    uart_write(encoded);
    uart_write("\r\n");

    wipe(&request, sizeof(request));
    wipe(signature, SIGNER_SIGNATURE_LENGTH);
}

static void conclude(enum se_outcome outcome, uint32_t counter,
                     uint8_t signature[SIGNER_SIGNATURE_LENGTH], const char *error)
{
    switch (outcome) {
    case SE_APPROVED:
        approved(counter, signature);
        break;
    case SE_REJECTED:
        finish("REJECTED3", "REJECTED");
        break;
    case SE_TIMED_OUT:
        finish("TIMEOUT3", "TIMED OUT");
        break;
    case SE_CANCELLED:
        finish("CANCELLED3", "CANCELLED");
        break;
    case SE_FAILED:
        abandon(error != 0 ? error : "SECURE_ELEMENT_FAILURE");
        break;
    case SE_WAITING:
    default:
        break;
    }
}

int approval_is_pending(void)
{
    return pending;
}

int approval_start(const char *fields, uint32_t now)
{
    struct pending_request parsed;
    const char *cursor = fields;
    const char *error;

    if (pending) {
        return 0;
    }

    if (!read_field(&cursor, parsed.request_id,
                    sizeof(parsed.request_id), 0) ||
        !read_field(&cursor, parsed.digest, sizeof(parsed.digest), 0) ||
        !read_field(&cursor, parsed.target, sizeof(parsed.target), 0) ||
        !read_field(&cursor, parsed.expires_at,
                    sizeof(parsed.expires_at), 1) ||
        !signer_validate_request(parsed.request_id, parsed.digest,
                                     parsed.target, parsed.expires_at)) {
        return 0;
    }

    /* Show the request before it can be approved. If a display is fitted
     * but cannot show it, the request is refused. */
    if (!display_request(parsed.request_id, parsed.digest, parsed.target)) {
        uart_write("ERR DISPLAY_FAILURE\r\n");
        return 1;
    }

    /* The secure element shows it on its own display, with the codes to
     * choose from: only the person there can approve. */
    error = se_request(parsed.request_id, parsed.digest, parsed.target,
                       parsed.expires_at);
    if (error != 0) {
        uart_write("ERR ");
        uart_write(error);
        uart_write("\r\n");
        display_result("NOT SIGNED", error);
        wipe(&parsed, sizeof(parsed));
        return 1;
    }

    request = parsed;
    started_at = now;
    pending = 1;
    led_set(1);

    uart_write("PENDING3 ");
    write_fields();
    uart_write("\r\n");
    return 1;
}

int approval_cancel(void)
{
    uint8_t signature[SIGNER_SIGNATURE_LENGTH];
    uint32_t counter = 0u;
    const char *error = 0;
    enum se_outcome outcome;

    if (!pending) {
        return 0;
    }
    /* The person may have chosen just before: then that outcome stands. */
    outcome = se_cancel(&counter, signature, &error);
    conclude(outcome, counter, signature, error);
    return 1;
}

void approval_poll(uint32_t now)
{
    uint8_t signature[SIGNER_SIGNATURE_LENGTH];
    uint32_t counter = 0u;
    const char *error = 0;
    enum se_outcome outcome;

    if (!pending) {
        return;
    }

    outcome = se_poll(&counter, signature, &error);
    if (outcome == SE_WAITING &&
        (uint32_t)(now - started_at) >= APPROVAL_TIMEOUT_MS) {
        /* The secure element times out first; this covers one that does
         * not answer any more. */
        outcome = se_cancel(&counter, signature, &error);
        if (outcome == SE_CANCELLED) {
            outcome = SE_TIMED_OUT;
        }
    }
    conclude(outcome, counter, signature, error);
}
