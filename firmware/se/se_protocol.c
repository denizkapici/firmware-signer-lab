#include "se_protocol.h"

#include "counter.h"
#include "keystore.h"
#include "signer_crypto.h"
#include "ui.h"

static enum keystore_state key_state = KEYSTORE_FAILED;
static int key_generated;

/* The request waiting for the person's choice. */
static struct {
    char request_id[SIGNER_REQUEST_ID_LENGTH + 1u];
    char digest[SIGNER_DIGEST_LENGTH + 1u];
    char target[SIGNER_TARGET_MAX_LENGTH + 1u];
    char expires_at[SIGNER_EXPIRY_MAX_LENGTH + 1u];
} request;
static int pending;

static void wipe(void *data, uint32_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0u) {
        *bytes++ = 0u;
    }
}

void se_protocol_init(enum keystore_state state, int generated)
{
    key_state = state;
    key_generated = generated;
    pending = 0;
    wipe(&request, sizeof(request));
}

struct output {
    char *text;
    uint32_t size;
    uint32_t length;
};

static void put(struct output *out, const char *text)
{
    while (*text != '\0' && out->length + 1u < out->size) {
        out->text[out->length++] = *text++;
    }
    out->text[out->length] = '\0';
}

static void put_u32(struct output *out, uint32_t value)
{
    char digits[11];
    uint32_t count = 0u;
    char text[11];
    uint32_t length = 0u;

    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    while (count != 0u) {
        text[length++] = digits[--count];
    }
    text[length] = '\0';
    put(out, text);
}

static void put_hex(struct output *out, const uint8_t *bytes, uint32_t length)
{
    static const char hex[] = "0123456789abcdef";
    char pair[3];

    pair[2] = '\0';
    for (uint32_t i = 0u; i < length; ++i) {
        pair[0] = hex[bytes[i] >> 4];
        pair[1] = hex[bytes[i] & 15u];
        put(out, pair);
    }
}

/* Splits `line` (modified in place) at single spaces. Returns the number
 * of fields, or 0 if there is an empty field or more than `max`. */
static uint32_t split(char *line, char *fields[], uint32_t max)
{
    uint32_t count = 0u;
    char *start = line;

    for (char *c = line;; ++c) {
        if (*c == ' ' || *c == '\0') {
            int end = *c == '\0';
            if (c == start || count == max) {
                return 0u;
            }
            fields[count++] = start;
            *c = '\0';
            if (end) {
                return count;
            }
            start = c + 1;
        }
    }
}

static int text_equal(const char *a, const char *b)
{
    while (*a != '\0' && *a == *b) {
        ++a;
        ++b;
    }
    return *a == *b;
}

static void info(struct output *out)
{
    static const char *const names[] = { "FAILED", "LOADED", "CORRUPT", "FAILED" };

    put(out, "SE ");
    if (key_state == KEYSTORE_READY && key_generated) {
        put(out, "GENERATED");
    } else {
        put(out, names[key_state <= KEYSTORE_FAILED ? key_state : KEYSTORE_FAILED]);
    }
    put(out, " ");
    put_u32(out, counter_value());
    put(out, " ");
    if (keystore_ready()) {
        put_hex(out, keystore_public_key(), 32u);
    } else {
        put(out, "-");
    }
}

/* Which firmware runs here, signed with the device key (v0.15). */
static void attest(struct output *out, const char *nonce)
{
    uint8_t measurement[32];
    uint8_t signature[64];
    uint32_t counter = counter_value();

    if (!keystore_ready()) {
        put(out, "ERR NO_KEY");
        return;
    }
    se_firmware_measurement(measurement);
    if (!signer_sign_attestation(signature, keystore_seed(), nonce, measurement, counter)) {
        put(out, "ERR INVALID_REQUEST");
        return;
    }
    put(out, "ATTESTED ");
    put_hex(out, measurement, 32u);
    put(out, " ");
    put_u32(out, counter);
    put(out, " ");
    put_hex(out, signature, 64u);
}

static void copy_text(char *output, const char *text)
{
    while ((*output++ = *text++) != '\0') {
    }
}

static void request_approval(struct output *out, char *fields[], uint32_t now)
{
    int32_t code;

    if (!signer_validate_request(fields[1], fields[2], fields[3], fields[4])) {
        put(out, "ERR INVALID_REQUEST");
        return;
    }
    if (!keystore_ready()) {
        put(out, "ERR NO_KEY");
        return;
    }
    if (pending) {
        put(out, "ERR BUSY");
        return;
    }
    if (!ui_unlocked()) {
        put(out, "ERR LOCKED");
        return;
    }
    if (!ui_idle()) {
        put(out, "ERR BUSY");     /* the person is in the menu */
        return;
    }
    /* Validated above: the fields fit. */
    copy_text(request.request_id, fields[1]);
    copy_text(request.digest, fields[2]);
    copy_text(request.target, fields[3]);
    copy_text(request.expires_at, fields[4]);
    code = signer_confirmation_code(request.request_id, request.digest,
                                    request.target, request.expires_at);
    if (code < 0 ||
        !ui_approval_start(request.request_id, request.digest, request.target,
                           (uint32_t)code, now)) {
        wipe(&request, sizeof(request));
        put(out, "ERR UI_FAILURE");
        return;
    }
    pending = 1;
    put(out, "PENDING");
}

static void cancel(struct output *out, uint32_t now)
{
    if (!pending || !ui_approval_cancel(now)) {
        put(out, "ERR NOT_PENDING");
        return;
    }
    pending = 0;
    wipe(&request, sizeof(request));
    put(out, "CANCELLED");
}

/* The person chose the host's code. */
static void sign(struct output *out)
{
    uint8_t signature[SIGNER_SIGNATURE_LENGTH];
    char detail[20] = "COUNTER ";
    struct output shown = { detail, sizeof(detail), 8u };
    uint32_t counter;

    /* The counter is stored before signing: a reset can skip a value but
     * never makes the device sign two messages with the same one. */
    if (!counter_next(&counter)) {
        put(out, "ERR COUNTER_FAILURE");
        ui_show_result("NOT SIGNED", "COUNTER_FAILURE");
        return;
    }
    if (!signer_sign_approval(signature, keystore_seed(), request.request_id,
                              request.digest, request.target, request.expires_at,
                              counter)) {
        put(out, "ERR SIGNING_FAILED");
        ui_show_result("NOT SIGNED", "SIGNING_FAILED");
        return;
    }
    put(out, "SIG ");
    put_u32(out, counter);
    put(out, " ");
    put_hex(out, signature, SIGNER_SIGNATURE_LENGTH);
    wipe(signature, sizeof(signature));
    put_u32(&shown, counter);
    ui_show_result("APPROVED", detail);
}

int se_key_seed(uint8_t seed[32])
{
    const uint8_t *stored;

    if (!keystore_ready()) {
        return 0;
    }
    stored = keystore_seed();
    for (uint32_t i = 0u; i < 32u; ++i) {
        seed[i] = stored[i];
    }
    return 1;
}

/* The person chose SAVE for a restored key. The counter first: if the key
 * write then fails, nothing was lost but a range of counter values. */
static void restore(void)
{
    int saved = counter_raise(SE_RESTORE_COUNTER_FLOOR) &&
                keystore_replace(ui_restored_seed());

    key_state = keystore_ready() ? KEYSTORE_READY : KEYSTORE_FAILED;
    key_generated = 0;
    ui_restore_finish(saved);
}

void se_finish(enum ui_action action, char *reply, uint32_t reply_size)
{
    struct output out = { reply, reply_size, 0u };

    if (reply_size == 0u) {
        return;
    }
    reply[0] = '\0';
    if (action == UI_RESTORED) {
        restore();
        return;
    }
    if (!pending) {
        return;
    }
    switch (action) {
    case UI_APPROVED:
        sign(&out);
        break;
    case UI_REJECTED:
        put(&out, "REJECTED");
        break;
    case UI_TIMED_OUT:
        put(&out, "TIMEOUT");
        break;
    case UI_NONE:
    case UI_RESTART:
    case UI_RESTORED:
    default:
        return;
    }
    pending = 0;
    wipe(&request, sizeof(request));
}

void se_handle(const char *line, char *reply, uint32_t reply_size, uint32_t now)
{
    struct output out = { reply, reply_size, 0u };
    char copy[SE_LINE_MAX + 1u];
    char *fields[6];
    uint32_t length = 0u;
    uint32_t count;

    if (reply_size == 0u) {
        return;
    }
    reply[0] = '\0';
    while (line[length] != '\0') {
        if (length == SE_LINE_MAX) {
            put(&out, "ERR TOO_LONG");
            return;
        }
        copy[length] = line[length];
        ++length;
    }
    copy[length] = '\0';

    count = split(copy, fields, 6u);
    if (count == 1u && text_equal(fields[0], "INFO")) {
        info(&out);
    } else if (count >= 1u && text_equal(fields[0], "REQUEST")) {
        if (count == 5u) {
            request_approval(&out, fields, now);
        } else {
            put(&out, "ERR INVALID_REQUEST");
        }
    } else if (count == 1u && text_equal(fields[0], "CANCEL")) {
        cancel(&out, now);
    } else if (count == 2u && text_equal(fields[0], "ATTEST")) {
        attest(&out, fields[1]);
    } else {
        put(&out, "ERR UNKNOWN_COMMAND");
    }
}
