#include "display.h"

static int present;

static void clear(display_text text)
{
    for (uint32_t line = 0u; line < DISPLAY_LINES; ++line) {
        for (uint32_t column = 0u; column <= DISPLAY_COLUMNS; ++column) {
            text[line][column] = '\0';
        }
    }
}

/* Copies up to DISPLAY_COLUMNS characters of `source`, starting at
 * `skip`, in upper case. */
static void put(display_text text, uint32_t line, const char *source, uint32_t skip)
{
    uint32_t length = 0u;

    while (length < skip && source[length] != '\0') {
        ++length;
    }
    source += length;
    for (uint32_t column = 0u; column < DISPLAY_COLUMNS && source[column] != '\0'; ++column) {
        char ch = source[column];
        text[line][column] = (ch >= 'a' && ch <= 'z') ? (char)(ch - 'a' + 'A') : ch;
    }
}

/* 16 hex digits starting at `digits` as "AAAA BBBB CCCC DDDD". */
static void put_groups(display_text text, uint32_t line, const char *digits)
{
    char grouped[20];
    uint32_t out = 0u;

    for (uint32_t i = 0u; i < 16u; ++i) {
        if (i != 0u && (i & 3u) == 0u) {
            grouped[out++] = ' ';
        }
        grouped[out++] = digits[i];
    }
    grouped[out] = '\0';
    put(text, line, grouped, 0u);
}

static uint32_t length_of(const char *text)
{
    uint32_t length = 0u;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}

int display_init(void)
{
    present = display_hardware_init();
    return present;
}

int display_present(void)
{
    return present;
}

void display_idle(void)
{
    display_text text;

    if (!present) {
        return;
    }
    clear(text);
    put(text, 0u, "SIGNER LAB", 0u);
    put(text, 2u, "READY", 0u);
    (void)display_hardware_show(text);
}

int display_request(const char *request_id, const char *digest, const char *target)
{
    display_text text;
    char id[12];

    if (!present) {
        return 1;
    }
    /* Callers pass validated fields: a 32-digit ID and a 64-digit digest. */
    if (length_of(request_id) < 8u || length_of(digest) != 64u) {
        return 0;
    }

    clear(text);
    put(text, 0u, "APPROVE?", 0u);
    put(text, 1u, "TARGET:", 0u);
    put(text, 2u, target, 0u);
    put(text, 3u, target, DISPLAY_COLUMNS);
    put(text, 4u, "DIGEST FIRST/LAST:", 0u);
    put_groups(text, 5u, digest);
    put_groups(text, 6u, digest + 48);
    id[0] = 'I';
    id[1] = 'D';
    id[2] = ' ';
    for (uint32_t i = 0u; i < 8u; ++i) {
        id[3u + i] = request_id[i];
    }
    id[11] = '\0';
    put(text, 7u, id, 0u);
    return display_hardware_show(text);
}

void display_result(const char *title, const char *detail)
{
    display_text text;

    if (!present) {
        return;
    }
    clear(text);
    put(text, 0u, title, 0u);
    if (detail != 0) {
        put(text, 2u, detail, 0u);
    }
    (void)display_hardware_show(text);
}

int display_lines(const char *const lines[DISPLAY_LINES])
{
    display_text text;

    if (!present) {
        return 1;
    }
    clear(text);
    for (uint32_t line = 0u; line < DISPLAY_LINES; ++line) {
        if (lines[line] != 0) {
            put(text, line, lines[line], 0u);
        }
    }
    return display_hardware_show(text);
}

int display_approval(const char *request_id, const char *digest, const char *target,
                     const uint16_t codes[4], uint32_t selected)
{
    display_text text;
    char title[20] = "APPROVE ID ";
    char choices[21];

    if (!present) {
        return 1;
    }
    if (length_of(request_id) < 8u || length_of(digest) != 64u) {
        return 0;
    }

    for (uint32_t i = 0u; i < 8u; ++i) {
        title[11u + i] = request_id[i];
    }
    title[19] = '\0';
    /* " 4821 1937>0254 7710": a marker, then the four digits. */
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint32_t code = codes[i];
        choices[5u * i] = i == selected ? '>' : ' ';
        for (uint32_t digit = 4u; digit != 0u; --digit) {
            choices[5u * i + digit] = (char)('0' + code % 10u);
            code /= 10u;
        }
    }
    choices[20] = '\0';

    clear(text);
    put(text, 0u, title, 0u);
    put(text, 1u, "TARGET:", 0u);
    put(text, 2u, target, 0u);
    put(text, 3u, target, DISPLAY_COLUMNS);
    put(text, 4u, "DIGEST FIRST/LAST:", 0u);
    put_groups(text, 5u, digest);
    put_groups(text, 6u, digest + 48);
    put(text, 7u, choices, 0u);
    return display_hardware_show(text);
}
