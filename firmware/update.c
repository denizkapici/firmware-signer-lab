#include "update.h"

#include "approval.h"
#include "board.h"
#include "bootstate.h"
#include "firmware_public_key.h"
#include "flash.h"
#include "image.h"
#include "system.h"
#include "uart.h"

#define USART_SR_TC   (1u << 6)
#define MAX_CHUNK     96u     /* bytes per FWDATA line (192 hex characters) */

static uint32_t running_slot;
static uint32_t running_version;

static int transfer_open;
static uint32_t transfer_slot;
static uint32_t transfer_size;
static uint32_t transfer_offset;

static int text_equal(const char *left, const char *right)
{
    while (*left != '\0' && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

static const char *after_prefix(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (*text++ != *prefix++) {
            return 0;
        }
    }
    return text;
}

/* Canonical decimal (no sign, no leading zero), up to 10 digits. */
static const char *parse_u32(const char *text, uint32_t *value)
{
    uint64_t result = 0u;
    uint32_t digits = 0u;

    if (*text == '0' && text[1] >= '0' && text[1] <= '9') {
        return 0;
    }
    while (*text >= '0' && *text <= '9') {
        result = result * 10u + (uint32_t)(*text++ - '0');
        if (++digits > 10u || result > 0xFFFFFFFFu) {
            return 0;
        }
    }
    if (digits == 0u) {
        return 0;
    }
    *value = (uint32_t)result;
    return text;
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

static void write_slot_info(const char *label, uint32_t slot, uint32_t version)
{
    const char name[2] = { slot_name(slot), '\0' };
    uart_write(label);
    uart_write(" slot=");
    uart_write(name);
    uart_write(" version=");
    uart_write_u32(version);
}

void update_init(void)
{
    struct boot_state state;
    uint32_t base = SCB_VTOR - IMAGE_HEADER_SIZE;

    running_slot = base == SLOT_B_ADDRESS ? SLOT_B : SLOT_A;
    running_version = ((const struct image_header *)slot_address(running_slot))->image_version;

    bootstate_load(&state);
    write_slot_info("INFO FIRMWARE", running_slot, running_version);
    uart_write("\r\n");

    if (state.pending == running_slot && state.tried) {
        /* Reaching this point is the self-test: key store, counter and
         * UART are up. Make this slot the confirmed one. */
        state.active = (uint8_t)running_slot;
        state.pending = SLOT_NONE;
        state.tried = 0u;
        if (running_version > state.min_version) {
            state.min_version = running_version;
        }
        uart_write(bootstate_store(&state) ? "INFO FIRMWARE_CONFIRMED\r\n"
                                           : "WARN FIRMWARE_CONFIRM_FAILED\r\n");
    } else if (state.active == running_slot && state.pending == SLOT_NONE &&
               running_version > state.min_version) {
        /* First boot of this version: older images may no longer boot. */
        state.min_version = running_version;
        if (!bootstate_store(&state)) {
            uart_write("WARN MIN_VERSION_UPDATE_FAILED\r\n");
        }
    }
}

int update_in_progress(void)
{
    return transfer_open;
}

static void close_transfer(void)
{
    transfer_open = 0;
    transfer_size = 0u;
    transfer_offset = 0u;
}

static void command_info(void)
{
    struct boot_state state;
    bootstate_load(&state);

    write_slot_info("FWINFO", running_slot, running_version);
    uart_write(" min=");
    uart_write_u32(state.min_version);
    uart_write(" pending=");
    if (state.pending == SLOT_NONE) {
        uart_write("none");
    } else {
        const char name[2] = { slot_name(state.pending), '\0' };
        uart_write(name);
    }
    uart_write("\r\n");
}

static void command_begin(const char *arguments)
{
    uint32_t size;
    const char *end = parse_u32(arguments, &size);

    if (approval_is_pending()) {
        uart_write("ERR BUSY\r\n");
        return;
    }
    if (end == 0 || *end != '\0' || (size & 3u) != 0u ||
        size <= IMAGE_HEADER_SIZE || size > SLOT_SIZE) {
        uart_write("ERR INVALID_SIZE\r\n");
        return;
    }

    struct boot_state state;
    bootstate_load(&state);
    uint32_t target = running_slot ^ 1u;

    /* An image staged earlier but never started is withdrawn first: the
     * slot is about to be overwritten. */
    if (state.pending == target) {
        state.pending = SLOT_NONE;
        state.tried = 0u;
        if (!bootstate_store(&state)) {
            uart_write("ERR STATE_WRITE_FAILED\r\n");
            return;
        }
    }

    close_transfer();
    if (!flash_erase_sector(target == SLOT_B ? SLOT_B_SECTOR : SLOT_A_SECTOR)) {
        uart_write("ERR FLASH_ERASE_FAILED\r\n");
        return;
    }

    transfer_open = 1;
    transfer_slot = target;
    transfer_size = size;
    transfer_offset = 0u;

    const char name[2] = { slot_name(target), '\0' };
    uart_write("FWREADY slot=");
    uart_write(name);
    uart_write("\r\n");
}

static void command_data(const char *arguments)
{
    uint32_t offset;
    uint32_t words[MAX_CHUNK / 4u];
    const char *cursor = parse_u32(arguments, &offset);

    if (!transfer_open) {
        uart_write("ERR NO_TRANSFER\r\n");
        return;
    }
    if (cursor == 0 || *cursor != ' ' || offset != transfer_offset) {
        uart_write("ERR BAD_OFFSET\r\n");
        return;
    }
    ++cursor;

    uint32_t count = 0u;   /* bytes */
    while (cursor[0] != '\0') {
        int high = hex_value(cursor[0]);
        int low = cursor[1] == '\0' ? -1 : hex_value(cursor[1]);
        if (high < 0 || low < 0 || count >= MAX_CHUNK) {
            uart_write("ERR BAD_DATA\r\n");
            return;
        }
        uint32_t byte = ((uint32_t)high << 4) | (uint32_t)low;
        if ((count & 3u) == 0u) {
            words[count / 4u] = 0u;
        }
        words[count / 4u] |= byte << (8u * (count & 3u));
        ++count;
        cursor += 2;
    }

    if (count == 0u || (count & 3u) != 0u || count > transfer_size - offset) {
        uart_write("ERR BAD_DATA\r\n");
        return;
    }

    if (!flash_program_words(slot_address(transfer_slot) + offset, words, count / 4u)) {
        close_transfer();
        uart_write("ERR FLASH_WRITE_FAILED\r\n");
        return;
    }

    transfer_offset += count;
    uart_write("FWOK ");
    uart_write_u32(transfer_offset);
    uart_write("\r\n");
}

static void command_end(void)
{
    struct image_info info;
    struct boot_state state;

    if (!transfer_open) {
        uart_write("ERR NO_TRANSFER\r\n");
        return;
    }
    if (transfer_offset != transfer_size) {
        uart_write("ERR INCOMPLETE\r\n");
        return;
    }

    uint32_t slot = transfer_slot;
    close_transfer();

    /* The same checks the bootloader will make, so a bad image is refused
     * now instead of at the next boot. */
    watchdog_kick();
    enum image_status status = image_verify(
        (const uint8_t *)slot_address(slot), slot_address(slot), SLOT_SIZE,
        firmware_public_key, &info);

    bootstate_load(&state);
    if (status == IMAGE_OK && info.version < state.min_version) {
        status = IMAGE_TOO_OLD;
    }
    if (status != IMAGE_OK) {
        uart_write("ERR IMAGE ");
        uart_write(image_status_name(status));
        uart_write("\r\n");
        return;
    }

    state.pending = (uint8_t)slot;
    state.tried = 0u;
    if (!bootstate_store(&state)) {
        uart_write("ERR STATE_WRITE_FAILED\r\n");
        return;
    }

    write_slot_info("FWSTAGED", slot, info.version);
    uart_write("\r\n");
}

static void command_reboot(void)
{
    uart_write("REBOOTING\r\n");
    while ((UART4_SR & USART_SR_TC) == 0u) {
    }
    SCB_AIRCR = SCB_AIRCR_SYSRESET;
    for (;;) {
    }
}

int update_handle_command(const char *command)
{
    const char *arguments;

    if (text_equal(command, "FWINFO")) {
        command_info();
    } else if ((arguments = after_prefix(command, "FWBEGIN ")) != 0) {
        command_begin(arguments);
    } else if ((arguments = after_prefix(command, "FWDATA ")) != 0) {
        command_data(arguments);
    } else if (text_equal(command, "FWEND")) {
        command_end();
    } else if (text_equal(command, "FWABORT")) {
        close_transfer();
        uart_write("FWABORTED\r\n");
    } else if (text_equal(command, "REBOOT")) {
        if (approval_is_pending()) {
            uart_write("ERR BUSY\r\n");
        } else {
            command_reboot();
        }
    } else {
        return 0;
    }
    return 1;
}
