#define _GNU_SOURCE
#include "platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "display.h"
#include "flash.h"
#include "gpio.h"
#include "image.h"
#include "monocypher-ed25519.h"
#include "rng.h"
#include "se_link.h"
#include "system.h"
#include "uart.h"

void fuzz_fail(const char *file, int line, const char *condition,
               const char *format, ...)
{
    va_list arguments;
    fprintf(stderr, "\n*** FIRMWARE INVARIANT BROKEN at %s:%d: %s\n*** ",
            file, line, condition);
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
    fprintf(stderr, "\n");
    abort();
}

/* --- flash ------------------------------------------------------------ */

static uint8_t *flash_memory;
static uint32_t dirty;
uint32_t fuzz_flash_writable;
int fuzz_power_cut;

static enum fuzz_fault armed_fault;
static uint32_t armed_keep;
static uint32_t armed_mask;

void fuzz_flash_map(void)
{
    if (flash_memory != NULL) {
        return;
    }
    void *memory = mmap((void *)(uintptr_t)FUZZ_FLASH_BASE, FUZZ_FLASH_SIZE,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (memory != (void *)(uintptr_t)FUZZ_FLASH_BASE) {
        perror("fuzz: cannot map simulated flash at 0x08000000");
        abort();
    }
    flash_memory = memory;
    memset(flash_memory, 0xFF, FUZZ_FLASH_SIZE);
}

uint8_t *fuzz_flash(uint32_t address)
{
    if (address < FUZZ_FLASH_BASE || address >= FUZZ_FLASH_BASE + FUZZ_FLASH_SIZE) {
        fuzz_fail(__FILE__, __LINE__, "address in flash", "address 0x%08x", address);
    }
    return flash_memory + (address - FUZZ_FLASH_BASE);
}

uint32_t fuzz_sector_address(uint32_t sector)
{
    if (sector < 4u) {
        return FUZZ_FLASH_BASE + sector * 0x4000u;
    }
    if (sector == 4u) {
        return FUZZ_FLASH_BASE + 0x10000u;
    }
    return FUZZ_FLASH_BASE + 0x20000u + (sector - 5u) * 0x20000u;
}

uint32_t fuzz_sector_size(uint32_t sector)
{
    return sector < 4u ? 0x4000u : sector == 4u ? 0x10000u : 0x20000u;
}

uint32_t fuzz_sector_of(uint32_t address)
{
    for (uint32_t sector = 0u; sector < FUZZ_SECTORS; ++sector) {
        uint32_t start = fuzz_sector_address(sector);
        if (address >= start && address - start < fuzz_sector_size(sector)) {
            return sector;
        }
    }
    return FUZZ_SECTORS;
}

uint32_t fuzz_flash_take_dirty(void)
{
    uint32_t result = dirty;
    dirty = 0u;
    return result;
}

void fuzz_flash_arm_fault(enum fuzz_fault fault, uint32_t keep, uint32_t mask)
{
    armed_fault = fault;
    armed_keep = keep;
    armed_mask = mask;
}

int fuzz_flash_fault_pending(void)
{
    return armed_fault != FUZZ_FAULT_NONE;
}

/* Returns the armed fault (and disarms it). */
static enum fuzz_fault take_fault(uint32_t *keep, uint32_t *mask)
{
    enum fuzz_fault fault = armed_fault;
    *keep = armed_keep;
    *mask = armed_mask;
    armed_fault = FUZZ_FAULT_NONE;
    return fault;
}

static int fault_result(enum fuzz_fault fault)
{
    if (fault == FUZZ_FAULT_POWER_CUT) {
        fuzz_power_cut = 1;
        fuzz_reset();
    }
    return 0;
}

int flash_erase_sector(uint32_t sector)
{
    FUZZ_CHECK(sector < FUZZ_SECTORS, "erase of sector %u", sector);
    FUZZ_CHECK((fuzz_flash_writable & (1u << sector)) != 0u,
               "firmware erased sector %u, which it must not touch here", sector);

    uint8_t *start = fuzz_flash(fuzz_sector_address(sector));
    uint32_t size = fuzz_sector_size(sector);
    uint32_t keep;
    uint32_t mask;
    enum fuzz_fault fault = take_fault(&keep, &mask);

    dirty |= 1u << sector;
    if (fault != FUZZ_FAULT_NONE) {
        uint32_t bytes = keep * 4u < size ? keep * 4u : size;
        memset(start, 0xFF, bytes);
        return fault_result(fault);
    }
    memset(start, 0xFF, size);
    return 1;
}

int flash_program_words(uint32_t address, const uint32_t *words, uint32_t count)
{
    uint32_t sector = fuzz_sector_of(address);
    FUZZ_CHECK((address & 3u) == 0u, "unaligned write at 0x%08x", address);
    FUZZ_CHECK(count != 0u, "empty write at 0x%08x", address);
    FUZZ_CHECK(sector < FUZZ_SECTORS &&
               fuzz_sector_of(address + 4u * count - 1u) == sector,
               "write of %u words at 0x%08x leaves its sector", count, address);
    FUZZ_CHECK((fuzz_flash_writable & (1u << sector)) != 0u,
               "firmware wrote to sector %u (0x%08x), which it must not touch here",
               sector, address);

    uint32_t keep;
    uint32_t mask;
    enum fuzz_fault fault = take_fault(&keep, &mask);

    dirty |= 1u << sector;
    for (uint32_t i = 0u; i < count; ++i) {
        uint8_t *target = fuzz_flash(address + 4u * i);
        uint32_t old;
        memcpy(&old, target, 4u);
        /* All firmware logs and images write only to erased words; a
         * write over data would corrupt it on the real chip. */
        FUZZ_CHECK(old == 0xFFFFFFFFu,
                   "word at 0x%08x programmed twice (old 0x%08x, new 0x%08x)",
                   address + 4u * i, old, words[i]);
        if (fault != FUZZ_FAULT_NONE && i == keep) {
            /* Partly programmed: bits in `mask` did not reach 0. */
            uint32_t partial = old & (words[i] | mask);
            memcpy(target, &partial, 4u);
            return fault_result(fault);
        }
        uint32_t value = old & words[i];
        memcpy(target, &value, 4u);
    }
    if (fault != FUZZ_FAULT_NONE) {
        return fault_result(fault);
    }
    return 1;
}

/* --- UART ----------------------------------------------------------------- */

static char output[1u << 16];
static size_t output_length;

void fuzz_output_clear(void)
{
    output_length = 0u;
    output[0] = '\0';
}

const char *fuzz_output(size_t *length)
{
    *length = output_length;
    return output;
}

void uart_write(const char *text)
{
    size_t length = strlen(text);
    FUZZ_CHECK(output_length + length < sizeof(output), "UART output overflow");
    memcpy(output + output_length, text, length);
    output_length += length;
    output[output_length] = '\0';
}

void uart_write_u32(uint32_t value)
{
    char digits[11];
    int position = 10;
    digits[position] = '\0';
    do {
        digits[--position] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    uart_write(&digits[position]);
}

/* --- GPIO, time, RNG ------------------------------------------------------ */

int fuzz_button;
int fuzz_led;
int fuzz_rng_fail;
uint32_t fuzz_rng_state = 1u;
volatile uint32_t system_milliseconds;

void led_set(int on)
{
    fuzz_led = on != 0;
}

int button_pressed(void)
{
    return fuzz_button;
}

void watchdog_kick(void)
{
}

int rng_init(void)
{
    return !fuzz_rng_fail;
}

int rng_fill(uint8_t *bytes, uint32_t length)
{
    for (uint32_t i = 0u; i < length; ++i) {
        fuzz_rng_state ^= fuzz_rng_state << 13;
        fuzz_rng_state ^= fuzz_rng_state >> 17;
        fuzz_rng_state ^= fuzz_rng_state << 5;
        bytes[i] = (uint8_t)fuzz_rng_state;
    }
    return !fuzz_rng_fail;
}

/* --- display ---------------------------------------------------------------- */

int fuzz_display_present = 1;
int fuzz_display_fail;
int fuzz_display_frames;
char fuzz_display_shown[8][22];

int display_hardware_init(void)
{
    return fuzz_display_present;
}

int display_hardware_show(const display_text text)
{
    if (fuzz_display_fail) {
        return 0;
    }
    memcpy(fuzz_display_shown, text, sizeof(fuzz_display_shown));
    ++fuzz_display_frames;
    return 1;
}

/* --- secure element link ------------------------------------------------- */

fuzz_se_link_fn fuzz_se_link;

#define LINK_QUEUE 32u
static char link_queue[LINK_QUEUE][256];
static uint32_t link_first;
static uint32_t link_count;

void fuzz_se_link_clear(void)
{
    link_first = 0u;
    link_count = 0u;
}

void fuzz_se_link_push(const char *line)
{
    if (link_count == LINK_QUEUE) {
        return;                         /* lost, as on a full buffer */
    }
    snprintf(link_queue[(link_first + link_count) % LINK_QUEUE], 256, "%s", line);
    ++link_count;
}

void se_link_init(void)
{
    fuzz_se_link_clear();
}

void se_link_send(const char *line)
{
    if (fuzz_se_link != NULL) {
        fuzz_se_link(line);
    }
}

int se_link_receive(char *line, uint32_t size)
{
    while (link_count != 0u) {
        const char *next = link_queue[link_first];
        size_t length = strlen(next);

        link_first = (link_first + 1u) % LINK_QUEUE;
        --link_count;
        if (length != 0u && length < size) {
            memcpy(line, next, length + 1u);
            return 1;
        }
    }
    return 0;
}

int se_link_wait(char *line, uint32_t size, uint32_t timeout_ms)
{
    (void)timeout_ms;
    return se_link_receive(line, size);
}

int se_link_exchange(const char *request, char *reply, uint32_t reply_size,
                     uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (reply_size < 5u) {
        return 0;
    }
    fuzz_se_link_clear();
    se_link_send(request);
    while (se_link_receive(reply, reply_size)) {
        if (strncmp(reply, "SE ", 3) == 0 || strncmp(reply, "ERR ", 4) == 0 ||
            strncmp(reply, "PENDING", 7) == 0 || strncmp(reply, "CANCELLED", 9) == 0) {
            return 1;
        }
    }
    reply[0] = '\0';
    return 0;
}

/* --- reset ---------------------------------------------------------------- */

jmp_buf fuzz_reset_point;
int fuzz_reset_armed;

void fuzz_reset(void)
{
    if (!fuzz_reset_armed) {
        fuzz_fail(__FILE__, __LINE__, "fuzz_reset_armed", "reset outside the harness");
    }
    longjmp(fuzz_reset_point, 1);
}

/* --- signed images -------------------------------------------------------- */

const uint8_t fuzz_image_seed[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};

int fuzz_sign_image(uint8_t *slot, uint32_t slot_size)
{
    static const char prefix[] = IMAGE_PREFIX;
    uint8_t message[sizeof(prefix) - 1u + 64u];
    uint8_t seed[32];
    uint8_t secret[64];
    uint8_t public_key[32];
    uint32_t size;
    crypto_sha512_ctx hash;

    memcpy(&size, slot + 8u, 4u);
    if (slot_size <= IMAGE_HEADER_SIZE || size == 0u || (size & 3u) != 0u ||
        size > slot_size - IMAGE_HEADER_SIZE) {
        return 0;
    }

    memcpy(message, prefix, sizeof(prefix) - 1u);
    crypto_sha512_init(&hash);
    crypto_sha512_update(&hash, slot, IMAGE_SIGNED_HEADER);
    crypto_sha512_update(&hash, slot + IMAGE_HEADER_SIZE, size);
    crypto_sha512_final(&hash, &message[sizeof(prefix) - 1u]);

    memcpy(seed, fuzz_image_seed, sizeof(seed));
    crypto_ed25519_key_pair(secret, public_key, seed);
    crypto_ed25519_sign(slot + IMAGE_SIGNED_HEADER, secret, message, sizeof(message));
    return 1;
}
