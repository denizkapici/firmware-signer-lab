/*
 * Secure bootloader with A/B slots. It starts an application image only if
 * its Ed25519 signature is valid for the firmware signing key compiled
 * into this image and its version is not below the anti-rollback minimum.
 *
 * Boot order (state in bootstate.c):
 *   1. A pending slot that has not been tried: mark it tried, start it.
 *   2. A pending slot that was tried but never confirmed: roll back.
 *   3. The active (confirmed) slot.
 *   4. Otherwise the other slot, if valid (fallback).
 *   5. Otherwise halt.
 *
 * Deliberately simple: no interrupts, polled UART output. The watchdog is
 * started just before jumping to an application.
 */

#include <stdint.h>

#include "board.h"
#include "bootstate.h"
#include "firmware_public_key.h"
#include "image.h"
#include "system.h"

#define USART_SR_TC (1u << 6)

static void uart_init_polled(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIOCEN;
    RCC_APB1ENR |= RCC_APB1ENR_UART4EN;
    (void)RCC_AHB1ENR;
    (void)RCC_APB1ENR;

    GPIOC_MODER &= ~((3u << 20) | (3u << 22));
    GPIOC_MODER |=  ((2u << 20) | (2u << 22));
    GPIOC_AFRH &= ~((15u << 8) | (15u << 12));
    GPIOC_AFRH |=  ((8u << 8) | (8u << 12));

    UART4_CR1 = 0u;
    UART4_BRR = 0x008Bu;  /* 115200 baud at 16 MHz */
    UART4_CR1 = USART_CR1_UE | USART_CR1_TE;
}

static void put(const char *text)
{
    while (*text != '\0') {
        while ((UART4_SR & USART_SR_TXE) == 0u) {
        }
        UART4_DR = (uint8_t)*text++;
    }
}

static void put_u32(uint32_t value)
{
    char text[11];
    uint32_t position = sizeof(text) - 1u;

    text[position] = '\0';
    do {
        text[--position] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    put(&text[position]);
}

static void led_init(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIODEN;
    (void)RCC_AHB1ENR;
    GPIOD_BSRR = 1u << 28;
    GPIOD_MODER = (GPIOD_MODER & ~(3u << 24)) | (1u << 24);
}

__attribute__((noreturn))
static void halt(void)
{
    put("BOOT HALT\r\n");
    led_init();
    for (;;) {
        GPIOD_BSRR = 1u << 12;
        for (volatile uint32_t i = 0u; i < 1600000u; ++i) {
        }
        GPIOD_BSRR = 1u << 28;
        for (volatile uint32_t i = 0u; i < 1600000u; ++i) {
        }
    }
}

__attribute__((noreturn))
static void start_application(const struct image_info *info, uint32_t vectors)
{
    /* Fault hardening: start only an image that image_verify() sealed. The
     * seal is checked twice, by different instructions, so skipping one
     * comparison (or the caller's) is not enough. */
    if (info->seal != (IMAGE_SEAL ^ info->entry)) {
        halt();
    }
    /* Let the last character leave the shift register: the application
     * reconfigures the UART first thing. */
    while ((UART4_SR & USART_SR_TC) == 0u) {
    }

    /* A started image must keep the watchdog fed: if a new image hangs
     * before confirming itself, the reset brings us back here and the
     * trial is rolled back. The application reconfigures it identically. */
    watchdog_init();

    if (info->seal != (IMAGE_SEAL ^ info->entry)) {
        halt();
    }
    SCB_VTOR = vectors;
    __asm volatile ("dsb\n\tisb" ::: "memory");
    __asm volatile (
        "msr msp, %0\n\t"
        "bx %1\n\t"
        :: "r"(info->stack_pointer), "r"(info->entry) : "memory");
    __builtin_unreachable();
}

/* Verifies one slot and prints "BOOT SLOT <X> <status> version=<n>". */
static enum image_status check_slot(uint32_t slot, uint32_t min_version,
                                    struct image_info *info)
{
    enum image_status status;

    info->seal = 0u;    /* no seal left over from the other slot */
    status = image_verify((const uint8_t *)slot_address(slot), slot_address(slot),
                          SLOT_SIZE, firmware_public_key, info);
    /* OK without the seal: a skipped instruction inside image_verify fell
     * through to its OK return (the campaign found one with GCC 10, v0.18).
     * Then it is not OK. */
    if (status == IMAGE_OK && info->seal != (IMAGE_SEAL ^ info->entry)) {
        status = IMAGE_BAD_SIGNATURE;
    }
    if (status == IMAGE_OK && info->version < min_version) {
        status = IMAGE_TOO_OLD;
    }
    if (status != IMAGE_OK) {
        info->seal = 0u;    /* signed but too old: not startable either */
    }

    const char name[2] = { slot_name(slot), '\0' };
    put("BOOT SLOT ");
    put(name);
    put(" ");
    put(image_status_name(status));
    if (status == IMAGE_OK || status == IMAGE_TOO_OLD) {
        put(" version=");
        put_u32(info->version);
    }
    put("\r\n");
    return status;
}

static void report(const char *event, uint32_t slot)
{
    const char name[2] = { slot_name(slot), '\0' };
    put("BOOT ");
    put(event);
    put(" ");
    put(name);
    put("\r\n");
}

int main(void)
{
    struct boot_state state;
    struct image_info info = { 0 };

    uart_init_polled();
    put("BOOT signer-lab bootloader\r\n");
    bootstate_load(&state);

    if (state.pending != SLOT_NONE) {
        uint32_t pending = state.pending;

        if (state.tried) {
            /* The trial boot ended without a confirmation. */
            report("ROLLBACK", pending);
            state.pending = SLOT_NONE;
            state.tried = 0u;
            bootstate_store(&state);
        } else {
            report("TRY", pending);
            if (check_slot(pending, state.min_version, &info) == IMAGE_OK) {
                /* Record the attempt before starting it: if the new image
                 * never confirms, the next reset rolls back. */
                state.tried = 1u;
                if (bootstate_store(&state)) {
                    start_application(&info, slot_address(pending) + IMAGE_HEADER_SIZE);
                }
            }
            state.pending = SLOT_NONE;
            state.tried = 0u;
            bootstate_store(&state);
        }
    }

    uint32_t active = state.active;
    if (check_slot(active, state.min_version, &info) == IMAGE_OK) {
        start_application(&info, slot_address(active) + IMAGE_HEADER_SIZE);
    }

    /* The confirmed slot is unusable: start the other one if it is valid. */
    uint32_t other = active ^ 1u;
    if (check_slot(other, state.min_version, &info) == IMAGE_OK) {
        report("FALLBACK", other);
        state.active = (uint8_t)other;
        bootstate_store(&state);
        start_application(&info, slot_address(other) + IMAGE_HEADER_SIZE);
    }

    halt();
}
