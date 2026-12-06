/*
 * Fuzz target: the secure element's PIN store (firmware/se/pin_store.c)
 * on simulated flash, with flash errors and power cuts.
 *
 * Input layout:
 *   1. Start: one byte
 *        0  blank chip
 *        1  PIN <6 bytes> set, then a log fill byte:
 *             0  nothing
 *             1  log almost full of SUCCESS entries (<free byte> % 4 words
 *                left), forcing a rotation to the other sector
 *             2  <count byte> % 12 ATTEMPT entries already stored
 *   2. Operations, one byte each (+ arguments):
 *        0  check the correct PIN
 *        1  check a wrong PIN <6 bytes>
 *        2  reboot
 *        3  arm a flash fault for the next operation: <kind> <keep> <mask: 4>
 *        4  set a PIN <6 bytes>
 *        5  check a PIN with an invalid digit
 *
 * Checks, also across reboots and power cuts:
 *   - a PIN check result is never returned before its attempt is in
 *     flash: the failures the store reports (also after a reboot) are
 *     never below the wrong results since the last correct PIN;
 *   - at most PIN_MAX_FAILURES - 1 results are PIN_WRONG in a row; the
 *     next wrong PIN wipes (or fails, if the key cannot be erased);
 *   - the PIN record never disappears while the key store still holds
 *     data (no key without its PIN);
 *   - the correct PIN is accepted whenever no fault is armed;
 *   - an invalid PIN changes nothing; a PIN cannot be set twice;
 *   - nothing is written outside sectors 3, 5 and 6, no word twice.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "pin_store.h"
#include "platform.h"

#define WRITABLE ((1u << KEYSTORE_SECTOR) | (1u << PIN_A_SECTOR) | (1u << PIN_B_SECTOR))
#define LOG_START_WORD 16u

#define TRACE(...) do { if (getenv("FUZZ_VERBOSE") != NULL) { fprintf(stderr, __VA_ARGS__); } } while (0)

struct reader {
    const uint8_t *data;
    size_t size;
};

static uint8_t take(struct reader *reader)
{
    if (reader->size == 0u) {
        return 0u;
    }
    --reader->size;
    return *reader->data++;
}

static void take_pin(struct reader *reader, uint8_t pin[PIN_DIGITS])
{
    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        pin[i] = (uint8_t)(take(reader) % 10u);
    }
}

/* Model. */
static uint8_t correct[PIN_DIGITS];
static int model_set;
static uint32_t wrong_in_a_row;   /* WRONG/WIPED results since the last OK */

static int sector_erased(uint32_t sector)
{
    const uint8_t *start = fuzz_flash(fuzz_sector_address(sector));
    for (uint32_t i = 0u; i < fuzz_sector_size(sector); ++i) {
        if (start[i] != 0xFFu) {
            return 0;
        }
    }
    return 1;
}

/* `after_init`: pin_store_init() just ran without a flash fault, so a
 * store at the attempt limit must have been wiped. */
static void check_state(const char *where, int after_init)
{
    if (pin_store_is_set()) {
        FUZZ_CHECK(model_set, "%s: a PIN appeared without being set", where);
        FUZZ_CHECK(pin_store_failures() >= wrong_in_a_row,
                   "%s: %u failures stored, %u wrong results seen", where,
                   pin_store_failures(), wrong_in_a_row);
        FUZZ_CHECK(!after_init || pin_store_failures() < PIN_MAX_FAILURES,
                   "%s: %u failures and not wiped", where, pin_store_failures());
    } else if (model_set) {
        /* The PIN went away: only by a wipe, which erases the key first. */
        FUZZ_CHECK(sector_erased(KEYSTORE_SECTOR),
                   "%s: PIN record gone but the key store is not erased", where);
        TRACE("%s: wiped\n", where);
        model_set = 0;
        wrong_in_a_row = 0u;
    }
}

static void reboot(void)
{
    int pending = fuzz_flash_fault_pending();

    TRACE("reboot\n");
    fuzz_reset_pin_store();
    pin_store_init();
    check_state("reboot", !(pending && !fuzz_flash_fault_pending()));
}

static void wrong_pin(uint8_t pin[PIN_DIGITS])
{
    if (memcmp(pin, correct, PIN_DIGITS) == 0) {
        pin[0] = (uint8_t)((pin[0] + 1u) % 10u);
    }
}

static void check(const uint8_t pin[PIN_DIGITS], int is_correct)
{
    int pending = fuzz_flash_fault_pending();
    uint32_t before = pin_store_failures();
    enum pin_result result = pin_store_check(pin);
    int faulty = pending && !fuzz_flash_fault_pending();

    TRACE("check %s -> %d (failures %u)\n", is_correct ? "correct" : "wrong",
          (int)result, pin_store_failures());

    switch (result) {
    case PIN_OK:
        FUZZ_CHECK(model_set && is_correct, "a wrong PIN was accepted");
        FUZZ_CHECK(pin_store_failures() == 0u, "failures after a correct PIN");
        wrong_in_a_row = 0u;
        break;
    case PIN_WRONG:
        FUZZ_CHECK(model_set && !is_correct, "the correct PIN was refused");
        ++wrong_in_a_row;
        FUZZ_CHECK(wrong_in_a_row < PIN_MAX_FAILURES,
                   "%u wrong results in a row without a wipe", wrong_in_a_row);
        break;
    case PIN_WIPED:
        FUZZ_CHECK(model_set, "wiped without a PIN");
        FUZZ_CHECK(!pin_store_is_set(), "PIN_WIPED but the PIN is still set");
        FUZZ_CHECK(before + (is_correct ? 0u : 1u) >= PIN_MAX_FAILURES,
                   "wiped after %u failures (correct PIN: %d)", before, is_correct);
        break;
    case PIN_FAILURE:
        FUZZ_CHECK(faulty || !model_set,
                   "check failed without a fault (set %d)", model_set);
        break;
    }
    check_state("check", 0);
}

static void prepare(struct reader *reader)
{
    uint8_t mode = take(reader) % 2u;

    memset(fuzz_flash(fuzz_sector_address(PIN_A_SECTOR)), 0xFF, PIN_SECTOR_SIZE);
    memset(fuzz_flash(fuzz_sector_address(PIN_B_SECTOR)), 0xFF, PIN_SECTOR_SIZE);
    /* A key store with data in it, to see whether it gets erased. */
    memset(fuzz_flash(fuzz_sector_address(KEYSTORE_SECTOR)), 0x11,
           fuzz_sector_size(KEYSTORE_SECTOR));
    fuzz_reset_pin_store();
    pin_store_init();
    model_set = 0;
    wrong_in_a_row = 0u;
    memset(correct, 0, sizeof(correct));
    if (mode == 0u) {
        return;
    }

    take_pin(reader, correct);
    FUZZ_CHECK(pin_store_set(correct) == PIN_OK, "first PIN not set");
    model_set = 1;

    uint8_t fill = take(reader) % 3u;
    uint32_t *log = (uint32_t *)fuzz_flash(PIN_A_ADDRESS) + LOG_START_WORD;
    uint32_t words = PIN_SECTOR_SIZE / 4u - LOG_START_WORD;
    if (fill == 1u) {
        uint32_t left = take(reader) % 4u;
        memset(log, 0, 4u * (words - left));       /* SUCCESS entries */
    } else if (fill == 2u) {
        uint32_t count = take(reader) % 12u;
        for (uint32_t i = 0u; i < count; ++i) {
            log[i] = 0xA5A5A5A5u;                   /* ATTEMPT entries */
        }
        wrong_in_a_row = count < PIN_MAX_FAILURES ? count : 0u;
    }
    /* The fill bypasses the firmware: start from a reboot. */
    reboot();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    fuzz_flash_map();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct reader reader = { data, size };
    static struct reader *volatile current;
    static uint8_t pending_pin[PIN_DIGITS];
    static volatile int setting;

    current = &reader;
    fuzz_flash_writable = WRITABLE;
    fuzz_flash_arm_fault(FUZZ_FAULT_NONE, 0u, 0u);
    fuzz_power_cut = 0;
    fuzz_rng_fail = 0;
    setting = 0;
    prepare(&reader);

    fuzz_reset_armed = 1;
    if (setjmp(fuzz_reset_point) != 0) {
        TRACE("power cut\n");
        fuzz_power_cut = 0;
        if (setting) {
            /* Cut while setting the first PIN: it may or may not have
             * been stored. */
            setting = 0;
            fuzz_reset_pin_store();
            pin_store_init();
            model_set = pin_store_is_set();
            memcpy(correct, pending_pin, PIN_DIGITS);
            wrong_in_a_row = 0u;
            check_state("reboot", 1);
        } else {
            reboot();
        }
    }

    while (current->size != 0u) {
        uint8_t pin[PIN_DIGITS];
        uint8_t operation = take(current) % 6u;

        switch (operation) {
        case 0:
            check(correct, model_set);
            break;
        case 1:
            take_pin(current, pin);
            wrong_pin(pin);
            check(pin, 0);
            break;
        case 2:
            reboot();
            break;
        case 3: {
            enum fuzz_fault kind = (enum fuzz_fault)(take(current) % 3u);
            uint32_t keep = take(current) % 16u;
            uint32_t mask = (uint32_t)take(current) | ((uint32_t)take(current) << 8) |
                            ((uint32_t)take(current) << 16) | ((uint32_t)take(current) << 24);
            fuzz_flash_arm_fault(kind, keep, mask);
            break;
        }
        case 4: {
            int pending = fuzz_flash_fault_pending();
            int was_set = pin_store_is_set();
            enum pin_result result;
            int faulty;

            take_pin(current, pending_pin);
            setting = !was_set;
            result = pin_store_set(pending_pin);
            setting = 0;
            faulty = pending && !fuzz_flash_fault_pending();
            if (was_set) {
                FUZZ_CHECK(result == PIN_FAILURE, "PIN set twice");
            } else if (result == PIN_OK) {
                memcpy(correct, pending_pin, PIN_DIGITS);
                model_set = 1;
                wrong_in_a_row = 0u;
            } else {
                FUZZ_CHECK(faulty, "PIN not set without a fault");
                if (pin_store_is_set()) {
                    memcpy(correct, pending_pin, PIN_DIGITS);
                    model_set = 1;
                }
            }
            check_state("set", 0);
            break;
        }
        case 5: {
            uint32_t failures = pin_store_failures();
            int was_set = pin_store_is_set();
            take_pin(current, pin);
            pin[take(current) % PIN_DIGITS] = 10u;
            FUZZ_CHECK(pin_store_check(pin) == PIN_FAILURE, "invalid PIN accepted");
            FUZZ_CHECK(pin_store_failures() == failures && pin_store_is_set() == was_set,
                       "invalid PIN changed the state");
            break;
        }
        default:
            break;
        }
    }

    fuzz_reset_armed = 0;
    return 0;
}
