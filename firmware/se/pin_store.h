#ifndef SIGNER_SE_PIN_STORE_H
#define SIGNER_SE_PIN_STORE_H

#include <stdint.h>

/*
 * The device PIN, kept by the secure element in flash sectors 5 and 6
 * (free on this chip: the signer MCU's firmware slots are on the other
 * chip). See docs/trusted-ui.md.
 *
 * Sector layout (32-bit words):
 *   0       magic "PIN1", written last: a record without it is unused
 *   1       generation (the higher of two valid sectors is current)
 *   2-5     salt (16 random bytes)
 *   6-13    Argon2i hash of the PIN (32 bytes)
 *   14-15   unused
 *   16-     attempt log, one word per entry:
 *             ATTEMPT  written BEFORE a PIN is checked
 *             SUCCESS  (0) written after a correct PIN
 *           A torn ATTEMPT can never read as SUCCESS (its 1 bits are
 *           never cleared); a torn SUCCESS reads as one more failure.
 *
 * Failures are the ATTEMPT entries after the last SUCCESS. When they
 * reach PIN_MAX_FAILURES the key store and both PIN sectors are erased:
 * the device must then be set up and enrolled again.
 */

#define PIN_DIGITS       6u
#define PIN_MAX_FAILURES 10u

#define PIN_A_SECTOR   5u
#define PIN_A_ADDRESS  0x08020000u
#define PIN_B_SECTOR   6u
#define PIN_B_ADDRESS  0x08040000u
#define PIN_SECTOR_SIZE 0x20000u

/* Argon2i cost: 64 KB of RAM, 3 passes. */
#ifndef PIN_ARGON2_BLOCKS
#define PIN_ARGON2_BLOCKS 64u
#endif
#ifndef PIN_ARGON2_PASSES
#define PIN_ARGON2_PASSES 3u
#endif

enum pin_result {
    PIN_OK = 0,
    PIN_WRONG,      /* not the PIN; one more failure is stored */
    PIN_WIPED,      /* attempt limit reached: key and PIN erased */
    PIN_FAILURE     /* flash or RNG error (also a wipe that could not
                     * erase the key), or not allowed in this state */
};

/* Finds the current record. Call at start, BEFORE keystore_init(): a
 * device that already reached PIN_MAX_FAILURES (power lost during the
 * wipe) is wiped again here. */
void pin_store_init(void);

int pin_store_is_set(void);

/* Failed attempts since the last correct PIN. */
uint32_t pin_store_failures(void);

/* Sets the first PIN (digits 0-9). Only when no PIN is set. */
enum pin_result pin_store_set(const uint8_t pin[PIN_DIGITS]);

/* Checks a PIN. The attempt is in flash before the result is known. */
enum pin_result pin_store_check(const uint8_t pin[PIN_DIGITS]);

#endif
