#ifndef SIGNER_BOOTSTATE_H
#define SIGNER_BOOTSTATE_H

#include <stdint.h>

/*
 * Boot state shared by the bootloader and the application, kept as an
 * append-only log of 16-byte records in flash sectors 7 and 8 (see
 * docs/secure-boot.md). Each record is a complete snapshot; the valid
 * record with the highest sequence number is the current state.
 *
 *   active       slot that is known to work (confirmed)
 *   pending      slot to try on the next boot, or SLOT_NONE
 *   tried        1 once the bootloader has started the pending slot; if
 *                the application does not confirm it before the next
 *                reset, the bootloader goes back to `active`
 *   min_version  lowest image version allowed to boot (anti-rollback)
 */

#define SLOT_A    0u
#define SLOT_B    1u
#define SLOT_NONE 0xFFu

struct boot_state {
    uint8_t active;
    uint8_t pending;
    uint8_t tried;
    uint32_t min_version;
};

/* Reads the current state. Without any valid record: active A, nothing
 * pending, min_version 0. Returns 1 if a record was found. */
int bootstate_load(struct boot_state *state);

/* Appends `state` as the newest record. Returns 1 on success. */
int bootstate_store(const struct boot_state *state);

uint32_t slot_address(uint32_t slot);
char slot_name(uint32_t slot);

#endif
