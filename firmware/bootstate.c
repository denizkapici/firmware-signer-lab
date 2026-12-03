#include "bootstate.h"

#include "board.h"
#include "flash.h"
#include "system.h"

#define RECORD_WORDS 4u
#define RECORD_MARK  0x5Au
#define ERASED_WORD  0xFFFFFFFFu

/*
 * Record layout (4 words):
 *   0  sequence (1, 2, ...)
 *   1  0x5A << 24 | active << 16 | pending << 8 | tried
 *   2  min_version
 *   3  ~(word0 ^ word1 ^ word2)
 * A torn or partly erased record fails the check word and is ignored.
 */

struct log_sector {
    uint32_t sector;
    uint32_t address;
};

static const struct log_sector sectors[2] = {
    { BOOTSTATE_A_SECTOR, BOOTSTATE_A_ADDRESS },
    { BOOTSTATE_B_SECTOR, BOOTSTATE_B_ADDRESS },
};

#define SLOTS_PER_SECTOR (BOOTSTATE_SIZE / (4u * RECORD_WORDS))

static int scanned;
static uint32_t sequence;
static uint32_t active_log;
static uint32_t next_slot;
static struct boot_state current;

static const volatile uint32_t *record_words(uint32_t log, uint32_t slot)
{
    return (const volatile uint32_t *)(sectors[log].address +
                                       slot * 4u * RECORD_WORDS);
}

static int decode(const volatile uint32_t *words, uint32_t *seq,
                  struct boot_state *state)
{
    uint32_t w0 = words[0];
    uint32_t w1 = words[1];
    uint32_t w2 = words[2];
    uint32_t w3 = words[3];

    if (w0 == ERASED_WORD || w0 == 0u || w3 != ~(w0 ^ w1 ^ w2) ||
        (w1 >> 24) != RECORD_MARK) {
        return 0;
    }

    uint8_t active = (uint8_t)(w1 >> 16);
    uint8_t pending = (uint8_t)(w1 >> 8);
    uint8_t tried = (uint8_t)w1;
    if (active > SLOT_B || (pending > SLOT_B && pending != SLOT_NONE) ||
        tried > 1u) {
        return 0;
    }

    *seq = w0;
    state->active = active;
    state->pending = pending;
    state->tried = tried;
    state->min_version = w2;
    return 1;
}

static int erased(const volatile uint32_t *words)
{
    for (uint32_t i = 0u; i < RECORD_WORDS; ++i) {
        if (words[i] != ERASED_WORD) {
            return 0;
        }
    }
    return 1;
}

static void scan(void)
{
    uint32_t best = 0u;
    uint32_t free_slot[2] = { 0u, 0u };

    current.active = SLOT_A;
    current.pending = SLOT_NONE;
    current.tried = 0u;
    current.min_version = 0u;
    active_log = 0u;

    for (uint32_t log = 0u; log < 2u; ++log) {
        for (uint32_t slot = 0u; slot < SLOTS_PER_SECTOR; ++slot) {
            const volatile uint32_t *words = record_words(log, slot);
            struct boot_state state;
            uint32_t seq;

            if (erased(words)) {
                continue;
            }
            free_slot[log] = slot + 1u;
            if (decode(words, &seq, &state) && seq > best) {
                best = seq;
                current = state;
                active_log = log;
            }
        }
    }

    sequence = best;
    next_slot = free_slot[active_log];
    scanned = 1;
}

int bootstate_load(struct boot_state *state)
{
    if (!scanned) {
        scan();
    }
    *state = current;
    return sequence != 0u;
}

int bootstate_store(const struct boot_state *state)
{
    if (!scanned) {
        scan();
    }
    if (sequence == ERASED_WORD - 1u) {
        return 0;
    }

    uint32_t seq = sequence + 1u;
    uint32_t words[RECORD_WORDS];

    /* Never reuse a sequence number, even if the write below fails: the
     * flash may report an error after the record was in fact written, and
     * a later record with the same number would then lose to it at the
     * next boot (found by fuzz/fuzz_flash_logs.c). */
    sequence = seq;
    words[0] = seq;
    words[1] = (RECORD_MARK << 24) | ((uint32_t)state->active << 16) |
               ((uint32_t)state->pending << 8) | state->tried;
    words[2] = state->min_version;
    words[3] = ~(words[0] ^ words[1] ^ words[2]);

    watchdog_kick();
    if (next_slot < SLOTS_PER_SECTOR) {
        uint32_t address = sectors[active_log].address +
                           next_slot * 4u * RECORD_WORDS;
        ++next_slot;   /* never reuse a slot, even after a failed write */
        if (!flash_program_words(address, words, RECORD_WORDS)) {
            return 0;
        }
    } else {
        /* Sector full: continue in the other one. The old sector keeps
         * its older records until it is erased on the next rotation. */
        uint32_t other = active_log ^ 1u;
        if (!flash_erase_sector(sectors[other].sector) ||
            !flash_program_words(sectors[other].address, words, RECORD_WORDS)) {
            return 0;
        }
        active_log = other;
        next_slot = 1u;
    }

    current = *state;
    return 1;
}

uint32_t slot_address(uint32_t slot)
{
    return slot == SLOT_B ? SLOT_B_ADDRESS : SLOT_A_ADDRESS;
}

char slot_name(uint32_t slot)
{
    return slot == SLOT_B ? 'B' : 'A';
}
