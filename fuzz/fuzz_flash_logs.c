/*
 * Fuzz target: the flash logs that must survive resets and power loss:
 * the approval counter (counter.c), the boot state (bootstate.c) and the
 * key store (keystore.c).
 *
 * Input layout:
 *   1. Initial contents for the two counter sectors, the two boot state
 *      sectors and the key store sector: for each, one mode byte
 *        0  erased
 *        1  the next bytes are copied to the start of the sector
 *           (length byte, then length * 8 bytes: arbitrary old data,
 *           torn records, corruption)
 *        2  the sector is full of valid, increasing entries (forces the
 *           rotation to the other sector)
 *   2. A list of operations, each one byte (+ arguments):
 *        0  counter_next()
 *        1  bootstate_store(<4 bytes: state fields>)
 *        2  reset: rescan everything as after a reboot
 *        3  arm a flash fault for the next operation:
 *           <kind> <keep> <mask: 4 bytes>
 *        4  keystore_init() with the RNG <ok|failing>
 *
 * Checks, also across resets and power cuts:
 *   - the counter never returns a value twice, and after any reset the
 *     next value is above every value already returned;
 *   - a stored boot state is read back exactly, also after a reset, unless
 *     later stores failed or were cut off (then the last successful one
 *     or one of those);
 *   - a loaded boot state is always within range;
 *   - a key store that is not erased is never replaced (no silent key
 *     change); a READY key store holds a matching key pair;
 *   - nothing is written outside the five sectors, and no word is
 *     programmed twice without an erase.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "bootstate.h"
#include "counter.h"
#include "keystore.h"
#include "monocypher-ed25519.h"
#include "platform.h"

#define LOG_SECTORS ((1u << COUNTER_A_SECTOR) | (1u << COUNTER_B_SECTOR) | \
                     (1u << BOOTSTATE_A_SECTOR) | (1u << BOOTSTATE_B_SECTOR))

/* FUZZ_VERBOSE=1 prints every operation (useful with 'reproduce'). */
#define TRACE(...) do { if (getenv("FUZZ_VERBOSE") != NULL) { fprintf(stderr, __VA_ARGS__); } } while (0)

struct reader {
    const uint8_t *data;
    size_t size;
};

static int take(struct reader *reader, uint8_t *byte)
{
    if (reader->size == 0u) {
        return 0;
    }
    *byte = *reader->data++;
    --reader->size;
    return 1;
}

static uint32_t take_u32(struct reader *reader)
{
    uint32_t value = 0u;
    uint8_t byte = 0u;
    for (int i = 0; i < 4; ++i) {
        (void)take(reader, &byte);
        value |= (uint32_t)byte << (8 * i);
    }
    return value;
}

/* Model state. */
static uint32_t highest_issued;
static struct boot_state committed;
static int committed_known;
/* Stores since the last successful one that failed or were cut off: each
 * may or may not have reached flash. */
#define MAX_MAYBE 64
static struct boot_state maybe[MAX_MAYBE];
static int maybe_count;
static int maybe_overflow;

static void fill_full(uint32_t sector, uint32_t first, int counter_log)
{
    uint8_t *start = fuzz_flash(fuzz_sector_address(sector));
    uint32_t size = fuzz_sector_size(sector);

    if (counter_log) {
        for (uint32_t offset = 0u; offset < size; offset += 8u) {
            uint32_t words[2] = { first, ~first };
            memcpy(start + offset, words, 8u);
            if (first < 0xFFFFFFFDu) {
                ++first;
            }
        }
    } else {
        for (uint32_t offset = 0u; offset < size; offset += 16u) {
            uint32_t words[4] = { first, (0x5Au << 24) | (SLOT_NONE << 8), 0u, 0u };
            words[3] = ~(words[0] ^ words[1] ^ words[2]);
            memcpy(start + offset, words, 16u);
            if (first < 0xFFFFFFFDu) {
                ++first;
            }
        }
    }
}

static void prepare_sector(struct reader *reader, uint32_t sector, int counter_log)
{
    uint8_t mode = 0u;
    uint8_t length = 0u;
    uint8_t *start = fuzz_flash(fuzz_sector_address(sector));

    memset(start, 0xFF, fuzz_sector_size(sector));
    (void)take(reader, &mode);
    switch (mode % 3u) {
    case 1:
        (void)take(reader, &length);
        for (uint32_t i = 0u; i < 8u * length; ++i) {
            if (!take(reader, &start[i])) {
                break;
            }
        }
        break;
    case 2:
        fill_full(sector, 1u + take_u32(reader) % 1000u, counter_log);
        break;
    default:
        break;
    }
}

static void check_boot_state(const struct boot_state *state)
{
    FUZZ_CHECK(state->active <= SLOT_B, "active slot %u", state->active);
    FUZZ_CHECK(state->pending <= SLOT_B || state->pending == SLOT_NONE,
               "pending slot %u", state->pending);
    FUZZ_CHECK(state->tried <= 1u, "tried %u", state->tried);
}

static int same_state(const struct boot_state *a, const struct boot_state *b)
{
    return a->active == b->active && a->pending == b->pending &&
           a->tried == b->tried && a->min_version == b->min_version;
}

/* Everything a reset clears, then the scans the firmware does at boot. */
static void reboot(void)
{
    struct boot_state state;

    fuzz_reset_counter();
    fuzz_reset_bootstate();
    counter_init();

    FUZZ_CHECK(counter_value() >= highest_issued,
               "after a reset the counter is %u, but %u was already used",
               counter_value(), highest_issued);

    bootstate_load(&state);
    TRACE("reboot: counter=%u boot state active=%u pending=%u tried=%u min=%u\n",
          counter_value(), state.active, state.pending, state.tried, state.min_version);
    check_boot_state(&state);
    int possible = maybe_overflow || !committed_known || same_state(&state, &committed);
    for (int i = 0; i < maybe_count; ++i) {
        possible |= same_state(&state, &maybe[i]);
    }
    FUZZ_CHECK(possible,
               "boot state after reset is neither the last stored one nor a later "
               "interrupted store (got active=%u pending=%u tried=%u min=%u)",
               state.active, state.pending, state.tried, state.min_version);
    /* Whatever the device reads now is what it will keep using. */
    if (committed_known || maybe_count != 0 || maybe_overflow) {
        committed = state;
        committed_known = 1;
    }
    maybe_count = 0;
    maybe_overflow = 0;
}

static void op_counter(void)
{
    uint32_t next = 0u;
    uint32_t before = counter_value();

    int ok = counter_next(&next);
    TRACE("counter_next -> %s %u\n", ok ? "ok" : "failed", next);
    if (ok) {
        FUZZ_CHECK(next > highest_issued && next > before,
                   "counter returned %u after %u (highest issued %u)",
                   next, before, highest_issued);
        FUZZ_CHECK(next <= COUNTER_MAX, "counter %u above the maximum", next);
        highest_issued = next;
    } else {
        FUZZ_CHECK(counter_value() == before, "failed counter_next changed the value");
    }
}

static void op_store(struct reader *reader)
{
    uint8_t fields[4] = { 0u, 0u, 0u, 0u };
    for (int i = 0; i < 4; ++i) {
        (void)take(reader, &fields[i]);
    }
    struct boot_state state = {
        .active = fields[0] & 1u,
        .pending = (fields[1] % 3u) == 2u ? SLOT_NONE : fields[1] % 3u,
        .tried = fields[2] & 1u,
        .min_version = fields[3],
    };
    struct boot_state loaded;

    if (maybe_count < MAX_MAYBE) {
        maybe[maybe_count++] = state;
    } else {
        maybe_overflow = 1;
    }
    int ok = bootstate_store(&state);
    TRACE("bootstate_store(active=%u pending=%u tried=%u min=%u) -> %s\n",
          state.active, state.pending, state.tried, state.min_version,
          ok ? "ok" : "failed");
    if (ok) {
        committed = state;
        committed_known = 1;
        maybe_count = 0;
        maybe_overflow = 0;
        bootstate_load(&loaded);
        FUZZ_CHECK(same_state(&loaded, &state), "stored boot state not read back");
    }
}

static void op_keystore(struct reader *reader)
{
    uint8_t rng = 0u;
    uint8_t before[96];
    uint8_t *store = fuzz_flash(KEYSTORE_ADDRESS);
    uint32_t magic;

    (void)take(reader, &rng);
    fuzz_rng_fail = rng & 1u;
    fuzz_rng_state = 1u + rng;
    memcpy(before, store, sizeof(before));
    memcpy(&magic, store, 4u);

    fuzz_flash_writable = LOG_SECTORS | (magic == 0xFFFFFFFFu ? 1u << KEYSTORE_SECTOR : 0u);
    fuzz_reset_keystore();
    enum keystore_state state = keystore_init();
    TRACE("keystore_init(rng %s) -> %d\n", fuzz_rng_fail ? "failing" : "ok", (int)state);
    fuzz_flash_writable = LOG_SECTORS;
    fuzz_output_clear();    /* INFO/WARN lines are not checked here */

    if (magic != 0xFFFFFFFFu) {
        FUZZ_CHECK(memcmp(before, store, sizeof(before)) == 0,
                   "an existing key store was changed");
    }
    if (state == KEYSTORE_READY) {
        uint8_t seed[32];
        uint8_t secret[64];
        uint8_t public_key[32];
        memcpy(seed, keystore_seed(), sizeof(seed));
        crypto_ed25519_key_pair(secret, public_key, seed);
        FUZZ_CHECK(memcmp(public_key, keystore_public_key(), 32u) == 0,
                   "READY key store with a mismatched key pair");
    }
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

    current = &reader;
    fuzz_output_clear();
    fuzz_flash_writable = LOG_SECTORS | (1u << KEYSTORE_SECTOR);
    prepare_sector(&reader, COUNTER_A_SECTOR, 1);
    prepare_sector(&reader, COUNTER_B_SECTOR, 1);
    prepare_sector(&reader, BOOTSTATE_A_SECTOR, 0);
    prepare_sector(&reader, BOOTSTATE_B_SECTOR, 0);
    prepare_sector(&reader, KEYSTORE_SECTOR, 0);
    fuzz_flash_writable = LOG_SECTORS;
    fuzz_flash_arm_fault(FUZZ_FAULT_NONE, 0u, 0u);
    fuzz_power_cut = 0;

    highest_issued = 0u;
    committed_known = 0;
    maybe_count = 0;
    maybe_overflow = 0;

    fuzz_reset_counter();
    fuzz_reset_bootstate();
    counter_init();
    highest_issued = counter_value();
    {
        struct boot_state state;
        bootstate_load(&state);
        check_boot_state(&state);
    }

    fuzz_reset_armed = 1;
    if (setjmp(fuzz_reset_point) != 0) {
        /* Power cut during a flash operation: the device restarts. */
        TRACE("power cut\n");
        fuzz_power_cut = 0;
        fuzz_flash_writable = LOG_SECTORS;
        reboot();
    }

    uint8_t op;
    while (take(current, &op)) {
        switch (op % 5u) {
        case 0:
            op_counter();
            break;
        case 1:
            op_store(current);
            break;
        case 2:
            reboot();
            break;
        case 3: {
            uint8_t kind = 0u;
            uint8_t keep = 0u;
            (void)take(current, &kind);
            (void)take(current, &keep);
            uint32_t mask = take_u32(current);
            TRACE("arm fault %s keep=%u mask=%08x\n",
                  kind % 2u ? "power-cut" : "error", keep % 8u, mask);
            fuzz_flash_arm_fault((enum fuzz_fault)(1u + kind % 2u), keep % 8u, mask);
            break;
        }
        default:
            op_keystore(current);
            break;
        }
    }

    fuzz_reset_armed = 0;
    fuzz_flash_arm_fault(FUZZ_FAULT_NONE, 0u, 0u);
    reboot();
    return 0;
}
