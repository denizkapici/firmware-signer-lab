#include "pin_store.h"

#include "board.h"
#include "flash.h"
#include "monocypher.h"
#include "rng.h"

#define MAGIC   0x50494E31u   /* "PIN1" */
#define ERASED  0xFFFFFFFFu
#define ATTEMPT 0xA5A5A5A5u
#define SUCCESS 0x00000000u

#define HEADER_WORDS 13u      /* generation, salt, hash: words 1-13 */
#define SALT_OFFSET  8u       /* bytes */
#define HASH_OFFSET  24u
#define LOG_START    16u      /* words */
#define LOG_WORDS    (PIN_SECTOR_SIZE / 4u - LOG_START)

struct pin_sector {
    uint32_t number;
    uint32_t address;
};

static const struct pin_sector sectors[2] = {
    { PIN_A_SECTOR, PIN_A_ADDRESS },
    { PIN_B_SECTOR, PIN_B_ADDRESS },
};

static int set;               /* a valid record exists */
static uint32_t active;       /* index into sectors[] */
static uint32_t next_entry;   /* first unused log word */
static uint32_t failures;

/* Argon2 needs 1 KB per block, aligned for 64-bit words. */
static uint64_t work_area[PIN_ARGON2_BLOCKS * 1024u / 8u];

static const volatile uint32_t *sector_words(uint32_t index)
{
    return (const volatile uint32_t *)sectors[index].address;
}

static void wipe(void *data, uint32_t size)
{
    volatile uint8_t *bytes = data;
    while (size-- != 0u) {
        *bytes++ = 0u;
    }
}

/* Recomputes the state from flash; called after every change, so the
 * RAM state can never drift from what a reset would find. */
static void scan(void)
{
    const volatile uint32_t *words;
    int valid_a = sector_words(0u)[0] == MAGIC;
    int valid_b = sector_words(1u)[0] == MAGIC;

    set = valid_a || valid_b;
    failures = 0u;
    next_entry = 0u;
    if (!set) {
        return;
    }
    active = (valid_b && (!valid_a || sector_words(1u)[1] > sector_words(0u)[1])) ? 1u : 0u;

    words = sector_words(active);
    while (next_entry < LOG_WORDS) {
        uint32_t entry = words[LOG_START + next_entry];
        if (entry == ERASED) {
            break;
        }
        failures = (entry == SUCCESS) ? 0u : failures + 1u;
        ++next_entry;
    }
}

/* Erases the key first: it is what the PIN protects. If that fails, the
 * PIN record stays (with its failures), so the next attempt or the next
 * start tries the wipe again; the key is never left without its PIN. */
static enum pin_result wipe_device(void)
{
    if (flash_erase_sector(KEYSTORE_SECTOR)) {
        (void)flash_erase_sector(PIN_A_SECTOR);
        (void)flash_erase_sector(PIN_B_SECTOR);
    }
    scan();
    return set ? PIN_FAILURE : PIN_WIPED;
}

static int append(uint32_t entry)
{
    int ok = next_entry < LOG_WORDS &&
             flash_program_words(sectors[active].address + 4u * (LOG_START + next_entry),
                                 &entry, 1u);
    scan();
    return ok;
}

/* Copies the record and the current failures to the other sector, then
 * erases the old one. The copy is valid only once its magic is written,
 * so a reset at any point leaves one complete record. */
static int rotate(void)
{
    const volatile uint32_t *old = sector_words(active);
    const struct pin_sector *to = &sectors[1u - active];
    uint32_t header[HEADER_WORDS];
    uint32_t attempts[PIN_MAX_FAILURES];
    const uint32_t magic = MAGIC;
    uint32_t from = sectors[active].number;
    int ok;

    header[0] = old[1] + 1u;
    for (uint32_t i = 1u; i < HEADER_WORDS; ++i) {
        header[i] = old[1u + i];
    }
    for (uint32_t i = 0u; i < PIN_MAX_FAILURES; ++i) {
        attempts[i] = ATTEMPT;
    }

    ok = failures < PIN_MAX_FAILURES &&
         flash_erase_sector(to->number) &&
         flash_program_words(to->address + 4u, header, HEADER_WORDS) &&
         (failures == 0u ||
          flash_program_words(to->address + 4u * LOG_START, attempts, failures)) &&
         flash_program_words(to->address, &magic, 1u);
    if (ok) {
        /* If this fails, the copy still wins: its generation is higher. */
        (void)flash_erase_sector(from);
    }
    wipe(header, sizeof(header));
    scan();
    return ok && set && next_entry + 2u <= LOG_WORDS;
}

static int digits_valid(const uint8_t pin[PIN_DIGITS])
{
    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        if (pin[i] > 9u) {
            return 0;
        }
    }
    return 1;
}

static void hash_pin(uint8_t hash[32], const uint8_t pin[PIN_DIGITS],
                     const uint8_t salt[16])
{
    uint8_t text[PIN_DIGITS];
    crypto_argon2_config config;
    crypto_argon2_inputs inputs;

    for (uint32_t i = 0u; i < PIN_DIGITS; ++i) {
        text[i] = (uint8_t)('0' + pin[i]);
    }
    config.algorithm = CRYPTO_ARGON2_I;
    config.nb_blocks = PIN_ARGON2_BLOCKS;
    config.nb_passes = PIN_ARGON2_PASSES;
    config.nb_lanes = 1u;
    inputs.pass = text;
    inputs.pass_size = PIN_DIGITS;
    inputs.salt = salt;
    inputs.salt_size = 16u;

    crypto_argon2(hash, 32u, work_area, config, inputs, crypto_argon2_no_extras);
    wipe(text, sizeof(text));
    wipe(work_area, sizeof(work_area));
}

/* Little-endian, as the words are stored. */
static void bytes_to_words(uint32_t *words, const uint8_t *bytes, uint32_t count)
{
    for (uint32_t i = 0u; i < count; ++i) {
        words[i] = (uint32_t)bytes[4u * i] | ((uint32_t)bytes[4u * i + 1u] << 8) |
                   ((uint32_t)bytes[4u * i + 2u] << 16) |
                   ((uint32_t)bytes[4u * i + 3u] << 24);
    }
}

static void read_bytes(uint8_t *output, uint32_t offset, uint32_t count)
{
    const volatile uint8_t *flash =
        (const volatile uint8_t *)(sectors[active].address + offset);
    for (uint32_t i = 0u; i < count; ++i) {
        output[i] = flash[i];
    }
}

void pin_store_init(void)
{
    scan();
    if (set && failures >= PIN_MAX_FAILURES) {
        (void)wipe_device();
    }
}

int pin_store_is_set(void)
{
    return set;
}

uint32_t pin_store_failures(void)
{
    return failures;
}

enum pin_result pin_store_set(const uint8_t pin[PIN_DIGITS])
{
    uint8_t salt[16];
    uint8_t hash[32];
    uint32_t header[HEADER_WORDS];
    const uint32_t magic = MAGIC;
    int ok;

    if (set || !digits_valid(pin)) {
        return PIN_FAILURE;
    }
    if (!rng_init() || !rng_fill(salt, sizeof(salt))) {
        return PIN_FAILURE;
    }
    hash_pin(hash, pin, salt);

    header[0] = 1u;   /* generation */
    bytes_to_words(&header[1], salt, 4u);
    bytes_to_words(&header[5], hash, 8u);
    ok = flash_erase_sector(PIN_A_SECTOR) &&
         flash_erase_sector(PIN_B_SECTOR) &&
         flash_program_words(PIN_A_ADDRESS + 4u, header, HEADER_WORDS) &&
         flash_program_words(PIN_A_ADDRESS, &magic, 1u);

    wipe(salt, sizeof(salt));
    wipe(hash, sizeof(hash));
    wipe(header, sizeof(header));
    scan();
    return (ok && set) ? PIN_OK : PIN_FAILURE;
}

enum pin_result pin_store_check(const uint8_t pin[PIN_DIGITS])
{
    uint8_t salt[16];
    uint8_t expected[32];
    uint8_t actual[32];
    enum pin_result result;

    if (!set || !digits_valid(pin)) {
        return PIN_FAILURE;
    }
    if (failures >= PIN_MAX_FAILURES) {
        return wipe_device();
    }
    /* Room for this attempt and its SUCCESS entry. */
    if (next_entry + 2u > LOG_WORDS && !rotate()) {
        return PIN_FAILURE;
    }
    /* The attempt is stored before the PIN is checked: cutting the power
     * after seeing the result cannot undo a failure. */
    if (!append(ATTEMPT)) {
        return PIN_FAILURE;
    }

    read_bytes(salt, SALT_OFFSET, sizeof(salt));
    read_bytes(expected, HASH_OFFSET, sizeof(expected));
    hash_pin(actual, pin, salt);

    if (crypto_verify32(actual, expected) == 0) {
        result = append(SUCCESS) ? PIN_OK : PIN_FAILURE;
    } else if (failures >= PIN_MAX_FAILURES) {
        result = wipe_device();
    } else {
        result = PIN_WRONG;
    }

    wipe(actual, sizeof(actual));
    wipe(expected, sizeof(expected));
    return result;
}
