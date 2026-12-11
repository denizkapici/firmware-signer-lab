/*
 * Fuzz target: the bootloader's image check (firmware/boot/image.c).
 *
 * Input layout:
 *   byte 0      bit 0: sign the image with the fuzz image key before the
 *               check, so the checks after the signature are reached too
 *               bit 1: check it as slot B instead of slot A
 *   bytes 1-2   slot size in 512-byte units (at least one header)
 *   rest        slot contents; the remainder of the slot is erased (0xFF)
 *
 * The slot is a heap buffer of exactly the slot size, so any read past it
 * is reported by AddressSanitizer.
 *
 * Checks: an accepted image carries exactly the signature the key holder
 * makes for it (the signature cannot be bypassed or swapped), and it
 * satisfies every rule the bootloader relies on before jumping to it.
 */

#include <stdlib.h>
#include <string.h>

#include "board.h"
#include "image.h"
#include "monocypher-ed25519.h"
#include "platform.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3u) {
        return 0;
    }

    int sign = data[0] & 1u;
    uint32_t slot_address = (data[0] & 2u) ? SLOT_B_ADDRESS : SLOT_A_ADDRESS;
    uint32_t units = (uint32_t)data[1] | ((uint32_t)data[2] << 8);
    uint32_t slot_size = IMAGE_HEADER_SIZE * (1u + units % (SLOT_SIZE / IMAGE_HEADER_SIZE));
    data += 3;
    size -= 3u;

    uint8_t *slot = malloc(slot_size);
    if (slot == NULL) {
        abort();
    }
    memset(slot, 0xFF, slot_size);
    memcpy(slot, data, size < slot_size ? size : slot_size);

    if (sign) {
        (void)fuzz_sign_image(slot, slot_size);
    }

    /* firmware_public_key in fuzz/include is the fuzz image key. */
    static const uint8_t *key;
    static uint8_t public_key[32];
    if (key == NULL) {
        uint8_t seed[32];
        uint8_t secret[64];
        memcpy(seed, fuzz_image_seed, sizeof(seed));
        crypto_ed25519_key_pair(secret, public_key, seed);
        key = public_key;
    }

    struct image_info info;
    memset(&info, 0xA5, sizeof(info));
    enum image_status status = image_verify(slot, slot_address, slot_size, key, &info);

    FUZZ_CHECK(status == IMAGE_OK || (status >= IMAGE_EMPTY && status <= IMAGE_TOO_OLD),
               "status %d", (int)status);
    FUZZ_CHECK(strcmp(image_status_name(status), "UNKNOWN") != 0, "unnamed status");

    if (status == IMAGE_OK) {
        uint32_t header_size;
        uint32_t version;
        memcpy(&header_size, slot + 8u, 4u);
        memcpy(&version, slot + 12u, 4u);
        uint32_t code_start = slot_address + IMAGE_HEADER_SIZE;

        /* Ed25519 signing is deterministic: the only signature the fuzzer
         * can supply for this content is the one made with the fuzz key
         * (copied from a seed). Anything else accepted is a bypass. */
        uint8_t *copy = malloc(slot_size);
        if (copy == NULL) {
            abort();
        }
        memcpy(copy, slot, slot_size);
        FUZZ_CHECK(fuzz_sign_image(copy, slot_size) &&
                   memcmp(copy + IMAGE_SIGNED_HEADER, slot + IMAGE_SIGNED_HEADER, 64u) == 0,
                   "image accepted with a signature the key holder did not make");
        free(copy);
        FUZZ_CHECK(info.size == header_size && info.version == version,
                   "info does not match the header");
        FUZZ_CHECK(info.size != 0u && (info.size & 3u) == 0u &&
                   info.size <= slot_size - IMAGE_HEADER_SIZE, "size %u", info.size);
        FUZZ_CHECK(info.stack_pointer > IMAGE_RAM_START &&
                   info.stack_pointer <= IMAGE_RAM_END &&
                   (info.stack_pointer & 7u) == 0u,
                   "stack pointer 0x%08x", info.stack_pointer);
        FUZZ_CHECK((info.entry & 1u) != 0u && (info.entry & ~1u) >= code_start &&
                   (info.entry & ~1u) < code_start + info.size,
                   "entry 0x%08x outside the image", info.entry);
        for (uint32_t i = 16u; i < IMAGE_SIGNED_HEADER; ++i) {
            FUZZ_CHECK(slot[i] == 0u, "reserved header byte %u not zero", i);
        }
    }

    free(slot);
    return 0;
}
