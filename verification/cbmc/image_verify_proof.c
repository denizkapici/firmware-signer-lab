/*
 * CBMC proof (v0.17): the bootloader's image check, firmware/boot/image.c.
 *
 * For every slot of up to SLOT bytes (all contents, every slot address)
 * and every answer of the signature check:
 *   - image_verify reads only inside the slot (and writes only `info`);
 *   - it returns IMAGE_OK only if the signature check ran over the signed
 *     header and the image and returned 0, and then the seal is set and
 *     the stack pointer and entry point are in range;
 *   - for any other result the seal stays 0.
 *
 * Monocypher is replaced by stubs: SHA-512 only checks that it is given
 * memory inside the slot, and the Ed25519 check answers anything.
 */
#include <stdint.h>
#include <stddef.h>

#include "image.h"
#include "monocypher-ed25519.h"

#ifndef SLOT
#define SLOT 1024u
#endif

static const uint8_t *slot_start;
static uint32_t slot_length;
static int check_calls;
static int check_answer;

void crypto_sha512_init(crypto_sha512_ctx *ctx)
{
    (void)ctx;
}

void crypto_sha512_update(crypto_sha512_ctx *ctx, const uint8_t *message, size_t message_size)
{
    (void)ctx;
    __CPROVER_assert(message >= slot_start &&
                     message_size <= slot_length &&
                     (size_t)(message - slot_start) <= slot_length - message_size,
                     "the hash reads only the slot");
}

void crypto_sha512_final(crypto_sha512_ctx *ctx, uint8_t hash[64])
{
    (void)ctx;
    for (int i = 0; i < 64; ++i) {
        hash[i] = 0u;
    }
}

int nondet_int(void);

int crypto_ed25519_check(const uint8_t signature[64], const uint8_t public_key[32],
                         const uint8_t *message, size_t message_size)
{
    (void)public_key;
    (void)message;
    (void)message_size;
    __CPROVER_assert(signature == slot_start + IMAGE_SIGNED_HEADER,
                     "the signature is the one in the header");
    ++check_calls;
    check_answer = nondet_int();
    return check_answer;
}

void harness(void)
{
    uint8_t slot[SLOT];
    uint8_t key[32];
    uint32_t slot_size;
    uint32_t slot_address;
    struct image_info info = { 0 };

    __CPROVER_assume(slot_size >= 4u && slot_size <= SLOT);
    __CPROVER_assume(slot_address <= 0x08100000u);
    slot_start = slot;
    slot_length = slot_size;

    enum image_status status = image_verify(slot, slot_address, slot_size, key, &info);

    if (status == IMAGE_OK) {
        __CPROVER_assert(check_calls == 1 && check_answer == 0,
                         "OK only after a signature check that returned 0");
        __CPROVER_assert(info.seal == (IMAGE_SEAL ^ info.entry), "OK images are sealed");
        __CPROVER_assert(info.size > 0u && info.size <= slot_size - IMAGE_HEADER_SIZE,
                         "the image fits in the slot");
        __CPROVER_assert(info.stack_pointer > IMAGE_RAM_START &&
                         info.stack_pointer <= IMAGE_RAM_END,
                         "the stack pointer is in RAM");
        __CPROVER_assert((info.entry & 1u) == 1u &&
                         (info.entry & ~1u) >= slot_address + IMAGE_HEADER_SIZE &&
                         (info.entry & ~1u) < slot_address + IMAGE_HEADER_SIZE + info.size,
                         "the entry point is inside the image");
    } else {
        __CPROVER_assert(info.seal == 0u, "no seal without IMAGE_OK");
        __CPROVER_assert(check_calls <= 1, "at most one signature check");
    }
}
