/*
 * CBMC proof (v0.17): key backup shares, firmware/se/shamir.c.
 *
 * For every secret, every random polynomial and every choice of
 * THRESHOLD different share numbers (1..5), combining those shares gives
 * the secret back. And every non-zero element of GF(2^8) has the inverse
 * the Lagrange interpolation relies on.
 *
 * Bytes are shared independently by the same code, so the proof runs with
 * a 2-byte secret (scripts/check-formal.sh sets SHAMIR_SECRET_BYTES); the
 * unit tests cover all 32 bytes. THRESHOLD 2 only in CI: with 3 the
 * solver takes far too long (tests/test_shamir.py covers 3 and 5).
 */
#include <stdint.h>

#ifndef THRESHOLD
#define THRESHOLD 2u
#endif

/* The share check uses BLAKE2b; it is not part of this proof. */
#include "monocypher.h"
void crypto_blake2b_init(crypto_blake2b_ctx *ctx, size_t hash_size)
{
    (void)ctx;
    (void)hash_size;
}
void crypto_blake2b_update(crypto_blake2b_ctx *ctx, const uint8_t *message, size_t message_size)
{
    (void)ctx;
    (void)message;
    (void)message_size;
}
void crypto_blake2b_final(crypto_blake2b_ctx *ctx, uint8_t *hash)
{
    (void)ctx;
    hash[0] = 0u;
    hash[1] = 0u;
}

#include "shamir.c"

void harness(void)
{
    uint8_t secret[SHAMIR_SECRET_BYTES];
    uint8_t rows[(THRESHOLD - 1u) * SHAMIR_SECRET_BYTES];
    uint8_t tag[2];
    struct share shares[THRESHOLD];
    uint8_t recovered[SHAMIR_SECRET_BYTES];
    uint8_t a;

    for (uint32_t i = 0u; i < THRESHOLD; ++i) {
        uint8_t x;

        __CPROVER_assume(x >= 1u && x <= SHAMIR_MAX_SHARES);
        for (uint32_t j = 0u; j < i; ++j) {
            __CPROVER_assume(x != shares[j].x);
        }
        shares[i].x = x;
        shares[i].threshold = (uint8_t)THRESHOLD;
        shares[i].tag[0] = tag[0];
        shares[i].tag[1] = tag[1];
        shamir_share(shares[i].y, secret, rows, THRESHOLD, x);
    }
    __CPROVER_assert(shamir_combine(recovered, shares, THRESHOLD) == 1,
                     "the shares are accepted");
    for (uint32_t i = 0u; i < SHAMIR_SECRET_BYTES; ++i) {
        __CPROVER_assert(recovered[i] == secret[i], "the secret comes back");
    }

    __CPROVER_assume(a != 0u);
    __CPROVER_assert(gf_multiply(a, gf_inverse(a)) == 1u, "every a != 0 has an inverse");
}
