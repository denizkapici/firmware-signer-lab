#include "shamir.h"

#include "monocypher.h"

static const char share_domain[] = "SIGNER-LAB-SHARE-V1";

/* Multiplication in GF(2^8) without branches or tables that depend on
 * the (secret) operands. */
static uint8_t gf_multiply(uint8_t a, uint8_t b)
{
    uint8_t product = 0u;

    for (uint32_t bit = 0u; bit < 8u; ++bit) {
        product ^= (uint8_t)(a & (uint8_t)(0u - (b & 1u)));
        a = (uint8_t)((a << 1) ^ (0x1Bu & (uint8_t)(0u - (a >> 7))));
        b >>= 1;
    }
    return product;
}

/* a^254 = a^-1 for a != 0. */
static uint8_t gf_inverse(uint8_t a)
{
    uint8_t result = 1u;
    uint8_t power = a;

    for (uint32_t exponent = 254u; exponent != 0u; exponent >>= 1) {
        if ((exponent & 1u) != 0u) {
            result = gf_multiply(result, power);
        }
        power = gf_multiply(power, power);
    }
    return result;
}

void shamir_share(uint8_t y[SHAMIR_SECRET_BYTES], const uint8_t secret[SHAMIR_SECRET_BYTES],
                  const uint8_t *coefficients, uint32_t threshold, uint8_t x)
{
    for (uint32_t i = 0u; i < SHAMIR_SECRET_BYTES; ++i) {
        /* Horner: ((c_{k-1} x + c_{k-2}) x + ...) x + secret. */
        uint8_t value = 0u;

        for (uint32_t row = threshold - 1u; row > 0u; --row) {
            value = gf_multiply((uint8_t)(value ^ coefficients[(row - 1u) * SHAMIR_SECRET_BYTES + i]),
                                x);
        }
        y[i] = (uint8_t)(value ^ secret[i]);
    }
}

int shamir_combine(uint8_t secret[SHAMIR_SECRET_BYTES], const struct share *shares,
                   uint32_t count)
{
    uint8_t weights[SHAMIR_MAX_SHARES];

    if (count < SHAMIR_MIN_THRESHOLD || count > SHAMIR_MAX_SHARES ||
        shares[0].threshold != count) {
        return 0;
    }
    for (uint32_t i = 0u; i < count; ++i) {
        if (shares[i].x == 0u || shares[i].threshold != shares[0].threshold ||
            shares[i].tag[0] != shares[0].tag[0] || shares[i].tag[1] != shares[0].tag[1]) {
            return 0;
        }
        for (uint32_t j = 0u; j < i; ++j) {
            if (shares[i].x == shares[j].x) {
                return 0;
            }
        }
    }
    /* Lagrange basis at 0: w_i = prod_{j != i} x_j / (x_j - x_i); in
     * GF(2^8) subtraction is XOR. */
    for (uint32_t i = 0u; i < count; ++i) {
        uint8_t numerator = 1u;
        uint8_t denominator = 1u;

        for (uint32_t j = 0u; j < count; ++j) {
            if (j != i) {
                numerator = gf_multiply(numerator, shares[j].x);
                denominator = gf_multiply(denominator, (uint8_t)(shares[j].x ^ shares[i].x));
            }
        }
        weights[i] = gf_multiply(numerator, gf_inverse(denominator));
    }
    for (uint32_t byte = 0u; byte < SHAMIR_SECRET_BYTES; ++byte) {
        uint8_t value = 0u;

        for (uint32_t i = 0u; i < count; ++i) {
            value ^= gf_multiply(weights[i], shares[i].y[byte]);
        }
        secret[byte] = value;
    }
    return 1;
}

static void share_check(uint8_t check[2], const uint8_t bytes[SHARE_BYTES - 2u])
{
    crypto_blake2b_ctx context;
    uint8_t hash[32];

    crypto_blake2b_init(&context, sizeof(hash));
    crypto_blake2b_update(&context, (const uint8_t *)share_domain, sizeof(share_domain) - 1u);
    crypto_blake2b_update(&context, bytes, SHARE_BYTES - 2u);
    crypto_blake2b_final(&context, hash);
    check[0] = hash[0];
    check[1] = hash[1];
}

void share_encode(uint8_t bytes[SHARE_BYTES], const struct share *share)
{
    bytes[0] = (uint8_t)((share->x << 4) | (share->threshold & 15u));
    for (uint32_t i = 0u; i < SHAMIR_SECRET_BYTES; ++i) {
        bytes[1u + i] = share->y[i];
    }
    bytes[33] = share->tag[0];
    bytes[34] = share->tag[1];
    share_check(&bytes[35], bytes);
}

int share_decode(struct share *share, const uint8_t bytes[SHARE_BYTES])
{
    uint8_t check[2];
    uint8_t x = (uint8_t)(bytes[0] >> 4);
    uint8_t threshold = (uint8_t)(bytes[0] & 15u);

    share_check(check, bytes);
    if (check[0] != bytes[35] || check[1] != bytes[36] || x == 0u || x > SHAMIR_MAX_SHARES ||
        threshold < SHAMIR_MIN_THRESHOLD || threshold > SHAMIR_MAX_SHARES) {
        return 0;
    }
    share->x = x;
    share->threshold = threshold;
    for (uint32_t i = 0u; i < SHAMIR_SECRET_BYTES; ++i) {
        share->y[i] = bytes[1u + i];
    }
    share->tag[0] = bytes[33];
    share->tag[1] = bytes[34];
    return 1;
}
