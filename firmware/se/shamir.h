#ifndef SIGNER_SE_SHAMIR_H
#define SIGNER_SE_SHAMIR_H

#include <stdint.h>

/*
 * Key backup (v0.16): Shamir's secret sharing of the 32-byte device seed
 * over GF(2^8) (the AES field, x^8 + x^4 + x^3 + x + 1), byte by byte.
 * Any `threshold` shares give the seed back; fewer give no information
 * about it. See docs/key-backup.md.
 *
 * A share, as the person writes it down and types it in again, is 37
 * bytes = 74 hex digits:
 *
 *   byte 0       x (1..5) << 4 | threshold (2..5)
 *   bytes 1-32   y: the value of the polynomial at x, one byte per seed byte
 *   bytes 33-34  tag: the first two bytes of the device's public key, so
 *                shares of different backups are not mixed
 *   bytes 35-36  check: the first two bytes of
 *                BLAKE2b-256("SIGNER-LAB-SHARE-V1" || bytes 0-34),
 *                which catches a mistyped digit
 */

#ifndef SHAMIR_SECRET_BYTES
#define SHAMIR_SECRET_BYTES 32u    /* smaller only in the CBMC proof */
#endif
#define SHAMIR_MAX_SHARES   5u
#define SHAMIR_MIN_THRESHOLD 2u
#define SHARE_BYTES  37u
#define SHARE_DIGITS (2u * SHARE_BYTES)

struct share {
    uint8_t x;
    uint8_t threshold;
    uint8_t y[SHAMIR_SECRET_BYTES];
    uint8_t tag[2];
};

/* y = secret + c1*x + c2*x^2 + ... for each byte; `coefficients` holds
 * threshold - 1 random rows of 32 bytes. */
void shamir_share(uint8_t y[SHAMIR_SECRET_BYTES], const uint8_t secret[SHAMIR_SECRET_BYTES],
                  const uint8_t *coefficients, uint32_t threshold, uint8_t x);

/* The secret from exactly `count` shares (Lagrange interpolation at 0).
 * Returns 0 unless count is the shares' threshold and they agree on the
 * threshold and the tag and have different x. */
int shamir_combine(uint8_t secret[SHAMIR_SECRET_BYTES], const struct share *shares,
                   uint32_t count);

/* The 37 bytes above, check included. */
void share_encode(uint8_t bytes[SHARE_BYTES], const struct share *share);

/* Returns 0 if the check does not match or x or the threshold is out of
 * range. */
int share_decode(struct share *share, const uint8_t bytes[SHARE_BYTES]);

#endif
