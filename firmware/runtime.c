#include <stddef.h>

/* The firmware links with -nostdlib, but GCC may still emit calls to
 * memset and memcpy (zero-initialised arrays, struct assignment). */
void *memset(void *destination, int value, size_t count);
void *memcpy(void *destination, const void *source, size_t count);

void *memcpy(void *destination, const void *source, size_t count)
{
    unsigned char *out = destination;
    const unsigned char *in = source;
    while (count != 0u) {
        *out++ = *in++;
        --count;
    }
    return destination;
}

void *memset(void *destination, int value, size_t count)
{
    unsigned char *bytes = destination;
    while (count != 0u) {
        *bytes++ = (unsigned char)value;
        --count;
    }
    return destination;
}

/* 64-bit division for __aeabi_uldivmod (libgcc), which Monocypher's
 * Argon2 needs for its block indices. libgcc's version is about 700
 * bytes; this bit-by-bit one is about 100, and speed does not matter
 * here (a few hundred divisions per PIN check). It replaces libgcc's
 * because the linker only takes from a library what is still undefined.
 * Division by zero returns 0 (Argon2 never divides by zero). */
unsigned long long __udivmoddi4(unsigned long long numerator, unsigned long long denominator,
                                unsigned long long *remainder);

unsigned long long __udivmoddi4(unsigned long long numerator, unsigned long long denominator,
                                unsigned long long *remainder)
{
    unsigned long long quotient = 0u;
    unsigned long long rest = 0u;

    if (denominator != 0u) {
        for (int bit = 63; bit >= 0; --bit) {
            /* The bit shifted out of `rest` counts too (denominator > 2^63). */
            unsigned long long carry = rest >> 63;

            rest = (rest << 1) | ((numerator >> bit) & 1u);
            if (carry != 0u || rest >= denominator) {
                rest -= denominator;
                quotient |= 1ull << bit;
            }
        }
    }
    if (remainder != NULL) {
        *remainder = rest;
    }
    return quotient;
}
