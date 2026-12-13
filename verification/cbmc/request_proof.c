/*
 * CBMC proof (v0.17): the request fields the signer MCU and the secure
 * element check before anything is shown or signed,
 * signer_validate_request() in firmware/signer_crypto.c.
 *
 * For every NUL-terminated input of up to LENGTH characters per field:
 *   - the check reads nothing past the end of any field;
 *   - an accepted request has exactly the documented format: a request ID
 *     of 32 and a digest of 64 lowercase hex digits, a target of 1..32
 *     characters [a-z0-9_-] not starting with '_' or '-', and an expiry of
 *     1..16 decimal digits without a leading zero.
 */
#include <stddef.h>
#include <stdint.h>

#include "signer_crypto.h"

#ifndef LENGTH
#define LENGTH 70u
#endif

static int lower_hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/* A field of nondeterministic characters, NUL somewhere in it. */
static void field(char text[LENGTH])
{
    size_t end;

    __CPROVER_assume(end < LENGTH);
    text[end] = '\0';
}

void harness(void)
{
    char request_id[LENGTH];
    char digest[LENGTH];
    char target[LENGTH];
    char expires_at[LENGTH];

    field(request_id);
    field(digest);
    field(target);
    field(expires_at);

    if (!signer_validate_request(request_id, digest, target, expires_at)) {
        return;
    }
    for (size_t i = 0u; i < 32u; ++i) {
        __CPROVER_assert(lower_hex_digit(request_id[i]), "request ID: hex digits");
    }
    __CPROVER_assert(request_id[32] == '\0', "request ID: 32 digits");
    for (size_t i = 0u; i < 64u; ++i) {
        __CPROVER_assert(lower_hex_digit(digest[i]), "digest: hex digits");
    }
    __CPROVER_assert(digest[64] == '\0', "digest: 64 digits");

    __CPROVER_assert(target[0] != '\0' && target[0] != '_' && target[0] != '-',
                     "target: not empty, no leading _ or -");
    size_t length = 0u;
    while (length < LENGTH && target[length] != '\0') {
        char c = target[length];
        __CPROVER_assert((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
                         c == '-', "target: [a-z0-9_-]");
        ++length;
    }
    __CPROVER_assert(length <= 32u, "target: at most 32 characters");

    __CPROVER_assert(expires_at[0] >= '1' && expires_at[0] <= '9',
                     "expiry: no leading zero");
    length = 0u;
    while (length < LENGTH && expires_at[length] != '\0') {
        __CPROVER_assert(expires_at[length] >= '0' && expires_at[length] <= '9',
                         "expiry: decimal digits");
        ++length;
    }
    __CPROVER_assert(length <= 16u, "expiry: at most 16 digits");
}
