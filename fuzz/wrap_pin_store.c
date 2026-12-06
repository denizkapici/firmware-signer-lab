/* Cheaper Argon2 than on the device, so the fuzzer stays fast; the
 * flash logic does not depend on the cost. */
#define PIN_ARGON2_BLOCKS 8u
#define PIN_ARGON2_PASSES 1u

#include "modules.h"
#include "pin_store.c"

void fuzz_reset_pin_store(void)
{
    set = 0;
    active = 0u;
    next_entry = 0u;
    failures = 0u;
}
