#include "modules.h"
#include "counter.c"

void fuzz_reset_counter(void)
{
    value = 0u;
    active = 0u;
    next_slot = 0u;
    ready = 0;
}
