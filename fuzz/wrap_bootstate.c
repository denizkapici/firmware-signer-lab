#include "modules.h"
#include "bootstate.c"

void fuzz_reset_bootstate(void)
{
    scanned = 0;
    sequence = 0u;
    active_log = 0u;
    next_slot = 0u;
    memset(&current, 0, sizeof(current));
}
