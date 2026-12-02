#include "modules.h"
#include "protocol.c"

void fuzz_reset_protocol(void)
{
    memset(line, 0, sizeof(line));
    length = 0u;
    error = LINE_OK;
}
