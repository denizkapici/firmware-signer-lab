#include "modules.h"
#include "approval.c"

void fuzz_reset_approval(void)
{
    memset(&request, 0, sizeof(request));
    pending = 0;
    armed = 0;
    last_raw = 0;
    started_at = 0u;
    raw_since = 0u;
}
