#include "modules.h"
#include "approval.c"

void fuzz_reset_approval(void)
{
    memset(&request, 0, sizeof(request));
    pending = 0;
    started_at = 0u;
}
