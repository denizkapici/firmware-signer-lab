#include "modules.h"
#include "ui.c"

void fuzz_reset_ui_module(void)
{
    state = UI_SET_PIN;
    memset(digits, 0, sizeof(digits));
    memset(first, 0, sizeof(first));
    position = 0u;
    notice = 0;
    approval_id = 0;
    approval_digest = 0;
    approval_target = 0;
    memset(codes, 0, sizeof(codes));
    correct = 0u;
    selected = 0u;
    approval_started = 0u;
    last_active = 0u;
}
