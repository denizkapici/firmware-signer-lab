/*
 * The display output layer (display_hardware_* in display.h) for the
 * fuzz target of the secure element's user interface. It keeps the last
 * frame that was really shown: what the person sees. A failed update
 * leaves the old frame on the screen, as on the device.
 */

#include <string.h>

#include "display.h"
#include "platform.h"

int fuzz_display_present = 1;
int fuzz_display_fail;
uint32_t fuzz_display_frames;
char fuzz_display_shown[DISPLAY_LINES][DISPLAY_COLUMNS + 1u];

void fuzz_reset_display(void)
{
    fuzz_display_fail = 0;
    fuzz_display_frames = 0u;
    memset(fuzz_display_shown, 0, sizeof(fuzz_display_shown));
}

int display_hardware_init(void)
{
    return fuzz_display_present;
}

int display_hardware_show(const display_text text)
{
    if (!fuzz_display_present || fuzz_display_fail) {
        return 0;
    }
    memcpy(fuzz_display_shown, text, sizeof(fuzz_display_shown));
    ++fuzz_display_frames;
    return 1;
}
