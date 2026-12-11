/*
 * The secure element's user interface (firmware/se/ui.h) as the fuzz
 * targets of the protocol see it: the person behind the display and the
 * encoder is the harness (fuzz_ui_choose). The real ui.c needs the PIN
 * store, whose flash sectors these targets use for other things.
 */

#include <stdio.h>

#include "platform.h"
#include "ui.h"

/* The secure element's firmware measurement: on the host there is no
 * firmware image in flash to hash. */
void se_firmware_measurement(uint8_t measurement[32])
{
    for (uint32_t i = 0u; i < 32u; ++i) {
        measurement[i] = (uint8_t)(0xA0u + i);
    }
}

int fuzz_ui_locked;
int fuzz_ui_busy;       /* in the menu, a backup or a restore */
int fuzz_ui_fail;
uint32_t fuzz_ui_code;
char fuzz_ui_shown[3][65];

static int approving;
static uint32_t started;

void fuzz_reset_ui(void)
{
    fuzz_ui_locked = 0;
    fuzz_ui_busy = 0;
    fuzz_ui_restore_result = -1;
    fuzz_ui_fail = 0;
    fuzz_ui_code = 0u;
    approving = 0;
    started = 0u;
}

int fuzz_ui_approving(void)
{
    return approving;
}

int fuzz_ui_choose(int correct)
{
    if (!approving) {
        return UI_NONE;
    }
    approving = 0;
    return correct ? UI_APPROVED : UI_REJECTED;
}

int ui_unlocked(void)
{
    return !fuzz_ui_locked && !approving;
}

int ui_idle(void)
{
    return ui_unlocked() && !fuzz_ui_busy;
}

/* !RESTORE in fuzz_secure_element: the person typed shares that give
 * fuzz_ui_restored and chose SAVE. */
uint8_t fuzz_ui_restored[32];
int fuzz_ui_restore_result = -1;    /* what ui_restore_finish() got */

const uint8_t *ui_restored_seed(void)
{
    return fuzz_ui_restored;
}

void ui_restore_finish(int saved)
{
    fuzz_ui_restore_result = saved;
}

int ui_approval_start(const char *request_id, const char *digest, const char *target,
                      uint32_t code, uint32_t now)
{
    if (fuzz_ui_locked || approving || fuzz_ui_fail || code > 9999u) {
        return 0;
    }
    snprintf(fuzz_ui_shown[0], sizeof(fuzz_ui_shown[0]), "%s", request_id);
    snprintf(fuzz_ui_shown[1], sizeof(fuzz_ui_shown[1]), "%s", digest);
    snprintf(fuzz_ui_shown[2], sizeof(fuzz_ui_shown[2]), "%s", target);
    fuzz_ui_code = code;
    started = now;
    approving = 1;
    return 1;
}

int ui_approval_cancel(uint32_t now)
{
    (void)now;
    if (!approving) {
        return 0;
    }
    approving = 0;
    return 1;
}

enum ui_action ui_poll(uint32_t now)
{
    if (approving && (uint32_t)(now - started) >= UI_APPROVAL_TIMEOUT_MS) {
        approving = 0;
        return UI_TIMED_OUT;
    }
    return UI_NONE;
}

void ui_show_result(const char *title, const char *detail)
{
    (void)title;
    (void)detail;
}
