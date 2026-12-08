/*
 * Secure element firmware: a second microcontroller that holds the device
 * key, the approval counter and the PIN, and has its own display and
 * encoder (docs/trusted-ui.md). It answers one command line at a time on
 * UART4 (see se_protocol.h). The signer MCU can only ask for an approval:
 * the person at this display decides, and only this chip can sign.
 */

#include <stdint.h>

#include "board.h"
#include "counter.h"
#include "display.h"
#include "encoder.h"
#include "keystore.h"
#include "pin_store.h"
#include "se_protocol.h"
#include "system.h"
#include "uart.h"
#include "ui.h"

int main(void);

int main(void)
{
    char line[SE_LINE_MAX + 1u];
    char reply[SE_REPLY_MAX + 1u];
    uint32_t length = 0u;
    int too_long = 0;
    enum keystore_state state;
    int generated;

    systick_init();
    uart_init();

    /* First: a device that reached the PIN attempt limit is wiped
     * (again, if the power was lost during the wipe). */
    pin_store_init();

    /* keystore_init() reports on the link with INFO/WARN lines; the
     * signer MCU ignores them and asks INFO instead. */
    /* The key is generated in this boot if the key store was empty. */
    generated = *(const volatile uint32_t *)KEYSTORE_ADDRESS == 0xFFFFFFFFu;
    state = keystore_init();
    (void)counter_init();
    se_protocol_init(state, generated);
    encoder_init(system_milliseconds);
    (void)display_init();
    ui_init(system_milliseconds);

    for (;;) {
        uint8_t byte;

        enum ui_action action;

        /* Read before the UART, so the encoder is polled even when no
         * byte arrives. */
        action = ui_event(encoder_poll(system_milliseconds), system_milliseconds);
        if (action == UI_NONE) {
            action = ui_poll(system_milliseconds);
        }
        if (action == UI_RESTART) {
            SCB_AIRCR = SCB_AIRCR_SYSRESET;
            for (;;) {
            }
        }
        if (action != UI_NONE) {
            /* The outcome of an approval, sent on its own. */
            se_finish(action, reply, sizeof(reply));
            if (reply[0] != '\0') {
                uart_write(reply);
                uart_write("\r\n");
            }
        }

        if (!uart_read_byte(&byte)) {
            continue;
        }
        if (byte == '\r') {
            continue;
        }
        if (byte != '\n') {
            if (length < SE_LINE_MAX) {
                line[length++] = (char)byte;
            } else {
                too_long = 1;
            }
            continue;
        }

        line[length] = '\0';
        if (too_long || uart_take_overflow()) {
            uart_write("ERR TOO_LONG\r\n");
        } else if (length != 0u) {
            se_handle(line, reply, sizeof(reply), system_milliseconds);
            uart_write(reply);
            uart_write("\r\n");
        }
        length = 0u;
        too_long = 0;
    }
}
