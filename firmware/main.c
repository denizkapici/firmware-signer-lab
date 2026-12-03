#include <stdint.h>

#include "approval.h"
#include "counter.h"
#include "display.h"
#include "gpio.h"
#include "keystore.h"
#include "protocol.h"
#include "system.h"
#include "uart.h"
#include "update.h"

int main(void)
{
    int watchdog_reset = reset_was_watchdog();

    gpio_init();
    uart_init();
    systick_init();
    watchdog_init();

    if (watchdog_reset) {
        uart_write("WARN WATCHDOG_RESET\r\n");
    }
    keystore_init();
    counter_init();
    uart_write("INFO COUNTER ");
    uart_write_u32(counter_value());
    uart_write("\r\n");

#ifdef SIGNER_TEST_HANG_BEFORE_CONFIRM
    /* Test-only build (firmware/build/test-hang-*.bin): an image that is
     * correctly signed but never confirms itself. The watchdog started by
     * the bootloader resets the device, which must then roll back. */
    uart_write("INFO TEST_HANG\r\n");
    for (;;) {
    }
#endif

    if (display_init()) {
        uart_write("INFO DISPLAY SSD1306\r\n");
        display_idle();
    } else {
        /* Approvals still work, but the person pressing the button cannot
         * see what is being approved (threat T5). */
        uart_write("WARN NO_DISPLAY\r\n");
    }

    update_init();
    uart_write("Signer firmware started\r\n");

    for (;;) {
        uint8_t byte;

        watchdog_kick();

        if (uart_take_overflow()) {
            protocol_mark_overflow();
        }

        approval_poll(system_milliseconds);

        if (uart_read_byte(&byte)) {
            protocol_feed(byte, system_milliseconds);
            continue;
        }

        /* Sleep until the next interrupt: SysTick (1 ms) or UART RX. */
        __asm volatile ("wfi");
    }
}
