/* SSD1306 128x64 OLED over I2C: the display output layer (display.h). */

#include "display.h"
#include "font5x7.h"
#include "i2c.h"

#define SSD1306_ADDRESS 0x3Cu
#define CONTROL_COMMANDS 0x00u
#define CONTROL_DATA     0x40u
#define WIDTH 128u
#define CELL  6u

static const uint8_t init_commands[] = {
    0xAE,             /* display off */
    0xD5, 0x80,       /* clock divide */
    0xA8, 0x3F,       /* multiplex: 64 rows */
    0xD3, 0x00,       /* display offset 0 */
    0x40,             /* start line 0 */
    0x8D, 0x14,       /* charge pump on */
    0x20, 0x00,       /* horizontal addressing */
    0xA1,             /* column 127 = SEG0 (module orientation) */
    0xC8,             /* scan COM63..COM0 */
    0xDA, 0x12,       /* COM pins */
    0x81, 0xCF,       /* contrast */
    0xD9, 0xF1,       /* pre-charge */
    0xDB, 0x40,       /* VCOMH */
    0xA4,             /* show RAM */
    0xA6,             /* normal (not inverted) */
};

static const uint8_t window[] = {
    0x21, 0x00, 0x7F, /* columns 0..127 */
    0x22, 0x00, 0x07, /* pages 0..7 */
};

static const uint8_t display_on[] = { 0xAF };

static int commands(const uint8_t *list, uint32_t length)
{
    return i2c_write(SSD1306_ADDRESS, CONTROL_COMMANDS, list, length);
}

int display_hardware_init(void)
{
    i2c_init();
    return commands(init_commands, sizeof(init_commands));
}

int display_hardware_show(const display_text text)
{
    uint8_t page[WIDTH];

    if (!commands(window, sizeof(window))) {
        return 0;
    }

    for (uint32_t line = 0u; line < DISPLAY_LINES; ++line) {
        int ended = 0;

        for (uint32_t i = 0u; i < WIDTH; ++i) {
            page[i] = 0u;
        }
        for (uint32_t column = 0u; column < DISPLAY_COLUMNS; ++column) {
            char ch = text[line][column];
            if (ch == '\0') {
                ended = 1;
            }
            if (ended || ch == ' ') {
                continue;
            }
            const uint8_t *glyph = font5x7[(ch >= 32 && ch < 127) ? ch - 32 : '?' - 32];
            for (uint32_t x = 0u; x < 5u; ++x) {
                page[column * CELL + x] = glyph[x];
            }
        }
        if (!i2c_write(SSD1306_ADDRESS, CONTROL_DATA, page, WIDTH)) {
            return 0;
        }
    }

    /* The panel is switched on only after the first complete frame, so
     * it never shows leftover RAM contents. */
    return commands(display_on, sizeof(display_on));
}
