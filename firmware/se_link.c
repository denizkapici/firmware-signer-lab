#include "se_link.h"

#include "board.h"
#include "system.h"

/* APB1 = 16 MHz: 16 000 000 / 115 200 = 138.9 -> 0x8B (0.08 % error). */
#define LINK_BRR 0x8Bu

void se_link_init(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIOBEN;
    RCC_APB1ENR |= RCC_APB1ENR_USART3EN;
    (void)RCC_APB1ENR;

    /* PB10, PB11: alternate function 7 (USART3). */
    GPIOB_MODER = (GPIOB_MODER & ~((3u << 20) | (3u << 22))) | (2u << 20) | (2u << 22);
    GPIOB_AFRH = (GPIOB_AFRH & ~((15u << 8) | (15u << 12))) | (7u << 8) | (7u << 12);

    USART3_BRR = LINK_BRR;
    USART3_CR1 = USART_CR1_UE | USART_CR1_TE | USART_CR1_RE;
}

static void send(const char *text)
{
    while (*text != '\0') {
        while ((USART3_SR & USART_SR_TXE) == 0u) {
        }
        USART3_DR = (uint8_t)*text++;
    }
}

static int is_reply(const char *line)
{
    return (line[0] == 'S' && line[1] == 'E' && line[2] == ' ') ||
           (line[0] == 'S' && line[1] == 'I' && line[2] == 'G' && line[3] == ' ') ||
           (line[0] == 'E' && line[1] == 'R' && line[2] == 'R' && line[3] == ' ');
}

int se_link_exchange(const char *request, char *reply, uint32_t reply_size,
                     uint32_t timeout_ms)
{
    uint32_t start;
    uint32_t kicked;
    uint32_t length = 0u;
    int overflow = 0;

    if (reply_size < 5u) {
        return 0;
    }

    /* Drop anything left over (start messages, a late reply): reading SR
     * then DR also clears an overrun. */
    while ((USART3_SR & (USART_SR_RXNE | USART_SR_ORE)) != 0u) {
        (void)USART3_DR;
    }

    send(request);
    send("\n");

    start = system_milliseconds;
    kicked = start;
    while ((uint32_t)(system_milliseconds - start) < timeout_ms) {
        uint32_t status = USART3_SR;
        uint8_t byte;

        /* Kick the watchdog once per millisecond, not on every poll. */
        if (system_milliseconds != kicked) {
            kicked = system_milliseconds;
            watchdog_kick();
        }
        if ((status & (USART_SR_RXNE | USART_SR_ORE)) == 0u) {
            continue;
        }
        byte = (uint8_t)USART3_DR;
        if ((status & (USART_SR_FE | USART_SR_NE | USART_SR_PE | USART_SR_ORE)) != 0u) {
            overflow = 1;     /* a damaged line is never used */
            continue;
        }
        if (byte == '\r') {
            continue;
        }
        if (byte != '\n') {
            if (length + 1u < reply_size) {
                reply[length++] = (char)byte;
            } else {
                overflow = 1;
            }
            continue;
        }
        reply[length] = '\0';
        if (!overflow && is_reply(reply)) {
            return 1;
        }
        length = 0u;
        overflow = 0;
    }
    reply[0] = '\0';
    return 0;
}
