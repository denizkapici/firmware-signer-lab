#include "se_link.h"

#include "board.h"
#include "system.h"

/* APB1 = 16 MHz: 16 000 000 / 115 200 = 138.9 -> 0x8B (0.08 % error). */
#define LINK_BRR 0x8Bu

/* Power of two, so the index wraps with a mask: holds a full SIG line. */
#define BUFFER_SIZE 256u
#define BUFFER_MASK (BUFFER_SIZE - 1u)

/* Single producer (the interrupt) and single consumer (the main loop):
 * head is written only by the interrupt, tail only by the main loop. */
static volatile uint8_t buffer[BUFFER_SIZE];
static volatile uint32_t head;
static volatile uint32_t tail;
static volatile uint32_t lost;      /* a byte was dropped since the last line */

/* The line being assembled by se_link_receive(). */
static char partial[SE_LINK_LINE_MAX + 1u];
static uint32_t partial_length;
static int partial_damaged;

void USART3_IRQHandler(void)
{
    uint32_t status = USART3_SR;
    uint32_t next;
    uint8_t byte;

    if ((status & (USART_SR_RXNE | USART_SR_ORE)) == 0u) {
        return;
    }
    /* Reading DR clears RXNE, and (after the SR read above) also ORE. */
    byte = (uint8_t)(USART3_DR & 0xFFu);
    if ((status & (USART_SR_ORE | USART_SR_FE | USART_SR_NE | USART_SR_PE)) != 0u) {
        lost = 1u;      /* a damaged line is never used */
        if ((status & USART_SR_ORE) == 0u) {
            return;
        }
    }
    next = (head + 1u) & BUFFER_MASK;
    if (next == tail) {
        lost = 1u;
        return;
    }
    buffer[head] = byte;
    head = next;
}

void se_link_init(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIOBEN;
    RCC_APB1ENR |= RCC_APB1ENR_USART3EN;
    (void)RCC_APB1ENR;

    /* PB10, PB11: alternate function 7 (USART3). */
    GPIOB_MODER = (GPIOB_MODER & ~((3u << 20) | (3u << 22))) | (2u << 20) | (2u << 22);
    GPIOB_AFRH = (GPIOB_AFRH & ~((15u << 8) | (15u << 12))) | (7u << 8) | (7u << 12);

    head = 0u;
    tail = 0u;
    lost = 0u;
    partial_length = 0u;
    partial_damaged = 0;

    USART3_BRR = LINK_BRR;
    USART3_CR1 = USART_CR1_UE | USART_CR1_TE | USART_CR1_RE | USART_CR1_RXNEIE;
    NVIC_ISER(USART3_IRQn / 32u) = 1u << (USART3_IRQn % 32u);
}

void se_link_send(const char *line)
{
    while (*line != '\0') {
        while ((USART3_SR & USART_SR_TXE) == 0u) {
        }
        USART3_DR = (uint8_t)*line++;
    }
    while ((USART3_SR & USART_SR_TXE) == 0u) {
    }
    USART3_DR = (uint8_t)'\n';
}

int se_link_receive(char *line, uint32_t size)
{
    while (tail != head) {
        uint8_t byte = buffer[tail];
        int usable;

        tail = (tail + 1u) & BUFFER_MASK;
        if (lost != 0u) {
            lost = 0u;
            partial_damaged = 1;
        }
        if (byte == '\r') {
            continue;
        }
        if (byte != '\n') {
            if (partial_length < SE_LINK_LINE_MAX) {
                partial[partial_length++] = (char)byte;
            } else {
                partial_damaged = 1;
            }
            continue;
        }

        usable = !partial_damaged && partial_length != 0u && partial_length < size;
        if (usable) {
            for (uint32_t i = 0u; i < partial_length; ++i) {
                line[i] = partial[i];
            }
            line[partial_length] = '\0';
        }
        partial_length = 0u;
        partial_damaged = 0;
        if (usable) {
            return 1;
        }
    }
    return 0;
}

static int starts_with(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (*text++ != *prefix++) {
            return 0;
        }
    }
    return 1;
}

static int is_reply(const char *line)
{
    return starts_with(line, "SE ") || starts_with(line, "ERR ") ||
           starts_with(line, "PENDING") || starts_with(line, "CANCELLED") ||
           starts_with(line, "ATTESTED ");
}

int se_link_wait(char *line, uint32_t size, uint32_t timeout_ms)
{
    uint32_t start = system_milliseconds;
    uint32_t kicked = start;

    while ((uint32_t)(system_milliseconds - start) < timeout_ms) {
        /* Kick the watchdog once per millisecond, not on every poll. */
        if (system_milliseconds != kicked) {
            kicked = system_milliseconds;
            watchdog_kick();
        }
        if (se_link_receive(line, size)) {
            return 1;
        }
    }
    return 0;
}

int se_link_exchange(const char *request, char *reply, uint32_t reply_size,
                     uint32_t timeout_ms)
{
    if (reply_size < 5u) {
        return 0;
    }

    /* Drop anything left over (start messages, a late reply). */
    tail = head;
    lost = 0u;
    partial_length = 0u;
    partial_damaged = 0;

    se_link_send(request);
    while (se_link_wait(reply, reply_size, timeout_ms)) {
        if (is_reply(reply)) {
            return 1;
        }
    }
    reply[0] = '\0';
    return 0;
}
