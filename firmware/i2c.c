#include "i2c.h"

#include "board.h"

/* Polls per wait. One byte at 400 kHz takes about 360 CPU cycles at
 * 16 MHz; this limit is many times that and still well below the 4 s
 * watchdog. */
#define I2C_WAIT_LIMIT 20000u

/* APB1 = 16 MHz HSI. Fast mode, duty 2: CCR = 16 MHz / (3 * 400 kHz),
 * rounded up; TRISE = 300 ns * 16 MHz + 1. */
#define I2C_FREQ_MHZ 16u
#define I2C_CCR_FAST 14u
#define I2C_TRISE_FAST 5u

static void configure(void)
{
    I2C1_CR1 = I2C_CR1_SWRST;
    I2C1_CR1 = 0u;
    I2C1_CR2 = I2C_FREQ_MHZ;
    I2C1_CCR = I2C_CCR_FS | I2C_CCR_FAST;
    I2C1_TRISE = I2C_TRISE_FAST;
    I2C1_CR1 = I2C_CR1_PE;
}

void i2c_init(void)
{
    RCC_AHB1ENR |= RCC_AHB1ENR_GPIOBEN;
    RCC_APB1ENR |= RCC_APB1ENR_I2C1EN;
    (void)RCC_APB1ENR;

    /* PB6, PB7: alternate function 4, open drain, pull-up, high speed. */
    GPIOB_MODER = (GPIOB_MODER & ~((3u << 12) | (3u << 14))) | (2u << 12) | (2u << 14);
    GPIOB_OTYPER |= (1u << 6) | (1u << 7);
    GPIOB_OSPEEDR |= (3u << 12) | (3u << 14);
    GPIOB_PUPDR = (GPIOB_PUPDR & ~((3u << 12) | (3u << 14))) | (1u << 12) | (1u << 14);
    GPIOB_AFRL = (GPIOB_AFRL & ~((15u << 24) | (15u << 28))) | (4u << 24) | (4u << 28);

    configure();
}

/* Waits for `flag` in SR1. Returns 0 on a NACK, a bus error or a timeout. */
static int wait_for(uint32_t flag)
{
    for (uint32_t i = 0u; i < I2C_WAIT_LIMIT; ++i) {
        uint32_t status = I2C1_SR1;
        if ((status & (I2C_SR1_AF | I2C_SR1_BERR | I2C_SR1_ARLO)) != 0u) {
            return 0;
        }
        if ((status & flag) != 0u) {
            return 1;
        }
    }
    return 0;
}

static int send(uint8_t byte)
{
    if (!wait_for(I2C_SR1_TXE)) {
        return 0;
    }
    I2C1_DR = byte;
    return 1;
}

static int fail(void)
{
    I2C1_CR1 |= I2C_CR1_STOP;
    /* Clear error flags; a reset also releases a stuck peripheral. */
    I2C1_SR1 = 0u;
    configure();
    return 0;
}

int i2c_write(uint8_t address, uint8_t first, const uint8_t *data, uint32_t length)
{
    I2C1_CR1 |= I2C_CR1_START;
    if (!wait_for(I2C_SR1_SB)) {
        return fail();
    }

    I2C1_DR = (uint32_t)address << 1;
    if (!wait_for(I2C_SR1_ADDR)) {
        return fail();
    }
    (void)I2C1_SR2;     /* reading SR1 then SR2 clears ADDR */

    if (!send(first)) {
        return fail();
    }
    for (uint32_t i = 0u; i < length; ++i) {
        if (!send(data[i])) {
            return fail();
        }
    }
    if (!wait_for(I2C_SR1_BTF)) {
        return fail();
    }
    I2C1_CR1 |= I2C_CR1_STOP;
    return 1;
}
