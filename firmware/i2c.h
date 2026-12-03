#ifndef SIGNER_I2C_H
#define SIGNER_I2C_H

#include <stdint.h>

/*
 * I2C1 master on PB6 (SCL) / PB7 (SDA), 400 kHz, polling.
 * Used for the approval display. Every wait has a time limit, so a
 * missing or stuck device can never hang the firmware.
 */

void i2c_init(void);

/* Sends `first` followed by `length` bytes of `data` to the 7-bit
 * address in one transfer. Returns 1 on success, 0 if the device did not
 * acknowledge or the bus did not respond. */
int i2c_write(uint8_t address, uint8_t first, const uint8_t *data, uint32_t length);

#endif
