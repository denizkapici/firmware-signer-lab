#include "se_protocol.h"

#include "monocypher.h"

/* Linker symbols (sections.ld): the image in flash ends with the initial
 * values of .data, which start at _sidata. */
extern const uint8_t _sidata[];
extern uint8_t _sdata[];
extern uint8_t _edata[];

#define FLASH_START 0x08000000u

void se_firmware_measurement(uint8_t measurement[32])
{
    /* Addresses as numbers: the symbols are different objects. */
    uint32_t data_size = (uint32_t)((uintptr_t)_edata - (uintptr_t)_sdata);
    uint32_t length = (uint32_t)((uintptr_t)_sidata - FLASH_START) + data_size;

    /* The same bytes as secure-element.bin (objcopy -O binary), so the
     * host can compute the expected value from a release file. */
    crypto_blake2b(measurement, 32u, (const uint8_t *)FLASH_START, length);
}
