ENTRY(Reset_Handler)

/*
 * Secure element firmware: runs from the start of its own flash. Sectors
 * 2-4 hold the counter log and the key store (as on the signer MCU before
 * v0.10), so the code must fit in sectors 0-1 (32 KB).
 */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 32K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

INCLUDE sections.ld
