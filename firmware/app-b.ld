ENTRY(Reset_Handler)

/*
 * Application image for slot B (sector 6):
 *
 *   0x08040000  512-byte image header (written by the signing tool)
 *   0x08040200  vector table, then code
 *
 * The same sources are linked a second time for slot A (app-a.ld), so the
 * bootloader can run either slot in place. The vector table must be
 * 512-byte aligned for VTOR (98 entries). See docs/secure-boot.md.
 */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x08040200, LENGTH = 128K - 0x200
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 128K
}

INCLUDE sections.ld
