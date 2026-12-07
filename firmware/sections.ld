/* Section layout shared by the bootloader, the application and the
 * crypto test image. Each includes this after defining MEMORY. */

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
    .isr_vector :
    {
        KEEP(*(.isr_vector))
    } > FLASH

    .text :
    {
        *(.text*)
        *(.rodata*)
        . = ALIGN(4);
    } > FLASH

    .ARM.exidx :
    {
        *(.ARM.exidx*)
        . = ALIGN(4);
    } > FLASH

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH

    _sidata = LOADADDR(.data);

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM AT > RAM
    /* AT > RAM: the load address equals the RAM address. Otherwise it
     * follows .data in flash, and a loader that zero-fills sections at
     * their load address (Renode's LoadELF does) would overwrite flash
     * past the code: with the 64 KB Argon2 area of the secure element,
     * its key store. */
}
