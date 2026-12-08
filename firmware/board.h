#ifndef SIGNER_BOARD_H
#define SIGNER_BOARD_H

/*
 * STM32F407 register map used by the signer firmware.
 * Only the registers the firmware touches are listed; addresses come from
 * RM0090 (STM32F405/407 reference manual).
 */

#include <stdint.h>

#define REG32(address) (*(volatile uint32_t *)(address))

/* Core clock after reset: 16 MHz HSI, no PLL. */
#define SIGNER_CORE_CLOCK_HZ 16000000u

/* RCC */
#define RCC_CR       REG32(0x40023800u)
#define RCC_PLLCFGR  REG32(0x40023804u)
#define RCC_CSR      REG32(0x40023874u)
#define RCC_AHB1ENR  REG32(0x40023830u)
#define RCC_AHB2ENR  REG32(0x40023834u)
#define RCC_APB1ENR  REG32(0x40023840u)

#define RCC_CR_PLLON  (1u << 24)
#define RCC_CR_PLLRDY (1u << 25)
#define RCC_AHB2ENR_RNGEN (1u << 6)

#define RCC_AHB1ENR_GPIOAEN (1u << 0)
#define RCC_AHB1ENR_GPIOBEN (1u << 1)
#define RCC_AHB1ENR_GPIOCEN (1u << 2)
#define RCC_AHB1ENR_GPIODEN (1u << 3)
#define RCC_APB1ENR_USART3EN (1u << 18)
#define RCC_APB1ENR_UART4EN (1u << 19)
#define RCC_APB1ENR_I2C1EN  (1u << 21)

#define RCC_CSR_RMVF    (1u << 24)
#define RCC_CSR_IWDGRST (1u << 29)

/* GPIOA: approval button on PA0 */
#define GPIOA_MODER  REG32(0x40020000u)
#define GPIOA_PUPDR  REG32(0x4002000Cu)
#define GPIOA_IDR    REG32(0x40020010u)

/* GPIOB: I2C1 SCL/SDA on PB6/PB7 (display); secure element encoder on
 * PB12-PB14 */
#define GPIOB_MODER   REG32(0x40020400u)
#define GPIOB_OTYPER  REG32(0x40020404u)
#define GPIOB_OSPEEDR REG32(0x40020408u)
#define GPIOB_PUPDR   REG32(0x4002040Cu)
#define GPIOB_IDR     REG32(0x40020410u)
#define GPIOB_AFRL    REG32(0x40020420u)

/* GPIOC: UART4 TX/RX on PC10/PC11 */
#define GPIOC_MODER  REG32(0x40020800u)
#define GPIOC_AFRH   REG32(0x40020824u)

/* GPIOD: status LED on PD12 */
#define GPIOD_MODER  REG32(0x40020C00u)
#define GPIOD_OTYPER REG32(0x40020C04u)
#define GPIOD_PUPDR  REG32(0x40020C0Cu)
#define GPIOD_BSRR   REG32(0x40020C18u)

/* USART3: link to the secure element on PB10 (TX) / PB11 (RX) */
#define USART3_SR    REG32(0x40004800u)
#define USART3_DR    REG32(0x40004804u)
#define USART3_BRR   REG32(0x40004808u)
#define USART3_CR1   REG32(0x4000480Cu)
#define GPIOB_AFRH   REG32(0x40020424u)

/* UART4 */
#define UART4_SR     REG32(0x40004C00u)
#define UART4_DR     REG32(0x40004C04u)
#define UART4_BRR    REG32(0x40004C08u)
#define UART4_CR1    REG32(0x40004C0Cu)

#define USART_SR_PE    (1u << 0)
#define USART_SR_FE    (1u << 1)
#define USART_SR_NE    (1u << 2)
#define USART_SR_ORE   (1u << 3)
#define USART_SR_RXNE  (1u << 5)
#define USART_SR_TXE   (1u << 7)
#define USART_CR1_RE     (1u << 2)
#define USART_CR1_TE     (1u << 3)
#define USART_CR1_RXNEIE (1u << 5)
#define USART_CR1_UE     (1u << 13)

/* I2C1 (display) */
#define I2C1_CR1     REG32(0x40005400u)
#define I2C1_CR2     REG32(0x40005404u)
#define I2C1_DR      REG32(0x40005410u)
#define I2C1_SR1     REG32(0x40005414u)
#define I2C1_SR2     REG32(0x40005418u)
#define I2C1_CCR     REG32(0x4000541Cu)
#define I2C1_TRISE   REG32(0x40005420u)

#define I2C_CR1_PE    (1u << 0)
#define I2C_CR1_START (1u << 8)
#define I2C_CR1_STOP  (1u << 9)
#define I2C_CR1_SWRST (1u << 15)
#define I2C_SR1_SB    (1u << 0)
#define I2C_SR1_ADDR  (1u << 1)
#define I2C_SR1_BTF   (1u << 2)
#define I2C_SR1_TXE   (1u << 7)
#define I2C_SR1_BERR  (1u << 8)
#define I2C_SR1_ARLO  (1u << 9)
#define I2C_SR1_AF    (1u << 10)
#define I2C_SR2_BUSY  (1u << 1)
#define I2C_CCR_FS    (1u << 15)

/* Random number generator */
#define RNG_CR       REG32(0x50060800u)
#define RNG_SR       REG32(0x50060804u)
#define RNG_DR       REG32(0x50060808u)

#define RNG_CR_RNGEN (1u << 2)
#define RNG_SR_DRDY  (1u << 0)
#define RNG_SR_CECS  (1u << 1)
#define RNG_SR_SECS  (1u << 2)
#define RNG_SR_CEIS  (1u << 5)
#define RNG_SR_SEIS  (1u << 6)

/* Embedded flash interface */
#define FLASH_KEYR   REG32(0x40023C04u)
#define FLASH_SR     REG32(0x40023C0Cu)
#define FLASH_CR     REG32(0x40023C10u)

#define FLASH_SR_EOP      (1u << 0)
#define FLASH_SR_ERRORS   (0xF0u)          /* WRPERR, PGAERR, PGPERR, PGSERR */
#define FLASH_SR_BSY      (1u << 16)
#define FLASH_CR_PG       (1u << 0)
#define FLASH_CR_SER      (1u << 1)
#define FLASH_CR_PSIZE_32 (2u << 8)
#define FLASH_CR_STRT     (1u << 16)
#define FLASH_CR_LOCK     (1u << 31)

/*
 * Flash layout (see docs/secure-boot.md):
 *   sectors 0-1  0x08000000  32 KB  bootloader (firmware/boot/boot.ld)
 *   sector  2    0x08008000  16 KB  approval counter log A
 *   sector  3    0x0800C000  16 KB  key store
 *   sector  4    0x08010000  64 KB  approval counter log B
 *   sector  5    0x08020000 128 KB  application slot A (firmware/app-a.ld)
 *   sector  6    0x08040000 128 KB  application slot B (firmware/app-b.ld)
 *   sectors 7-8  0x08060000 2x128 KB boot state log
 */
#define KEYSTORE_SECTOR  3u
#define KEYSTORE_ADDRESS 0x0800C000u

#define COUNTER_A_SECTOR  2u
#define COUNTER_A_ADDRESS 0x08008000u
#define COUNTER_A_SIZE    0x4000u
#define COUNTER_B_SECTOR  4u
#define COUNTER_B_ADDRESS 0x08010000u
#define COUNTER_B_SIZE    0x10000u

/* Application slots (sectors 5 and 6, 128 KB each), each holding a
 * signed image linked for that slot. */
#define SLOT_A_SECTOR  5u
#define SLOT_A_ADDRESS 0x08020000u
#define SLOT_B_SECTOR  6u
#define SLOT_B_ADDRESS 0x08040000u
#define SLOT_SIZE      0x20000u

/* Boot state log (sectors 7 and 8, 128 KB each). */
#define BOOTSTATE_A_SECTOR  7u
#define BOOTSTATE_A_ADDRESS 0x08060000u
#define BOOTSTATE_B_SECTOR  8u
#define BOOTSTATE_B_ADDRESS 0x08080000u
#define BOOTSTATE_SIZE      0x20000u

/* System control block */
#define SCB_VTOR  REG32(0xE000ED08u)
#define SCB_AIRCR REG32(0xE000ED0Cu)
#define SCB_AIRCR_SYSRESET (0x05FA0000u | (1u << 2))

/* Independent watchdog */
#define IWDG_KR      REG32(0x40003000u)
#define IWDG_PR      REG32(0x40003004u)
#define IWDG_RLR     REG32(0x40003008u)
#define IWDG_SR      REG32(0x4000300Cu)

/* SysTick */
#define SYST_CSR     REG32(0xE000E010u)
#define SYST_RVR     REG32(0xE000E014u)
#define SYST_CVR     REG32(0xE000E018u)

/* NVIC and fault status (System Control Block) */
#define NVIC_ISER(n) REG32(0xE000E100u + 4u * (n))
#define SCB_SHCSR    REG32(0xE000ED24u)
#define SCB_CFSR     REG32(0xE000ED28u)
#define SCB_HFSR     REG32(0xE000ED2Cu)
#define SCB_MMFAR    REG32(0xE000ED34u)
#define SCB_BFAR     REG32(0xE000ED38u)

#define USART3_IRQn 39u
#define UART4_IRQn 52u

/* Handlers referenced from the vector table in startup.s. */
void SysTick_Handler(void);
void USART3_IRQHandler(void);
void UART4_IRQHandler(void);
void fault_report(const uint32_t *frame) __attribute__((noreturn));

#endif
