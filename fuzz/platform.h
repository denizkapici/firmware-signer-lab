#ifndef FUZZ_PLATFORM_H
#define FUZZ_PLATFORM_H

/*
 * Host replacement for the hardware drivers (flash.c, uart.c, gpio.c,
 * rng.c, system.c), so the real firmware modules can run under libFuzzer
 * with AddressSanitizer and UndefinedBehaviorSanitizer.
 *
 * The STM32F407 flash (1 MB at 0x08000000) is simulated by memory mapped
 * at the same address, so the firmware's absolute flash addresses work
 * unchanged on a 64-bit host.
 */

#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>

#define FUZZ_FLASH_BASE 0x08000000u
#define FUZZ_FLASH_SIZE 0x00100000u
#define FUZZ_SECTORS    12u

/* Abort with a message: an invariant of the firmware was broken. */
#define FUZZ_CHECK(condition, ...)                                         \
    do {                                                                   \
        if (!(condition)) {                                                \
            fuzz_fail(__FILE__, __LINE__, #condition, __VA_ARGS__);         \
        }                                                                  \
    } while (0)

__attribute__((noreturn, format(printf, 4, 5)))
void fuzz_fail(const char *file, int line, const char *condition,
               const char *format, ...);

/* --- flash ------------------------------------------------------------ */

void fuzz_flash_map(void);                 /* once; maps and erases */
uint8_t *fuzz_flash(uint32_t address);
uint32_t fuzz_sector_address(uint32_t sector);
uint32_t fuzz_sector_size(uint32_t sector);
uint32_t fuzz_sector_of(uint32_t address); /* FUZZ_SECTORS if outside */

/* Bit mask of sectors the firmware may erase or program right now. Any
 * other erase or write is reported as a firmware bug. */
extern uint32_t fuzz_flash_writable;

/* Sectors changed since the last call (bit mask), for fast restores. */
uint32_t fuzz_flash_take_dirty(void);

enum fuzz_fault {
    FUZZ_FAULT_NONE = 0,
    FUZZ_FAULT_ERROR,      /* operation reports an error after a partial write */
    FUZZ_FAULT_POWER_CUT   /* partial write, then the device loses power */
};

/* Arm a fault for the next flash operation. `keep` is how many words
 * (or, for an erase, how many bytes / 4) complete before the fault and
 * `mask` is ANDed into the next word, so it is only partly programmed. */
void fuzz_flash_arm_fault(enum fuzz_fault fault, uint32_t keep, uint32_t mask);

/* An armed fault has not been used by a flash operation yet. */
int fuzz_flash_fault_pending(void);

/* Set when an armed power cut happened; cleared by the caller. */
extern int fuzz_power_cut;

/* --- UART, GPIO, time, RNG, reset --------------------------------------- */

void fuzz_output_clear(void);
const char *fuzz_output(size_t *length);

extern int fuzz_led;               /* output */
extern int fuzz_rng_fail;          /* input: make the RNG report an error */
extern uint32_t fuzz_rng_state;    /* input: deterministic RNG seed */

/* REBOOT and the power-cut fault jump here. */
extern jmp_buf fuzz_reset_point;
extern int fuzz_reset_armed;
__attribute__((noreturn)) void fuzz_reset(void);

/* --- firmware module state ----------------------------------------------- */

/* Zero the static variables of each module, as a reset clears RAM. */
void fuzz_reset_protocol(void);
void fuzz_reset_approval(void);
void fuzz_reset_update(uint32_t running_slot_address);
void fuzz_reset_bootstate(void);
void fuzz_reset_counter(void);
void fuzz_reset_keystore(void);
void fuzz_reset_pin_store(void);

/* --- secure element user interface (fuzz_ui) ------------------------ */

/* fuzz/wrap_encoder.c: the encoder's input register. Bits 12 (A), 13 (B)
 * and 14 (switch) are the pins; 0 = contact closed. */
extern uint32_t fuzz_gpiob_idr;
void fuzz_reset_encoder(void);
void fuzz_reset_ui_module(void);    /* fuzz/wrap_ui.c: the real ui.c */

/* fuzz/display_stub.c: the display (display_hardware_* in display.h). */
extern int fuzz_display_present;    /* input: a display answers at init */
extern int fuzz_display_fail;       /* input: updates fail */
extern uint32_t fuzz_display_frames; /* output: frames shown */
extern char fuzz_display_shown[8][22]; /* output: what the person sees */
void fuzz_reset_display(void);

/* --- secure element link ------------------------------------------------- */

/* The signer MCU's side of the link (firmware/se_link.h). Every line it
 * sends goes to fuzz_se_link (NULL: nobody listens), which answers by
 * queueing lines with fuzz_se_link_push(); se_link_receive() and
 * se_link_wait() take them in order, se_link_exchange() first drops the
 * queue. A line too long for the reader's buffer is dropped, as on the
 * device. */
typedef void (*fuzz_se_link_fn)(const char *line);
extern fuzz_se_link_fn fuzz_se_link;
void fuzz_se_link_push(const char *line);
void fuzz_se_link_clear(void);

/* --- secure element user interface (fuzz/ui_stub.c) ---------------------- */

extern int fuzz_ui_locked;          /* input: the PIN has not been entered */
extern int fuzz_ui_busy;            /* input: menu, backup or restore open */
extern int fuzz_ui_fail;            /* input: ui_approval_start() fails */
extern uint8_t fuzz_ui_restored[32];    /* input: seed of a restore */
extern int fuzz_ui_restore_result;      /* output: ui_restore_finish() */
extern uint32_t fuzz_ui_code;       /* output: code shown with the request */
extern char fuzz_ui_shown[3][65];   /* output: request ID, digest, target shown */
void fuzz_reset_ui(void);
int fuzz_ui_approving(void);
/* The person chooses the code shown (correct) or another one: UI_APPROVED
 * or UI_REJECTED, or UI_NONE if nothing is shown. */
int fuzz_ui_choose(int correct);

/* --- signed images ------------------------------------------------------- */

/* Fixed Ed25519 key used for firmware images in the fuzz build (seed
 * 00 01 02 .. 1f). firmware_public_key in fuzz/include matches it. */
extern const uint8_t fuzz_image_seed[32];

/* Writes a valid signature into the header of `slot` (which must already
 * hold a header with a usable size). Returns 0 if the size is unusable. */
int fuzz_sign_image(uint8_t *slot, uint32_t slot_size);

#endif
