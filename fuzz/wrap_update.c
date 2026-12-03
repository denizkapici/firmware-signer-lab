#include "modules.h"

/* update.c is the only application module that touches core registers
 * directly. board.h is included first (its include guard then makes
 * update.c's own #include a no-op) and the three registers are replaced:
 * the vector table address tells update_init() which slot is running,
 * and writing the reset register performs a simulated reset. */
#include "board.h"

static uint32_t fuzz_vtor;
static uint32_t fuzz_uart4_sr = 1u << 6;   /* transmission complete */

static uint32_t *fuzz_reset_register(void)
{
    fuzz_reset();
}

#undef SCB_VTOR
#define SCB_VTOR fuzz_vtor
#undef UART4_SR
#define UART4_SR fuzz_uart4_sr
#undef SCB_AIRCR
#define SCB_AIRCR (*fuzz_reset_register())

#include "update.c"

void fuzz_reset_update(uint32_t running_slot_address)
{
    fuzz_vtor = running_slot_address + IMAGE_HEADER_SIZE;
    running_slot = 0u;
    running_version = 0u;
    transfer_open = 0;
    transfer_slot = 0u;
    transfer_size = 0u;
    transfer_offset = 0u;
}
