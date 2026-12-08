/* The encoder reads GPIOB directly. Here its registers are plain
 * variables: the harness sets the pins in fuzz_gpiob_idr. board.h has an
 * include guard, so encoder.c sees these definitions. */
#include "board.h"

#undef RCC_AHB1ENR
#undef GPIOB_MODER
#undef GPIOB_PUPDR
#undef GPIOB_IDR

static uint32_t fuzz_rcc_ahb1enr;
static uint32_t fuzz_gpiob_moder;
static uint32_t fuzz_gpiob_pupdr;
uint32_t fuzz_gpiob_idr = 0xFFFFFFFFu;

#define RCC_AHB1ENR fuzz_rcc_ahb1enr
#define GPIOB_MODER fuzz_gpiob_moder
#define GPIOB_PUPDR fuzz_gpiob_pupdr
#define GPIOB_IDR   fuzz_gpiob_idr

#include "modules.h"
#include "encoder.c"

void fuzz_reset_encoder(void)
{
    position = 0u;
    quarter_steps = 0;
    switch_raw = 0;
    switch_stable = 0;
    switch_armed = 0;
    switch_since = 0u;
}
