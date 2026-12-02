#include "modules.h"
#include "keystore.c"

void fuzz_reset_keystore(void)
{
    state = KEYSTORE_EMPTY;
}
