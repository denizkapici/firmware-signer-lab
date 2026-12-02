/* Shared by the module wrappers below: each wrapper compiles one firmware
 * source file unchanged and adds a function that zeroes its static
 * variables, which is what a reset does to RAM on the device. */
#include "platform.h"
#include <string.h>
