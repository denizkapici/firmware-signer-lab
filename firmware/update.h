#ifndef SIGNER_UPDATE_H
#define SIGNER_UPDATE_H

#include <stdint.h>

/*
 * Firmware update support in the application (see docs/secure-boot.md).
 *
 * update_init() runs once at startup. If this image was started as a
 * trial by the bootloader, it confirms itself; it also raises the
 * anti-rollback minimum to its own version.
 *
 * Commands (all answers end with CRLF):
 *   FWINFO                     FWINFO slot=<A|B> version=<n> min=<n> pending=<A|B|none>
 *   FWBEGIN <size>             erase the inactive slot  -> FWREADY slot=<X>
 *   FWDATA <offset> <hex>      program up to 96 bytes   -> FWOK <next offset>
 *   FWEND                      verify and stage         -> FWSTAGED slot=<X> version=<n>
 *   FWABORT                    drop the transfer        -> FWABORTED
 *   REBOOT                     reset the device         -> REBOOTING
 */

void update_init(void);

/* 1 while an image transfer is open (approvals are refused meanwhile). */
int update_in_progress(void);

/* Returns 1 if `command` was a firmware update command (and handled). */
int update_handle_command(const char *command);

#endif
