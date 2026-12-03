#ifndef SIGNER_SE_LINK_H
#define SIGNER_SE_LINK_H

#include <stdint.h>

/*
 * Transport to the secure element: USART3 on PB10 (TX) / PB11 (RX),
 * 115200 8N1, polled. One request line, one reply line.
 */

void se_link_init(void);

/* Sends `request` and a line break, then waits up to `timeout_ms` for a
 * reply line starting with "SE ", "SIG " or "ERR " (other lines, such as
 * the secure element's start messages, are skipped). Stores it without
 * the line break. Returns 1 if a reply arrived, 0 on timeout or if it did
 * not fit. */
int se_link_exchange(const char *request, char *reply, uint32_t reply_size,
                     uint32_t timeout_ms);

#endif
