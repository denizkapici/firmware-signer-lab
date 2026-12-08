#ifndef SIGNER_SE_LINK_H
#define SIGNER_SE_LINK_H

#include <stdint.h>

/*
 * Transport to the secure element: USART3 on PB10 (TX) / PB11 (RX),
 * 115200 8N1. Received bytes go to a buffer from the USART3 interrupt,
 * so nothing is lost while the main loop sleeps or writes to the host:
 * the outcome of an approval arrives whenever the person decides.
 */

#define SE_LINK_LINE_MAX 220u

void se_link_init(void);

/* Sends `line` and a line break. */
void se_link_send(const char *line);

/* Non-blocking: returns 1 and stores the next complete line (without the
 * line break) if one has arrived. Damaged lines, empty lines and lines
 * that do not fit in `size` are dropped. */
int se_link_receive(char *line, uint32_t size);

/* Waits up to `timeout_ms` for the next line (as se_link_receive()).
 * Returns 0 on timeout. */
int se_link_wait(char *line, uint32_t size, uint32_t timeout_ms);

/* Drops everything received so far, sends `request`, then waits for a
 * reply line starting with "SE ", "ERR ", "PENDING" or "CANCELLED" (other
 * lines, such as the secure element's start messages, are skipped), up
 * to `timeout_ms` for each line. Returns 1 if a reply arrived, 0 on
 * timeout. */
int se_link_exchange(const char *request, char *reply, uint32_t reply_size,
                     uint32_t timeout_ms);

#endif
