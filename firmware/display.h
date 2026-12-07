#ifndef SIGNER_DISPLAY_H
#define SIGNER_DISPLAY_H

#include <stdint.h>

/*
 * Approval display (threat T5): while a request waits for the button, the
 * display shows what will be signed, so the person pressing the button
 * can compare it with what the host asked for:
 *
 *   APPROVE?
 *   TARGET:
 *   <target, upper case, up to two lines>
 *
 *   DIGEST FIRST/LAST:
 *   <first 16 hex digits of the digest, in groups of 4>
 *   <last 16 hex digits>
 *   ID <first 8 hex digits of the request ID>
 *
 * The host prints the same lines (signer_lab.protocol.display_lines).
 * The display is optional hardware: without one, approvals work as
 * before (LED only) and the device reports WARN NO_DISPLAY at start.
 */

#define DISPLAY_LINES   8u
#define DISPLAY_COLUMNS 21u

typedef char display_text[DISPLAY_LINES][DISPLAY_COLUMNS + 1u];

/* Detects and initialises the display. Returns 1 if one answered. */
int display_init(void);
int display_present(void);

void display_idle(void);

/* Shows a pending request. Returns 0 only if a display is present but
 * could not be updated: the request must then not be offered for
 * approval. */
int display_request(const char *request_id, const char *digest, const char *target);

/* Shows the outcome of a request: a title and an optional detail line. */
void display_result(const char *title, const char *detail);

/* The secure element's approval screen: the request as display_request()
 * shows it, with the four codes to choose from on the last line instead
 * of the ID (which moves to the title). `selected` is marked with '>'.
 * Returns 0 if a display is present but could not be updated. */
int display_approval(const char *request_id, const char *digest, const char *target,
                     const uint16_t codes[4], uint32_t selected);

/* Shows up to DISPLAY_LINES lines (null for an empty line), in upper
 * case. Returns 0 if a display is present but could not be updated. */
int display_lines(const char *const lines[DISPLAY_LINES]);

/* Output layer, implemented by ssd1306.c (and by the fuzz platform). */
int display_hardware_init(void);
int display_hardware_show(const display_text text);

#endif
