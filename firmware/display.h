#ifndef SIGNER_DISPLAY_H
#define SIGNER_DISPLAY_H

#include <stdint.h>

/*
 * The secure element's display (threat T5, trusted path): what the person
 * approves is shown by the part that signs, so a compromised signer MCU
 * cannot show one request and have another signed. The approval screen:
 *
 *   APPROVE ID <first 8 hex digits of the request ID>
 *   TARGET:
 *   <target, upper case, up to two lines>
 *
 *   DIGEST FIRST/LAST:
 *   <first 16 hex digits of the digest, in groups of 4>
 *   <last 16 hex digits>
 *    4821 1937>0254 7710      (the codes; '>' marks the selected one)
 *
 * The host prints the first seven lines and the code to choose
 * (signer_lab.protocol.approval_lines, confirmation_code). Without a
 * display nothing can be approved.
 */

#define DISPLAY_LINES   8u
#define DISPLAY_COLUMNS 21u

typedef char display_text[DISPLAY_LINES][DISPLAY_COLUMNS + 1u];

/* Detects and initialises the display. Returns 1 if one answered. */
int display_init(void);
int display_present(void);

/* The approval screen above, `selected` marked with '>'. Returns 0 if
 * there is no display, it could not be updated, or the fields are
 * malformed: the request must then not be offered for approval. */
int display_approval(const char *request_id, const char *digest, const char *target,
                     const uint16_t codes[4], uint32_t selected);

/* Shows up to DISPLAY_LINES lines (null for an empty line), in upper
 * case. Returns 0 if a display is present but could not be updated. */
int display_lines(const char *const lines[DISPLAY_LINES]);

/* Output layer, implemented by ssd1306.c (and by the fuzz platform). */
int display_hardware_init(void);
int display_hardware_show(const display_text text);

#endif
