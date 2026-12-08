#ifndef SIGNER_GPIO_H
#define SIGNER_GPIO_H

/* PD12: status LED, push-pull, active high: on while a request waits
 * for the person at the secure element. (The approval button on PA0 is
 * gone: the secure element's encoder decides.) */
void gpio_init(void);
void led_set(int on);

#endif
