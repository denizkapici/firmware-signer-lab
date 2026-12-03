# Hardware: signer-board (revision A)

KiCad 10 project in [`signer-board/`](signer-board/). Not manufactured yet.

| Item | Value |
| --- | --- |
| MCU | STM32F407VGT6, LQFP-100, internal 16 MHz HSI (no crystal) |
| Supply | 5 V on J3 → U2 AP2112K-3.3 LDO (EN tied to VIN) → 3.3 V; 1 µF on 5 V |
| Decoupling | nine 100 nF on 3.3 V, plus 1 µF ×3 and 4.7 µF bulk; VCAP1/VCAP2 2.2 µF each |
| Boot | R1 10 kΩ pull-down on BOOT0: boots from flash |
| Reset | NRST with 100 nF to GND (C15) and SW1 to GND; internal pull-up |
| Debug | J1, 5-pin SWD: 1 3V3, 2 SWDIO (PA13), 3 GND, 4 SWCLK (PA14), 5 NRST |
| UART | J2, 3-pin 3.3 V header: 1 PC10 (TX), 2 PC11 (RX), 3 GND |
| Approve button | SW2 from PA0 to 3.3 V, R3 10 kΩ pull-down (pressed = high) |
| Status LED | D1 on PD12 through R2 1 kΩ |
| PCB | 2 layers, 60 × 50 mm, ground zones on both layers |

## Pin map shared with firmware and simulation

| Function | Pin | Firmware | Renode (`simulation/signer.repl`) |
| --- | --- | --- | --- |
| UART TX / RX | PC10 / PC11 | `firmware/uart.c` (UART4, AF8) | `sysbus.uart4` |
| Approve button | PA0 | `firmware/gpio.c` | `gpioPortA.approveButton` |
| Status LED | PD12 | `firmware/gpio.c` | `gpioPortD.statusLed` |
| Secure element link TX / RX | PB10 / PB11 | `firmware/se_link.c` (USART3, AF7, 115200) | `sysbus.usart3` ↔ `SecureElement.uart4` (hub `selink`) |
| Display I2C SCL / SDA | PB6 / PB7 | `firmware/i2c.c`, `firmware/ssd1306.c` (I2C1, AF4, address 0x3C) | `sysbus.i2c1.oled` (`simulation/SSD1306.cs`) |

### Approval display (not in the schematic yet)

The firmware supports a standard 0.96" SSD1306 128×64 I2C OLED module
(4 pins: GND, VCC, SCL, SDA; address 0x3C; most modules include the I2C
pull-ups). Until the board has a header for it, wire a module to PB6
(SCL), PB7 (SDA), 3.3 V and GND. Without a module the firmware reports
`WARN NO_DISPLAY` and works as before.

## Exporting fabrication and review files

Run from this directory with KiCad 10's `kicad-cli` (on Windows it is in
`C:\Program Files\KiCad\10.0\bin\`):

```bash
mkdir -p exports/gerber
kicad-cli sch export pdf  -o exports/signer-board-schematic.pdf signer-board/signer-board.kicad_sch
kicad-cli sch export bom  -o exports/signer-board-bom.csv      signer-board/signer-board.kicad_sch
kicad-cli pcb export gerbers -o exports/gerber/                signer-board/signer-board.kicad_pcb
kicad-cli pcb export drill   -o exports/gerber/                signer-board/signer-board.kicad_pcb
kicad-cli pcb render --side top -o exports/signer-board-top.png signer-board/signer-board.kicad_pcb
```

Commit `exports/` so the board can be reviewed without opening KiCad.

## Known gaps (planned for revision B)

- No reverse-polarity or ESD protection on the 5 V input.
- No USB connection; the UART needs an external USB-UART adapter.
- No mounting holes or test points.
- No secure element (supported by the firmware since v0.10, see
  [docs/secure-element.md](../docs/secure-element.md)): add a second MCU
  or a secure element part on USART3 (PB10/PB11) with its own SWD header.
- No header for the approval display (supported by the firmware since
  v0.9): add a 4-pin header J4 (GND, 3V3, PB6, PB7), with 4.7 kΩ pull-ups
  on SCL/SDA as an option for modules without them.
