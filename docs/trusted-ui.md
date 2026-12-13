# Trusted UI

Since v0.11 the secure element has its own display and rotary encoder,
and they are the only place where a request can be approved. Before, the
signer MCU read the approval button and drew the request on its display,
then asked the secure element to sign. A compromised signer MCU could
therefore get signatures without anyone pressing anything (threat T6 in
the [threat model](threat-model.md)). Now:

- the secure element has **no command that signs**. The signer MCU can
  only ask for an approval (`REQUEST`); the signature comes later, on its
  own, and only after a person chose the right code on the secure
  element's screen;
- the secure element is **locked by a 6-digit PIN** each time it starts,
  so a stolen device cannot be used without it;
- the signer MCU has no button and no display any more (v0.11 removed
  them), so nothing it shows or reads can be mistaken for the trusted
  path.

```
 host ──UART4── signer MCU ──USART3── secure element ── display (SSD1306, I2C1)
                (protocol, updates,    (key, counter,  └─ encoder (EC11, PB12-PB14)
                 forwards requests)     PIN, approval)
```

## Hardware

| Part | Secure element pins | Notes |
| --- | --- | --- |
| SSD1306 128×64 OLED | I2C1: PB6 SCL, PB7 SDA | 21 × 8 characters, 5×7 font ([`scripts/font5x7.py`](../scripts/font5x7.py)) |
| Rotary encoder with push switch (EC11 type) | PB12 A, PB13 B, PB14 switch | contacts to ground, internal pull-ups |

Rotation is decoded with a 16-entry transition table: contact bounce adds
and removes quarter steps that cancel out, so it needs no debounce. A
detent counts only when four quarter steps end in the rest position (A and
B high). The switch is debounced for 20 ms, and a switch already held at
start must be released first ([`firmware/se/encoder.c`](../firmware/se/encoder.c)).

Neither part is in the KiCad schematic yet (board revision B).

## PIN

### Setting and entering

A new (or wiped) device asks for a PIN, twice:

```
SET A PIN                  REPEAT THE PIN             ENTER PIN

PIN: * * 7 _ _ _           PIN: 0 _ _ _ _ _           PIN: 0 _ _ _ _ _

PINS DIFFER                                           WRONG PIN
                                                      9 TRIES LEFT
TURN: CHANGE DIGIT         TURN: CHANGE DIGIT         TURN: CHANGE DIGIT
PRESS: NEXT DIGIT          PRESS: NEXT DIGIT          PRESS: NEXT DIGIT
```

Turning changes the current digit, pressing accepts it. Accepted digits
show as `*`, so at most one digit of the PIN is ever on the screen. After
the sixth digit the device saves the PIN (`SAVING PIN`) or checks it
(`CHECKING PIN`); both take a moment because of Argon2. Then it shows
`SIGNER LAB / READY / UNLOCKED` and accepts requests.

**Idle lock (v0.12):** after 5 minutes without a turn, a press or an
approval (`UI_IDLE_LOCK_MS`), the secure element asks for the PIN again
(`ENTER PIN`, `LOCKED AFTER 5 MIN`). Requests are refused with `ERR
LOCKED` until the PIN is entered. An approval in progress is never
interrupted; its end (approved, rejected, timed out or cancelled) counts
as activity.

The PIN is entered on the secure element itself: it never passes through
the signer MCU or the host. Until it is entered, the secure element
answers every request with `ERR LOCKED`, which the signer MCU passes on to
the host.

Without a display the PIN can still be entered blind, but nothing can be
approved (see below).

### Storage and attempt limit

The PIN store ([`firmware/se/pin_store.c`](../firmware/se/pin_store.c))
uses flash sectors 5 and 6 of the secure element:

| Words | Contents |
| --- | --- |
| 0 | magic `PIN1`, written last: a record without it is unused |
| 1 | generation (the higher of two valid sectors is current) |
| 2–5 | salt, 16 random bytes |
| 6–13 | Argon2i hash of the PIN, 32 bytes (64 KB of RAM, 3 passes) |
| 16– | attempt log: `ATTEMPT` (`0xA5A5A5A5`) before every check, `SUCCESS` (`0`) after a correct PIN |

- **The attempt is stored before the PIN is checked.** Cutting the power
  after seeing `WRONG PIN` (or while the device computes) cannot undo a
  failure. A torn `ATTEMPT` can never read as `SUCCESS`; a torn `SUCCESS`
  counts as one more failure.
- Failures are the `ATTEMPT` entries after the last `SUCCESS`; the screen
  shows how many tries are left.
- **The 10th wrong PIN in a row wipes the device:** the key store is
  erased first, then both PIN sectors (`DEVICE WIPED / KEY AND PIN
  ERASED`), and the secure element restarts. A device that lost power in
  the middle of a wipe is wiped again at the next start, before the key
  store is read. The key is never left without its PIN.
- When the log fills a sector, the record moves to the other sector with
  a higher generation, keeping the failure count.

After a wipe the device has a new key: enrol it again (`signer-lab
enroll`), or restore the old one from a backup.

## Menu: key backup and restore

Since v0.16 a press on the READY screen (`PRESS: MENU`) opens a menu:
`BACK`, `BACKUP 2 OF 3`, `BACKUP 3 OF 5`, `RESTORE KEY`. A backup shows
the device key as Shamir shares on this display; a restore reads shares
typed on this encoder. Neither goes over the link. See
[key-backup.md](key-backup.md). While the menu is open, requests get
`ERR BUSY`; the idle lock also ends the menu.

## Approval

### What the person sees

When the signer MCU forwards a `REQUEST3`, the unlocked secure element
shows:

```
APPROVE ID 01234567        first 8 hex digits of the request ID
TARGET:
PRODUCTION                 target in upper case, wrapped after 21 characters

DIGEST FIRST/LAST:
0123 4567 89AB CDEF        first 16 hex digits of the digest
0123 4567 89AB CDEF        last 16 hex digits
>4821 1937 0254 7710       four codes, the marker on the first
```

`signer-lab approve` prints, before it sends the request:

```
On the device, check the request and choose this code with the encoder:
  CODE 0254
The device display should show:
  APPROVE ID 01234567
  TARGET:
  PRODUCTION
  DIGEST FIRST/LAST:
  0123 4567 89AB CDEF
  0123 4567 89AB CDEF
If it shows anything else, do not choose this code: let it time out.
```

The person compares the request on the device with the host's lines, then
turns the marker to the host's code and presses:

| Choice | Result on the device | Host |
| --- | --- | --- |
| the host's code | counter stored, then signed; `APPROVED / COUNTER n` | `APPROVED3 ... <counter> <signature>` |
| another code | `REJECTED / WRONG CODE` | `REJECTED3` |
| nothing for 30 s | `TIMED OUT` | `TIMEOUT3` |
| the host cancels | `CANCELLED` | `CANCELLED3` |

Requests are refused (nothing becomes pending) while the device is locked
(`ERR LOCKED`), while another request is pending (`ERR BUSY`), and when
the display cannot show the request or there is no display (`ERR
DISPLAY_FAILURE`): nothing is approved that the person cannot see.

If the display fails **during** an approval, the next turn of the encoder
ends it as rejected. Before this rule the selection moved while the frozen
screen kept the old marker, so a press could approve while the screen
showed another code. The `fuzz_ui` fuzzer found this; see
[fuzzing.md](fuzzing.md#found-so-far).

### The confirmation code

```
code = SHA-512("SIGNER-LAB-CODE-V1 <request_id> <digest> <target> <expires_at>")
       first 4 bytes, big-endian, modulo 10000
```

The host and the secure element compute it independently from the same
fields ([`signer_lab.protocol.confirmation_code`](../host/signer_lab/protocol.py),
[`signer_confirmation_code`](../firmware/signer_crypto.h)). The secure
element shows it at a random place among three other random codes, all
different.

What the code is for: the person must read the host's output and the
device's screen together, and choose deliberately. Pressing out of habit
approves only one time in four, and otherwise rejects the request.

What it is **not**: a cryptographic binding. Four digits can be matched
by trying about 10 000 variants of a request (for example, different
request IDs). Whoever controls the request fields can find a malicious
request with the same code as an honest one. The binding is the digest
on the secure element's screen, which the person must compare with the
host's lines (and, against a compromised host, with an independent record
of the build; threat T5).

### Link protocol

See [secure-element.md](secure-element.md#link-protocol): `REQUEST` and
`CANCEL` from the signer MCU; `PENDING` at once, and the outcome (`SIG`,
`REJECTED`, `TIMEOUT`) later, without being asked.

## Trying it in the simulation

The manual demo (`scripts/run-renode.sh`, see the README) defines four
monitor macros for the secure element:

```
runMacro $cw        turn the encoder one detent clockwise
runMacro $ccw       one detent counterclockwise
runMacro $press     press the encoder
runMacro $screen    print the secure element's display (as # pixels)
```

On a new device, `runMacro $press` twelve times sets the PIN `000000`
(six digits, twice). Run `signer-lab approve`, look at the codes with
`runMacro $screen`, turn to the code the host printed and press.

## Tests

- **Renode** (`tests/signer.robot`): PIN set twice and asked after a power
  cycle, different PINs not set, a wrong PIN counted before a power cycle
  can undo it, ten wrong PINs erase the key, a locked secure element
  refuses requests, approval by choosing the host's code, a wrong code
  rejects, timeout and cancellation, the screen contents, a secure
  element without a display refuses requests, a display failure during an
  approval rejects it; key backup and restore (v0.16,
  [key-backup.md](key-backup.md)). The tests read the simulated display
  through [`tests/oled.py`](../tests/oled.py).
- **Unit tests** (`tests/test_display.py`): the firmware's approval screen,
  built for the host, matches `approval_lines()`.
- **Fuzzing**: `fuzz_pin_store` (flash errors and power cuts during PIN
  checks and wipes) and `fuzz_ui` (the real user interface driven through
  the encoder's pins); see [fuzzing.md](fuzzing.md).

## Limits

- 32 of the 64 digest digits are shown, not all.
- The simulated secure element is an ordinary STM32: a debugger can read
  its flash (key, PIN hash) unless read-out protection is set. Argon2
  makes guessing the PIN from a read-out hash slower, not impossible: a
  6-digit PIN has only a million values.
- Someone watching the person enter the PIN learns it.
