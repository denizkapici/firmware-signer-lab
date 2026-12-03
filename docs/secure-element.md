# Secure element

Since v0.10 the device key and the approval counter are not in the signer
MCU any more. They live in a **secure element**: a second microcontroller
on the board that holds the key, keeps the counter and makes every
signature. The signer MCU keeps everything a person interacts with (UART
protocol, display, button, firmware updates) and decides *whether* to
sign; only the secure element *can* sign.

```
 host ──UART4── signer MCU ──USART3── secure element
                (protocol, display,    (key store, counter,
                 button, updates)       Ed25519 signing)
```

In simulation the secure element is a second STM32F407 in Renode running
its own firmware (`firmware/se/`, built as
`firmware/build/secure-element.elf`). It reuses the code that used to run
on the signer MCU: `keystore.c`, `counter.c`, `signer_crypto.c` and
Monocypher.

## What this changes

- **The signer MCU's flash holds no key and no counter.** A debugger on
  the signer MCU, or a bug in its larger code base (UART parser, display,
  update protocol), can no longer read the seed. The Renode test *Signer
  MCU Flash Should Never Hold Key Or Counter* checks the old key and
  counter sectors stay erased after an approval.
- **The counter is enforced where the signature is made.** The secure
  element stores the next value before it signs, so even a misbehaving
  signer MCU cannot obtain two signatures with the same counter.
- **The signer MCU checks every signature** against the secure element's
  public key before it sends `APPROVED3`, so a damaged link or a faulty
  secure element cannot produce a bad approval (`ERR
  SECURE_ELEMENT_FAILURE` instead).
- Nothing changes for the host: `PUBKEY`, `REQUEST3`, `APPROVED3` and the
  signed message are the same, and existing enrolments stay valid only if
  the key does (a board moved to a secure element has a new key: enrol it
  again).

## What it does not change

- The secure element signs whatever the signer MCU asks for. A fully
  compromised signer MCU can still have requests signed without a button
  press (threat T6) and show the user something else (T5). Moving the
  button (and ideally the display) to the secure element would close
  that; see the roadmap.
- The simulated secure element is a general-purpose MCU. Its flash can be
  read with a debugger like any other unless read-out protection is set.
  The design matches a real secure element (an isolated key holder with a
  narrow command set); a production board would use a hardened part.

## Link protocol

USART3 on the signer MCU (PB10 TX, PB11 RX, AF7) to UART4 of the secure
element, 115200 8N1. One request line, one reply line, LF-terminated (CR
ignored). The signer MCU is the only client; see
`firmware/se/se_protocol.h`.

| Request | Reply |
| --- | --- |
| `INFO` | `SE <GENERATED\|LOADED\|CORRUPT\|FAILED> <counter> <public key hex \| ->` |
| `SIGN <request_id> <digest> <target> <expires_at>` | `SIG <counter> <signature hex>` |
| anything else, or a failure | `ERR <INVALID_REQUEST\|NO_KEY\|COUNTER_FAILURE\|SIGNING_FAILED\|UNKNOWN_COMMAND\|TOO_LONG>` |

`SIGN` validates the fields exactly as `REQUEST3` does, stores the next
counter value, and signs `SIGNER-LAB-V3 <fields> <counter>`. Lines longer
than 200 characters are refused. The secure element may print its own
start messages (`INFO KEY_GENERATED`, …) on the link; the signer MCU
skips any line that is not a reply.

### On the signer MCU

At start the signer MCU sends `INFO` (up to five times, 300 ms apart, while
the secure element may still be generating its key) and reports the
result with the same lines as before plus one new line:

```
INFO SECURE_ELEMENT
INFO KEY_GENERATED          (or KEY_LOADED, WARN KEY_CORRUPT, WARN KEY_GENERATION_FAILED)
INFO COUNTER 0
```

Without an answer it reports `WARN NO_SECURE_ELEMENT`, and `PUBKEY` and
`REQUEST3` answer `ERR NO_KEY`. A `SIGN` exchange may take up to 2 s; the
signer MCU feeds its watchdog meanwhile. A reply is accepted only if it is
well formed, its counter is larger than the last one seen, and the
signature verifies.

## Tests

- Renode: all suites run both machines, connected through a UART hub
  (`tests/secure_element.resource`); the machines run serially in one
  thread (`emulation SetGlobalSerialExecution true`), because Renode 1.17
  can deadlock when two machines run in parallel and exchange UART bytes.
  New tests: signer MCU without a secure element refuses to sign; the
  signer MCU's flash never holds key or counter; a secure element reset
  does not reuse a counter value. Key and counter tests now inspect and
  prepare the secure element's flash, and power-cycle both chips.
- Fuzzing: `fuzz_protocol` runs the real secure element behind the link
  and can take the link down (`0xFA`); `fuzz_secure_element` sends
  arbitrary requests to the secure element (every `SIG` must verify, with
  a new, stored counter) and gives the signer MCU's client arbitrary,
  hostile replies (it must never accept an unverifiable signature or a
  counter that does not increase). See [fuzzing.md](fuzzing.md).

## Hardware

Not in the KiCad schematic yet. Revision B needs a second MCU (or a real
secure element) on USART3 (PB10/PB11) with its own reset and SWD header.
