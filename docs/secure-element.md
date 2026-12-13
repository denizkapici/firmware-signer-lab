# Secure element

Since v0.10 the device key and the approval counter are not in the signer
MCU any more. They live in a **secure element**: a second microcontroller
on the board that holds the key, keeps the counter and makes every
signature. Since v0.11 the secure element also has the display, the
rotary encoder and the PIN ([trusted-ui.md](trusted-ui.md)): it decides
*whether* to sign, from what a person chooses on its own screen, and it
is the only part that *can* sign. The signer MCU keeps the host protocol
and firmware updates, and forwards requests.

```
 host ──UART4── signer MCU ──USART3── secure element ── display, encoder
                (protocol,             (key store, counter, PIN,
                 updates)               approval UI, Ed25519 signing)
```

In simulation the secure element is a second STM32F407 in Renode running
its own firmware (`firmware/se/`, built as
`firmware/build/secure-element.elf`). It reuses the code that used to run
on the signer MCU: `keystore.c`, `counter.c`, `signer_crypto.c`,
`display.c` and Monocypher, and adds `ui.c`, `encoder.c` and
`pin_store.c`.

## What this changes

- **The signer MCU's flash holds no key and no counter.** A debugger on
  the signer MCU, or a bug in its larger code base (UART parser, update
  protocol), can no longer read the seed. The Renode test *Signer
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

- **The signer MCU cannot sign anything on its own (v0.11).** There is
  no signing command; a compromised signer MCU can only ask, and the
  person sees the request on the secure element's screen (threats T5,
  T6).

## What it does not change

- The simulated secure element is a general-purpose MCU. Its flash can be
  read with a debugger like any other unless read-out protection is set.
  The design matches a real secure element (an isolated key holder with a
  narrow command set); a production board would use a hardened part.

## Link protocol

USART3 on the signer MCU (PB10 TX, PB11 RX, AF7) to UART4 of the secure
element, 115200 8N1. One request line, one reply line, LF-terminated (CR
ignored); the outcome of an approval comes later, on its own line. The
signer MCU is the only client; see `firmware/se/se_protocol.h`.

| Request | Reply |
| --- | --- |
| `INFO` | `SE <GENERATED\|LOADED\|CORRUPT\|FAILED> <counter> <public key hex \| ->` |
| `REQUEST <request_id> <digest> <target> <expires_at>` | `PENDING`: the request and four codes are on the display. Refused with `ERR LOCKED` (PIN not entered, or a restored key waits for the restart), `ERR BUSY` (an approval is pending, or the menu is open), `ERR NO_KEY`, `ERR INVALID_REQUEST` or `ERR UI_FAILURE` (the display cannot show it). |
| `CANCEL` | `CANCELLED`, or `ERR NOT_PENDING` (also when the outcome was already sent) |
| `ATTEST <nonce>` | `ATTESTED <measurement> <counter> <signature>` (v0.15, see [Attestation](#attestation)), or `ERR NO_KEY` |
| anything else | `ERR UNKNOWN_COMMAND` or `ERR TOO_LONG` |

After `PENDING`, exactly one of these follows, without being asked:

| Line | When |
| --- | --- |
| `SIG <counter> <signature hex>` | the person chose the host's code; the next counter value is stored, then `SIGNER-LAB-V3 <fields> <counter>` is signed |
| `REJECTED` | another code was chosen, or the display failed during the approval |
| `TIMEOUT` | nothing was chosen for 30 s |
| `ERR COUNTER_FAILURE`, `ERR SIGNING_FAILED` | approved, but no signature could be made |

`REQUEST` validates the fields exactly as `REQUEST3` does and keeps them:
what is signed is what was shown. Lines longer than 200 characters are
refused. There is no `SIGN` command (it answers `ERR UNKNOWN_COMMAND`).
The secure element may print its own start messages (`INFO
KEY_GENERATED`, …) on the link; the signer MCU skips any line that is not
a reply.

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
`REQUEST3` answer `ERR NO_KEY`.

The link is read by an interrupt (USART3, IRQ 39) into a 256-byte ring
buffer, so an outcome that arrives while the signer MCU talks to the host
is not lost; a line with lost bytes is dropped whole. `REQUEST3` is
forwarded as `REQUEST`; the secure element's refusals become `ERR LOCKED`,
`ERR BUSY`, `ERR NO_KEY` or `ERR DISPLAY_FAILURE` to the host. While a
request is pending, the main loop polls for the outcome and turns it into
`APPROVED3`, `REJECTED3` or `TIMEOUT3`; `CANCEL` from the host is forwarded
(if the outcome was already on its way, that outcome wins). If the secure
element stays silent for 35 s, the signer MCU gives up with `TIMEOUT3`.

A `SIG` is accepted only if it is well formed, its counter is larger than
the last one seen, and the signature verifies over exactly the fields the
signer MCU sent; otherwise the host gets `ERR SECURE_ELEMENT_FAILURE`.

## Attestation

Since v0.15 the host can ask which firmware the secure element runs:

```
$ signer-lab attest --port /dev/ttyACM0 --public-key-file device.hex \
      --expect-image firmware/build/secure-element.bin
ATTESTED 1c2fc1ba…6e54 counter=0
Signed by 3f2a… for nonce 5d0e….
MATCHES firmware/build/secure-element.bin
```

1. The host picks a random 128-bit nonce and sends `ATTEST <nonce>`. The
   signer MCU forwards it (`ERR BUSY` while an approval or an update is
   in progress).
2. The secure element measures its own firmware: BLAKE2b-256 over its
   flash from `0x08000000` to the end of the initial values of `.data`,
   which are exactly the bytes of `secure-element.bin`
   (`firmware/se/measure.c`).
3. It signs `SIGNER-LAB-ATTEST-V1 <nonce> <measurement> <counter>` with
   the device key and answers `ATTESTED <measurement> <counter>
   <signature>`. The counter is the current one; attesting does not use
   up a counter value. The prefix keeps an attestation from ever being
   read as an approval (`SIGNER-LAB-V3 …`).
4. The signer MCU checks the shape of the reply and passes it on; the
   host verifies the signature with the enrolled key and the nonce it
   chose (no replay of an old answer), and with `--expect-image` compares
   the measurement with the BLAKE2b-256 of a release file. A different
   image exits with status 2 (`MISMATCH`).

Since v0.16 the key can also be backed up as Shamir shares and restored,
on the secure element's own display and encoder only; no link command
reads or writes the key ([key-backup.md](key-backup.md)).

What it shows: the device that holds the enrolled key says, now, that it
runs this image. What it does not show: a secure element whose firmware
was replaced by someone who could also read the key could sign any
measurement it likes. The measurement is made by the code being measured;
a real design measures in immutable boot code (DICE, a boot ROM) with a
key derived from the measurement. That belongs to the hardware track.
See also threat T16 in [threat-model.md](threat-model.md).

## Tests

- Renode: all suites run both machines, connected through a UART hub
  (`tests/secure_element.resource`); the machines run serially in one
  thread (`emulation SetGlobalSerialExecution true`), because Renode 1.17
  can deadlock when two machines run in parallel and exchange UART bytes.
  New tests: signer MCU without a secure element refuses to sign; the
  signer MCU's flash never holds key or counter; a secure element reset
  does not reuse a counter value. Key and counter tests now inspect and
  prepare the secure element's flash, and power-cycle both chips.
  Since v0.15 *Attestation Should Name The Secure Element Firmware*
  attests through the host CLI: the measurement matches
  `secure-element.bin` and does not match another image.
- Fuzzing: `fuzz_protocol` runs the real secure element behind the link
  and can take the link down (`0xFA`); `fuzz_secure_element` sends
  arbitrary requests to the secure element (no `SIG` unless the person
  chose the host's code; every `SIG` must verify, with a new, stored
  counter) and gives the signer MCU's client arbitrary, hostile replies
  (it must never accept an unverifiable signature or a counter that does
  not increase). In both, the person at the secure element is the
  harness; `fuzz_ui` fuzzes the real user interface. See
  [fuzzing.md](fuzzing.md).

## Hardware

Not in the KiCad schematic yet. Revision B needs a second MCU (or a real
secure element) on USART3 (PB10/PB11) with its own reset and SWD header,
and the display and encoder on the secure element's side.
