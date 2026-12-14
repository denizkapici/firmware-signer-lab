# Fuzzing

The firmware's input handling and its flash logs are fuzzed on the host
with [libFuzzer](https://llvm.org/docs/LibFuzzer.html), AddressSanitizer
and UndefinedBehaviorSanitizer (threat T9 in the
[threat model](threat-model.md)).

The firmware sources are compiled **unchanged**. Only the hardware drivers
(`flash.c`, `uart.c`, `gpio.c`, `rng.c`, `system.c`) are replaced by
[`fuzz/platform.c`](../fuzz/platform.c):

- the 1 MB STM32F407 flash is simulated by memory mapped at its real
  address, `0x08000000`, so the firmware's flash addresses work as they
  are;
- the simulated flash behaves like the chip: an erase sets a sector to
  `0xFF`, programming can only clear bits, and faults can be injected (an
  error after a partial write, or a power cut in the middle of a write or
  an erase);
- UART output is captured and checked; time, the RNG, the secure
  element link and (for `fuzz_ui`) the encoder's pins and the display are
  driven by the fuzz input.

Each `fuzz/wrap_*.c` file includes one firmware module and adds a function
that zeroes its static variables, which is what a reset does to RAM.
`fuzz/wrap_encoder.c` also replaces the encoder's GPIO registers by
variables before it includes `encoder.c`, so the driver reads pins the
harness sets. Where a target needs the person at the secure element
without the real user interface, `fuzz/ui_stub.c` plays that person.

## Targets

| Target | Code under test | What is checked besides crashes and sanitizer reports |
| --- | --- | --- |
| `fuzz_protocol` | `protocol.c`, `approval.c`, `update.c`, `secure_element.c`, `bootstate.c`, `image.c` of the signer MCU, with the real secure element (`se_protocol.c`, `keystore.c`, `counter.c`, `signer_crypto.c`) behind the link: the whole UART command handling of a booted device | Every answer is a complete line of printable ASCII with a known first word. `APPROVED3` only after the person chose the code shown for exactly that request, with a valid device signature over exactly the fields that were `PENDING3` and a counter higher than any before and already stored in flash. When `PENDING3` is sent, the secure element is unlocked and shows that request with its confirmation code; if its display fails, nothing becomes pending. An approval and an image transfer are never open together; the LED is on while an approval is pending. No `APPROVED3` while the link is down. `FWSTAGED` really records the new slot. Flash is only written where the firmware may write, and no word is programmed twice without an erase. |
| `fuzz_secure_element` | `se/se_protocol.c` with `keystore.c`, `counter.c`, `signer_crypto.c` (the secure element), and `secure_element.c` (the signer MCU's client) | Every reply of the secure element is one printable line of a known kind. No `SIG` unless the person chose the host's code for that request (there is no command that signs); every `SIG` verifies with the stored key over exactly the requested fields, with a counter larger than any before and already in flash. The client, given hostile replies, never accepts a signature that does not verify or a counter that does not increase. No `PENDING` while the menu is open. A saved restore (v0.16) leaves exactly the restored seed in the key store, also after a reset, and the counter at 2^24 or above; only a restore writes the key store. |
| `fuzz_image` | `boot/image.c`, the bootloader's image check | An accepted image has exactly the signature the key holder makes for it (no bypass), a valid size, a stack pointer in RAM and an entry point inside the image. Reads past the slot are caught by AddressSanitizer. |
| `fuzz_flash_logs` | `counter.c`, `bootstate.c`, `keystore.c` on arbitrary old flash contents, with flash errors and power cuts | The counter never returns a value twice, also across resets and power cuts. A stored boot state is read back after a reset (or, after failed stores, one of those). A loaded boot state is always in range. An existing key store is never replaced; a READY key store holds a matching key pair. |
| `fuzz_ui` | `se/ui.c`, `se/encoder.c`, `se/pin_store.c` and `display.c`: the secure element's user interface, driven through the encoder's pins (with contact bounce) and the clock, with display and RNG failures and restarts | The device unlocks only with the stored PIN (or the same new PIN twice) and then accepts it; the 10th wrong PIN in a row wipes the key store and the PIN, never earlier; the PIN line shows at most one digit. An approval starts only when everything works, and the screen then shows exactly the request and four different codes including the host's. The outcome of a press is what the screen showed: approved only if the marker was on the host's code, rejected only if it was on another. An approval ends after 30 s. An unlocked device asks for the PIN again exactly when nothing happened for 5 minutes, never earlier (v0.12), also from the menu, a backup or a restore. Key backup (v0.16): every share on the screen passes its check and carries the key's tag, and enough shares of one backup give the seed back; a restore saves only after `SAVE` was chosen on a screen that showed the public key that is saved, and only the seed whose shares were typed. |
| `fuzz_pin_store` | `se/pin_store.c`, the secure element's PIN store, with flash errors and power cuts (Argon2 at a lower cost than on the device) | A check result is never returned before its attempt is in flash: the stored failures, also after a reboot, are never below the wrong results since the last correct PIN. At most nine `PIN_WRONG` in a row; the next wrong PIN wipes. The PIN record never disappears while the key store still holds data. The correct PIN is accepted whenever no fault is armed; an invalid PIN changes nothing; a PIN cannot be set twice. Rotation to the second sector keeps the failures. |

`fuzz_protocol` input bytes are UART bytes, except `0xF8` (the secure
element locks or unlocks), `0xF9` (the person chooses another code),
`0xFA` (the secure element link goes down or comes back), `0xFB` (the
secure element's display starts or stops failing), `0xFC` (lost bytes),
`0xFD` (25 ms pass), `0xFE` (the person chooses the code shown) and `0xFF`
(31 s pass). The other input formats are described at the top of each
target.

## Running

Requires clang with libFuzzer (Ubuntu: `sudo apt install clang`) and the
host Python package (for the seed inputs):

```sh
./scripts/fuzz.sh            # build, then 60 s per target
./scripts/fuzz.sh 600        # 10 minutes per target
./scripts/fuzz.sh run fuzz_flash_logs 300
```

Output is in `fuzz/build/`: the grown corpus in `corpus/<target>` and
failing inputs in `crashes/`. To look at a failing input:

```sh
FUZZ_VERBOSE=1 ./scripts/fuzz.sh reproduce fuzz_protocol fuzz/build/crashes/<file>
```

`FUZZ_VERBOSE=1` prints the device's answers (`fuzz_protocol`), every
operation (`fuzz_flash_logs`, `fuzz_pin_store`) or the encoder events and
screens (`fuzz_ui`).

Inputs that once found a bug are committed in `fuzz/corpus/<target>/` and
replayed on every run, so the bug cannot come back unnoticed.

## In CI

- Every push and pull request: each target runs for 60 s (job *Fuzz the
  firmware*), including the committed regression inputs. Failing inputs
  are uploaded as the `fuzz-crashes` artifact.
- Weekly, and on demand from *Actions → Fuzz → Run workflow*: a longer run
  (15 minutes per target by default). The grown corpus and any failing
  inputs are uploaded as `fuzz-results`. The same workflow runs the
  bootloader's instruction-skip campaign in Renode
  ([fault-injection.md](fault-injection.md)).

## Found so far

- **Boot state sequence reuse** (`fuzz_flash_logs`, fixed in v0.8.0).
  When the flash reported an error for a boot state write that had in fact
  reached the flash, the sequence number was not consumed. The next,
  successful write then used the same number, and at the next boot the
  older record won: for example an update the host had been told could not
  be staged (`ERR STATE_WRITE_FAILED`) could still be started. Sequence
  numbers are now never reused, like log slots. Regression input:
  `fuzz/corpus/fuzz_flash_logs/bootstate-sequence-reuse`.
- **Approval screen out of date after a display failure** (`fuzz_ui`,
  fixed in v0.11.0, found within seconds of the target's first run). When
  the display stopped working during an approval, turning the encoder
  still moved the selection, while the screen kept showing the old
  marker. A press could then approve while the screen showed another code
  (or reject while it showed the host's): a person who meant to reject
  could approve. A turn that the display cannot show now ends the
  approval as rejected. Regression input:
  `fuzz/corpus/fuzz_ui/display-fails-while-choosing`; Renode test
  *Display Failure During An Approval Should Reject The Request*.
- **A backup that went on unseen** (`fuzz_ui`, found by the v0.18.0
  release run; fixed before v0.18.0 was published). When the display
  stopped working during a key backup, a press still moved on to the next
  share, which nobody could see. In the case found, the backup ended
  unseen, a new one was started blindly, and when the display came back
  it showed share 3 of the new backup after share 1 of the old one: two
  shares from different random rows, which do not combine. Like a turn
  during an approval (above), a share the display cannot show now ends
  the backup (BACKUP FAILED). The fuzzer's own check was also tightened
  twice: it used to tell shares apart by their title, so a new backup's
  share 1 looked like the old one's; it now looks at every frame and
  starts over when one went by unseen or another screen came. Regression
  inputs: `fuzz/corpus/fuzz_ui/backup-display-fails-between-backups`,
  `backup-display-fails-across-backups`,
  `backup-same-title-after-display-failure`.
- **Idle time counted from the wrong moment** (`fuzz_ui`, while developing
  the idle lock of v0.12, before it was released). The first version
  noted activity at the next `ui_poll()` call rather than when it
  happened: if the main loop stalled after a press, the five minutes
  started late. `ui_event()` now takes the time. Seed input
  `idle-lock-after-press` in `fuzz/make_seeds.py`.

## Limits

- The fuzzers run the C code on the host, not on the Cortex-M4: timing,
  interrupts and the real flash controller are not covered (Renode tests
  cover those paths functionally).
- The fault model is the one described above; it does not model flash
  wear-out or bit flips in data that was already written.
