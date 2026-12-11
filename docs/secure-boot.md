# Secure boot

Since v0.5 the signer runs behind a small bootloader. On every reset,
including watchdog resets, the bootloader checks the Ed25519 signature of
an application image and starts it only if the signature is valid for the
**firmware signing key** compiled into the bootloader. Otherwise it prints
why on the UART and halts with the LED blinking slowly.

Since v0.6 there are two application slots (A/B). A new image is
installed over the UART into the slot that is not running, tried once,
and kept only if it confirms itself; otherwise the device goes back to
the previous image. Images older than the newest confirmed version never
boot (anti-rollback).

This closes the gap "anyone who can write flash can run their own code
that reads the approval key" for everything except the bootloader itself
(see [threat-model.md](threat-model.md), T10).

## Two different keys

| Key | Where it lives | Signs |
| --- | --- | --- |
| Device approval key | Generated on the device, flash sector 3 ([key-management.md](key-management.md)) | Approvals (`SIGNER-LAB-V3 ...`) |
| Firmware signing key | With whoever releases firmware (developer, CI secret); public half compiled into the bootloader | Application images (`SIGNER-LAB-FW1 ...`) |

The device key cannot be used for firmware: it sits in flash that the
application can read, so a compromised application could sign its own
replacement. The firmware key never touches the device.

## Flash layout

| Region | Address | Size | Contents |
| --- | --- | --- | --- |
| Sectors 0–1 | `0x08000000` | 32 KB | Bootloader (`firmware/boot/boot.ld`) |
| Sector 2 | `0x08008000` | 16 KB | Approval counter log A |
| Sector 3 | `0x0800C000` | 16 KB | Device key store |
| Sector 4 | `0x08010000` | 64 KB | Approval counter log B |
| Sector 5 | `0x08020000` | 128 KB | Slot A: signed application image |
| Sector 6 | `0x08040000` | 128 KB | Slot B: signed application image |
| Sectors 7–8 | `0x08060000` | 2 × 128 KB | Boot state log |

Images run in place ("direct XIP"): the application is compiled once and
linked twice, at `0x08020200` (`firmware/app-a.ld`) and `0x08040200`
(`firmware/app-b.ld`), right after the 512-byte image header; 512 bytes
keeps the 98-entry vector table aligned for `VTOR`. Nothing is ever copied
between slots, so there is no copy that a power loss could interrupt. The
price is that each release produces one image per slot, and the host
sends the one for the slot that is not running. An image linked for the
other slot is refused (`BAD_VECTORS`: its entry point is outside the slot).

## Image format (version 1)

| Offset | Size | Field |
| --- | --- | --- |
| `0x000` | 4 | magic `0x49574653` ("SFWI") |
| `0x004` | 4 | header version `1` |
| `0x008` | 4 | application size in bytes (multiple of 4) |
| `0x00C` | 4 | firmware version (anti-rollback) |
| `0x010` | 48 | reserved, must be zero |
| `0x040` | 64 | Ed25519 signature |
| `0x080` | 384 | `0xFF` padding (not signed) |
| `0x200` | size | application: vector table, code, data |

Signed message (79 bytes):

    "SIGNER-LAB-FW1 " || SHA-512(header bytes 0x000..0x03F || application)

Pre-hashing lets the bootloader hash the image straight from flash with a
fixed amount of RAM. Size and version are covered by the signature, so
neither can be changed without invalidating the image.

## What the bootloader checks for each slot

| Check | Line |
| --- | --- |
| Magic word not erased | `BOOT SLOT <X> EMPTY` |
| Magic, header version, reserved bytes | `BOOT SLOT <X> BAD_HEADER` |
| Size non-zero, word-aligned, fits the slot (checked *before* hashing, so a forged size cannot make it read past the slot) | `BOOT SLOT <X> BAD_SIZE` |
| Ed25519 signature | `BOOT SLOT <X> BAD_SIGNATURE` |
| Initial stack pointer in RAM and 8-byte aligned; reset handler is Thumb and inside this slot's image | `BOOT SLOT <X> BAD_VECTORS` |
| Version not below the anti-rollback minimum | `BOOT SLOT <X> TOO_OLD version=<n>` |
| All passed | `BOOT SLOT <X> OK version=<n>` |

Since v0.15 these checks are hardened against skipped instructions
(glitching): `IMAGE_OK` is not 0, the signature result is checked twice,
and only a slot that passed everything carries a seal that
`start_application` checks twice before the jump
([fault-injection.md](fault-injection.md)).

## Boot state and boot order

The boot state is a log of 16-byte records in sectors 7 and 8, written by
both the bootloader and the application (`firmware/bootstate.c`). Each
record is a full snapshot with a sequence number and a check word; the
valid record with the highest sequence is the current state. Torn records
(a reset during a write) fail the check and are ignored. A sequence number
is never used twice, even when a write reports an error (the record may
have reached the flash anyway). When a sector is
full the log continues in the other one, as for the approval counter.

| Field | Meaning |
| --- | --- |
| `active` | Slot known to work (confirmed) |
| `pending` | Slot to try on the next boot, or none |
| `tried` | The pending slot has been started once |
| `min_version` | Lowest version allowed to boot |

At boot:

1. **Pending, not tried yet** (`BOOT TRY <X>`): verify it; if valid, write
   `tried = 1` *first*, then start it. If invalid, drop it.
2. **Pending and already tried** (`BOOT ROLLBACK <X>`): the trial image
   was started but never confirmed (it crashed or hung and the watchdog
   reset the device). Drop it and continue with the active slot.
3. **Active slot**, if valid.
4. **Otherwise the other slot**, if valid (`BOOT FALLBACK <X>`); it becomes
   the active slot.
5. Otherwise `BOOT HALT`.

Before jumping, the bootloader starts the independent watchdog (about
4 s). A trial image that hangs before confirming itself is therefore
reset and rolled back without anyone touching the device.

The application, at startup (after key store and counter initialised):

- if it is the pending slot and `tried` is set, it **confirms** itself:
  `active = this slot`, nothing pending, `min_version = max(min_version,
  own version)`, and prints `INFO FIRMWARE_CONFIRMED`;
- otherwise, if it is the active slot and its version is above
  `min_version`, it raises `min_version` to its own version (so the first
  boot of a new version already blocks older images).

It always prints `INFO FIRMWARE slot=<X> version=<n>`.

## Updating over the UART

```bash
./scripts/signer-lab firmware update --port /tmp/signer-uart \
  --slot-a slot-a-v2.bin --slot-b slot-b-v2.bin \
  --public-key-file firmware/build/firmware-public-key.hex
```

The host asks the device which slot it runs (`FWINFO`), refuses an image
below the device's minimum version, checks the image against the firmware
public key if one is given, and then:

| Host sends | Device answers | Device does |
| --- | --- | --- |
| `FWINFO` | `FWINFO slot=A version=1 min=1 pending=none` | — |
| `FWBEGIN <size>` | `FWREADY slot=B` | erases the inactive slot (withdraws an earlier, untried staged image) |
| `FWDATA <offset> <hex>` | `FWOK <next offset>` | programs up to 96 bytes; offsets must be consecutive |
| `FWEND` | `FWSTAGED slot=B version=2` | verifies the image exactly like the bootloader, including the minimum version; marks it pending |
| `REBOOT` | `REBOOTING` | resets |

`FWABORT` drops an open transfer. While a transfer is open, approvals are
refused (`ERR BUSY`), and update commands are refused while an approval is
pending. Errors: `ERR INVALID_SIZE`, `ERR BAD_OFFSET`, `ERR BAD_DATA`,
`ERR INCOMPLETE`, `ERR NO_TRANSFER`, `ERR IMAGE <status>` (for example
`ERR IMAGE TOO_OLD`), `ERR FLASH_ERASE_FAILED`, `ERR FLASH_WRITE_FAILED`,
`ERR STATE_WRITE_FAILED`.

After `REBOOT` the host watches the boot and succeeds only when the new
slot starts and prints `INFO FIRMWARE_CONFIRMED`. `BOOT ROLLBACK` or the
old firmware coming back is reported as a failed update (exit code 1).
`--no-reboot` stages the image for the next reset instead.

The device key, the approval counter and the enrolment are untouched by
an update: they live in sectors 2–4.

### Power loss

| Interrupted during | Result |
| --- | --- |
| Erase or data transfer | Inactive slot is incomplete, nothing is pending: the running firmware keeps running. Start the update again. |
| Writing a state record | The torn record is ignored; the previous state applies. |
| Trial boot | `tried` was written before the jump, so the next boot rolls back. |

## Building and signing

```bash
./scripts/build-firmware.sh
```

builds the bootloader and the application for both slots and writes the
signed images `firmware/build/signer-slot-a.bin` and
`firmware/build/signer-slot-b.bin`. Signing key and version come from the
environment:

| Variable | Default |
| --- | --- |
| `FIRMWARE_SIGNING_KEY` | `firmware/build/dev-firmware-signing.key`, created on first build |
| `FIRMWARE_VERSION` | `1` |

The development key is fine for simulation and CI (CI creates a new one on
every run). **Never put a bootloader built with the development key on a
real board**: the key is an ordinary file in the build directory.

The same steps by hand:

```bash
./scripts/signer-lab firmware keygen --out release.key        # once; keep it secret
./scripts/signer-lab firmware public-key --key release.key --c-header firmware/build/generated/firmware_public_key.h
./scripts/signer-lab firmware sign firmware/build/signer.bin   --slot a --key release.key --version 2 --out slot-a.bin
./scripts/signer-lab firmware sign firmware/build/signer-b.bin --slot b --key release.key --version 2 --out slot-b.bin
./scripts/signer-lab firmware verify slot-b.bin --slot b --public-key-file firmware/build/firmware-public-key.hex
```

`firmware sign` re-checks the result exactly like the bootloader would for
the given slot, and refuses to write an image that would not boot there. `tests/test_firmware_image.py`
builds `firmware/boot/image.c` for the host and checks that the C code
and the Python tool accept and reject the same images.

## Simulation

Renode loads the bootloader ELF on every reset (the `reset` macro) and the
signed slot image once, like real flash. Loading an ELF in Renode also sets
the start address and replaces its symbol table, so the application ELF is
deliberately not loaded; the one test that needs an application symbol
reads its address with `arm-none-eabi-nm`.

The build also produces `firmware/build/test-hang-b.bin`: the application
for slot B compiled with `SIGNER_TEST_HANG_BEFORE_CONFIRM`, which stops
before confirming itself. It exists only to test the rollback and must
never be deployed. `tests/make_boot_state.py` writes boot-state sectors for
tests, and `tests/upload_only.py` uploads without the host's version check
to prove that the device refuses downgrades by itself.

Tests:

- `tests/boot.robot`: every rejection path; first boot raises the
  minimum; trial and confirm; rollback after a hang (watchdog); invalid
  pending image; image below the minimum; fallback from a corrupt active
  slot; torn state record.
- `tests/signer.robot`: update command validation, garbage image, reset in
  the middle of a transfer.
- `tests/direct_uart.robot`: `signer-lab firmware update` over a PTY: A→B,
  B→A, host-side and device-side downgrade refusal, rollback reported as a
  failed update.

## Limits

- The bootloader itself is not protected: whoever can write sectors 0–1
  (SWD) can replace it. On real hardware, write-protect sectors 0–1 (flash
  option bytes) and enable read-out protection.
- "Confirmed" means the application initialised; it does not run an
  application-level self-test beyond that.
- Local and CI builds use a development firmware signing key unless
  `FIRMWARE_SIGNING_KEY` is set; releases are signed with the release key
  by the release workflow ([release.md](release.md)).
