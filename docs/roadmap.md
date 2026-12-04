# Roadmap

Each step is planned as its own branch and pull request, with tests in
Renode and CI. Threat numbers refer to [threat-model.md](threat-model.md).

## Done

- Custom STM32F407 board in KiCad 10 (schematic, 2-layer PCB, ERC/DRC clean).
- Bare-metal C/assembly firmware, no HAL: UART, GPIO, SysTick, button
  state machine with debounce, cancellation and timeout.
- Ed25519 signing on Cortex-M4 (Monocypher), RFC 8032 known-answer test on
  the host and in Renode.
- V2 protocol binding request ID, digest, target and expiry (replaced by V3 in v0.4).
- Host client with receipts and single-use acceptance in SQLite.
- Renode simulation and Robot Framework tests, run in GitHub Actions.
- Revision 0.2: firmware split into modules, interrupt-driven UART, full
  vector table, fault reporting, watchdog; V1 removed; Python package with
  one CLI; pinned CI actions, Dependabot, cppcheck, ruff; documentation.

## 1a. Device-generated key and enrolment — done (v0.3)

- Ed25519 seed generated on first boot from the STM32 hardware RNG
  (PLL48CLK, health checks, SHA-512 conditioning) and stored in flash
  sector 3; corrupt records block signing and are never replaced silently.
- `PUBKEY` command; host `enroll` command; host refuses the RFC 8032 test
  key. The demo key is gone from the firmware.
- Read-out protection documented for real hardware.

## 1b. Device-side monotonic counter — done (v0.4)

- Counter stored in flash before every signature and included in the
  signed message (protocol V3); never reused, survives resets.
- Append-only log of `(value, ~value)` entries over sectors 2 and 4 with
  rotation; torn entries are ignored. Firmware region reduced to 32 KB.
- Host rejects approvals whose counter is not newer than the last one
  accepted from the same device.
- Correction to the earlier plan: this does **not** protect against a
  rolled-back host database (T7), because the high-water mark is in the
  same database. Follow-ups: keep the mark on the deployment target, and
  an audit command that reports counter gaps (T7b).

## 2a. Secure bootloader — done (v0.5)

- Bootloader in sectors 0–1; application linked at slot A
  (`0x08020200`). Counter and key stay in sectors 2–4.
- Signed image format with a separate firmware signing key; the bootloader
  verifies size, Ed25519 signature and vector table before jumping.
- `signer-lab firmware keygen | public-key | sign | verify`; the C verifier
  and the Python tool are tested against each other.
- Renode tests for every rejection path.

## 2b. A/B updates and anti-rollback — done (v0.6)

- Two slots running in place (images linked per slot); boot state log in
  sectors 7–8 with trial, confirm, rollback and fallback.
- Bootloader starts the watchdog before jumping, so a hung trial image is
  rolled back automatically.
- Anti-rollback minimum raised on confirmation and on the first boot of a
  new version; enforced by the bootloader and when staging an update.
- UART update protocol and `signer-lab firmware info | update`.
- Renode tests: update A→B→A, rollback after a hang, downgrade refused by
  host and by device, reset during transfer, torn state record, fallback.
- Found on the way: a stale byte latched in the UART during the reboot was
  prefixed to the next command; the application now discards it and drops
  bytes with framing/noise errors.

## 3. Signed releases and release gate — done (v0.7) (T10a, T11)

- One release key (GitHub environment secret); the firmware image key and
  a separate minisign key are derived from it. Public keys are committed
  in `keys/`; the release stops if the secret does not match them.
- minisign-compatible signatures (prehashed Ed25519) for every release
  file and `SHA256SUMS`, written by the host tool and checked both with it
  and with the upstream `minisign` binary (pinned by SHA-256).
  `signer-lab release keys | sign | verify`.
- Release workflow on `vX.Y.Z` tags: full CI as a reusable workflow, then
  a job gated by the `release` environment (required reviewer) that
  checks the tag is on `main`, builds with the tag-derived image version,
  verifies, attests SLSA build provenance and publishes the GitHub
  Release. CI dry-runs the same script with a throwaway key.
- Changed from the plan: the gate is a GitHub reviewer, not the device
  button, because hosted runners cannot reach the board. A device-approved
  release (self-hosted runner with the board) moves to step 4.

## 4a. Fuzzing — done (v0.8) (T9)

- libFuzzer with AddressSanitizer and UndefinedBehaviorSanitizer on the
  unchanged firmware sources, with simulated flash at its real address,
  fault injection (flash errors, power cuts) and invariant checks.
- Three targets: the whole UART command handling of a booted device, the
  bootloader's image check, and the counter / boot state / key store logs.
- 60 s per target in every CI run, a longer weekly run, committed
  regression inputs. See [fuzzing.md](fuzzing.md).
- Found and fixed: a boot state sequence number could be reused after a
  flash error, letting an older record win at the next boot.

## 4b. Approval display — done (v0.9) (T5)

- SSD1306 128×64 OLED on I2C1 (PB6/PB7): polling I2C driver with time
  limits, 5×7 font generated from `scripts/font5x7.py`.
- While a request is pending, the display shows the target, the first and
  last 16 digest digits and the request ID prefix; `signer-lab approve`
  prints the same lines. A fitted display that cannot show the request
  makes the device refuse it (`ERR DISPLAY_FAILURE`).
- Renode: a C# SSD1306 model (`simulation/SSD1306.cs`) keeps the display
  RAM; tests decode it back to text and compare with the host's lines.
- Not yet in the KiCad schematic (a 4-pin header for a standard module).

## 4c. Secure element — done (v0.10) (T1)

- Key store, monotonic counter and Ed25519 signing moved to a second MCU
  with its own firmware (`firmware/se/`) and a three-command link
  protocol on USART3; the signer MCU keeps the UART protocol, display,
  button and updates, and verifies every signature it receives.
- Renode runs both chips connected by a UART hub; all suites use them.
  New tests for a missing secure element, an empty signer MCU flash and a
  secure element reset. Fuzzing covers the secure element and the signer
  MCU's client with hostile replies.
- Changed from the plan: a second simulated MCU instead of a Renode
  Python peripheral, so the secure element runs real, tested firmware.
- Next: move the approval button (and the display) to the secure element,
  so a compromised signer MCU cannot get signatures without a press (T6).

## 4. Later

- Signing service with policy (which project may request which target)
  and a hash-chained audit log.
- Device-approved releases: a self-hosted runner with the board attached
  asks for a button press before the release is published.
- Board revision B: USB device, reverse-polarity and ESD protection,
  mounting holes, test points, USB-UART bridge.
