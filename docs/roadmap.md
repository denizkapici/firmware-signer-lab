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

## 4d. Trusted UI — done (v0.11) (T5, T6)

- The display and a rotary encoder (EC11, PB12–PB14, transition-table
  decoding) moved to the secure element, which is now the only part that
  shows requests and reads the person's input. The signer MCU lost its
  button, its display and the `BUTTON` command ([trusted-ui.md](trusted-ui.md)).
- A 6-digit PIN unlocks the secure element after every start: Argon2i
  hash and an attempt log in flash sectors 5–6, the attempt stored before
  the check, the key erased after 10 wrong PINs in a row.
- Approval by choosing the code the host prints (SHA-512 of the request,
  4 digits) among four codes on the secure element's screen; a wrong
  choice rejects (`REJECTED3`). The secure element has no signing command
  any more: `REQUEST` and `CANCEL`, and the outcome is sent on its own.
  The signer MCU reads the link through an interrupt-driven ring buffer.
- `signer-lab approve` prints the code and the expected screen.
- Renode: PIN entry, lockout and wipe, code choice, display failures; the
  manual demo got monitor macros for the encoder. Fuzzing: the PIN store
  with flash faults (`fuzz_pin_store`) and the real user interface driven
  through the encoder's pins (`fuzz_ui`).
- Found by `fuzz_ui` and fixed: when the display failed during an
  approval, the selection moved while the screen kept the old marker, so
  a press could approve while the screen showed another code.
- Known limits: the code is not a cryptographic binding (the digest on
  the screen is); the idle lock came in v0.12.

## 4e. M-of-N approval — done (v0.12) (T13, T14, T6a)

- A JSON policy names the enrolled devices and, for each target, which of
  them may approve and how many must; unknown targets are refused. It is
  parsed strictly and identified by its SHA-256 ([m-of-n.md](m-of-n.md)).
- `request --out` writes the operation for the approvers; each approves
  with `approve --operation` on their own device (a receipt, nothing
  consumed); `accept --policy` checks every signature, counter and the
  policy and consumes the operation once, in one transaction, writing a
  quorum receipt that `verify --policy` checks offline. No firmware
  change: every device signs the same operation with its own key.
- New database schema (operations, and one approval row per device).
- Renode: two complete simulated boards with their own secure elements
  and keys; one device is refused for production, both are accepted once.
- The secure element locks again after 5 minutes without activity; its
  Renode tests move the secure element's clock instead of waiting.
- Changed from the plan: release checks still use the GitHub review
  gate; checking approvals at deployment came in v0.13.

## 4f. Deployment gate — done (v0.13) (T7, T14)

- `signer-lab gate check` on the deployment target: the quorum receipt
  against the target's own copy of the policy, the file digest and the
  expiry; its own record of deployed request IDs and per-device counter
  marks in a state file, replaced atomically under a lock
  ([deployment-gate.md](deployment-gate.md)).
- `scripts/collect-approvals.sh` (deciding host: request, every device in
  turn, accept) and `scripts/deploy-gated.sh` (target: check the staged
  copy, then rename it into place).
- `.github/workflows/deploy.yml`: by hand, on a self-hosted runner with the
  devices; verifies the release, collects the approvals, deploys through
  the gate and keeps the quorum receipt. Checked with actionlint.
- Renode: two boards, the whole pipeline, and the same receipt refused
  again after the host's database is deleted.
- Changed from the plan: the workflow cannot run in CI (hosted runners
  cannot reach the devices), so its scripts are what the tests run.

## 4g. Transparency log — done (v0.14) (T15, T7b)

- Every accepted quorum receipt is appended to an append-only Merkle log
  (RFC 9162 hashing, inclusion and consistency proofs) with a checkpoint
  signed by the log key ([transparency-log.md](transparency-log.md)).
- `signer-lab log init | append | status | audit`; `accept --log`. The
  audit lists every approval and, per device, the counters that were
  signed but never logged (T7b).
- The deployment gate refuses receipts that are not in the log and checks
  that the log only grew since it last looked; once a target has seen a
  log it always needs it. Scripts, workflow and the two-board Renode test
  use the log.
- Tested against the Certificate Transparency test data and every tree of
  up to 33 entries.
- Not yet: comparing checkpoints between targets (split views).

## 4h. Attestation and fault injection — done (v0.15) (T16, T12)

- `ATTEST <nonce>`: the secure element measures its own firmware
  (BLAKE2b-256 of `secure-element.bin`) and signs the measurement, the
  nonce and its counter with the device key; `signer-lab attest
  --expect-image` verifies it and compares it with a release file
  ([secure-element.md](secure-element.md#attestation)).
- `scripts/fault-campaign.py` skips each instruction of the bootloader's
  decision code in Renode, one case per fresh board
  ([fault-injection.md](fault-injection.md)). It found a single-skip
  bypass in `image_verify`; the bootloader now uses a non-zero OK status,
  a double check of the signature result and a seal checked twice before
  the jump. No single skip bypasses it. Runs weekly in the Fuzz workflow.
- Not yet: measurement by immutable boot code (DICE), and the secure
  element's approval decision in the campaign.

## 4i. Key backup — done (v0.16) (T17)

- Menu on the secure element: `BACKUP 2 OF 3`, `BACKUP 3 OF 5` show the
  seed as Shamir shares (GF(2^8), 74 hex digits with a tag and check
  digits) on its display; `RESTORE KEY` reads shares typed on its
  encoder, shows the restored public key and stores it on `SAVE`
  ([key-backup.md](key-backup.md)). The key never crosses the link.
- A restored key's counter continues from 2^24, so the host and the gate
  accept its approvals.
- `signer-lab backup check` verifies written shares against the enrolled
  key offline. C and Python implementations checked against each other;
  `fuzz_ui` checks every share shown and every saved restore.
- Not yet: shares of the release and log keys; a bigger code area for the
  secure element (about 500 bytes of 32 KB left with CI's GCC 10.3).

## 4j. Formal verification — done (v0.17) (T7, T3, T5)

- TLA+ model of the approval protocol (`specs/Approval.tla`) with an
  attacker-controlled host: TLC checks that only approved operations are
  signed and deployed, each once, with a quorum and in the log. The same
  model without the deployment gate must show the rollback attack (T7),
  and does ([formal-verification.md](formal-verification.md)).
- CBMC proofs: `image_verify` (no read outside the slot; OK only with a
  good signature, then sealed), `signer_validate_request` (accepted
  requests have the documented format), Shamir (any two shares give the
  secret back). Each proof was checked to fail on a broken copy.
- Both run in the *Static analysis* job with pinned TLC and CBMC releases.
- Changed from the plan: the state machines of the user interface and the
  counter are left to fuzzing; CBMC on them needs much smaller bounds than
  would mean anything.
- Also: the release workflow tries the provenance attestation up to three
  times (Sigstore outages); a Renode test that failed one run in 256
  (a fixed byte written over a random seed) now flips the byte.

## 4k. Supply chain — done (v0.18) (T18)

- Reproducible firmware: every CI run builds twice in different
  directories and compares every output; `-ffile-prefix-map` removed the
  build directory from the `.elf` files.
- `scripts/reproduce-release.sh` rebuilds a release from its tag with
  only the public key (`FIRMWARE_PUBLIC_KEY_FILE`) and compares it bit
  for bit (`signer-lab firmware compare` for the signed slots); CI does it
  with the dry-run release, the release workflow on a fresh runner after
  publishing ([supply-chain.md](supply-chain.md)).
- Releases carry a signed buildinfo (commit, tool versions) and an SPDX
  2.3 SBOM (`scripts/make-sbom.py`).
- OpenSSF Scorecard runs on `main` and weekly; findings in code scanning.
- Building with the release compiler (GCC 10) showed two things the GCC 13
  builds had hidden: the assembler kept the build path in `startup.s`'s
  debug information, and the fault campaign found one bypass again (an
  OK return reachable by one skip). `check_slot` now requires the seal
  with `IMAGE_OK` ([fault-injection.md](fault-injection.md)).
- Not yet: a rebuild on other infrastructure, hash-pinned Python
  dependencies.

## 4l. Web dashboard — done (v0.19) (T7b)

- `signer-lab dashboard`: a read-only page with the pending operations and
  their codes, consumed operations and their approvers, device counters,
  the transparency log (verified, with counter gaps) and what each
  deployment gate deployed; `/api/status` as JSON; `--once` writes it to a
  file ([dashboard.md](dashboard.md)).
- Read-only by construction (SQLite `mode=ro`, no forms, 405 for writes),
  every value escaped, a Content Security Policy without scripts,
  loopback only by default, and a Host check against DNS rebinding.
- The M-of-N Renode test checks what the dashboard reports after a real
  deployment.
- Not yet: a login, which `--allow-remote` would need; live state from
  the devices.

This completes the software roadmap (v0.1-v0.19).

## Plan (one version per step)

- **Board revision B:** OLED header, secure element MCU and its link,
  encoder, USB device, reverse-polarity and ESD protection, mounting
  holes, test points.
- **Ongoing:** README diagram, demo GIF and a documentation site.

## Hardware track (v1.x, after v0.19)

- **v1.0 SHA-512 core in Verilog:** cocotb tests against Python's
  `hashlib`, simulated with Verilator in CI.
- **v1.1 Ed25519 accelerator:** field multiplier and scalar
  multiplication in Verilog, checked against the C implementation.
- **v1.2 FPGA secure element:** an open RISC-V core (PicoRV32 or
  VexRiscv) with the accelerator, encoder and display interfaces on an
  iCE40/ECP5 board; the secure element firmware ported to RISC-V; open
  toolchain (Yosys, nextpnr).
- **v1.3 Tiny Tapeout (optional):** a small part (e.g. the SHA core or
  the PIN/lockout logic) on a shared ASIC shuttle.
- A self-made chip is for learning: unlike commercial secure elements,
  it has no protection against side-channel or physical attacks. The
  threat model will say so.
