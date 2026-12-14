# firmware-signer-lab

[![Firmware CI](https://github.com/denizkapici/firmware-signer-lab/actions/workflows/firmware-ci.yml/badge.svg)](https://github.com/denizkapici/firmware-signer-lab/actions/workflows/firmware-ci.yml)

A release signer with a trusted screen: a custom STM32F407 board,
bare-metal firmware that signs a release only after a person, on the
device's own display and rotary encoder, checks the request and chooses
the code the host printed, and a host client that turns that signature
into a single-use deployment approval. Developed and tested entirely in
simulation (Renode) and CI.

> **Status: lab project (v0.19).** A secure element (a second MCU)
> generates the device's Ed25519 key on first boot from the hardware RNG,
> keeps it and only ever reveals the public key; the signer MCU that talks
> to the host never holds it. The secure element also has the display, the
> encoder and a 6-digit PIN (Argon2, key erased after 10 wrong PINs), and
> no command that signs: only a person at its screen can approve; it
> locks again after 5 idle minutes. A policy can require several devices
> for a target (M-of-N, for example two of three for production), and the
> deployment target checks the approvals again before it installs; every
> approval that is used is published in a transparency log. The host can
> ask the device to attest which secure element firmware it runs, and the
> key can be backed up as Shamir shares on the secure element's screen and
> restored on a new one. A TLA+ model of the protocol and CBMC proofs of
> the bootloader's check and other C code run in CI. Releases are
> reproducible (anyone can rebuild them and compare the bytes) and carry
> an SBOM. A read-only web dashboard shows what is waiting, what was
> approved and what the log and the deployment targets saw. Every
> signature carries a monotonic counter stored in the secure element's
> flash. A
> secure bootloader starts only firmware signed with the release key, and
> updates over the UART go to an A/B slot with automatic rollback; no
> single skipped instruction makes it start a badly signed image. Releases
> are signed (minisign-compatible) after a reviewer approves them, with
> build provenance. In simulation the secure element is an ordinary STM32,
> so protect a real board with read-out protection; see
> [trusted UI](docs/trusted-ui.md), [M-of-N](docs/m-of-n.md), [deployment gate](docs/deployment-gate.md), [transparency log](docs/transparency-log.md), [secure element](docs/secure-element.md), [fault injection](docs/fault-injection.md), [key backup](docs/key-backup.md), [formal verification](docs/formal-verification.md), [supply chain](docs/supply-chain.md), [dashboard](docs/dashboard.md), [key management](docs/key-management.md), the
> [threat model](docs/threat-model.md) and the [roadmap](docs/roadmap.md).

## How it works

```mermaid
sequenceDiagram
    participant CI as CI / release job
    participant Host as signer-lab (host)
    participant Dev as Signer device (signer MCU + secure element)
    participant User as Human

    Note over Host,Dev: once: signer-lab enroll (PUBKEY) stores the device public key
    Note over Dev,User: after every start: the PIN is entered on the secure element
    CI->>Host: approve firmware.bin --target staging
    Host->>Host: SHA-256, random 128-bit ID, expiry<br/>register operation in SQLite
    Host->>User: prints the confirmation code and the expected screen
    Host->>Dev: REQUEST3 id digest target expiry
    Dev->>Dev: secure element shows the request and four codes
    Dev-->>Host: PENDING3 ... (LED on)
    User->>Dev: compares the screen, chooses the host's code with the encoder
    Dev->>Dev: counter = counter + 1 (stored in flash)<br/>Ed25519 sign "SIGNER-LAB-V3 id digest target expiry counter"
    Dev-->>Host: APPROVED3 ... counter signature
    Host->>Host: verify signature, re-hash file, counter newer?<br/>consume operation (once)
    Host-->>CI: ACCEPTED3 + receipt.json
```

The signature binds the file digest, the deployment target, an expiry
time and the device counter. The host accepts each approval exactly once,
also across restarts and concurrent processes, and never accepts an
approval older than the newest one it has seen from that device. A
receipt can be verified offline later.

With a policy, the same operation goes to several approvers, each with
their own device; the host accepts it only when enough different devices
of the target's approvers signed it ([M-of-N](docs/m-of-n.md)). Before
installing, the deployment target checks that combined receipt again
with its own copy of the policy and its own record of what it installed
([deployment gate](docs/deployment-gate.md)), and only if the approval is
in an append-only Merkle log that anyone can audit
([transparency log](docs/transparency-log.md)).

## What is in the repository

| Part | Contents |
| --- | --- |
| [`hardware/`](hardware/) | KiCad 10 project (revision A): STM32F407VGT6 (LQFP-100), AP2112K-3.3 regulator, SWD, UART header, reset and approve buttons, status LED. 2-layer, 60 × 50 mm, ERC/DRC clean. The secure element, its display and encoder are not in it yet (revision B); the approve button is no longer used by the firmware. |
| [`firmware/`](firmware/) | C11 and Thumb-2 assembly, no HAL or libc. Secure element firmware ([`firmware/se/`](firmware/se/)): key store, counter, signing, PIN store, rotary encoder and the approval display (SSD1306 OLED over I2C) on a second MCU. Secure bootloader ([`firmware/boot/`](firmware/boot/)) with A/B slots, trial boot, rollback and anti-rollback. Application: startup and full vector table, interrupt-driven UARTs with ring buffers (host and secure element), approval state machine, hardware RNG and flash drivers, on-device key generation and key store, wear-levelled monotonic counter in flash, fault reporting, watchdog, Ed25519 (and Argon2i in the secure element) via vendored [Monocypher](https://monocypher.org) 4.0.3. |
| [`simulation/`](simulation/) | Renode platform matching the board's pins (UART4, PD12 LED, USART3 to the secure element, which is a second simulated MCU with the I2C1 display and the encoder on PB12–PB14), with a C# model of the SSD1306 display ([`SSD1306.cs`](simulation/SSD1306.cs)). |
| [`host/signer_lab/`](host/signer_lab/) | Python client: V3 protocol, PTY/serial transport, receipts, approval policies (M-of-N), SQLite single-use store with per-device counter tracking, CLI. |
| [`fuzz/`](fuzz/) | libFuzzer targets with ASan/UBSan for the command handling, the secure element and its client, its PIN store and user interface, the bootloader's image check and the flash logs, on the unchanged firmware sources with simulated flash and fault injection ([fuzzing](docs/fuzzing.md)). |
| [`specs/`](specs/), [`verification/`](verification/) | TLA+ model of the approval protocol (checked with TLC) and CBMC proofs of the bootloader's image check, the request validator and the Shamir code ([formal verification](docs/formal-verification.md)). |
| [`tests/`](tests/) | 244 Python unit tests (including the bootloader's C verifier and its fault-hardening seal, the attestation message, the key backup shares in C and Python, the firmware's 64-bit division, the approval screen built for the host, the policy parser, M-of-N acceptance, the deployment gate and the transparency log's Merkle proofs); 77 Robot Framework tests in Renode, with the signer MCU and the secure element as two machines, and two complete boards for M-of-N and the gated deployment (PIN entry, lockout, idle lock and wipe, approval by choosing the code, screen contents, display failures, secure boot accept/reject paths, A/B update, rollback and downgrade refusal, firmware behaviour, key generation and persistence, counter persistence, rotation and torn writes, end-to-end host ↔ firmware, attestation, key backup and restore, Ed25519 on Cortex-M4). |
| [`docs/`](docs/) | [Protocol](docs/protocol.md), [trusted UI](docs/trusted-ui.md), [M-of-N](docs/m-of-n.md), [deployment gate](docs/deployment-gate.md), [transparency log](docs/transparency-log.md), [secure boot](docs/secure-boot.md), [secure element](docs/secure-element.md), [fault injection](docs/fault-injection.md), [key backup](docs/key-backup.md), [formal verification](docs/formal-verification.md), [supply chain](docs/supply-chain.md), [dashboard](docs/dashboard.md), [releases](docs/release.md), [fuzzing](docs/fuzzing.md), [key management](docs/key-management.md), [threat model](docs/threat-model.md), [roadmap](docs/roadmap.md). |

## Quick start

Developed on Ubuntu 22.04 (aarch64); CI runs on Ubuntu 22.04 (x86_64).
Python 3.10 or newer.

```bash
sudo apt install gcc-arm-none-eabi binutils-arm-none-eabi python3-venv
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements/host.txt

./scripts/build-firmware.sh                         # bootloader + signed application (dev key)
python -m unittest discover -s tests -p 'test_*.py' # host tests, no device needed
```

Run the Renode tests ([Renode 1.17](https://github.com/renode/renode/releases/tag/v1.17.0)
portable release; `scripts/install-renode.sh` downloads it, checks its
SHA-256 and installs its Python packages, exactly as CI does; x86_64 only):

```bash
./scripts/install-renode.sh ~/renode
bash scripts/build-crypto-test.sh
SIGNER_HOST_PYTHON="$(command -v python)" PATH="$HOME/renode/venv/bin:$PATH" \
    ~/renode/renode-test tests/*.robot
```

The instruction-skip fault campaign against the bootloader (about ten
minutes; exit status 1 if any skip starts the badly signed image):

```bash
python3 scripts/fault-campaign.py ~/renode/renode --out /tmp/fault-report.txt
```

The TLA+ model and the CBMC proofs (Java 11+; about 30 seconds):

```bash
./scripts/install-formal-tools.sh ~/formal
./scripts/check-formal.sh ~/formal
```

### Manual demo

Terminal 1 starts the simulated board with its UART on `/tmp/signer-uart`:

```bash
./scripts/run-renode.sh
```

Every new Renode session is a new, blank chip: the board generates a key
on boot. In terminal 2, enrol it once:

```bash
./scripts/signer-lab enroll --port /tmp/signer-uart --key-out /tmp/device.hex
```

The secure element asks for a new PIN. In the Renode monitor (terminal 1)
you are the person at its encoder: `runMacro $cw` and `runMacro $ccw` turn
it one detent, `runMacro $press` presses it, `runMacro $screen` prints its
display. For the PIN `000000`, run `runMacro $press` twelve times (six
digits, twice). Then ask for approval in terminal 2:

```bash
./scripts/signer-lab approve firmware/build/signer.bin \
  --port /tmp/signer-uart --database /tmp/approvals.sqlite3 \
  --target staging --receipt-out /tmp/approval.json \
  --public-key-file /tmp/device.hex
```

It prints a code (for example `CODE 7639`) and the lines the secure
element should show. In terminal 1, `runMacro $screen` shows the request
and four codes with a `>` marker; turn the marker to the printed code
with `runMacro $cw` and choose it with `runMacro $press`
([trusted UI](docs/trusted-ui.md)).

Then verify the receipt offline, and see that it cannot be used twice:

```bash
./scripts/signer-lab verify firmware/build/signer.bin \
  --receipt /tmp/approval.json --target staging --public-key-file /tmp/device.hex

./scripts/signer-lab accept firmware/build/signer.bin --receipt /tmp/approval.json \
  --database /tmp/approvals.sqlite3 --target staging --public-key-file /tmp/device.hex
# Error: Mismatched or already consumed approval.
```

Install a new firmware version over the UART (it goes to slot B, is tried
once and confirmed; the device key and counter are kept):

```bash
./scripts/signer-lab firmware sign firmware/build/signer-b.bin --slot b \
  --key firmware/build/dev-firmware-signing.key --version 2 --out /tmp/slot-b-v2.bin
./scripts/signer-lab firmware update --port /tmp/signer-uart \
  --slot-a firmware/build/signer-slot-a.bin --slot-b /tmp/slot-b-v2.bin
# UPDATED slot A v1 -> slot B v2 (minimum now 2)
```

### Status page

After some approvals, a read-only page on `http://localhost:8765/` (see
[dashboard](docs/dashboard.md)):

```bash
./scripts/signer-lab dashboard --database /tmp/approvals.sqlite3
```

## CI

Every push and pull request runs, on GitHub Actions:

- cppcheck on the firmware and ruff on the Python code;
- the TLA+ model of the approval protocol (TLC) and the CBMC proofs
  ([formal verification](docs/formal-verification.md));
- the Ed25519 known-answer test on the host;
- all Python tests;
- a bootloader and application build with `-Werror` and strict warnings,
  signed with a throwaway development key, with a size report;
- all Renode tests, booting through the secure bootloader, including
  tampered-image rejection, enrolment and a real approval over a PTY;
- offline verification of the receipt produced by that test, with the
  public key the simulated device generated;
- a dry run of the release script with a throwaway key, a second build in
  another directory that must give the same bytes, and a rebuild of the
  dry-run release without its key ([supply chain](docs/supply-chain.md));
- 60 s of fuzzing per target with libFuzzer, ASan and UBSan, plus the
  committed regression inputs (a longer run every week, together with
  the bootloader's [fault campaign](docs/fault-injection.md)).

Pushing a `vX.Y.Z` tag runs the [release workflow](docs/release.md): the
full CI, then, after a reviewer approves the `release` environment,
signing with the release key, minisign signatures, a provenance
attestation and a GitHub Release, and finally an independent rebuild of
the published release on a fresh runner.

Actions are pinned to commit SHAs and kept up to date by Dependabot.
OpenSSF Scorecard checks the repository's practices on `main` and weekly.

## Limitations

- The key is in the secure element, not in the signer MCU (v0.10). The
  simulated secure element is an ordinary STM32 whose flash a debugger
  can read without read-out protection (threat T1); a read-out PIN hash
  can be brute-forced (a million values). Neither the secure element nor
  its link, display and encoder are in the KiCad schematic yet.
  Enrolment is trust on first use (T2a).
- The secure element's screen (v0.11) shows the target and 32 of the 64
  digest digits; the person must compare them with the host's lines,
  and against a compromised host with an independent record (threat T5).
  The 4-digit confirmation code makes the person look at both, but is not
  a cryptographic binding.
- Single use and the counter marks are kept twice: in the deciding host's
  database and in the deployment gate's state on the target (v0.13).
  Rolling back the host database re-opens approvals on the host, but the
  gate refuses them (threat T7); the gate's state file must be protected
  in turn. Deployments that bypass the gate are not covered.
- The transparency log has one operator: a log that shows different
  readers different histories is caught only if the targets compare
  checkpoints, which is not built yet (threat T15).
- Attestation (v0.15) is made by the secure element's own firmware: a
  replaced firmware that can use the key can claim any measurement
  (threat T16). The fault campaign models one skipped instruction in
  the bootloader, in Renode, not real glitches (threat T12).
- Key backup shares (v0.16) are the key: whoever holds enough of them can
  sign, and anyone who watches the screen during a backup sees them
  (threat T17). The secure element's 32 KB code area is nearly full.
- The deployment workflow needs a self-hosted runner with the devices
  attached; it cannot run in CI and was tested through its scripts (unit
  tests and two Renode boards), not on real hardware.
- Local and CI builds use a throwaway development signing key; only the
  release workflow uses the release key, which is a GitHub secret rather
  than a hardware-held key (threat T10a). The bootloader itself is not
  write-protected in simulation.
- The PCB has not been manufactured. Renode runs its own STM32F4 model, so
  the tests validate the firmware, not the copper.

## License

MIT, see [LICENSE](LICENSE). Monocypher is dual-licensed BSD-2-Clause /
CC0, see [firmware/vendor/monocypher/LICENCE.md](firmware/vendor/monocypher/LICENCE.md).
