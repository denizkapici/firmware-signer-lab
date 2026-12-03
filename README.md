# firmware-signer-lab

[![Firmware CI](https://github.com/denizkapici/firmware-signer-lab/actions/workflows/firmware-ci.yml/badge.svg)](https://github.com/denizkapici/firmware-signer-lab/actions/workflows/firmware-ci.yml)

A button-approved release signer: a custom STM32F407 board, bare-metal
firmware that signs a release only after a physical button press, and a
host client that turns that signature into a single-use deployment
approval. Developed and tested entirely in simulation (Renode) and CI.

> **Status: lab project (v0.10).** A secure element (a second MCU)
> generates the device's Ed25519 key on first boot from the hardware RNG,
> keeps it and only ever reveals the public key; the signer MCU that talks
> to the host never holds it. Every signature carries a monotonic counter
> stored in the secure element's flash. A
> secure bootloader starts only firmware signed with the release key, and
> updates over the UART go to an A/B slot with automatic rollback. Releases
> are signed (minisign-compatible) after a reviewer approves them, with
> build provenance. In simulation the secure element is an ordinary STM32,
> so protect a real board with read-out protection; see
> [secure element](docs/secure-element.md), [key management](docs/key-management.md), the
> [threat model](docs/threat-model.md) and the [roadmap](docs/roadmap.md).

## How it works

```mermaid
sequenceDiagram
    participant CI as CI / release job
    participant Host as signer-lab (host)
    participant Dev as Signer device (STM32F407)
    participant User as Human

    Note over Host,Dev: once: signer-lab enroll (PUBKEY) stores the device public key
    CI->>Host: approve firmware.bin --target staging
    Host->>Host: SHA-256, random 128-bit ID, expiry<br/>register operation in SQLite
    Host->>Dev: REQUEST3 id digest target expiry
    Dev-->>Host: PENDING3 ... (LED on)
    User->>Dev: presses button (fresh press, debounced)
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

## What is in the repository

| Part | Contents |
| --- | --- |
| [`hardware/`](hardware/) | KiCad 10 project: STM32F407VGT6 (LQFP-100), AP2112K-3.3 regulator, SWD, UART header, reset and approve buttons, status LED. 2-layer, 60 × 50 mm, ERC/DRC clean. |
| [`firmware/`](firmware/) | C11 and Thumb-2 assembly, no HAL or libc. Secure element firmware ([`firmware/se/`](firmware/se/)): key store, counter and signing on a second MCU. Secure bootloader ([`firmware/boot/`](firmware/boot/)) with A/B slots, trial boot, rollback and anti-rollback. Application: startup and full vector table, interrupt-driven UART with ring buffer, approval state machine, hardware RNG and flash drivers, on-device key generation and key store, wear-levelled monotonic counter in flash, approval display (SSD1306 OLED over I2C), fault reporting, watchdog, Ed25519 via vendored [Monocypher](https://monocypher.org) 4.0.3. |
| [`simulation/`](simulation/) | Renode platform matching the board's pins (UART4, PA0 button, PD12 LED, I2C1 display, USART3 to the secure element, which is a second simulated MCU), with a C# model of the SSD1306 display ([`SSD1306.cs`](simulation/SSD1306.cs)). |
| [`host/signer_lab/`](host/signer_lab/) | Python client: V3 protocol, PTY/serial transport, receipts, SQLite single-use store with per-device counter tracking, CLI. |
| [`fuzz/`](fuzz/) | libFuzzer targets with ASan/UBSan for the command handling, the secure element and its client, the bootloader's image check and the flash logs, on the unchanged firmware sources with simulated flash and fault injection ([fuzzing](docs/fuzzing.md)). |
| [`tests/`](tests/) | 145 Python unit tests (including the bootloader's C verifier and the display text built for the host); 64 Robot Framework tests in Renode, with the signer MCU and the secure element as two machines (approval display contents, secure boot accept/reject paths, A/B update, rollback and downgrade refusal, firmware behaviour, key generation and persistence, counter persistence, rotation and torn writes, end-to-end host ↔ firmware, Ed25519 on Cortex-M4). |
| [`docs/`](docs/) | [Protocol](docs/protocol.md), [secure boot](docs/secure-boot.md), [secure element](docs/secure-element.md), [releases](docs/release.md), [fuzzing](docs/fuzzing.md), [key management](docs/key-management.md), [threat model](docs/threat-model.md), [roadmap](docs/roadmap.md). |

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

### Manual demo

Terminal 1 starts the simulated board with its UART on `/tmp/signer-uart`:

```bash
./scripts/run-renode.sh
```

Every new Renode session is a new, blank chip: the board generates a key
on boot. In terminal 2, enrol it once, then ask for approval:

```bash
./scripts/signer-lab enroll --port /tmp/signer-uart --key-out /tmp/device.hex

./scripts/signer-lab approve firmware/build/signer.bin \
  --port /tmp/signer-uart --database /tmp/approvals.sqlite3 \
  --target staging --receipt-out /tmp/approval.json \
  --public-key-file /tmp/device.hex
```

Press the button in the Renode monitor (terminal 1):

```
sysbus.gpioPortA.approveButton Press
sysbus.gpioPortA.approveButton Release
```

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

## CI

Every push and pull request runs, on GitHub Actions:

- cppcheck on the firmware and ruff on the Python code;
- the Ed25519 known-answer test on the host;
- all Python tests;
- a bootloader and application build with `-Werror` and strict warnings,
  signed with a throwaway development key, with a size report;
- all Renode tests, booting through the secure bootloader, including
  tampered-image rejection, enrolment and a real approval over a PTY;
- offline verification of the receipt produced by that test, with the
  public key the simulated device generated;
- a dry run of the release script with a throwaway key;
- 60 s of fuzzing per target with libFuzzer, ASan and UBSan, plus the
  committed regression inputs (a longer run every week).

Pushing a `vX.Y.Z` tag runs the [release workflow](docs/release.md): the
full CI, then, after a reviewer approves the `release` environment,
signing with the release key, minisign signatures, a provenance
attestation and a GitHub Release.

Actions are pinned to commit SHAs and kept up to date by Dependabot.

## Limitations

- The key is in the secure element, not in the signer MCU (v0.10). The
  simulated secure element is an ordinary STM32 whose flash a debugger
  can read without read-out protection (threat T1), and it signs whatever
  the signer MCU asks for after the button press that MCU observes (T6).
  Neither the secure element nor its link is in the KiCad schematic yet.
  Enrolment is trust on first use (T2a).
- The approval display (v0.9) shows the target and 32 of the 64 digest
  digits; the person must compare them with the host's lines. Without a
  display the button only proves presence (threat T5). The display header
  is not in the KiCad schematic yet.
- Single use and the counter high-water mark are both kept in the host
  database; rolling it back re-opens approvals (threat T7). The device
  counter makes such a rollback visible but does not prevent it.
- Local and CI builds use a throwaway development signing key; only the
  release workflow uses the release key, which is a GitHub secret rather
  than a hardware-held key (threat T10a). The bootloader itself is not
  write-protected in simulation.
- The PCB has not been manufactured. Renode runs its own STM32F4 model, so
  the tests validate the firmware, not the copper.

## License

MIT, see [LICENSE](LICENSE). Monocypher is dual-licensed BSD-2-Clause /
CC0, see [firmware/vendor/monocypher/LICENCE.md](firmware/vendor/monocypher/LICENCE.md).
