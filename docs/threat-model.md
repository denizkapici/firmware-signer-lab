# Threat model

This document states what the signer is meant to protect against, what it
does not protect against today, and which roadmap item closes each gap.
Since v0.3 the device generates its own key on first boot, and since v0.4
every signature carries a monotonic device counter; see
[key-management.md](key-management.md). Since v0.11 only a person at the
secure element's own display and encoder, after entering its PIN, can
approve; see [trusted-ui.md](trusted-ui.md). Since v0.12 a target can
require approvals from several devices; see [m-of-n.md](m-of-n.md). Since
v0.13 the deployment target checks the approval itself before installing;
see [deployment-gate.md](deployment-gate.md). Since v0.14 every approval
that is used is in a transparency log; see
[transparency-log.md](transparency-log.md). Since v0.15 the device
attests which secure element firmware it runs, and the bootloader is
tested against skipped instructions; see
[secure-element.md](secure-element.md#attestation) and
[fault-injection.md](fault-injection.md). Since v0.16 the key can be
backed up as Shamir shares; see [key-backup.md](key-backup.md). Since v0.17 a TLA+ model of the protocol and CBMC proofs of
parts of the firmware are checked in CI; see
[formal-verification.md](formal-verification.md). Since v0.18 releases
are reproducible and carry an SBOM; see [supply-chain.md](supply-chain.md).

## What is being protected

A release pipeline produces a file (firmware image, binary, container
digest). Before the file is deployed to a *target* (for example
`staging` or `production`), a human must approve that exact file for
that exact target, once, within a time window.

Assets:

1. **The signing key.** Whoever holds it can forge approvals.
2. **The approval decision.** It must come from a person who knows the
   device PIN, on the secure element's own display and encoder.
3. **The binding.** An approval must not be reusable for another file,
   another target, after expiry, or a second time.

## Trust boundaries

```
 CI / release job ──► host (signer-lab CLI + SQLite) ──UART──► signer device
     untrusted             partly trusted                         trusted
```

- The **device** holds the key and decides when to sign. Inside it, the
  **secure element** (key, counter, PIN, display, encoder) is trusted;
  the **signer MCU** (UART protocol, updates) only forwards requests and
  is treated as possibly compromised (T6).
- The **host** registers operations, verifies signatures, enforces expiry
  and single use. It is trusted for those checks but must not be able to
  sign on its own.
- The **CI job** that requests approval is treated as potentially
  compromised.

## Threats and current status

| # | Threat | Status today | Mitigation / plan |
| --- | --- | --- | --- |
| T1 | Attacker reads the private key | **Partly mitigated (v0.10).** The key is generated on the device from the hardware RNG and no command exports it. It lives only in the secure element, a separate MCU with a three-command interface ([secure-element.md](secure-element.md)); the signer MCU, which runs the large, exposed code (UART parser, updates), never holds it. In simulation the secure element is an ordinary STM32: its flash is readable over SWD unless read-out protection is set. | A hardened secure element part on revision B; RDP on both chips until then. |
| T2 | Host or CI forges an approval without the device | Mitigated while the key is secret (T1): the host only accepts signatures that verify against the enrolled public key, and refuses the public RFC 8032 test key. | — |
| T2a | Wrong device enrolled (attacker answers `PUBKEY` during enrolment) | **Not mitigated.** Enrolment is trust on first use. | Compare the printed key ID in a trusted setting; device attestation is out of scope. |
| T3 | Replay or reorder approvals | Mitigated on the host: each operation has a 128-bit random ID and is consumed atomically in SQLite; a second `accept` fails. Since v0.4 every signature also carries a device counter that is never reused, and the host refuses any approval whose counter is not newer than the last one accepted from that device. | — |
| T4 | Reuse an approval for another file / target / later time | Mitigated: digest, target and expiry are all inside the signed message, and the host re-hashes the file before consuming. | — |
| T5 | Compromised host sends the digest of a *malicious* file, and the user approves it | **Reduced (v0.9, v0.11).** The secure element's own display shows the target, the first and last 16 hex digits of the digest and the start of the request ID; the host prints the same lines from its own copy of the file ([trusted-ui.md](trusted-ui.md#approval)). Without a working display nothing can be approved (`ERR DISPLAY_FAILURE`), and a display that fails during an approval ends it as rejected. Checked in Renode, by unit tests (firmware text = host text) and by fuzzing (`fuzz_ui`). | The comparison relies on the person reading both. A compromised host can still show the user a matching fingerprint on its screen; the user must compare the digest with an independent source (for example the build system's own record). 32 of 64 digest digits are shown, not all. The 4-digit confirmation code is not a binding: it can be matched by trying about 10 000 request variants. |
| T6 | Approval without a human (a compromised signer MCU or host asks for signatures) | **Mitigated (v0.11).** The secure element has no command that signs. It signs only after a person, on its own display and encoder, chooses the code the host printed among four codes; the signer MCU cannot press, choose or see the PIN ([trusted-ui.md](trusted-ui.md)). In simulation the tests play the person through Renode. | On hardware, requires physical access to the encoder. |
| T6a | Stolen or unattended device used by someone else | **Mitigated (v0.11).** A 6-digit PIN, entered on the secure element, unlocks it after every start. Its Argon2i hash and an attempt log are in the secure element's flash; each attempt is stored before the PIN is checked, and the 10th wrong PIN in a row erases the key. | Since v0.12 the secure element asks for the PIN again after 5 minutes without a turn, a press or an approval. A 6-digit PIN can be guessed from a read-out hash (T1, T12). |
| T13 | One approver (or their device) is compromised, coerced or careless | **Mitigated (v0.12)** for targets whose policy requires more than one device: every device signs the operation independently, and the host accepts it only with valid signatures from `required` different approvers of the target ([m-of-n.md](m-of-n.md)). | Only as strong as the policy: a target with `required: 1` has no such protection. The approvers must check the request independently, not just follow each other. |
| T14 | Policy file changed to weaken the rules (another key, a lower `required`) | **Reduced (v0.12, v0.13).** The policy is parsed strictly (no unknown or duplicated fields, no key under two names, no impossible quorum); `accept`, `verify` and `gate check` print its SHA-256. Since v0.13 the deployment target checks the quorum receipt against its own copy of the policy, so a weaker policy on the deciding host does not get past it. | The target's copy must be reviewed and protected (pull requests on a protected branch, a read-only file on the target). |
| T7 | Host database rolled back or edited | **Mitigated at the deployment target (v0.13).** Model-checked (v0.17): TLC finds the rollback attack without the gate and none with it ([formal-verification.md](formal-verification.md)). Restoring an old host database re-opens consumed approvals on that host and restores its counter marks. The deployment gate keeps its own record on the target: every deployed request ID and, per device, the highest counter it accepted; it refuses the same operation twice and any receipt that is not newer ([deployment-gate.md](deployment-gate.md)). | The gate's state file on the target must be protected the same way (deleting it reopens unexpired receipts). Deployments that do not go through the gate are not covered. |
| T7b | Device signs approvals the host never recorded (someone uses the device directly) | **Detected (v0.14).** Such signatures consume counter values. `signer-lab log audit` lists, per device, the counters that were signed but are not in the transparency log ([transparency-log.md](transparency-log.md)); since v0.19 the dashboard shows them too ([dashboard.md](dashboard.md)). | A gap shows only once a later approval from that device is logged; someone has to run the audit. |
| T15 | Approvals used in secret, or the record of them rewritten | **Mitigated (v0.14).** Every accepted quorum receipt is appended to an RFC 9162 Merkle log with a signed checkpoint; the deployment gate refuses receipts that are not in the log and checks that the log only grew since it last looked (consistency proof). | One log operator: a split view (different logs for different readers) is only caught if targets compare checkpoints, which is not built yet. |
| T16 | Secure element firmware replaced (the key stays, the code changes) | **Detectable (v0.15).** `signer-lab attest` asks for a BLAKE2b-256 measurement of the secure element's firmware, signed with the device key over a fresh nonce, and compares it with a release file ([secure-element.md](secure-element.md#attestation)). | The firmware measures itself: replacement firmware that can use the key can sign any measurement. Measurement in immutable boot code (DICE) is for the hardware track. |
| T17 | Device lost or broken: the key is gone (availability) | **Mitigated (v0.16).** The secure element shows its key as 2-of-3 or 3-of-5 Shamir shares on its own display and restores it from shares typed on its own encoder; `signer-lab backup check` verifies the written shares offline ([key-backup.md](key-backup.md)). A restored key counts on from 2^24, so its approvals are newer than the old device's. | The shares are the key: whoever gets `threshold` of them can sign. Anyone who watches the screen during a backup sees them; the PIN is not asked again. |
| T18 | Compromised build: the CI runner, the compiler or a dependency puts other code into a correctly signed release | **Detectable (v0.18).** The build is reproducible; `scripts/reproduce-release.sh` rebuilds a release from its tag with only the public key and compares every file, and the release workflow does so on a fresh runner after publishing. Each release has a signed buildinfo (commit, tool versions) and an SPDX SBOM ([supply-chain.md](supply-chain.md)). | The automatic rebuild uses the same infrastructure and the same compiler package: a compromised compiler fools both. Detection needs someone rebuilding elsewhere. |
| T7a | Key store corrupted or tampered with | Mitigated: the record is checked by re-deriving the public key; a bad record blocks signing and is never replaced silently. | — |
| T8 | Host clock moved backwards | **Not mitigated.** Expiry is checked against the host clock; the device has no trusted time. | Out of scope for now; document and monitor. |
| T9 | Malformed or oversized input crashes the firmware | Mitigated: strict canonical parsing, 255-character line limit, interrupt-driven ring buffer with overflow detection, tests for malformed input. A CPU fault is reported over UART and the watchdog resets the device. **Fuzzed (v0.8):** the command handling, the image check and the flash logs run under libFuzzer with ASan/UBSan in every CI run; since v0.10–v0.11 also the secure element, its PIN store and its user interface ([fuzzing.md](fuzzing.md)). | Fuzzing does not cover timing and interrupts on the real core. |
| T10 | Malicious or outdated application firmware on the signer | **Mitigated (v0.6).** The bootloader starts only images signed with the firmware signing key ([secure-boot.md](secure-boot.md)) and refuses versions below the newest confirmed one; a new image that does not confirm itself is rolled back. Remaining: whoever can rewrite the bootloader itself (SWD, sectors 0–1) bypasses all of this. | Real hardware: write-protect sectors 0–1 and enable RDP. |
| T10a | Firmware signing key stolen | **Reduced (v0.7).** Releases are signed with a release key held only as a GitHub environment secret, released to a job after a reviewer approves the `release` environment, plus an offline backup ([release.md](release.md)). The secret must match the committed public keys. Development builds still use a throwaway key from the build directory. | A hardware token or the signer device itself holding the release key; never flash a development-key bootloader on a real device. |
| T11 | Supply chain of the build (CI actions, dependencies) | **Partly mitigated (v0.7).** Actions pinned by commit SHA, Dependabot, pinned Python dependencies, read-only `GITHUB_TOKEN` except in the gated release job. Every release file has a minisign signature and a Sigstore SLSA provenance attestation; the minisign binary is pinned by SHA-256. | Bit-for-bit reproducible builds; device-approved releases (roadmap 4). |
| T12 | Physical attacks (glitching, probing, decapping) | **Glitching partly tested (v0.15).** An instruction-skip campaign in Renode skips each instruction of the bootloader's decision code in turn; the bootloader uses a non-zero OK status, checks the signature result twice and seals it, and no single skip starts a badly signed image ([fault-injection.md](fault-injection.md)). Probing and decapping are not in scope: the simulated secure element shows the architecture, not physical resistance. | Two glitches, corrupted values and real timing are not modelled; the secure element's approval decision is not in the campaign yet. A hardened secure element part on revision B. |

## Assumptions

- The person who knows the PIN is authorised to approve releases, and
  compares the secure element's screen with the host's output.
- The enrolled public key was read from the right device (see T2a).
- The STM32 hardware RNG works as specified; its health flags and a
  continuous test are checked, but its entropy is not independently
  verified.
- SHA-256 and Ed25519 are secure.

## Explicit non-goals (for now)

- Exactly-once deployment. Single-use *acceptance* is guaranteed; whether
  the deployment that follows succeeds is the pipeline's job.
- Roles and per-person authorisation beyond "this device may approve
  this target" (the policy names devices, not people).
- Protection of the file after `accept` (deploy from an immutable copy).
