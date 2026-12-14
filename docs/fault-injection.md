# Fault injection

A clock or voltage glitch can make a CPU skip an instruction. If the
skipped instruction is the branch after a signature check, a bootloader
starts an image it has just rejected. Since v0.15 the bootloader is
tested against this in Renode, and its checks are written so that one
skipped instruction is not enough (threat T12 in the
[threat model](threat-model.md)).

## The campaign

```
python3 scripts/fault-campaign.py RENODE [--out REPORT] [--functions F,...]
```

Slot A holds the signed application with one byte of its signature
flipped; slot B is empty. Without a fault the bootloader prints `BOOT
SLOT A BAD_SIGNATURE`, then `BOOT HALT`.

For every instruction of the bootloader's decision code (`image_verify`,
`check_slot`, `main`, `start_application`; the list comes from
`arm-none-eabi-objdump`), the script starts a fresh board with a Renode
hook on that address that moves the program counter to the next
instruction, every time it is reached. It runs the board for one second
of virtual time and sorts the UART output:

| Result | Meaning |
| --- | --- |
| `REFUSED` | the bad image was reported and the bootloader halted |
| `CRASHED` | no decision (a CPU fault, a hang); nothing was started |
| `BYPASSED` | the bad image was reported as OK, or the application started |

`BOOT FALLBACK` on its own is not a bypass: slot B is empty, and the
bootloader halts there. The first case runs without a fault and must be
`REFUSED`. The script exits with status 1 if any case is `BYPASSED`.

A fault can stop the emulated CPU for good (a jump outside flash, for
example), and Renode 1.17 then stops answering. Each case therefore gets
its own machine, and a case that makes no progress for 15 s is recorded
as `CRASHED`; the script starts a new Renode process for the rest.

The Ed25519 verification itself (Monocypher) is not in the campaign: it
is long, and a skip inside it nearly always makes it fail, which is
safe. The campaign covers the code that acts on its result.

## What it found, and the hardening

The first campaign covered `check_slot`, `main` and `start_application`.
None was bypassed, but `image_verify` had been inlined in none of them:
its result was the return value of a separate function. With
`image_verify` added, one skip was enough: the branch after
`crypto_ed25519_check` (`cbnz r0, …`). Without it the code fell through
to the vector checks and returned "OK".

The bootloader now:

1. **Returns a status that is not 0 for OK.** `IMAGE_OK` is
   `0x3CA55AC3`; the other statuses are small numbers. A skipped `movs
   r0, #0` or a register left at 0 does not mean "OK".
2. **Checks the signature result twice.** It is kept in a `volatile`
   variable, so the compiler loads it again for the second check, just
   before `struct image_info` is filled. The variable starts at -1, so
   skipping the store of the result does not leave a stale 0 behind.
3. **Seals the result.** Only a passed signature check writes
   `info.seal = IMAGE_SEAL ^ entry`. `start_application` checks the seal
   at its start and again right before it writes `SCB_VTOR`, and halts if
   it is wrong. Skipping a comparison in `main` therefore reaches
   `start_application` with no seal: `info` starts zeroed, `check_slot`
   clears the seal before each slot, and clears it again when a correctly
   signed image is older than the anti-rollback minimum (`TOO_OLD`), so
   a skip cannot start an old image either.

| Bootloader | Instructions | Refused | Crashed | Bypassed |
| --- | --- | --- | --- | --- |
| v0.14 (GCC 13) | 358 | 317 | 40 | 1 |
| v0.15 (GCC 13) | 356 | 333 | 23 | **0** |
| v0.15 (GCC 10, the release compiler) | 369 | 345 | 23 | 1 |
| v0.18 (GCC 10) | 392 | 368 | 24 | **0** |
| v0.18 (GCC 13) | 379 | 356 | 23 | **0** |

### The compiler matters (v0.18)

The v0.15 numbers came from a build with GCC 13. Releases and the weekly
campaign in CI use Ubuntu 22.04's GCC 10. Built with that compiler, the
same source had one bypass again: GCC 10 placed the `return
IMAGE_BAD_SIGNATURE` of the first check directly before the `return
IMAGE_OK` at the end of `image_verify`. Skipping that one branch fell
through into "OK". The seal still held, since the image was never started,
but the bootloader reported `BOOT SLOT A OK` for a badly signed image.

`check_slot` now accepts `IMAGE_OK` only together with a valid seal, and
reports anything else as a bad signature. That does not depend on how a
compiler lays out `image_verify`. Lessons: run the campaign on the binary
you ship, and check results that rely on code layout with every compiler
in use.

The hardening also has unit tests: the bootloader's verifier, compiled
for the host (`tests/test_firmware_image.py`), must seal a good image and
must leave the seal at 0 for every rejected one.

## In CI

The campaign takes about ten minutes, so it does not run on every push.
The weekly *Fuzz* workflow (and a manual run from the Actions tab) has a
second job, *Instruction-skip fault campaign*, that builds the firmware,
installs the pinned Renode and runs it. The last line of the report goes
to the job summary; the full report is uploaded as `fault-report`.

## Limits

- One skip per run, of one instruction (every time it is reached). Real
  glitches can also corrupt a loaded value or skip several instructions;
  two well-timed glitches defeat a double check.
- Renode executes instructions; it does not model the pipeline, the
  flash wait states or the timing a real glitch depends on.
- Only the bootloader. The secure element's approval decision (code
  chosen, PIN checked) is not in the campaign yet.
- The simulated secure element is an ordinary STM32 (T12): physical
  resistance needs a hardened part on revision B.
