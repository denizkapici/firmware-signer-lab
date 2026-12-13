# Formal verification

Tests and fuzzing try many inputs; they cannot try all of them. Since
v0.17 two parts of the project are checked for **every** case within
stated bounds, in CI (the *Static analysis* job):

- a **TLA+ model** of the approval protocol, checked with TLC: every
  order of events between the devices, the persons, an attacker-controlled
  host and the deployment target;
- **CBMC proofs** of three pieces of the firmware's C code: every input up
  to a size.

```
scripts/install-formal-tools.sh /tmp/formal   # TLC 1.7.4 and CBMC 6.10.0, pinned
scripts/check-formal.sh /tmp/formal           # about 30 s
```

TLC needs Java 11 or later. The CBMC package is only unpacked, so neither
step needs root.

## The protocol model

[`specs/Approval.tla`](../specs/Approval.tla) describes, in about 150
lines, what the code does at the level of messages:

| Actor | Can |
| --- | --- |
| Host (the attacker's) | ask any device to approve any operation, also one nobody wants; build receipts from any signatures it has seen; append any receipt to the transparency log; roll its database back (threat T7) |
| Person at a device | approve only operations they want (by choosing the host's code), or reject |
| Device (secure element) | sign only after the person approved, with its counter + 1 |
| Host's `accept --policy` | accept an operation once, with a quorum of different devices and counters newer than its own record |
| Target's gate | deploy an operation once, with a quorum, counters newer than *its* record, and the receipt in the log |

TLC explores every state these actions can reach and checks, in each one:

| Invariant | Meaning |
| --- | --- |
| `OnlyApprovedSigned` | every signature is for an operation a person approved |
| `CountersUnique` | a device never uses a counter value twice |
| `OnlyWantedDeployed` | nothing is deployed that the persons did not want, and nothing without `Required` different devices |
| `DeployedOnce` | every operation is deployed at most once |
| `DeployedWasLogged` | what the gate deployed has a receipt in the log |

With two devices, three operations (one that nobody wants), a quorum of 2
and counters up to 2, TLC finds 11 088 distinct states and no violation
(3 s). With counters up to 3: 1 145 872 states, no violation (about 4
minutes; not in CI).

**The model must be able to see the attack.** A model that cannot express
a bug proves nothing about it. So [`specs/ApprovalNoGate.cfg`](../specs/ApprovalNoGate.cfg)
checks the same model without the gate (the target deploys whatever the
host accepted, as before v0.13), and `check-formal.sh` fails unless TLC
finds a violation there. It does, with a trace of 8 states:

1. the host asks both devices to approve `o1`;
2. both persons approve it (counters 1);
3. the host accepts `o1`, and the target deploys it;
4. the attacker restores the old host database;
5. the host accepts the same receipt again, and the target deploys `o1` a
   second time: `DeployedOnce` is violated.

This is threat T7, the reason for the deployment gate (v0.13): the gate
keeps its own record of deployed operations and counters, which the
host's rollback does not touch.

What the model leaves out: cryptography is perfect (a signature exists
only if a device made it), expiry times, the details of the policy file,
and more than one target. The transparency log is a set of receipts; its
Merkle proofs are tested in `tests/test_tlog.py`.

## CBMC proofs

[CBMC](https://www.cprover.org/cbmc/) turns a C function and a *harness*
into a logic formula and asks a SAT solver whether any input breaks an
assertion. Unlike a test, it covers every value of every input up to the
stated bounds; it also checks every array access, pointer and shift.
The harnesses are in [`verification/cbmc/`](../verification/cbmc/).

### `image_verify`: the bootloader's signature check

For every slot content up to 1 KiB, every slot size and address, and every
answer of the Ed25519 check (Monocypher is replaced by stubs):

- the check reads only inside the slot, and SHA-512 is given only slot
  memory;
- `IMAGE_OK` only if the signature check ran exactly once over the
  header's signature and returned 0; then the seal is set, the image fits
  in the slot, the stack pointer is in RAM and the entry point inside the
  image;
- any other result leaves the seal at 0.

This is the logical side of the fault hardening of v0.15: there is no
input for which the code itself skips the signature.

### `signer_validate_request`: the request fields

For every combination of four NUL-terminated fields of up to 70
characters: nothing is read past a field's end, and an accepted request
has exactly the documented format (32 and 64 lowercase hex digits, a
target of 1-32 characters `[a-z0-9_-]` not starting with `_` or `-`, an
expiry of 1-16 digits without a leading zero). The signer MCU and the
secure element run this check before anything is shown or signed.

### Shamir: shares give the secret back

For every secret, every random polynomial and every two different share
numbers: combining the two shares gives the secret back. And every
non-zero element of GF(2^8) has an inverse. The proof uses a 2-byte secret
(each byte goes through the same code); with three shares the solver takes
far too long, so 3-of-5 and 5-of-5 are covered by the unit tests only.

### Do the proofs prove anything?

A proof that passes no matter what the code does is worthless, so each
was checked against a deliberately broken copy of the code:

| Broken on purpose | Proof result |
| --- | --- |
| `image_verify` without its two signature checks | fails: "OK only after a signature check that returned 0" |
| `image_verify` allowing an image as large as the whole slot | fails: "the hash reads only the slot" |
| `signer_validate_request` allowing 33-character targets | fails: "target: at most 32 characters" |

## Limits

- **Bounded.** TLC checks two devices, three operations and small
  counters; CBMC a 1 KiB slot, 70-character fields and a 2-byte secret.
  The arguments for larger values (the same code, the same steps) are
  informal.
- **The model is not the code.** The TLA+ model is written by hand from
  the code; nothing checks that `store.py` or `gate.py` do what the model
  says. The tests and the Renode runs check that.
- **Stubs.** The image proof trusts Monocypher's SHA-512 and Ed25519 (not
  proven here).
- **Not the hardware.** A proof of the C code says nothing about a
  glitched CPU (see [fault-injection.md](fault-injection.md)) or a
  compiler that miscompiles it.
