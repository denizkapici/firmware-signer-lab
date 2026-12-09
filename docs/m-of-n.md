# M-of-N approval

Since v0.12 a deployment can require approvals from several devices: for
example, `production` needs two of three enrolled devices, so no single
person (and no single stolen or compromised device) can approve it alone.

The firmware does not change for this. Every device signs the same
operation exactly as before, with its own key and its own counter
([protocol.md](protocol.md)). The rules are in a **policy** on the host,
and the host checks them when it consumes the operation.

## The policy

```json
{
  "version": 1,
  "devices": {
    "alice": "<64 hex: alice's device public key>",
    "bob":   "<64 hex>",
    "lab":   "<64 hex>"
  },
  "targets": {
    "staging":    { "approvers": ["alice", "bob", "lab"], "required": 1 },
    "production": { "approvers": ["alice", "bob"],        "required": 2 }
  }
}
```

- `devices` names the enrolled device keys (the contents of the key files
  `signer-lab enroll` writes).
- For each target, `approvers` lists the devices that may approve it and
  `required` how many different ones must.
- **A target that is not in the policy cannot be approved.**

The file is read strictly ([`host/signer_lab/policy.py`](../host/signer_lab/policy.py)).
Any of these makes the whole policy invalid, so a mistake cannot quietly
weaken it:
- unknown, missing or duplicated fields;
- a key that is malformed, blank or the public RFC 8032 test key;
- one key under two names (it would count twice);
- an approver that is not a device, or an approver listed twice;
- `required` outside 1 to the number of approvers.

Check a policy before you use it:

```sh
signer-lab policy check policy.json
# POLICY sha256 3f1c...
# DEVICE alice ED25519-SHA256-...
# TARGET production 2 of alice, bob
```

The policy is the trust anchor for approvals: whoever can change it can
change who may approve. Keep it under review like code (for example in a
repository whose `main` branch needs a pull request), and compare its
SHA-256, which `accept` and `verify` print, with the reviewed version.

## Flow

```
deployer                       approvers (each with their own device)
────────                       ──────────────────────────────────────
request FILE --target T
  --database DB --out op.json ──► op.json
                                  approve --operation op.json --port P
                                    --public-key-file me.hex
                                    --receipt-out me.json
                                  (the device shows the request and four
                                   codes; the person chooses the code)
                               ◄── alice.json, bob.json
accept FILE --target T --database DB --policy policy.json
  --receipt alice.json --receipt bob.json --receipt-out quorum.json
verify FILE --receipt quorum.json --policy policy.json   (anyone, offline)
```

1. **`request`** creates the operation (random request ID, file digest,
   target, expiry), registers it in the database with `--database`, and
   writes it for the approvers with `--out`.
2. **`approve --operation`** asks one device, exactly as the one-device
   `approve` does: it prints the confirmation code and the expected screen,
   sends `REQUEST3`, and verifies the signature with that device's key. It
   saves the device's receipt and **consumes nothing**. Approvers can be on
   different machines; give `FILE` too if you have it, and the digest is
   checked against the operation.
3. **`accept --policy`** takes all device receipts, matches each to a
   device of the policy by its key ID, verifies every signature, and checks
   the policy for the operation's target. Then it consumes the operation
   once, in one database transaction (see below), and writes a quorum
   receipt with `--receipt-out`.
4. **`verify --policy`** checks a quorum receipt (or a single device
   receipt) offline: every signature, the policy, the file digest and,
   with `--target`, the target. Like before, it does not prove that the
   approval is unused.

The one-device commands (`approve FILE --database … --public-key-file …`,
`accept --public-key-file`) work as before.

## What is checked when an operation is consumed

In one SQLite transaction ([`host/signer_lab/store.py`](../host/signer_lab/store.py)):

- the operation is registered, still pending, and matches the receipts
  (request ID, digest, target, expiry);
- every approving key is allowed for the target, and no key counts twice;
- there are at least `required` approvals;
- every signature verifies over `SIGNER-LAB-V3 <fields> <counter>`;
- the time is within the operation's validity period;
- every device's counter is larger than the last one accepted from it.

**If any check fails, nothing changes:** no counter moves, nothing is
recorded, and the operation stays pending. When all pass, the operation
is marked consumed, and each approval (key, counter, signature) and each
device's new counter are stored together.

The database schema changed in v0.12 (an operation is no longer bound to
one key when it is registered). An older database is refused with "Old
database schema (before v0.12)": start a new database file.

## Receipts

A **device receipt** is unchanged: one signed `APPROVED3`. A **quorum
receipt** holds the operation and every approval that consumed it:

```json
{
  "protocol": "SIGNER-LAB-V3-QUORUM",
  "request_id": "<32 hex>",
  "digest": "<64 hex>",
  "target": "production",
  "expires_at": 1800000000,
  "approvals": [
    { "key_id": "ED25519-SHA256-<64 hex>", "counter": 4, "signature": "<128 hex>" },
    { "key_id": "ED25519-SHA256-<64 hex>", "counter": 9, "signature": "<128 hex>" }
  ]
}
```

The receipt does not say how many approvals were needed: the verifier
counts them itself, against the policy it trusts. The operation file for
the approvers has `"protocol": "SIGNER-LAB-V3-OPERATION"` and the four
fields.

## Limits

- **Counters and several pending operations.** Each device's counter must
  be newer than the last one accepted from it. If one person approves two
  operations and the second one is accepted first, the first can no longer
  be accepted ("not newer"); request it again. Accept operations in the
  order they were approved.
- **Policy changes** apply to operations that are accepted after the
  change. A quorum receipt is verified against the policy you give
  `verify`, not the one in force when it was accepted.
- The policy, the database and the deciding host are trusted together
  (threats T7, T14 in the [threat model](threat-model.md)): a compromised
  deciding host can consume an operation without enough approvals in its
  own database. The [deployment gate](deployment-gate.md) (v0.13) checks
  the quorum receipt on the target, with the target's own copy of the
  policy, and does not depend on that host.

## Tests

- Unit tests: the policy parser (`tests/test_policy.py`, 19 malformed
  policies), the store's M-of-N rules (`tests/test_store.py`, including
  that one bad signature or one old counter changes nothing), quorum
  receipts (`tests/test_receipt.py`) and the CLI flow with a fake device
  on a PTY (`tests/test_cli.py`).
- Renode (`tests/m_of_n.robot`): two complete simulated boards, each with
  its own secure element and device-generated key. A policy needs both
  for production: one receipt is refused, both are accepted once, and the
  quorum receipt verifies offline.
