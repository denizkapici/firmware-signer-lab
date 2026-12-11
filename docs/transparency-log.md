# Transparency log

Since v0.14 every approval that is used is also **published**: the
deciding host appends each quorum receipt it accepts to an append-only
Merkle log, and the deployment target refuses a receipt that is not in
the log. Approvals cannot be used in secret, and anyone with a copy of
the log can see every one of them.

```
 accept --log ──► log/entries.jsonl + signed checkpoint ──► gate check --log
                  (append only)                              (in the log?
                                                              only grown?)
                         │
                         └──► log audit (anyone): every approval,
                              counters signed but never logged
```

## What it protects against

- **Approvals used in secret (T15).** A deployment that does not appear
  in the log is refused by the target, so every approval that reaches
  production is visible to whoever reads the log.
- **History rewritten.** The target remembers the log checkpoint it saw
  last. A new checkpoint must extend it: an RFC 9162 consistency proof
  shows that the old tree is a prefix of the new one. If an entry was
  removed or changed, the proof fails and the target refuses to deploy.
- **Approvals the host never recorded (T7b).** Every device counter is
  used once and in order. `log audit` lists, per device, the counter
  values that are missing from the log: approvals the device signed that
  never reached the log (for example someone used a device directly, or
  an operation was approved but not accepted).

## How it works

The log is a directory ([`host/signer_lab/tlog.py`](../host/signer_lab/tlog.py)):

| File | Contents |
| --- | --- |
| `entries.jsonl` | one quorum receipt per line, as canonical JSON (sorted keys, no spaces) |
| `checkpoint.json` | `{"size", "root", "timestamp", "signature"}`, signed with the log key |
| `log.key` | the log's Ed25519 signing key (keep it private) |
| `log.pub` | its public key: give a copy to every verifier |

Hashing follows RFC 9162 (Certificate Transparency 2.0):

```
leaf hash = SHA-256(0x00 || entry)
node hash = SHA-256(0x01 || left || right)
checkpoint signature over: SIGNER-LAB-LOG-V1 <size> <root hex> <timestamp>
```

The different prefixes for leaves and nodes stop an inner node from being
presented as an entry. The tree, the inclusion proofs and the consistency
proofs are the RFC's algorithms. They are tested against the Certificate
Transparency test data and against every tree of up to 33 entries
([`tests/test_tlog.py`](../tests/test_tlog.py)).

An append writes the entry, flushes it to disk, then signs and atomically
replaces the checkpoint, under a lock. An operation can be appended only
once.

## Commands

```sh
signer-lab log init LOG                       # create the log and its key
signer-lab accept FILE ... --policy P --receipt-out Q --log LOG
                                              # accept and append (or: log append LOG --receipt Q --policy P)
signer-lab log status LOG --log-key LOG.pub   # verify the checkpoint and the entries
signer-lab log audit LOG --log-key LOG.pub --policy P
# ENTRY 0 <request_id> production <digest prefix> alice#4, bob#2
# GAP alice: counters 2-3 were signed but are not in the log
# LOG size 1 root …: 1 entries, 1 devices with gaps

signer-lab gate check FILE --receipt Q --policy P --target T --state S \
    --log LOG --log-key target-log.pub
```

On the target, `gate check --log --log-key`:

1. verifies the checkpoint's signature with the target's own copy of the
   log's public key, and that the entries on disk are exactly the signed
   tree;
2. finds the receipt in the log, and verifies its inclusion proof;
3. verifies a consistency proof from the checkpoint the target saw last;
4. stores the new checkpoint (size and root) in the gate state with the
   deployment.

The target reads a copy of the log: it needs no write access. Once a
target has checked a log, it refuses deployments without `--log`, so the
check cannot be dropped later. The gate state from v0.13 is upgraded on
the first deployment.

`scripts/collect-approvals.sh --log LOG` and
`scripts/deploy-gated.sh --log LOG --log-key KEY` pass the log on. The
[deploy workflow](../.github/workflows/deploy.yml) uses
`$SIGNER_LAB_HOME/log` and `$SIGNER_LAB_HOME/target-log.pub`: create the log once with
`signer-lab log init` and copy `log.pub` to `target-log.pub`.

## Limits

- **One log, one operator.** The log key holder could show different logs
  to different readers (a "split view"). Each target catches a rewrite of
  the log *it* saw, but two targets only notice a split view if they
  compare checkpoints (gossip). That is not built yet.
- The target verifies the whole log on every deployment (it recomputes
  the tree). That is simple and fine for thousands of entries; a large log
  would serve proofs instead of entries.
- An approval that was accepted but whose append failed is consumed on the
  host and cannot be deployed. Appending is the last step of `accept`, so
  this needs a disk error at that moment; the operation must be requested
  again.
- `log audit` sees gaps only after a later approval from the same device
  is logged.

## Tests

- `tests/test_tlog.py`: the CT test data roots; every inclusion and
  consistency proof for trees of up to 33 entries, and forged ones
  rejected; the log directory (append once, a changed entry, a truncated
  entry, another key); the gate (not in the log, a rewritten log, a target
  that saw a log needs it, the v0.13 state upgraded); `log audit` reports
  a counter gap.
- Renode (`tests/m_of_n.robot`): the two-board pipeline logs the approval,
  the gate checks the log, and `log audit` shows the entry and no gaps.
