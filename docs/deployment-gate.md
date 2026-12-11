# Deployment gate

Since v0.13 the deployment target makes the last check itself. Since
v0.14 it also requires the approval to be in the
[transparency log](transparency-log.md). Before a
file is installed, the target verifies the quorum receipt against **its
own copy** of the policy, and keeps **its own record** of what it
installed and of every device's counter. Nothing the deciding host (the
machine that runs `accept`) does with its database can make the target
install an operation twice or accept an old approval again.

```
 approvers' devices ──► deciding host ──────────────► deployment target
 (choose the code)      collect-approvals.sh           deploy-gated.sh
                        request, approve (each          gate check:
                        device), accept --policy        own policy copy,
                        → quorum receipt                own state file
```

On a real system the deciding host and the target are different machines.
The [workflow](../.github/workflows/deploy.yml) runs both on one
self-hosted runner, and the target is a directory.

## Why the target checks again

The host's checks (single use, counters, policy) live in its SQLite
database and its policy file. Whoever controls that host, or restores an
old copy of its database, can get the same approval accepted again
(threat T7) or use a weaker policy (T14). The device counter alone does
not help there, because the counter's high-water mark is in the same
database.

The gate keeps that mark **on the target** (the threat model suggested
this since v0.4):

- **Its own policy copy.** The receipt must meet the policy the target
  trusts, not the one the host used. A receipt from one device is refused
  for a target that needs two, whatever the host accepted.
- **Single use.** Every deployed request ID is recorded; the same
  operation is never installed twice.
- **Counters.** For every device, the highest counter the target
  accepted. A receipt whose approvals are not newer is refused, so an old
  receipt cannot be replayed, even after the host's database was rolled
  back.
- **Expiry,** against the target's clock, and the **file digest** of
  exactly what is installed.

## `signer-lab gate`

```sh
signer-lab gate check FILE --receipt quorum.json --policy target-policy.json \
    --target production --state gate-production.json
# DEPLOY-OK <request_id> <digest> production
# Approved by alice, bob (policy sha256 3f1c...); recorded in gate-production.json.

signer-lab gate status --state gate-production.json --target production
```

`gate check` either allows the deployment and records it, or refuses it
(exit code 1) and changes nothing. The state is a JSON file per target
([`host/signer_lab/gate.py`](../host/signer_lab/gate.py)):

```json
{
  "version": 1,
  "target": "production",
  "counters": { "ED25519-SHA256-<64 hex>": 9, "ED25519-SHA256-<64 hex>": 4 },
  "deployed": [
    { "request_id": "<32 hex>", "digest": "<64 hex>", "deployed_at": 1765000000,
      "approved_by": ["alice", "bob"], "policy_sha256": "<64 hex>" }
  ]
}
```

It is replaced atomically: written to a temporary file, flushed to disk,
renamed over the old one, and the directory is flushed too. An exclusive
lock (`gate-production.json.lock`) serialises concurrent deployments: of
several deployments of one receipt, exactly one wins. A damaged state
file, or one for another target, is refused rather than reset.

**Protect the state file like the target itself.** Deleting it reopens
every receipt that has not expired yet, and restoring an old copy
restores old counter marks. Keep it where only the deployment can write
it, and back it up append-only.

## Scripts

**[`scripts/collect-approvals.sh`](../scripts/collect-approvals.sh)**
runs on the deciding host. It creates the operation, asks every device of
a list in turn (each person chooses the code on their own device), and
accepts the operation if the approvals meet the policy. A device that does
not approve is skipped; `accept` decides whether the others are enough.

```sh
scripts/collect-approvals.sh --target production --database approvals.sqlite3 \
    --policy policy.json --devices devices --out quorum.json FILE
```

The device list has one line per device: `<name> <port> <public key file>`.

**[`scripts/deploy-gated.sh`](../scripts/deploy-gated.sh)** runs on the
target. It copies the file next to its destination, has the gate check
**that copy**, and only then renames it into place. What was checked is
exactly what is installed (no time-of-check to time-of-use gap), and a
refused file never appears in the destination.

```sh
scripts/deploy-gated.sh --target production --policy target-policy.json \
    --state gate-production.json --receipt quorum.json FILE /srv/firmware/production
```

## The workflow

[`.github/workflows/deploy.yml`](../.github/workflows/deploy.yml) runs by
hand (*Actions → Deploy → Run workflow*, with a release tag and a target)
on a self-hosted runner labelled `signer-lab`:

1. downloads the release image and verifies its minisign signature with
   the key from the repository;
2. `collect-approvals.sh`: the people at the devices choose the code;
3. `deploy-gated.sh`: the gate checks and installs;
4. keeps the quorum receipt as a workflow artifact.

One deployment per target runs at a time, and a waiting one is never
cancelled. CI never runs this workflow: hosted runners cannot reach the
devices.

### Runner setup

1. Add a self-hosted runner (*Settings → Actions → Runners → New
   self-hosted runner*) on the machine with the devices, with the label
   `signer-lab`. Install Python 3.10+ and `requirements/host.txt`.
2. Set `SIGNER_LAB_HOME` for the runner (for example
   `SIGNER_LAB_HOME=/var/lib/signer-lab` in the runner's `.env` file) and
   put in it:
   - `devices`: one line per device, `<name> <port> <public key file>`;
   - `policy.json`: the deciding host's policy;
   - `target-policy.json`: the target's own reviewed copy of the policy.

   The workflow creates `approvals.sqlite3`, `gate-<target>.json` and
   `deployed/<target>/` there.
3. Enrol each device once (`signer-lab enroll`) and put its key into both
   policies.

For a lab without hardware, the Renode demo boards can stand in for the
devices: run two boards with PTYs and list the PTYs in `devices` (as the
test below does).

The runner executes this repository's code with access to the devices: do
not let pull requests from forks run on it (the workflow only runs by
hand, from the repository's own branches).

## Tests

- Unit tests (`tests/test_gate.py`): deploy once; an old receipt refused
  after a newer one; a refused receipt changes nothing; the target's
  policy decides, not the host's; target, file, expiry and state checks;
  a damaged state is refused; four concurrent deployments, one winner.
  The scripts run as separate processes: installed once, never installed
  when refused.
- Renode (`tests/m_of_n.robot`, *Deployment Should Need Both Devices And
  Happen Once*): two simulated boards; `collect-approvals.sh` asks both,
  `deploy-gated.sh` installs, and the same receipt is refused again after
  the host's database is deleted.
- The workflow itself cannot run in CI. Check it with `actionlint`
  (`.github/actionlint.yaml` names the runner label).
