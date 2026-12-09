"""Deployment gate: the last check, made by the deployment target itself.

The host that collects approvals (accept) keeps its single-use record and
the devices' counter marks in its own database. Whoever controls that host
or restores an old copy of its database can reopen approvals (threats T7,
T14). The gate does not rely on it: before a file is deployed, the target
checks the quorum receipt against its *own* copy of the policy and keeps
its *own* state:

- the request IDs it has deployed (each operation is deployed once);
- for every device, the highest counter it has accepted (a receipt whose
  approvals are not newer is refused, so an old receipt cannot be
  replayed even after the host database is rolled back).

The state is a small JSON file per target, replaced atomically (written
to a temporary file, flushed, renamed) under an exclusive lock, so a
crash or a concurrent deployment cannot leave it half written.
"""

import fcntl
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path

from .keys import key_id
from .receipt import verify_quorum_receipt

STATE_VERSION = 1


class GateError(ValueError):
    pass


def _empty_state(target):
    return {"version": STATE_VERSION, "target": target, "counters": {}, "deployed": []}


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GateError("Gate state contains a duplicate field.")
        result[key] = value
    return result


def load_state(path, target):
    """The gate state for `target`; an empty one if the file does not exist."""
    path = Path(path)
    if not path.exists():
        return _empty_state(target)
    try:
        state = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GateError(f"Gate state is not valid JSON: {error}") from error
    if (
        not isinstance(state, dict)
        or set(state) != {"version", "target", "counters", "deployed"}
        or state["version"] != STATE_VERSION
        or not isinstance(state["counters"], dict)
        or not isinstance(state["deployed"], list)
    ):
        raise GateError("Gate state is invalid.")
    if state["target"] != target:
        raise GateError(
            f"Gate state is for target {state['target']!r}, not {target!r}."
        )
    return state


def _write_atomically(path, state):
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(state, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    # Make the rename itself durable.
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


@contextmanager
def _locked(path):
    lock_path = Path(path).with_name(Path(path).name + ".lock")
    with lock_path.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def check_and_record(file_path, receipt_path, *, policy, target, state_path, now=None):
    """Allow the deployment of `file_path` to `target` once, or raise.

    Checks the quorum receipt against the target's policy, the file digest,
    the target and the expiry, then that the operation was not deployed
    before and every approving device's counter is newer than the last one
    this target accepted. Records the deployment before returning.
    Returns (operation, names of the approvers that count)."""
    operation, approvals, names = verify_quorum_receipt(
        file_path, receipt_path, policy=policy, target=target,
    )
    now = time.time() if now is None else now
    if now >= operation.expires_at:
        raise GateError("The approval has expired.")

    with _locked(state_path):
        state = load_state(state_path, target)
        if any(entry.get("request_id") == operation.request_id
               for entry in state["deployed"]):
            raise GateError("This operation was already deployed.")
        for approval in approvals:
            device = key_id(approval.trusted_key)
            last = state["counters"].get(device, 0)
            if approval.counter <= last:
                raise GateError(
                    f"Approval counter {approval.counter} is not newer than the "
                    f"last counter {last} this target accepted from that device."
                )

        for approval in approvals:
            state["counters"][key_id(approval.trusted_key)] = approval.counter
        state["deployed"].append({
            "request_id": operation.request_id,
            "digest": operation.digest,
            "deployed_at": int(now),
            "approved_by": names,
            "policy_sha256": policy.sha256,
        })
        _write_atomically(state_path, state)
    return operation, names
