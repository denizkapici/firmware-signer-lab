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
  replayed even after the host database is rolled back);
- with a transparency log (v0.14): the log checkpoint it last saw. The
  receipt must be in the log, the log's checkpoint must be signed by the
  log key the target trusts, and the log must only have grown since then
  (an RFC 9162 consistency proof), so approvals cannot be hidden from the
  log or the log rewritten without the target noticing.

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
from .tlog import (
    LogError,
    TransparencyLog,
    consistency_proof,
    find_entry,
    inclusion_proof,
    leaf_hash,
    verify_consistency,
    verify_inclusion,
)

STATE_VERSION = 2
STATE_FIELDS = {"version", "target", "counters", "deployed", "log"}


class GateError(ValueError):
    pass


def _empty_state(target):
    return {"version": STATE_VERSION, "target": target, "counters": {}, "deployed": [],
            "log": None}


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
    if isinstance(state, dict) and state.get("version") == 1 and set(state) == (
        STATE_FIELDS - {"log"}
    ):
        # v0.13 state: no log seen yet.
        state = dict(state, version=STATE_VERSION, log=None)
    if (
        not isinstance(state, dict)
        or set(state) != STATE_FIELDS
        or state["version"] != STATE_VERSION
        or not isinstance(state["counters"], dict)
        or not isinstance(state["deployed"], list)
        or not (state["log"] is None or (
            isinstance(state["log"], dict) and set(state["log"]) == {"size", "root"}))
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


def _check_log(log_dir, log_public_key, receipt_path, previous):
    """The receipt is in the log, the log matches its signed checkpoint, and
    the log only grew since `previous` ({"size", "root"} or None).
    Returns the new {"size", "root"}."""
    size, root, entries = TransparencyLog(log_dir).verify(log_public_key)
    receipt = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    index = find_entry(entries, receipt)
    leaves = [leaf_hash(entry) for entry in entries]
    if not verify_inclusion(index, size, leaves[index], inclusion_proof(index, leaves), root):
        raise LogError("Inclusion proof does not verify.")
    if previous is not None and previous["size"] > 0:
        old_size, old_root = previous["size"], bytes.fromhex(previous["root"])
        if old_size > size or not verify_consistency(
            old_size, size, old_root, root, consistency_proof(old_size, leaves)
        ):
            raise LogError(
                "The log is not an extension of the log this target saw before "
                "(entries removed or changed)."
            )
    return {"size": size, "root": root.hex()}


def check_and_record(file_path, receipt_path, *, policy, target, state_path, now=None,
                     log_dir=None, log_public_key=None):
    """Allow the deployment of `file_path` to `target` once, or raise.

    Checks the quorum receipt against the target's policy, the file digest,
    the target and the expiry, then that the operation was not deployed
    before and every approving device's counter is newer than the last one
    this target accepted. With `log_dir` and `log_public_key`, the receipt
    must also be in the transparency log (see _check_log). Records the
    deployment before returning.
    Returns (operation, names of the approvers that count)."""
    if (log_dir is None) != (log_public_key is None):
        raise GateError("Give both the log and its public key, or neither.")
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

        log_seen = state["log"]
        if log_dir is not None:
            log_seen = _check_log(log_dir, log_public_key, receipt_path, state["log"])
        elif state["log"] is not None:
            raise GateError("This target checks the transparency log: give --log.")

        for approval in approvals:
            state["counters"][key_id(approval.trusted_key)] = approval.counter
        state["log"] = log_seen
        state["deployed"].append({
            "request_id": operation.request_id,
            "digest": operation.digest,
            "deployed_at": int(now),
            "approved_by": names,
            "policy_sha256": policy.sha256,
        })
        _write_atomically(state_path, state)
    return operation, names
