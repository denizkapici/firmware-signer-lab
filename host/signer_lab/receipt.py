"""Approval receipts, stored as JSON.

A device receipt is one signed APPROVED3 response: it proves that the
device holding that key approved exactly this operation. A quorum receipt
(written by 'accept' with a policy) holds one operation and the approvals
of several devices (M-of-N). Both can be verified offline any number of
times; they do not prove that the approval has not been used already.
Single use is enforced by ApprovalStore.consume().
"""

import json
from pathlib import Path

from .keys import key_id
from .policy import PolicyError
from .protocol import (
    PROTOCOL,
    SIGNATURE_PATTERN,
    Operation,
    Response,
    sha256_file,
    validate_counter,
    verify_signature,
)
from .store import Approval

FIELDS = {
    "protocol", "key_id", "request_id", "digest", "target", "expires_at", "counter",
    "signature",
}

QUORUM_PROTOCOL = PROTOCOL + "-QUORUM"
QUORUM_FIELDS = {"protocol", "request_id", "digest", "target", "expires_at", "approvals"}
QUORUM_APPROVAL_FIELDS = {"key_id", "counter", "signature"}


def save_receipt(path, response, *, trusted_key):
    if response.status != "APPROVED3" or response.signature is None:
        raise ValueError("Only a signed APPROVED3 response can be saved.")
    verify_signature(response.operation, response.counter, response.signature, trusted_key)

    operation = response.operation
    receipt = {
        "protocol": PROTOCOL,
        "key_id": key_id(trusted_key),
        "request_id": operation.request_id,
        "digest": operation.digest,
        "target": operation.target,
        "expires_at": operation.expires_at,
        "counter": response.counter,
        "signature": response.signature.hex(),
    }

    # Exclusive creation: never overwrite an existing receipt.
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Receipt contains a duplicate field.")
        result[key] = value
    return result


def _read_json(path):
    with Path(path).open("r", encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=_unique_fields)


def _signature(text):
    if not isinstance(text, str) or SIGNATURE_PATTERN.fullmatch(text) is None:
        raise ValueError("Receipt signature encoding is invalid.")
    return bytes.fromhex(text)


def receipt_kind(receipt_path):
    """'device' or 'quorum', from the receipt's protocol field."""
    receipt = _read_json(receipt_path)
    protocol = receipt.get("protocol") if isinstance(receipt, dict) else None
    if protocol == PROTOCOL:
        return "device"
    if protocol == QUORUM_PROTOCOL:
        return "quorum"
    raise ValueError("Unsupported receipt protocol.")


def receipt_key_id(receipt_path):
    """The key ID a device receipt claims, before anything is verified."""
    receipt = _read_json(receipt_path)
    if not isinstance(receipt, dict) or set(receipt) != FIELDS:
        raise ValueError("Receipt fields are invalid.")
    return receipt["key_id"]


def load_receipt(receipt_path, *, trusted_key):
    """Parse a device receipt and verify its signature. Returns a Response."""
    receipt = _read_json(receipt_path)

    if not isinstance(receipt, dict) or set(receipt) != FIELDS:
        raise ValueError("Receipt fields are invalid.")
    if receipt["protocol"] != PROTOCOL:
        raise ValueError("Unsupported receipt protocol.")
    if receipt["key_id"] != key_id(trusted_key):
        raise ValueError("Receipt was not signed by the trusted key.")

    signature = _signature(receipt["signature"])
    operation = Operation(
        receipt["request_id"], receipt["digest"], receipt["target"], receipt["expires_at"]
    )
    counter = receipt["counter"]
    validate_counter(counter)
    response = Response("APPROVED3", operation, counter, signature)
    verify_signature(operation, counter, response.signature, trusted_key)
    return response


def load_device_receipts(receipt_paths, *, policy):
    """Device receipts from devices of the policy, all for one operation.
    Returns (operation, [Approval]) with every signature verified."""
    operation = None
    approvals = []
    for path in receipt_paths:
        _, key = policy.device_for_key_id(receipt_key_id(path))
        response = load_receipt(path, trusted_key=key)
        if operation is None:
            operation = response.operation
        elif response.operation != operation:
            raise ValueError(f"Receipt {path} is for another operation.")
        approvals.append(Approval(key, response.counter, response.signature))
    if operation is None:
        raise ValueError("At least one receipt is required.")
    return operation, approvals


OPERATION_PROTOCOL = PROTOCOL + "-OPERATION"
OPERATION_FIELDS = {"protocol", "request_id", "digest", "target", "expires_at"}


def save_operation(path, operation):
    """The operation to approve, for the approvers (written by 'request')."""
    document = {
        "protocol": OPERATION_PROTOCOL,
        "request_id": operation.request_id,
        "digest": operation.digest,
        "target": operation.target,
        "expires_at": operation.expires_at,
    }
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2)
        stream.write("\n")


def load_operation(path):
    document = _read_json(path)
    if not isinstance(document, dict) or set(document) != OPERATION_FIELDS:
        raise ValueError("Operation file fields are invalid.")
    if document["protocol"] != OPERATION_PROTOCOL:
        raise ValueError("Unsupported operation file protocol.")
    return Operation(
        document["request_id"], document["digest"], document["target"],
        document["expires_at"],
    )


def save_quorum_receipt(path, operation, approvals):
    """One operation and the verified approvals that consumed it."""
    for approval in approvals:
        verify_signature(operation, approval.counter, approval.signature,
                         approval.trusted_key)
    receipt = {
        "protocol": QUORUM_PROTOCOL,
        "request_id": operation.request_id,
        "digest": operation.digest,
        "target": operation.target,
        "expires_at": operation.expires_at,
        "approvals": [
            {
                "key_id": key_id(approval.trusted_key),
                "counter": approval.counter,
                "signature": approval.signature.hex(),
            }
            for approval in approvals
        ],
    }
    with Path(path).open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, indent=2)
        stream.write("\n")


def load_quorum_receipt(receipt_path, *, policy):
    """Parse a quorum receipt: every signature must verify with a device of
    the policy, and they must meet the policy for the receipt's target.
    Returns (operation, [Approval], [names that count])."""
    receipt = _read_json(receipt_path)
    if not isinstance(receipt, dict) or set(receipt) != QUORUM_FIELDS:
        raise ValueError("Receipt fields are invalid.")
    if receipt["protocol"] != QUORUM_PROTOCOL:
        raise ValueError("Unsupported receipt protocol.")
    operation = Operation(
        receipt["request_id"], receipt["digest"], receipt["target"], receipt["expires_at"]
    )
    entries = receipt["approvals"]
    if not isinstance(entries, list) or not entries:
        raise ValueError("Receipt approvals are invalid.")

    approvals = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != QUORUM_APPROVAL_FIELDS:
            raise ValueError("Receipt approvals are invalid.")
        _, key = policy.device_for_key_id(entry["key_id"])
        counter = entry["counter"]
        validate_counter(counter)
        signature = _signature(entry["signature"])
        verify_signature(operation, counter, signature, key)
        approvals.append(Approval(key, counter, signature))

    keys = [approval.trusted_key for approval in approvals]
    if len(set(keys)) != len(keys):
        raise PolicyError("The same device approved twice; it counts once.")
    names = policy.check_quorum(operation.target, keys)
    return operation, approvals, names


def verify_receipt(file_path, receipt_path, *, trusted_key, target=None):
    """Offline check: signature, file digest and (optionally) target."""
    response = load_receipt(receipt_path, trusted_key=trusted_key)
    _check_file_and_target(file_path, response.operation, target)
    return response


def verify_quorum_receipt(file_path, receipt_path, *, policy, target=None):
    """Offline check of a quorum receipt: signatures, policy, file digest and
    (optionally) target. Returns (operation, [Approval], [names])."""
    operation, approvals, names = load_quorum_receipt(receipt_path, policy=policy)
    _check_file_and_target(file_path, operation, target)
    return operation, approvals, names


def _check_file_and_target(file_path, operation, target):
    if sha256_file(file_path) != operation.digest:
        raise ValueError("File digest does not match the receipt.")
    if target is not None and target != operation.target:
        raise ValueError("Receipt was issued for another target.")
