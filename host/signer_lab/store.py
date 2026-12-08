"""Verify V3 signatures before atomically consuming a registered operation.

An operation (request ID, digest, target, expiry) is registered once. It
is consumed once, with approvals from one or more devices: every
signature must verify over the operation and the device's counter, every
device must be allowed, no device may count twice, and there must be at
least `required` of them (M-of-N, see policy.py). Which devices are
allowed and how many are required is the caller's decision (the policy,
or the one enrolled key); the store records which devices approved.

Besides single use per request ID, the store keeps the highest device
counter accepted for each trusted key and refuses any approval whose
counter is not larger. The device never signs two approvals with the same
counter, so this rejects reordered or replayed approvals from that device.
The high-water mark lives in this database too: restoring an old copy of
the database restores an old mark (see docs/threat-model.md, T7).
"""

import math
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .protocol import approval_message, validate_counter, validate_fields


class ApprovalError(ValueError):
    pass


@dataclass(frozen=True)
class Approval:
    """One device's signature over an operation."""
    trusted_key: bytes   # 32-byte Ed25519 public key
    counter: int
    signature: bytes     # 64 bytes


def validate_time(value):
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise ApprovalError("Invalid timestamp.")


class ApprovalStore:
    def __init__(self, path):
        self.path = str(path)
        with closing(self.connect()) as connection, connection:
            columns = {
                row[1] for row in connection.execute("PRAGMA table_info(approvals)")
            }
            if columns and "state" in columns:
                raise ApprovalError(
                    "Old database schema (before v0.12): use a new database file."
                )
            connection.execute("""
                CREATE TABLE IF NOT EXISTS operations (
                    request_id TEXT PRIMARY KEY,
                    digest TEXT NOT NULL,
                    target TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at INTEGER NOT NULL,
                    consumed_at REAL,
                    state TEXT NOT NULL CHECK(state IN ('pending', 'consumed')),
                    CHECK(expires_at > created_at),
                    CHECK((state = 'consumed') = (consumed_at IS NOT NULL))
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS approvals (
                    request_id TEXT NOT NULL REFERENCES operations(request_id),
                    trusted_key BLOB NOT NULL CHECK(length(trusted_key) = 32),
                    counter INTEGER NOT NULL CHECK(counter BETWEEN 1 AND 4294967294),
                    signature BLOB NOT NULL CHECK(length(signature) = 64),
                    PRIMARY KEY (request_id, trusted_key),
                    UNIQUE (trusted_key, counter)
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS device_counters (
                    trusted_key BLOB PRIMARY KEY CHECK(length(trusted_key) = 32),
                    last_counter INTEGER NOT NULL
                        CHECK(last_counter BETWEEN 1 AND 4294967294)
                )
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=10)

    def register(self, request_id, digest, target, *, expires_at, now=None):
        try:
            validate_fields(request_id, digest, target, expires_at)
        except ValueError as error:
            raise ApprovalError(str(error)) from error

        now = time.time() if now is None else now
        validate_time(now)
        if expires_at <= now:
            raise ApprovalError("Expiry must be after creation.")

        try:
            with closing(self.connect()) as connection, connection:
                connection.execute("""
                    INSERT INTO operations (
                        request_id, digest, target, created_at, expires_at, state
                    ) VALUES (?, ?, ?, ?, ?, 'pending')
                """, (request_id, digest, target, now, expires_at))
        except sqlite3.IntegrityError as error:
            raise ApprovalError("Request ID already registered.") from error

    def last_counter(self, trusted_key):
        """Highest counter accepted from this key, or 0."""
        with closing(self.connect()) as connection:
            row = connection.execute(
                "SELECT last_counter FROM device_counters WHERE trusted_key = ?",
                (trusted_key,),
            ).fetchone()
        return 0 if row is None else row[0]

    def approvers(self, request_id):
        """Public keys whose approvals consumed this operation."""
        with closing(self.connect()) as connection:
            rows = connection.execute(
                "SELECT trusted_key FROM approvals WHERE request_id = ? ORDER BY rowid",
                (request_id,),
            ).fetchall()
        return [row[0] for row in rows]

    def consume(
        self, request_id, digest, target, *,
        expires_at, approvals, allowed_keys, required, now=None,
    ):
        """Consume the operation with `approvals` (Approval objects): each
        from a different key in `allowed_keys`, at least `required`."""
        approvals = list(approvals)
        allowed_keys = set(allowed_keys)
        if isinstance(required, bool) or not isinstance(required, int) or required < 1:
            raise ApprovalError("Required approvals must be a positive integer.")
        if len(approvals) < required:
            raise ApprovalError(
                f"Operation needs {required} approvals from different devices, "
                f"got {len(approvals)}."
            )
        keys = [approval.trusted_key for approval in approvals]
        if len(set(keys)) != len(keys):
            raise ApprovalError("The same device approved twice; it counts once.")
        messages = []
        for approval in approvals:
            if approval.trusted_key not in allowed_keys:
                raise ApprovalError("A device that is not allowed approved this operation.")
            if not isinstance(approval.signature, bytes) or len(approval.signature) != 64:
                raise ApprovalError("Signature must be 64 bytes.")
            try:
                validate_counter(approval.counter)
                messages.append(approval_message(
                    request_id, digest, target, expires_at, approval.counter,
                ))
            except ValueError as error:
                raise ApprovalError(str(error)) from error

        with closing(self.connect()) as connection, connection:
            # Serialize competing consumers before reading the pending record.
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("""
                SELECT digest, target, expires_at, created_at, state
                FROM operations WHERE request_id = ?
            """, (request_id,)).fetchone()

            if row is None:
                raise ApprovalError("Unknown approval.")

            stored_digest, stored_target, expiry, created, state = row
            if (
                stored_digest != digest
                or stored_target != target
                or expiry != expires_at
                or state != "pending"
            ):
                raise ApprovalError("Mismatched or already consumed approval.")

            for approval, message in zip(approvals, messages, strict=True):
                try:
                    Ed25519PublicKey.from_public_bytes(approval.trusted_key).verify(
                        approval.signature, message
                    )
                except (InvalidSignature, ValueError) as error:
                    raise ApprovalError("Invalid approval signature.") from error

            # Read the real clock after lock acquisition and signature checking.
            # Explicit 'now' is provided only for deterministic tests.
            checked_at = time.time() if now is None else now
            validate_time(checked_at)
            if checked_at < created or checked_at >= expiry:
                raise ApprovalError("Approval is outside its validity period.")

            for approval in approvals:
                last = connection.execute(
                    "SELECT last_counter FROM device_counters WHERE trusted_key = ?",
                    (approval.trusted_key,),
                ).fetchone()
                if last is not None and approval.counter <= last[0]:
                    raise ApprovalError(
                        f"Approval counter {approval.counter} is not newer than the "
                        f"last accepted counter {last[0]} from this device."
                    )

            cursor = connection.execute("""
                UPDATE operations SET state = 'consumed', consumed_at = ?
                WHERE request_id = ? AND state = 'pending'
            """, (checked_at, request_id))
            if cursor.rowcount != 1:
                raise ApprovalError("Approval could not be consumed.")

            for approval in approvals:
                connection.execute("""
                    INSERT INTO approvals (request_id, trusted_key, counter, signature)
                    VALUES (?, ?, ?, ?)
                """, (request_id, approval.trusted_key, approval.counter,
                      approval.signature))
                connection.execute("""
                    INSERT INTO device_counters (trusted_key, last_counter) VALUES (?, ?)
                    ON CONFLICT(trusted_key) DO UPDATE SET
                        last_counter = excluded.last_counter
                """, (approval.trusted_key, approval.counter))
