import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers  # noqa: F401  (makes signer_lab importable)
from signer_lab.protocol import approval_message
from signer_lab.store import Approval, ApprovalError, ApprovalStore


class ApprovalStoreTests(unittest.TestCase):
    request_id = "a" * 32
    digest = "b" * 64
    target = "staging"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "approvals.sqlite3"
        self.store = ApprovalStore(self.path)
        self.private_key = Ed25519PrivateKey.generate()
        self.public_key = self.private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        self.signature = self.sign()
        self.store.register(
            self.request_id, self.digest, self.target, now=100, expires_at=200,
        )

    def sign(self, **changes):
        fields = {
            "request_id": self.request_id,
            "digest": self.digest,
            "target": self.target,
            "expires_at": 200,
            "counter": 1,
        }
        fields.update(changes)
        return self.private_key.sign(approval_message(**fields))

    def consume(self, counter=1, signature=None, store=None, **changes):
        """One approval by this test's key, which is the only one allowed."""
        values = {
            "request_id": self.request_id,
            "digest": self.digest,
            "target": self.target,
            "now": 150,
            "expires_at": 200,
            "approvals": [Approval(
                self.public_key, counter,
                self.signature if signature is None else signature,
            )],
            "allowed_keys": {self.public_key},
            "required": 1,
        }
        values.update(changes)
        (store or self.store).consume(**values)

    def test_approval_can_only_be_consumed_once(self):
        self.consume()
        with self.assertRaises(ApprovalError):
            self.consume()

    def test_consumption_survives_reopening(self):
        self.consume()
        reopened = ApprovalStore(self.path)
        with self.assertRaises(ApprovalError):
            self.consume(store=reopened, now=151)

    def test_expired_approval_is_rejected(self):
        for now in (200, 201):
            with self.subTest(now=now):
                with self.assertRaises(ApprovalError):
                    self.consume(now=now)

    def test_time_before_creation_is_rejected(self):
        with self.assertRaises(ApprovalError):
            self.consume(now=99)

    def test_wrong_binding_does_not_consume_correct_request(self):
        for changes in (
            {"request_id": "c" * 32},
            {"digest": "d" * 64},
            {"target": "production"},
        ):
            with self.subTest(changes=changes):
                with self.assertRaises(ApprovalError):
                    self.consume(**changes)
        self.consume()

    def test_duplicate_registration_cannot_reset_consumed_request(self):
        self.consume()
        with self.assertRaises(ApprovalError):
            self.store.register(
                self.request_id, self.digest, self.target, now=150, expires_at=300,
            )
        with self.assertRaises(ApprovalError):
            self.consume(now=160)

    def test_concurrent_consumers_have_exactly_one_winner(self):
        barrier = threading.Barrier(2)

        def attempt():
            barrier.wait(timeout=5)
            try:
                self.consume()
                return True
            except ApprovalError:
                return False

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(attempt) for _ in range(2)]
            results = [future.result(timeout=15) for future in futures]

        self.assertEqual(sorted(results), [False, True])

    def test_invalid_registration_is_rejected(self):
        for changes in (
            {"request_id": "short"},
            {"digest": "invalid"},
            {"target": "../production"},
            {"expires_at": 100},
            {"expires_at": float("nan")},
        ):
            values = {
                "request_id": "e" * 32,
                "digest": self.digest,
                "target": self.target,
                "now": 100,
                "expires_at": 200,
            }
            values.update(changes)
            with self.subTest(changes=changes):
                with self.assertRaises(ApprovalError):
                    self.store.register(**values)



    def test_invalid_signature_does_not_consume_request(self):
        damaged = bytearray(self.signature)
        damaged[0] ^= 1
        with self.assertRaisesRegex(ApprovalError, "signature"):
            self.consume(signature=bytes(damaged))
        self.consume()

    def test_other_key_cannot_approve_registered_request(self):
        other_key = Ed25519PrivateKey.generate()
        message = approval_message(
            self.request_id, self.digest, self.target, 200, 1
        )
        with self.assertRaisesRegex(ApprovalError, "signature"):
            self.consume(signature=other_key.sign(message))
        self.consume()

    def test_valid_signature_with_changed_expiry_is_rejected(self):
        with self.assertRaises(ApprovalError):
            self.consume(
                expires_at=300,
                signature=self.sign(expires_at=300),
            )
        self.consume()

    def test_valid_signature_for_other_target_is_rejected(self):
        with self.assertRaises(ApprovalError):
            self.consume(
                target="production",
                signature=self.sign(target="production"),
            )
        self.consume()

    def test_older_protocol_signatures_cannot_approve_v3_request(self):
        for message in (
            f"SIGNER-LAB-V1 {self.request_id} {self.digest}",
            f"SIGNER-LAB-V2 {self.request_id} {self.digest} {self.target} 200",
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ApprovalError, "signature"):
                    self.consume(signature=self.private_key.sign(message.encode("ascii")))
        self.consume()

    def test_signature_with_other_counter_is_rejected(self):
        with self.assertRaisesRegex(ApprovalError, "signature"):
            self.consume(counter=2)
        self.consume()

    def register_and_consume(self, request_id, counter, now=150):
        self.store.register(
            request_id, self.digest, self.target, now=100, expires_at=200,
        )
        self.consume(
            request_id=request_id, now=now, counter=counter,
            signature=self.sign(request_id=request_id, counter=counter),
        )

    def test_counter_must_increase_per_device(self):
        self.consume(counter=5, signature=self.sign(counter=5))
        self.assertEqual(self.store.last_counter(self.public_key), 5)
        for counter in (5, 4):
            with self.subTest(counter=counter):
                with self.assertRaisesRegex(ApprovalError, "not newer"):
                    self.register_and_consume(f"{counter:032x}", counter)
        self.register_and_consume("c" * 32, 6)
        self.assertEqual(self.store.last_counter(self.public_key), 6)

    def test_rejected_counter_leaves_request_pending(self):
        self.consume(counter=5, signature=self.sign(counter=5))
        with self.assertRaisesRegex(ApprovalError, "not newer"):
            self.register_and_consume("d" * 32, 3)
        # The same request can still be accepted with a valid newer counter.
        self.consume(
            request_id="d" * 32, counter=7,
            signature=self.sign(request_id="d" * 32, counter=7),
        )

    def test_counters_are_tracked_per_device(self):
        self.consume(counter=9, signature=self.sign(counter=9))
        other = Ed25519PrivateKey.generate()
        other_public = other.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        )
        self.store.register(
            "e" * 32, self.digest, self.target, now=100, expires_at=200,
        )
        message = approval_message("e" * 32, self.digest, self.target, 200, 1)
        self.consume(
            request_id="e" * 32,
            approvals=[Approval(other_public, 1, other.sign(message))],
            allowed_keys={other_public},
        )
        self.assertEqual(self.store.last_counter(other_public), 1)
        self.assertEqual(self.store.last_counter(self.public_key), 9)

    def test_invalid_counter_values_are_rejected(self):
        for counter in (0, -1, 2**32 - 1, True, "1"):
            with self.subTest(counter=counter):
                with self.assertRaises(ApprovalError):
                    self.consume(counter=counter)
        self.consume()

    def test_old_schema_is_refused(self):
        old = Path(self.path).with_name("old.sqlite3")
        connection = sqlite3.connect(old)
        connection.execute(
            "CREATE TABLE approvals (request_id TEXT PRIMARY KEY, state TEXT)"
        )
        connection.commit()
        connection.close()
        with self.assertRaisesRegex(ApprovalError, "Old database schema"):
            ApprovalStore(old)


class QuorumTests(unittest.TestCase):
    """M-of-N: one operation consumed with approvals from several devices."""

    request_id = "f" * 32
    digest = "c" * 64
    target = "production"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = ApprovalStore(Path(directory.name) / "approvals.sqlite3")
        self.devices = [Ed25519PrivateKey.generate() for _ in range(3)]
        self.keys = [
            device.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw,
            )
            for device in self.devices
        ]
        self.store.register(
            self.request_id, self.digest, self.target, now=100, expires_at=200,
        )

    def approval(self, index, counter=1, signer=None):
        message = approval_message(
            self.request_id, self.digest, self.target, 200, counter,
        )
        signer = self.devices[index] if signer is None else signer
        return Approval(self.keys[index], counter, signer.sign(message))

    def consume(self, approvals, required=2, allowed=None):
        self.store.consume(
            self.request_id, self.digest, self.target, now=150, expires_at=200,
            approvals=approvals, required=required,
            allowed_keys=set(self.keys) if allowed is None else allowed,
        )

    def test_two_of_three_devices_consume_once(self):
        self.consume([self.approval(0, counter=4), self.approval(2, counter=9)])
        self.assertEqual(self.store.approvers(self.request_id), [self.keys[0], self.keys[2]])
        self.assertEqual(self.store.last_counter(self.keys[0]), 4)
        self.assertEqual(self.store.last_counter(self.keys[2]), 9)
        self.assertEqual(self.store.last_counter(self.keys[1]), 0)
        with self.assertRaisesRegex(ApprovalError, "already consumed"):
            self.consume([self.approval(0, counter=5), self.approval(1, counter=5)])

    def test_too_few_approvals_are_refused(self):
        with self.assertRaisesRegex(ApprovalError, "needs 2"):
            self.consume([self.approval(0)])
        self.consume([self.approval(0), self.approval(1)])

    def test_one_device_counts_once(self):
        with self.assertRaisesRegex(ApprovalError, "twice"):
            self.consume([self.approval(0, counter=1), self.approval(0, counter=2)])
        self.consume([self.approval(0, counter=3), self.approval(1)])

    def test_device_that_is_not_allowed_is_refused(self):
        with self.assertRaisesRegex(ApprovalError, "not allowed"):
            self.consume(
                [self.approval(0), self.approval(2)],
                allowed={self.keys[0], self.keys[1]},
            )
        self.consume([self.approval(0), self.approval(1)])

    def test_one_bad_signature_refuses_all_and_changes_nothing(self):
        forged = self.approval(1, signer=Ed25519PrivateKey.generate())
        with self.assertRaisesRegex(ApprovalError, "signature"):
            self.consume([self.approval(0, counter=7), forged])
        self.assertEqual(self.store.last_counter(self.keys[0]), 0)
        self.assertEqual(self.store.approvers(self.request_id), [])
        self.consume([self.approval(0, counter=7), self.approval(1)])

    def test_one_old_counter_refuses_all_and_changes_nothing(self):
        self.store.register("1" * 32, self.digest, self.target, now=100, expires_at=200)
        message = approval_message("1" * 32, self.digest, self.target, 200, 8)
        self.store.consume(
            "1" * 32, self.digest, self.target, now=150, expires_at=200,
            approvals=[Approval(self.keys[1], 8, self.devices[1].sign(message))],
            allowed_keys={self.keys[1]}, required=1,
        )
        with self.assertRaisesRegex(ApprovalError, "not newer"):
            self.consume([self.approval(0, counter=3), self.approval(1, counter=8)])
        self.assertEqual(self.store.last_counter(self.keys[0]), 0)
        self.consume([self.approval(0, counter=3), self.approval(1, counter=9)])

    def test_required_must_be_positive(self):
        for required in (0, -1, True, 1.5):
            with self.subTest(required=required):
                with self.assertRaisesRegex(ApprovalError, "Required"):
                    self.consume([self.approval(0)], required=required)


if __name__ == "__main__":
    unittest.main()
