import json
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers
from helpers import raw_public_key, signed_line
from signer_lab.policy import PolicyError, parse_policy
from signer_lab.protocol import Operation, parse_response, sha256_file
from signer_lab.receipt import (
    load_device_receipts,
    load_operation,
    load_receipt,
    save_operation,
    save_quorum_receipt,
    save_receipt,
    verify_quorum_receipt,
    verify_receipt,
)
from signer_lab.store import Approval


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.file = root / "firmware.bin"
        self.file.write_bytes(b"receipt test firmware")
        self.receipt = root / "approval.json"

        self.private = Ed25519PrivateKey.generate()
        self.public = raw_public_key(self.private)
        self.fields = ("a" * 32, sha256_file(self.file), "staging", 1800000000)
        self.response = parse_response(signed_line(self.private, self.fields))

    def rewrite(self, **changes):
        data = json.loads(self.receipt.read_text())
        data.update(changes)
        self.receipt.write_text(json.dumps(data))

    def test_receipt_round_trip(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        loaded = verify_receipt(self.file, self.receipt, trusted_key=self.public)
        self.assertEqual(loaded, self.response)
        self.assertEqual(loaded.operation, Operation(*self.fields))

    def test_receipt_contains_expected_fields(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        data = json.loads(self.receipt.read_text())
        self.assertEqual(data["protocol"], "SIGNER-LAB-V3")
        self.assertEqual(data["target"], "staging")
        self.assertEqual(data["expires_at"], 1800000000)
        self.assertEqual(data["counter"], 1)
        self.assertTrue(data["key_id"].startswith("ED25519-SHA256-"))

    def test_changed_file_is_rejected(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        self.file.write_bytes(b"tampered firmware")
        with self.assertRaisesRegex(ValueError, "digest"):
            verify_receipt(self.file, self.receipt, trusted_key=self.public)

    def test_wrong_target_is_rejected(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        with self.assertRaisesRegex(ValueError, "another target"):
            verify_receipt(self.file, self.receipt, trusted_key=self.public, target="production")

    def test_changed_receipt_fields_are_rejected(self):
        for changes in (
            {"request_id": "c" * 32},
            {"target": "production"},
            {"expires_at": 1800000001},
            {"expires_at": "1800000000"},
            {"expires_at": True},
            {"counter": 2},
            {"counter": 0},
            {"counter": "1"},
            {"counter": 2**32 - 1},
            {"protocol": "SIGNER-LAB-V2"},
            {"key_id": "RFC8032-TEST1-DEMO"},
            {"signature": "00" * 64},
            {"signature": "zz"},
            {"extra": 1},
        ):
            with self.subTest(changes=changes):
                if self.receipt.exists():
                    self.receipt.unlink()
                save_receipt(self.receipt, self.response, trusted_key=self.public)
                self.rewrite(**changes)
                with self.assertRaises(ValueError):
                    load_receipt(self.receipt, trusted_key=self.public)

    def test_duplicate_json_field_is_rejected(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        text = self.receipt.read_text().replace(
            '"target": "staging"', '"target": "staging", "target": "production"'
        )
        self.receipt.write_text(text)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            load_receipt(self.receipt, trusted_key=self.public)

    def test_other_trusted_key_is_rejected(self):
        save_receipt(self.receipt, self.response, trusted_key=self.public)
        other = raw_public_key(Ed25519PrivateKey.generate())
        with self.assertRaises(ValueError):
            load_receipt(self.receipt, trusted_key=other)

    def test_unsigned_response_cannot_be_saved(self):
        pending = parse_response("PENDING3 " + helpers.fields_text(self.fields))
        with self.assertRaises(ValueError):
            save_receipt(self.receipt, pending, trusted_key=self.public)
        self.assertFalse(self.receipt.exists())

    def test_existing_receipt_is_not_overwritten(self):
        self.receipt.write_text("keep")
        with self.assertRaises(FileExistsError):
            save_receipt(self.receipt, self.response, trusted_key=self.public)
        self.assertEqual(self.receipt.read_text(), "keep")


class QuorumReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.file = self.root / "firmware.bin"
        self.file.write_bytes(b"quorum test firmware")
        self.devices = {name: Ed25519PrivateKey.generate() for name in ("alice", "bob", "lab")}
        self.keys = {name: raw_public_key(key) for name, key in self.devices.items()}
        self.policy = parse_policy(json.dumps({
            "version": 1,
            "devices": {name: key.hex() for name, key in self.keys.items()},
            "targets": {"production": {"approvers": ["alice", "bob"], "required": 2}},
        }))
        self.fields = ("a" * 32, sha256_file(self.file), "production", 1800000000)
        self.operation = Operation(*self.fields)

    def device_receipt(self, name, counter=1, fields=None):
        path = self.root / f"{name}-{counter}.json"
        response = parse_response(
            signed_line(self.devices[name], fields or self.fields, counter)
        )
        save_receipt(path, response, trusted_key=self.keys[name])
        return path

    def approval(self, name, counter=1):
        response = parse_response(signed_line(self.devices[name], self.fields, counter))
        return Approval(self.keys[name], counter, response.signature)

    def test_operation_file_round_trip(self):
        path = self.root / "operation.json"
        save_operation(path, self.operation)
        self.assertEqual(load_operation(path), self.operation)
        with self.assertRaises(FileExistsError):
            save_operation(path, self.operation)

    def test_device_receipts_are_matched_to_policy_devices(self):
        operation, approvals = load_device_receipts(
            [self.device_receipt("alice", 3), self.device_receipt("bob", 7)],
            policy=self.policy,
        )
        self.assertEqual(operation, self.operation)
        self.assertEqual(approvals, [self.approval("alice", 3), self.approval("bob", 7)])

    def test_device_receipts_must_be_for_one_operation(self):
        other = ("b" * 32, *self.fields[1:])
        with self.assertRaisesRegex(ValueError, "another operation"):
            load_device_receipts(
                [self.device_receipt("alice"), self.device_receipt("bob", fields=other)],
                policy=self.policy,
            )

    def test_unknown_device_receipt_is_refused(self):
        stranger = Ed25519PrivateKey.generate()
        path = self.root / "stranger.json"
        save_receipt(path, parse_response(signed_line(stranger, self.fields)),
                     trusted_key=raw_public_key(stranger))
        with self.assertRaisesRegex(PolicyError, "not in the policy"):
            load_device_receipts([path], policy=self.policy)

    def test_quorum_receipt_round_trip(self):
        path = self.root / "quorum.json"
        approvals = [self.approval("alice", 3), self.approval("bob", 7)]
        save_quorum_receipt(path, self.operation, approvals)
        operation, loaded, names = verify_quorum_receipt(
            self.file, path, policy=self.policy, target="production",
        )
        self.assertEqual((operation, loaded, names), (self.operation, approvals, ["alice", "bob"]))

    def test_quorum_receipt_below_the_policy_is_refused(self):
        path = self.root / "quorum.json"
        save_quorum_receipt(path, self.operation, [self.approval("alice"), self.approval("lab")])
        with self.assertRaisesRegex(PolicyError, "needs 2"):
            verify_quorum_receipt(self.file, path, policy=self.policy)

    def test_quorum_receipt_with_one_device_twice_is_refused(self):
        path = self.root / "quorum.json"
        save_quorum_receipt(path, self.operation,
                            [self.approval("alice", 1), self.approval("alice", 2)])
        with self.assertRaisesRegex(PolicyError, "twice"):
            verify_quorum_receipt(self.file, path, policy=self.policy)

    def test_tampered_quorum_receipt_is_refused(self):
        path = self.root / "quorum.json"
        save_quorum_receipt(path, self.operation, [self.approval("alice"), self.approval("bob")])
        original = json.loads(path.read_text())
        changes = {
            "target": lambda d: d.update(target="staging"),
            "counter": lambda d: d["approvals"][1].update(counter=2),
            "signature": lambda d: d["approvals"][0].update(signature="00" * 64),
            "extra": lambda d: d.update(note="x"),
            "no approvals": lambda d: d.update(approvals=[]),
            "protocol": lambda d: d.update(protocol="SIGNER-LAB-V3"),
        }
        for name, change in changes.items():
            with self.subTest(name):
                data = json.loads(json.dumps(original))
                change(data)
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    verify_quorum_receipt(self.file, path, policy=self.policy)

    def test_quorum_receipt_checks_the_file(self):
        path = self.root / "quorum.json"
        save_quorum_receipt(path, self.operation, [self.approval("alice"), self.approval("bob")])
        self.file.write_bytes(b"other firmware")
        with self.assertRaisesRegex(ValueError, "digest"):
            verify_quorum_receipt(self.file, path, policy=self.policy)


if __name__ == "__main__":
    unittest.main()
