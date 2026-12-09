"""Deployment gate: the target's own check of a quorum receipt."""

import json
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers  # noqa: F401  (makes signer_lab importable)
from helpers import raw_public_key, signed_line
from signer_lab.gate import GateError, check_and_record, load_state
from signer_lab.policy import PolicyError, parse_policy
from signer_lab.protocol import Operation, parse_response, sha256_file
from signer_lab.receipt import save_quorum_receipt
from signer_lab.store import Approval

EXPIRES = 1800000000
NOW = 1700000000


class GateFixture(unittest.TestCase):
    """Three devices, a policy that needs alice and bob for production."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.file = self.root / "firmware.bin"
        self.file.write_bytes(b"gate test firmware")
        self.state = self.root / "production-state.json"
        self.devices = {name: Ed25519PrivateKey.generate() for name in ("alice", "bob", "lab")}
        self.keys = {name: raw_public_key(key) for name, key in self.devices.items()}
        self.policy_document = {
            "version": 1,
            "devices": {name: key.hex() for name, key in self.keys.items()},
            "targets": {
                "production": {"approvers": ["alice", "bob"], "required": 2},
                "staging": {"approvers": ["alice", "bob", "lab"], "required": 1},
            },
        }
        self.policy = parse_policy(json.dumps(self.policy_document))
        self.count = 0

    def receipt(self, counters=None, request_id="a" * 32, target="production",
                expires=EXPIRES):
        """A quorum receipt signed by the given devices (name -> counter)."""
        counters = counters or {"alice": 1, "bob": 1}
        fields = (request_id, sha256_file(self.file), target, expires)
        approvals = []
        for name, counter in counters.items():
            response = parse_response(signed_line(self.devices[name], fields, counter))
            approvals.append(Approval(self.keys[name], counter, response.signature))
        self.count += 1
        path = self.root / f"quorum-{self.count}.json"
        save_quorum_receipt(path, Operation(*fields), approvals)
        return path



class GateTests(GateFixture):
    def check(self, receipt, target="production", now=NOW):
        return check_and_record(self.file, receipt, policy=self.policy, target=target,
                                state_path=self.state, now=now)

    def test_deploys_once_and_records_it(self):
        operation, names = self.check(self.receipt({"alice": 3, "bob": 8}))
        self.assertEqual(names, ["alice", "bob"])
        state = load_state(self.state, "production")
        self.assertEqual(len(state["deployed"]), 1)
        self.assertEqual(state["deployed"][0]["request_id"], operation.request_id)
        self.assertEqual(sorted(state["counters"].values()), [3, 8])
        with self.assertRaisesRegex(GateError, "already deployed"):
            self.check(self.receipt({"alice": 4, "bob": 9}))

    def test_old_receipt_is_refused_after_a_newer_one(self):
        old = self.receipt({"alice": 3, "bob": 3}, request_id="1" * 32)
        self.check(self.receipt({"alice": 5, "bob": 5}, request_id="2" * 32))
        # Even if the host database is rolled back and 'accept' runs again,
        # the target refuses the old receipt.
        with self.assertRaisesRegex(GateError, "not newer"):
            self.check(old)
        self.check(self.receipt({"alice": 6, "bob": 6}, request_id="3" * 32))

    def test_refused_receipt_changes_nothing(self):
        self.check(self.receipt({"alice": 5, "bob": 5}, request_id="1" * 32))
        before = self.state.read_bytes()
        with self.assertRaisesRegex(GateError, "not newer"):
            self.check(self.receipt({"alice": 9, "bob": 4}, request_id="2" * 32))
        self.assertEqual(self.state.read_bytes(), before)

    def test_policy_of_the_target_decides(self):
        with self.assertRaisesRegex(PolicyError, "needs 2"):
            self.check(self.receipt({"alice": 1, "lab": 1}))
        self.assertFalse(self.state.exists())
        # The deciding host accepted it with a weaker policy: the target's
        # own copy still needs alice and bob.
        with self.assertRaisesRegex(PolicyError, "needs 2"):
            self.check(self.receipt({"alice": 2}))

    def test_target_file_expiry_and_state_target_are_checked(self):
        with self.assertRaisesRegex(ValueError, "another target"):
            self.check(self.receipt({"lab": 1}, target="staging"))
        with self.assertRaisesRegex(GateError, "expired"):
            self.check(self.receipt(), now=EXPIRES)
        receipt = self.receipt()
        self.file.write_bytes(b"other firmware")
        with self.assertRaisesRegex(ValueError, "digest"):
            self.check(receipt)
        self.file.write_bytes(b"gate test firmware")
        self.check(receipt)
        with self.assertRaisesRegex(GateError, "for target 'production'"):
            load_state(self.state, "staging")

    def test_damaged_state_is_refused(self):
        for text in ("{", "[]", '{"version": 1}', '{"version": 1, "version": 1}'):
            with self.subTest(text=text):
                self.state.write_text(text)
                with self.assertRaises(GateError):
                    self.check(self.receipt())

    def test_concurrent_deployments_have_one_winner(self):
        receipt = self.receipt()
        results = []

        def attempt():
            try:
                self.check(receipt)
                results.append(True)
            except GateError:
                results.append(False)

        threads = [threading.Thread(target=attempt) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertEqual(sorted(results), [False, False, False, True])


if __name__ == "__main__":
    unittest.main()
