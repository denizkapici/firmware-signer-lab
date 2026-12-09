"""Deployment gate: the target's own check of a quorum receipt."""

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers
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


class DeployScriptTests(GateFixture):
    """scripts/deploy-gated.sh and 'signer-lab gate', as separate processes."""

    def deploy(self, receipt, *extra):
        self.policy_path = self.root / "policy.json"
        self.policy_path.write_text(json.dumps(self.policy_document))
        return subprocess.run(
            ["bash", str(helpers.ROOT / "scripts/deploy-gated.sh"), "--target", "production",
             "--policy", str(self.policy_path), "--state", str(self.state),
             "--receipt", str(receipt), *extra, str(self.file), str(self.root / "deployed")],
            capture_output=True, text=True, timeout=30,
            env={"PATH": "/usr/bin:/bin", "SIGNER_HOST_PYTHON": sys.executable},
        )

    def test_script_installs_once(self):
        receipt = self.receipt()
        first = self.deploy(receipt)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("DEPLOY-OK", first.stdout)
        installed = self.root / "deployed" / "firmware.bin"
        self.assertEqual(installed.read_bytes(), b"gate test firmware")

        installed.unlink()
        second = self.deploy(receipt)
        self.assertEqual(second.returncode, 1)
        self.assertIn("already deployed", second.stderr)
        self.assertFalse(installed.exists())
        self.assertEqual(list((self.root / "deployed").iterdir()), [])

    def test_script_refuses_a_receipt_below_the_policy(self):
        result = self.deploy(self.receipt({"alice": 1}))
        self.assertEqual(result.returncode, 1)
        self.assertIn("needs 2", result.stderr)
        self.assertEqual(list((self.root / "deployed").iterdir()), [])

    def test_script_usage(self):
        result = subprocess.run(
            ["bash", str(helpers.ROOT / "scripts/deploy-gated.sh"), "--target", "x"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("deploy-gated.sh --target", result.stderr)

    def test_gate_status(self):
        self.assertEqual(self.deploy(self.receipt({"alice": 4, "bob": 7})).returncode, 0)
        result = subprocess.run(
            [sys.executable, "-m", "signer_lab", "gate", "status", "--state", str(self.state),
             "--target", "production"],
            capture_output=True, text=True, timeout=20,
            env={"PYTHONPATH": str(helpers.ROOT / "host")},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("TARGET production: 1 deployments", result.stdout)
        self.assertIn("by alice, bob", result.stdout)
        self.assertEqual(result.stdout.count("COUNTER ED25519-SHA256-"), 2)


if __name__ == "__main__":
    unittest.main()
