"""End-to-end CLI tests that do not need a device."""

import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers
from helpers import raw_public_key, signed_line
from signer_lab.keys import DEMO_PUBLIC_KEY
from signer_lab.protocol import parse_response, sha256_file
from signer_lab.receipt import save_receipt
from signer_lab.store import ApprovalStore

CLI = [sys.executable, "-m", "signer_lab"]


class CliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.file = self.root / "firmware.bin"
        self.file.write_bytes(b"cli test firmware")
        self.receipt = self.root / "approval.json"
        self.database = self.root / "approvals.sqlite3"
        self.key_file = self.root / "public-key.hex"

        self.private = Ed25519PrivateKey.generate()
        self.public = raw_public_key(self.private)
        self.key_file.write_text(self.public.hex() + "\n")

        self.fields = ("a" * 32, sha256_file(self.file), "staging", 4000000000)
        self.response = parse_response(signed_line(self.private, self.fields))
        save_receipt(self.receipt, self.response, trusted_key=self.public)

    def enroll_with_device_answer(self, answer, key_out):
        """Run 'enroll' against a fake device on a PTY."""
        master, slave = pty.openpty()
        received = bytearray()

        def device():
            deadline = time.monotonic() + 10
            while b"\n" not in received and time.monotonic() < deadline:
                if select.select([master], [], [], 0.1)[0]:
                    received.extend(os.read(master, 1024))
            os.write(master, b"INFO KEY_LOADED\r\n" + answer.encode("ascii"))

        worker = threading.Thread(target=device, daemon=True)
        worker.start()
        try:
            result = self.run_cli("enroll", "--port", os.ttyname(slave),
                                  "--key-out", key_out, "--timeout", "5")
        finally:
            worker.join(timeout=5)
            os.close(slave)
            os.close(master)
        self.assertEqual(bytes(received), b"PUBKEY\r\n")
        return result

    def test_enroll_saves_device_key(self):
        key_out = self.root / "device.hex"
        result = self.enroll_with_device_answer(f"PUBKEY {self.public.hex()}\r\n", key_out)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(key_out.read_text().strip(), self.public.hex())
        self.assertIn("ENROLLED ED25519-SHA256-", result.stdout)

    def test_enroll_refuses_demo_key(self):
        key_out = self.root / "device.hex"
        result = self.enroll_with_device_answer(
            f"PUBKEY {DEMO_PUBLIC_KEY.hex()}\r\n", key_out
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(key_out.exists())

    def test_enroll_reports_device_without_key(self):
        key_out = self.root / "device.hex"
        result = self.enroll_with_device_answer("ERR NO_KEY\r\n", key_out)
        self.assertEqual(result.returncode, 1)
        self.assertIn("ERR NO_KEY", result.stderr)
        self.assertFalse(key_out.exists())

    def test_enroll_does_not_overwrite_existing_key(self):
        self.assertEqual(
            self.run_cli("enroll", "--port", "/nonexistent", "--key-out", self.key_file)
            .returncode, 1,
        )
        self.assertEqual(self.key_file.read_text().strip(), self.public.hex())

    def run_cli(self, *arguments):
        env = {"PYTHONPATH": str(helpers.ROOT / "host")}
        return subprocess.run(
            [*CLI, *map(str, arguments)],
            capture_output=True, text=True, timeout=20, env=env,
        )

    def register(self):
        ApprovalStore(self.database).register(
            self.fields[0], self.fields[1], self.fields[2],
            expires_at=self.fields[3],
        )

    def test_request_prints_canonical_line(self):
        result = self.run_cli(
            "request", self.file, "--target", "staging", "--request-id", "c" * 32
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        parts = result.stdout.strip().split(" ")
        self.assertEqual(parts[:4], ["REQUEST3", "c" * 32, self.fields[1], "staging"])

    def test_verify_with_selected_key(self):
        result = self.run_cli(
            "verify", self.file, "--receipt", self.receipt, "--public-key-file", self.key_file
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VALID", result.stdout)

    def test_verify_rejects_wrong_key(self):
        other = self.root / "other.hex"
        other.write_text(raw_public_key(Ed25519PrivateKey.generate()).hex())
        result = self.run_cli(
            "verify", self.file, "--receipt", self.receipt, "--public-key-file", other
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Error:", result.stderr)

    def test_demo_key_file_is_refused(self):
        demo = self.root / "demo.hex"
        demo.write_text(DEMO_PUBLIC_KEY.hex())
        result = self.run_cli("verify", self.file, "--receipt", self.receipt,
                              "--public-key-file", demo)
        self.assertEqual(result.returncode, 1)
        self.assertIn("RFC 8032", result.stderr)

    def test_trusted_key_is_required(self):
        result = self.run_cli("verify", self.file, "--receipt", self.receipt)
        self.assertEqual(result.returncode, 2)
        self.assertIn("required", result.stderr)

    def test_demo_key_option_was_removed(self):
        result = self.run_cli("verify", self.file, "--receipt", self.receipt,
                              "--allow-demo-key")
        self.assertEqual(result.returncode, 2)

    def test_accept_consumes_exactly_once(self):
        self.register()
        arguments = (
            "accept", self.file, "--receipt", self.receipt, "--database", self.database,
            "--target", "staging", "--public-key-file", self.key_file,
        )
        first = self.run_cli(*arguments)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("ACCEPTED3", first.stdout)

        second = self.run_cli(*arguments)
        self.assertEqual(second.returncode, 1)
        self.assertIn("already consumed", second.stderr)

    def test_accept_requires_registration(self):
        result = self.run_cli(
            "accept", self.file, "--receipt", self.receipt, "--database", self.database,
            "--target", "staging", "--public-key-file", self.key_file,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Unknown approval", result.stderr)

    def test_accept_rejects_other_target(self):
        self.register()
        result = self.run_cli(
            "accept", self.file, "--receipt", self.receipt, "--database", self.database,
            "--target", "production", "--public-key-file", self.key_file,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("another target", result.stderr)

    def test_accept_rejects_changed_file(self):
        self.register()
        self.file.write_bytes(b"tampered")
        result = self.run_cli(
            "accept", self.file, "--receipt", self.receipt, "--database", self.database,
            "--target", "staging", "--public-key-file", self.key_file,
        )
        self.assertEqual(result.returncode, 1)
        data = json.loads(self.receipt.read_text())
        self.assertEqual(data["target"], "staging")


    def test_firmware_keygen_sign_and_verify(self):
        import struct

        key = self.root / "firmware.key"
        public = self.root / "firmware.pub"
        app = self.root / "app.bin"
        slot = self.root / "slot.bin"
        app.write_bytes(struct.pack("<II", 0x20020000, 0x08020241) + bytes(64))

        self.assertEqual(self.run_cli("firmware", "keygen", "--out", key).returncode, 0)
        self.assertEqual(
            self.run_cli("firmware", "public-key", "--key", key, "--out", public).returncode, 0
        )
        result = self.run_cli("firmware", "sign", app, "--key", key, "--version", "4",
                              "--out", slot)
        self.assertEqual(result.returncode, 0, result.stderr)

        result = self.run_cli("firmware", "verify", slot, "--public-key-file", public)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VALID firmware slot=A version=4", result.stdout)

        result = self.run_cli("firmware", "verify", slot, "--public-key-file", self.key_file)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Invalid firmware signature", result.stderr)

    def test_firmware_sign_checks_the_target_slot(self):
        import struct

        key = self.root / "firmware.key"
        app = self.root / "app.bin"
        # Linked for slot A: its entry point lies outside slot B.
        app.write_bytes(struct.pack("<II", 0x20020000, 0x08020241) + bytes(64))
        self.run_cli("firmware", "keygen", "--out", key)
        result = self.run_cli("firmware", "sign", app, "--key", key, "--version", "1",
                              "--slot", "b", "--out", self.root / "slot.bin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("vector table", result.stderr)

    def test_firmware_sign_refuses_unbootable_image(self):
        key = self.root / "firmware.key"
        app = self.root / "app.bin"
        app.write_bytes(bytes(64))  # stack pointer 0, entry 0
        self.run_cli("firmware", "keygen", "--out", key)
        result = self.run_cli("firmware", "sign", app, "--key", key, "--version", "1",
                              "--out", self.root / "slot.bin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("vector table", result.stderr)
        self.assertFalse((self.root / "slot.bin").exists())

    def test_firmware_keygen_does_not_overwrite(self):
        key = self.root / "firmware.key"
        key.write_text("keep")
        result = self.run_cli("firmware", "keygen", "--out", key)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(key.read_text(), "keep")

class MofNCliTests(unittest.TestCase):
    """M-of-N with the CLI: request, one receipt per device, accept with a policy."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.file = self.root / "firmware.bin"
        self.file.write_bytes(b"m-of-n test firmware")
        self.database = self.root / "approvals.sqlite3"
        self.operation = self.root / "operation.json"
        self.devices = {name: Ed25519PrivateKey.generate() for name in ("alice", "bob", "lab")}
        self.keys = {name: raw_public_key(key) for name, key in self.devices.items()}
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({
            "version": 1,
            "devices": {name: key.hex() for name, key in self.keys.items()},
            "targets": {
                "staging": {"approvers": ["alice", "bob", "lab"], "required": 1},
                "production": {"approvers": ["alice", "bob"], "required": 2},
            },
        }))

    def run_cli(self, *arguments):
        env = {"PYTHONPATH": str(helpers.ROOT / "host")}
        return subprocess.run(
            [*CLI, *map(str, arguments)],
            capture_output=True, text=True, timeout=20, env=env,
        )

    def request(self, target="production"):
        result = self.run_cli(
            "request", self.file, "--target", target, "--request-id", "c" * 32,
            "--database", self.database, "--out", self.operation,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(self.operation.read_text())
        return (document["request_id"], document["digest"], document["target"],
                document["expires_at"])

    def receipt(self, name, fields, counter=1):
        path = self.root / f"{name}.json"
        response = parse_response(signed_line(self.devices[name], fields, counter))
        save_receipt(path, response, trusted_key=self.keys[name])
        return path

    def test_policy_check_lists_devices_and_targets(self):
        result = self.run_cli("policy", "check", self.policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("DEVICE bob ED25519-SHA256-", result.stdout)
        self.assertIn("TARGET production 2 of alice, bob", result.stdout)
        self.policy.write_text('{"version": 1}')
        self.assertEqual(self.run_cli("policy", "check", self.policy).returncode, 1)

    def test_request_registers_and_writes_the_operation(self):
        fields = self.request()
        self.assertEqual(fields[:3], ("c" * 32, sha256_file(self.file), "production"))
        again = self.run_cli(
            "request", self.file, "--target", "production", "--request-id", "c" * 32,
            "--database", self.database,
        )
        self.assertEqual(again.returncode, 1)
        self.assertIn("already registered", again.stderr)

    def accept(self, *receipts, target="production", receipt_out=None):
        arguments = ["accept", self.file, "--database", self.database, "--target", target,
                     "--policy", self.policy]
        for receipt in receipts:
            arguments += ["--receipt", receipt]
        if receipt_out is not None:
            arguments += ["--receipt-out", receipt_out]
        return self.run_cli(*arguments)

    def test_two_devices_meet_the_policy_once(self):
        fields = self.request()
        alice, bob = self.receipt("alice", fields, 4), self.receipt("bob", fields, 9)
        quorum = self.root / "quorum.json"
        result = self.accept(alice, bob, receipt_out=quorum)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("counter=4,9", result.stdout)
        self.assertIn("Approved by alice, bob", result.stdout)
        self.assertEqual(self.accept(alice, bob).returncode, 1)

        verify = self.run_cli("verify", self.file, "--receipt", quorum,
                              "--policy", self.policy, "--target", "production")
        self.assertEqual(verify.returncode, 0, verify.stderr)
        self.assertIn("approved by alice, bob", verify.stdout)

    def test_too_few_or_wrong_devices_leave_the_operation_pending(self):
        fields = self.request()
        alice, bob = self.receipt("alice", fields), self.receipt("bob", fields)
        lab = self.receipt("lab", fields)
        for receipts in ((alice,), (alice, lab), (alice, alice)):
            with self.subTest(receipts=[path.stem for path in receipts]):
                result = self.accept(*receipts)
                self.assertEqual(result.returncode, 1)
                self.assertIn("needs 2", result.stderr)
        self.assertEqual(self.accept(alice, bob).returncode, 0)

    def test_one_device_receipt_does_not_verify_for_production(self):
        fields = self.request()
        alice = self.receipt("alice", fields)
        result = self.run_cli("verify", self.file, "--receipt", alice, "--policy", self.policy)
        self.assertEqual(result.returncode, 1)
        self.assertIn("needs 2", result.stderr)

    def test_staging_needs_one_device(self):
        fields = self.request(target="staging")
        result = self.accept(self.receipt("lab", fields), target="staging")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Approved by lab", result.stdout)

    def test_unknown_target_cannot_be_accepted(self):
        fields = self.request(target="qa")
        result = self.accept(self.receipt("alice", fields), self.receipt("bob", fields),
                             target="qa")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not in the policy", result.stderr)

    def test_approve_operation_saves_a_receipt_without_consuming(self):
        fields = self.request()
        key_file = self.root / "alice.hex"
        key_file.write_text(self.keys["alice"].hex() + "\n")
        master, slave = pty.openpty()
        received = bytearray()

        def device():
            deadline = time.monotonic() + 10
            while b"\n" not in received and time.monotonic() < deadline:
                if select.select([master], [], [], 0.1)[0]:
                    received.extend(os.read(master, 1024))
            asked = received.decode("ascii").strip().split(" ")[1:]
            asked[3] = int(asked[3])
            answer = f"PENDING3 {helpers.fields_text(asked)}\r\n"
            answer += signed_line(self.devices["alice"], asked, 12) + "\r\n"
            os.write(master, answer.encode("ascii"))

        worker = threading.Thread(target=device, daemon=True)
        worker.start()
        receipt = self.root / "alice-receipt.json"
        try:
            result = self.run_cli(
                "approve", "--operation", self.operation, "--port", os.ttyname(slave),
                "--public-key-file", key_file, "--receipt-out", receipt, "--timeout", "5",
            )
        finally:
            worker.join(timeout=5)
            os.close(slave)
            os.close(master)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(received.decode().strip(), "REQUEST3 " + helpers.fields_text(fields))
        self.assertIn("CODE ", result.stdout)
        self.assertIn("not consumed", result.stdout)
        # Not consumed: the operation still needs bob too.
        self.assertEqual(self.accept(receipt).returncode, 1)
        result = self.accept(receipt, self.receipt("bob", fields))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("counter=12,1", result.stdout)


if __name__ == "__main__":
    unittest.main()
