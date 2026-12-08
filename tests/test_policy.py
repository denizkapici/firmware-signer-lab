"""Approval policy (M-of-N): strict parsing and quorum checks."""

import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers  # noqa: F401  (makes signer_lab importable)
from helpers import raw_public_key
from signer_lab.keys import DEMO_PUBLIC_KEY, key_id
from signer_lab.policy import PolicyError, parse_policy


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.keys = {
            name: raw_public_key(Ed25519PrivateKey.generate())
            for name in ("alice", "bob", "lab")
        }
        self.document = {
            "version": 1,
            "devices": {name: key.hex() for name, key in self.keys.items()},
            "targets": {
                "staging": {"approvers": ["alice", "bob", "lab"], "required": 1},
                "production": {"approvers": ["alice", "bob"], "required": 2},
            },
        }

    def parse(self, document=None):
        return parse_policy(json.dumps(self.document if document is None else document))

    def broken(self, change):
        document = json.loads(json.dumps(self.document))
        change(document)
        return document

    def test_valid_policy(self):
        policy = self.parse()
        self.assertEqual(policy.devices, self.keys)
        self.assertEqual(policy.rule("production").approvers, ("alice", "bob"))
        self.assertEqual(policy.rule("production").required, 2)
        self.assertEqual(len(policy.sha256), 64)

    def test_quorum(self):
        policy = self.parse()
        alice, bob, lab = self.keys["alice"], self.keys["bob"], self.keys["lab"]
        self.assertEqual(policy.check_quorum("production", [bob, alice]), ["alice", "bob"])
        self.assertEqual(policy.check_quorum("staging", [lab]), ["lab"])
        for keys in ([alice], [alice, lab], [lab], []):
            with self.subTest(keys=keys):
                with self.assertRaisesRegex(PolicyError, "needs 2"):
                    policy.check_quorum("production", keys)

    def test_unknown_target_is_refused(self):
        with self.assertRaisesRegex(PolicyError, "not in the policy"):
            self.parse().check_quorum("qa", list(self.keys.values()))

    def test_device_by_key_id(self):
        policy = self.parse()
        self.assertEqual(
            policy.device_for_key_id(key_id(self.keys["bob"])), ("bob", self.keys["bob"])
        )
        with self.assertRaisesRegex(PolicyError, "not in the policy"):
            policy.device_for_key_id(key_id(raw_public_key(Ed25519PrivateKey.generate())))

    def test_invalid_policies_are_refused(self):
        cases = {
            "version": lambda d: d.update(version=2),
            "bool version": lambda d: d.update(version=True),
            "extra field": lambda d: d.update(comment="x"),
            "missing targets": lambda d: d.pop("targets"),
            "no devices": lambda d: d.update(devices={}),
            "no targets": lambda d: d.update(targets={}),
            "bad device name": lambda d: d["devices"].update({"Bad Name": "00" * 32}),
            "bad key": lambda d: d["devices"].update(alice="xyz"),
            "demo key": lambda d: d["devices"].update(alice=DEMO_PUBLIC_KEY.hex()),
            "same key twice": lambda d: d["devices"].update(lab=d["devices"]["alice"]),
            "bad target": lambda d: d["targets"].update({"../prod": d["targets"]["staging"]}),
            "unknown approver": lambda d: d["targets"]["staging"]["approvers"].append("eve"),
            "approver twice": lambda d: d["targets"]["production"].update(
                approvers=["alice", "alice"]),
            "empty approvers": lambda d: d["targets"]["staging"].update(approvers=[]),
            "required 0": lambda d: d["targets"]["production"].update(required=0),
            "required too high": lambda d: d["targets"]["production"].update(required=3),
            "required bool": lambda d: d["targets"]["staging"].update(required=True),
            "required text": lambda d: d["targets"]["staging"].update(required="1"),
            "extra rule field": lambda d: d["targets"]["staging"].update(note="x"),
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(PolicyError):
                self.parse(self.broken(change))

    def test_duplicate_fields_and_bad_json_are_refused(self):
        alice = self.keys["alice"].hex()
        text = (
            f'{{"version": 1, "devices": {{"alice": "{alice}", "alice": "{alice}"}}, '
            '"targets": {"staging": {"approvers": ["alice"], "required": 1}}}'
        )
        with self.assertRaisesRegex(PolicyError, "Duplicate"):
            parse_policy(text)
        for text in ("", "{", "[]", b"\xff"):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                parse_policy(text)


if __name__ == "__main__":
    unittest.main()
