"""Transparency log: RFC 9162 Merkle proofs, the log directory, the gate."""

import json
import unittest
from pathlib import Path

import helpers  # noqa: F401  (makes signer_lab importable)
from signer_lab.tlog import (
    LogError,
    TransparencyLog,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    load_log_public_key,
    merkle_root,
    verify_consistency,
    verify_inclusion,
)
from test_gate import GateFixture

# The leaves of the Certificate Transparency test data (RFC 6962 reference
# implementation) and the roots of their first 1..8 entries.
CT_LEAVES = [bytes.fromhex(h) for h in (
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657",
    "606162636465666768696a6b6c6d6e6f",
)]
CT_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


class MerkleTests(unittest.TestCase):
    def test_roots_match_the_ct_test_data(self):
        leaves = [leaf_hash(entry) for entry in CT_LEAVES]
        for size, root in enumerate(CT_ROOTS, 1):
            with self.subTest(size=size):
                self.assertEqual(merkle_root(leaves[:size]).hex(), root)

    def test_every_inclusion_proof_verifies_and_forgeries_fail(self):
        for size in range(1, 34):
            leaves = [leaf_hash(bytes([i])) for i in range(size)]
            root = merkle_root(leaves)
            for index in range(size):
                proof = inclusion_proof(index, leaves)
                self.assertTrue(verify_inclusion(index, size, leaves[index], proof, root))
                self.assertFalse(verify_inclusion(index, size, leaf_hash(b"x"), proof, root))
                if size > 1:
                    other = (index + 1) % size
                    self.assertFalse(verify_inclusion(other, size, leaves[index], proof, root))

    def test_every_consistency_proof_verifies_and_forgeries_fail(self):
        for size in range(1, 34):
            leaves = [leaf_hash(bytes([i])) for i in range(size)]
            root = merkle_root(leaves)
            for old in range(1, size + 1):
                old_root = merkle_root(leaves[:old])
                proof = consistency_proof(old, leaves)
                self.assertTrue(verify_consistency(old, size, old_root, root, proof))
                if old < size:
                    self.assertFalse(
                        verify_consistency(old, size, leaf_hash(b"z"), root, proof))
                    changed = [leaf_hash(b"changed")] + leaves[1:]
                    self.assertFalse(verify_consistency(
                        old, size, old_root, merkle_root(changed),
                        consistency_proof(old, changed)))
        self.assertFalse(verify_consistency(3, 2, b"", b"", []))


class LogDirectoryTests(GateFixture):
    def setUp(self):
        super().setUp()
        self.log = TransparencyLog.create(self.root / "log")
        self.key = load_log_public_key(self.root / "log" / "log.pub")

    def receipt_dict(self, path):
        return json.loads(Path(path).read_text())

    def test_append_verify_and_refuse_a_second_copy(self):
        self.assertEqual(self.log.verify(self.key)[0], 0)
        first = self.receipt_dict(self.receipt(request_id="1" * 32))
        second = self.receipt_dict(self.receipt(request_id="2" * 32))
        self.assertEqual(self.log.append(first), 0)
        self.assertEqual(self.log.append(second), 1)
        size, root, entries = self.log.verify(self.key)
        self.assertEqual((size, len(entries)), (2, 2))
        with self.assertRaisesRegex(LogError, "already in the log"):
            self.log.append(first)

    def test_changed_entries_or_another_key_are_detected(self):
        self.log.append(self.receipt_dict(self.receipt()))
        with self.assertRaisesRegex(LogError, "signature"):
            self.log.verify(self.keys["alice"])
        text = self.log.entries_path.read_text()
        self.log.entries_path.write_text(text.replace('"production"', '"staging"'))
        with self.assertRaisesRegex(LogError, "do not match"):
            self.log.verify(self.key)
        self.log.entries_path.write_text(text.rstrip("\n"))
        with self.assertRaisesRegex(LogError, "incomplete"):
            self.log.verify(self.key)

    def test_log_cannot_be_created_twice(self):
        with self.assertRaises(FileExistsError):
            TransparencyLog.create(self.root / "log")


if __name__ == "__main__":
    unittest.main()
