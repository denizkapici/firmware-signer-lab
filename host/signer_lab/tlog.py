"""Transparency log: every accepted approval, in an append-only Merkle tree.

The deciding host appends each quorum receipt it accepts. The log signs a
checkpoint (tree size and root hash) with its own key. A deployment target
refuses a receipt that is not in the log, and checks that the log only
ever grew since it last looked (no entry removed or changed). Anyone with
a copy of the log can list every approval that was ever used, and see
device counters that were signed but never logged (threat T7b).

Hashing follows RFC 9162 (Certificate Transparency 2.0), section 2.1:

    leaf hash = SHA-256(0x00 || entry)
    node hash = SHA-256(0x01 || left || right)

so a leaf can never be passed off as an inner node, and the inclusion and
consistency proofs below are the ones RFC 9162 specifies.

On disk a log is a directory:

    entries.jsonl    one canonical JSON quorum receipt per line
    checkpoint.json  {"size", "root", "timestamp", "signature"}
    log.key          the log's signing key (64 hex; keep it private)
    log.pub          its public key (64 hex), for the verifiers
"""

import fcntl
import hashlib
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import firmware_image
from .keys import parse_public_key

LOG_PROTOCOL = "SIGNER-LAB-LOG-V1"


class LogError(ValueError):
    pass


# --- RFC 9162 Merkle tree -------------------------------------------------

def leaf_hash(entry):
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    """The largest power of two smaller than n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves):
    """Root of a list of leaf hashes (RFC 9162 MTH)."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_proof(index, leaves):
    """The audit path of leaves[index] in the tree of all `leaves`."""
    if not 0 <= index < len(leaves):
        raise LogError("Leaf index out of range.")
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return inclusion_proof(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return inclusion_proof(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


def verify_inclusion(index, size, leaf, proof, root):
    """RFC 9162, 2.1.3.2."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def _subproof(m, leaves, complete):
    n = len(leaves)
    if m == n:
        return [] if complete else [merkle_root(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [merkle_root(leaves[:k])]


def consistency_proof(old_size, leaves):
    """Proof that the tree of the first `old_size` leaves is a prefix of
    the tree of all `leaves`."""
    if not 0 < old_size <= len(leaves):
        raise LogError("Old tree size out of range.")
    if old_size == len(leaves):
        return []
    return _subproof(old_size, leaves, True)


def verify_consistency(old_size, new_size, old_root, new_root, proof):
    """RFC 9162, 2.1.4.2 (old_size > 0)."""
    if not 0 < old_size <= new_size:
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    if not proof:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:     # an exact power of two
        path.insert(0, old_root)
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0


# --- checkpoints -----------------------------------------------------------

def checkpoint_message(size, root, timestamp):
    return f"{LOG_PROTOCOL} {size} {root.hex()} {timestamp}".encode("ascii")


def verify_checkpoint(checkpoint, log_public_key):
    """Returns (size, root) of a checkpoint whose signature verifies."""
    fields = {"size", "root", "timestamp", "signature"}
    if not isinstance(checkpoint, dict) or set(checkpoint) != fields:
        raise LogError("Checkpoint fields are invalid.")
    size, timestamp = checkpoint["size"], checkpoint["timestamp"]
    for value in (size, timestamp):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise LogError("Checkpoint size and timestamp must be integers.")
    try:
        root = bytes.fromhex(checkpoint["root"])
        signature = bytes.fromhex(checkpoint["signature"])
        Ed25519PublicKey.from_public_bytes(log_public_key).verify(
            signature, checkpoint_message(size, root, timestamp)
        )
    except (TypeError, ValueError, InvalidSignature) as error:
        raise LogError("Checkpoint signature does not verify with the log key.") from error
    if len(root) != 32:
        raise LogError("Checkpoint root must be 32 bytes.")
    return size, root


# --- the log directory -----------------------------------------------------

def canonical(receipt):
    """The bytes of a receipt as logged: sorted keys, no spaces."""
    return json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii")


def load_log_public_key(path):
    return parse_public_key(Path(path).read_text(encoding="ascii"))


class TransparencyLog:
    def __init__(self, path):
        self.path = Path(path)
        self.entries_path = self.path / "entries.jsonl"
        self.checkpoint_path = self.path / "checkpoint.json"
        self.key_path = self.path / "log.key"
        self.public_path = self.path / "log.pub"

    @classmethod
    def create(cls, path):
        log = cls(path)
        log.path.mkdir(parents=True, exist_ok=False)
        public_key = firmware_image.generate_key(log.key_path)
        log.public_path.write_text(public_key.hex() + "\n", encoding="ascii")
        log.entries_path.touch()
        log._sign_checkpoint([])
        return log

    @contextmanager
    def _locked(self):
        with (self.path / "log.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def entries(self):
        """The logged entries, as bytes, in order."""
        if not self.entries_path.exists():
            raise LogError(f"No log at {self.path}.")
        lines = self.entries_path.read_bytes().split(b"\n")
        if lines[-1] != b"":
            raise LogError("The log's last entry is incomplete.")
        return lines[:-1]

    def leaves(self):
        return [leaf_hash(entry) for entry in self.entries()]

    def checkpoint(self):
        try:
            return json.loads(self.checkpoint_path.read_text(encoding="ascii"))
        except (OSError, ValueError) as error:
            raise LogError(f"Cannot read the checkpoint of {self.path}.") from error

    def _sign_checkpoint(self, leaves, now=None):
        private_key = firmware_image.load_private_key(self.key_path)
        timestamp = int(time.time() if now is None else now)
        root = merkle_root(leaves)
        checkpoint = {
            "size": len(leaves),
            "root": root.hex(),
            "timestamp": timestamp,
            "signature": private_key.sign(
                checkpoint_message(len(leaves), root, timestamp)
            ).hex(),
        }
        temporary = self.checkpoint_path.with_name("checkpoint.json.tmp")
        with temporary.open("w", encoding="ascii") as stream:
            json.dump(checkpoint, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.checkpoint_path)

    def append(self, receipt, now=None):
        """Append a quorum receipt (a dict) once; returns its index."""
        entry = canonical(receipt)
        with self._locked():
            entries = self.entries()
            for existing in entries:
                if json.loads(existing).get("request_id") == receipt.get("request_id"):
                    raise LogError("This operation is already in the log.")
            with self.entries_path.open("ab") as stream:
                stream.write(entry + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            leaves = [leaf_hash(existing) for existing in entries] + [leaf_hash(entry)]
            self._sign_checkpoint(leaves, now)
        return len(leaves) - 1

    def verify(self, log_public_key):
        """Check the checkpoint signature and that the entries on disk are
        exactly the signed tree. Returns (size, root, entries)."""
        size, root = verify_checkpoint(self.checkpoint(), log_public_key)
        entries = self.entries()
        if len(entries) != size or merkle_root([leaf_hash(e) for e in entries]) != root:
            raise LogError("The log's entries do not match its signed checkpoint.")
        return size, root, entries


def find_entry(entries, receipt):
    """Index of `receipt` (a dict) in the entries, or raise."""
    wanted = canonical(receipt)
    for index, entry in enumerate(entries):
        if entry == wanted:
            return index
    raise LogError("The receipt is not in the transparency log.")
