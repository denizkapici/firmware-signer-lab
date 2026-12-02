"""minisign-compatible release signatures (prehashed Ed25519, "ED").

The release key is one 32-byte seed, the same format as a firmware
signing key. Two Ed25519 keys are derived from it:

  * the firmware image key is the seed itself (the bootloader trusts it);
  * the minisign key uses SHA-512(b"signer-lab minisign v1" + seed)[:32],
    so release files and firmware images are never signed with the same
    key.

Formats (see https://jedisct1.github.io/minisign/):

  public key file
      untrusted comment: <text>
      base64("Ed" || key_id[8] || public_key[32])

  signature file (<file>.minisig)
      untrusted comment: <text>
      base64("ED" || key_id[8] || Ed25519(BLAKE2b-512(file)))
      trusted comment: <text>
      base64(Ed25519(signature[64] || trusted_comment))

The key ID is printed by minisign as the 8 bytes read as a little-endian
64-bit number in upper-case hex; key_id_text() returns the same text.
"""

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import firmware_image

SIGNATURE_ALGORITHM = b"ED"  # prehashed: Ed25519 over BLAKE2b-512(file)
LEGACY_ALGORITHM = b"Ed"  # also the public key algorithm tag
DERIVATION_LABEL = b"signer-lab minisign v1"
KEY_ID_LABEL = b"signer-lab minisign key id"
UNTRUSTED_PREFIX = "untrusted comment: "
TRUSTED_PREFIX = "trusted comment: "
MAX_COMMENT = 1024


@dataclass(frozen=True)
class PublicKey:
    key_id: bytes
    key: bytes

    def text(self):
        return key_id_text(self.key_id)


@dataclass(frozen=True)
class SecretKey:
    key_id: bytes
    private_key: Ed25519PrivateKey

    @property
    def public(self):
        return PublicKey(self.key_id, firmware_image.public_key_bytes(self.private_key))


def key_id_text(key_id):
    return key_id[::-1].hex().upper()


def derive_secret_key(release_seed_key):
    """minisign key derived from the release key (an Ed25519PrivateKey)."""
    seed = release_seed_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    derived = Ed25519PrivateKey.from_private_bytes(
        hashlib.sha512(DERIVATION_LABEL + seed).digest()[:32]
    )
    public = firmware_image.public_key_bytes(derived)
    key_id = hashlib.sha512(KEY_ID_LABEL + public).digest()[:8]
    return SecretKey(key_id, derived)


def format_public_key(public):
    payload = base64.b64encode(LEGACY_ALGORITHM + public.key_id + public.key).decode("ascii")
    return f"{UNTRUSTED_PREFIX}minisign public key {public.text()}\n{payload}\n"


def _decode_line(line, size, what):
    try:
        raw = base64.b64decode(line.strip(), validate=True)
    except ValueError as error:
        raise ValueError(f"{what}: invalid base64") from error
    if len(raw) != size:
        raise ValueError(f"{what}: unexpected length")
    return raw


def _comment(line, prefix, what):
    if not line.startswith(prefix):
        raise ValueError(f"{what}: expected a line starting with {prefix.strip()!r}")
    text = line[len(prefix):]
    if len(text) > MAX_COMMENT or "\n" in text or "\r" in text:
        raise ValueError(f"{what}: comment is too long or has a line break")
    return text


def parse_public_key(text):
    lines = text.splitlines()
    if len(lines) != 2:
        raise ValueError("minisign public key: expected two lines")
    _comment(lines[0], UNTRUSTED_PREFIX, "minisign public key")
    raw = _decode_line(lines[1], 42, "minisign public key")
    if raw[:2] != LEGACY_ALGORITHM:
        raise ValueError("minisign public key: unsupported algorithm")
    return PublicKey(raw[2:10], raw[10:])


def load_public_key(path):
    return parse_public_key(Path(path).read_text(encoding="ascii"))


def _prehash(data):
    return hashlib.blake2b(data, digest_size=64).digest()


def sign(data, secret, trusted_comment, untrusted_comment="signature from signer-lab release key"):
    """Return the text of a .minisig file for data."""
    for comment in (trusted_comment, untrusted_comment):
        if len(comment) > MAX_COMMENT or "\n" in comment or "\r" in comment:
            raise ValueError("Comments must be single lines of at most 1024 characters.")
    signature = secret.private_key.sign(_prehash(data))
    global_signature = secret.private_key.sign(signature + trusted_comment.encode("utf-8"))
    return (
        f"{UNTRUSTED_PREFIX}{untrusted_comment}\n"
        f"{base64.b64encode(SIGNATURE_ALGORITHM + secret.key_id + signature).decode('ascii')}\n"
        f"{TRUSTED_PREFIX}{trusted_comment}\n"
        f"{base64.b64encode(global_signature).decode('ascii')}\n"
    )


def verify(data, signature_text, public):
    """Check a .minisig signature; return the trusted comment.

    Like 'minisign -V', both the file signature and the global signature
    (which covers the trusted comment) must be valid. Only the prehashed
    algorithm is accepted.
    """
    lines = signature_text.splitlines()
    if len(lines) != 4:
        raise ValueError("Signature file: expected four lines")
    _comment(lines[0], UNTRUSTED_PREFIX, "Signature file")
    raw = _decode_line(lines[1], 74, "Signature file")
    trusted_comment = _comment(lines[2], TRUSTED_PREFIX, "Signature file")
    global_signature = _decode_line(lines[3], 64, "Signature file")

    if raw[:2] != SIGNATURE_ALGORITHM:
        raise ValueError("Signature file: only prehashed (ED) signatures are accepted")
    if raw[2:10] != public.key_id:
        raise ValueError(
            f"Signature was made with key {key_id_text(raw[2:10])}, "
            f"not the trusted key {public.text()}"
        )
    signature = raw[10:]
    verifier = Ed25519PublicKey.from_public_bytes(public.key)
    try:
        verifier.verify(signature, _prehash(data))
    except InvalidSignature as error:
        raise ValueError("Signature verification failed") from error
    try:
        verifier.verify(global_signature, signature + trusted_comment.encode("utf-8"))
    except InvalidSignature as error:
        raise ValueError("Trusted comment signature verification failed") from error
    return trusted_comment
