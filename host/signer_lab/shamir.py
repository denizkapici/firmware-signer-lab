"""Key backup shares (v0.16): Shamir's secret sharing of the device seed
over GF(2^8), in the format the secure element shows and reads
(firmware/se/shamir.h, docs/key-backup.md).

A share is 74 hex digits (37 bytes): x and the threshold, 32 bytes of y,
a 2-byte tag (the start of the device's public key) and a 2-byte check.
Spaces in a share are ignored, so it can be typed as shown."""

import hashlib
import secrets

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SECRET_BYTES = 32
SHARE_BYTES = 37
SHARE_DIGITS = 2 * SHARE_BYTES
MAX_SHARES = 5
MIN_THRESHOLD = 2
DOMAIN = b"SIGNER-LAB-SHARE-V1"


def _multiply(a, b):
    product = 0
    for _ in range(8):
        if b & 1:
            product ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return product


def _inverse(a):
    if a == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^8).")
    result, power, exponent = 1, a, 254
    while exponent:
        if exponent & 1:
            result = _multiply(result, power)
        power = _multiply(power, power)
        exponent >>= 1
    return result


def public_key(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )


def _check(body):
    return hashlib.blake2b(DOMAIN + body, digest_size=32).digest()[:2]


class Share:
    def __init__(self, x, threshold, y, tag):
        if not 1 <= x <= MAX_SHARES or not MIN_THRESHOLD <= threshold <= MAX_SHARES:
            raise ValueError("Share number or threshold out of range.")
        if len(y) != SECRET_BYTES or len(tag) != 2:
            raise ValueError("Malformed share.")
        self.x, self.threshold, self.y, self.tag = x, threshold, bytes(y), bytes(tag)

    def encode(self):
        body = bytes([(self.x << 4) | self.threshold]) + self.y + self.tag
        return (body + _check(body)).hex().upper()

    def grouped(self):
        """As the secure element shows it: groups of four digits."""
        text = self.encode()
        return " ".join(text[i:i + 4] for i in range(0, len(text), 4))

    @classmethod
    def decode(cls, text):
        digits = "".join(text.split())
        if len(digits) != SHARE_DIGITS:
            raise ValueError(f"A share has {SHARE_DIGITS} hex digits, not {len(digits)}.")
        try:
            data = bytes.fromhex(digits)
        except ValueError as error:
            raise ValueError("A share has only hex digits (0-9, A-F).") from error
        if _check(data[:35]) != data[35:]:
            raise ValueError("Share check failed: a digit is wrong.")
        return cls(data[0] >> 4, data[0] & 15, data[1:33], data[33:35])


def split(seed, threshold, count, random_bytes=secrets.token_bytes):
    """`count` shares of which any `threshold` give `seed` back."""
    if len(seed) != SECRET_BYTES:
        raise ValueError("The seed is 32 bytes.")
    if not MIN_THRESHOLD <= threshold <= count <= MAX_SHARES:
        raise ValueError(f"Need {MIN_THRESHOLD} <= threshold <= count <= {MAX_SHARES}.")
    tag = public_key(seed)[:2]
    rows = [random_bytes(SECRET_BYTES) for _ in range(threshold - 1)]
    shares = []
    for x in range(1, count + 1):
        y = bytearray()
        for i in range(SECRET_BYTES):
            value = 0
            for row in reversed(rows):
                value = _multiply(value ^ row[i], x)
            y.append(value ^ seed[i])
        shares.append(Share(x, threshold, y, tag))
    return shares


def combine(shares):
    """The seed from exactly `threshold` shares of one backup. Checks the
    tag against the public key of the result."""
    if not shares:
        raise ValueError("No shares.")
    threshold, tag = shares[0].threshold, shares[0].tag
    if any(s.threshold != threshold or s.tag != tag for s in shares):
        raise ValueError("The shares are from different backups.")
    if len({s.x for s in shares}) != len(shares):
        raise ValueError("The same share was given twice.")
    if len(shares) != threshold:
        raise ValueError(f"This backup needs exactly {threshold} shares, not {len(shares)}.")
    seed = bytearray(SECRET_BYTES)
    for i, share in enumerate(shares):
        numerator, denominator = 1, 1
        for j, other in enumerate(shares):
            if j != i:
                numerator = _multiply(numerator, other.x)
                denominator = _multiply(denominator, other.x ^ share.x)
        weight = _multiply(numerator, _inverse(denominator))
        for byte in range(SECRET_BYTES):
            seed[byte] ^= _multiply(weight, share.y[byte])
    seed = bytes(seed)
    if public_key(seed)[:2] != tag:
        raise ValueError("The shares do not give the backed-up key.")
    return seed
