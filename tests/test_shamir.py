"""Key backup shares (v0.16): the host's Shamir implementation, the
secure element's (firmware/se/shamir.c, built for the host) against it,
and 'signer-lab backup check'."""

import contextlib
import ctypes
import io
import itertools
import subprocess
import tempfile
import unittest
from pathlib import Path

from signer_lab import cli, shamir
from signer_lab.keys import save_public_key

ROOT = Path(__file__).resolve().parents[1]
SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
OTHER_SEED = bytes(range(1, 33))


def rows_source(rows):
    """A random_bytes() that returns `rows` in order (fixed polynomials)."""
    queue = list(rows)
    return lambda size: queue.pop(0)


class CShare(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_uint8),
        ("threshold", ctypes.c_uint8),
        ("y", ctypes.c_uint8 * 32),
        ("tag", ctypes.c_uint8 * 2),
    ]


class FieldTests(unittest.TestCase):
    def test_multiplication_matches_fips_197(self):
        # FIPS-197 section 4.2: {57} * {83} = {c1}, {57} * {13} = {fe}.
        self.assertEqual(shamir._multiply(0x57, 0x83), 0xC1)
        self.assertEqual(shamir._multiply(0x57, 0x13), 0xFE)

    def test_every_element_has_an_inverse(self):
        for a in range(1, 256):
            self.assertEqual(shamir._multiply(a, shamir._inverse(a)), 1, a)
        with self.assertRaises(ZeroDivisionError):
            shamir._inverse(0)


class ShareTests(unittest.TestCase):
    def test_any_threshold_shares_give_the_seed(self):
        for threshold, count in ((2, 2), (2, 3), (3, 5), (5, 5)):
            shares = shamir.split(SEED, threshold, count)
            for group in itertools.permutations(shares, threshold):
                with self.subTest(threshold=threshold, xs=[s.x for s in group]):
                    self.assertEqual(shamir.combine(list(group)), SEED)

    def test_fewer_shares_are_refused(self):
        shares = shamir.split(SEED, 3, 5)
        with self.assertRaisesRegex(ValueError, "exactly 3"):
            shamir.combine(shares[:2])

    def test_one_share_says_nothing_about_the_seed(self):
        # With threshold 2, for a fixed share 1 every seed byte is possible:
        # y1 = s + c (c random) takes each value for exactly one c.
        values = {shamir.split(SEED, 2, 2, rows_source([bytes([c]) * 32]))[0].y[0]
                  for c in range(256)}
        self.assertEqual(len(values), 256)

    def test_text_round_trip(self):
        share = shamir.split(SEED, 2, 3)[1]
        text = share.grouped()
        self.assertEqual(len(text.replace(" ", "")), shamir.SHARE_DIGITS)
        self.assertEqual(text[:2], "22")       # x = 2, threshold 2
        decoded = shamir.Share.decode(text.lower())
        self.assertEqual((decoded.x, decoded.threshold, decoded.y, decoded.tag),
                         (share.x, share.threshold, share.y, share.tag))
        self.assertEqual(share.tag, shamir.public_key(SEED)[:2])

    def test_every_single_digit_typo_is_caught(self):
        text = shamir.split(SEED, 2, 3, rows_source([bytes(range(40, 72))]))[0].encode()
        for position, digit in itertools.product(range(len(text)), "0123456789ABCDEF"):
            if digit == text[position]:
                continue
            typo = text[:position] + digit + text[position + 1:]
            with self.subTest(position=position, digit=digit), \
                    self.assertRaisesRegex(ValueError, "check failed|out of range"):
                shamir.Share.decode(typo)

    def test_mixed_and_repeated_shares_are_refused(self):
        first = shamir.split(SEED, 2, 3)
        second = shamir.split(SEED, 2, 3)
        other = shamir.split(OTHER_SEED, 2, 3)
        with self.assertRaisesRegex(ValueError, "different backups"):
            shamir.combine([first[0], other[1]])
        with self.assertRaisesRegex(ValueError, "twice"):
            shamir.combine([first[0], first[0]])
        # Same key, two backups: the tag matches, the result does not.
        with self.assertRaisesRegex(ValueError, "do not give"):
            shamir.combine([first[0], second[1]])

    def test_malformed_text_is_refused(self):
        good = shamir.split(SEED, 2, 3)[0].encode()
        for text, message in ((good[:-1], "74 hex digits"), (good[:-1] + "G", "only hex"),
                              ("0" * 74, "check failed")):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, message):
                shamir.Share.decode(text)
        with self.assertRaises(ValueError):
            shamir.split(SEED, 1, 3)
        with self.assertRaises(ValueError):
            shamir.split(SEED, 3, 6)


class FirmwareShamirTests(unittest.TestCase):
    """The secure element's C code gives the same shares as the host."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        library = Path(directory.name) / "shamir.so"
        subprocess.run([
            "gcc", "-shared", "-fPIC", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Ifirmware/se", "-Ifirmware/vendor/monocypher",
            "firmware/se/shamir.c", "firmware/vendor/monocypher/monocypher.c",
            "-o", str(library),
        ], cwd=ROOT, check=True)
        cls.c = ctypes.CDLL(str(library))
        bytes_pointer = ctypes.POINTER(ctypes.c_uint8)
        cls.c.shamir_share.argtypes = [bytes_pointer, bytes_pointer, bytes_pointer,
                                       ctypes.c_uint32, ctypes.c_uint8]
        cls.c.shamir_combine.argtypes = [bytes_pointer, ctypes.POINTER(CShare), ctypes.c_uint32]
        cls.c.shamir_combine.restype = ctypes.c_int
        cls.c.share_encode.argtypes = [bytes_pointer, ctypes.POINTER(CShare)]
        cls.c.share_decode.argtypes = [ctypes.POINTER(CShare), bytes_pointer]
        cls.c.share_decode.restype = ctypes.c_int

    @staticmethod
    def buffer(data):
        return (ctypes.c_uint8 * len(data))(*data)

    def c_share(self, seed, rows, threshold, x, tag):
        y = (ctypes.c_uint8 * 32)()
        coefficients = self.buffer(b"".join(rows) or b"\0")
        self.c.shamir_share(y, self.buffer(seed), coefficients, threshold, x)
        share = CShare(x, threshold, y, (ctypes.c_uint8 * 2)(*tag))
        encoded = (ctypes.c_uint8 * shamir.SHARE_BYTES)()
        self.c.share_encode(encoded, ctypes.byref(share))
        return bytes(encoded).hex().upper()

    def test_same_shares_as_the_host(self):
        for threshold, count in ((2, 3), (3, 5), (5, 5)):
            rows = [bytes((17 * r + 3 * i) % 256 for i in range(32)) for r in range(threshold - 1)]
            expected = shamir.split(SEED, threshold, count, rows_source(rows))
            tag = shamir.public_key(SEED)[:2]
            for share in expected:
                with self.subTest(threshold=threshold, x=share.x):
                    self.assertEqual(self.c_share(SEED, rows, threshold, share.x, tag),
                                     share.encode())

    def test_combines_host_shares(self):
        for group in itertools.combinations(shamir.split(SEED, 3, 5), 3):
            decoded = (CShare * 3)()
            for i, share in enumerate(group):
                self.assertEqual(
                    self.c.share_decode(ctypes.byref(decoded[i]),
                                        self.buffer(bytes.fromhex(share.encode()))), 1)
            secret = (ctypes.c_uint8 * 32)()
            self.assertEqual(self.c.shamir_combine(secret, decoded, 3), 1)
            self.assertEqual(bytes(secret), SEED)

    def test_refuses_what_the_host_refuses(self):
        shares = shamir.split(SEED, 2, 3)
        decoded = (CShare * 3)()
        for i, share in enumerate(shares):
            data = self.buffer(bytes.fromhex(share.encode()))
            self.c.share_decode(ctypes.byref(decoded[i]), data)
        secret = (ctypes.c_uint8 * 32)()
        self.assertEqual(self.c.shamir_combine(secret, decoded, 3), 0)     # threshold is 2
        same = (CShare * 2)(decoded[0], decoded[0])
        self.assertEqual(self.c.shamir_combine(secret, same, 2), 0)
        typo = bytearray.fromhex(shares[0].encode())
        typo[5] ^= 0x10
        self.assertEqual(self.c.share_decode(ctypes.byref(decoded[0]), self.buffer(typo)), 0)


class BackupCheckCommandTests(unittest.TestCase):
    def run_check(self, shares, seed=SEED):
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "device.hex"
            save_public_key(key, shamir.public_key(seed))
            listing = Path(directory) / "shares.txt"
            listing.write_text("".join(f"{share}\n" for share in shares))
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = cli.main(["backup", "check", "--shares", str(listing),
                                   "--public-key-file", str(key)])
            return status, output.getvalue() + errors.getvalue()

    def test_all_shares_match_the_enrolled_key(self):
        shares = [share.grouped() for share in shamir.split(SEED, 2, 3)]
        status, output = self.run_check(shares)
        self.assertEqual(status, 0, output)
        self.assertIn("Shares 1+3: the enrolled key", output)
        self.assertIn("MATCHES ED25519-SHA256-", output)
        self.assertNotIn(SEED.hex(), output.lower())

    def test_shares_of_another_key(self):
        shares = [share.encode() for share in shamir.split(OTHER_SEED, 2, 3)[:2]]
        status, output = self.run_check(shares)
        self.assertEqual(status, 2)
        self.assertIn("MISMATCH", output)

    def test_typo_and_too_few(self):
        good = shamir.split(SEED, 3, 5)
        typo = good[1].encode()
        typo = typo[:10] + ("0" if typo[10] != "0" else "1") + typo[11:]
        status, output = self.run_check([good[0].encode(), typo, good[2].encode()])
        self.assertEqual(status, 1)
        self.assertIn("line 2: Share check failed", output)
        status, output = self.run_check([good[0].encode(), good[1].encode()])
        self.assertEqual(status, 1)
        self.assertIn("needs 3 shares", output)


if __name__ == "__main__":
    unittest.main()
