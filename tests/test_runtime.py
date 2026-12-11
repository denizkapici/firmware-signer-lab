"""The firmware's own 64-bit division (firmware/runtime.c), which replaces
libgcc's in the firmware, built for the host and checked against Python."""

import ctypes
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX = 2**64 - 1


class DivisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        library = Path(directory.name) / "runtime.so"
        subprocess.run([
            "gcc", "-shared", "-fPIC", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fno-builtin", "firmware/runtime.c", "-o", str(library),
        ], cwd=ROOT, check=True)
        # getattr: inside a class, Python would mangle a name starting "__".
        cls.divide = getattr(ctypes.CDLL(str(library)), "__udivmoddi4")
        cls.divide.argtypes = [ctypes.c_uint64, ctypes.c_uint64,
                               ctypes.POINTER(ctypes.c_uint64)]
        cls.divide.restype = ctypes.c_uint64

    def check(self, numerator, denominator):
        remainder = ctypes.c_uint64()
        quotient = self.divide(numerator, denominator, ctypes.byref(remainder))
        self.assertEqual((quotient, remainder.value), divmod(numerator, denominator),
                         (numerator, denominator))

    def test_edges(self):
        values = [1, 2, 3, 7, 2**31, 2**32 - 1, 2**32, 2**32 + 1, 2**63 - 1, 2**63,
                  2**63 + 1, MAX - 1, MAX]
        for numerator in [0, *values]:
            for denominator in values:
                self.check(numerator, denominator)

    def test_random(self):
        generator = random.Random(16)
        for _ in range(20000):
            bits = generator.randrange(1, 65)
            self.check(generator.getrandbits(64), generator.getrandbits(bits) or 1)

    def test_division_by_zero_gives_zero(self):
        remainder = ctypes.c_uint64(5)
        self.assertEqual(self.divide(1234, 0, ctypes.byref(remainder)), 0)
        self.assertEqual(remainder.value, 0)
        self.assertEqual(self.divide(1234, 7, None), 176)
