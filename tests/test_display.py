"""The approval display: font, host text and firmware text agree.

The secure element's display layer (firmware/display.c) is built for the
host with a stub output, and its approval screen is compared with
signer_lab.protocol.approval_lines(), which the host prints for the person
who chooses the code with the encoder.
"""

import ctypes
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import helpers
from signer_lab.protocol import approval_lines

sys.path.insert(0, str(helpers.ROOT / "scripts"))
import font5x7  # noqa: E402

STUB = r"""
#include <string.h>
#include "display.h"

static char shown[DISPLAY_LINES * (DISPLAY_COLUMNS + 1u)];
int stub_present = 1;
int stub_fail = 0;
int stub_frames = 0;

int display_hardware_init(void) { return stub_present; }

int display_hardware_show(const display_text text)
{
    if (stub_fail) {
        return 0;
    }
    memcpy(shown, text, sizeof(shown));
    ++stub_frames;
    return 1;
}

const char *stub_line(unsigned line) { return &shown[line * (DISPLAY_COLUMNS + 1u)]; }
"""

ID = "0123456789abcdef0123456789abcdef"
DIGEST = "".join(f"{i:x}" for i in range(16)) * 4


class FontTests(unittest.TestCase):
    def test_firmware_table_is_generated_from_the_font_source(self):
        committed = (helpers.ROOT / "firmware/font5x7.c").read_text(encoding="ascii")
        self.assertEqual(committed, font5x7.c_source(),
                         "run: python3 scripts/font5x7.py firmware/font5x7.c")

    def test_every_glyph_decodes_back(self):
        text = "".join(sorted(font5x7.GLYPHS))
        for start in range(0, len(text), font5x7.COLUMNS):
            chunk = text[start:start + font5x7.COLUMNS]
            page = bytearray(128)
            for cell, char in enumerate(chunk):
                page[cell * 6:cell * 6 + 5] = font5x7.glyph(char)
            self.assertEqual(font5x7.decode_line(bytes(page)).rstrip(), chunk.rstrip())

    def test_every_protocol_character_has_a_glyph(self):
        for char in "0123456789abcdefghijklmnopqrstuvwxyz_-":
            self.assertIn(char.upper(), font5x7.GLYPHS)

    def test_frame_size_is_checked(self):
        with self.assertRaises(ValueError):
            font5x7.decode_screen(b"\x00" * 100)


class HostApprovalLinesTests(unittest.TestCase):
    def test_layout(self):
        self.assertEqual(approval_lines(ID, DIGEST, "production"), [
            "APPROVE ID 01234567", "TARGET:", "PRODUCTION", "", "DIGEST FIRST/LAST:",
            "0123 4567 89AB CDEF", "0123 4567 89AB CDEF",
        ])

    def test_long_target_wraps(self):
        lines = approval_lines(ID, DIGEST, "a" * 21 + "b" * 11)
        self.assertEqual(lines[2], "A" * 21)
        self.assertEqual(lines[3], "B" * 11)

    def test_invalid_fields_are_refused(self):
        for fields in ((ID, DIGEST, "Bad"), (ID[:-1], DIGEST, "ok"), (ID, DIGEST[:-1], "ok")):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                approval_lines(*fields)


class FirmwareDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        stub = Path(directory.name) / "stub.c"
        stub.write_text(STUB, encoding="ascii")
        library = Path(directory.name) / "display.so"
        subprocess.run([
            "gcc", "-shared", "-fPIC", "-std=c11", "-O2",
            "-Wall", "-Wextra", "-Werror", "-Ifirmware",
            "firmware/display.c", str(stub), "-o", str(library),
        ], cwd=helpers.ROOT, check=True)
        cls.lib = ctypes.CDLL(str(library))
        cls.lib.stub_line.restype = ctypes.c_char_p
        cls.lib.stub_line.argtypes = [ctypes.c_uint]
        cls.lib.display_approval.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_uint16), ctypes.c_uint32,
        ]
        cls.lib.display_lines.argtypes = [ctypes.POINTER(ctypes.c_char_p)]

    def setUp(self):
        self.set("stub_present", 1)
        self.set("stub_fail", 0)
        self.assertEqual(self.lib.display_init(), 1)

    def set(self, name, value):
        ctypes.c_int.in_dll(self.lib, name).value = value

    def get(self, name):
        return ctypes.c_int.in_dll(self.lib, name).value

    def shown(self):
        return [self.lib.stub_line(i).decode("ascii") for i in range(8)]

    def approval(self, request_id, digest, target, codes=(4821, 1937, 254, 7710), selected=0):
        array = (ctypes.c_uint16 * 4)(*codes)
        return self.lib.display_approval(
            request_id.encode(), digest.encode(), target.encode(), array, selected)

    def test_approval_text_matches_the_host(self):
        targets = ["a", "production", "a" * 21, "x" * 22, "abc-def_123" * 2 + "z" * 10]
        digests = [DIGEST, "f" * 64, "0123456789abcdef" + "0" * 32 + "fedcba9876543210"]
        for target in targets:
            for digest in digests:
                with self.subTest(target=target, digest=digest):
                    self.assertEqual(self.approval(ID, digest, target), 1)
                    self.assertEqual(self.shown()[:7], approval_lines(ID, digest, target))

    def test_codes_line_marks_the_selected_code(self):
        expected = [
            ">4821 1937 0254 7710",
            " 4821>1937 0254 7710",
            " 4821 1937>0254 7710",
            " 4821 1937 0254>7710",
        ]
        for selected, line in enumerate(expected):
            with self.subTest(selected=selected):
                self.assertEqual(self.approval(ID, DIGEST, "production", selected=selected), 1)
                self.assertEqual(self.shown()[7], line)

    def test_lines_are_shown_in_upper_case(self):
        lines = (ctypes.c_char_p * 8)(b"enter pin", None, b"pin: * 3 _ _ _ _",
                                      None, None, None, None, None)
        self.assertEqual(self.lib.display_lines(lines), 1)
        self.assertEqual(self.shown(), ["ENTER PIN", "", "PIN: * 3 _ _ _ _"] + [""] * 5)

    def test_failed_display_refuses_the_request(self):
        self.set("stub_fail", 1)
        self.assertEqual(self.approval(ID, DIGEST, "production"), 0)

    def test_without_display_nothing_can_be_approved(self):
        self.set("stub_present", 0)
        self.assertEqual(self.lib.display_init(), 0)
        frames = self.get("stub_frames")
        self.assertEqual(self.approval(ID, DIGEST, "production"), 0)
        self.assertEqual(self.get("stub_frames"), frames)

    def test_malformed_fields_are_not_drawn(self):
        frames = self.get("stub_frames")
        self.assertEqual(self.approval("short", DIGEST, "production"), 0)
        self.assertEqual(self.approval(ID, "ab", "production"), 0)
        self.assertEqual(self.get("stub_frames"), frames)


if __name__ == "__main__":
    unittest.main()
