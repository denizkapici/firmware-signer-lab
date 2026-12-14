"""Supply chain (v0.18): comparing a released slot image with a build,
exporting the bootloader key from a public key alone, and the SBOM."""

import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from signer_lab import cli, firmware_image

ROOT = Path(__file__).resolve().parents[1]
# A minimal application: stack pointer in RAM, entry point inside the image.
APPLICATION = (
    (0x20020000).to_bytes(4, "little")
    + (firmware_image.SLOT_A_ADDRESS + firmware_image.HEADER_SIZE + 9).to_bytes(4, "little")
    + bytes(range(40))
)


def run(arguments):
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
        status = cli.main(arguments)
    return status, output.getvalue()


class CompareTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.key = self.directory / "key.hex"
        firmware_image.generate_key(self.key)
        self.public = self.directory / "public.hex"
        run(["firmware", "public-key", "--key", str(self.key), "--out", str(self.public)])
        self.application = self.directory / "signer.bin"
        self.application.write_bytes(APPLICATION)
        self.image = self.directory / "slot-a.bin"
        self.image.write_bytes(firmware_image.build_image(
            APPLICATION, 17000, firmware_image.load_private_key(self.key)))

    def test_the_same_build_is_reproduced(self):
        status, output = run(["firmware", "compare", str(self.image), str(self.application),
                              "--public-key-file", str(self.public)])
        self.assertEqual(status, 0, output)
        self.assertIn("REPRODUCED slot=A version=17000", output)

    def test_another_build_is_reported(self):
        self.application.write_bytes(APPLICATION[:-1] + b"\x00")
        status, output = run(["firmware", "compare", str(self.image), str(self.application),
                              "--public-key-file", str(self.public)])
        self.assertEqual(status, 2)
        self.assertIn("DIFFERENT", output)

    def test_an_image_signed_with_another_key_is_refused(self):
        other = self.directory / "other.hex"
        firmware_image.generate_key(other)
        self.image.write_bytes(firmware_image.build_image(
            APPLICATION, 17000, firmware_image.load_private_key(other)))
        status, output = run(["firmware", "compare", str(self.image), str(self.application),
                              "--public-key-file", str(self.public)])
        self.assertEqual(status, 1)
        self.assertIn("Invalid firmware signature", output)

    def test_public_key_alone_gives_the_same_bootloader_header(self):
        from_private = self.directory / "private.h"
        from_public = self.directory / "public.h"
        run(["firmware", "public-key", "--key", str(self.key), "--c-header", str(from_private)])
        status, output = run(["firmware", "public-key", "--public-key-file", str(self.public),
                              "--c-header", str(from_public)])
        self.assertEqual(status, 0, output)
        self.assertEqual(from_public.read_text(), from_private.read_text())


class SbomTests(unittest.TestCase):
    def make(self, directory, buildinfo=None):
        out = Path(directory) / "sbom.json"
        command = [sys.executable, str(ROOT / "scripts" / "make-sbom.py"), "v0.18.0", str(out)]
        if buildinfo is not None:
            command += ["--buildinfo", str(buildinfo)]
        subprocess.run(command, cwd=ROOT, check=True, capture_output=True,
                       env={**os.environ, "SOURCE_DATE_EPOCH": "1800000000"})
        return out

    def test_document(self):
        with tempfile.TemporaryDirectory() as directory:
            info = Path(directory) / "buildinfo.txt"
            info.write_text("tag: v0.18.0\narm-none-eabi-gcc: arm-none-eabi-gcc 10.3.1\n"
                            "cryptography: 50.0.2\nos: Ubuntu 22.04\n")
            document = json.loads(self.make(directory, info).read_text())
        self.assertEqual(document["spdxVersion"], "SPDX-2.3")
        self.assertEqual(document["creationInfo"]["created"], "2027-01-15T08:00:00Z")
        names = {package["name"]: package for package in document["packages"]}
        self.assertEqual(names["signer-lab-firmware"]["versionInfo"], "0.18.0")
        self.assertEqual(names["Monocypher"]["versionInfo"], "4.0.3")
        self.assertEqual(names["arm-none-eabi-gcc"]["versionInfo"], "arm-none-eabi-gcc 10.3.1")
        pinned = (ROOT / "requirements" / "host.txt").read_text().split("==")[1].strip()
        self.assertEqual(names["cryptography"]["versionInfo"], pinned)
        self.assertEqual(sum(1 for name in names if name == "cryptography"), 1)
        ids = {package["SPDXID"] for package in document["packages"]}
        ids |= {entry["SPDXID"] for entry in document["files"]} | {"SPDXRef-DOCUMENT"}
        for relation in document["relationships"]:
            self.assertIn(relation["spdxElementId"], ids)
            self.assertIn(relation["relatedSpdxElement"], ids)

    def test_vendored_files_are_listed_with_their_checksums(self):
        with tempfile.TemporaryDirectory() as directory:
            document = json.loads(self.make(directory).read_text())
        vendored = sorted((ROOT / "firmware" / "vendor" / "monocypher").glob("monocypher*.[ch]"))
        self.assertEqual(len(document["files"]), len(vendored))
        for entry, path in zip(document["files"], vendored, strict=True):
            data = path.read_bytes()
            checksums = {c["algorithm"]: c["checksumValue"] for c in entry["checksums"]}
            self.assertEqual(entry["fileName"], "./" + path.relative_to(ROOT).as_posix())
            self.assertEqual(checksums["SHA256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(checksums["SHA1"], hashlib.sha1(data).hexdigest())

    def test_same_inputs_same_document(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            self.assertEqual(self.make(first).read_bytes(), self.make(second).read_bytes())


if __name__ == "__main__":
    unittest.main()
