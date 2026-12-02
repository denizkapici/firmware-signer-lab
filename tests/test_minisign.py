"""minisign-compatible release signatures and the release key checks.

When the 'minisign' tool is installed (CI installs it), signatures are
also checked in both directions against the real implementation.
"""

import base64
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import helpers
from signer_lab import firmware_image, minisign

CLI = [sys.executable, "-m", "signer_lab"]
MINISIGN = shutil.which("minisign")
COMMENT = "timestamp:1700000000\tfile:data.bin\thashed"

# Fixed seed for a regression vector of the key derivation.
VECTOR_SEED = bytes(range(32))


def release_key(seed=None):
    return Ed25519PrivateKey.from_private_bytes(seed or os.urandom(32))


def env():
    return {"PYTHONPATH": str(helpers.ROOT / "host"), "PATH": os.environ.get("PATH", "")}


class MinisignFormatTests(unittest.TestCase):
    def setUp(self):
        self.secret = minisign.derive_secret_key(release_key())
        self.public = self.secret.public
        self.data = os.urandom(3000)
        self.signature = minisign.sign(self.data, self.secret, COMMENT)

    def test_round_trip_returns_trusted_comment(self):
        self.assertEqual(minisign.verify(self.data, self.signature, self.public), COMMENT)

    def test_public_key_file_round_trip(self):
        text = minisign.format_public_key(self.public)
        self.assertIn(self.public.text(), text.splitlines()[0])
        self.assertEqual(minisign.parse_public_key(text), self.public)

    def test_derivation_is_fixed_and_separate_from_the_firmware_key(self):
        seed_key = release_key(VECTOR_SEED)
        secret = minisign.derive_secret_key(seed_key)
        self.assertEqual(
            minisign.derive_secret_key(release_key(VECTOR_SEED)).public, secret.public
        )
        self.assertNotEqual(secret.public.key, firmware_image.public_key_bytes(seed_key))
        self.assertEqual(
            minisign.format_public_key(secret.public).splitlines()[1],
            "RWS9CDUUj7BZvKt4dwVum6YS5g9DkpLC5ehr8SiTDly+2IkKrC399Oya",
        )

    def test_changed_file_is_rejected(self):
        changed = bytearray(self.data)
        changed[100] ^= 1
        with self.assertRaisesRegex(ValueError, "Signature verification failed"):
            minisign.verify(bytes(changed), self.signature, self.public)

    def test_changed_trusted_comment_is_rejected(self):
        forged = self.signature.replace("file:data.bin", "file:other.bin")
        with self.assertRaisesRegex(ValueError, "Trusted comment"):
            minisign.verify(self.data, forged, self.public)

    def test_untrusted_comment_is_not_covered(self):
        changed = self.signature.replace("signature from", "anything at all, from")
        self.assertEqual(minisign.verify(self.data, changed, self.public), COMMENT)

    def test_other_key_is_rejected_by_key_id(self):
        other = minisign.derive_secret_key(release_key()).public
        with self.assertRaisesRegex(ValueError, "not the trusted key"):
            minisign.verify(self.data, self.signature, other)

    def test_same_key_id_other_key_fails_signature(self):
        impostor = minisign.PublicKey(
            self.public.key_id, minisign.derive_secret_key(release_key()).public.key
        )
        with self.assertRaises(ValueError):
            minisign.verify(self.data, self.signature, impostor)

    def test_non_prehashed_signature_is_rejected(self):
        lines = self.signature.splitlines()
        raw = bytearray(base64.b64decode(lines[1]))
        raw[:2] = b"Ed"
        lines[1] = base64.b64encode(bytes(raw)).decode()
        with self.assertRaisesRegex(ValueError, "prehashed"):
            minisign.verify(self.data, "\n".join(lines) + "\n", self.public)

    def test_malformed_files_are_rejected(self):
        for text in ("", "one line\n", self.signature.replace("trusted comment:", "comment:"),
                     self.signature.replace(self.signature.splitlines()[3], "!!!")):
            with self.subTest(text=text[:30]), self.assertRaises(ValueError):
                minisign.verify(self.data, text, self.public)

    def test_comment_with_line_break_cannot_be_signed(self):
        with self.assertRaises(ValueError):
            minisign.sign(self.data, self.secret, "a\nb")


@unittest.skipIf(MINISIGN is None, "minisign tool is not installed")
class RealMinisignTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def minisign(self, *arguments):
        return subprocess.run(
            [MINISIGN, *arguments], cwd=self.root, capture_output=True, text=True,
            timeout=20, check=False,
        )

    def test_minisign_accepts_our_signature(self):
        secret = minisign.derive_secret_key(release_key())
        (self.root / "key.pub").write_text(minisign.format_public_key(secret.public))
        data = os.urandom(10000)
        (self.root / "data.bin").write_bytes(data)
        (self.root / "data.bin.minisig").write_text(minisign.sign(data, secret, COMMENT))

        result = self.minisign("-Vm", "data.bin", "-p", "key.pub")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(COMMENT, result.stdout)

        (self.root / "data.bin").write_bytes(data + b"x")
        self.assertNotEqual(self.minisign("-Vm", "data.bin", "-p", "key.pub").returncode, 0)

    def test_we_accept_a_minisign_signature(self):
        self.assertEqual(self.minisign("-GW", "-p", "key.pub", "-s", "key.sec").returncode, 0)
        (self.root / "data.bin").write_bytes(b"made by minisign")
        result = self.minisign("-Sm", "data.bin", "-s", "key.sec", "-t", "from minisign")
        self.assertEqual(result.returncode, 0, result.stderr)

        public = minisign.load_public_key(self.root / "key.pub")
        signature = (self.root / "data.bin.minisig").read_text()
        self.assertEqual(
            minisign.verify(b"made by minisign", signature, public), "from minisign"
        )


class ReleaseCliTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key = self.root / "release.key"
        firmware_image.generate_key(self.key)
        self.keys = self.root / "keys"
        self.run_cli("release", "keys", "--key", str(self.key), "--out-dir", str(self.keys))
        self.minisign_key = self.keys / "release.minisign.pub"
        self.file = self.root / "slot-a.bin"
        self.file.write_bytes(b"release file")

    def run_cli(self, *arguments, check=True):
        result = subprocess.run(
            [*CLI, *arguments], capture_output=True, text=True, timeout=20, env=env(),
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def sign(self, *paths, release="v1.2.3"):
        return self.run_cli("release", "sign", *map(str, paths), "--key", str(self.key),
                            "--release", release, "--timestamp", "1700000000")

    def verify(self, *paths, release="v1.2.3", check=False):
        arguments = ["release", "verify", *map(str, paths),
                     "--minisign-key", str(self.minisign_key)]
        if release is not None:
            arguments += ["--release", release]
        return self.run_cli(*arguments, check=check)

    def test_keys_match_the_release_key(self):
        private = firmware_image.load_private_key(self.key)
        self.assertEqual(
            (self.keys / "firmware-release.pub").read_text().strip(),
            firmware_image.public_key_bytes(private).hex(),
        )
        self.assertEqual(
            minisign.load_public_key(self.minisign_key),
            minisign.derive_secret_key(private).public,
        )

    def test_sign_and_verify(self):
        self.sign(self.file)
        result = self.verify(self.file, check=True)
        self.assertIn("VERIFIED slot-a.bin", result.stdout)
        self.assertIn("release:v1.2.3", result.stdout)

    def test_existing_signature_is_not_overwritten(self):
        self.sign(self.file)
        second = self.run_cli("release", "sign", str(self.file), "--key", str(self.key),
                              check=False)
        self.assertNotEqual(second.returncode, 0)

    def test_signature_moved_to_another_file_name_is_rejected(self):
        self.sign(self.file)
        other = self.root / "slot-b.bin"
        other.write_bytes(self.file.read_bytes())
        (self.root / "slot-b.bin.minisig").write_text(
            (self.root / "slot-a.bin.minisig").read_text()
        )
        result = self.verify(other)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("signature was made for 'slot-a.bin'", result.stderr)

    def test_signature_from_another_release_is_rejected(self):
        self.sign(self.file, release="v1.2.2")
        result = self.verify(self.file)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not 'v1.2.3'", result.stderr)

    def test_changed_file_is_rejected(self):
        self.sign(self.file)
        self.file.write_bytes(b"release file, changed")
        self.assertNotEqual(self.verify(self.file).returncode, 0)


class ReleaseScriptCheckTests(unittest.TestCase):
    """The checks make-release.sh runs before it builds anything."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.key = self.root / "release.key"
        firmware_image.generate_key(self.key)
        self.keys = self.root / "keys"
        subprocess.run(
            [*CLI, "release", "keys", "--key", str(self.key), "--out-dir", str(self.keys)],
            check=True, capture_output=True, env=env(),
        )
        from signer_lab import __version__

        self.tag = f"v{__version__}"

    def run_script(self, tag=None, key=None, keys=None, out=None):
        environment = {
            **os.environ,
            "PYTHONPATH": str(helpers.ROOT / "host"),
            "SIGNER_HOST_PYTHON": sys.executable,
            "RELEASE_PUBLIC_KEYS": str(keys or self.keys),
        }
        if key is not False:
            environment["FIRMWARE_RELEASE_KEY_FILE"] = str(key or self.key)
        else:
            environment.pop("FIRMWARE_RELEASE_KEY_FILE", None)
        return subprocess.run(
            ["bash", str(helpers.ROOT / "scripts/make-release.sh"),
             tag or self.tag, str(out or self.root / "dist")],
            capture_output=True, text=True, timeout=30, env=environment, check=False,
        )

    def assert_fails(self, result, message):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Build finished", result.stdout)

    def test_malformed_tags_are_refused(self):
        for tag in ("0.7.0", "v0.7", "v0.7.0-rc1", "v01.2.3", "v1000.0.0", "v1.2.3\n"):
            with self.subTest(tag=tag):
                self.assert_fails(self.run_script(tag=tag), "tag must look like")

    def test_tag_must_match_the_package_version(self):
        self.assert_fails(self.run_script(tag="v999.0.0"), "does not match the package version")

    def test_missing_release_key_is_refused(self):
        self.assert_fails(self.run_script(key=False), "no release key configured")
        self.assert_fails(self.run_script(key=self.root / "missing.key"), "missing or empty")

    def test_release_key_must_match_committed_public_keys(self):
        other = self.root / "other.key"
        firmware_image.generate_key(other)
        self.assert_fails(self.run_script(key=other), "release key does not match")

    def test_missing_committed_keys_are_refused(self):
        self.assert_fails(self.run_script(keys=self.root / "nowhere"), "committed public key")

    def test_output_directory_must_be_empty(self):
        out = self.root / "dist"
        out.mkdir()
        (out / "old.bin").write_bytes(b"old")
        self.assert_fails(self.run_script(out=out), "not empty")


if __name__ == "__main__":
    unittest.main()
