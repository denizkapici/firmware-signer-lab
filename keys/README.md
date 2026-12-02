# Release public keys

Public halves of the release key (see [docs/release.md](../docs/release.md)):

- `firmware-release.pub` — firmware image key (hex). The release bootloader
  starts only images signed with it.
- `release.minisign.pub` — minisign key for the release files.

The secret release key is never committed. It is stored only as the
`FIRMWARE_RELEASE_KEY` secret of the `release` environment on GitHub and
in an offline backup. The release workflow stops if the secret does not
match these files.

These files are created once with:

    ./scripts/signer-lab release keys --key ~/firmware-release.key --out-dir keys
