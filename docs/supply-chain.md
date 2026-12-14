# Supply chain

A signed release proves that the release key signed it. It does not prove
that the signed files were built from the source in the repository: a
compromised build machine, a poisoned compiler or a changed dependency
could put other code into a correctly signed image (threat T18 in the
[threat model](threat-model.md)). Since v0.18 three things make that
checkable.

## Reproducible builds

The firmware build depends only on the source, the firmware public key and
the tool versions; not on the directory it runs in, the time or the user.
Every CI run builds it twice, in two different directories, and requires
every output (bootloader, applications, signed slot images, secure element
firmware; `.bin` and `.elf`) to be identical:

```
scripts/check-reproducible.sh
SAME      7a64445f…  bootloader.bin
…
The build is reproducible.
```

What it took: the `.bin` files already were; the `.elf` files carried the
build directory in their debug information. `-ffile-prefix-map` now writes
paths relative to the repository. With GCC 13 that was enough; with the
GCC 10 that CI uses, `startup.s` still carried the path, because that
version does not pass the map on to the assembler (`-Wa,--debug-prefix-map`
does). Checking with the compiler the releases are built with is what found
it. Ed25519 signatures are deterministic, so the same key signs the same
image to the same bytes.

## Rebuilding a release without its key

Anyone can rebuild a published release and compare it with what was
signed, without the release key:

```
gh release download v0.18.0 --dir /tmp/v0.18.0 -R denizkapici/firmware-signer-lab
scripts/reproduce-release.sh v0.18.0 /tmp/v0.18.0
Release signatures and checksums verified.
Tools match the release (arm-none-eabi-gcc (15:10.3-2021.07-4) 10.3.1 20210621 (release)).
Building commit 3f1c… ...
REPRODUCED signer-lab-v0.18.0-bootloader.bin
REPRODUCED signer-lab-v0.18.0-bootloader.elf
REPRODUCED signer-lab-v0.18.0-secure-element.bin
REPRODUCED signer-lab-v0.18.0-secure-element.elf
REPRODUCED slot=A version=18000 size=24160
REPRODUCED slot=B version=18000 size=24160
Release v0.18.0 is reproducible: built from 3f1c…, the same bytes.
```

1. The release's checksums and minisign signatures must verify with the
   committed key (`keys/release.minisign.pub`).
2. The release's **buildinfo** file (signed like every other file) names
   the commit and the exact compiler and linker. Another compiler version
   produces other bytes, so the script refuses to compare with different
   tools instead of reporting a false difference.
3. It builds that commit in a temporary directory with only the public
   firmware key (`FIRMWARE_PUBLIC_KEY_FILE`): the bootloader is complete,
   the applications are not signed.
4. The bootloader and the secure element firmware must be identical. A
   slot image is the application plus a signed header; `signer-lab
   firmware compare` checks that the header's signature verifies and that
   the signed application is exactly the one built here.

Releases are built on GitHub's `ubuntu-22.04` runners with Ubuntu's
`gcc-arm-none-eabi` package. To rebuild on another system, use the same
package, for example in an Ubuntu 22.04 container:

```
docker run --rm -it -v "$PWD":/src -w /src ubuntu:22.04 bash
apt-get update && apt-get install -y gcc-arm-none-eabi binutils-arm-none-eabi \
    python3-venv git
```

The release workflow does this itself after publishing: a separate job on
a fresh runner downloads the published release and runs
`reproduce-release.sh` against the tag. CI does the same with the dry-run
release of every pull request.

## Software bill of materials

Every release contains `signer-lab-vX.Y.Z-sbom.spdx.json`, an
[SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/) document made by
`scripts/make-sbom.py`:

| Package | Recorded |
| --- | --- |
| `signer-lab-firmware` | version, commit, licence (MIT) |
| `Monocypher` 4.0.3 | upstream commit, licence, SHA-1 and SHA-256 of every vendored file |
| `signer-lab` (host client) | version, and its pinned Python dependencies (`requirements/host.txt`) |
| build tools | compiler, linker, Python and minisign versions, from the buildinfo |

It is signed like the other files and is itself reproducible (its date is
the commit time). The unit tests check its structure and that the vendored
files' checksums match.

## OpenSSF Scorecard

[Scorecard](https://scorecard.dev) checks a repository's practices against
a list of supply chain risks: branch protection, code review, pinned
dependencies, token permissions, signed releases, dangerous workflow
patterns and more. `.github/workflows/scorecard.yml` runs it on every
push to `main`, weekly, and when branch protection changes. The findings
go to *Security → Code scanning*; the score is published to the public
Scorecard API.

Some checks cannot score full points in a one-person lab project (for
example *Code-Review*, which wants approvals from another person, and
*Contributors*). The score is a list of things to look at, not a goal in
itself.

## Limits

- **Same infrastructure.** The release and its automatic reproduction both
  run on GitHub's runners with Ubuntu's compiler. A compromised compiler
  package would compromise both the same way; an independent party
  rebuilding elsewhere is what catches that.
- **Trusting the compiler.** A reproducible build shows that the binary
  matches the source *with this compiler*. It says nothing about a
  compiler that miscompiles on purpose.
- The host client's Python dependencies are pinned by version, not by
  hash.
- Renode, CBMC, TLC and minisign used in CI are pinned by SHA-256, but they
  are not in the SBOM: they test and sign, they are not in the firmware.
