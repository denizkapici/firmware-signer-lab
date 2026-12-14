# Releases

A release is a set of signed firmware files published on GitHub. It is
made by [`.github/workflows/release.yml`](../.github/workflows/release.yml)
when a version tag is pushed, and only after a person approves it.

## What a release contains

For tag `vX.Y.Z` (example: `v0.7.0`):

| File | Purpose |
| --- | --- |
| `signer-lab-vX.Y.Z-bootloader.bin` / `.elf` | Bootloader with the release public key compiled in. Flash at `0x08000000`. |
| `signer-lab-vX.Y.Z-slot-a.bin` | Application image signed for slot A (`0x08020000`). |
| `signer-lab-vX.Y.Z-slot-b.bin` | The same application linked and signed for slot B (`0x08040000`). |
| `signer-lab-vX.Y.Z-secure-element.bin` / `.elf` | Secure element firmware ([secure-element.md](secure-element.md)). Flash at `0x08000000` of the secure element MCU. |
| `signer-lab-vX.Y.Z-firmware-public-key.hex` | Firmware image public key (copy of `keys/firmware-release.pub`). |
| `signer-lab-vX.Y.Z-release.minisign.pub` | minisign public key (copy of `keys/release.minisign.pub`). |
| `signer-lab-vX.Y.Z-buildinfo.txt` | Commit, compiler, linker and tool versions the release was built with (v0.18). |
| `signer-lab-vX.Y.Z-sbom.spdx.json` | Software bill of materials, SPDX 2.3 (v0.18, [supply-chain.md](supply-chain.md)). |
| `SHA256SUMS` | SHA-256 of every file above. |
| `*.minisig` | minisign signature of every file, including `SHA256SUMS`. |

The image version is derived from the tag: `X*1000000 + Y*1000 + Z`
(`v0.7.0` → `7000`), so every later release passes the bootloader's
anti-rollback check and an older one is refused.

GitHub also stores a signed SLSA build provenance attestation for every
file in `SHA256SUMS` (Sigstore, via `actions/attest`).

## Verifying a release

Take the public key from the **repository** (`keys/release.minisign.pub`),
not from the release itself: an attacker who could replace release files
could replace the copy there too.

```sh
# minisign (https://jedisct1.github.io/minisign/), or scripts/install-minisign.sh
minisign -Vm SHA256SUMS -p keys/release.minisign.pub
sha256sum --check --ignore-missing SHA256SUMS

# The same check without minisign, with this repository's host tool:
./scripts/signer-lab release verify SHA256SUMS signer-lab-v0.7.0-slot-a.bin \
    --minisign-key keys/release.minisign.pub --release v0.7.0

# Firmware images, exactly as the bootloader checks them:
./scripts/signer-lab firmware verify signer-lab-v0.7.0-slot-a.bin --slot a \
    --public-key-file keys/firmware-release.pub

# Build provenance (which workflow, commit and tag produced the file):
gh attestation verify signer-lab-v0.7.0-slot-a.bin -R denizkapici/firmware-signer-lab

# Rebuild from source, without the key, and compare the bytes (v0.18;
# needs the compiler named in the buildinfo file, see supply-chain.md):
./scripts/reproduce-release.sh v0.18.0 DIRECTORY_WITH_THE_RELEASE
```

The signed trusted comment of every signature records the file name and
the release tag (`file:...`, `release:v0.7.0`). `signer-lab release verify`
checks both, so a valid signature cannot be moved to another file name or
passed off as part of another release.

## Keys

There is one secret, the **release key**: a 32-byte Ed25519 seed stored
as 64 hex characters, the same format as `signer-lab firmware keygen`
produces. Two keys are derived from it:

- the **firmware image key** is the seed itself; its public half is
  compiled into the release bootloader;
- the **minisign key** is `SHA-512("signer-lab minisign v1" || seed)[:32]`,
  so a release file signature can never be confused with a firmware image
  signature, and neither with a device approval (`SIGNER-LAB-V3`).

The public halves are committed in [`keys/`](../keys/). The release script
derives them again from the secret and stops if they differ, so a wrong or
replaced secret cannot produce a release.

The secret is stored only as the `FIRMWARE_RELEASE_KEY` secret of the
`release` **environment** (not as a repository secret). GitHub gives an
environment secret to a job only after the environment's protection rules
pass, so the key is never available to pull requests or to the CI jobs.

### One-time setup

1. Generate the key on a trusted machine and export the public keys:

   ```sh
   ./scripts/signer-lab firmware keygen --out ~/firmware-release.key
   ./scripts/signer-lab release keys --key ~/firmware-release.key --out-dir keys
   git add keys/firmware-release.pub keys/release.minisign.pub
   ```

2. In GitHub: *Settings → Environments → New environment* named
   `release`:
   - *Required reviewers*: yourself (and anyone else allowed to release);
     enable *Prevent self-review* if there is more than one maintainer;
   - *Deployment branches and tags*: *Selected branches and tags*, add a
     **tag** rule `v*`;
   - *Environment secrets → Add secret*: name `FIRMWARE_RELEASE_KEY`,
     value: the 64 hex characters from `~/firmware-release.key`.

3. Keep an offline backup of `~/firmware-release.key` (for example on an
   encrypted USB stick), then delete it from the machine. Losing it means
   devices with a release bootloader can no longer be updated; leaking it
   means anyone can sign firmware they will accept.

## Making a release

1. Raise the version in `host/signer_lab/__init__.py` and
   `pyproject.toml` in a pull request; merge it after CI passes.
2. Tag the merge commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag -a v0.7.0 -m "v0.7.0"
   git push origin v0.7.0
   ```

3. *Actions → Release*: the full CI runs first. The *Sign and publish* job
   then waits with **Review deployments**. Approve it only if this is the
   release you intended.
4. The job checks that the tag is on `main`, builds with the release key,
   verifies every image and signature (with this repository's code and
   with the upstream `minisign` binary), creates the provenance
   attestation and publishes the GitHub Release. Sigstore's public
   transparency log sometimes fails for a while (`500 unexpected result
   from transparency log`); the attestation is tried up to three times,
   1 and 3 minutes apart, and without it nothing is published. If all
   three fail, re-run the failed job later (Re-run failed jobs, then
   approve again): it builds and signs the same tag again.

The workflow refuses to run if the tag does not match the package version,
the tag is not on `main`, the secret is missing, or the secret does not
match the committed public keys.

## Testing the release path

CI runs `scripts/make-release.sh` on every push with a throwaway key
(*Dry-run the release script*), so the release path is exercised before a
real tag is pushed. Locally:

```sh
T=$(mktemp -d)
./scripts/signer-lab firmware keygen --out "$T/release.key"
./scripts/signer-lab release keys --key "$T/release.key" --out-dir "$T/keys"
RELEASE_PUBLIC_KEYS="$T/keys" FIRMWARE_RELEASE_KEY_FILE="$T/release.key" \
    ./scripts/make-release.sh v0.7.0 "$T/dist"
```

## Limits

- The approval is a GitHub environment review, not an approval on the
  signer device: hosted runners cannot reach the board. A release path that asks
  the device (self-hosted runner with the board attached) is on the
  roadmap.
- The release key is a software secret held by GitHub. Anyone with admin
  rights on the repository can change the environment rules or the
  workflow; protect the account with two-factor authentication and keep
  `main` protected so workflow changes go through a reviewed pull request.
- Since v0.18 the build is reproducible: anyone with the same compiler can
  rebuild a release from its tag and compare the bytes, and the release
  workflow does so on a fresh runner after publishing
  ([supply-chain.md](supply-chain.md)).
