#!/usr/bin/env bash
# Build, sign and check a firmware release.
#
#   scripts/make-release.sh vX.Y.Z OUTPUT_DIR
#
# Environment:
#   FIRMWARE_RELEASE_KEY_FILE  release key file (hex seed). Required.
#   RELEASE_PUBLIC_KEYS        directory with the committed public keys
#                              (default: keys). The release key must match
#                              them, so a wrong or swapped secret fails here.
#   RELEASE_REQUIRE_MINISIGN   if 1, the 'minisign' tool must be installed
#                              and must accept every signature (CI sets it).
#   SOURCE_DATE_EPOCH          timestamp for the signatures (default: the
#                              commit time of HEAD).
#   SIGNER_HOST_PYTHON         Python with the 'cryptography' package.
#
# The image version comes from the tag: vX.Y.Z -> X*1000000 + Y*1000 + Z,
# so every later release has a higher version for the bootloader's
# anti-rollback check.
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

fail() {
    printf 'Release error: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 2 ] || fail "usage: $0 vX.Y.Z OUTPUT_DIR"
TAG="$1"
OUT="$2"
KEYS="${RELEASE_PUBLIC_KEYS:-keys}"
KEY_FILE="${FIRMWARE_RELEASE_KEY_FILE:-}"
SIGNER=(./scripts/signer-lab)
PYTHON="${SIGNER_HOST_PYTHON:-python3}"

# 1. Tag and version -------------------------------------------------------
if [[ ! "$TAG" =~ ^v(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
    fail "tag must look like v1.2.3 (each part 0-999): $TAG"
fi
VERSION=$(( BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3] ))
PACKAGE_VERSION="$(PYTHONPATH=host "$PYTHON" -c 'import signer_lab; print(signer_lab.__version__)')"
[ "v$PACKAGE_VERSION" = "$TAG" ] ||
    fail "tag $TAG does not match the package version $PACKAGE_VERSION (host/signer_lab/__init__.py)"
grep -q "^version = \"$PACKAGE_VERSION\"$" pyproject.toml ||
    fail "pyproject.toml version does not match $PACKAGE_VERSION"

# 2. Release key matches the committed public keys --------------------------
[ -n "$KEY_FILE" ] || fail "FIRMWARE_RELEASE_KEY_FILE is not set (no release key configured)"
[ -s "$KEY_FILE" ] || fail "release key file is missing or empty: $KEY_FILE"
for file in firmware-release.pub release.minisign.pub; do
    [ -s "$KEYS/$file" ] || fail "committed public key missing: $KEYS/$file"
done
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
    fail "output directory is not empty: $OUT"
fi
mkdir -p "$OUT"

CHECK_DIR="$(mktemp -d)"
trap 'rm -rf "$CHECK_DIR"' EXIT
"${SIGNER[@]}" release keys --key "$KEY_FILE" --out-dir "$CHECK_DIR" >/dev/null
for file in firmware-release.pub release.minisign.pub; do
    cmp -s "$CHECK_DIR/$file" "$KEYS/$file" ||
        fail "release key does not match $KEYS/$file (wrong secret, or keys not committed)"
done

# 3. Build and sign the images with the release key -------------------------
FIRMWARE_SIGNING_KEY="$KEY_FILE" FIRMWARE_VERSION="$VERSION" ./scripts/build-firmware.sh

BUILD=firmware/build
cmp -s "$BUILD/firmware-public-key.hex" "$KEYS/firmware-release.pub" ||
    fail "the bootloader was built with another public key"

PREFIX="signer-lab-$TAG"
cp "$BUILD/bootloader.bin" "$OUT/$PREFIX-bootloader.bin"
cp "$BUILD/bootloader.elf" "$OUT/$PREFIX-bootloader.elf"
cp "$BUILD/signer-slot-a.bin" "$OUT/$PREFIX-slot-a.bin"
cp "$BUILD/signer-slot-b.bin" "$OUT/$PREFIX-slot-b.bin"
cp "$BUILD/secure-element.bin" "$OUT/$PREFIX-secure-element.bin"
cp "$BUILD/secure-element.elf" "$OUT/$PREFIX-secure-element.elf"
cp "$KEYS/firmware-release.pub" "$OUT/$PREFIX-firmware-public-key.hex"
cp "$KEYS/release.minisign.pub" "$OUT/$PREFIX-release.minisign.pub"

# 4. Check the images exactly as the bootloader will ------------------------
for slot in a b; do
    result="$("${SIGNER[@]}" firmware verify "$OUT/$PREFIX-slot-$slot.bin" \
        --slot "$slot" --public-key-file "$KEYS/firmware-release.pub")"
    printf '%s\n' "$result"
    [[ "$result" == *" version=$VERSION "* ]] || fail "slot $slot image has the wrong version"
done
"$PYTHON" - "$OUT/$PREFIX-bootloader.bin" "$KEYS/firmware-release.pub" <<'PY'
import sys
from pathlib import Path

bootloader = Path(sys.argv[1]).read_bytes()
key = bytes.fromhex(Path(sys.argv[2]).read_text().strip())
if bootloader.count(key) != 1:
    sys.exit("Release error: the release public key is not in the bootloader")
print("Bootloader contains the release public key.")
PY

# 5. Build information and SBOM (v0.18) --------------------------------------
# What a rebuild needs to match (scripts/reproduce-release.sh compares the
# tool lines) and what went into the release (SPDX).
TIMESTAMP="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
{
    printf 'tag: %s\n' "$TAG"
    printf 'commit: %s\n' "$(git rev-parse HEAD)"
    if git diff --quiet HEAD --; then
        printf 'tree: clean\n'
    else
        printf 'tree: modified (not reproducible from the commit)\n'
    fi
    printf 'source-date-epoch: %s\n' "$TIMESTAMP"
    printf 'arm-none-eabi-gcc: %s\n' "$(arm-none-eabi-gcc --version | head -n 1)"
    printf 'arm-none-eabi-ld: %s\n' "$(arm-none-eabi-ld --version | head -n 1)"
    printf 'python3: %s\n' "$("$PYTHON" --version 2>&1)"
    printf 'cryptography: %s\n' "$("$PYTHON" -c 'import cryptography; print(cryptography.__version__)')"
    if command -v minisign >/dev/null 2>&1; then
        printf 'minisign: %s\n' "$(minisign -v 2>&1 | head -n 1)"
    fi
    # shellcheck disable=SC1091
    printf 'os: %s\n' "$(. /etc/os-release && printf '%s' "$PRETTY_NAME")"
} > "$OUT/$PREFIX-buildinfo.txt"
SOURCE_DATE_EPOCH="$TIMESTAMP" "$PYTHON" scripts/make-sbom.py "$TAG" \
    "$OUT/$PREFIX-sbom.spdx.json" --buildinfo "$OUT/$PREFIX-buildinfo.txt"

# 6. Checksums and minisign signatures --------------------------------------
(cd "$OUT" && sha256sum -- "$PREFIX"-* > SHA256SUMS)
FILES=("$OUT/$PREFIX"-* "$OUT/SHA256SUMS")
"${SIGNER[@]}" release sign "${FILES[@]}" --key "$KEY_FILE" \
    --release "$TAG" --timestamp "$TIMESTAMP"

# 7. Verify everything with public data only --------------------------------
(cd "$OUT" && sha256sum --check --strict SHA256SUMS)
"${SIGNER[@]}" release verify "${FILES[@]}" \
    --minisign-key "$KEYS/release.minisign.pub" --release "$TAG"

if command -v minisign >/dev/null 2>&1; then
    for file in "${FILES[@]}"; do
        minisign -Vm "$file" -p "$KEYS/release.minisign.pub" -q ||
            fail "minisign rejected $file"
    done
    printf 'minisign accepted all %d signatures.\n' "${#FILES[@]}"
elif [ "${RELEASE_REQUIRE_MINISIGN:-0}" = 1 ]; then
    fail "minisign is required but not installed"
else
    printf 'Note: minisign is not installed; skipped the independent check.\n'
fi

printf '\nRelease %s (image version %d) is ready in %s\n' "$TAG" "$VERSION" "$OUT"
