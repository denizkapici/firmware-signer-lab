#!/usr/bin/env bash
# Rebuild a release from source, without its private key, and compare it
# with the published files bit for bit (v0.18):
#
#   scripts/reproduce-release.sh vX.Y.Z RELEASE_DIR
#
# RELEASE_DIR holds the downloaded release (SHA256SUMS and the
# signer-lab-vX.Y.Z-* files with their .minisig signatures).
#
# Environment:
#   RELEASE_PUBLIC_KEYS  directory with firmware-release.pub and
#                        release.minisign.pub (default: keys)
#   SIGNER_HOST_PYTHON   Python with the 'cryptography' package
#
# Steps: the signatures and checksums of the release must verify; the
# compiler and linker must be the ones in the release's buildinfo (another
# version compiles other bytes); the commit in the buildinfo is built in a
# temporary copy, with only the public firmware key. Then the bootloader
# and the secure element firmware (.bin and .elf) must be identical, and
# each signed slot image must hold exactly the application built here.
# Exit status 0: reproduced; 1: different or not verifiable.
set -euo pipefail

fail() {
    printf 'Reproduce error: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 2 ] || fail "usage: $0 vX.Y.Z RELEASE_DIR"
TAG="$1"
RELEASE="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
KEYS="$(cd "${RELEASE_PUBLIC_KEYS:-keys}" && pwd)"
PREFIX="signer-lab-$TAG"
INFO="$RELEASE/$PREFIX-buildinfo.txt"

# 1. The release is the one the release key signed ----------------------------
FILES=(
    "$PREFIX-buildinfo.txt" "$PREFIX-bootloader.bin" "$PREFIX-bootloader.elf"
    "$PREFIX-secure-element.bin" "$PREFIX-secure-element.elf"
    "$PREFIX-slot-a.bin" "$PREFIX-slot-b.bin"
)
for file in SHA256SUMS "${FILES[@]}"; do
    [ -f "$RELEASE/$file" ] || fail "missing in $RELEASE: $file"
done
(cd "$RELEASE" && sha256sum --check --strict --ignore-missing --quiet SHA256SUMS) ||
    fail "a file does not match SHA256SUMS"
./scripts/signer-lab release verify "$RELEASE/SHA256SUMS" "${FILES[@]/#/$RELEASE/}" \
    --minisign-key "$KEYS/release.minisign.pub" --release "$TAG" >/dev/null ||
    fail "the release signatures do not verify with $KEYS/release.minisign.pub"
printf 'Release signatures and checksums verified.\n'

# 2. Same tools as the release ------------------------------------------------
field() {
    sed -n "s/^$1: //p" "$INFO"
}
for tool in arm-none-eabi-gcc arm-none-eabi-ld; do
    wanted="$(field "$tool")"
    have="$("$tool" --version | head -n 1)"
    if [ "$have" != "$wanted" ]; then
        printf 'The release was built with:\n  %s\nThis computer has:\n  %s\n' "$wanted" "$have" >&2
        fail "$tool differs: use the same version (see docs/supply-chain.md)"
    fi
done
COMMIT="$(field commit)"
[ -n "$COMMIT" ] || fail "no commit in $INFO"
[ "$(field tree)" = clean ] || fail "the release was built from a modified tree: $(field tree)"
printf 'Tools match the release (%s).\n' "$(field arm-none-eabi-gcc)"

# 3. Build that commit with the public key only -------------------------------
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git cat-file -e "$COMMIT^{commit}" 2>/dev/null || fail "commit $COMMIT is not in this repository"
git archive "$COMMIT" | tar -xf - -C "$WORK"
printf 'Building commit %s ...\n' "$COMMIT"
(cd "$WORK" && FIRMWARE_PUBLIC_KEY_FILE="$KEYS/firmware-release.pub" \
    ./scripts/build-firmware.sh >/dev/null)
BUILD="$WORK/firmware/build"

# 4. Compare -------------------------------------------------------------------
status=0
same() {
    if cmp -s "$1" "$2"; then
        printf 'REPRODUCED %s\n' "$(basename "$2")"
    else
        printf 'DIFFERENT  %s\n' "$(basename "$2")"
        status=1
    fi
}
same "$BUILD/bootloader.bin" "$RELEASE/$PREFIX-bootloader.bin"
same "$BUILD/bootloader.elf" "$RELEASE/$PREFIX-bootloader.elf"
same "$BUILD/secure-element.bin" "$RELEASE/$PREFIX-secure-element.bin"
same "$BUILD/secure-element.elf" "$RELEASE/$PREFIX-secure-element.elf"
for slot in a b; do
    application="$BUILD/signer.bin"
    [ "$slot" = b ] && application="$BUILD/signer-b.bin"
    if ! ./scripts/signer-lab firmware compare "$RELEASE/$PREFIX-slot-$slot.bin" "$application" \
        --slot "$slot" --public-key-file "$KEYS/firmware-release.pub"; then
        status=1
    fi
done
if [ "$status" -eq 0 ]; then
    printf 'Release %s is reproducible: built from %s, the same bytes.\n' "$TAG" "$COMMIT"
fi
exit "$status"
