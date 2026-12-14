#!/usr/bin/env bash
# Build the firmware twice, in two different directories at different
# times, and require bit-for-bit identical results (v0.18):
#
#   scripts/check-reproducible.sh
#
# Both builds use the same throwaway signing key, so the signed slot
# images must match too (Ed25519 signatures are deterministic). The
# working tree is copied as it is, uncommitted changes included.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$ROOT"

OUTPUTS=(
    bootloader.bin bootloader.elf
    signer.bin signer.elf signer-b.bin signer-b.elf
    signer-slot-a.bin signer-slot-b.bin
    secure-element.bin secure-element.elf
)

./scripts/signer-lab firmware keygen --out "$WORK/key.hex" >/dev/null
for tree in "$WORK/first" "$WORK/second/in/another/place"; do
    mkdir -p "$tree"
    git ls-files -z | xargs -0 tar -cf - | tar -xf - -C "$tree"
    printf 'Building in %s\n' "$tree"
    (cd "$tree" && FIRMWARE_SIGNING_KEY="$WORK/key.hex" ./scripts/build-firmware.sh >/dev/null)
    sleep 1    # a different time, so a timestamp in the output would show
done

status=0
for output in "${OUTPUTS[@]}"; do
    first="$(sha256sum < "$WORK/first/firmware/build/$output" | cut -d' ' -f1)"
    second="$(sha256sum < "$WORK/second/in/another/place/firmware/build/$output" | cut -d' ' -f1)"
    if [ "$first" = "$second" ]; then
        printf 'SAME      %s  %s\n' "$first" "$output"
    else
        printf 'DIFFERENT %s  %s (second build: %s)\n' "$first" "$output" "$second"
        status=1
    fi
done
[ "$status" -eq 0 ] && printf 'The build is reproducible.\n'
exit "$status"
