#!/usr/bin/env bash
# Build the secure bootloader and the application, and sign the
# application into a slot image the bootloader accepts.
#
# Environment:
#   FIRMWARE_SIGNING_KEY  firmware signing key file (hex seed). Default: a
#                         development key in firmware/build, created on
#                         first use. Never use the development key for a
#                         real device.
#   FIRMWARE_PUBLIC_KEY_FILE
#                         instead of a signing key: only its public key
#                         (hex). The bootloader and the applications are
#                         built, nothing is signed. For rebuilding a
#                         release without its key (scripts/reproduce-release.sh).
#   FIRMWARE_VERSION      image version number (default 1).
#   SIGNER_HOST_PYTHON    Python with the 'cryptography' package.
#
# The output depends only on the sources, the key and the tool versions,
# not on the directory or the time (v0.18, scripts/check-reproducible.sh).
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

for tool in arm-none-eabi-gcc arm-none-eabi-objcopy arm-none-eabi-size; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Required tool not found: %s\n' "$tool" >&2
        exit 1
    fi
done

BUILD=firmware/build
GENERATED="$BUILD/generated"
mkdir -p "$BUILD/app" "$BUILD/boot" "$GENERATED"

SIGNING_KEY="${FIRMWARE_SIGNING_KEY:-$BUILD/dev-firmware-signing.key}"
PUBLIC_KEY_ONLY="${FIRMWARE_PUBLIC_KEY_FILE:-}"
VERSION="${FIRMWARE_VERSION:-1}"

if [ -n "$PUBLIC_KEY_ONLY" ]; then
    if [ -n "${FIRMWARE_SIGNING_KEY:-}" ]; then
        printf 'Set FIRMWARE_SIGNING_KEY or FIRMWARE_PUBLIC_KEY_FILE, not both.\n' >&2
        exit 1
    fi
    ./scripts/signer-lab firmware public-key --public-key-file "$PUBLIC_KEY_ONLY" \
        --out "$BUILD/firmware-public-key.hex" \
        --c-header "$GENERATED/firmware_public_key.h" >/dev/null
else
    if [ -z "${FIRMWARE_SIGNING_KEY:-}" ] && [ ! -f "$SIGNING_KEY" ]; then
        ./scripts/signer-lab firmware keygen --out "$SIGNING_KEY" >/dev/null
        printf 'Created development firmware signing key: %s\n' "$SIGNING_KEY"
    fi
    ./scripts/signer-lab firmware public-key --key "$SIGNING_KEY" \
        --out "$BUILD/firmware-public-key.hex" \
        --c-header "$GENERATED/firmware_public_key.h" >/dev/null
fi

COMMON_FLAGS=(
    -mcpu=cortex-m4 -mthumb
    -std=c11 -O2 -g3
    # Reproducible: the debug information names paths relative to the
    # repository, not the directory it was built in (v0.18). GCC 10 does
    # not pass the map on to the assembler (startup.s): -Wa does.
    "-ffile-prefix-map=$PROJECT_ROOT=."
    "-Wa,--debug-prefix-map=$PROJECT_ROOT=."
    -ffreestanding -fno-builtin
    -ffunction-sections -fdata-sections
    -fno-unwind-tables -fno-asynchronous-unwind-tables
    -Ifirmware -Ifirmware/boot -I"$GENERATED" -Ifirmware/vendor/monocypher
)

# Project code is held to stricter warnings than the vendored library.
PROJECT_WARNINGS=(
    -Wall -Wextra -Werror
    -Wshadow -Wconversion -Wcast-qual -Wstrict-prototypes
    -Wmissing-prototypes -Wundef
)

VENDOR_SOURCES=(
    firmware/vendor/monocypher/monocypher.c
    firmware/vendor/monocypher/monocypher-ed25519.c
)

# compile OUTPUT_DIR "PROJECT SOURCES..." ; sets OBJECTS
# EXTRA_FLAGS are added for one firmware (see the secure element).
# BLAKE2_NO_UNROLLING: Monocypher's BLAKE2b (used by Argon2) in about
# 2 KB instead of 16 KB.
EXTRA_FLAGS=()
compile() {
    local output="$1"
    shift
    OBJECTS=()
    for source in "$@"; do
        local object="$output/$(basename "${source%.*}").o"
        arm-none-eabi-gcc "${COMMON_FLAGS[@]}" "${EXTRA_FLAGS[@]}" "${PROJECT_WARNINGS[@]}" \
            -c "$source" -o "$object"
        OBJECTS+=("$object")
    done
    for source in "${VENDOR_SOURCES[@]}"; do
        local object="$output/$(basename "${source%.*}").o"
        arm-none-eabi-gcc "${COMMON_FLAGS[@]}" "${EXTRA_FLAGS[@]}" -Wall -Wextra \
            -DBLAKE2_NO_UNROLLING -c "$source" -o "$object"
        OBJECTS+=("$object")
    done
}

# link LINKER_SCRIPT OUTPUT_BASENAME
link() {
    arm-none-eabi-gcc \
        -mcpu=cortex-m4 -mthumb \
        -nostdlib \
        -Lfirmware \
        -T "$1" \
        -Wl,--gc-sections \
        -Wl,-Map="$BUILD/$2.map" \
        "${OBJECTS[@]}" \
        -lgcc \
        -o "$BUILD/$2.elf"
    arm-none-eabi-objcopy -O binary "$BUILD/$2.elf" "$BUILD/$2.bin"
}

APP_SOURCES=(
    firmware/startup.s
    firmware/main.c
    firmware/system.c
    firmware/gpio.c
    firmware/uart.c
    firmware/protocol.c
    firmware/approval.c
    firmware/fault.c
    firmware/flash.c
    firmware/secure_element.c
    firmware/se_link.c
    firmware/bootstate.c
    firmware/update.c
    firmware/boot/image.c
    firmware/runtime.c
    firmware/signer_crypto.c
)

# The application is compiled once and linked for each slot, so the
# bootloader can run either slot in place.
compile "$BUILD/app" "${APP_SOURCES[@]}"
APP_OBJECTS=("${OBJECTS[@]}")
link firmware/app-a.ld signer
link firmware/app-b.ld signer-b

# Test-only variant for slot B: correctly signed, but it hangs before
# confirming itself, so the bootloader must roll back. Never deploy it.
arm-none-eabi-gcc "${COMMON_FLAGS[@]}" "${PROJECT_WARNINGS[@]}" \
    -DSIGNER_TEST_HANG_BEFORE_CONFIRM -c firmware/main.c -o "$BUILD/app/main-test-hang.o"
OBJECTS=()
for object in "${APP_OBJECTS[@]}"; do
    if [ "$object" = "$BUILD/app/main.o" ]; then
        object="$BUILD/app/main-test-hang.o"
    fi
    OBJECTS+=("$object")
done
link firmware/app-b.ld test-hang-b

# Secure element firmware (firmware/se/): key store, counter, signing.
# Its code must fit in 32 KB (flash sectors 0-1): optimised for size, and
# small functions are not inlined (about 180 bytes less).
mkdir -p "$BUILD/se"
EXTRA_FLAGS=(-Os -fno-inline-small-functions)
compile "$BUILD/se" \
    firmware/startup.s \
    firmware/se/main.c \
    firmware/se/se_protocol.c \
    firmware/se/measure.c \
    firmware/se/shamir.c \
    firmware/se/encoder.c \
    firmware/se/pin_store.c \
    firmware/se/ui.c \
    firmware/display.c \
    firmware/ssd1306.c \
    firmware/i2c.c \
    firmware/font5x7.c \
    firmware/system.c \
    firmware/uart.c \
    firmware/rng.c \
    firmware/flash.c \
    firmware/keystore.c \
    firmware/counter.c \
    firmware/signer_crypto.c \
    firmware/runtime.c
EXTRA_FLAGS=()
link firmware/se/se.ld secure-element

compile "$BUILD/boot" \
    firmware/startup.s \
    firmware/boot/main.c \
    firmware/boot/image.c \
    firmware/bootstate.c \
    firmware/flash.c \
    firmware/system.c \
    firmware/runtime.c
link firmware/boot/boot.ld bootloader

if [ -z "$PUBLIC_KEY_ONLY" ]; then
    for slot in a b; do
        binary="$BUILD/signer.bin"
        [ "$slot" = b ] && binary="$BUILD/signer-b.bin"
        ./scripts/signer-lab firmware sign "$binary" --slot "$slot" \
            --key "$SIGNING_KEY" --version "$VERSION" --out "$BUILD/signer-slot-$slot.bin"
    done
else
    rm -f "$BUILD/signer-slot-a.bin" "$BUILD/signer-slot-b.bin"
fi

arm-none-eabi-size "$BUILD/bootloader.elf" "$BUILD/signer.elf" "$BUILD/signer-b.elf" \
    "$BUILD/secure-element.elf"

# Factory-blank flash (0xFF): 16 KB (sectors 2, 3), 64 KB (sector 4) and
# 128 KB (sectors 5-8). Renode starts flash zero-filled; tests load these
# once to emulate a new chip.
head -c 16384 /dev/zero | tr '\0' '\377' > "$BUILD/blank-16k.bin"
head -c 65536 /dev/zero | tr '\0' '\377' > "$BUILD/blank-64k.bin"
head -c 131072 /dev/zero | tr '\0' '\377' > "$BUILD/blank-128k.bin"

printf '\nBuild finished (device-generated key, secure boot, A/B slots)\n'
printf 'Bootloader:  %s\n' "$BUILD/bootloader.elf"
if [ -z "$PUBLIC_KEY_ONLY" ]; then
    printf 'Application: %s, %s (signed: %s, %s)\n' "$BUILD/signer.elf" "$BUILD/signer-b.elf" \
        "$BUILD/signer-slot-a.bin" "$BUILD/signer-slot-b.bin"
else
    printf 'Application: %s, %s (not signed: public key only)\n' "$BUILD/signer.elf" \
        "$BUILD/signer-b.elf"
fi
printf 'Firmware public key: %s\n' "$(cat "$BUILD/firmware-public-key.hex")"
