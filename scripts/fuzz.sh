#!/usr/bin/env bash
# Build and run the libFuzzer targets in fuzz/ (see docs/fuzzing.md).
#
#   scripts/fuzz.sh [SECONDS]           build, then run every target
#                                       for SECONDS (default 60)
#   scripts/fuzz.sh build               build only
#   scripts/fuzz.sh run TARGET [SECONDS]
#   scripts/fuzz.sh reproduce TARGET FILE...
#
# Targets: fuzz_protocol, fuzz_image, fuzz_flash_logs, fuzz_secure_element,
# fuzz_pin_store, fuzz_ui.
#
# Environment:
#   FUZZ_CC             clang with libFuzzer (default: clang)
#   SIGNER_HOST_PYTHON  Python with 'cryptography', for the seed inputs
#
# Output goes to fuzz/build/: the binaries, seeds/<target> (generated),
# corpus/<target> (grows while fuzzing) and crashes/ (failing inputs).
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

CC="${FUZZ_CC:-clang}"
PYTHON="${SIGNER_HOST_PYTHON:-python3}"
BUILD=fuzz/build
TARGETS=(fuzz_protocol fuzz_image fuzz_flash_logs fuzz_secure_element fuzz_pin_store fuzz_ui)

# shellcheck disable=SC2054  # the commas in -fsanitize= are intended
CFLAGS=(
    -std=c11 -g -O1 -fno-omit-frame-pointer
    -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined
    -Wall -Wextra -Werror
    # The firmware turns 32-bit flash addresses into pointers; the fuzz
    # build maps the simulated flash below 4 GB, so this is intended.
    -Wno-int-to-pointer-cast
    -Ifuzz -Ifuzz/include -Ifirmware -Ifirmware/boot -Ifirmware/se -Ifirmware/vendor/monocypher
)

COMMON=(
    fuzz/platform.c
    firmware/boot/image.c
    firmware/vendor/monocypher/monocypher.c
    firmware/vendor/monocypher/monocypher-ed25519.c
)

sources_for() {
    case "$1" in
        fuzz_protocol)
            echo fuzz/wrap_protocol.c fuzz/wrap_approval.c fuzz/wrap_update.c \
                fuzz/wrap_bootstate.c fuzz/wrap_counter.c fuzz/wrap_keystore.c \
                firmware/signer_crypto.c \
                firmware/secure_element.c firmware/se/se_protocol.c fuzz/ui_stub.c ;;
        fuzz_secure_element)
            echo fuzz/wrap_counter.c fuzz/wrap_keystore.c firmware/signer_crypto.c \
                firmware/secure_element.c firmware/se/se_protocol.c fuzz/ui_stub.c ;;
        fuzz_image)
            echo ;;
        fuzz_pin_store)
            echo fuzz/wrap_pin_store.c ;;
        fuzz_ui)
            echo fuzz/wrap_ui.c fuzz/wrap_encoder.c fuzz/wrap_pin_store.c \
                firmware/display.c fuzz/display_stub.c firmware/se/shamir.c ;;
        fuzz_flash_logs)
            echo fuzz/wrap_bootstate.c fuzz/wrap_counter.c fuzz/wrap_keystore.c ;;
        *)
            printf 'Unknown target: %s\n' "$1" >&2
            exit 1 ;;
    esac
}

check_target() {
    case " ${TARGETS[*]} " in
        *" $1 "*) ;;
        *) printf 'Unknown target: %s (one of: %s)\n' "$1" "${TARGETS[*]}" >&2; exit 1 ;;
    esac
}

build() {
    mkdir -p "$BUILD"
    for target in "${TARGETS[@]}"; do
        # shellcheck disable=SC2046  # word splitting of the source list
        "$CC" "${CFLAGS[@]}" -o "$BUILD/$target" "fuzz/$target.c" \
            $(sources_for "$target") "${COMMON[@]}"
    done
    rm -rf "$BUILD/seeds"
    PYTHONPATH=host "$PYTHON" fuzz/make_seeds.py "$BUILD/seeds"
    printf 'Built %s in %s\n' "${TARGETS[*]}" "$BUILD"
}

run() {
    local target="$1" seconds="$2"
    check_target "$target"
    local corpus="$BUILD/corpus/$target"
    mkdir -p "$corpus" "$BUILD/crashes"
    local options=(
        -max_total_time="$seconds" -timeout=10 -rss_limit_mb=2048
        -artifact_prefix="$BUILD/crashes/$target-" -print_final_stats=1
    )
    if [ -f "fuzz/$target.dict" ]; then
        options+=(-dict="fuzz/$target.dict")
    fi
    case "$target" in
        fuzz_protocol) options+=(-max_len=4096) ;;
        fuzz_image) options+=(-max_len=8192) ;;
        fuzz_flash_logs) options+=(-max_len=2048) ;;
        fuzz_secure_element) options+=(-max_len=2048) ;;
        fuzz_pin_store) options+=(-max_len=1024) ;;
        fuzz_ui) options+=(-max_len=1024) ;;
    esac
    # Inputs worth keeping (for example after a fixed bug) are committed
    # in fuzz/corpus/<target> and always replayed.
    local inputs=("$corpus" "$BUILD/seeds/$target")
    if [ -d "fuzz/corpus/$target" ]; then
        inputs+=("fuzz/corpus/$target")
    fi
    printf '\n=== %s for %s s ===\n' "$target" "$seconds"
    "$BUILD/$target" "${options[@]}" "${inputs[@]}"
}

case "${1:-60}" in
    build)
        build ;;
    run)
        [ "$#" -ge 2 ] || { printf 'usage: %s run TARGET [SECONDS]\n' "$0" >&2; exit 1; }
        run "$2" "${3:-60}" ;;
    reproduce)
        [ "$#" -ge 3 ] || { printf 'usage: %s reproduce TARGET FILE...\n' "$0" >&2; exit 1; }
        check_target "$2"
        target="$2"
        shift 2
        "$BUILD/$target" "$@" ;;
    *[!0-9]*)
        printf 'usage: %s [SECONDS] | build | run TARGET [SECONDS] | reproduce TARGET FILE...\n' "$0" >&2
        exit 1 ;;
    *)
        build
        for target in "${TARGETS[@]}"; do
            run "$target" "$1"
        done ;;
esac
