#!/usr/bin/env bash
# Model-check the approval protocol and run the CBMC proofs (v0.17):
#
#   scripts/check-formal.sh TOOLS_DIRECTORY
#
# TOOLS_DIRECTORY as installed by scripts/install-formal-tools.sh. See
# docs/formal-verification.md. Fails if any proof fails, if TLC finds a
# violation in specs/Approval.cfg, or if it does NOT find the rollback
# attack in specs/ApprovalNoGate.cfg (the model must be able to see it).
set -euo pipefail

[ "$#" -eq 1 ] || { printf 'usage: %s TOOLS_DIRECTORY\n' "$0" >&2; exit 1; }
TOOLS="$(cd "$1" && pwd)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CBMC="$TOOLS/cbmc/usr/bin/cbmc"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$ROOT"

tlc() {
    java -XX:+UseParallelGC -cp "$TOOLS/tla2tools.jar" tlc2.TLC -workers auto \
        -metadir "$WORK/tlc" -config "$1" specs/Approval.tla > "$WORK/tlc.log" 2>&1
}

printf '== TLA+: the approval protocol with the deployment gate\n'
if ! tlc specs/Approval.cfg; then
    cat "$WORK/tlc.log"
    exit 1
fi
grep -E 'distinct states found|No error has been found' "$WORK/tlc.log"

printf '== TLA+: without the gate, the rollback attack must be found\n'
if tlc specs/ApprovalNoGate.cfg; then
    printf 'TLC found no violation without the gate: the model cannot see the attack.\n'
    exit 1
fi
if ! grep -q 'Invariant DeployedOnce is violated' "$WORK/tlc.log"; then
    cat "$WORK/tlc.log"
    exit 1
fi
printf 'Found as expected: Invariant DeployedOnce is violated (%s states in the trace).\n' \
    "$(grep -c '^State [0-9]*:' "$WORK/tlc.log")"

CHECKS=(--bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check
        --undefined-shift-check --unwinding-assertions)

proof() {
    local name="$1"
    shift
    printf '== CBMC: %s\n' "$name"
    if ! "$CBMC" --function harness "${CHECKS[@]}" "$@" > "$WORK/cbmc.log" 2>&1; then
        grep -E 'FAILURE|ERROR|error' "$WORK/cbmc.log" || tail -n 20 "$WORK/cbmc.log"
        exit 1
    fi
    grep -E '^\*\* [0-9]+ of [0-9]+ failed' "$WORK/cbmc.log"
}

proof "image_verify: no read outside the slot, OK only with a good signature" \
    verification/cbmc/image_verify_proof.c firmware/boot/image.c \
    -I firmware/boot -I firmware -I firmware/vendor/monocypher --unwind 70 --conversion-check
proof "signer_validate_request: accepted requests have the documented format" \
    verification/cbmc/request_proof.c firmware/signer_crypto.c \
    -I firmware -I firmware/vendor/monocypher --unwind 72 --unsigned-overflow-check
# 2-of-n only: with 3 shares the SAT problem takes CBMC far too long; the
# unit tests (tests/test_shamir.py) cover 3-of-5 and 5-of-5.
proof "Shamir: any 2 shares give the secret back" \
    verification/cbmc/shamir_proof.c -DSHAMIR_SECRET_BYTES=2u \
    -I firmware/se -I firmware/vendor/monocypher --unwind 260
printf 'All models and proofs passed.\n'
