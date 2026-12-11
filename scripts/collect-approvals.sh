#!/usr/bin/env bash
# Deciding host side: create an operation for FILE, ask every listed device
# in turn, and accept the operation if the approvals meet the policy.
#
#   scripts/collect-approvals.sh --target T --database DB --policy POLICY \
#       --devices DEVICES --out QUORUM_RECEIPT [--log LOG] FILE
#
# DEVICES lists one device per line: "<name> <port> <public key file>"
# (blank lines and lines starting with # are ignored). Each device shows the
# request and four codes; the person at it chooses the code printed here.
# A device that is not approved (wrong code, timeout, not connected) is
# skipped; 'accept' then decides whether the others are enough.
# Writes the quorum receipt for the deployment gate (deploy-gated.sh) and,
# with --log, appends it to the transparency log.
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="$PROJECT_ROOT/scripts/signer-lab"

usage() {
    sed -n '5,6p' "${BASH_SOURCE[0]}" | sed 's/^# //' >&2
    exit 1
}

target="" database="" policy="" devices="" out="" log=""
while [ "$#" -gt 1 ]; do
    case "$1" in
        --target) target="$2" ;;
        --database) database="$2" ;;
        --policy) policy="$2" ;;
        --devices) devices="$2" ;;
        --out) out="$2" ;;
        --log) log="$2" ;;
        *) usage ;;
    esac
    shift 2
done
if [ "$#" -ne 1 ] || [ -z "$target" ] || [ -z "$database" ] || [ -z "$policy" ] \
    || [ -z "$devices" ] || [ -z "$out" ]; then
    usage
fi
file="$1"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

"$CLI" request "$file" --target "$target" --ttl 1800 \
    --database "$database" --out "$work/operation.json"

receipts=()
# The list is read on descriptor 3: the commands in the loop keep stdin.
while read -r name port key_file rest <&3; do
    case "$name" in ''|'#'*) continue ;; esac
    if [ -n "$rest" ] || [ -z "$key_file" ]; then
        printf 'Bad device line: %s %s %s %s\n' "$name" "$port" "$key_file" "$rest" >&2
        exit 1
    fi
    printf '\n=== %s (%s) ===\n' "$name" "$port"
    if "$CLI" approve "$file" --operation "$work/operation.json" --port "$port" \
            --public-key-file "$key_file" --receipt-out "$work/$name.json"; then
        receipts+=(--receipt "$work/$name.json")
    else
        printf 'No approval from %s.\n' "$name"
    fi
done 3< "$devices"

[ "${#receipts[@]}" -gt 0 ] || { printf 'No device approved.\n' >&2; exit 2; }
printf '\n'
logging=()
if [ -n "$log" ]; then
    logging=(--log "$log")
fi
"$CLI" accept "$file" --target "$target" --database "$database" \
    --policy "$policy" "${receipts[@]}" --receipt-out "$out" "${logging[@]}"
