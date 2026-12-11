#!/usr/bin/env bash
# Deployment target side (an example to adapt): install a file only if the
# deployment gate accepts its quorum receipt, and only once.
#
#   scripts/deploy-gated.sh --target T --policy POLICY --state STATE \
#       --receipt QUORUM_RECEIPT [--log LOG --log-key LOG_PUB] FILE DEST_DIR
#
# POLICY and STATE belong to the target: its own reviewed copy of the
# policy, and its own record of what it deployed (docs/deployment-gate.md).
# With --log and --log-key the receipt must be in the transparency log
# (docs/transparency-log.md).
#
# The file is first copied next to its destination, the gate checks that
# copy, and only then is it renamed into place. What was checked is
# exactly what is installed, even if FILE changes in the meantime, and a
# refused file never appears in DEST_DIR.
set -euo pipefail

PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
    sed -n '5,6p' "${BASH_SOURCE[0]}" | sed 's/^# //' >&2
    exit 1
}

target="" policy="" state="" receipt="" log="" log_key=""
while [ "$#" -gt 2 ]; do
    case "$1" in
        --target) target="$2" ;;
        --policy) policy="$2" ;;
        --state) state="$2" ;;
        --receipt) receipt="$2" ;;
        --log) log="$2" ;;
        --log-key) log_key="$2" ;;
        *) usage ;;
    esac
    shift 2
done
if [ "$#" -ne 2 ] || [ -z "$target" ] || [ -z "$policy" ] || [ -z "$state" ] \
    || [ -z "$receipt" ]; then
    usage
fi
file="$1"
dest="$2"

mkdir -p -- "$dest"
staged="$(mktemp "$dest/.deploy.XXXXXX")"
trap 'rm -f -- "$staged"' EXIT
cp -- "$file" "$staged"

logging=()
if [ -n "$log" ] || [ -n "$log_key" ]; then
    logging=(--log "$log" --log-key "$log_key")
fi
"$PROJECT_ROOT/scripts/signer-lab" gate check "$staged" --receipt "$receipt" \
    --policy "$policy" --target "$target" --state "$state" "${logging[@]}"

installed="$dest/$(basename -- "$file")"
mv -f -- "$staged" "$installed"
trap - EXIT
printf 'DEPLOYED %s\n' "$installed"
